use std::sync::atomic::{AtomicBool, Ordering};

use cap_std::fs::Dir;
use omp_core::{files::Download, protocol::DOWNLOAD_CHUNK};
use tokio::{
    sync::{OwnedSemaphorePermit, oneshot},
    task::{AbortHandle, JoinHandle},
    time::timeout,
};

use super::*;

const PREFLIGHT_TIMEOUT: Duration = Duration::from_secs(120);
const CHUNK_TIMEOUT: Duration = Duration::from_secs(15);
const ACK_TIMEOUT: Duration = Duration::from_secs(30);
const BUSY: &str = "Wait for the current transfers before opening another file.";
const CHANGED: &str = "The file or workspace changed. Start the download again.";
const TIMED_OUT: &str = "The download timed out. Try again.";
const BAD_OFFSET: &str = "The download offset is invalid. Start the download again.";
const RECENT_REQUESTS: usize = 32;

pub(super) fn request_id(client: &Client) -> Option<&str> {
    match client {
        Client::SendDraft { action, .. } => request_id(action),
        Client::Handoffs { request, .. } |
        Client::Editor { request, .. }
        | Client::Workspace { request, .. }
        | Client::Workbench { request, .. }
        | Client::Draft { request, .. }
        | Client::Terminal { request, .. }
        | Client::Idle { request, .. }
        | Client::Explorer { request, .. }
        | Client::Settings { request, .. }
        | Client::Usage { request }
        | Client::Review { request, .. }
        | Client::Receipt { request, .. }
        | Client::AgentChat { request, .. }
        | Client::Manage { request, .. }
        | Client::Restore { request, .. }
        | Client::Control { request, .. }
        | Client::Complete { request, .. }
        | Client::Models { request, .. }
        | Client::Turns { request, .. }
        | Client::History { request, .. }
        | Client::File { request, .. }
        | Client::ShareFolder { request, .. }
        | Client::Submit { request, .. }
        | Client::Launch { request, .. }
        | Client::Answer { request, .. } => Some(request),
        _ => None,
    }
}

pub(super) enum Scope {
    Upload(Arc<Upload>),
    Chat {
        id: String,
        owner: Option<FileScope>,
        live: bool,
        shared: Option<PathBuf>,
    },
    Explorer {
        id: String,
        owner: Option<FileScope>,
        project: String,
        manager: Arc<Manager>,
    },
}

impl Scope {
    pub(super) fn authorized(&self, hub: &Hub, peer: &Peer) -> bool {
        match self {
            Self::Upload(upload) => upload.current(hub, peer),
            Self::Chat { id, owner, live, shared } => hub.file_access_current(peer, id, *owner, *live, shared.as_deref()),
            Self::Explorer { id, owner, project, manager } => {
                peer.paired_authorized()
                    && hub.file_scope(id) == *owner
                    && hub.manager.as_ref().is_some_and(|m| m.same_workspace(manager, project))
            }
        }
    }
}

pub(super) struct Upload {
    pub(super) id: String,
    pub(super) owner: Option<FileScope>,
    pub(super) live: bool,
    pub(super) project: String,
    pub(super) journal: PathBuf,
    pub(super) root: PathBuf,
    pub(super) manager: Arc<Manager>,
    pub(super) path: files::RelativePath,
    pub(super) name: String,
}

impl Upload {
    fn current(&self, hub: &Hub, peer: &Peer) -> bool {
        peer.paired_authorized()
            && hub.file_scope(&self.id) == self.owner
            && hub.manager.as_ref().is_some_and(|m| m.same_workspace(&self.manager, &self.project))
            && hub.upload_session(&self.id).is_some_and(|session| {
                session.project == self.project
                    && session.path == self.journal
                    && if self.live {
                        peer.selected.as_ref() == Some(&self.id)
                    } else {
                        hub.saved_upload_view(peer, session).is_some()
                    }
            })
    }

    fn journal_available(&self) -> bool {
        self.manager.revision(&self.project, &self.id, &self.journal).is_some()
    }
}

pub(super) enum LinkedFile {
    Upload(Arc<Upload>),
    Chat {
        root: PathBuf,
        path: files::RelativePath,
        links: Option<FileLinks>,
    },
}

impl LinkedFile {
    fn target(&self) -> (&Path, &files::RelativePath) {
        match self {
            Self::Upload(upload) => (&upload.root, &upload.path),
            Self::Chat { root, path, .. } => (root, path),
        }
    }

    fn authorized_link(&mut self) -> bool {
        match self {
            Self::Upload(upload) => upload.journal_available(),
            Self::Chat { root, path, links } => {
                links.take().is_none_or(|links| links.mentions(root, path))
            }
        }
    }

    pub(super) fn preview(mut self) -> Result<files::File, files::PreviewError> {
        if !self.authorized_link() {
            return Err(files::PreviewError::Unavailable);
        }
        let (root, path) = self.target();
        let mut file = files::preview(root, path)?;
        if let Self::Upload(upload) = &self {
            file.name.clone_from(&upload.name);
        }
        Ok(file)
    }
}

pub(super) enum Source {
    Linked(LinkedFile),
    Explorer {
        manager: Arc<Manager>,
        project: String,
        path: String,
    },
}

impl Source {
    fn open(&self) -> Option<Dir> {
        match self {
            Self::Linked(file) => files::open_root(file.target().0),
            Self::Explorer { manager, project, .. } => manager.workspace(project),
        }
    }

    fn path(&self) -> &str {
        match self {
            Self::Linked(file) => file.target().1.as_str(),
            Self::Explorer { path, .. } => path,
        }
    }

    fn authorized_link(&mut self) -> bool {
        match self {
            Self::Linked(file) => file.authorized_link(),
            Self::Explorer { .. } => true,
        }
    }

    fn download_name<'a>(&'a self, download: &'a Download) -> &'a str {
        match self {
            Self::Linked(LinkedFile::Upload(upload)) => &upload.name,
            _ => download.name(),
        }
    }
}

pub(super) struct Active {
    pub(super) request: String,
    selection: u64,
    scope: Scope,
    cancelled: Arc<AtomicBool>,
    task: AbortHandle,
    next: Option<(u64, oneshot::Sender<()>)>,
}

impl Active {
    fn authorized(&self, hub: &Hub, peer: &Peer) -> bool {
        if peer.selection != self.selection
            || peer.tx.as_ref().is_none_or(Sender::is_closed)
            || peer.loading_chat
        {
            return false;
        }
        self.scope.authorized(hub, peer)
    }
}

impl Drop for Active {
    fn drop(&mut self) {
        self.cancelled.store(true, Ordering::Relaxed);
        self.task.abort();
    }
}

impl Peer {
    fn end_download(&mut self) -> Option<String> {
        let mut active = self.download.take()?;
        if self.recent_downloads.len() == RECENT_REQUESTS {
            self.recent_downloads.pop_front();
        }
        let request = std::mem::take(&mut active.request);
        self.recent_downloads.push_back(request.clone());
        Some(request)
    }
}

impl Hub {
    pub(super) fn download_id_in_use(&self, peer: PeerId, request: &str) -> bool {
        self.peers[&peer]
            .download
            .as_ref()
            .is_some_and(|active| active.request == request)
    }

    pub(super) fn download_id_conflicts(&self, peer: PeerId, request: &str) -> bool {
        let client = &self.peers[&peer];
        self.download_id_in_use(peer, request)
            || client.file_request.as_deref() == Some(request)
            || client.exploring.as_deref() == Some(request)
            || self
                .requests
                .values()
                .any(|p| p.client == peer && p.request == request)
            || self
                .restores
                .iter()
                .any(|r| r.peer == peer && r.request == request)
    }

    pub(super) fn download_permit(
        &mut self,
        peer: PeerId,
        request: &str,
    ) -> Option<OwnedSemaphorePermit> {
        let client = &self.peers[&peer];
        if client.recent_downloads.iter().any(|id| id == request) {
            // Do not send an error using the original transfer's identity.
            return None;
        }
        let slot = (client.download.is_none()
            && client
                .tx
                .as_ref()
                .is_some_and(|tx| tx.max_capacity() - tx.capacity() < 2))
        .then(|| self.download_slots.clone().try_acquire_owned().ok())
        .flatten();
        if slot.is_none() {
            self.peers
                .get_mut(&peer)
                .unwrap()
                .send(error_frame(request.into(), BUSY));
        }
        slot
    }

    pub(super) fn start_download(
        &mut self,
        peer: PeerId,
        request: String,
        scope: Scope,
        mut source: Source,
        slot: OwnedSemaphorePermit,
    ) {
        let selection = self.peers[&peer].selection;
        let cancelled = Arc::new(AtomicBool::new(false));
        let task_cancel = Arc::clone(&cancelled);
        let task_request = request.clone();
        let weak = self.weak.clone();
        let task = tokio::task::spawn_local(async move {
            let preflight_cancel = Arc::clone(&task_cancel);
            let request = task_request;
            let work_request = request.clone();
            let first = tokio::task::spawn_blocking(move || {
                if preflight_cancel.load(Ordering::Relaxed) || !source.authorized_link() {
                    return Err(FILE_UNAVAILABLE);
                }
                let root = source.open().ok_or(FILE_UNAVAILABLE)?;
                let download = Download::prepare(&root, source.path(), || {
                    preflight_cancel.load(Ordering::Relaxed)
                })
                .map_err(file_error)?;
                drop(root);
                if preflight_cancel.load(Ordering::Relaxed) {
                    return Err(FILE_UNAVAILABLE);
                }
                Work {
                    _slot: slot,
                    source,
                    download,
                }
                .chunk(work_request, 0)
            });
            let mut result = wait_for_worker(first, PREFLIGHT_TIMEOUT).await;
            loop {
                let (ack, offset, work) = {
                    let Some(hub) = weak.upgrade() else { return };
                    let mut hub = hub.borrow_mut();
                    let Some(client) = hub.peers.get(&peer) else {
                        return;
                    };
                    let Some(active) = client
                        .download
                        .as_ref()
                        .filter(|a| Arc::ptr_eq(&a.cancelled, &task_cancel))
                    else {
                        return;
                    };
                    if !active.authorized(&hub, client) {
                        hub.fail_download(peer, FILE_CHANGED);
                        return;
                    }
                    let (work, frame, offset) = match result {
                        Ok(chunk) => chunk,
                        Err(error) => {
                            hub.fail_download(peer, error);
                            return;
                        }
                    };
                    let client = hub.peers.get_mut(&peer).unwrap();
                    let Some(offset) = offset else {
                        client.end_download();
                        client.send(frame);
                        return;
                    };
                    let (next, ack) = oneshot::channel();
                    client.download.as_mut().unwrap().next = Some((offset, next));
                    client.send(frame);
                    (ack, offset, work)
                };
                match timeout(ACK_TIMEOUT, ack).await {
                    Ok(Ok(())) => {}
                    Ok(Err(_)) => return,
                    Err(_) => {
                        if let Some(hub) = weak.upgrade() {
                            let mut hub = hub.borrow_mut();
                            if hub
                                .peers
                                .get(&peer)
                                .and_then(|p| p.download.as_ref())
                                .is_some_and(|a| Arc::ptr_eq(&a.cancelled, &task_cancel))
                            {
                                hub.fail_download(peer, TIMED_OUT);
                            }
                        }
                        return;
                    }
                }
                let request = request.clone();
                let chunk_cancel = Arc::clone(&task_cancel);
                let worker = tokio::task::spawn_blocking(move || {
                    if chunk_cancel.load(Ordering::Relaxed) {
                        return Err(FILE_UNAVAILABLE);
                    }
                    work.chunk(request, offset)
                });
                result = wait_for_worker(worker, CHUNK_TIMEOUT).await;
            }
        });
        self.peers.get_mut(&peer).unwrap().download = Some(Active {
            request,
            selection,
            scope,
            cancelled,
            task: task.abort_handle(),
            next: None,
        });
    }

    pub(super) fn download_next(&mut self, peer: PeerId, request: &str, offset: Option<u64>) {
        let client = &self.peers[&peer];
        let Some(active) = client.download.as_ref().filter(|a| a.request == request) else {
            return;
        };
        let Some(offset) = offset else {
            self.peers.get_mut(&peer).unwrap().end_download();
            return;
        };
        if !active.authorized(self, client) {
            self.fail_download(peer, FILE_CHANGED);
            return;
        }
        let active = self
            .peers
            .get_mut(&peer)
            .unwrap()
            .download
            .as_mut()
            .unwrap();
        match active.next.take() {
            Some((expected, ack)) if offset == expected => {
                let _ = ack.send(());
            }
            _ => self.fail_download(peer, BAD_OFFSET),
        }
    }

    pub(super) fn fail_download(&mut self, peer: PeerId, error: &str) {
        if let Some(client) = self.peers.get_mut(&peer)
            && let Some(request) = client.end_download()
        {
            client.send(error_frame(request, error));
        }
    }

    pub(super) fn prune_downloads(&mut self) {
        let stale: Vec<_> = self
            .peers
            .iter()
            .filter_map(|(&id, client)| {
                client
                    .download
                    .as_ref()
                    .is_some_and(|a| !a.authorized(self, client))
                    .then_some(id)
            })
            .collect();
        for id in stale {
            self.fail_download(id, FILE_CHANGED);
        }
    }
}

fn error_frame(request: String, error: &str) -> Utf8Bytes {
    encode(&Server::DownloadError {
        request,
        error: error.into(),
    })
}

fn file_error(error: files::DownloadError) -> &'static str {
    match error {
        files::DownloadError::Unavailable | files::DownloadError::Cancelled => FILE_UNAVAILABLE,
        files::DownloadError::Changed => CHANGED,
        files::DownloadError::TooLarge => "This file exceeds the 8 GiB download limit.",
    }
}

struct Work {
    _slot: OwnedSemaphorePermit,
    source: Source,
    download: Download,
}

type Chunk = Result<(Work, Utf8Bytes, Option<u64>), &'static str>;

impl Work {
    fn chunk(mut self, request: String, offset: u64) -> Chunk {
        let root = self.source.open().ok_or(CHANGED)?;
        let data = self
            .download
            .chunk(&root, self.source.path(), offset)
            .map_err(file_error)?;
        let size = self.download.size();
        let next = offset + DOWNLOAD_CHUNK as u64;
        let frame = encode(&Server::Download {
            request,
            name: self.source.download_name(&self.download).into(),
            size,
            offset,
            data,
            sha256: self.download.sha256().into(),
        });
        Ok((self, frame, (next < size).then_some(next)))
    }
}

async fn wait_for_worker(mut worker: JoinHandle<Chunk>, duration: Duration) -> Chunk {
    match timeout(duration, &mut worker).await {
        Ok(Ok(chunk)) => chunk,
        Ok(Err(_)) => Err(FILE_UNAVAILABLE),
        Err(_) => {
            // A running blocking job retains the permit until it exits.
            worker.abort();
            Err(TIMED_OUT)
        }
    }
}
