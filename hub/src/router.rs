mod air;
mod download;
mod editor;
mod explorer;
mod handoffs;
mod idle;
mod images;
mod outputs;
mod providers;
mod recovery;
mod terminal;
#[cfg(target_os = "linux")]
pub(crate) use terminal::isolate_sudo;
mod uploads;
mod usage;
mod workbench;
mod workspaces;
use std::{
    cell::RefCell,
    collections::{HashMap, VecDeque},
    path::{Path, PathBuf},
    rc::{Rc, Weak},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use omp_core::{
    files,
    protocol::{
        Client, Control, DecisionMedia, DialogFallback, LaunchSettings, Lifecycle, MAX_BYTES,
        OWNER_DISCONNECTED, Overview, Proposal, QueueEdit, QueueTarget, ReceiptStatus, Server,
        SettingEdit, SettingEntry, SettingsSnapshot, State, Summary, UploadMode,
    },
    sessions::{self, Session},
};
use tokio::sync::{Semaphore, mpsc::Sender, oneshot, watch};
use tokio_tungstenite::tungstenite::Utf8Bytes;
use uuid::Uuid;

use crate::{
    devices::ShellAccess,
    lifecycle::{Manager, ResumeOutcome, SavedStore, Snapshot, StartOutcome, valid_revision},
    settings::{self, Error as SettingsError},
};

#[derive(Clone, Copy, PartialEq)]
pub enum Role {
    Alerts,
    Client,
    Bridge,
}

type PeerId = u64;

struct Peer {
    role: Role,
    revoked: Option<Arc<watch::Receiver<()>>>,
    settings_pending: bool,
    idle_subscribed: bool,
    workbench_subscribed: bool,
    provider_requests: providers::Requests,
    air_request: Option<String>,
    air_guard: Option<crate::air::Guard>,
    air_instance: Option<String>,
    exploring: Option<String>,
    editing: bool,
    device: Option<(String, String)>,
    overview_requested: bool,
    task_subscription: bool,
    task_files: Option<handoffs::TaskFiles>,
    overview: Option<Overview>,
    tx: Option<Sender<Utf8Bytes>>,
    selected: Option<String>,
    selection: u64,
    waiting_for_scan: bool,
    loading_chat: bool,
    state: Option<State>,
    installation: bool,
    installation_epoch: Arc<AtomicU64>,
    image_job: Option<Arc<ImageJob>>,
    read_images: images::Reads,
    question_job: Option<Arc<QuestionJob>>,
    saved_revision: Option<SavedRevision>,
    clone_epoch: u64,
    file_epoch: u64,
    file_snapshot_visible: bool,
    file_stream_visible: bool,
    file_request: Option<String>,
    download: Option<download::Active>,
    recent_downloads: VecDeque<String>,
    file_pages: FilePages,
    image_pages: images::Pages,
    image_stream: images::Stream,
    image_request: Option<(u64, Option<FileScope>)>,
    saved_files: Option<SavedFiles>,
    saved_uploads: Option<SavedUploads>,
}

#[derive(Clone, Copy, PartialEq)]
struct FileScope {
    owner: PeerId,
    epoch: u64,
}

struct SavedFiles {
    id: String,
    root: PathBuf,
    origin: Option<FileScope>,
    references: files::References,
    images: images::Offers,
}

struct SavedUploads {
    id: String,
    project: String,
    journal: PathBuf,
    origin: Option<FileScope>,
    links: Vec<String>,
}

#[derive(PartialEq)]
struct FilePage {
    texts: Arc<[String]>,
    uploads: Vec<String>,
}

#[derive(Default)]
struct FilePages {
    scope: Option<FileScope>,
    pages: VecDeque<FilePage>,
}

struct FileLinks {
    current: Vec<String>,
    pages: VecDeque<Arc<[String]>>,
    shared: bool,
}

impl FileLinks {
    fn mentions(&self, root: &Path, path: &files::RelativePath) -> bool {
        let current = self.current.iter().map(String::as_str);
        let pages = self
            .pages
            .iter()
            .flat_map(|page| page.iter())
            .map(String::as_str);
        if self.shared {
            files::mentions_shared(root, path, current) || files::mentions_shared(root, path, pages)
        } else {
            files::mentions(root, path, current) || files::mentions(root, path, pages)
        }
    }
}

const FILE_PAGE_BYTES: usize = 128 * 1024;
const MAX_FILE_PAGES: usize = 8;
const MAX_FILE_JOBS: usize = 4;
const FILE_UNAVAILABLE: &str = "This file is not available in the selected chat.";
const FILE_PATH_DENIED: &str =
    "This path is blocked. Link to a workspace file outside private folders.";
const FILE_CHANGED: &str = "The selected chat changed. Open the file again.";

fn provider_texts(rows: &[sessions::Message]) -> impl Iterator<Item = &str> {
    rows.iter()
        .rev()
        .filter(|row| row.role == "assistant" && !row.text.is_empty())
        .map(|row| row.text.as_str())
}

fn upload_links(rows: &[sessions::Message]) -> impl Iterator<Item = &str> {
    files::bounded_texts(
        rows.iter()
            .rev()
            .filter(|row| row.role == "user")
            .map(|row| row.text.as_str()),
    )
    .filter_map(|text| files::sent_attachments(text).map(|(_, suffix)| suffix))
    .flat_map(str::lines)
    .take(256)
}

fn file_page<'a>(texts: impl Iterator<Item = &'a str>) -> Arc<[String]> {
    let mut remaining = FILE_PAGE_BYTES;
    texts
        .filter(|text| {
            let Some(left) = remaining.checked_sub(text.len() + size_of::<String>()) else {
                return false;
            };
            remaining = left;
            true
        })
        .map(str::to_owned)
        .collect::<Vec<_>>()
        .into()
}

impl FilePages {
    fn remember(&mut self, scope: FileScope, page: FilePage) {
        if self.scope != Some(scope) {
            self.pages.clear();
            self.scope = Some(scope);
        }
        if !(page.texts.is_empty() && page.uploads.is_empty()) && self.pages.front() != Some(&page)
        {
            if self.pages.len() == MAX_FILE_PAGES {
                self.pages.pop_back();
            }
            self.pages.push_front(page);
        }
    }

    fn has_upload(&self, scope: FileScope, target: &str) -> bool {
        self.scope == Some(scope)
            && self
                .pages
                .iter()
                .flat_map(|page| &page.uploads)
                .any(|link| link == target)
    }
}

fn file_result(id: String, request: String, error: &str) -> Server {
    Server::Result {
        id,
        request,
        error: Some(error.into()),
    }
}

fn project_root(root: Option<&PathBuf>) -> Option<&Path> {
    root.map(PathBuf::as_path)
        .filter(|root| root.is_absolute() && root.parent().is_some())
}

struct Restore {
    peer: PeerId,
    selection: u64,
    id: String,
    revision: String,
    request: String,
    automatic: bool,
}

struct Attaching {
    project: String,
    revision: String,
    // A timed-out launch still reserves the session against automatic retries.
    timeout: Option<tokio::task::AbortHandle>,
}

// Allow the bridge's longest reconnect delay and one socket dial.
const RESUME_ATTACH_TIMEOUT: Duration = Duration::from_secs(20);
const RESUME_NO_OWNER: &str =
    "Arbalest CLI started, but its terminal did not connect to Arbalest Hub.";
const RESTORE_REOPEN: &str = "Reopen the saved session before resuming it.";

struct SavedRevision {
    project: String,
    store: SavedStore,
    revision: String,
}

const CLONE_CHANGED: &str = "The live session changed. Reopen it before cloning.";
const CLONE_UNAVAILABLE: &str =
    "Open a live session with saved history in an approved workspace to clone it.";

struct Checkpoint {
    owner: PeerId,
    client: PeerId,
    id: String,
    request: String,
    reply: oneshot::Sender<Option<String>>,
}

struct LiveClone<'a> {
    owner: PeerId,
    epoch: u64,
    selection: u64,
    store: SavedStore,
    path: &'a Path,
    journal: Option<&'a str>,
    branch: &'a str,
}

fn active_checkpoint(state: &State) -> bool {
    state.session.live
        && state.session.busy
        && state.clone_checkpoint
        && state.journal_revision.is_none()
        && state.decision.is_none()
        && state.dialog.is_none()
        && state.controls.is_some()
}

fn clone_idle(state: &State) -> bool {
    state.session.live
        && !state.session.busy
        && state.decision.is_none()
        && state.dialog.is_none()
        && state.stream.as_deref().is_none_or(str::is_empty)
        && state.reasoning.is_empty()
        && state.provider_rows.is_empty()
        && state
            .controls
            .as_ref()
            .is_some_and(|c| !c.running && c.queue.is_empty())
}

fn unique_saved<'a>(saved: &'a [Session], id: &str) -> Option<&'a Session> {
    let mut matches = saved.iter().filter(|s| s.id == id);
    let record = matches.next()?;
    matches.next().is_none().then_some(record)
}

fn read_catalog(root: &Path, additional: Option<&Path>) -> std::io::Result<Vec<Session>> {
    match additional {
        Some(additional) => sessions::list_with_companion(root, additional),
        None => sessions::list(root),
    }
}

impl Peer {
    fn paired_authorized(&self) -> bool {
        self.role == Role::Client
            && self.tx.as_ref().is_some_and(|tx| !tx.is_closed())
            && self
                .revoked
                .as_ref()
                .is_some_and(|revoked| matches!(revoked.has_changed(), Ok(false)))
    }

    fn send(&mut self, frame: Utf8Bytes) {
        // Never stall a terminal on a slow phone. Closing the socket forces a
        // snapshot on reconnect instead of leaving a gap in the event stream.
        if let Some(tx) = &self.tx
            && tx.try_send(frame).is_err()
        {
            self.tx = None;
            self.download = None;
            self.provider_requests.disconnect();
        }
    }
}

#[derive(Clone, PartialEq)]
struct ImageJob {
    root: PathBuf,
    sources: Vec<String>,
    budget: usize,
    branch: String,
    session: String,
}

#[derive(PartialEq)]
struct QuestionJob {
    root: PathBuf,
    session: String,
    branch: String,
    decision: String,
    paths: Vec<(usize, String)>,
    budget: usize,
}

// Extract only explicit project illustrations, never Markdown from the question.
// Paths stay on the host even while the confined reader is still working.
fn question_job(state: &mut State) -> Option<QuestionJob> {
    let decision = state.decision.as_mut()?;
    let root = state
        .image_root
        .as_ref()
        .filter(|r| r.is_absolute() && r.parent().is_some());
    let mut paths = vec![];
    let mut budget: usize = 2 * 1024 * 1024;
    decision.media.truncate(12);
    for (index, item) in decision.media.iter_mut().enumerate() {
        let DecisionMedia::Image { label, source } = item else {
            continue;
        };
        if source.is_empty() {
            continue;
        }
        if source.starts_with("data:image/") {
            if let Some(left) = budget.checked_sub(source.len()) {
                budget = left;
                continue;
            }
        } else if root.is_some()
            && !source.contains([':', '?', '#', '%'])
            && sessions::is_saved_image_source(source)
        {
            paths.push((index, Arc::unwrap_or_clone(std::mem::take(source))));
            continue;
        }
        *item = DecisionMedia::Unavailable {
            label: std::mem::take(label),
            source: Default::default(),
        };
    }
    if paths.is_empty() {
        return None;
    }
    Some(QuestionJob {
        root: root?.clone(),
        session: state.session.id.clone(),
        branch: state.branch.clone(),
        decision: decision.id.clone(),
        paths,
        budget,
    })
}

fn image_job(state: &State) -> Option<ImageJob> {
    let root = state.image_root.as_ref()?;
    if !root.is_absolute() || root.parent().is_none() {
        return None;
    }
    let texts = state
        .stream
        .as_deref()
        .into_iter()
        .chain(provider_texts(&state.provider_rows))
        .chain(
            state
                .messages
                .iter()
                .rev()
                .filter(|m| m.can_reference_files())
                .map(|m| m.text.as_str()),
        );
    let mut sources = sessions::markdown_image_sources(texts);
    sources.retain(|src| sessions::attachment_hash(src).is_none());
    if sources.is_empty() {
        return None;
    }
    let budget = state
        .messages
        .iter()
        .filter(|m| m.role == "image")
        .map(|m| m.text.len())
        .chain(state.images.iter().filter_map(|(key, data)| {
            sessions::attachment_hash(key).map(|_| key.len() + data.len())
        }))
        .fold(sessions::MAX_TRANSCRIPT_IMAGE_BYTES, usize::saturating_sub);
    Some(ImageJob {
        root: root.clone(),
        sources,
        budget,
        branch: state.branch.clone(),
        session: state.session.id.clone(),
    })
}

struct Pending {
    owner: PeerId,
    client: PeerId,
    id: String,
    request: String,
    kind: Kind,
    scope: FileScope,
    delivery: Option<String>,
    approval: Option<Approval>,
}

enum Approval {
    Waiting {
        epoch: u64,
        project: String,
        prompt: String,
        settings: Option<LaunchSettings>,
    },
    Starting,
}

fn validate_launch_settings(
    proposal: Option<&Proposal>,
    settings: &mut Option<LaunchSettings>,
) -> Result<(), &'static str> {
    let (proposal, settings) = match (proposal, settings.as_mut()) {
        (None, None) => return Ok(()),
        (None, Some(_)) => return Err("This proposal does not support launch settings."),
        (Some(_), None) => return Err("Update Arbalest to approve the launch settings."),
        (Some(proposal), Some(settings)) => (proposal, settings),
    };
    if let Some(path) = &settings.path {
        if path.trim().is_empty() {
            settings.path = None;
        } else if !omp_core::explorer::tree::agent_directory(path) {
            return Err("Choose a subfolder of this session's working directory.");
        }
    }
    if settings.model.is_none() && settings.effort.is_some() {
        settings.model = Some(
            proposal
                .current
                .clone()
                .ok_or("Choose a model before setting its reasoning effort.")?,
        );
    }
    if let Some(id) = &settings.model {
        let model = proposal
            .models
            .iter()
            .find(|model| model.id == *id && model.unavailable.is_none())
            .ok_or("The selected model is not available for this proposal.")?;
        if settings
            .effort
            .as_ref()
            .is_some_and(|effort| !model.levels.contains(effort))
        {
            return Err("The selected model does not support this reasoning effort.");
        }
    }
    Ok(())
}

#[derive(serde::Serialize)]
#[serde(tag = "type", rename_all = "lowercase")]
enum BridgeMessage<'a> {
    Sleep {
        id: &'a str,
        request: &'a str,
        revision: &'a str,
        branch: &'a str,
    },
    Checkpoint {
        id: &'a str,
        request: &'a str,
        revision: &'a str,
        branch: &'a str,
    },
    Installation {
        id: &'a str,
        executable: &'a str,
        launch: bool,
        handoffs: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        rollout: Option<&'a str>,
    },
    Launched {
        id: &'a str,
        request: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        session: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        error: Option<&'a str>,
    },
}

impl BridgeMessage<'_> {
    fn encode(&self) -> Utf8Bytes {
        serde_json::to_string(self).unwrap().into()
    }
}

impl Pending {
    fn accepts(&self, client: &Peer) -> bool {
        match self.kind {
            Kind::AgentChat { selection, .. }
            | Kind::Review { selection, .. }
            | Kind::Receipt { selection, .. }
            | Kind::History { selection, .. }
            | Kind::QueuePreview { selection, .. } => {
                client.selected.as_ref() == Some(&self.id) && client.selection == selection
            }
            _ => true,
        }
    }
}

#[derive(PartialEq)]
enum Kind {
    Submit,
    Receipt {
        command: String,
        selection: u64,
    },
    Decision(String),
    Review {
        selection: u64,
        decision: String,
    },
    Control,
    Goal,
    Shutdown(Option<PathBuf>),
    AgentMessage(String),
    AgentChat {
        target: String,
        paged_version: Option<String>,
        selection: u64,
    },
    Inspect,
    QueuePreview {
        selection: u64,
        revision: String,
        targets: Vec<String>,
        stream: bool,
    },
    Complete,
    Models,
    Turns,
    ForkTurn,
    Turn,
    History {
        selection: u64,
    },
}

// Only the hub supplies the command identity on the bridge socket. The
// request inside `action` is a separate one-use routing key.
#[derive(serde::Serialize)]
struct RoutedInput<'a> {
    #[serde(flatten)]
    action: &'a Client,
    command: String,
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct RoutedRecall<'a> {
    #[serde(flatten)]
    action: &'a Client,
    queue_preview: &'a str,
}

impl Kind {
    fn changes_session(&self) -> bool {
        matches!(
            self,
            Self::Submit
                | Self::Decision(_)
                | Self::Control
                | Self::Goal
                | Self::Shutdown(_)
                | Self::AgentMessage(_)
                | Self::Turn
                | Self::ForkTurn
        )
    }
}

// All mutations run on one event loop. Disk workers only return immutable
// results; a stale load cannot replace a later selection or a live snapshot.
pub struct Hub {
    weak: Weak<RefCell<Self>>,
    root: PathBuf,
    additional: Option<PathBuf>,
    scanning: bool,
    rescan: bool,
    saved: Vec<Session>,
    catalog_through: PeerId,
    catalog_current: bool,
    trusted_project: Option<PathBuf>,
    archive: images::Archive,
    next_peer: PeerId,
    peers: HashMap<PeerId, Peer>,
    owners: HashMap<String, PeerId>,
    requests: HashMap<String, Pending>,
    transfers: uploads::Transfers,
    pub alerts: Option<crate::alerts::Feed>,
    pub manager: Option<Arc<Manager>>,
    tasks: handoffs::Tasks,
    idle: idle::Idle,
    workbench: workbench::Workbenches,
    terminals: terminal::Terminals,
    terminal_grants: Option<ShellAccess>,
    pub(crate) air: Option<Arc<crate::air::Host>>,
    air_pending: Option<crate::air::Pending>,
    air_slot: Arc<Semaphore>,
    air_model_slots: Arc<Semaphore>,
    managing: bool,
    checkpoint: Option<Checkpoint>,
    explicit_resume: Option<String>,
    attaching: HashMap<String, Attaching>,
    restores: VecDeque<Restore>,
    recovery: recovery::Recovery,
    file_jobs: usize,
    download_slots: Arc<Semaphore>,
    image_slots: Arc<Semaphore>,
    settings_slots: Arc<Semaphore>,
    provider_slot: Arc<Semaphore>,
    usage: usage::Usage,
    explorer_slots: Arc<Semaphore>,
    evidence: HashMap<String, explorer::Waiting>,
    saved_by: VecDeque<(String, String)>,
}

const MAX_SETTINGS_JOBS: usize = 4;
const TOO_LARGE: &str = "This session exceeds the 16 MiB transfer limit.";

fn encode(message: &Server) -> Utf8Bytes {
    let text = serde_json::to_string(message).expect("wire structs serialize to JSON");
    if text.len() <= MAX_BYTES {
        return text.into();
    }
    if let Server::State { state } = message {
        return oversized_state(state);
    }
    r#"{"type":"error","error":"This response exceeds the 16 MiB transfer limit."}"#.into()
}

fn oversized_state(state: &State) -> Utf8Bytes {
    encode(&Server::Error {
        id: Some(state.session.id.clone()),
        error: TOO_LARGE.into(),
    })
}

impl Hub {
    pub(crate) fn load_image_archive(&mut self, index: &Path) -> std::io::Result<()> {
        self.archive = images::Archive::load(index)?;
        Ok(())
    }

    pub fn new(root: PathBuf, additional: Option<PathBuf>) -> Rc<RefCell<Self>> {
        Rc::new_cyclic(|weak| {
            RefCell::new(Self {
                weak: weak.clone(),
                root,
                additional,
                scanning: false,
                rescan: false,
                saved: Vec::new(),
                catalog_through: 0,
                catalog_current: false,
                archive: Default::default(),
                trusted_project: std::env::var_os("OMP_COMPANION_PROJECT_ROOT")
                    .map(PathBuf::from)
                    .filter(|root| root.is_absolute() && root.parent().is_some()),
                next_peer: 0,
                peers: HashMap::new(),
                owners: HashMap::new(),
                requests: HashMap::new(),
                transfers: uploads::Transfers::default(),
                alerts: None,
                manager: None,
                tasks: handoffs::Tasks::default(),
                idle: idle::Idle::default(),
                workbench: workbench::Workbenches::default(),
                terminals: terminal::Terminals::default(),
                terminal_grants: None,
                air: None,
                air_pending: None,
                air_slot: Arc::new(Semaphore::new(1)),
                air_model_slots: Arc::new(Semaphore::new(4)),
                managing: false,
                checkpoint: None,
                explicit_resume: None,
                attaching: HashMap::new(),
                restores: VecDeque::new(),
                recovery: recovery::Recovery::default(),
                file_jobs: 0,
                download_slots: Arc::new(Semaphore::new(MAX_FILE_JOBS)),
                image_slots: Arc::new(Semaphore::new(MAX_FILE_JOBS)),
                settings_slots: Arc::new(Semaphore::new(MAX_SETTINGS_JOBS)),
                provider_slot: Arc::new(Semaphore::new(1)),
                usage: usage::Usage::default(),
                explorer_slots: Arc::new(Semaphore::new(MAX_FILE_JOBS)),
                saved_by: VecDeque::new(),
                evidence: HashMap::new(),
            })
        })
    }

    #[cfg(test)]
    pub(super) fn join(&mut self, role: Role, tx: Sender<Utf8Bytes>) -> PeerId {
        self.join_socket(role, tx, None, None)
    }

    pub(super) fn join_socket(
        &mut self,
        role: Role,
        tx: Sender<Utf8Bytes>,
        revoked: Option<watch::Receiver<()>>,
        device: Option<(String, String)>,
    ) -> PeerId {
        self.next_peer += 1;
        let id = self.next_peer;
        self.peers.insert(
            id,
            Peer {
                role,
                revoked: revoked.map(Arc::new),
                settings_pending: false,
                idle_subscribed: false,
                workbench_subscribed: false,
                provider_requests: providers::Requests::default(),
                air_request: None,
                air_guard: None,
                air_instance: None,
                exploring: None,
                editing: false,
                device,
                overview_requested: false,
                task_subscription: false,
                task_files: None,
                overview: None,
                tx: Some(tx),
                selected: None,
                selection: 0,
                waiting_for_scan: false,
                loading_chat: false,
                state: None,
                installation: false,
                installation_epoch: Arc::new(AtomicU64::new(0)),
                image_job: None,
                read_images: images::Reads::default(),
                question_job: None,
                saved_revision: None,
                clone_epoch: 0,
                file_epoch: 0,
                file_snapshot_visible: false,
                file_stream_visible: false,
                file_request: None,
                download: None,
                recent_downloads: VecDeque::new(),
                file_pages: FilePages::default(),
                image_pages: images::Pages::default(),
                image_stream: images::Stream::default(),
                image_request: None,
                saved_files: None,
                saved_uploads: None,
            },
        );
        if role == Role::Client {
            self.peers.get_mut(&id).unwrap().send_management(
                self.manager.as_deref(),
                self.air.is_some(),
                self.terminal_grants.as_ref(),
            );
            if self
                .alerts
                .as_ref()
                .is_some_and(crate::alerts::Feed::legacy)
            {
                self.peers
                    .get_mut(&id)
                    .unwrap()
                    .send(encode(&Server::AlertsEnabled));
            }
            self.refresh();
        }
        id
    }

    pub fn leave(&mut self, peer: PeerId) {
        let Some(old) = self.peers.remove(&peer) else {
            return;
        };
        self.usage.leave(peer);
        self.checkpoint
            .take_if(|p| p.owner == peer || p.client == peer);
        self.restores.retain(|r| r.peer != peer);
        self.tasks.disconnect(peer);
        self.leave_terminals(peer);
        self.evidence
            .retain(|_, job| job.owner != peer && job.client != peer);
        if let Some(state) = old.state {
            self.owners.remove(&state.session.id);
            self.recovery.disconnect_worker(&state.session.id);
            self.idle_owner_departed(peer, &state.session.id);
            self.schedule_session_recovery(&state.session.id);
            self.schedule_recovery();
            self.prune_downloads();
            self.publish_list();
            self.publish_overview(None);
            self.refresh();
        }
        self.prune_transfers();
        // A managed start already handed to OMP settles independently of
        // this connection. An approval still waiting on the bridge cannot
        // start. Never replay either action.
        for (_, pending) in self
            .requests
            .extract_if(|_, p| p.owner == peer && !matches!(p.approval, Some(Approval::Starting)))
        {
            if let Some(client) = self.peers.get_mut(&pending.client)
                && pending.accepts(client)
            {
                if pending.approval.is_some() && !client.paired_authorized() {
                    continue;
                }
                let frame = if pending.approval.is_some() {
                    Server::Launched {
                        id: pending.id,
                        request: pending.request,
                        session: None,
                        error: Some(
                            "The terminal disconnected before approving this launch.".into(),
                        ),
                    }
                } else {
                    Server::Result {
                        id: pending.id,
                        request: pending.request,
                        error: Some(OWNER_DISCONNECTED.into()),
                    }
                };
                client.send(encode(&frame));
            }
        }
    }

    fn refresh(&mut self) {
        if self.scanning {
            // A session may have been persisted after the worker read its directory.
            self.rescan = true;
            return;
        }
        self.scanning = true;
        // A client that joins during this scan needs the next one instead.
        let scan_through = self.next_peer;
        let weak = self.weak.clone();
        let root = self.root.clone();
        let additional = self.additional.clone();
        tokio::task::spawn_local(async move {
            let result =
                tokio::task::spawn_blocking(move || read_catalog(&root, additional.as_deref()))
                    .await;
            let Some(hub) = weak.upgrade() else {
                return;
            };
            let mut hub = hub.borrow_mut();
            hub.scanning = false;
            match result {
                Ok(Ok(sessions)) => {
                    hub.saved = sessions;
                    hub.catalog_current = true;
                }
                Ok(Err(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                    hub.saved.clear();
                    hub.catalog_current = true;
                }
                _ => {
                    hub.catalog_current = false;
                    hub.broadcast(
                        None,
                        encode(&Server::Error {
                            id: None,
                            error: "Could not refresh saved sessions.".into(),
                        }),
                    );
                }
            }
            if hub.catalog_current {
                hub.catalog_through = scan_through;
            }
            hub.publish_clone_changes();
            hub.publish_list();
            if std::mem::take(&mut hub.rescan) {
                hub.refresh();
            }
            let waiting: Vec<_> = hub
                .peers
                .iter()
                .filter(|(_, p)| p.waiting_for_scan)
                .filter_map(|(&peer, p)| Some((peer, p.selected.clone()?)))
                .collect();
            for (peer, id) in waiting {
                hub.open(peer, id, false);
            }
        });
    }

    fn broadcast(&mut self, id: Option<&str>, frame: Utf8Bytes) {
        for peer in self.peers.values_mut() {
            if peer.role == Role::Client && (id.is_none() || peer.selected.as_deref() == id) {
                peer.send(frame.clone());
            }
        }
    }

    fn publish_overview(&mut self, only: Option<PeerId>) {
        let subscribed =
            |id: &PeerId, peer: &Peer| peer.overview_requested && only.is_none_or(|n| n == *id);
        if !self.peers.iter().any(|(id, peer)| subscribed(id, peer)) {
            return;
        }
        let entries = self
            .peers
            .values()
            .filter_map(|p| p.overview.clone())
            .collect();
        let frame = encode(&Server::Overview { entries });
        for (id, peer) in &mut self.peers {
            if subscribed(id, peer) {
                peer.send(frame.clone());
            }
        }
    }

    fn publish_list(&mut self) {
        // The first List restores the client's saved panes. Never send it a
        // catalog from a scan that began before this client connected.
        let through = self.catalog_through;
        let eligible = |id: PeerId, peer: &Peer| {
            id <= through && peer.role == Role::Client && peer.tx.is_some()
        };
        if !self.peers.iter().any(|(&id, peer)| eligible(id, peer)) {
            return;
        }
        let mut sessions: Vec<_> = self
            .peers
            .values()
            .filter_map(|p| p.state.as_ref().map(|s| s.session.clone()))
            .collect();
        sessions.sort_by(|a, b| a.id.cmp(&b.id));
        let mut seen: HashMap<&str, usize> = HashMap::new();
        for s in &self.saved {
            if self.owners.contains_key(&s.id) {
                continue;
            }
            match seen.entry(&s.id) {
                std::collections::hash_map::Entry::Occupied(entry) => {
                    sessions[*entry.get()].manageable = false;
                    sessions[*entry.get()].forkable = false;
                }
                std::collections::hash_map::Entry::Vacant(entry) => {
                    entry.insert(sessions.len());
                    let store = self
                        .manager
                        .as_ref()
                        .filter(|_| self.catalog_current)
                        .and_then(|manager| manager.saved_store(&s.project, &s.path));
                    sessions.push(Summary {
                        id: s.id.clone(),
                        title: s.title.clone(),
                        project: s.project.clone(),
                        live: false,
                        busy: false,
                        managed: false,
                        manageable: matches!(store, Some(SavedStore::Managed(_))),
                        forkable: store == Some(SavedStore::ForkSource),
                    });
                }
            }
        }
        let rollout = self.recovery.rollout_inventory(&self.owners);
        let mut list = Server::List { sessions, rollout };
        let paired = encode(&list);
        let public = if self.peers.iter().any(|(&id, p)| eligible(id, p) && !p.paired_authorized()) {
            let Server::List { rollout, .. } = &mut list else { unreachable!() };
            rollout.clear();
            encode(&list)
        } else {
            paired.clone()
        };
        for (&id, peer) in &mut self.peers {
            if eligible(id, peer) {
                peer.send(if peer.paired_authorized() { paired.clone() } else { public.clone() });
            }
        }
    }

    fn clone_candidate(&self, state: &State) -> Option<(&Session, SavedStore)> {
        if !self.catalog_current
            || state.branch.is_empty()
            || !(active_checkpoint(state)
                || (clone_idle(state)
                    && state
                        .journal_revision
                        .as_deref()
                        .is_some_and(valid_revision)))
        {
            return None;
        }
        let manager = self.manager.as_ref()?;
        let saved = unique_saved(&self.saved, &state.session.id)?;
        if saved.project != state.session.project {
            return None;
        }
        Some((saved, manager.saved_store(&saved.project, &saved.path)?))
    }

    fn publish_clone_changes(&mut self) {
        let changed: Vec<_> = self
            .owners
            .values()
            .filter_map(|&owner| {
                let state = self.peers[&owner].state.as_ref().unwrap();
                let eligible = self.clone_candidate(state).is_some();
                (state.cloneable != eligible).then_some((owner, eligible))
            })
            .collect();
        for (owner, eligible) in changed {
            let state = self.peers.get_mut(&owner).unwrap().state.as_mut().unwrap();
            state.cloneable = eligible;
            let id = state.session.id.clone();
            let frame = state_frame(state);
            self.broadcast(Some(&id), frame);
        }
    }

    fn live_clone(
        &self,
        peer: PeerId,
        id: &str,
        project: &str,
        revision: &str,
    ) -> Option<LiveClone<'_>> {
        let client = self.peers.get(&peer)?;
        let owner = *self.owners.get(id)?;
        let bridge = &self.peers[&owner];
        let state = bridge.state.as_ref()?;
        if client.tx.as_ref().is_none_or(Sender::is_closed)
            || (client.revoked.is_some() && !client.paired_authorized())
            || client.loading_chat
            || client.selected.as_deref() != Some(id)
            || state.session.project != project
            || state.revision != revision
            || self.requests.values().any(|p| {
                p.owner == owner && p.id == id && p.kind.changes_session()
                    // Submission can stay outstanding for the entire turn.
                    && !(p.kind == Kind::Submit && active_checkpoint(state))
            })
        {
            return None;
        }
        let (saved, store) = self.clone_candidate(state)?;
        Some(LiveClone {
            owner,
            epoch: bridge.clone_epoch,
            selection: client.selection,
            path: &saved.path,
            store,
            journal: state.journal_revision.as_deref(),
            branch: &state.branch,
        })
    }

    fn file_scope(&self, id: &str) -> Option<FileScope> {
        let owner = *self.owners.get(id)?;
        Some(FileScope {
            owner,
            epoch: self.peers[&owner].file_epoch,
        })
    }

    fn saved_file_view<'a>(&self, client: &'a Peer, id: &str) -> Option<&'a SavedFiles> {
        let saved = client.saved_files.as_ref().filter(|view| view.id == id)?;
        (saved.origin == self.file_scope(id)
            && client.selected.as_deref() == saved.origin.is_none().then_some(id))
        .then_some(saved)
    }

    fn saved_upload_view<'a>(
        &self,
        client: &'a Peer,
        session: &Session,
    ) -> Option<&'a SavedUploads> {
        client.saved_uploads.as_ref().filter(|view| {
            view.id == session.id
                && view.project == session.project
                && view.journal == session.path
                && view.origin == self.file_scope(&session.id)
                && client.selected.as_deref()
                    == view.origin.is_none().then_some(session.id.as_str())
        })
    }

    fn upload_session(&self, id: &str) -> Option<&Session> {
        if !self.catalog_current {
            return None;
        }
        unique_saved(&self.saved, id)
    }

    fn linked_upload(
        &self,
        peer: &Peer,
        id: &str,
        scope: Option<FileScope>,
        branch: &str,
        target: &str,
        path: files::RelativePath,
    ) -> Option<Arc<download::Upload>> {
        if !peer.paired_authorized() || peer.loading_chat {
            return None;
        }
        let manager = self.manager.as_ref()?;
        let session = self.upload_session(id)?;
        manager.task_identity(&session.project)?;
        manager.saved_store(&session.project, &session.path)?;

        let live = !branch.is_empty();
        let linked = if live {
            peer.selected.as_deref() == Some(id)
                && scope.is_some_and(|scope| {
                    let owner = &self.peers[&scope.owner];
                    owner.state.as_ref().is_some_and(|state| {
                        state.branch == branch
                            && state.session.project == session.project
                            && (owner.file_snapshot_visible
                                && upload_links(&state.messages).any(|uri| uri == target)
                                || peer.file_pages.has_upload(scope, target))
                    })
                })
        } else {
            self.saved_upload_view(peer, session)
                .is_some_and(|view| view.links.iter().any(|uri| uri == target))
        };
        if !linked {
            return None;
        }
        Some(Arc::new(download::Upload {
            id: id.into(),
            owner: scope,
            live,
            project: session.project.clone(),
            journal: session.path.clone(),
            // Both managed and terminal CLI sessions resolve local:// beside the journal.
            root: session.path.with_extension("").join("local"),
            manager: Arc::clone(manager),
            path,
            name: files::upload_name(target)?.into(),
        }))
    }

    fn file_access_current(
        &self,
        peer: &Peer,
        id: &str,
        scope: Option<FileScope>,
        live: bool,
        shared: Option<&Path>,
    ) -> bool {
        if live {
            peer.selected.as_deref() == Some(id)
                && self.file_scope(id) == scope
                && shared.is_none_or(|folder| {
                    scope
                        .and_then(|s| self.peers.get(&s.owner))
                        .and_then(|p| p.state.as_ref())
                        .is_some_and(|s| s.shared_folders.iter().any(|f| Path::new(f) == folder))
                })
        } else {
            self.saved_file_view(peer, id).is_some()
        }
    }

    fn linked_workspace(
        &self,
        peer: &Peer,
        id: &str,
        owner: Option<FileScope>,
        branch: &str,
        target: &str,
    ) -> Result<(download::Scope, download::LinkedFile), &'static str> {
        let (root, path, links) = if let Some(saved) =
            self.saved_file_view(peer, id).filter(|_| branch.is_empty())
        {
            let path = files::target(&saved.root, target).ok_or(FILE_PATH_DENIED)?;
            if !saved.references.contains(&path) {
                return Err(FILE_UNAVAILABLE);
            }
            (saved.root.clone(), path, None)
        } else if !branch.is_empty()
            && let Some(scope) = owner
            && peer.selected.as_deref() == Some(id)
            && let Some(state) = self.peers[&scope.owner]
                .state
                .as_ref()
                .filter(|state| state.branch == branch)
            && let Some(root) = project_root(state.image_root.as_ref())
        {
            let (root, path, shared) = if let Some(path) = files::target(root, target) {
                (root, path, false)
            } else if let Some((folder, path)) = outputs::resolve(&state.shared_folders, target) {
                (folder, path, true)
            } else {
                return Err(FILE_PATH_DENIED);
            };
            let owner = &self.peers[&scope.owner];
            let provider = owner
                .file_stream_visible
                .then_some(&state.provider_rows[..]);
            let stream = state
                .stream
                .as_deref()
                .filter(|_| owner.file_stream_visible);
            let rows = owner.file_snapshot_visible.then_some(&state.messages[..]);
            // Side answers are rendered as Markdown from controls, not messages.
            // Only the current published body grants links, never its title.
            let output = state
                .controls
                .as_ref()
                .filter(|_| owner.file_snapshot_visible)
                .and_then(|controls| controls.output.as_ref());
            let current = files::bounded_texts(
                output
                    .map(|answer| answer.text.as_str())
                    .into_iter()
                    .chain(stream)
                    .chain(provider_texts(provider.unwrap_or_default()))
                    .chain(files::texts(None, rows.unwrap_or_default())),
            )
            .map(str::to_owned)
            .collect();
            let pages = if peer.file_pages.scope == Some(scope) {
                peer.file_pages
                    .pages
                    .iter()
                    .map(|page| Arc::clone(&page.texts))
                    .collect()
            } else {
                VecDeque::new()
            };
            (
                root.to_owned(),
                path,
                Some(FileLinks {
                    current,
                    pages,
                    shared,
                }),
            )
        } else {
            return Err(FILE_UNAVAILABLE);
        };
        let live = links.is_some();
        let shared = links
            .as_ref()
            .is_some_and(|l| l.shared)
            .then(|| root.clone());
        Ok((
            download::Scope::Chat {
                id: id.into(),
                owner,
                live,
                shared,
            },
            download::LinkedFile::Chat { root, path, links },
        ))
    }

    fn file(
        &mut self,
        client: PeerId,
        id: String,
        request: String,
        branch: String,
        target: String,
        download_file: bool,
    ) {
        let reject = |hub: &mut Self, error: &str| {
            hub.peers
                .get_mut(&client)
                .unwrap()
                .send(encode(&file_result(id.clone(), request.clone(), error)));
        };
        if self.download_id_conflicts(client, &request) {
            // An answer using this ID would interfere with the original request.
            return;
        }
        if id.is_empty()
            || id.len() > 512
            || request.is_empty()
            || request.len() > 100
            || target.len() > files::MAX_TARGET_BYTES
        {
            return reject(self, FILE_UNAVAILABLE);
        }
        let permit = if download_file {
            if self.peers[&client].loading_chat {
                return reject(self, FILE_CHANGED);
            }
            let Some(permit) = self.download_permit(client, &request) else {
                return;
            };
            Some(permit)
        } else {
            let peer = &self.peers[&client];
            if self.file_jobs >= MAX_FILE_JOBS
                || peer.file_request.is_some()
                || peer
                    .tx
                    .as_ref()
                    .is_some_and(|tx| tx.max_capacity() - tx.capacity() >= 2)
            {
                return reject(
                    self,
                    "Wait for the current transfers before opening another file.",
                );
            }
            None
        };

        let peer = &self.peers[&client];
        let owner = self.file_scope(&id);
        let (scope, source) = if let Some(path) = files::upload_path(&target) {
            let Some(upload) = self.linked_upload(peer, &id, owner, &branch, &target, path) else {
                return reject(self, FILE_UNAVAILABLE);
            };
            (
                download::Scope::Upload(Arc::clone(&upload)),
                download::LinkedFile::Upload(upload),
            )
        } else {
            match self.linked_workspace(peer, &id, owner, &branch, &target) {
                Ok(file) => file,
                Err(error) => return reject(self, error),
            }
        };
        if let Some(permit) = permit {
            return self.start_download(
                client,
                request,
                scope,
                download::Source::Linked(source),
                permit,
            );
        }
        let selection = peer.selection;
        self.peers.get_mut(&client).unwrap().file_request = Some(request.clone());
        self.file_jobs += 1;
        let weak = self.weak.clone();
        tokio::task::spawn_local(async move {
            let worker_id = id.clone();
            let worker_request = request.clone();
            let result = tokio::task::spawn_blocking(move || {
                let response = match source.preview() {
                    Ok(file) => Server::File {
                        id: worker_id,
                        request: worker_request,
                        name: file.name,
                        mime: file.mime.into(),
                        data: file.data,
                    },
                    Err(files::PreviewError::TooLarge) => {
                        file_result(worker_id, worker_request, files::LARGE_PREVIEW)
                    }
                    Err(files::PreviewError::Unavailable) => {
                        file_result(worker_id, worker_request, FILE_UNAVAILABLE)
                    }
                };
                encode(&response)
            })
            .await;
            let Some(hub) = weak.upgrade() else { return };
            let mut hub = hub.borrow_mut();
            hub.file_jobs -= 1;
            let Some(peer) = hub.peers.get(&client) else {
                return;
            };
            let eligible = peer.selection == selection && scope.authorized(&hub, peer);
            let peer = hub.peers.get_mut(&client).unwrap();
            peer.file_request = None;
            if peer.selection == selection {
                let frame = match result {
                    Ok(frame) if eligible => frame,
                    _ => encode(&file_result(id, request, FILE_CHANGED)),
                };
                peer.send(frame);
            }
        });
    }

    fn open(&mut self, peer: PeerId, id: String, saved_chat: bool) {
        let owner = self.owners.get(&id).copied();
        if saved_chat {
            let live = owner.and_then(|p| self.peers[&p].state.as_ref());
            let client = &self.peers[&peer];
            if client.loading_chat {
                return;
            }
            let mut matches = self.saved.iter().filter(|s| s.id == id);
            if client.selected.as_ref() != Some(&id)
                || !live
                    .zip(matches.next())
                    .is_some_and(|(live, saved)| live.session.project == saved.project)
                || matches.next().is_some()
            {
                self.peers.get_mut(&peer).unwrap().send(encode(&Server::Error {
                    id: Some(id),
                    error: "No matching saved chat. Reopen the session with the latest Arbalest CLI for full history.".into(),
                }));
                return;
            }
        }
        self.fail_download(peer, FILE_CHANGED);
        let client = self.peers.get_mut(&peer).unwrap();
        client.loading_chat = saved_chat;
        client.selected = Some(id.clone());
        client.saved_revision = None;
        client.saved_files = None;
        client.saved_uploads = None;
        client.file_pages = FilePages::default();
        client.image_pages = images::Pages::default();
        client.image_stream = images::Stream::default();
        client.selection += 1;
        client.waiting_for_scan = false;
        let selection = client.selection;
        self.prune_transfers();
        if !saved_chat && let Some(owner) = owner {
            let state = self.peers[&owner].state.as_ref().unwrap();
            // Borrow the existing snapshot; serializing it does not require a
            // second copy of every message in the transcript.
            let frame = state_frame(state);
            self.peers.get_mut(&peer).unwrap().send(frame);
            return;
        }
        let mut matches = self.saved.iter().filter(|s| s.id == id);
        let Some(session) = matches.next().cloned() else {
            let client = self.peers.get_mut(&peer).unwrap();
            if self.scanning {
                client.waiting_for_scan = true;
                return;
            }
            client.send(encode(&Server::Error {
                id: Some(id),
                error: "Session unavailable. Refresh the list.".into(),
            }));
            return;
        };
        let unique = matches.next().is_none();
        let manager = self
            .manager
            .as_ref()
            .filter(|_| self.catalog_current && !saved_chat && unique)
            .cloned();
        let file_root = self
            .trusted_project
            .as_ref()
            .filter(|root| unique && root.as_os_str() == session.project.as_str())
            .cloned();
        let origin = self.file_scope(&id);
        let project = saved_chat.then(|| session.project.clone());
        let album = self.archive.album(&id, Path::new(&session.project));
        let branch = owner.and_then(|p| self.peers[&p].state.as_ref().map(|s| s.branch.clone()));
        let weak = self.weak.clone();
        tokio::task::spawn_local(async move {
            let loaded = tokio::task::spawn_blocking(move || {
                let revision = || {
                    manager
                        .as_ref()
                        .and_then(|m| m.revision(&session.project, &session.id, &session.path))
                };
                let before = revision();
                let mut conversation = if saved_chat {
                    sessions::load_chat(&session)?
                } else if let Some(root) = &file_root {
                    sessions::load_with_project_root(&session, root)?
                } else {
                    sessions::load(&session)?
                };
                mask_saved_tokens(&mut conversation.messages, &mut conversation.todos);
                images::Reads::project(
                    Path::new(&session.project),
                    &mut conversation.messages,
                    None,
                    &mut conversation.images,
                    album.clone(),
                    &[],
                );
                if let Some(album) = album {
                    for (ticket, file) in &album.originals {
                        if conversation
                            .images
                            .get(ticket)
                            .is_some_and(|v| v.as_ref() == ticket)
                        {
                            conversation.snapshots.insert(ticket.clone(), file.clone());
                        }
                    }
                }
                let file_root =
                    file_root.filter(|_| saved_chat || conversation.project_root.is_some());
                let observed = before.filter(|v| revision().as_ref() == Some(v));
                let store = observed.as_ref().map(|(store, _)| *store);
                let sleeping = matches!(store, Some(SavedStore::Managed(_)))
                    && manager.as_ref().is_some_and(|m| {
                        m.sleeping(&session.project, &session.id).unwrap_or(false)
                    });
                let journal = session.path;
                let session = Summary {
                    id: session.id,
                    title: session.title,
                    project: session.project,
                    live: false,
                    busy: false,
                    managed: false,
                    manageable: matches!(store, Some(SavedStore::Managed(_))),
                    forkable: store == Some(SavedStore::ForkSource),
                };
                let observed = observed.map(|(store, revision)| SavedRevision {
                    project: session.project.clone(),
                    store,
                    revision,
                });
                let mut state = State {
                    revision: observed
                        .as_ref()
                        .map(|s| s.revision.clone())
                        .unwrap_or_default(),
                    cloneable: false,
                    installation: false,
                    rollout_capable: false,
                    journal_revision: None,
                    clone_checkpoint: false,
                    sleep_capable: false,
                    starting: false,
                    sleeping: false,
                    controls: None,
                    policy: None,
                    session,
                    messages: conversation.messages,
                    saved_replies: conversation.saved_replies,
                    saved_albums: conversation.saved_albums,
                    shared_folders: vec![],
                    images: conversation.images.into(),
                    image_root: None,
                    edit_history: false,
                    turns: false,
                    receipts: None,
                    dialog: None,
                    history: None,
                    branch: String::new(),
                    todos: conversation.todos,
                    commands: Vec::new(),
                    decision: None,
                    context: None,
                    compacted_at: None,
                    compaction_notice: None,
                    provider_rows: Vec::new(),
                    reasoning: Vec::new(),
                    command_preview: None,
                    notice: saved_chat.then(|| {
                        "Saved messages and replies. Live updates are paused in this pane.".into()
                    }),
                    stream: None,
                };
                state.sleeping = sleeping;
                let frame = saved_state_frame(&mut state, &mut conversation.layout);
                let uploads = if unique && frame.starts_with(r#"{"type":"state""#) {
                    let links: Vec<_> = upload_links(&state.messages).map(str::to_owned).collect();
                    (!links.is_empty()).then(|| SavedUploads {
                        id: state.session.id.clone(),
                        project: state.session.project.clone(),
                        journal,
                        origin,
                        links,
                    })
                } else {
                    None
                };
                let file_view = file_root
                    .filter(|_| frame.starts_with(r#"{"type":"state""#))
                    .map(|root| {
                        let references =
                            files::saved_references(&root, &state.messages, &conversation.layout);
                        SavedFiles {
                            id: state.session.id,
                            root,
                            origin,
                            references,
                            images: images::Offers::from_images(&state.images),
                        }
                    });
                let mut snapshots = conversation.snapshots;
                if frame.starts_with(r#"{"type":"state""#) {
                    snapshots.retain(|ticket, _| state.images.contains_key(ticket));
                } else {
                    snapshots.clear();
                }
                Ok::<_, std::io::Error>((frame, observed, file_view, uploads, snapshots))
            })
            .await;
            let Some(hub) = weak.upgrade() else {
                return;
            };
            let mut hub = hub.borrow_mut();
            let current = hub.owners.get(&id).copied();
            if !saved_chat && current.is_some() {
                return;
            }
            let stale = saved_chat
                && (owner != current
                    || hub.file_scope(&id) != origin
                    || !current
                        .and_then(|p| hub.peers[&p].state.as_ref())
                        .is_some_and(|s| {
                            Some(&s.branch) == branch.as_ref()
                                && Some(&s.session.project) == project.as_ref()
                        }));
            if let Some(client) = hub.peers.get_mut(&peer)
                && client.selection == selection
            {
                client.loading_chat = false;
                match loaded {
                    Ok(Ok((frame, revision, file_view, uploads, snapshots))) if !stale => {
                        // Detach only this reader. Broadcasts and writes require
                        // a live selection, restored by a normal Open.
                        if saved_chat {
                            client.selected = None;
                        }
                        client.saved_revision = revision;
                        client.saved_files = file_view;
                        client.saved_uploads = uploads;
                        client.image_stream.saved = snapshots;
                        client.send(frame);
                    }
                    _ => client.send(encode(&Server::Error {
                        id: Some(id),
                        error: "Could not read this saved session. Refresh the list.".into(),
                    })),
                }
            }
        });
    }

    // Keep at most one resume request per socket. Only automatic restores
    // queue behind an unrelated manual change.
    fn restore(
        &mut self,
        peer: PeerId,
        id: String,
        revision: String,
        request: String,
        project: Option<&str>,
    ) {
        let client = &self.peers[&peer];
        let restore = Restore {
            peer,
            selection: client.selection,
            id,
            revision,
            request,
            automatic: project.is_none(),
        };
        if client.selected.as_ref() != Some(&restore.id)
            || restore.request.is_empty()
            || restore.request.len() > 100
            || self.restores.iter().any(|r| r.peer == peer)
        {
            return self.restore_result(restore, Some(RESTORE_REOPEN), false);
        }
        if self.owners.contains_key(&restore.id) && restore.automatic {
            return self.restore_result(restore, None, true);
        }
        if self.sleep_in_flight(&restore.id) {
            let error = (!restore.automatic)
                .then_some("Wait for idle suspension to finish before resuming.");
            return self.restore_result(restore, error, false);
        }
        let approved = if let Some(project) = project {
            let Some(manager) = &self.manager else {
                return self.restore_result(
                    restore,
                    Some("This hub does not manage saved sessions."),
                    false,
                );
            };
            let Some(approved) = manager.approved_project(project) else {
                return self.restore_result(
                    restore,
                    Some("The host has not approved this project."),
                    false,
                );
            };
            if self.managing
                && self.explicit_resume.as_deref() != Some(&restore.id)
                && !self.waiting_for_owner(&restore.id)
            {
                return self.restore_result(
                    restore,
                    Some("Another session change is in progress."),
                    false,
                );
            }
            Some(approved)
        } else {
            None
        };
        if !client.saved_revision.as_ref().is_some_and(|s| {
            matches!(s.store, SavedStore::Managed(_))
                && s.revision == restore.revision
                && approved.is_none_or(|project| s.project == project)
        }) {
            return self.restore_result(restore, Some(RESTORE_REOPEN), false);
        }
        if let Some(attempt) = self.attaching.get(&restore.id) {
            if attempt.timeout.is_some() && attempt.revision != restore.revision {
                return self.restore_result(restore, Some(RESTORE_REOPEN), false);
            }
            if restore.automatic && attempt.timeout.is_none() {
                return self.restore_result(restore, Some(RESUME_NO_OWNER), false);
            }
        }
        self.restores.push_back(restore);
        self.start_restore();
    }

    fn restore_result(&mut self, restore: Restore, error: Option<&str>, active: bool) {
        if let Some(client) = self.peers.get_mut(&restore.peer) {
            client.send(encode(&Server::Managed {
                request: restore.request,
                session: active.then_some(restore.id),
                error: error.map(str::to_owned),
            }));
        }
    }

    fn waiting_for_owner(&self, id: &str) -> bool {
        self.attaching
            .get(id)
            .is_some_and(|attempt| attempt.timeout.is_some())
    }

    // Only an explicit Resume can start another launch after the wait expires.
    // Keep the earlier reservation if that retry fails.
    fn start_restore(&mut self) {
        while !self.managing
            && let Some(index) = self
                .restores
                .iter()
                .position(|r| !self.waiting_for_owner(&r.id)
                    && !(r.automatic && self.recovery.pending(&r.id)))
        {
            let r = self.restores.remove(index).unwrap();
            let Some(client) = self.peers.get(&r.peer).filter(|c| c.tx.is_some()) else {
                continue;
            };
            if client.selection != r.selection || client.selected.as_ref() != Some(&r.id) {
                self.restore_result(r, Some("The selected session changed."), false);
                continue;
            }
            if self.owners.contains_key(&r.id) {
                let active = r.automatic;
                self.restore_result(r, (!active).then_some(RESTORE_REOPEN), active);
                continue;
            }
            let Some(manager) = self.manager.clone() else {
                self.restore_result(r, Some("This hub does not manage saved sessions."), false);
                continue;
            };
            let Some(saved) = client.saved_revision.as_ref().filter(|saved| {
                self.catalog_current
                    && saved.revision == r.revision
                    && unique_saved(&self.saved, &r.id).is_some_and(|session| {
                        session.project == saved.project
                            && manager.saved_store(&session.project, &session.path)
                                == Some(saved.store)
                    })
            }) else {
                self.restore_result(r, Some(RESTORE_REOPEN), false);
                continue;
            };
            if self.sleep_in_flight(&r.id) {
                let error =
                    (!r.automatic).then_some("Wait for idle suspension to finish before resuming.");
                self.restore_result(r, error, false);
                continue;
            }
            // A tab can join a scheduled restore, but it cannot create running
            // intent, override a crash limit, or retry a failed background job.
            if r.automatic && self.recovery.enabled() {
                self.restore_result(r, None, false);
                continue;
            }

            let (id, project, store, revision, automatic) = (
                r.id.clone(),
                saved.project.clone(),
                saved.store,
                saved.revision.clone(),
                r.automatic,
            );
            self.managing = true;
            self.explicit_resume = (!automatic).then(|| id.clone());
            self.restores.push_front(r);
            let weak = self.weak.clone();
            tokio::task::spawn_local(async move {
                let result = {
                    let (id, project, revision) = (id.clone(), project.clone(), revision.clone());
                    flatten_management(
                        tokio::task::spawn_blocking(move || {
                            manager.resume(&project, store, &id, &revision, automatic)
                        })
                        .await,
                    )
                };
                if let Some(hub) = weak.upgrade() {
                    hub.borrow_mut()
                        .resume_finished(id, project, revision, automatic, result);
                }
            });
        }
    }

    fn finish_restores(&mut self, id: &str, revision: &str, error: Option<&str>, active: bool) {
        for _ in 0..self.restores.len() {
            let r = self.restores.pop_front().unwrap();
            if r.id == id {
                if self.peers[&r.peer].selection != r.selection {
                    self.restore_result(r, Some("The selected session changed."), false);
                } else if r.revision != revision {
                    self.restore_result(r, Some(RESTORE_REOPEN), false);
                } else {
                    let error = error.filter(|_| !active || !r.automatic);
                    self.restore_result(r, error, active && error.is_none());
                }
            } else {
                self.restores.push_back(r);
            }
        }
    }

    fn resume_finished(
        &mut self,
        id: String,
        project: String,
        revision: String,
        automatic: bool,
        result: Result<ResumeOutcome, String>,
    ) {
        self.managing = false;
        self.explicit_resume = None;
        let active = self.owners.get(&id).is_some_and(|owner| {
            self.peers[owner].state.as_ref().unwrap().session.project == project
        });
        match result {
            Ok(ResumeOutcome::Launched { stop_error }) => {
                if !automatic && stop_error.is_none() {
                    self.recovery.reset_attempts(&id);
                }
                if active || stop_error.is_some() {
                    self.finish_restores(&id, &revision, stop_error, active);
                }
                if !active {
                    self.wait_for_owner(id, project, revision, RESUME_ATTACH_TIMEOUT);
                } else if let Some(attempt) = self.attaching.remove(&id)
                    && let Some(timeout) = attempt.timeout
                {
                    timeout.abort();
                }
            }
            Ok(ResumeOutcome::Stopped | ResumeOutcome::Sleeping) => {
                self.finish_restores(&id, &revision, None, active);
            }
            Err(error) => self.finish_restores(&id, &revision, Some(&error), active),
        }
        self.refresh();
        self.start_restore();
    }

    fn wait_for_owner(
        &mut self,
        id: String,
        project: String,
        revision: String,
        duration: Duration,
    ) {
        let weak = self.weak.clone();
        let attach_id = id.clone();
        let timeout = tokio::task::spawn_local(async move {
            tokio::time::sleep(duration).await;
            if let Some(hub) = weak.upgrade() {
                let mut hub = hub.borrow_mut();
                let attempt = hub.attaching.get_mut(&attach_id).unwrap();
                attempt.timeout = None;
                let revision = attempt.revision.clone();
                hub.finish_restores(&attach_id, &revision, Some(RESUME_NO_OWNER), false);
                if hub.recovery.tracked(&attach_id) && !hub.owners.contains_key(&attach_id) {
                    // Launch was accepted, but the writer is unconfirmed. Never
                    // start another one just because the report timed out.
                    hub.recovery.hold_rollout(&attach_id);
                    hub.publish_list();
                }
            }
        });
        self.attaching.insert(
            id,
            Attaching {
                project,
                revision,
                timeout: Some(timeout.abort_handle()),
            },
        );
    }

    fn manage(
        &mut self,
        peer: PeerId,
        op: Lifecycle,
        project: String,
        id: String,
        revision: String,
        request: String,
    ) {
        let reject = |hub: &mut Self, error: &str| {
            hub.peers
                .get_mut(&peer)
                .unwrap()
                .send(encode(&Server::Managed {
                    request: request.clone(),
                    session: None,
                    error: Some(error.into()),
                }));
        };
        let Some(manager) = self.manager.clone() else {
            return reject(self, "This hub does not manage saved sessions.");
        };
        let Some(approved) = manager.approved_project(&project) else {
            return reject(self, "The host has not approved this project.");
        };
        if self.managing {
            return reject(self, "Another session change is in progress.");
        }
        if request.is_empty() || request.len() > 100 {
            return reject(self, "Invalid session change request.");
        }
        if op == Lifecycle::Clone {
            if project.is_empty() {
                return reject(self, CLONE_UNAVAILABLE);
            }
            let Some(source) = self.live_clone(peer, &id, approved, &revision) else {
                return reject(self, CLONE_UNAVAILABLE);
            };
            let guard = (source.owner, source.epoch, source.selection, source.store);
            let scope = self.file_scope(&id);
            let path = source.path.to_owned();
            let stamp = source.journal.map(str::to_owned);
            let probe = if stamp.is_none() {
                let key = Uuid::new_v4().to_string();
                let frame = BridgeMessage::Checkpoint {
                    id: &id,
                    request: &key,
                    revision: &revision,
                    branch: source.branch,
                }
                .encode();
                let (reply, rx) = oneshot::channel();
                self.checkpoint = Some(Checkpoint {
                    owner: guard.0,
                    client: peer,
                    id: id.clone(),
                    request: key,
                    reply,
                });
                self.peers.get_mut(&guard.0).unwrap().send(frame);
                Some(rx)
            } else {
                None
            };
            self.managing = true;
            let root = self.root.clone();
            let additional = self.additional.clone();
            let weak = self.weak.clone();
            tokio::task::spawn_local(async move {
                let active = probe.is_some();
                let stamp = if let Some(rx) = probe {
                    let result = tokio::time::timeout(Duration::from_secs(15), rx).await;
                    let Some(hub) = weak.upgrade() else { return };
                    let mut hub = hub.borrow_mut();
                    hub.checkpoint = None;
                    let Some(stamp) = result
                        .ok()
                        .and_then(Result::ok)
                        .flatten()
                        .filter(|v| valid_revision(v) || Snapshot::parse(v).is_some())
                    else {
                        return hub.managed(peer, request, Err(CLONE_CHANGED.into()));
                    };
                    stamp
                } else {
                    stamp.expect("idle clone has a journal revision")
                };
                let snapshot = Snapshot::parse(&stamp);
                let check = {
                    let manager = manager.clone();
                    let (id, project) = (id.clone(), project.clone());
                    tokio::task::spawn_blocking(move || {
                        let saved = read_catalog(&root, additional.as_deref()).ok()?;
                        let saved = unique_saved(&saved, &id)?;
                        if saved.path != path || saved.project != project {
                            return None;
                        }
                        let (store, observed) =
                            manager.checked_revision(&project, &id, &path, snapshot)?;
                        (store == guard.3 && (snapshot.is_some() || observed == stamp))
                            .then_some((path, stamp))
                    })
                    .await
                };
                let Some(hub) = weak.upgrade() else { return };
                let Ok(Some((path, stamp))) = check else {
                    return hub
                        .borrow_mut()
                        .managed(peer, request, Err(CLONE_CHANGED.into()));
                };
                let current = {
                    let hub = hub.borrow();
                    if snapshot.is_some() {
                        // The prefix is immutable. Completion and new tool results
                        // do not change the source branch or the reader selection.
                        hub.file_scope(&id) == scope
                            && hub.peers.get(&peer).is_some_and(|client| {
                                client.selection == guard.2
                                    && client.selected.as_deref() == Some(&id)
                                    && !client.loading_chat
                                    && client.tx.as_ref().is_some_and(|tx| !tx.is_closed())
                                    && (client.revoked.is_none() || client.paired_authorized())
                            })
                            && hub.catalog_current
                            && unique_saved(&hub.saved, &id)
                                .is_some_and(|s| s.path == path && s.project == project)
                    } else {
                        hub.live_clone(peer, &id, &project, &revision)
                            .is_some_and(|s| {
                                (s.owner, s.epoch, s.selection, s.store) == guard
                                    && s.path == path
                                    && s.journal == (!active).then_some(stamp.as_str())
                            })
                    }
                };
                if !current {
                    return hub
                        .borrow_mut()
                        .managed(peer, request, Err(CLONE_CHANGED.into()));
                }
                drop(hub);
                // OMP revalidates the same stamp while copying. It never
                // acquires the source owner or opens the source for writing.
                let result = tokio::task::spawn_blocking(move || {
                    manager.execute(&project, Some(guard.3), op.name(), &id, &stamp)
                })
                .await;
                if let Some(hub) = weak.upgrade() {
                    hub.borrow_mut()
                        .managed(peer, request, flatten_management(result));
                }
            });
            return;
        }
        if self.waiting_for_owner(&id) {
            return reject(self, "Wait for the resumed terminal to connect.");
        }
        let client = self.peers.get_mut(&peer).unwrap();
        let store = if op == Lifecycle::New {
            if !id.is_empty() || !revision.is_empty() {
                return reject(self, "A new session cannot name an existing session.");
            }
            None
        } else {
            let Some(saved) = client
                .saved_revision
                .as_ref()
                .filter(|saved| saved.project == approved && saved.revision == revision)
            else {
                return reject(self, "Reopen the saved session before changing it.");
            };
            let mut matches = self.saved.iter().filter(|s| s.id == id);
            if !self.catalog_current
                || client.selected.as_ref() != Some(&id)
                || self.owners.contains_key(&id)
                || !matches.next().is_some_and(|s| {
                    s.project == approved
                        && manager.saved_store(&s.project, &s.path) == Some(saved.store)
                })
                || matches.next().is_some()
            {
                return reject(self, "Reopen the saved session before changing it.");
            }
            let store = saved.store;
            if store == SavedStore::ForkSource && op != Lifecycle::Fork {
                return reject(self, "This saved session can only be continued as a copy.");
            }
            client.saved_revision = None;
            Some(store)
        };
        self.managing = true;
        let project = if project.is_empty() {
            approved.to_owned()
        } else {
            project
        };
        let weak = self.weak.clone();
        tokio::task::spawn_local(async move {
            let removed = matches!(op, Lifecycle::Archive | Lifecycle::Delete).then(|| id.clone());
            let result = flatten_management(tokio::task::spawn_blocking(move || {
                manager.execute(&project, store, op.name(), &id, &revision)
            }).await);
            let Some(hub) = weak.upgrade() else { return };
            let mut hub = hub.borrow_mut();
            if result.is_ok() && let Some(id) = removed {
                hub.recovery.forget(&id);
            }
            hub.managed(peer, request, result);
        });
    }

    fn managed(&mut self, peer: PeerId, request: String, result: Result<String, String>) {
        self.managing = false;
        let (session, error) = match result {
            Ok(id) => ((!id.is_empty()).then_some(id), None),
            Err(error) => (None, Some(error)),
        };
        if let Some(client) = self.peers.get_mut(&peer) {
            client.send(encode(&Server::Managed {
                request,
                session,
                error,
            }));
        }
        self.refresh();
        self.start_restore();
    }

    // None means the terminal no longer owns the session and workspace that
    // received the launch request, even if it has since switched back.
    fn launch_decision_open(&self, pending: &Pending, epoch: u64, project: &str) -> Option<bool> {
        let Kind::Decision(decision) = &pending.kind else {
            unreachable!();
        };
        if self.owners.get(&pending.id) != Some(&pending.owner) {
            return None;
        }
        let owner = self.peers.get(&pending.owner)?;
        if !owner.installation
            || owner.installation_epoch.load(Ordering::Relaxed) != epoch
            || !owner.tx.as_ref().is_some_and(|tx| !tx.is_closed())
        {
            return None;
        }
        let state = owner.state.as_ref()?;
        (state.session.id == pending.id && state.session.project == project)
            .then(|| state.decision.as_ref().is_some_and(|d| d.id == *decision))
    }

    fn confirm_launch(&mut self, key: String, error: Option<String>, retryable: bool) {
        let Some(Approval::Waiting {
            epoch,
            project,
            prompt,
            mut settings,
        }) = self.requests.get_mut(&key).unwrap().approval.take()
        else {
            unreachable!();
        };
        let pending = &self.requests[&key];
        let open = self.launch_decision_open(pending, epoch, &project);
        if let Some(error) = error {
            // The bridge can explicitly say that it did not claim approval.
            // A still-visible proposal alone does not prove that the launch failed
            // before the claim: the bridge may not have sent the next state yet.
            if retryable && open == Some(true) {
                let pending = self.requests.remove(&key).unwrap();
                self.sync_idle_clock(pending.owner, false);
                if let Some(client) = self.peers.get_mut(&pending.client)
                    && client.paired_authorized()
                {
                    client.send(encode(&Server::Result {
                        id: pending.id,
                        request: pending.request,
                        error: Some(error),
                    }));
                }
            } else {
                self.launch_finished(&key, None, Some(error));
            }
            return;
        }
        let client = self
            .peers
            .get(&pending.client)
            .filter(|client| client.paired_authorized());
        // A successful bridge receipt must follow retirement of this proposal.
        let error = if open != Some(false) {
            Some("The terminal changed before confirming the launch.")
        } else if self.managing {
            Some("Another session change is in progress.")
        } else if client.is_none() {
            Some("The approving connection is no longer authorized to start this session.")
        } else {
            None
        };
        if let Some(error) = error {
            self.launch_finished(&key, None, Some(error.into()));
            return;
        }
        let client = client.unwrap();
        let owner = &self.peers[&pending.owner];
        let client_socket = client.tx.as_ref().unwrap().downgrade();
        let revoked = client.revoked.as_ref().unwrap().clone();
        let owner_socket = owner.tx.as_ref().unwrap().downgrade();
        let owner_epoch = owner.installation_epoch.clone();
        let authorized = move || {
            [&client_socket, &owner_socket]
                .iter()
                .all(|socket| socket.upgrade().is_some_and(|tx| !tx.is_closed()))
                && matches!(revoked.has_changed(), Ok(false))
                && owner_epoch.load(Ordering::Relaxed) == epoch
        };
        let id = pending.id.clone();
        self.requests.get_mut(&key).unwrap().approval = Some(Approval::Starting);
        self.managing = true;
        let mut manager = self.manager.as_ref().unwrap().clone();
        let weak = self.weak.clone();
        tokio::task::spawn_local(async move {
            let start = async {
                let mut cwd = project;
                if let Some(path) = settings.as_mut().and_then(|settings| settings.path.take()) {
                    let prepare = manager.clone();
                    let allowed = authorized.clone();
                    let (base, staged) = flatten_management(
                        tokio::task::spawn_blocking(move || {
                            let staged = prepare.stage_folder(&cwd, &path, allowed)?;
                            Ok((cwd, staged))
                        })
                        .await,
                    )?;
                    let hub = weak.upgrade().ok_or("The hub disconnected before startup.")?;
                    let mut hub = hub.borrow_mut();
                    let pending = &hub.requests[&key];
                    if hub.launch_decision_open(pending, epoch, &base) != Some(false) {
                        return Err("The terminal changed before startup.".into());
                    }
                    if !hub.peers.get(&pending.client).is_some_and(Peer::paired_authorized) {
                        return Err("The approving connection is no longer authorized to start this session.".into());
                    }
                    // Only the rename remains. Commit and publish without yielding
                    // so a terminal change cannot split the registry from hub state.
                    let (updated, folder) = staged.commit(&authorized)?;
                    if let Some(updated) = updated {
                        hub.publish_workspaces(updated);
                    }
                    manager = hub.manager.as_ref().unwrap().clone();
                    cwd = folder;
                }
                Ok::<_, String>(
                    tokio::spawn(async move {
                        if !authorized() {
                            return StartOutcome::Refused(
                                "The approving device or terminal disconnected before startup.",
                            );
                        }
                        manager.start(&cwd, &id, &prompt, settings.as_ref()).await
                    })
                    .await
                    .unwrap_or(StartOutcome::Unknown),
                )
            }
            .await;
            let (session, error) = match start {
                Ok(StartOutcome::Started(id)) => (Some(id), None),
                Ok(StartOutcome::Refused(reason)) => (None, Some(reason.into())),
                Ok(StartOutcome::Unknown) => (None, None),
                Err(error) => (None, Some(error)),
            };
            if let Some(hub) = weak.upgrade() {
                let mut hub = hub.borrow_mut();
                hub.managing = false;
                hub.launch_finished(&key, session, error);
                hub.refresh();
                hub.start_restore();
            }
        });
    }

    fn launch_finished(&mut self, key: &str, session: Option<String>, error: Option<String>) {
        let pending = self.requests.remove(key).unwrap();
        self.sync_idle_clock(pending.owner, false);
        if let Some(owner) = self.peers.get_mut(&pending.owner) {
            owner.send(
                BridgeMessage::Launched {
                    id: &pending.id,
                    request: key,
                    session: session.as_deref(),
                    error: error.as_deref(),
                }
                .encode(),
            );
        }
        if let Some(client) = self.peers.get_mut(&pending.client)
            && client.paired_authorized()
        {
            client.send(encode(&Server::Launched {
                id: pending.id,
                request: pending.request,
                session,
                error,
            }));
        }
    }

    fn extension_diagnostics(&self, peer: PeerId, project: Option<&str>) -> Option<SettingEntry> {
        let client = self.peers.get(&peer)?;
        if !client.paired_authorized() {
            return None;
        }
        let owner = self.owners.get(client.selected.as_ref()?)?;
        let state = self.peers.get(owner)?.state.as_ref()?;
        if project.is_some_and(|p| p != state.session.project) {
            return None;
        }
        let failures = &state.controls.as_ref()?.load_failures;
        if failures.is_empty() {
            return None;
        }
        Some(SettingEntry {
            id: "extension-inventory:startup".into(),
            group: "Extensions".into(),
            label: "Failed to load when the selected session started".into(),
            description: failures
                .iter()
                .take(32)
                .map(|name| name.chars().take(128).collect::<String>())
                .collect::<Vec<_>>()
                .join(", "),
            kind: "readonly".into(),
            source: "runtime".into(),
            options: vec![],
            value: None,
            saved: None,
            inherited: None,
            reason: None,
        })
    }

    fn settings(
        &mut self,
        peer: PeerId,
        request: String,
        project: Option<String>,
        edit: Option<SettingEdit>,
    ) {
        let client = self.peers.get_mut(&peer).unwrap();
        let reject = |client: &mut Peer, request: String, error: SettingsError| {
            client.send(settings_result(request, Err(error)));
        };
        if request.is_empty() || request.len() > 256 {
            return reject(client, request, SettingsError::Invalid);
        }
        if !client.paired_authorized() {
            return reject(client, request, SettingsError::Unsupported);
        }
        let Some(manager) = self.manager.clone() else {
            return reject(client, request, SettingsError::Unsupported);
        };
        // Do not queue operations that could outlive the client's authorization.
        if client.settings_pending {
            return reject(client, request, SettingsError::Busy);
        }
        let Ok(slot) = self.settings_slots.clone().try_acquire_owned() else {
            return reject(client, request, SettingsError::Busy);
        };
        let input = match settings::input(project.is_some(), edit.as_ref()) {
            Ok(input) => input,
            Err(error) => return reject(client, request, error),
        };
        let editing = edit.is_some();
        client.settings_pending = true;
        let weak = self.weak.clone();
        tokio::task::spawn_local(async move {
            // Borrow the peer's watch receiver rather than retaining a clone:
            // revocation waits for sockets to leave, not for committed edits.
            let authorized = || {
                weak.upgrade().is_some_and(|hub| {
                    hub.borrow()
                        .peers
                        .get(&peer)
                        .is_some_and(Peer::paired_authorized)
                })
            };
            let mut result = manager
                .settings(project.clone(), input, editing, authorized, slot)
                .await;
            let Some(hub) = weak.upgrade() else { return };
            let mut hub = hub.borrow_mut();
            if let Ok(snapshot) = &mut result
                && let Some(row) = hub.extension_diagnostics(peer, project.as_deref())
            {
                snapshot.entries.insert(0, row);
            }
            if let Some(client) = hub.peers.get_mut(&peer) {
                client.settings_pending = false;
                if client.paired_authorized() {
                    client.send(settings_result(request, result));
                }
            }
        });
    }

    fn update_question(&mut self, peer: PeerId, previous: Option<&State>) {
        let owner = self.peers.get_mut(&peer).unwrap();
        let state = owner.state.as_mut().unwrap();
        let Some(job) = question_job(state) else {
            owner.question_job = None;
            return;
        };
        if owner.question_job.as_deref() == Some(&job)
            && let Some(previous) = previous.and_then(|s| s.decision.as_ref())
        {
            let media = &mut state.decision.as_mut().unwrap().media;
            for (index, _) in job.paths {
                // Captions belong to this frame. Only the file result is cached.
                let DecisionMedia::Image { label, source } = &mut media[index] else {
                    unreachable!()
                };
                match &previous.media[index] {
                    DecisionMedia::Image { source: cached, .. } => *source = cached.clone(),
                    DecisionMedia::Unavailable { .. } => {
                        media[index] = DecisionMedia::Unavailable {
                            label: std::mem::take(label),
                            source: Default::default(),
                        };
                    }
                    DecisionMedia::Mermaid { .. } => unreachable!(),
                }
            }
            return;
        }
        let job = Arc::new(job);
        owner.question_job = Some(job.clone());
        let weak = self.weak.clone();
        tokio::task::spawn_local(async move {
            let read = job.clone();
            let images = tokio::task::spawn_blocking(move || {
                let sources: Vec<_> = read.paths.iter().map(|(_, path)| path.clone()).collect();
                sessions::project_image_sources(&read.root, &sources, read.budget)
                    .into_iter()
                    .map(|(path, data)| (path, Arc::new(data.to_string())))
                    .collect::<HashMap<_, _>>()
            })
            .await
            .unwrap_or_default();
            let Some(hub) = weak.upgrade() else { return };
            let mut hub = hub.borrow_mut();
            let Some(owner) = hub.peers.get_mut(&peer) else {
                return;
            };
            if !owner
                .question_job
                .as_ref()
                .is_some_and(|j| Arc::ptr_eq(j, &job))
            {
                return;
            }
            let state = owner.state.as_mut().unwrap();
            let media = &mut state.decision.as_mut().unwrap().media;
            let mut remaining = job.budget;
            for (index, path) in &job.paths {
                let item = &mut media[*index];
                let DecisionMedia::Image { label, source } = item else {
                    continue;
                };
                if let Some(url) = images.get(path).filter(|url| url.len() <= remaining) {
                    remaining -= url.len();
                    *source = url.clone();
                } else {
                    *item = DecisionMedia::Unavailable {
                        label: std::mem::take(label),
                        source: Default::default(),
                    };
                }
            }
            let frame = state_frame(state);
            hub.broadcast(Some(&job.session), frame);
        });
    }

    fn update_images(&mut self, peer: PeerId, previous: Option<&State>) {
        let owner = self.peers.get_mut(&peer).unwrap();
        let state = owner.state.as_mut().unwrap();
        let job = image_job(state);
        if owner.image_job.as_deref() == job.as_ref() {
            if let (Some(previous), Some(job)) = (previous, &job) {
                // Only carry forward the workspace results. A new snapshot
                // supplies its own read attachments, even at the same size.
                if state.images.is_empty()
                    && previous.shared_folders.is_empty()
                    && !previous
                        .images
                        .keys()
                        .any(|k| sessions::attachment_hash(k).is_some())
                {
                    state.images = previous.images.clone();
                } else {
                    let assets = Arc::make_mut(&mut state.images);
                    for src in &job.sources {
                        if let Some(data) = previous.images.get(src) {
                            assets.insert(src.clone(), data.clone());
                        }
                    }
                }
            }
            return;
        }
        // The asset table is authoritative even in the first frame, before
        // the disk worker returns. Keep continuously published illustrations
        // and their tickets; a new link must not withdraw an entire album.
        let old_job = std::mem::replace(&mut owner.image_job, job.map(Arc::new));
        let old_images = previous.is_none().then(|| {
            let mut kept = sessions::MarkdownImages::new();
            for (src, data) in state.images.iter() {
                if sessions::attachment_hash(src).is_some() || sessions::output_image_source(src) {
                    kept.insert(src.clone(), data.clone());
                }
            }
            std::mem::replace(&mut state.images, Arc::new(kept))
        });
        let Some(job) = owner.image_job.clone() else {
            return;
        };
        let prior = old_job
            .filter(|old| {
                old.session == job.session && old.branch == job.branch && old.root == job.root
            })
            .and_then(|_| previous.map(|s| &s.images).or(old_images.as_ref()));
        let mut budget = job.budget;
        let mut pending = Vec::new();
        for src in &job.sources {
            if let Some(data) = prior.and_then(|images| images.get(src)) {
                let cost = if sessions::image_offer(data) {
                    0
                } else {
                    src.len() + data.len()
                };
                if let Some(left) = budget.checked_sub(cost) {
                    budget = left;
                    Arc::make_mut(&mut state.images).insert(src.clone(), data.clone());
                    continue;
                }
            }
            pending.push(src.clone());
        }
        if pending.is_empty() {
            return;
        }
        let weak = self.weak.clone();
        tokio::task::spawn_local(async move {
            let Ok((job, images)) = tokio::task::spawn_blocking(move || {
                let images = sessions::project_image_page(&job.root, &pending, budget);
                (job, images)
            })
            .await
            else {
                return;
            };
            if images.is_empty() {
                return;
            }
            let Some(hub) = weak.upgrade() else { return };
            let mut hub = hub.borrow_mut();
            let Some(owner) = hub.peers.get_mut(&peer) else {
                return;
            };
            if !owner
                .image_job
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, &job))
            {
                return;
            }
            let state = owner.state.as_mut().unwrap();
            Arc::make_mut(&mut state.images).extend(images);
            let frame = state_frame(state);
            hub.broadcast(Some(&job.session), frame);
        });
    }

    pub fn receive(&mut self, peer: PeerId, text: &str) -> bool {
        if self.peers[&peer].tx.is_none() {
            return false;
        }
        match self.peers[&peer].role {
            Role::Alerts => return false,
            Role::Client => match serde_json::from_str(text) {
                Ok(action)
                    if download::request_id(&action)
                        .is_some_and(|request| self.download_id_in_use(peer, request)) => {}
                Ok(Client::DismissMany { alerts }) => {
                    if let Some(feed) = &self.alerts {
                        feed.dismiss_many(&alerts);
                    }
                }
                Ok(Client::Dismiss { alert }) => {
                    if let Some(feed) = &self.alerts {
                        feed.dismiss(&alert);
                    }
                }
                Ok(Client::Handoffs { request, action }) => {
                    self.owner_action(peer, request, action)
                }
                Ok(Client::Workspace {
                    request,
                    revision,
                    path,
                    allow,
                }) => {
                    self.change_workspace(peer, request, revision, path, allow);
                }
                Ok(Client::Workbench {
                    request,
                    selected,
                    revision,
                    action,
                }) => {
                    self.workbench(peer, request, selected, revision, action);
                }
                Ok(Client::Terminal {
                    request,
                    project,
                    action,
                }) => {
                    self.terminal(peer, request, project, action);
                }
                Ok(Client::SendDraft { delivery, action }) => {
                    self.send_draft(peer, delivery, *action);
                }
                Ok(Client::Draft {
                    request,
                    selected,
                    session,
                    action,
                }) => {
                    self.draft(peer, request, selected, session, action);
                }
                Ok(Client::Idle {
                    request,
                    policy,
                    revision,
                }) => {
                    self.change_idle(peer, request, policy, revision);
                }
                Ok(Client::NewInFolder {
                    request,
                    project,
                    path,
                }) => {
                    self.new_in_folder(peer, request, project, path);
                }
                Ok(Client::Manage {
                    id,
                    revision,
                    request,
                    op,
                    project,
                }) => {
                    if op == Lifecycle::Resume {
                        self.restore(peer, id, revision, request, Some(&project));
                    } else {
                        self.manage(peer, op, project, id, revision, request);
                    }
                }
                Ok(Client::Editor {
                    request,
                    project,
                    path,
                    operation,
                }) => self.edit_document(peer, request, project, path, operation),
                Ok(Client::Explorer {
                    request,
                    project,
                    id,
                    branch,
                    query,
                    download,
                }) => {
                    self.explore(peer, request, project, id, branch, query, download);
                }
                Ok(Client::Settings {
                    request,
                    project,
                    edit,
                }) => self.settings(peer, request, project, edit),
                Ok(Client::Providers { request, action }) => self.providers(peer, request, action),
                Ok(Client::Usage { request }) => self.usage(peer, request),
                Ok(Client::Air { request, action }) => self.manage_air(peer, request, action),
                Ok(Client::Tune {
                    request,
                    model,
                    provider,
                    advisor,
                    acquire,
                }) => {
                    self.tune(peer, request, model, provider, advisor, acquire);
                }
                Ok(Client::Restore {
                    id,
                    revision,
                    request,
                }) => self.restore(peer, id, revision, request, None),
                Ok(Client::CancelRestore { request }) => self
                    .restores
                    .retain(|r| !r.automatic || r.peer != peer || r.request != request),
                Ok(Client::List { overview }) => {
                    self.peers.get_mut(&peer).unwrap().overview_requested = overview;
                    if overview {
                        self.publish_overview(Some(peer));
                    }
                    self.refresh();
                }
                Ok(Client::Open { id, saved_chat }) => self.open(peer, id, saved_chat),
                Ok(Client::ShareFolder {
                    id,
                    request,
                    branch,
                    folder,
                    allow,
                }) => {
                    if request.is_empty() || request.len() > 100 || id.len() > 512 {
                        return false;
                    }
                    self.share_folder(peer, id, request, branch, folder, allow);
                }
                Ok(Client::Image { ticket }) => self.image(peer, ticket),
                Ok(Client::ImageChunk { ticket, offset }) => self.image_chunk(peer, ticket, offset),
                Ok(Client::File {
                    id,
                    request,
                    branch,
                    target,
                    download,
                }) => self.file(peer, id, request, branch, target, download),
                Ok(Client::DownloadNext { request, offset }) => {
                    self.download_next(peer, &request, offset);
                }
                Ok(Client::UploadStart {
                    id,
                    revision,
                    request,
                    index,
                    attachment,
                }) => self.upload_start(peer, id, revision, request, index, attachment),
                Ok(Client::UploadChunk {
                    request,
                    index,
                    offset,
                    data,
                }) => self.upload_chunk(peer, request, index, offset, data),
                Ok(Client::UploadSubmit {
                    id,
                    revision,
                    request,
                    text,
                    mode,
                }) => self.upload_submit(peer, id, revision, request, text, mode),
                Ok(Client::UploadCancel { request }) => self.cancel_transfer(peer, &request),
                Ok(Client::QueuePreviewNext {
                    request,
                    index,
                    offset,
                }) => self.preview_next(peer, request, index, offset),
                Ok(action) => self.route(peer, action),
                Err(_) => return false,
            },
            Role::Bridge => {
                match serde_json::from_str(text) {
                    Ok(Server::Upgrade { id, request, status }) => {
                        self.upgrade_report(peer, &id, &request, status);
                    }
                    Ok(Server::Owner { id, branch, request, run, action }) => {
                        self.agent_action(peer, id, branch, request, run, action);
                    }
                    Ok(Server::Checkpoint { id, request, journal_revision }) => {
                        if let Some(p) = self.checkpoint.take_if(|p| {
                            p.owner == peer && p.id == id && p.request == request
                        }) {
                            let _ = p.reply.send(journal_revision);
                        }
                    }
                    Ok(Server::Explorer { request, reply }) => {
                        if self.evidence.get(&request).is_some_and(|job| job.owner == peer) {
                            let _ = self.evidence.remove(&request).unwrap().tx.send(reply);
                        }
                    }
                    Ok(frame @ Server::ImageChunk { .. }) => self.attachment_chunk(peer, frame),
                    Ok(Server::State { mut state }) => {
                        let id = state.session.id.clone();
                        if id.is_empty()
                            || state.revision.is_empty()
                            || !state.session.live
                            || self.owners.get(&id).is_some_and(|old| *old != peer)
                        {
                            return false;
                        }
                        // Older bridges only report the session's project. That
                        // label can select an approved root, never grant access.
                        if state.image_root.is_none() {
                            state.image_root = self
                                .trusted_project
                                .as_ref()
                                .filter(|root| root.as_os_str() == state.session.project.as_str())
                                .cloned();
                        }
                        state.session.manageable = false;
                        state.session.forkable = false;
                        state.sleeping = false;
                        state.saved_replies.clear();
                        state.saved_albums.clear();
                        state.cloneable = self.clone_candidate(&state).is_some();
                        let owner = self.peers.get_mut(&peer).unwrap();
                        if owner.state.as_ref().is_none_or(|old| {
                            old.session.id != id || old.session.project != state.session.project
                                || old.session.managed != state.session.managed
                                || old.starting != state.starting
                        }) {
                            self.recovery.observe(&state, self.manager.as_deref());
                        }
                        let installation = std::mem::take(&mut state.installation);
                        let installation_changed = owner.installation != installation
                            || owner.state.as_ref().is_none_or(|old| {
                                old.session.id != id || old.session.project != state.session.project
                                    || old.session.managed != state.session.managed
                                    || old.starting != state.starting
                            });
                        if installation_changed {
                            owner.installation = installation;
                            owner.installation_epoch.fetch_add(1, Ordering::Relaxed);
                        }
                        let new_journal = (state.journal_revision.is_some() || active_checkpoint(&state))
                            && owner.state.as_ref().is_none_or(|old| {
                                old.session.id != id || old.journal_revision != state.journal_revision
                                    || active_checkpoint(old) != active_checkpoint(&state)
                            });
                        let idle_activity = owner.state.as_ref().is_none_or(|old| {
                            old.session.id != id || old.session.project != state.session.project
                                || old.revision != state.revision || old.branch != state.branch
                                || old.journal_revision != state.journal_revision
                        });
                        if idle_activity || owner.state.as_ref().is_some_and(|old| {
                            clone_idle(old) != clone_idle(&state)
                                || active_checkpoint(old) != active_checkpoint(&state)
                        }) {
                            owner.clone_epoch += 1;
                        }
                        let file_scope_changed = owner.state.as_ref().is_none_or(|old| {
                            old.session.id != id || old.session.project != state.session.project
                                || old.branch != state.branch || old.image_root != state.image_root
                        });
                        // An incoming bridge snapshot can neither grant access nor
                        // carry an approval across a branch or workspace change.
                        state.shared_folders.clear();
                        if file_scope_changed {
                            owner.file_epoch += 1;
                        } else if let Some(old) = &owner.state {
                            state.shared_folders.clone_from(&old.shared_folders);
                        }
                        let preview = overview(&state);
                        let overview_changed = owner.overview.as_ref() != Some(&preview);
                        owner.overview = Some(preview);
                        let mut assets = sessions::MarkdownImages::new();
                        let root = Path::new(&state.session.project);
                        owner.read_images = images::Reads::project(
                            root, &mut state.messages, state.history.as_ref(), &mut assets,
                            self.archive.album(&id, root),
                            &state.shared_folders,
                        );
                        if let Some(stream) = &mut state.stream {
                            owner.read_images.stream(root, stream, &mut state.messages, &mut assets, &state.shared_folders);
                        }
                        state.images = assets.into();
                        let old = owner.state.replace(state);
                        self.prune_transfers();
                        self.update_question(peer, old.as_ref());
                        self.update_images(peer, old.as_ref());
                        let current = self.peers.get_mut(&peer).unwrap().state.as_mut().unwrap();
                        if !current.shared_folders.is_empty() {
                            outputs::refresh(current, old.as_ref());
                        }
                        let changed = old.as_ref().map(|s| &s.session) != Some(&current.session);
                        let scan_for_journal = new_journal
                            && !current.cloneable
                            && self.manager.as_ref().is_some_and(|manager| {
                                manager.approved_project(&current.session.project).is_some()
                                    && !self.saved.iter().any(|s| s.id == id)
                            });
                        let attached = self.explicit_resume.as_ref() != Some(&id)
                            && self.attaching.get(&id)
                                .is_some_and(|attempt| attempt.project == current.session.project);
                        let frame = state_frame(current);
                        let owner = self.peers.get_mut(&peer).unwrap();
                        owner.file_snapshot_visible = frame.starts_with(r#"{"type":"state""#);
                        owner.file_stream_visible = owner.file_snapshot_visible;
                        if let Some(old) = old
                            && old.session.id != id
                        {
                            self.owners.remove(&old.session.id);
                            self.recovery.forget(&old.session.id);
                            self.idle_owner_departed(peer, &old.session.id);
                            self.refresh();
                        }
                        self.owners.insert(id.clone(), peer);
                        if installation_changed {
                            self.offer_installation(peer);
                        }
                        self.sync_idle_clock(peer, idle_activity);
                        if scan_for_journal {
                            self.refresh();
                        }
                        if changed {
                            for client in self
                                .peers
                                .values_mut()
                                .filter(|p| p.selected.as_ref() == Some(&id))
                            {
                                client.saved_revision = None;
                                client.saved_files = None;
                                client.saved_uploads = None;
                                client.image_stream.saved.clear();
                            }
                        }
                        if file_scope_changed || changed {
                            self.prune_downloads();
                        }
                        if changed || installation_changed {
                            self.publish_list();
                        }
                        if overview_changed {
                            self.publish_overview(None);
                        }
                        self.broadcast(Some(&id), frame);
                        if attached {
                            let attempt = self.attaching.remove(&id).unwrap();
                            if let Some(timeout) = attempt.timeout {
                                timeout.abort();
                            }
                            self.finish_restores(&id, &attempt.revision, None, true);
                        } else if changed && !self.restores.is_empty() {
                            // A surviving bridge can cancel its reconnect timer
                            // before a launch exists. Settle its waiting tabs too.
                            self.start_restore();
                        }
                    }
                    Ok(mut update @ Server::Stream { .. }) => {
                        let Server::Stream { id, branch, air_progress, command_preview, stream, .. } = &mut update else { unreachable!() };
                        if self.owners.get(id) != Some(&peer) {
                            return false;
                        }
                        let owner = self.peers.get_mut(&peer).unwrap();
                        let current = &owner.state.as_ref().unwrap().branch;
                        if branch.as_ref().is_some_and(|b| b != current) {
                            return true;
                        }
                        // Only scoped stream frames can publish rates or a command preview.
                        if branch.is_none() || current.is_empty() {
                            *air_progress = None;
                            *command_preview = None;
                        }
                        let state = owner.state.as_mut().unwrap();
                        // Stream frames have no asset table. Send a snapshot
                        // when the set of attachment references changes.
                        let promoted = owner.read_images.stream(
                            Path::new(&state.session.project), stream,
                            &mut state.messages, Arc::make_mut(&mut state.images),
                            &state.shared_folders,
                        );
                        let frame = (!promoted).then(|| encode(&update));
                        let Server::Stream { id, stream, provider_rows, reasoning, command_preview, activity, air_progress, .. } = update else { unreachable!() };
                        // A corrected stream can withdraw the last authorized source.
                        let may_reference = |s: &str| s.contains("![") || s.contains('<');
                        let refresh_images = may_reference(&stream)
                            || state.stream.as_deref().is_some_and(may_reference)
                            || (state.provider_rows != provider_rows
                                && provider_texts(&provider_rows)
                                    .chain(provider_texts(&state.provider_rows))
                                    .any(may_reference));
                        if (!stream.is_empty() || !reasoning.is_empty() || !provider_rows.is_empty())
                            && clone_idle(state)
                        {
                            owner.clone_epoch += 1;
                            state.cloneable = false;
                        }
                        state.stream = Some(stream);
                        state.provider_rows = provider_rows;
                        state.reasoning = reasoning;
                        state.command_preview = command_preview;
                        if let Some(controls) = &mut state.controls {
                            controls.air_progress = air_progress;
                        }
                        let mut overview_changed = false;
                        if let Some(activity) = activity
                            && let Some(controls) = &mut state.controls
                            && controls.activity.as_ref() != Some(&activity)
                        {
                            controls.activity = Some(activity);
                            if let Some(entry) = owner.overview.as_mut() {
                                entry.activity = controls.activity.as_deref().map(preview_text);
                                overview_changed = true;
                            }
                        }
                        let shared_update = refresh_images
                            && !state.shared_folders.is_empty()
                            && outputs::refresh(state, None);
                        let frame = frame.filter(|_| !shared_update).unwrap_or_else(|| state_frame(state));
                        if promoted || shared_update {
                            owner.file_snapshot_visible = frame.starts_with(r#"{"type":"state""#);
                            owner.file_stream_visible = owner.file_snapshot_visible;
                        } else {
                            owner.file_stream_visible = frame.starts_with(r#"{"type":"stream""#);
                        }
                        if overview_changed {
                            self.publish_overview(None);
                        }
                        self.broadcast(Some(&id), frame);
                        if refresh_images {
                            self.update_images(peer, None);
                        }
                        self.sync_idle_clock(peer, overview_changed);
                    }
                    Ok(Server::Receipt { id, request, command, status }) => {
                        if self.requests.get(&request).is_some_and(|p| {
                            p.owner == peer && p.id == id
                                && matches!(&p.kind, Kind::Receipt { command: expected, .. } if *expected == command)
                        }) {
                            let pending = self.requests.remove(&request).unwrap();
                            if matches!(status, ReceiptStatus::Settled | ReceiptStatus::Failed | ReceiptStatus::NotAdmitted)
                                && !self.requests.values().any(|p| p.delivery.as_ref() == Some(&command))
                            {
                                self.settle_draft_delivery(id.clone(), command.clone(), status == ReceiptStatus::Settled);
                            }
                            if let Some(client) = self.peers.get_mut(&pending.client)
                                && pending.accepts(client)
                            {
                                client.send(encode(&Server::Receipt {
                                    id, request: pending.request, command, status,
                                }));
                            }
                        }
                    }
                    Ok(Server::History {
                        id,
                        request,
                        branch,
                        history,
                        messages,
                        images,
                    }) => {
                        if self.requests.get(&request).is_some_and(|p| {
                            p.owner == peer && p.id == id && matches!(p.kind, Kind::History { .. })
                        }) {
                            let pending = self.requests.remove(&request).unwrap();
                            let state = self.peers[&peer].state.as_ref().unwrap();
                            if self.file_scope(&id) != Some(pending.scope) || state.branch != branch {
                                return true;
                            }
                            let root = project_root(state.image_root.as_ref()).map(Path::to_owned);
                            let project = PathBuf::from(&state.session.project);
                            let album = self.archive.album(&id, &project);
                            let folders = state.shared_folders.clone();
                            let weak = self.weak.clone();
                            tokio::task::spawn_local(async move {
                                let target = id.clone();
                                let loaded = tokio::task::spawn_blocking(move || {
                                    let page = FilePage {
                                        texts: root.as_ref().map_or_else(Arc::default, |_| file_page(files::texts(None, &messages))),
                                        uploads: upload_links(&messages).map(str::to_owned).collect(),
                                    };
                                    let mut messages = messages;
                                    let mut images = root.map_or(images, |root| {
                                        // A reader can combine many pages. Offer originals
                                        // separately so older pages never displace newer ones.
                                        let sources = sessions::markdown_image_sources(
                                            messages.iter().rev().filter(|m| m.can_reference_files()).map(|m| m.text.as_str()),
                                        );
                                        sessions::project_image_page(&root, &sources, 0)
                                    });
                                    images::Reads::project(&project, &mut messages, Some(&history), &mut images, album, &folders);
                                    let mut offers = images::Offers::from_images(&images);
                                    offers.attachments(&messages);
                                    offers.outputs = outputs::Page::collect(&messages);
                                    offers.outputs.offer(&folders, &mut images);
                                    let frame = encode(&Server::History {
                                        id,
                                        request: pending.request.clone(),
                                        branch,
                                        history,
                                        messages,
                                        images,
                                    });
                                    (pending, page, offers, frame)
                                })
                                .await;
                                if let (Ok((pending, page, offers, frame)), Some(hub)) = (loaded, weak.upgrade()) {
                                    let mut hub = hub.borrow_mut();
                                    if hub.file_scope(&target) == Some(pending.scope)
                                        && let Some(client) = hub.peers.get_mut(&pending.client)
                                        && pending.accepts(client)
                                    {
                                        if frame.starts_with(r#"{"type":"history""#) {
                                            client.file_pages.remember(pending.scope, page);
                                            client.image_pages.remember(pending.scope, offers);
                                        }
                                        client.send(frame);
                                    }
                                }
                            });
                        }
                    }
                    Ok(Server::AgentChat {
                        id,
                        request,
                        target,
                        version,
                        details,
                        messages,
                        stream,
                        before,
                    }) => {
                        if self.owners.get(&id) == Some(&peer)
                            && self.requests.get(&request).is_some_and(|p| {
                                p.owner == peer && p.id == id
                                    && matches!(&p.kind,
                                        Kind::AgentChat { target: expected, paged_version, .. }
                                            if expected == &target
                                                && paged_version.as_ref().is_none_or(|v| v == &version))
                            })
                        {
                            let pending = self.requests.remove(&request).unwrap();
                            let authorize_files = self.file_scope(&id) == Some(pending.scope)
                                && self.peers[&peer].state.as_ref().is_some_and(|state| {
                                    !state.branch.is_empty() && project_root(state.image_root.as_ref()).is_some()
                                });
                            if let Some(client) = self.peers.get_mut(&pending.client)
                                && pending.accepts(client)
                            {
                                let page = authorize_files.then(|| {
                                    let provider_rows = details.as_ref().map_or(&[][..], |d| d.provider_rows.as_slice());
                                    FilePage {
                                        texts: file_page(
                                            stream.as_deref().into_iter()
                                                .chain(provider_texts(provider_rows))
                                                .chain(files::texts(None, messages.as_deref().unwrap_or_default())),
                                        ),
                                        uploads: Vec::new(),
                                    }
                                });
                                let frame = encode(&Server::AgentChat {
                                    id,
                                    request: pending.request,
                                    target,
                                    version,
                                    details,
                                    messages,
                                    stream,
                                    before,
                                });
                                if let Some(page) = page && frame.starts_with(r#"{"type":"agentchat""#) {
                                    client.file_pages.remember(pending.scope, page);
                                }
                                client.send(frame);
                            }
                        }
                    }
                    Ok(Server::QueuePreview { id, request, images, files }) => self.preview_inline(peer, id, request, images, files),
                    Ok(Server::QueuePreviewStream { id, request, attachments }) => self.preview_stream(peer, id, request, attachments),
                    Ok(Server::QueuePreviewChunk { request, index, offset, data, error }) => self.preview_chunk(peer, &request, index, offset, data, error),
                    Ok(Server::UploadAck { request, index, offset, error }) => self.upload_ack(peer, &request, index, offset, error),
                    Ok(Server::ReviewSettings { id, request, settings }) => {
                        if let Some(p) = self.requests.get(&request)
                            && p.owner == peer && p.id == id
                            && matches!(&p.kind, Kind::Review { decision, .. } if decision.is_empty())
                        {
                            let p = self.requests.remove(&request).unwrap();
                            if let Some(client) = self.peers.get_mut(&p.client)
                                && p.accepts(client) && client.paired_authorized()
                            {
                                client.send(encode(&Server::ReviewSettings { id, request: p.request, settings }));
                            }
                        }
                    }
                    Ok(Server::Completions { id, request, items, hints }) => {
                        if let Some(p) = self.requests.get(&request)
                            && p.owner == peer
                            && p.id == id
                            && matches!(p.kind, Kind::Complete | Kind::Models)
                        {
                            let p = self.requests.remove(&request).unwrap();
                            self.complete_models(p, items, hints);
                        }
                    }
                    Ok(Server::Turns {
                        id,
                        request,
                        items,
                        before,
                    }) => {
                        if self
                            .requests
                            .get(&request)
                            .is_some_and(|p| p.owner == peer && p.id == id && p.kind == Kind::Turns)
                        {
                            let p = self.requests.remove(&request).unwrap();
                            if let Some(client) = self.peers.get_mut(&p.client)
                                && client.selected.as_ref() == Some(&id)
                            {
                                client.send(encode(&Server::Turns {
                                    id,
                                    request: p.request,
                                    items,
                                    before,
                                }));
                            }
                        }
                    }
                    Ok(Server::Forked {
                        id,
                        request,
                        session,
                    }) => {
                        if self.requests.get(&request).is_some_and(|p| {
                            p.owner == peer && p.id == id && p.kind == Kind::ForkTurn
                        }) {
                            let p = self.requests.remove(&request).unwrap();
                            if let Some(client) = self.peers.get_mut(&p.client)
                                && client.selected.as_ref() == Some(&id)
                            {
                                let response = if session != id
                                    && self.owners.get(&session) == Some(&peer)
                                {
                                    Server::Forked {
                                        id,
                                        request: p.request,
                                        session,
                                    }
                                } else {
                                    Server::Result { id, request: p.request, error: Some("The terminal changed sessions. Check the session list for your fork.".into()) }
                                };
                                client.send(encode(&response));
                            }
                            self.sync_idle_clock(peer, false);
                        }
                    }
                    Ok(Server::Result { request, id, mut error }) => {
                        if self.sleep_result(peer, &id, &request, error.as_deref())
                            || self.delegation_result(peer, &request, &id, error.as_deref())
                        {
                            return true;
                        }
                        if self
                            .requests
                            .get(&request)
                            .is_some_and(|p| p.owner == peer && p.id == id)
                        {
                            match self.requests[&request].approval {
                                Some(Approval::Starting) => return true,
                                Some(Approval::Waiting { .. }) => {
                                    #[derive(serde::Deserialize)]
                                    struct LaunchReceipt {
                                        #[serde(default)]
                                        retryable: bool,
                                    }
                                    let retryable = error.is_some()
                                        && serde_json::from_str::<LaunchReceipt>(text)
                                            .is_ok_and(|receipt| receipt.retryable);
                                    self.confirm_launch(request, error, retryable);
                                    return true;
                                }
                                None => {}
                            }
                            let pending = self.requests.remove(&request).unwrap();
                            if let Some(command) = pending.delivery.as_ref() {
                                self.settle_draft_delivery(id.clone(), command.clone(), error.is_none());
                            }
                            if let Kind::Shutdown(marker) = &pending.kind {
                                if error.is_none() {
                                    self.recovery.forget(&id);
                                } else if let Some(marker) = marker
                                    && std::fs::remove_file(marker).is_err()
                                {
                                    error = Some("Stop failed. Choose Resume before continuing this chat.".into());
                                }
                            }
                            if let Some(client) = self.peers.get_mut(&pending.client)
                                && pending.accepts(client)
                            {
                                client.send(encode(&Server::Result {
                                    request: pending.request,
                                    id,
                                    error,
                                }));
                            }
                            self.sync_idle_clock(peer, false);
                        }
                    }
                    _ => return false,
                }
            }
        }
        true
    }

    pub fn waiting(&self, session: &str, alert: &str) -> bool {
        self.owners
            .get(session)
            .and_then(|owner| self.peers[owner].state.as_ref())
            .and_then(|state| state.decision.as_ref())
            .is_some_and(|decision| decision.wait.as_ref().unwrap_or(&decision.id) == alert)
    }

    fn send_draft(&mut self, client: PeerId, delivery: omp_core::drafts::Delivery, action: Client) {
        // Only the commit frame may carry draft versions. Never pass arbitrary
        // nested commands to route_input, which assumes dispatch already ran.
        let (id, request) = match &action {
            Client::Submit { id, request, .. }
            | Client::UploadSubmit { id, request, .. }
            | Client::Control {
                id, request,
                action: Control::Steer { .. } | Control::FollowUp { .. }
                    | Control::SteerAttached { .. } | Control::FollowUpAttached { .. }
                    | Control::Immediate { .. },
                ..
            } => (id, request),
            _ => return,
        };
        let source = &self.peers[&client];
        let selection = source.selection;
        let target = self.file_scope(id).and_then(|scope| {
            let identity = Uuid::try_parse(request).ok()?;
            let journal = self.peers[&scope.owner].state.as_ref()?.receipts.as_ref()?;
            (identity.get_version_num() == 4 && source.paired_authorized()
                && source.selected.as_ref() == Some(id) && id.len() <= 512
                && !self.requests.values().any(|p| p.client == client && p.request == *request))
                .then(|| (scope, format!("{journal}:{identity}")))
        });
        let Some((scope, command)) = target else {
            self.peers.get_mut(&client).unwrap().send(encode(&Server::Result {
                id: id.clone(), request: request.clone(),
                error: Some("Cannot confirm draft delivery. Reopen the chat with an updated CLI.".into()),
            }));
            return;
        };
        let (id, request) = (id.clone(), request.clone());
        self.bind_draft_delivery(client, id.clone(), request.clone(), command.clone(), delivery, move |hub| {
            // Binding can wait behind disk IO. Fence the original selection,
            // owner and journal, then repeat normal revision and upload checks.
            let current = hub.peers.get(&client).is_some_and(|p| {
                p.selection == selection && p.paired_authorized() && p.selected.as_ref() == Some(&id)
            }) && hub.file_scope(&id) == Some(scope)
                && hub.peers[&scope.owner].state.as_ref().and_then(|s| s.receipts.as_deref())
                    == command.split_once(':').map(|(journal, _)| journal);
            if current && !hub.requests.values().any(|p| p.client == client && p.request == request) {
                match action {
                    Client::UploadSubmit { id, revision, request, text, mode } =>
                        hub.upload_submit(client, id, revision, request, text, mode),
                    _ => hub.route(client, action),
                }
                if let Some(pending) = hub.requests.values_mut().find(|p| p.client == client && p.request == request) {
                    pending.delivery = Some(command);
                    return;
                }
            } else if let Some(peer) = hub.peers.get_mut(&client) {
                peer.send(encode(&Server::Result {
                    id: id.clone(), request,
                    error: Some("The chat changed before the message was sent.".into()),
                }));
            }
            hub.settle_draft_delivery(id, command, false);
        });
    }

    fn route(&mut self, client: PeerId, action: Client) {
        self.route_input(client, action, None);
    }

    fn route_input(&mut self, client: PeerId, mut action: Client, upload: Option<&uploads::Batch>) {
        let launch = matches!(action, Client::Launch { .. });
        let has_files = matches!(&action, Client::Submit { files, .. } if !files.is_empty());
        let input = matches!(
            &action,
            Client::Submit { .. }
                | Client::UploadSubmit { .. }
                | Client::Control {
                    action: Control::Steer { .. }
                        | Control::FollowUp { .. }
                        | Control::SteerAttached { .. }
                        | Control::FollowUpAttached { .. }
                        | Control::Immediate { .. }
                        | Control::Message { .. }
                        | Control::Reply { .. }
                        | Control::EditTurn { .. }
                        | Control::EditQueued { .. }
                        | Control::EditQueuedAttached { .. },
                    ..
                }
        );
        let model_action = matches!(
            &action,
            Client::Models { .. }
                | Client::Control {
                    action: Control::Model { .. } | Control::Effort { .. },
                    ..
                }
        );
        let (id, request, kind, revision) = match &mut action {
            Client::Receipt {
                id,
                request,
                command,
            } => {
                if command.len() > 100 {
                    self.peers
                        .get_mut(&client)
                        .unwrap()
                        .send(encode(&Server::Result {
                            id: std::mem::take(id),
                            request: std::mem::take(request),
                            error: Some("Invalid command ID.".into()),
                        }));
                    return;
                }
                (
                    id,
                    request,
                    Kind::Receipt {
                        command: command.clone(),
                        selection: self.peers[&client].selection,
                    },
                    None,
                )
            }
            Client::Submit {
                id,
                request,
                revision,
                ..
            }
            | Client::UploadSubmit {
                id,
                request,
                revision,
                mode: UploadMode::Submit,
                ..
            } => (id, request, Kind::Submit, Some(revision)),
            Client::UploadSubmit {
                id,
                request,
                revision,
                ..
            } => (id, request, Kind::Control, Some(revision)),
            Client::Review {
                id,
                request,
                decision,
                action,
            } => {
                let settings = matches!(action, omp_core::protocol::ReviewAction::Settings { .. });
                if settings != decision.is_empty()
                    || decision.len() > 128
                    || !self.peers[&client].paired_authorized()
                {
                    self.peers
                        .get_mut(&client)
                        .unwrap()
                        .send(encode(&Server::Result {
                            id: id.clone(),
                            request: request.clone(),
                            error: Some("Open the approval on a paired device.".into()),
                        }));
                    return;
                }
                (
                    id,
                    request,
                    Kind::Review {
                        selection: self.peers[&client].selection,
                        decision: decision.clone(),
                    },
                    None,
                )
            }
            Client::Answer {
                id,
                request,
                decision,
                ..
            }
            | Client::Launch {
                id,
                request,
                decision,
                ..
            } => (id, request, Kind::Decision(decision.clone()), None),
            Client::Control {
                id,
                request,
                revision,
                action,
            } => {
                let stream_preview = matches!(action, Control::PreviewQueuedStream { .. });
                let kind = match action {
                    Control::Shutdown => Kind::Shutdown(None),
                    // A goal may wait for a typed answer. Keep Interrupt available.
                    Control::Goal { .. } => Kind::Goal,
                    Control::Message { target, .. } => Kind::AgentMessage(target.clone()),
                    Control::Inspect { .. } => Kind::Inspect,
                    Control::PreviewQueued { targets }
                    | Control::PreviewQueuedStream { targets } => Kind::QueuePreview {
                        selection: self.peers[&client].selection,
                        revision: revision.clone(),
                        targets: targets.clone(),
                        stream: stream_preview,
                    },
                    Control::ForkTurn { .. } => Kind::ForkTurn,
                    Control::EditTurn { .. } | Control::Rewind { .. } => Kind::Turn,
                    _ => Kind::Control,
                };
                (id, request, kind, Some(revision))
            }
            Client::Complete {
                id,
                request,
                revision,
                ..
            } => (id, request, Kind::Complete, Some(revision)),
            Client::Models {
                id,
                request,
                revision,
                ..
            } => (id, request, Kind::Models, Some(revision)),
            Client::Turns {
                id,
                request,
                revision,
                ..
            } => (id, request, Kind::Turns, Some(revision)),
            Client::History { id, request, .. } => (
                id,
                request,
                Kind::History {
                    selection: self.peers[&client].selection,
                },
                None,
            ),
            Client::AgentChat {
                id,
                request,
                target,
                version,
                before,
            } => (
                id,
                request,
                Kind::AgentChat {
                    target: target.clone(),
                    paged_version: before.is_some().then(|| version.clone()),
                    selection: self.peers[&client].selection,
                },
                None,
            ),
            _ => unreachable!(),
        };
        let reject = |hub: &mut Self, reason: &str| {
            hub.peers
                .get_mut(&client)
                .unwrap()
                .send(encode(&Server::Result {
                    id: id.clone(),
                    request: request.clone(),
                    error: Some(reason.into()),
                }));
        };
        // An approving client may retransmit while the original still has
        // the request key. Do not report a second outcome for that key.
        if launch
            && self.requests.values().any(|p| {
                p.client == client && p.request == *request && p.id == *id && p.approval.is_some()
            })
        {
            return;
        }
        let Some(scope) = self.file_scope(id) else {
            return reject(self, "This session is not live.");
        };
        let owner = scope.owner;
        if self.peers[&client].selected.as_ref() != Some(id)
            || request.is_empty()
            || request.len() > 100
        {
            return reject(self, "Open this session before sending input.");
        }
        let state = self.peers[&owner].state.as_ref().unwrap();
        if kind.changes_session()
            && let Some(error) = self.suspending(owner, id)
        {
            return reject(self, error);
        }
        if revision.is_some_and(|value| *value != state.revision) {
            return reject(self, "The session changed. Review it before sending again.");
        }
        // An older terminal would ignore unknown fields and send only the text.
        if has_files
            && !state
                .controls
                .as_ref()
                .is_some_and(|controls| controls.files)
        {
            return reject(
                self,
                "Reopen this session with the latest Arbalest CLI to send files.",
            );
        }
        if model_action
            && (state.decision.is_some()
                || state.dialog.is_some()
                || state.controls.as_ref().is_none_or(|c| {
                    c.model.is_none()
                        || if c.running {
                            !c.running_model
                        } else {
                            state.session.busy
                        }
                }))
        {
            return reject(
                self,
                "Model selection is unavailable. Finish any open dialog or reopen with the latest Arbalest CLI.",
            );
        }
        if matches!(kind, Kind::Turns | Kind::Turn | Kind::ForkTurn)
            && (!state.turns
                || state.dialog.is_some()
                || state
                    .controls
                    .as_ref()
                    .is_none_or(|c| c.running || !c.queue.is_empty()))
        {
            return reject(
                self,
                "Open an idle session with no pending messages in the latest Arbalest CLI.",
            );
        }
        if self
            .requests
            .values()
            .any(|p| p.owner == owner && p.id == *id && matches!(p.kind, Kind::Shutdown(_)))
        {
            return reject(self, "This session is already stopping.");
        }
        match &kind {
            Kind::Receipt { command, .. } => {
                if self
                    .requests
                    .values()
                    .any(|p| p.client == client && matches!(p.kind, Kind::Receipt { .. }))
                {
                    return reject(self, "Wait for the current delivery check to finish.");
                }
                // A different or legacy journal cannot prove non-admission.
                if !state.receipts.as_ref().is_some_and(|scope| {
                    command
                        .split_once(':')
                        .is_some_and(|(prefix, _)| prefix == scope)
                }) {
                    self.peers
                        .get_mut(&client)
                        .unwrap()
                        .send(encode(&Server::Receipt {
                            id: id.clone(),
                            request: request.clone(),
                            command: command.clone(),
                            status: ReceiptStatus::Unknown,
                        }));
                    return;
                }
            }
            Kind::Shutdown(_) => {
                if self.explicit_resume.as_ref() == Some(id) {
                    // An explicit Resume may still be clearing the old Stop.
                    return reject(
                        self,
                        "Wait for the session to finish resuming before stopping it.",
                    );
                }
                if !state.session.managed {
                    return reject(
                        self,
                        "Only sessions started by Arbalest can be stopped here.",
                    );
                }
                if state.session.busy
                    || state.decision.is_some()
                    || state.dialog.is_some()
                    || state
                        .controls
                        .as_ref()
                        .is_none_or(|c| c.running || !c.queue.is_empty())
                    || self
                        .requests
                        .values()
                        .any(|p| p.owner == owner && p.id == *id && p.kind.changes_session())
                {
                    return reject(
                        self,
                        "Wait until the session is idle and has no queued messages or open questions.",
                    );
                }
            }
            Kind::AgentChat {
                target,
                paged_version,
                ..
            } => {
                if paged_version.as_ref().is_some_and(String::is_empty)
                    || !state.controls.as_ref().is_some_and(|c| {
                        c.agents
                            .iter()
                            .any(|agent| agent.id == *target && agent.chat.is_some())
                    })
                {
                    return reject(self, "This subagent chat is no longer available.");
                }
            }
            Kind::History { .. } => {
                if state.history.is_none() {
                    return reject(
                        self,
                        "Reopen this session with the latest Arbalest CLI to read earlier messages.",
                    );
                }
            }
            Kind::Review { decision, .. } => {
                if decision.is_empty() {
                    if !state.controls.as_ref().is_some_and(|c| c.reviews) {
                        return reject(
                            self,
                            "Restart this chat with the updated Arbalest CLI to manage approvals.",
                        );
                    }
                } else if !state.decision.as_ref().is_some_and(|d| {
                    d.id == *decision && d.review.as_ref().is_some_and(|r| !r.busy)
                }) {
                    return reject(self, "This review is busy or no longer open.");
                }
            }
            Kind::Decision(key) => {
                if !state.decision.as_ref().is_some_and(|d| d.id == *key) {
                    return reject(self, "This choice is no longer available.");
                }
                if launch {
                    if !self.peers[&client].paired_authorized() {
                        return reject(
                            self,
                            "Pair this device before starting a proposed session.",
                        );
                    }
                    if !self.peers[&owner].installation
                        || !self.manager.as_ref().is_some_and(|manager| {
                            manager.workspace(&state.session.project).is_some()
                        })
                    {
                        return reject(
                            self,
                            "This session cannot start a session in its workspace.",
                        );
                    }
                    if self.managing {
                        return reject(self, "Another session change is in progress.");
                    }
                }
            }
            // Model listing and selection share the capability and dialog checks above.
            Kind::Models => {}
            Kind::Control
            | Kind::Goal
            | Kind::AgentMessage(_)
            | Kind::Inspect
            | Kind::QueuePreview { .. } => {
                if state.controls.is_none() {
                    return reject(self, "Update Arbalest CLI to use session controls.");
                }
            }
            Kind::Complete
                if state.decision.is_none()
                    && state.dialog.is_none()
                    && state
                        .controls
                        .as_ref()
                        .is_some_and(|c| c.running && c.running_completion) => {}
            _ if state.session.busy || state.decision.is_some() => {
                return reject(
                    self,
                    "Wait for Arbalest CLI to finish or answer the pending question.",
                );
            }
            _ => {}
        }
        if self.requests.values().any(|p| {
            p.owner == owner
                && p.id == *id
                && (p.kind == kind
                    || matches!(kind, Kind::QueuePreview { .. })
                        && matches!(p.kind, Kind::QueuePreview { .. }))
                && (!matches!(
                    kind,
                    Kind::History { .. } | Kind::AgentChat { .. } | Kind::Receipt { .. }
                ) || p.scope == scope && p.client == client)
        }) {
            return reject(self, "Arbalest CLI is already handling this action.");
        }
        if self.peers[&client].file_request.as_ref() == Some(request) {
            return;
        }
        if self
            .requests
            .values()
            .any(|p| p.client == client && p.request == *request)
        {
            return reject(self, "This request is already in progress.");
        }
        let key = if let Some(upload) = upload {
            upload.key().to_owned()
        } else if matches!(&kind, Kind::QueuePreview { stream: true, .. }) {
            uploads::key(client)
        } else {
            Uuid::new_v4().to_string()
        };
        let original = std::mem::replace(request, key.clone());
        let mut pending = Pending {
            owner,
            client,
            id: id.clone(),
            request: original,
            kind,
            scope,
            delivery: None,
            approval: None,
        };
        let reason = match &action {
            Client::Answer { choice, text, .. } => {
                let dialog = state.decision.as_ref().unwrap();
                let last = dialog.options.len().checked_sub(1);
                let needs_text = dialog.input.is_some() && *choice == last;
                if dialog.review.is_some() && !self.peers[&client].paired_authorized() {
                    Some("Pair this device before answering an approval.")
                } else if dialog
                    .review
                    .as_ref()
                    .is_some_and(|review| review.busy || choice.is_none())
                {
                    Some("Wait for the review, then choose Deny or Allow once.")
                } else if dialog.launch && choice.is_some() && *choice == last {
                    Some("Update Arbalest to approve and start a proposed session.")
                } else {
                    (choice.is_some_and(|n| n >= dialog.options.len())
                        || text.is_some() != needs_text
                        || text.as_ref().is_some_and(|s| s.len() > 65_536))
                    .then_some("The answer does not match this question.")
                }
            }
            Client::Launch { choice, text, .. } => {
                let dialog = state.decision.as_ref().unwrap();
                (!dialog.launch || Some(*choice) != dialog.options.len().checked_sub(1)
                    || !dialog.input.as_ref().is_some_and(|input| input.multiline)
                    || text.trim().is_empty()
                    || text.len() > 65_536)
                    .then_some("The launch does not match this question or needs a prompt of up to 64 KiB.")
            }
            Client::Control {
                action: Control::Notify { .. },
                ..
            } if state.policy.is_none() => Some("Notifications are not configured on the host."),
            Client::Control {
                action: Control::Goal { target, verb },
                ..
            } => {
                if target.is_empty()
                    || !state
                        .controls
                        .as_ref()
                        .and_then(|controls| controls.goal.as_ref())
                        .is_some_and(|goal| goal.target == *target && goal.allows(*verb))
                {
                    Some("This goal action is no longer available.")
                } else if state.dialog.is_some() || state.decision.is_some() {
                    Some("Finish the open dialog before changing the goal.")
                } else {
                    None
                }
            }
            Client::Control {
                action: Control::Immediate { text },
                ..
            } if text.trim().is_empty()
                || state.dialog.is_some()
                || state.decision.is_some()
                || !state
                    .controls
                    .as_ref()
                    .is_some_and(|c| c.running && c.immediate) =>
            {
                Some("Immediate send is unavailable for this turn.")
            }
            Client::Control {
                action:
                    Control::SteerAttached {
                        text,
                        images,
                        files,
                    }
                    | Control::FollowUpAttached {
                        text,
                        images,
                        files,
                    },
                ..
            } => {
                if state.dialog.is_some()
                    || state.decision.is_some()
                    || !state
                        .controls
                        .as_ref()
                        .is_some_and(|c| c.running && c.running_attachments)
                {
                    Some("Steering or queueing with attachments is unavailable for this turn.")
                } else if !state.controls.as_ref().is_some_and(|c| {
                    (images.is_empty() || c.images) && (files.is_empty() || c.files)
                }) {
                    Some("This session cannot receive these attachments.")
                } else if images.is_empty() && files.is_empty() {
                    Some("There are no attachments to send.")
                } else if text.trim_start().starts_with('/') {
                    Some("Slash commands cannot include attachments.")
                } else {
                    None
                }
            }
            Client::Control {
                action: Control::EditTurn { text, .. },
                ..
            } if text.trim().is_empty() || text.len() > 65_536 => {
                Some("Enter a message of up to 64 KiB.")
            }
            Client::Control {
                action: Control::EditQueued { target, text },
                ..
            } => queued_edit_error(state, target, text, None),
            Client::Control {
                action:
                    Control::EditQueuedAttached {
                        target,
                        text,
                        remove,
                    },
                ..
            } => queued_edit_error(state, target, text, Some(remove)),
            Client::UploadSubmit { text, mode, .. } => {
                if state.dialog.is_some() || state.decision.is_some() {
                    Some("Finish the open dialog before sending attachments.")
                } else if !state
                    .controls
                    .as_ref()
                    .is_some_and(|c| upload.is_some_and(|batch| batch.accepts(c)))
                {
                    Some("This session cannot receive these attachments.")
                } else if *mode != UploadMode::Submit
                    && !state
                        .controls
                        .as_ref()
                        .is_some_and(|c| c.running && c.running_attachments)
                {
                    Some("Steering or queueing with attachments is unavailable for this turn.")
                } else if text.trim_start().starts_with('/') {
                    Some("Slash commands cannot include streamed attachments.")
                } else {
                    None
                }
            }
            Client::Control {
                action: Control::PreviewQueuedStream { .. },
                ..
            } if !state.controls.as_ref().is_some_and(|c| c.upload_chunks) => {
                Some("Update Arbalest CLI to recover large queued attachments.")
            }
            Client::Control {
                action:
                    Control::RecallQueued { targets }
                    | Control::PreviewQueued { targets }
                    | Control::PreviewQueuedStream { targets },
                ..
            } if state.dialog.is_some()
                || state.decision.is_some()
                || !state
                    .controls
                    .as_ref()
                    .is_some_and(|controls| controls.matches_recall(targets)) =>
            {
                Some("The pending messages changed. Review the queue and try again.")
            }
            Client::Control {
                action: Control::CancelQueued { target },
                ..
            } if queue_target(state, target).is_none() => {
                Some("This message is no longer available in the queue.")
            }
            Client::History { branch, .. } if branch.is_empty() || branch != &state.branch => {
                Some("The session history changed. Open the session again.")
            }
            Client::Control {
                action: Control::Reply { target, text },
                ..
            } if target.is_empty()
                || text.trim().is_empty()
                || state.dialog.is_some()
                || state.decision.is_some()
                || state
                    .controls
                    .as_ref()
                    .and_then(|c| c.output.as_ref())
                    .and_then(|o| o.reply_to.as_ref())
                    != Some(target) =>
            {
                Some("This side answer is no longer available for replies.")
            }
            Client::Control {
                action: Control::Dialog { target, key, .. },
                ..
            } => match state.dialog.as_ref() {
                Some(dialog) if dialog.id == *target && state.decision.is_none() => {
                    let managed = state.session.managed && dialog.fallback.is_some();
                    let interactive =
                        managed && dialog.fallback == Some(DialogFallback::Interactive);
                    let allowed = match key.as_str() {
                        "restart" => managed,
                        "escape" => true,
                        "backspace" => interactive,
                        _ if key.starts_with("text:") => {
                            interactive
                                && (6..=261).contains(&key.len())
                                && !key.contains(char::is_control)
                        }
                        _ => dialog.fallback.is_none() || interactive,
                    };
                    (!allowed).then_some("This input is not available for this dialog.")
                }
                _ => Some("This dialog is no longer open."),
            },
            Client::Complete { text, .. } if text.len() > 4096 || !text.starts_with('/') => {
                Some("Enter a short slash command to request suggestions.")
            }
            _ => None,
        };
        let reason = reason.or_else(|| {
            if let Client::Launch { settings, .. } = &mut action {
                validate_launch_settings(
                    state.decision.as_ref().unwrap().proposal.as_ref(),
                    settings,
                )
                .err()
            } else {
                None
            }
        });
        if let Some(reason) = reason {
            self.peers
                .get_mut(&client)
                .unwrap()
                .send(encode(&Server::Result {
                    id: pending.id,
                    request: pending.request,
                    error: Some(reason.into()),
                }));
            return;
        }
        let recall = if let Client::Control {
            action: Control::RecallQueued { targets },
            ..
        } = &action
        {
            match self.recall_key(client, targets) {
                Ok(key) => key,
                Err(reason) => {
                    self.peers
                        .get_mut(&client)
                        .unwrap()
                        .send(encode(&Server::Result {
                            id: pending.id,
                            request: pending.request,
                            error: Some(reason.into()),
                        }));
                    return;
                }
            }
        } else {
            None
        };
        // Companion generates a fresh UUID for each deliberate submission.
        // Never mistake a legacy client's reusable socket counter for one.
        let frame = if let Some(queue_preview) = recall {
            serde_json::to_string(&RoutedRecall {
                action: &action,
                queue_preview,
            })
            .unwrap()
        } else if input && let Some(scope) = &state.receipts {
            let identity = Uuid::try_parse(&pending.request)
                .ok()
                .filter(|id| id.get_version_num() == 4)
                .unwrap_or_else(Uuid::new_v4);
            serde_json::to_string(&RoutedInput {
                action: &action,
                command: format!("{scope}:{identity}"),
            })
            .unwrap()
        } else {
            serde_json::to_string(&action).unwrap()
        };
        // The routing UUID and command identity can grow a valid client frame.
        if frame.len() > MAX_BYTES {
            self.peers
                .get_mut(&client)
                .unwrap()
                .send(encode(&Server::Result {
                    id: pending.id,
                    request: pending.request,
                    error: Some("Input exceeds the 16 MiB transfer limit.".into()),
                }));
            return;
        }
        if let Client::Launch { text, settings, .. } = action {
            pending.approval = Some(Approval::Waiting {
                epoch: self.peers[&owner]
                    .installation_epoch
                    .load(Ordering::Relaxed),
                project: state.session.project.clone(),
                prompt: text,
                settings,
            });
        }
        if let Kind::Shutdown(marker) = &mut pending.kind
            && let Some(manager) = &self.manager
        {
            match manager.record_stop(&state.session.project, &pending.id) {
                Ok(reservation) => *marker = reservation,
                Err(_) => {
                    self.peers.get_mut(&client).unwrap().send(encode(&Server::Result {
                        id: pending.id,
                        request: pending.request,
                        error: Some("Could not save Stop on the hub. The session is still running.".into()),
                    }));
                    return;
                }
            }
        }
        let changes_session = pending.kind.changes_session();
        if recall.is_some() {
            self.consume_preview(client);
        }
        self.requests.insert(key, pending);
        let bridge = self.peers.get_mut(&owner).unwrap();
        if changes_session {
            bridge.clone_epoch += 1;
        }
        bridge.send(frame.into());
        if changes_session {
            self.sync_idle_clock(owner, true);
        }
    }
}

fn settings_result(request: String, result: Result<SettingsSnapshot, SettingsError>) -> Utf8Bytes {
    let (snapshot, error) = match result {
        Ok(snapshot) => (Some(snapshot), None),
        Err(error) => (None, Some(error.code().into())),
    };
    encode(&Server::Settings {
        request,
        snapshot,
        error,
    })
}

fn flatten_management<T>(
    result: Result<Result<T, String>, tokio::task::JoinError>,
) -> Result<T, String> {
    result.unwrap_or_else(|_| {
        Err("The session change could not be confirmed. Refresh the list.".into())
    })
}

fn queue_target<'a>(state: &'a State, target: &str) -> Option<&'a QueueTarget> {
    if target.is_empty() || target.len() > 128 {
        return None;
    }
    let controls = state.controls.as_ref()?;
    controls
        .queue_targets
        .iter()
        .take(controls.queue.len())
        .flatten()
        .find(|entry| entry.id == target)
}

fn queued_edit_error(
    state: &State,
    target: &str,
    text: &str,
    remove: Option<&[usize]>,
) -> Option<&'static str> {
    if !queue_target(state, target).is_some_and(|entry| entry.text.is_some()) {
        return Some("This message is no longer available in the queue.");
    }
    let Some(QueueEdit::Inline { attachments, .. }) = state
        .controls
        .as_ref()
        .and_then(|controls| controls.queue_edit(target))
    else {
        return Some(
            "Recall this steer to the composer before editing it. You can also edit it from the terminal.",
        );
    };
    let count = attachments.len();
    let removed = remove.map_or(0, |indices| indices.len());
    let mut seen = std::collections::HashSet::new();
    if let Some(remove) = remove
        && (removed == 0
            || removed > count
            || remove
                .iter()
                .any(|index| *index >= count || !seen.insert(*index)))
    {
        return Some("The attachments changed. Open the queued message again.");
    }
    if text.len() > 65_536 {
        Some("Enter a message of up to 64 KiB.")
    } else if text.trim().is_empty() && count == removed {
        Some("Enter a message or keep an attachment before saving.")
    } else {
        None
    }
}

fn preview_text(text: &str) -> String {
    const LIMIT: usize = 480;
    if text.len() <= LIMIT {
        text.to_owned()
    } else {
        format!("{}…", &text[..text.floor_char_boundary(LIMIT)])
    }
}

fn overview(state: &State) -> Overview {
    let controls = state.controls.as_ref();
    // Only completed assistant text is a result. A busy flag going away
    // (for example, after closing a menu) does not constitute a reply.
    let reply = state
        .latest_reply()
        .map(|(key, text)| (Uuid::from_bytes(key).to_string(), preview_text(text)));
    Overview {
        id: state.session.id.clone(),
        question: state
            .decision
            .as_ref()
            .map(|d| (d.id.clone(), preview_text(&d.title))),
        activity: controls
            .and_then(|c| c.activity.as_deref())
            .map(preview_text),
        agents: controls.map_or(0, |c| c.agents.len()),
        reply,
    }
}

fn saved_state_frame(state: &mut State, layout: &mut sessions::SavedLayout) -> Utf8Bytes {
    // Tool-heavy journals can be many times larger than a frame. Don't build
    // full JSON snapshots when even the unescaped dialogue cannot fit.
    let oversized = state
        .messages
        .iter()
        .filter(|row| !row.is_reasoning())
        .try_fold(MAX_BYTES, |left, row| left.checked_sub(row.text.len()))
        .is_none();
    if !oversized && let Some(frame) = try_saved_state_frame(state, try_state_frame) {
        return frame;
    }
    // Older saved journals may already use nearly the entire frame for
    // dialogue and attachments. Reasoning must not make them unreadable.
    let rows = state.messages.len();
    layout.remove_reasoning(
        &mut state.messages,
        &mut state.saved_replies,
        &mut state.saved_albums,
    );
    if state.messages.len() != rows {
        mask_saved_tokens(&mut state.messages, &mut state.todos);
    }
    if oversized {
        return recent_saved_frame(state);
    }
    if state.messages.len() != rows {
        if let Some(frame) = try_saved_state_frame(state, try_state_frame) {
            return frame;
        }
    }
    let has_timestamps = state.messages.iter().any(|row| row.timestamp.is_some());
    if (!state.saved_replies.is_empty() || !state.saved_albums.is_empty() || has_timestamps)
        && let Some(frame) = try_saved_state_frame(state, compact_saved_state_frame)
    {
        return frame;
    }
    if has_timestamps {
        // Send times must not make previously readable dialogue unavailable.
        for row in &mut state.messages {
            row.timestamp = None;
        }
        if let Some(frame) = try_saved_state_frame(state, compact_saved_state_frame) {
            return frame;
        }
    }
    recent_saved_frame(state)
}

// Resume needs the saved revision, not a copy of the entire journal. Keep
// only complete recent rows; the live owner pages history after attachment.
// The caller derives file grants from these same rows after encoding.
fn recent_saved_frame(state: &mut State) -> Utf8Bytes {
    state.notice = Some("Showing a recent preview. The full session is still saved.".into());
    let mut remaining = MAX_BYTES / 2;
    let mut keep = state
        .messages
        .iter()
        .rev()
        .take_while(|row| {
            if let Some(left) = remaining.checked_sub(row.text.len() + 64) {
                remaining = left;
                true
            } else {
                false
            }
        })
        .count();
    loop {
        let removed = state.messages.len() - keep;
        state.messages.drain(..removed);
        for ranges in [&mut state.saved_replies, &mut state.saved_albums] {
            ranges.retain_mut(|[first, last]| {
                if *first < removed {
                    return false;
                }
                *first -= removed;
                *last -= removed;
                true
            });
        }
        if !state.images.is_empty() {
            let sources = sessions::markdown_image_sources(files::texts(None, &state.messages));
            let visible = state
                .messages
                .iter()
                .filter(|m| m.role == "image")
                .map(|m| m.text.as_str())
                .collect::<std::collections::HashSet<_>>();
            Arc::make_mut(&mut state.images).retain(|src, value| {
                if sessions::attachment_hash(value).is_some() {
                    visible.contains(value.as_ref())
                        && (src == value.as_ref() || sources.contains(src))
                } else {
                    sources.contains(src)
                }
            });
        }
        if keep == 0 {
            state.todos.clear();
            state.notice = Some(
                "The latest message is too large to preview. The full session is still saved."
                    .into(),
            );
        }
        if let Some(frame) = try_state_frame(state) {
            return frame;
        }
        if keep == 0 {
            return oversized_state(state);
        }
        // JSON escaping, tool metadata and attachments also count on the wire.
        keep /= 2;
    }
}

fn try_saved_state_frame(
    state: &mut State,
    encode: impl Fn(&State) -> Option<Utf8Bytes>,
) -> Option<Utf8Bytes> {
    if let Some(frame) = encode(state) {
        return Some(frame);
    }
    if state.saved_albums.is_empty() {
        return None;
    }
    // Keep the existing transcript if only the new grouping data does not fit.
    let albums = std::mem::take(&mut state.saved_albums);
    if let Some(frame) = encode(state) {
        return Some(frame);
    }
    state.saved_albums = albums;
    None
}

fn compact_saved_state_frame(state: &State) -> Option<Utf8Bytes> {
    // Saved snapshots have no decision, stream or live controls. Omit nulls
    // before sacrificing dialogue at the legacy frame boundary.
    #[derive(serde::Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Saved<'a> {
        revision: &'a str,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        sleeping: bool,
        session: &'a Summary,
        messages: &'a [sessions::Message],
        #[serde(skip_serializing_if = "<[[usize; 2]]>::is_empty")]
        saved_replies: &'a [[usize; 2]],
        #[serde(skip_serializing_if = "<[[usize; 2]]>::is_empty")]
        saved_albums: &'a [[usize; 2]],
        #[serde(skip_serializing_if = "sessions::MarkdownImages::is_empty")]
        images: &'a sessions::MarkdownImages,
        #[serde(skip_serializing_if = "<[sessions::TodoPhase]>::is_empty")]
        todos: &'a [sessions::TodoPhase],
        commands: &'a [String],
        #[serde(skip_serializing_if = "Option::is_none")]
        notice: Option<&'a str>,
    }
    try_state_frame(&Saved {
        revision: &state.revision,
        sleeping: state.sleeping,
        session: &state.session,
        messages: &state.messages,
        saved_replies: &state.saved_replies,
        saved_albums: &state.saved_albums,
        images: &state.images,
        todos: &state.todos,
        commands: &state.commands,
        notice: state.notice.as_deref(),
    })
}

fn mask_saved_tokens(messages: &mut [sessions::Message], todos: &mut [sessions::TodoPhase]) {
    for name in ["OMP_BRIDGE_TOKEN", "OMP_HUB_TOKEN"] {
        if let Ok(token) = std::env::var(name)
            && !token.is_empty()
        {
            for row in &mut *messages {
                if row.role != "image" && row.text.contains(&token) {
                    row.text = row.text.replace(&token, "[redacted]");
                }
                if let Some(tool) = &mut row.tool {
                    if tool.id.contains(&token) {
                        tool.id.clear();
                    }
                    if let Some(handoff) = &mut tool.handoff {
                        for request in &mut handoff.requests {
                            if request.id.contains(&token) {
                                request.id.clear();
                            }
                            if request.title.contains(&token) {
                                request.title = request.title.replace(&token, "[redacted]");
                            }
                        }
                    }
                    for label in [&mut tool.target, &mut tool.intent]
                        .into_iter()
                        .chain(tool.started.as_mut())
                    {
                        if label.contains(&token) {
                            *label = label.replace(&token, "[redacted]");
                        }
                    }
                }
            }
            for phase in &mut *todos {
                if phase.name.contains(&token) {
                    phase.name = phase.name.replace(&token, "[redacted]");
                }
                for task in &mut phase.tasks {
                    if task.content.contains(&token) {
                        task.content = task.content.replace(&token, "[redacted]");
                    }
                    if let Some(links) = &mut task.links {
                        links.registered.take_if(|id| id.contains(&token));
                        links.completed.take_if(|id| id.contains(&token));
                        links.starts.retain(|id| !id.contains(&token));
                    }
                }
            }
        }
    }
}

fn state_frame(state: &State) -> Utf8Bytes {
    if let Some(frame) = try_state_frame(state) {
        return frame;
    }
    // Newly resolved screenshots must not make an answerable question disappear.
    if state.decision.as_ref().is_some_and(|d| !d.media.is_empty()) {
        let mut smaller = state.clone();
        for item in &mut smaller.decision.as_mut().unwrap().media {
            if let DecisionMedia::Image { label, .. } = item {
                *item = DecisionMedia::Unavailable {
                    label: std::mem::take(label),
                    source: Default::default(),
                };
            }
        }
        if let Some(frame) = try_state_frame(&smaller) {
            return frame;
        }
    }
    oversized_state(state)
}

fn try_state_frame(state: &impl serde::Serialize) -> Option<Utf8Bytes> {
    // The last partial reply can be newer than the last full state frame.
    let mut frame = Vec::from(br#"{"type":"state","state":"#);
    serde_json::to_writer(&mut frame, state).unwrap();
    frame.push(b'}');
    (frame.len() <= MAX_BYTES).then(|| String::from_utf8(frame).unwrap().into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{sync::mpsc, task::LocalSet};

    pub(super) fn state() -> State {
        State {
            revision: "owner".into(),
            cloneable: false,
            installation: false,
            rollout_capable: false,
            journal_revision: None,
            clone_checkpoint: false,
            sleep_capable: false,
            starting: false,
            sleeping: false,
            images: Default::default(),
            image_root: None,
            edit_history: false,
            turns: false,
            receipts: None,
            dialog: None,
            history: None,
            branch: String::new(),
            controls: None,
            policy: None,
            session: Summary {
                id: "a".into(),
                title: "Example".into(),
                project: "/work".into(),
                busy: false,
                live: true,
                managed: false,
                manageable: false,
                forkable: false,
            },
            messages: vec![],
            saved_replies: vec![],
            saved_albums: vec![],
            shared_folders: vec![],
            todos: vec![],
            commands: vec![],
            notice: None,
            context: None,
            compacted_at: None,
            compaction_notice: None,
            provider_rows: Vec::new(),
            reasoning: Vec::new(),
            command_preview: None,
            stream: None,
            decision: None,
        }
    }

    struct FileFixture(PathBuf);

    impl FileFixture {
        fn new() -> Self {
            let path = std::fs::canonicalize(std::env::temp_dir())
                .unwrap()
                .join(Uuid::new_v4().to_string());
            std::fs::create_dir_all(path.join("workspace")).unwrap();
            Self(path)
        }

        fn workspace(&self) -> PathBuf {
            self.0.join("workspace")
        }

        fn put(&self, name: &str) {
            std::fs::write(self.workspace().join(name), "file bytes").unwrap();
        }
    }

    impl Drop for FileFixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn file_state(hub: &mut Hub, bridge: PeerId, state: &State, root: Option<&Path>) {
        let mut frame = serde_json::to_value(Server::State {
            state: state.clone(),
        })
        .unwrap();
        if let Some(root) = root {
            frame["state"]["imageRoot"] = serde_json::json!(root);
        }
        assert!(hub.receive(bridge, &frame.to_string()));
    }

    fn file_request(hub: &mut Hub, client: PeerId, request: &str, branch: &str, target: &str) {
        let frame = serde_json::json!({
            "type":"file", "id":"a", "request":request, "branch":branch, "target":target,
        });
        assert!(hub.receive(client, &frame.to_string()));
    }

    async fn file_response(
        client: &mut mpsc::Receiver<Utf8Bytes>,
        key: &str,
        value: &str,
    ) -> Server {
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            loop {
                let frame = client.recv().await.unwrap();
                let message: serde_json::Value = serde_json::from_str(&frame).unwrap();
                if message[key] == value {
                    return serde_json::from_value(message).unwrap();
                }
            }
        })
        .await
        .expect("missing file test response")
    }

    const TEST_ARTIFACT_BYTES: u64 = 17 * 1024 * 1024 + 2;

    fn send_client(hub: &mut Hub, peer: PeerId, message: Client) {
        assert!(hub.receive(peer, &serde_json::to_string(&message).unwrap()));
    }

    fn download_link(hub: &mut Hub, peer: PeerId, request: &str, branch: &str, target: &str) {
        send_client(
            hub,
            peer,
            Client::File {
                id: "a".into(),
                request: request.into(),
                branch: branch.into(),
                target: target.into(),
                download: true,
            },
        );
    }

    fn download_ack(hub: &mut Hub, peer: PeerId, request: &str, offset: Option<u64>) {
        send_client(
            hub,
            peer,
            Client::DownloadNext {
                request: request.into(),
                offset,
            },
        );
    }

    fn artifact(path: &Path) -> String {
        use omp_core::protocol::DOWNLOAD_CHUNK;
        use std::{
            fmt::Write as _,
            io::{Seek, SeekFrom, Write},
        };

        let mut file = std::fs::File::create(path).unwrap();
        file.set_len(TEST_ARTIFACT_BYTES).unwrap();
        let zeros = vec![0; DOWNLOAD_CHUNK - 1];
        let mut expected = ring::digest::Context::new(&ring::digest::SHA256);
        for (index, offset) in (0..TEST_ARTIFACT_BYTES).step_by(DOWNLOAD_CHUNK).enumerate() {
            let marker = index as u8 + 0xa0;
            let len = (TEST_ARTIFACT_BYTES - offset).min(DOWNLOAD_CHUNK as u64) as usize;
            file.seek(SeekFrom::Start(offset)).unwrap();
            file.write_all(&[marker]).unwrap();
            expected.update(&[marker]);
            expected.update(&zeros[..len - 1]);
        }
        let mut hash = String::with_capacity(64);
        for byte in expected.finish().as_ref() {
            write!(hash, "{byte:02x}").unwrap();
        }
        hash
    }

    async fn receive_artifact(
        hub: &Rc<RefCell<Hub>>,
        peer: PeerId,
        frames: &mut mpsc::Receiver<Utf8Bytes>,
        request: &str,
        expected_hash: &str,
    ) {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        use omp_core::protocol::DOWNLOAD_CHUNK;

        for (index, expected_offset) in (0..TEST_ARTIFACT_BYTES).step_by(DOWNLOAD_CHUNK).enumerate()
        {
            let response = file_response(frames, "request", request).await;
            let Server::Download {
                name,
                size,
                offset,
                data,
                sha256,
                ..
            } = response
            else {
                panic!("expected a download chunk at {expected_offset}");
            };
            assert_eq!(name, "build.bin");
            assert_eq!(size, TEST_ARTIFACT_BYTES);
            assert_eq!(offset, expected_offset);
            assert_eq!(sha256, expected_hash);
            let bytes = STANDARD.decode(data).unwrap();
            assert_eq!(
                bytes.len() as u64,
                (size - offset).min(DOWNLOAD_CHUNK as u64)
            );
            assert_eq!(bytes[0], index as u8 + 0xa0);
            assert!(bytes[1..].iter().all(|&byte| byte == 0));
            let next = offset + bytes.len() as u64;
            if next < size {
                download_ack(&mut hub.borrow_mut(), peer, request, Some(next));
            }
        }
    }

    #[tokio::test]
    async fn large_linked_build_downloads_in_checked_chunks_without_raising_preview_limit() {
        LocalSet::new()
            .run_until(async {
                let fixture = FileFixture::new();
                let root = fixture.workspace();
                let expected_hash = artifact(&root.join("build.bin"));
                fixture.put("unlinked.bin");
                let hub = Hub::new(fixture.0.join("catalog"), None);
                let (tx, _bridge_frames) = mpsc::channel(16);
                let bridge = hub.borrow_mut().join(Role::Bridge, tx);
                let (tx, mut frames) = mpsc::channel(16);
                let client = hub.borrow_mut().join(Role::Client, tx);
                let mut live = state();
                live.branch = "build-branch".into();
                live.stream = Some("[Build](build.bin)".into());
                file_state(&mut hub.borrow_mut(), bridge, &live, Some(&root));
                hub.borrow_mut().open(client, "a".into(), false);
                file_response(&mut frames, "type", "state").await;

                file_request(
                    &mut hub.borrow_mut(),
                    client,
                    "preview",
                    &live.branch,
                    "build.bin",
                );
                assert!(matches!(
                    file_response(&mut frames, "request", "preview").await,
                    Server::Result { error: Some(error), .. } if error == files::LARGE_PREVIEW
                ));
                download_link(
                    &mut hub.borrow_mut(),
                    client,
                    "unlinked",
                    &live.branch,
                    "unlinked.bin",
                );
                assert!(matches!(
                    file_response(&mut frames, "request", "unlinked").await,
                    Server::DownloadError { .. }
                ));
                download_link(
                    &mut hub.borrow_mut(),
                    client,
                    "build",
                    &live.branch,
                    "build.bin",
                );
                receive_artifact(&hub, client, &mut frames, "build", &expected_hash).await;
            })
            .await;
    }

    #[tokio::test]
    async fn large_explorer_build_download_requires_pairing_approval_and_an_open_query() {
        use omp_core::explorer::{Query, Reply};
        use omp_core::protocol::DOWNLOAD_CHUNK;

        LocalSet::new().run_until(async {
            let fixture = FileFixture::new();
            let workspace = fixture.workspace();
            let project = workspace.to_str().unwrap();
            let expected_hash = artifact(&workspace.join("build.bin"));
            let root = fixture.0.join("sessions");
            std::fs::create_dir_all(root.join(".companion-owners")).unwrap();
            let manager = Manager::for_test(
                &root, std::env::current_exe().unwrap(), fixture.0.clone(), workspace.clone(),
            ).unwrap();
            let hub = Hub::new(root, None);
            hub.borrow_mut().manager = Some(Arc::new(manager));
            let (revoke, token) = watch::channel(());
            let (tx, mut frames) = mpsc::channel(16);
            let paired = hub.borrow_mut().join_socket(Role::Client, tx, Some(token), None);
            let (tx, mut other_frames) = mpsc::channel(16);
            let shared = hub.borrow_mut().join(Role::Client, tx);
            file_response(&mut frames, "type", "list").await;
            file_response(&mut other_frames, "type", "list").await;
            let send = |peer, request: &str, project: &str, query, download| {
                send_client(&mut hub.borrow_mut(), peer, Client::Explorer {
                    request: request.into(), project: project.into(), id: "a".into(),
                    branch: String::new(), query, download,
                });
            };
            let open = || Query::Open { path: "build.bin".into() };
            send(shared, "unpaired", project, open(), true);
            assert!(matches!(
                file_response(&mut other_frames, "request", "unpaired").await,
                Server::Explorer { reply: Reply::Error { .. }, .. }
            ));
            for (request, project, query) in [
                ("unapproved", fixture.0.to_str().unwrap(), open()),
                ("not-open", project, Query::Refs),
                ("private", project, Query::Open { path: ".env".into() }),
            ] {
                send(paired, request, project, query, true);
                assert!(matches!(
                    file_response(&mut frames, "request", request).await,
                    Server::Explorer { reply: Reply::Error { .. }, .. }
                ));
            }
            send(paired, "preview", project, open(), false);
            assert!(matches!(
                file_response(&mut frames, "request", "preview").await,
                Server::Explorer { reply: Reply::Error { message }, .. } if message == files::LARGE_PREVIEW
            ));
            send(paired, "explorer-build", project, open(), true);
            receive_artifact(&hub, paired, &mut frames, "explorer-build", &expected_hash).await;

            send(paired, "revoked-download", project, open(), true);
            assert!(matches!(
                file_response(&mut frames, "request", "revoked-download").await,
                Server::Download { offset: 0, .. }
            ));
            revoke.send(()).unwrap();
            download_ack(&mut hub.borrow_mut(), paired, "revoked-download", Some(DOWNLOAD_CHUNK as u64));
            assert!(matches!(
                file_response(&mut frames, "request", "revoked-download").await,
                Server::DownloadError { .. }
            ));
        }).await;
    }

    #[tokio::test]
    async fn download_denies_credentials_split_between_chunks_before_sending_any_bytes() {
        use omp_core::protocol::DOWNLOAD_CHUNK;
        use std::io::{Seek, SeekFrom, Write};

        LocalSet::new()
            .run_until(async {
                let fixture = FileFixture::new();
                let root = fixture.workspace();
                let device_token = format!("ompdevice{}", "f".repeat(64));
                for (name, start, needle) in [
                    (
                        "key-data.bin",
                        DOWNLOAD_CHUNK - 6,
                        b" PRIVATE KEY-----".as_slice(),
                    ),
                    (
                        "device-data.bin",
                        DOWNLOAD_CHUNK - 12,
                        device_token.as_bytes(),
                    ),
                ] {
                    let mut file = std::fs::File::create(root.join(name)).unwrap();
                    file.seek(SeekFrom::Start(start as u64)).unwrap();
                    file.write_all(needle).unwrap();
                }
                let hub = Hub::new(fixture.0.join("catalog"), None);
                let (tx, _bridge_frames) = mpsc::channel(16);
                let bridge = hub.borrow_mut().join(Role::Bridge, tx);
                let (tx, mut frames) = mpsc::channel(16);
                let client = hub.borrow_mut().join(Role::Client, tx);
                let mut live = state();
                live.branch = "branch".into();
                live.stream = Some("[Key](key-data.bin) [Device](device-data.bin)".into());
                file_state(&mut hub.borrow_mut(), bridge, &live, Some(&root));
                hub.borrow_mut().open(client, "a".into(), false);
                file_response(&mut frames, "type", "state").await;
                for name in ["key-data.bin", "device-data.bin"] {
                    download_link(&mut hub.borrow_mut(), client, name, &live.branch, name);
                    assert!(matches!(
                        file_response(&mut frames, "request", name).await,
                        Server::DownloadError { error, .. } if error == FILE_UNAVAILABLE
                    ));
                }
            })
            .await;
    }

    #[tokio::test]
    async fn download_rejects_wrong_offsets_stale_branches_and_changed_bytes_after_preflight() {
        use omp_core::protocol::DOWNLOAD_CHUNK;
        use std::{
            fs::{File, FileTimes, OpenOptions},
            io::{Seek, SeekFrom, Write},
        };

        LocalSet::new().run_until(async {
            let fixture = FileFixture::new();
            let root = fixture.workspace();
            let path = root.join("build.bin");
            let chunk = DOWNLOAD_CHUNK as u64;
            File::create(&path).unwrap().set_len(chunk + 32).unwrap();
            File::create(root.join("empty.bin")).unwrap();
            let hub = Hub::new(fixture.0.join("catalog"), None);
            let (tx, _bridge_frames) = mpsc::channel(16);
            let bridge = hub.borrow_mut().join(Role::Bridge, tx);
            let (tx, mut frames) = mpsc::channel(16);
            let client = hub.borrow_mut().join(Role::Client, tx);
            let mut live = state();
            live.branch = "branch".into();
            live.stream = Some("[Build](build.bin) [Empty](empty.bin)".into());
            file_state(&mut hub.borrow_mut(), bridge, &live, Some(&root));
            hub.borrow_mut().open(client, "a".into(), false);
            file_response(&mut frames, "type", "state").await;

            download_link(&mut hub.borrow_mut(), client, "bad-offset", &live.branch, "build.bin");
            assert!(matches!(file_response(&mut frames, "request", "bad-offset").await, Server::Download { offset: 0, .. }));
            // Duplicate requests do not replace the current file or emit a conflicting answer.
            download_link(&mut hub.borrow_mut(), client, "bad-offset", &live.branch, "empty.bin");
            file_request(&mut hub.borrow_mut(), client, "bad-offset", &live.branch, "empty.bin");
            download_ack(&mut hub.borrow_mut(), client, "unrelated", Some(chunk));
            download_ack(&mut hub.borrow_mut(), client, "bad-offset", Some(0));
            assert!(matches!(file_response(&mut frames, "request", "bad-offset").await, Server::DownloadError { error, .. } if error.contains("offset")));

            download_link(&mut hub.borrow_mut(), client, "cancelled", &live.branch, "build.bin");
            assert!(matches!(file_response(&mut frames, "request", "cancelled").await, Server::Download { offset: 0, .. }));
            download_ack(&mut hub.borrow_mut(), client, "cancelled", None);
            download_ack(&mut hub.borrow_mut(), client, "cancelled", Some(chunk));
            download_link(&mut hub.borrow_mut(), client, "empty", &live.branch, "empty.bin");
            assert!(matches!(file_response(&mut frames, "request", "empty").await,
                Server::Download { size: 0, offset: 0, data, sha256, .. }
                    if data.is_empty() && sha256 == sessions::image_blob_id(b"")));

            download_link(&mut hub.borrow_mut(), client, "scope", &live.branch, "build.bin");
            assert!(matches!(file_response(&mut frames, "request", "scope").await, Server::Download { offset: 0, .. }));
            let mut other = live.clone();
            other.branch = "another-branch".into();
            {
                let mut hub = hub.borrow_mut();
                file_state(&mut hub, bridge, &other, Some(&root));
                file_state(&mut hub, bridge, &live, Some(&root));
                download_ack(&mut hub, client, "scope", Some(chunk));
            }
            assert!(matches!(file_response(&mut frames, "request", "scope").await,
                Server::DownloadError { error, .. } if error == FILE_CHANGED));
            file_response(&mut frames, "type", "state").await;
            file_response(&mut frames, "type", "state").await;

            download_link(&mut hub.borrow_mut(), client, "selection", &live.branch, "build.bin");
            assert!(matches!(file_response(&mut frames, "request", "selection").await, Server::Download { offset: 0, .. }));
            hub.borrow_mut().open(client, "a".into(), false);
            download_ack(&mut hub.borrow_mut(), client, "selection", Some(chunk));
            assert!(matches!(file_response(&mut frames, "request", "selection").await,
                Server::DownloadError { error, .. } if error == FILE_CHANGED));
            file_response(&mut frames, "type", "state").await;

            download_link(&mut hub.borrow_mut(), client, "mutated", &live.branch, "build.bin");
            assert!(matches!(file_response(&mut frames, "request", "mutated").await, Server::Download { offset: 0, .. }));
            let mut file = OpenOptions::new().write(true).open(path).unwrap();
            let modified = file.metadata().unwrap().modified().unwrap();
            file.seek(SeekFrom::Start(chunk)).unwrap();
            file.write_all(b" PRIVATE KEY-----").unwrap();
            file.set_times(FileTimes::new().set_modified(modified)).unwrap();
            download_ack(&mut hub.borrow_mut(), client, "mutated", Some(chunk));
            assert!(matches!(file_response(&mut frames, "request", "mutated").await,
                Server::DownloadError { error, .. } if error.contains("file or workspace changed")));
        }).await;
    }

    #[tokio::test]
    async fn approval_review_binds_the_paired_reader_and_pending_decision() {
        use serde_json::{Value, json};
        LocalSet::new().run_until(async {
            let fixture = FileFixture::new();
            let hub = Hub::new(fixture.0.join("sessions"), None);
            let (tx, mut bridge) = mpsc::channel(16);
            let owner = hub.borrow_mut().join(Role::Bridge, tx);
            let (tx, mut frames) = mpsc::channel(32);
            let (_guard, revoked) = watch::channel(());
            let client = hub.borrow_mut().join_socket(Role::Client, tx, Some(revoked), None);
            let (tx, mut shared_frames) = mpsc::channel(32);
            let shared = hub.borrow_mut().join(Role::Client, tx);
            let send = |peer, msg: Value| assert!(hub.borrow_mut().receive(peer, &msg.to_string()));
            send(owner, json!({"type":"state","state":{
                "revision":"v1","session":{"id":"a","title":"Build","project":fixture.workspace(),"live":true,"busy":true},
                "messages":[],"commands":[],"decision":{"id":"one","title":"Approval requested",
                "options":["Deny","Allow once"],"review":{"action":"Build","purpose":"Test","risk":"Unknown",
                "command":"make","source":"Arbalest","reviewer":"Test","recommendation":"ask","inspected":[],
                "instructions":[],"suggestion":"","turns":[],"busy":false,"scopes":["chat"],"revision":"r"}}}}));
            for peer in [shared, client] {
                send(peer, json!({"type":"open","id":"a"}));
            }
            let ask = |request: &str, decision: &str| json!({"type":"review","id":"a","decision":decision,
                "request":request,"action":{"op":"ask","text":"What changes?"}});
            send(shared, ask("shared", "one"));
            send(client, ask("stale", "old"));
            assert!(matches!(file_response(&mut shared_frames, "request", "shared").await, Server::Result {error:Some(_),..}));
            assert!(matches!(file_response(&mut frames, "request", "stale").await, Server::Result {error:Some(_),..}));
            assert!(bridge.try_recv().is_err());
            send(client, ask("valid", "one"));
            let forwarded: Value = serde_json::from_str(&bridge.try_recv().unwrap()).unwrap();
            assert_eq!(forwarded["type"], "review");
            assert_ne!(forwarded["request"], "valid");
            send(owner, json!({"type":"result","id":"a","request":forwarded["request"]}));
            assert!(matches!(file_response(&mut frames, "request", "valid").await, Server::Result {error:None,..}));
            send(client, json!({"type":"answer","id":"a","request":"manual","decision":"one","choice":0}));
            let answer: Value = serde_json::from_str(&bridge.try_recv().unwrap()).unwrap();
            assert_eq!(answer["choice"], 0);
        }).await;
    }

    #[tokio::test]
    async fn proposed_launch_requires_a_paired_device_and_original_workspace() {
        use serde_json::{Value, json};
        use std::{fs, os::unix::fs::PermissionsExt};

        LocalSet::new().run_until(async {
            let fixture = FileFixture::new();
            let root = fixture.0.join("sessions");
            fs::create_dir_all(root.join(".companion-owners")).unwrap();
            let executable = fixture.0.join("omp");
            fs::write(&executable, r#"#!/bin/sh
test "$1" = "--companion-lifecycle" && test "$2" = "start" || exit 1
printf '%s\n' "$OMP_COMPANION_MANAGED_CWD" >> "${0%/*}/starts"
cat > "${0%/*}/prompt"
printf '{"result":"child"}\n'
"#).unwrap();
            fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
            let manager = Manager::for_test(&root, executable.clone(), fixture.0.clone(), fixture.workspace()).unwrap();
            let hub = Hub::new(root, None);
            hub.borrow_mut().manager = Some(manager.into());
            let (tx, mut bridge) = mpsc::channel(16);
            let owner = hub.borrow_mut().join(Role::Bridge, tx);
            let (tx, mut frames) = mpsc::channel(64);
            let (revocation, revoked) = watch::channel(());
            let client = hub.borrow_mut().join_socket(Role::Client, tx, Some(revoked), None);
            let (tx, mut other_frames) = mpsc::channel(64);
            let (_other_revocation, other_revoked) = watch::channel(());
            let other = hub.borrow_mut().join_socket(Role::Client, tx, Some(other_revoked), None);
            let (tx, mut shared_frames) = mpsc::channel(64);
            let shared = hub.borrow_mut().join(Role::Client, tx);

            let send = |peer, msg: &Value| assert!(hub.borrow_mut().receive(peer, &msg.to_string()));
            let read = |rx: &mut mpsc::Receiver<Utf8Bytes>| -> Value {
                serde_json::from_str(&rx.try_recv().unwrap()).unwrap()
            };
            let launch = |request: &str, choice| json!({
                "type":"launch", "id":"a", "request":request, "decision":"proposal",
                "choice":choice, "text":"First line\nSecond line"
            });
            let result = |key: &Value| json!({"type":"result", "id":"a", "request":key});
            let mut live = json!({"type":"state", "state":{
                "revision":"live", "session":{
                    "id":"a", "title":"Source", "project":fixture.workspace(), "live":true, "busy":true
                },
                "messages":[], "commands":[], "decision":{
                    "id":"proposal", "launch":true, "title":"New session",
                    "options":["Decline","Request revision","Approve and start"],
                    "input":{"value":"Initial prompt","multiline":true}
                }
            }});
            let proposal = live["state"]["decision"].clone();
            send(owner, &live);
            assert!(bridge.try_recv().is_err(), "old bridges must not receive unknown frames");
            live["state"]["installation"] = json!(true);
            send(owner, &live);
            assert_eq!(read(&mut bridge), json!({
                "type":"installation", "id":"a", "executable":executable, "launch":true, "handoffs":false
            }));
            send(owner, &live);
            assert!(bridge.try_recv().is_err());
            for peer in [client, other, shared] {
                send(peer, &json!({"type":"open", "id":"a"}));
            }
            while let Ok(frame) = frames.try_recv() {
                let frame: Value = serde_json::from_str(&frame).unwrap();
                assert_ne!(frame["type"], "installation");
                assert_ne!(frame["state"]["installation"], true);
                assert!(frame.get("executable").is_none());
            }

            send(shared, &launch("shared-token", 2));
            assert!(matches!(
                file_response(&mut shared_frames, "request", "shared-token").await,
                Server::Result { error:Some(_), .. }
            ));
            assert!(bridge.try_recv().is_err());
            assert!(!fixture.0.join("starts").exists());

            let mut legacy_answer = launch("legacy-answer", 2);
            legacy_answer["type"] = json!("answer");
            send(client, &legacy_answer);
            send(client, &launch("not-approval", 1));
            let mut unexpected = launch("settings-on-old-proposal", 2);
            unexpected["settings"] = json!({"model":"provider/model"});
            send(client, &unexpected);
            for request in ["legacy-answer", "not-approval", "settings-on-old-proposal"] {
                assert!(matches!(
                    file_response(&mut frames, "request", request).await, Server::Result { error:Some(_), .. }
                ));
            }
            assert!(bridge.try_recv().is_err());

            send(client, &json!({"type":"answer", "id":"a", "request":"revise", "decision":"proposal", "choice":1}));
            let revision = read(&mut bridge);
            assert_eq!(revision["type"], "answer");
            send(owner, &result(&revision["request"]));

            send(client, &launch("moved", 2));
            let stale = read(&mut bridge);
            live["state"]["session"]["project"] = json!(fixture.0);
            send(owner, &live);
            assert_eq!(read(&mut bridge)["launch"], false);
            send(other, &launch("unapproved", 2));
            assert!(matches!(
                file_response(&mut other_frames, "request", "unapproved").await, Server::Result { error:Some(_), .. }
            ));
            live["state"]["session"]["project"] = json!(fixture.workspace());
            send(owner, &live);
            assert_eq!(read(&mut bridge)["launch"], true);
            // Even an explicitly unclaimed refusal is final if the terminal
            // changed workspace and then returned to the same open proposal.
            send(owner, &json!({
                "type":"result", "id":"a", "request":stale["request"],
                "error":"Invalid starting prompt", "retryable":true
            }));
            assert!(read(&mut bridge)["error"].is_string());
            assert!(matches!(
                file_response(&mut frames, "request", "moved").await, Server::Launched { session:None, error:Some(_), .. }
            ));
            assert!(!fixture.0.join("starts").exists());

            send(client, &launch("retired", 2));
            let retired = read(&mut bridge);
            live["state"]["decision"] = Value::Null;
            send(owner, &live);
            send(owner, &json!({
                "type":"result", "id":"a", "request":retired["request"],
                "error":"Invalid starting prompt", "retryable":true
            }));
            assert_eq!(read(&mut bridge)["type"], "launched");
            assert!(matches!(
                file_response(&mut frames, "request", "retired").await,
                Server::Launched { session:None, error:Some(_), .. }
            ));

            live["state"]["decision"] = proposal.clone();
            live["state"]["decision"]["id"] = json!("second");
            send(owner, &live);
            let mut approved = launch("approved", 2);
            approved["decision"] = json!("second");
            let mut forged = approved.clone();
            forged["project"] = json!(fixture.0);
            send(other, &forged);
            let routed = read(&mut bridge);
            let key = routed["request"].clone();
            assert_ne!(key, approved["request"]);
            approved["request"] = key.clone();
            assert_eq!(routed, approved);
            let mut second = approved.clone();
            second["request"] = json!("too-late");
            send(client, &second);
            assert!(matches!(
                file_response(&mut frames, "request", "too-late").await, Server::Result { error:Some(_), .. }
            ));
            assert!(bridge.try_recv().is_err());
            assert!(!fixture.0.join("starts").exists());

            live["state"]["decision"] = Value::Null;
            send(owner, &live);
            let (tx, _wrong_bridge) = mpsc::channel(8);
            let wrong_owner = hub.borrow_mut().join(Role::Bridge, tx);
            let mut wrong_result = result(&key);
            wrong_result["error"] = json!("Wrong terminal");
            send(wrong_owner, &wrong_result);
            send(owner, &result(&key));
            send(owner, &result(&key));
            let reply = file_response(&mut other_frames, "request", "approved").await;
            assert!(matches!(reply, Server::Launched { id, session:Some(child), error:None, .. } if id == "a" && child == "child"));
            assert_eq!(read(&mut bridge), json!({"type":"launched", "id":"a", "request":key, "session":"child"}));
            assert!(bridge.try_recv().is_err());
            assert_eq!(fs::read_to_string(fixture.0.join("starts")).unwrap(), format!("{}\n", fixture.workspace().display()));
            assert_eq!(
                serde_json::from_slice::<Value>(&fs::read(fixture.0.join("prompt")).unwrap()).unwrap(),
                json!({"prompt":"First line\nSecond line"})
            );

            live["state"]["decision"] = proposal;
            live["state"]["decision"]["id"] = json!("third");
            send(owner, &live);
            let mut revoked_launch = launch("revoked", 2);
            revoked_launch["decision"] = json!("third");
            send(client, &revoked_launch);
            let revoked_request = read(&mut bridge);
            revocation.send(()).unwrap();
            live["state"]["decision"] = Value::Null;
            send(owner, &live);
            send(owner, &result(&revoked_request["request"]));
            let refused = read(&mut bridge);
            assert_eq!(refused["request"], revoked_request["request"]);
            assert!(refused["error"].is_string());
            assert_eq!(fs::read_to_string(fixture.0.join("starts")).unwrap().lines().count(), 1);
        }).await;
    }

    #[tokio::test]
    async fn proposed_launch_uses_only_the_owners_approved_folder_and_model_settings() {
        use serde_json::{Value, json};
        use std::{
            fs,
            os::unix::fs::{PermissionsExt, symlink},
            sync::{Mutex, mpsc as blocking},
        };

        LocalSet::new().run_until(async {
            let fixture = FileFixture::new();
            let root = fixture.0.join("sessions");
            fs::create_dir_all(root.join(".companion-owners")).unwrap();
            let executable = fixture.0.join("omp");
            fs::write(&executable, r#"#!/bin/sh
test "$#" -eq 4 && test "$1" = "--companion-lifecycle" && test "$2" = "start" || exit 1
test -z "$3" && test -z "$4" || exit 1
printf '%s\n' "$OMP_COMPANION_MANAGED_CWD" >> "${0%/*}/starts"
cat > "${0%/*}/stdin"
printf '{"result":"child"}\n'
"#).unwrap();
            fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();

            let workspace = fixture.workspace();
            let source = workspace.join("components");
            let child = source.join("chat ui/worker");
            fs::create_dir_all(&child).unwrap();
            symlink(&child, source.join("alias")).unwrap();
            let workspace = workspace.to_str().unwrap();
            let source = source.to_str().unwrap();
            let child = child.to_str().unwrap();
            let manager = Manager::for_test(
                &root, executable.clone(), fixture.0.clone(), PathBuf::from(workspace),
            ).unwrap();
            let (updated, _) = manager.prepare_folder(workspace, "components", || true).unwrap();
            let mut manager = updated.unwrap();
            let (staged, staging) = oneshot::channel();
            let (release, held) = blocking::channel();
            let gate = Mutex::new(Some((staged, held)));
            manager.folder_staged = Some(Arc::new(move || {
                if let Some((staged, held)) = gate.lock().unwrap().take() {
                    staged.send(()).unwrap();
                    let _ = held.recv_timeout(Duration::from_secs(2));
                }
            }));
            let hub = Hub::new(root.clone(), None);
            hub.borrow_mut().manager = Some(manager.into());
            let (tx, mut bridge) = mpsc::channel(16);
            let owner = hub.borrow_mut().join(Role::Bridge, tx);
            let (tx, mut frames) = mpsc::channel(64);
            let (_revocation, revoked) = watch::channel(());
            let client = hub.borrow_mut().join_socket(Role::Client, tx, Some(revoked), None);
            let send = |peer, message: &Value| assert!(hub.borrow_mut().receive(peer, &message.to_string()));
            let routed = |bridge: &mut mpsc::Receiver<Utf8Bytes>| -> Value {
                serde_json::from_str(&bridge.try_recv().unwrap()).unwrap()
            };

            let decision = json!({
                "id":"proposal", "launch":true, "title":"New session",
                "options":["Decline","Approve and start"],
                "input":{"value":"Proposed prompt","multiline":true},
                "proposal":{
                    "settings":{"path":"suggested","model":"provider/current","effort":"low"},
                    "models":[
                        {"id":"provider/current","window":1024,"levels":["low"]},
                        {"id":"provider/other","window":2048,"levels":["high"]},
                        {"id":"air/offline","window":0,"levels":[],"unavailable":"Not configured"}
                    ],
                    "current":"provider/current"
                }
            });
            let mut live = json!({"type":"state", "state":{
                "revision":"live", "installation":true,
                "session":{"id":"a","title":"Source","project":source,"live":true,"busy":true},
                "messages":[], "commands":[], "decision":decision
            }});
            send(owner, &live);
            assert_eq!(routed(&mut bridge)["launch"], true);
            send(client, &json!({"type":"open", "id":"a"}));
            let launch = |request: &str| json!({
                "type":"launch","id":"a","request":request,"decision":"proposal",
                "choice":1,"text":"Approved prompt\nSecond line"
            });
            let configured = |request: &str, settings: Value| {
                let mut launch = launch(request);
                launch["settings"] = settings;
                launch
            };
            send(client, &launch("stripped"));
            for (request, settings) in [
                ("traversal", json!({"path":"../outside"})),
                ("inexact-model", json!({"model":"other"})),
                ("unavailable-model", json!({"model":"air/offline"})),
                ("wrong-effort", json!({"model":"provider/other","effort":"low"})),
            ] {
                send(client, &configured(request, settings));
            }
            for request in ["stripped", "traversal", "inexact-model", "unavailable-model", "wrong-effort"] {
                assert!(matches!(
                    file_response(&mut frames, "request", request).await,
                    Server::Result { error: Some(_), .. }
                ));
            }
            assert!(bridge.try_recv().is_err());

            send(client, &configured("effort-only", json!({"path":"","effort":"low"})));
            let effort_only = routed(&mut bridge);
            assert_eq!(effort_only["settings"], json!({"model":"provider/current","effort":"low"}));
            send(owner, &json!({
                "type":"result","id":"a","request":effort_only["request"],"error":"Proposal not accepted"
            }));
            assert_eq!(routed(&mut bridge)["type"], "launched");
            assert!(matches!(
                file_response(&mut frames, "request", "effort-only").await,
                Server::Launched { session: None, error: Some(_), .. }
            ));

            send(client, &configured("symlink", json!({"path":"alias"})));
            let alias = routed(&mut bridge);
            live["state"]["decision"] = Value::Null;
            send(owner, &live);
            send(owner, &json!({"type":"result","id":"a","request":alias["request"]}));
            assert!(matches!(
                file_response(&mut frames, "request", "symlink").await,
                Server::Launched { session: None, error: Some(_), .. }
            ));
            assert_eq!(routed(&mut bridge)["request"], alias["request"]);
            assert!(!fixture.0.join("starts").exists());

            let (tx, mut observer_frames) = mpsc::channel(64);
            let (_observer_revocation, observer_revoked) = watch::channel(());
            hub.borrow_mut().join_socket(Role::Client, tx, Some(observer_revoked), None);
            assert!(matches!(
                file_response(&mut observer_frames, "type", "management").await,
                Server::Management { folders: Some(folders), .. } if !folders.contains_key(child)
            ));
            live["state"]["decision"] = decision.clone();
            send(owner, &live);
            send(client, &configured("stale-folder", json!({"path":"chat ui/worker"})));
            let stale = routed(&mut bridge);
            live["state"]["decision"] = Value::Null;
            send(owner, &live);
            send(owner, &json!({"type":"result","id":"a","request":stale["request"]}));
            tokio::time::timeout(Duration::from_secs(2), staging)
                .await.unwrap().unwrap();
            // The folder preparation completed on the original socket. Switch
            // sessions and back before letting the staged registration return.
            live["state"]["session"]["id"] = json!("b");
            send(owner, &live);
            assert_eq!(routed(&mut bridge)["id"], "b");
            live["state"]["session"]["id"] = json!("a");
            send(owner, &live);
            assert_eq!(routed(&mut bridge)["id"], "a");
            release.send(()).unwrap();
            assert!(matches!(
                file_response(&mut frames, "request", "stale-folder").await,
                Server::Launched { session: None, error: Some(_), .. }
            ));
            assert_eq!(routed(&mut bridge)["request"], stale["request"]);
            assert!(!fixture.0.join("starts").exists());
            while let Ok(frame) = observer_frames.try_recv() {
                if let Server::Management { folders: Some(folders), .. } = serde_json::from_str(&frame).unwrap() {
                    assert!(!folders.contains_key(child));
                }
            }
            for manager in [
                hub.borrow().manager.clone().unwrap(),
                Manager::for_test(&root, executable, fixture.0.clone(), fixture.workspace()).unwrap().into(),
            ] {
                assert!(!manager.folder_roots().contains_key(child));
                assert_eq!(manager.folder_roots()[source], workspace);
            }

            live["state"]["decision"] = decision;
            live["state"]["decision"]["id"] = json!("next");
            send(owner, &live);
            send(client, &json!({
                "type":"launch","id":"a","request":"masked","decision":"next",
                "choice":1,"text":"Approved prompt","settings":{"path":"private"}
            }));
            let masked = routed(&mut bridge);
            let refusal = "Remove private or unsupported text from the folder path.";
            send(owner, &json!({
                "type":"result","id":"a","request":masked["request"],"error":refusal,"retryable":true
            }));
            assert!(matches!(
                file_response(&mut frames, "request", "masked").await,
                Server::Result { error: Some(error), .. } if error == refusal
            ));
            assert!(bridge.try_recv().is_err());
            let mut approved = configured("edited", json!({
                "path":"chat ui/worker","model":"provider/other","effort":"high"
            }));
            approved["decision"] = json!("next");
            send(client, &approved);
            let launch = routed(&mut bridge);
            approved["request"] = launch["request"].clone();
            assert_eq!(launch, approved);
            assert!(!fixture.0.join("starts").exists());
            assert!(!hub.borrow().manager.as_ref().unwrap().folder_roots().contains_key(child));

            live["state"]["decision"] = Value::Null;
            send(owner, &live);
            send(owner, &json!({"type":"result","id":"a","request":launch["request"]}));
            assert!(matches!(
                file_response(&mut frames, "request", "edited").await,
                Server::Launched { session: Some(id), error: None, .. } if id == "child"
            ));
            assert_eq!(fs::read_to_string(fixture.0.join("starts")).unwrap(), format!("{child}\n"));
            assert_eq!(
                serde_json::from_slice::<Value>(&fs::read(fixture.0.join("stdin")).unwrap()).unwrap(),
                json!({"prompt":"Approved prompt\nSecond line","model":"provider/other","effort":"high"})
            );
            let hub = hub.borrow();
            assert_eq!(hub.manager.as_ref().unwrap().folder_roots()[child], workspace);
            assert_eq!(hub.peers[&owner].state.as_ref().unwrap().session.project, source);
        }).await;
    }

    #[tokio::test]
    async fn explorer_requires_pairing_and_the_original_workspace_and_branch() {
        use omp_core::explorer::{Query, Reply};
        LocalSet::new().run_until(async {
            let fixture=FileFixture::new();
            fixture.put("sample.rs");
            let project=fixture.workspace().to_str().unwrap().to_owned();
            let root=fixture.0.join("sessions");
            std::fs::create_dir_all(root.join(".companion-owners")).unwrap();
            let manager=Manager::for_test(&root,std::env::current_exe().unwrap(),fixture.0.clone(),fixture.workspace()).unwrap();
            let hub=Hub::new(root,None);
            hub.borrow_mut().manager=Some(Arc::new(manager));
            let (_revoked, token)=watch::channel(());
            let (tx,mut rx)=mpsc::channel(32);
            let paired=hub.borrow_mut().join_socket(Role::Client,tx,Some(token),None);
            let (tx,mut shared_rx)=mpsc::channel(32);
            let shared=hub.borrow_mut().join(Role::Client,tx);
            let ask=|peer,request:&str,project:&str,query:Query|{
                let msg=Client::Explorer{request:request.into(),project:project.into(),id:"a".into(),branch:"current".into(),query,download:false};
                assert!(hub.borrow_mut().receive(peer,&serde_json::to_string(&msg).unwrap()));
            };
            let file=|| Query::Open{path:"sample.rs".into()};
            ask(shared,"shared",&project,file());
            ask(paired,"outside",fixture.0.to_str().unwrap(),file());
            assert!(matches!(file_response(&mut shared_rx,"request","shared").await,Server::Explorer{reply:Reply::Error{..},..}));
            assert!(matches!(file_response(&mut rx,"request","outside").await,Server::Explorer{reply:Reply::Error{..},..}));
            ask(paired,"approved",&project,file());
            assert!(matches!(file_response(&mut rx,"request","approved").await,Server::Explorer{reply:Reply::File{data,..},..} if data=="ZmlsZSBieXRlcw=="));
            let git = fixture.workspace().join(".git");
            std::fs::create_dir(&git).unwrap();
            std::fs::write(git.join("config"), "[remote \"origin\"]\nurl = git@github.com:Example/app.git\n").unwrap();
            ask(shared,"denied-remote",&project,Query::Github);
            assert!(matches!(file_response(&mut shared_rx,"request","denied-remote").await,Server::Explorer{reply:Reply::Error{..},..}));
            ask(paired,"remote",&project,Query::Github);
            assert!(matches!(file_response(&mut rx,"request","remote").await,Server::Explorer{reply:Reply::Github{repository},..} if repository=="Example/app"));
            let (tx,mut bridge)=mpsc::channel(16);
            let owner=hub.borrow_mut().join(Role::Bridge,tx);
            let mut live=state();
            live.session.project=project.clone();
            live.branch="current".into();
            live.edit_history=true;
            file_state(&mut hub.borrow_mut(),owner,&live,Some(&fixture.workspace()));
            hub.borrow_mut().peers.get_mut(&paired).unwrap().selected=Some("a".into());
            ask(paired,"changed",&project,Query::Changes{path:None,record:None});
            let request=tokio::time::timeout(Duration::from_secs(2),async {
                loop {
                    let raw=bridge.recv().await.unwrap();
                    let value:serde_json::Value=serde_json::from_str(&raw).unwrap();
                    if value["type"]=="explorer" {break value["request"].as_str().unwrap().to_owned();}
                }
            }).await.expect("missing request for recorded edits");
            live.branch="new".into();
            file_state(&mut hub.borrow_mut(),owner,&live,Some(&fixture.workspace()));
            let response=Server::Explorer{request,reply:Reply::Changes{edits:vec![],truncated:false,patch:None}};
            assert!(hub.borrow_mut().receive(owner,&serde_json::to_string(&response).unwrap()));
            assert!(matches!(file_response(&mut rx,"request","changed").await,Server::Explorer{reply:Reply::Error{..},..}));
            live.branch="current".into();
            file_state(&mut hub.borrow_mut(),owner,&live,Some(&fixture.workspace()));
            let changes=|| Query::Changes{path:None,record:None};
            {
                let mut hub=hub.borrow_mut();
                hub.peers.get_mut(&paired).unwrap().loading_chat=true;
            }
            ask(paired,"loading",&project,changes());
            assert!(hub.borrow().peers[&paired].exploring.is_none(), "saved chat is loading");
            assert!(matches!(file_response(&mut rx,"request","loading").await,Server::Explorer{reply:Reply::Error{..},..}));
            hub.borrow_mut().peers.get_mut(&paired).unwrap().loading_chat=false;
            ask(paired,"detached",&project,changes());
            let request=hub.borrow().evidence.keys().next().unwrap().clone();
            hub.borrow_mut().peers.get_mut(&paired).unwrap().selected=None;
            let response=Server::Explorer{request,reply:Reply::Changes{edits:vec![],truncated:false,patch:None}};
            assert!(hub.borrow_mut().receive(owner,&serde_json::to_string(&response).unwrap()));
            assert!(matches!(file_response(&mut rx,"request","detached").await,Server::Explorer{reply:Reply::Error{..},..}));
            std::fs::rename(fixture.workspace(),fixture.0.join("old")).unwrap();
            std::fs::create_dir(fixture.workspace()).unwrap();
            fixture.put("sample.rs");
            ask(paired,"replaced",&project,file());
            assert!(matches!(file_response(&mut rx,"request","replaced").await,Server::Explorer{reply:Reply::Error{..},..}));
        }).await;
    }

    #[tokio::test]
    async fn settings_held_recheck_does_not_block_other_sockets_or_revocation() {
        use std::{
            fs,
            os::unix::fs::PermissionsExt,
            sync::{
                Mutex,
                atomic::{AtomicBool, AtomicUsize, Ordering},
            },
        };

        use futures_util::{SinkExt, StreamExt};
        use omp_core::protocol::CLIENT_PATH;
        use tokio::{net::TcpListener, sync::oneshot, time::timeout};
        use tokio_tungstenite::{
            connect_async,
            tungstenite::{Message, client::IntoClientRequest},
        };

        use crate::{Credentials, devices, serve};

        LocalSet::new()
            .run_until(async {
                let fixture = FileFixture::new();
                let root = fixture.0.join("sessions");
                fs::create_dir_all(root.join(".companion-owners")).unwrap();
                let omp = fixture.0.join("omp");
                fs::write(
                    &omp,
                    r#"#!/bin/sh
set -eu
printf 'OMP-SETTINGS/1\n'
IFS= read -r line
printf '%s\n' "$line" > "$PI_CODING_AGENT_DIR/dispatched"
printf '{"revision":"current","entries":[]}\n'
"#,
                )
                .unwrap();
                fs::set_permissions(&omp, fs::Permissions::from_mode(0o700)).unwrap();
                let mut manager =
                    Manager::for_test(&root, omp, fixture.0.clone(), fixture.workspace()).unwrap();
                let (entered, checking) = oneshot::channel();
                let (release, held) = std::sync::mpsc::channel();
                let gate = Mutex::new(Some((entered, held)));
                let checks = AtomicUsize::new(0);
                let still_held = Arc::new(AtomicBool::new(true));
                let flag = still_held.clone();
                manager.settings_check = Some(Arc::new(move || {
                    if checks.fetch_add(1, Ordering::Relaxed) == 1 {
                        let (entered, held) = gate.lock().unwrap().take().unwrap();
                        entered.send(()).unwrap();
                        // Let the test fail cleanly even if the check runs on
                        // the event loop and prevents the async test from advancing.
                        let _ = held.recv_timeout(Duration::from_secs(2));
                        flag.store(false, Ordering::Release);
                    }
                }));
                let hub = Hub::new(root, None);
                hub.borrow_mut().manager = Some(Arc::new(manager));
                let devices = devices::registry_for_test(fixture.0.join("devices"));
                let (requester_id, requester_token) = devices::pair_for_test(&devices, "Initiator");
                let (_, survivor_token) = devices::pair_for_test(&devices, "Other device");
                let identity = Rc::new(crate::verified::Identity::load(&fixture.0.join("devices"), false).unwrap());
                let auth = Rc::new(Credentials {
                    shared: None,
                    bridge: "SyntheticBridgeCredential00000000000".into(),
                });
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                let server = tokio::task::spawn_local({
                    let (hub, devices) = (hub.clone(), devices.clone());
                    async move {
                        loop {
                            let (socket, _) = listener.accept().await.unwrap();
                            tokio::task::spawn_local(serve(
                                socket,
                                hub.clone(),
                                auth.clone(),
                                devices.clone(),
                                identity.clone(),
                                #[cfg(target_os = "linux")]
                                None,
                            ));
                        }
                    }
                });
                let connect = |token: String| async move {
                    let mut request =
                        format!("ws://{addr}{CLIENT_PATH}").into_client_request().unwrap();
                    request
                        .headers_mut()
                        .insert("authorization", format!("Bearer {token}").parse().unwrap());
                    connect_async(request).await.unwrap().0
                };
                let mut requester = connect(requester_token).await;
                let mut survivor = connect(survivor_token).await;
                requester
                    .send(Message::Text(
                        r#"{"type":"settings","request":"held","edit":{"revision":"old","id":"theme","value":"dark"}}"#.into(),
                    ))
                    .await
                    .unwrap();
                timeout(Duration::from_secs(2), checking)
                    .await
                    .unwrap()
                    .unwrap();

                let probe = b"responsive during settings check";
                survivor
                    .send(Message::Ping(probe.as_slice().into()))
                    .await
                    .unwrap();
                timeout(Duration::from_secs(1), async {
                    while let Some(Ok(frame)) = survivor.next().await {
                        if matches!(&frame, Message::Pong(bytes) if bytes.as_ref() == probe) {
                            return;
                        }
                    }
                    panic!("other device disconnected");
                })
                .await
                .expect("other socket stalled during settings check");
                timeout(
                    Duration::from_secs(1),
                    devices::revoke_for_test(&devices, requester_id),
                )
                .await
                .expect("revocation stalled during settings check");
                assert!(
                    still_held.load(Ordering::Acquire),
                    "hub could only serve other sockets after the check returned"
                );

                release.send(()).unwrap();
                timeout(Duration::from_secs(1), async {
                    while hub.borrow().settings_slots.available_permits() != MAX_SETTINGS_JOBS {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                })
                .await
                .expect("settings exchange did not release its slot");
                assert!(!fixture.0.join("dispatched").exists());
                server.abort();
            })
            .await;
    }

    #[tokio::test]
    async fn settings_failures_stay_out_of_shared_chats_and_unrelated_workspaces() {
        let local = LocalSet::new();
        let _guard = local.enter();
        let fixture = FileFixture::new();
        let hub = Hub::new(fixture.0.clone(), None);
        let mut hub = hub.borrow_mut();
        let (tx, _rx) = mpsc::channel(16);
        let (revoked, token) = watch::channel(());
        let client = hub.join_socket(Role::Client, tx.clone(), Some(token), None);
        let shared = hub.join(Role::Client, tx.clone());
        let owner = hub.join(Role::Bridge, tx);
        let mut live = state();
        live.controls = Some(
            serde_json::from_value(serde_json::json!({
                "running":false, "queue":[], "agents":[], "loadFailures":["broken.js"]
            }))
            .unwrap(),
        );
        assert!(!state_frame(&live).contains("broken.js"));
        for id in [client, shared] {
            hub.peers.get_mut(&id).unwrap().selected = Some(live.session.id.clone());
        }
        hub.owners.insert(live.session.id.clone(), owner);
        hub.peers.get_mut(&owner).unwrap().state = Some(live);
        assert_eq!(
            hub.extension_diagnostics(client, Some("/work"))
                .unwrap()
                .description,
            "broken.js"
        );
        assert!(hub.extension_diagnostics(shared, None).is_none());
        assert!(hub.extension_diagnostics(client, Some("/other")).is_none());
        revoked.send_replace(());
        assert!(hub.extension_diagnostics(client, None).is_none());
    }

    #[tokio::test]
    async fn settings_do_not_dispatch_after_revocation_or_disconnect() {
        use std::{fs, os::unix::fs::PermissionsExt};

        LocalSet::new()
            .run_until(async {
                for revoke in [true, false] {
                    let fixture = FileFixture::new();
                    let root = fixture.0.join("sessions");
                    fs::create_dir_all(root.join(".companion-owners")).unwrap();
                    let omp = fixture.0.join("omp");
                    fs::write(
                        &omp,
                        r#"#!/bin/sh
set -eu
cd "$PI_CODING_AGENT_DIR"
: > started
while [ ! -f release ]; do sleep 0.01; done
printf 'OMP-SETTINGS/1\n'
IFS= read -r line
case "$line" in
    *'"edit":'*) printf '%s\n' "$line" > dispatched ;;
esac
printf '{"revision":"current","entries":[]}\n'
"#,
                    )
                    .unwrap();
                    fs::set_permissions(&omp, fs::Permissions::from_mode(0o700)).unwrap();
                    let manager =
                        Manager::for_test(&root, omp, fixture.0.clone(), fixture.workspace())
                            .unwrap();
                    let hub = Hub::new(root, None);
                    hub.borrow_mut().manager = Some(Arc::new(manager));
                    let (revoked, token) = watch::channel(());
                    let (tx, mut old_reader) = mpsc::channel(16);
                    let old = hub.borrow_mut().join_socket(Role::Client, tx, Some(token), None);
                    assert!(hub.borrow_mut().receive(
                        old,
                        r#"{"type":"settings","request":"old","edit":{"revision":"previous","id":"theme","value":"dark"}}"#,
                    ));
                    tokio::time::timeout(Duration::from_secs(1), async {
                        while !fixture.0.join("started").exists() {
                            tokio::time::sleep(Duration::from_millis(5)).await;
                        }
                    })
                    .await
                    .expect("CLI never reached its handshake gate");
                    assert!(hub.borrow_mut().receive(
                        old,
                        r#"{"type":"settings","request":"do-not-queue"}"#,
                    ));
                    assert!(matches!(
                        file_response(&mut old_reader, "request", "do-not-queue").await,
                        Server::Settings { snapshot: None, error: Some(error), .. }
                        if error == "busy"
                    ));

                    if revoke {
                        // Keep the peer present: the guard must check authorization,
                        // not just whether the WebSocket has been removed already.
                        revoked.send_replace(());
                    } else {
                        hub.borrow_mut().leave(old);
                    }
                    fs::write(fixture.0.join("release"), "").unwrap();
                    tokio::time::timeout(Duration::from_secs(1), async {
                        while hub.borrow().settings_slots.available_permits() != MAX_SETTINGS_JOBS {
                            tokio::time::sleep(Duration::from_millis(5)).await;
                        }
                    })
                    .await
                    .expect("settings exchange did not release its slot");

                    let (_new_device, token) = watch::channel(());
                    let (tx, mut reader) = mpsc::channel(16);
                    let fresh = hub.borrow_mut().join_socket(Role::Client, tx, Some(token), None);
                    assert!(
                        hub.borrow_mut()
                            .receive(fresh, r#"{"type":"settings","request":"new"}"#)
                    );
                    let response = file_response(&mut reader, "request", "new").await;
                    assert!(matches!(
                        response,
                        Server::Settings { snapshot: Some(snapshot), error: None, .. }
                        if snapshot.revision == "current"
                    ));
                    assert!(!fixture.0.join("dispatched").exists());
                }
            })
            .await;
    }

    #[tokio::test]
    async fn shared_folder_requires_a_paired_reader_and_revokes_linked_images_and_downloads() {
        LocalSet::new()
            .run_until(async {
                let fixture = FileFixture::new();
                let root = fixture.workspace();
                let output = fixture.0.join("Render Set");
                std::fs::create_dir(&output).unwrap();
                let bytes = b"\x89PNG\r\n\x1a\noriginal";
                std::fs::write(output.join("view.png"), bytes).unwrap();
                std::fs::write(output.join("report.txt"), "file bytes").unwrap();
                std::fs::write(output.join("neighbor.txt"), "unlinked").unwrap();
                let folder = output.to_str().unwrap();
                let url = folder.replace(' ', "%20");
                let picture = format!("{url}/view.png");
                let report = format!("{url}/report.txt");
                let hub = Hub::new(fixture.0.join("catalog"), None);
                let (tx, _owner) = mpsc::channel(16);
                let bridge = hub.borrow_mut().join(Role::Bridge, tx);
                let (tx, mut frames) = mpsc::channel(16);
                let (_revoke, token) = watch::channel(());
                let client = hub
                    .borrow_mut()
                    .join_socket(Role::Client, tx, Some(token), None);
                let (tx, mut other) = mpsc::channel(16);
                let unpaired = hub.borrow_mut().join(Role::Client, tx);
                let mut live = state();
                live.session.project = root.to_string_lossy().into_owned();
                live.branch = "main".into();
                live.shared_folders.push(folder.into());
                live.messages.push(sessions::Message {
                    entry_id: None,
                    role: "assistant".into(),
                    tool: None,
                    timestamp: None,
                    text: format!(
                        "[Share renders]({url}/#share) ![View]({picture}) [Report]({report})"
                    ),
                });
                file_state(&mut hub.borrow_mut(), bridge, &live, Some(&root));
                for (reader, replies) in [(client, &mut frames), (unpaired, &mut other)] {
                    hub.borrow_mut().open(reader, "a".into(), false);
                    let Server::State { state } = file_response(replies, "type", "state").await
                    else {
                        panic!()
                    };
                    assert!(state.shared_folders.is_empty() && state.images.is_empty());
                }
                let change = |peer, request: &str, path: &str, allow| {
                    send_client(
                        &mut hub.borrow_mut(),
                        peer,
                        Client::ShareFolder {
                            id: "a".into(),
                            request: request.into(),
                            branch: "main".into(),
                            folder: path.into(),
                            allow,
                        },
                    );
                };
                change(unpaired, "unpaired", folder, true);
                assert!(matches!(
                    file_response(&mut other, "request", "unpaired").await,
                    Server::Result { error: Some(_), .. }
                ));
                change(client, "wrong", fixture.0.to_str().unwrap(), true);
                assert!(matches!(
                    file_response(&mut frames, "request", "wrong").await,
                    Server::Result { error: Some(_), .. }
                ));
                file_request(&mut hub.borrow_mut(), client, "before", "main", &report);
                assert!(matches!(
                    file_response(&mut frames, "request", "before").await,
                    Server::Result { error: Some(_), .. }
                ));
                change(client, "grant", folder, true);
                let Server::State { state } = file_response(&mut frames, "type", "state").await
                else {
                    panic!()
                };
                assert_eq!(state.shared_folders, [folder]);
                let ticket = state.images[&picture].to_string();
                let read = || {
                    send_client(
                        &mut hub.borrow_mut(),
                        client,
                        Client::ImageChunk {
                            ticket: ticket.clone(),
                            offset: 0,
                        },
                    )
                };
                read();
                let Server::ImageChunk { data, .. } =
                    file_response(&mut frames, "ticket", &ticket).await
                else {
                    panic!()
                };
                assert_eq!(
                    data,
                    base64::Engine::encode(&base64::engine::general_purpose::STANDARD, bytes)
                );
                live.revision = "next".into();
                file_state(&mut hub.borrow_mut(), bridge, &live, Some(&root));
                let Server::State { state } = file_response(&mut frames, "type", "state").await
                else {
                    panic!()
                };
                assert_eq!(&*state.images[&picture], ticket);
                file_request(&mut hub.borrow_mut(), client, "linked", "main", &report);
                assert!(
                    matches!(file_response(&mut frames, "request", "linked").await,
                Server::File { data, .. } if data == "ZmlsZSBieXRlcw==")
                );
                download_link(&mut hub.borrow_mut(), client, "download", "main", &report);
                assert!(
                    matches!(file_response(&mut frames, "request", "download").await,
                Server::Download { data, .. } if data == "ZmlsZSBieXRlcw==")
                );
                file_request(
                    &mut hub.borrow_mut(),
                    client,
                    "neighbor",
                    "main",
                    &format!("{url}/neighbor.txt"),
                );
                assert!(matches!(
                    file_response(&mut frames, "request", "neighbor").await,
                    Server::Result { error: Some(_), .. }
                ));
                change(client, "stop", folder, false);
                let Server::State { state } = file_response(&mut frames, "type", "state").await
                else {
                    panic!()
                };
                assert!(state.images.is_empty() && state.shared_folders.is_empty());
                read();
                assert!(matches!(
                    file_response(&mut frames, "ticket", &ticket).await,
                    Server::ImageChunk { size: 0, .. }
                ));
                download_link(&mut hub.borrow_mut(), client, "after", "main", &report);
                assert!(matches!(
                    file_response(&mut frames, "request", "after").await,
                    Server::Result { error: Some(_), .. }
                ));
                change(client, "again", folder, true);
                assert!(matches!(
                    file_response(&mut frames, "request", "again").await,
                    Server::Result { error: None, .. }
                ));
                live.branch = "fork".into();
                file_state(&mut hub.borrow_mut(), bridge, &live, Some(&root));
                let Server::State { state } = file_response(&mut frames, "type", "state").await
                else {
                    panic!()
                };
                assert!(state.images.is_empty() && state.shared_folders.is_empty());
            })
            .await;
    }

    #[tokio::test]
    async fn archived_images_follow_the_published_reply_not_its_tool_page() {
        LocalSet::new()
            .run_until(async {
                let fixture = FileFixture::new();
                let root = fixture.workspace();
                let hub = Hub::new(fixture.0.join("catalog"), None);
                let (tx, mut owner) = mpsc::channel(16);
                let bridge = hub.borrow_mut().join(Role::Bridge, tx);
                let (tx, mut frames) = mpsc::channel(16);
                let client = hub.borrow_mut().join(Role::Client, tx);
                let mut live = state();
                live.session.project = root.to_string_lossy().into_owned();
                live.branch = "main".into();
                live.messages.clear();
                live.history = Some(Default::default());
                let bytes = b"\x89PNG\r\n\x1a\noriginal";
                let hash = sessions::image_blob_id(bytes);
                let ticket = format!("{}{}", sessions::ATTACHMENT, hash);
                let file = fixture.0.join("original.png");
                let index = fixture.0.join("index.json");
                std::fs::write(
                    &index,
                    serde_json::json!([{
                        "session":"a","project":root,"source":"../Game Art/view.png",
                        "file":"original.png","sha256":hash
                    }])
                    .to_string(),
                )
                .unwrap();
                std::fs::write(&file, b"\x89PNG\r\n\x1a\nother").unwrap();
                assert!(hub.borrow_mut().load_image_archive(&index).is_err());
                std::fs::write(&file, bytes).unwrap();
                hub.borrow_mut().load_image_archive(&index).unwrap();
                std::fs::remove_file(file).unwrap();
                let reply =
                    "<img src=\"../Game Art/view.png\" alt=\"View\"> ![Other](../other.png)";
                let expected = reply.replace("../Game Art/view.png", &ticket);
                let request =
                    serde_json::json!({"type":"imagechunk","ticket":ticket,"offset":0}).to_string();
                let read = |hub: &mut Hub| assert!(hub.receive(client, &request));
                file_state(&mut hub.borrow_mut(), bridge, &live, Some(&root));
                hub.borrow_mut().open(client, "a".into(), false);
                file_response(&mut frames, "type", "state").await;
                read(&mut hub.borrow_mut());
                assert!(matches!(
                    file_response(&mut frames, "ticket", &ticket).await,
                    Server::ImageChunk { size: 0, .. }
                ));
                let stream = |text: &str| {
                    serde_json::json!({"type":"stream","id":"a","stream":text}).to_string()
                };
                assert!(hub.borrow_mut().receive(bridge, &stream(reply)));
                let Server::State { state } = file_response(&mut frames, "type", "state").await
                else {
                    panic!()
                };
                assert_eq!(state.stream.as_deref(), Some(expected.as_str()));
                assert_eq!(&*state.images[&ticket], ticket);
                assert!(hub.borrow_mut().receive(bridge, &stream("withdrawn")));
                let Server::State { state } = file_response(&mut frames, "type", "state").await
                else {
                    panic!()
                };
                assert!(!state.images.contains_key(&ticket));
                assert!(hub.borrow_mut().receive(
                    client,
                    r#"{"type":"history","id":"a","request":"h","branch":"main","before":[4,0]}"#
                ));
                let Client::History { request, .. } =
                    serde_json::from_str(&owner.try_recv().unwrap()).unwrap()
                else {
                    panic!()
                };
                assert!(hub.borrow_mut().receive(
                    bridge,
                    &encode(&Server::History {
                        id: "a".into(),
                        request,
                        branch: "main".into(),
                        history: omp_core::protocol::History {
                            before: [0, 0],
                            positions: vec![[1, 0]]
                        },
                        messages: vec![sessions::Message {
                            entry_id: None,
                            role: "assistant".into(),
                            text: reply.into(),
                            tool: None,
                            timestamp: None
                        }],
                        images: Default::default(),
                    })
                ));
                let Server::History {
                    messages, images, ..
                } = file_response(&mut frames, "request", "h").await
                else {
                    panic!()
                };
                assert_eq!(messages[0].text, expected);
                assert_eq!(&*images[&ticket], ticket);
                live.revision = "2".into();
                file_state(&mut hub.borrow_mut(), bridge, &live, Some(&root));
                file_response(&mut frames, "type", "state").await;
                read(&mut hub.borrow_mut());
                let Server::ImageChunk { data, .. } =
                    file_response(&mut frames, "ticket", &ticket).await
                else {
                    panic!()
                };
                assert_eq!(
                    data,
                    base64::Engine::encode(&base64::engine::general_purpose::STANDARD, bytes)
                );
                live.branch = "fork".into();
                live.session.project = fixture.0.to_string_lossy().into_owned();
                live.stream = Some(reply.into());
                file_state(&mut hub.borrow_mut(), bridge, &live, Some(&fixture.0));
                let Server::State { state } = file_response(&mut frames, "type", "state").await
                else {
                    panic!()
                };
                assert_eq!(state.stream.as_deref(), Some(reply));
                read(&mut hub.borrow_mut());
                assert!(matches!(
                    file_response(&mut frames, "ticket", &ticket).await,
                    Server::ImageChunk { size: 0, .. }
                ));
            })
            .await;
    }

    #[tokio::test]
    async fn outside_image_reuses_only_the_matching_read_on_the_current_branch() {
        LocalSet::new().run_until(async {
            let fixture = FileFixture::new();
            let root = fixture.workspace();
            let hub = Hub::new(fixture.0.join("catalog"), None);
            let (tx, mut owner) = mpsc::channel(16);
            let bridge = hub.borrow_mut().join(Role::Bridge, tx);
            let (tx, mut frames) = mpsc::channel(16);
            let client = hub.borrow_mut().join(Role::Client, tx);
            let mut live = state();
            live.session.project = root.to_string_lossy().into_owned();
            live.branch = "main".into();
            let image = "data:image/webp;base64,UklGRgAAAABXRUJQ";
            let ticket = format!("{}{}", sessions::ATTACHMENT, sessions::image_blob_id(b"RIFF\0\0\0\0WEBP"));
            let target = fixture.0.join("outside.png");
            let rows = serde_json::json!([
                {"role":"custom","text":"Earlier rows omitted"},
                {"role":"toolCall","text":"read","tool":{"id":"call","name":"read","target":target}},
                {"role":"toolResult","text":"Image","tool":{"id":"call","name":"read"}},
                {"role":"image","text":image},
            ]);
            live.messages = serde_json::from_value(rows).unwrap();
            live.history = Some(omp_core::protocol::History {
                before: [1,0], positions: vec![[2,0],[3,1],[3,0]],
            });
            file_state(&mut hub.borrow_mut(), bridge, &live, Some(&root));
            hub.borrow_mut().open(client, "a".into(), false);
            file_response(&mut frames, "type", "state").await;
            let reply = "See `../outside.png`.\n\n<img src=\"../outside.png\" alt=\"Chart\" width=\"480\">\n\n[File](../outside.png) ![Other](../other.png)";
            let expected = reply.replacen("src=\"../outside.png\"", &format!("src=\"{ticket}\""), 1);
            let stream = serde_json::json!({"type":"stream","id":"a","stream":reply});
            assert!(hub.borrow_mut().receive(bridge, &stream.to_string()));
            let Server::State { state: first } = file_response(&mut frames, "type", "state").await else { panic!() };
            assert_eq!(first.stream.as_deref(), Some(expected.as_str()));
            assert_eq!(first.messages[3].text, ticket);
            assert_eq!(first.images.len(), 1);
            assert_eq!(&*first.images[&ticket], image);
            file_request(&mut hub.borrow_mut(), client, "outside", "main", "../outside.png");
            assert!(matches!(file_response(&mut frames, "request", "outside").await,
                Server::Result { error: Some(error), .. } if error == FILE_PATH_DENIED));

            live.messages.push(sessions::Message {
                entry_id: None,
                role: "assistant".into(), text: reply.into(), tool: None, timestamp: None,
            });
            live.history.as_mut().unwrap().positions.push([4,0]);
            file_state(&mut hub.borrow_mut(), bridge, &live, Some(&root));
            let Server::State { state: final_state } = file_response(&mut frames, "type", "state").await else { panic!() };
            assert_eq!(final_state.messages[4].text, expected);
            assert_eq!(final_state.images, first.images);

            let mut older = live.messages.split_off(1);
            live.branch = "fork".into();
            live.messages.clear();
            let mut history = live.history.take().unwrap();
            live.history = Some(Default::default());
            file_state(&mut hub.borrow_mut(), bridge, &live, Some(&root));
            file_response(&mut frames, "type", "state").await;
            assert!(hub.borrow_mut().receive(bridge, &stream.to_string()));
            assert!(matches!(file_response(&mut frames, "type", "stream").await,
                Server::Stream { stream, .. } if stream == reply));

            older[3].text = "![Chart](../outside.png)".into();
            history.before = [0,0];
            assert!(hub.borrow_mut().receive(client, r#"{"type":"history","id":"a","request":"h","branch":"fork","before":[4,0]}"#));
            let Client::History { request, .. } = serde_json::from_str(&owner.try_recv().unwrap()).unwrap() else { panic!() };
            assert!(hub.borrow_mut().receive(bridge, &encode(&Server::History {
                id: "a".into(), request, branch: "fork".into(), history, messages: older, images: Default::default(),
            })));
            let Server::History { messages, images, .. } = file_response(&mut frames, "request", "h").await else { panic!() };
            assert_eq!(messages[3].text, format!("![Chart]({ticket})"));
            assert_eq!(&*images[&ticket], image);
        }).await;
    }

    #[tokio::test]
    async fn incoming_images_preserve_the_whole_published_album_until_withdrawn() {
        LocalSet::new()
            .run_until(async {
                let fixture = FileFixture::new();
                let root = fixture.workspace();
                for name in ["first.png", "last.png", "extra.png"] {
                    std::fs::write(root.join(name), b"\x89PNG\r\n\x1a\nimage").unwrap();
                }
                let hub = Hub::new(fixture.0.join("catalog"), None);
                let bridge = hub.borrow_mut().join(Role::Bridge, mpsc::channel(8).0);
                let (tx, mut frames) = mpsc::channel(24);
                let client = hub.borrow_mut().join(Role::Client, tx);
                let mut live = state();
                live.branch = "main".into();
                live.messages = vec![sessions::Message {
                    entry_id: None,
                    role: "assistant".into(),
                    text: "![First](first.png)\n\n![Last](last.png)".into(),
                    tool: None,
                    timestamp: None,
                }];
                let file = std::fs::OpenOptions::new()
                    .write(true)
                    .open(root.join("last.png"))
                    .unwrap();
                file.set_len(sessions::MAX_TRANSCRIPT_IMAGE_BYTES as u64)
                    .unwrap();
                file_state(&mut hub.borrow_mut(), bridge, &live, Some(&root));
                hub.borrow_mut().open(client, "a".into(), false);
                let before = loop {
                    let Server::State { state } = file_response(&mut frames, "type", "state").await
                    else {
                        panic!()
                    };
                    if state.images.len() == 2 {
                        break state.images;
                    }
                };
                assert!(before["first.png"].starts_with("data:"));
                assert!(before["last.png"].starts_with(sessions::IMAGE_STREAM));
                live.stream = Some("![Extra](extra.png)".into());
                file_state(&mut hub.borrow_mut(), bridge, &live, Some(&root));
                loop {
                    let Server::State { state } = file_response(&mut frames, "type", "state").await
                    else {
                        panic!()
                    };
                    for (name, data) in before.iter() {
                        assert_eq!(
                            state.images.get(name),
                            Some(data),
                            "album changed in transit"
                        );
                    }
                    if state.images.contains_key("extra.png") {
                        break;
                    }
                }
                assert!(hub.borrow_mut().receive(
                    bridge,
                    r#"{"type":"stream","id":"a","stream":"correction"}"#
                ));
                assert_eq!(
                    hub.borrow().peers[&bridge].state.as_ref().unwrap().images,
                    before
                );
                let ticket = &before["last.png"];
                hub.borrow_mut().image_chunk(client, ticket.to_string(), 0);
                assert!(matches!(
                    file_response(&mut frames, "ticket", ticket).await,
                    Server::ImageChunk { size, data, .. }
                        if size == sessions::MAX_TRANSCRIPT_IMAGE_BYTES as u64 && !data.is_empty()
                ));
            })
            .await;
    }

    #[tokio::test]
    async fn overflow_images_use_only_current_offers_and_recheck_the_branch() {
        LocalSet::new().run_until(async {
            let fixture = FileFixture::new();
            let root = fixture.workspace();
            std::fs::write(root.join("last.png"), b"\x89PNG\r\n\x1a\nlast").unwrap();
            let hub = Hub::new(fixture.0.join("catalog"), None);
            let bridge = hub.borrow_mut().join(Role::Bridge, mpsc::channel(8).0);
            let (tx, mut frames) = mpsc::channel(24);
            let client = hub.borrow_mut().join(Role::Client, tx);
            let mut live = state();
            live.branch = "main".into();
            live.messages = vec![
                sessions::Message { entry_id: None, role: "image".into(), text: "x".repeat(sessions::MAX_TRANSCRIPT_IMAGE_BYTES), tool: None, timestamp: None },
                sessions::Message { entry_id: None, role: "assistant".into(), text: "![Last](last.png) ![Hidden](../secret.png)".into(), tool: None, timestamp: None },
            ];
            file_state(&mut hub.borrow_mut(), bridge, &live, Some(&root));
            hub.borrow_mut().open(client, "a".into(), false);
            let ticket = loop {
                let Server::State { state } = file_response(&mut frames, "type", "state").await else { panic!() };
                if let Some(ticket) = state.images.get("last.png") {
                    assert_eq!(state.images.len(), 1);
                    assert!(ticket.starts_with(sessions::IMAGE_OFFER));
                    break ticket.to_string();
                }
            };
            let fetch = |ticket: &str| {
                let request = serde_json::json!({"type":"image","ticket":ticket});
                assert!(hub.borrow_mut().receive(client, &request.to_string()));
            };
            fetch("omp-image:last.png");
            assert!(matches!(file_response(&mut frames, "ticket", "omp-image:last.png").await, Server::Image { data: None, .. }));
            fetch(&ticket);
            assert!(matches!(file_response(&mut frames, "ticket", &ticket).await,
                Server::Image { data: Some(url), .. } if &*url == "data:image/png;base64,iVBORw0KGgpsYXN0"));
            fetch(&ticket);
            live.branch = "fork".into();
            live.messages.clear();
            file_state(&mut hub.borrow_mut(), bridge, &live, Some(&root));
            assert!(matches!(file_response(&mut frames, "ticket", &ticket).await, Server::Image { data: None, .. }));
        }).await;
    }
    #[tokio::test]
    async fn overflow_images_switch_branches_during_a_read_and_expire_removed_streams() {
        LocalSet::new()
            .run_until(async {
                let fixture = FileFixture::new();
                let root = fixture.workspace();
                std::fs::write(root.join("last.png"), b"\x89PNG\r\n\x1a\nlast").unwrap();
                let hub = Hub::new(fixture.0.join("catalog"), None);
                let bridge = hub.borrow_mut().join(Role::Bridge, mpsc::channel(8).0);
                let (tx, mut frames) = mpsc::channel(24);
                let client = hub.borrow_mut().join(Role::Client, tx);
                let mut live = state();
                live.branch = "main".into();
                live.stream = Some("![Last](last.png)".into());
                live.messages = vec![sessions::Message {
                    entry_id: None,
                    role: "image".into(),
                    text: "x".repeat(sessions::MAX_TRANSCRIPT_IMAGE_BYTES),
                    tool: None,
                    timestamp: None,
                }];
                file_state(&mut hub.borrow_mut(), bridge, &live, Some(&root));
                hub.borrow_mut().open(client, "a".into(), false);
                async fn offer(frames: &mut mpsc::Receiver<Utf8Bytes>) -> String {
                    loop {
                        let Server::State { state } = file_response(frames, "type", "state").await
                        else {
                            panic!()
                        };
                        if let Some(ticket) = state.images.get("last.png") {
                            return ticket.to_string();
                        }
                    }
                }
                let first = offer(&mut frames).await;
                let slots = hub.borrow().image_slots.clone();
                let hold = slots
                    .clone()
                    .acquire_many_owned(slots.available_permits() as u32)
                    .await
                    .unwrap();
                hub.borrow_mut().image(client, first.clone());
                live.branch = "fork".into();
                file_state(&mut hub.borrow_mut(), bridge, &live, Some(&root));
                let next = offer(&mut frames).await;
                hub.borrow_mut().image(client, next.clone());
                drop(hold);
                assert!(matches!(
                    file_response(&mut frames, "ticket", &next).await,
                    Server::Image { data: Some(_), .. }
                ));
                assert!(
                    hub.borrow_mut()
                        .receive(bridge, r#"{"type":"stream","id":"a","stream":"corrected"}"#)
                );
                hub.borrow_mut().image(client, next.clone());
                assert!(matches!(
                    file_response(&mut frames, "ticket", &next).await,
                    Server::Image { data: None, .. }
                ));
            })
            .await;
    }

    #[tokio::test]
    async fn question_images_are_scoped_to_the_current_decision_not_the_transcript() {
        LocalSet::new().run_until(async {
            let fixture = FileFixture::new();
            let root = fixture.workspace();
            std::fs::write(root.join("first.png"), b"\x89PNG\r\n\x1a\nfirst").unwrap();
            std::fs::write(root.join("second.png"), b"\x89PNG\r\n\x1a\nsecond").unwrap();
            let hub = Hub::new(fixture.0.join("catalog"), None);
            let bridge = hub.borrow_mut().join(Role::Bridge, mpsc::channel(8).0);
            let (tx, mut frames) = mpsc::channel(24);
            let client = hub.borrow_mut().join(Role::Client, tx);
            let mut live = state();
            live.branch = "review-branch".into();
            live.session.project = root.display().to_string();
            fixture.put("linked.txt");
            live.stream = Some("[Report](linked.txt)".into());
            let question = |id: &str, path: &str| omp_core::protocol::Decision {
                id: id.into(), title: "Compare".into(), options: vec!["OK".into()],
                input: None, wait: None, launch: false, proposal: None, review: None,
                media: [path, "../first.png", "https://example.invalid/image.png", ".local/key.png", "missing.png", path]
                    .into_iter().map(|p| DecisionMedia::Image { label: "Preview".into(), source: Arc::new(p.into()) }).collect(),
            };
            live.decision = Some(question("old", "first.png"));
            file_state(&mut hub.borrow_mut(), bridge, &live, Some(&root));
            hub.borrow_mut().open(client, "a".into(), false);
            live.decision = Some(question("new", "second.png"));
            file_state(&mut hub.borrow_mut(), bridge, &live, Some(&root));
            for id in ["old", "new"] {
                let Server::State { state } = file_response(&mut frames, "type", "state").await else { panic!() };
                let d = state.decision.unwrap();
                assert_eq!(d.id, id);
                assert!(matches!(&d.media[0], DecisionMedia::Image { source, .. } if source.is_empty()));
                assert!(!serde_json::to_string(&d).unwrap().contains(".png"));
            }
            let Server::State { state } = file_response(&mut frames, "type", "state").await else { panic!() };
            let d = state.decision.unwrap();
            assert_eq!(d.id, "new");
            assert!(matches!(&d.media[0], DecisionMedia::Image { source, .. } if source.as_str() == "data:image/png;base64,iVBORw0KGgpzZWNvbmQ="));
            assert_eq!(d.media[0], d.media[5]);
            assert!(d.media[1..5].iter().all(|m| matches!(m, DecisionMedia::Unavailable { .. })));
            assert!(state.images.is_empty());
            file_request(&mut hub.borrow_mut(), client, "linked", &live.branch, "linked.txt");
            assert!(matches!(file_response(&mut frames, "request", "linked").await, Server::File { name, .. } if name == "linked.txt"));
            file_request(&mut hub.borrow_mut(), client, "view", &live.branch, "second.png");
            assert!(matches!(file_response(&mut frames, "request", "view").await, Server::Result {error: Some(error), ..} if error == FILE_UNAVAILABLE));
            let media = &mut live.decision.as_mut().unwrap().media;
            for index in [0, 4] {
                let DecisionMedia::Image { label, .. } = &mut media[index] else { panic!() };
                *label = "New caption".into();
            }
            file_state(&mut hub.borrow_mut(), bridge, &live, Some(&root));
            let (tx, mut reopened) = mpsc::channel(8);
            let reader = hub.borrow_mut().join(Role::Client, tx);
            hub.borrow_mut().open(reader, "a".into(), false);
            for socket in [&mut frames, &mut reopened] {
                let Server::State { state } = file_response(socket, "type", "state").await else { panic!() };
                let media = state.decision.unwrap().media;
                assert!(matches!(&media[0], DecisionMedia::Image { label, source } if label == "New caption" && source.as_str() == "data:image/png;base64,iVBORw0KGgpzZWNvbmQ="));
                assert!(matches!(&media[4], DecisionMedia::Unavailable { label, .. } if label == "New caption"));
                assert_eq!(media[5], d.media[5]);
            }
            file_state(&mut hub.borrow_mut(), bridge, &live, None);
            let Server::State { state } = file_response(&mut frames, "type", "state").await else { panic!() };
            assert!(state.decision.unwrap().media.iter().all(|m| matches!(m, DecisionMedia::Unavailable { .. })));
        }).await;
    }

    #[tokio::test]
    async fn file_requires_selection_branch_and_a_real_link_then_rechecks_after_worker() {
        LocalSet::new().run_until(async {
            let fixture = FileFixture::new();
            fixture.put("report.txt");
            fixture.put("unlinked.txt");
            fixture.put("reasoning-only.txt");
            let hub = Hub::new(fixture.0.join("catalog"), None);
            let (tx, mut owner) = mpsc::channel(16);
            let bridge = hub.borrow_mut().join(Role::Bridge, tx);
            let (tx, mut frames) = mpsc::channel(16);
            let client = hub.borrow_mut().join(Role::Client, tx);
            let mut live = state();
            live.branch = "the-branch".into();
            let root = fixture.workspace();
            let handoff = ".local/handoffs/game-api/platform/candidate.md";
            std::fs::create_dir_all(root.join(handoff).parent().unwrap()).unwrap();
            fixture.put(handoff);
            fixture.put(".local/handoffs/other.md");
             fixture.put(".local/private.md");
             let study = ".local/migration-plan/working/06/art-pipeline.md";
             std::fs::create_dir_all(root.join(study).parent().unwrap()).unwrap();
             fixture.put(study);
             fixture.put(".local/migration-plan/working/06/other.md");
             live.stream = Some(format!("[Report](report.txt) [Draft]({handoff}) [Private](.local/private.md) [Study]({study})"));
            live.messages.push(sessions::Message {
                entry_id: None,
                role: "reasoning".into(),
                text: "[Unpublished](reasoning-only.txt) ![Diagram](chart.png)".into(),
                tool: None,
                timestamp: None,
            });
            live.image_root = Some(root.clone());
            assert!(image_job(&live).is_none());
            live.session.project = root.display().to_string();
            file_state(&mut hub.borrow_mut(), bridge, &live, Some(&root));
            file_request(&mut hub.borrow_mut(), client, "unselected", &live.branch, "report.txt");
            assert!(matches!(file_response(&mut frames, "request", "unselected").await, Server::Result { error: Some(_), .. }));
            hub.borrow_mut().open(client, "a".into(), false);
            file_response(&mut frames, "type", "state").await;
            for (request, branch, path) in [
                ("bad-branch", "another", "report.txt"),
                ("legacy-branch", "", "report.txt"),
                ("unlinked", live.branch.as_str(), "unlinked.txt"),
                ("reasoning-only", live.branch.as_str(), "reasoning-only.txt"),
                ("unlinked-handoff", live.branch.as_str(), ".local/handoffs/other.md"),
                 ("unlinked-study", live.branch.as_str(), ".local/migration-plan/working/06/other.md"),
            ] {
                file_request(&mut hub.borrow_mut(), client, request, branch, path);
                assert!(matches!(file_response(&mut frames, "request", request).await, Server::Result { error: Some(_), .. }));
            }

            file_request(&mut hub.borrow_mut(), client, "private", &live.branch, ".local/private.md");
            assert!(matches!(file_response(&mut frames, "request", "private").await,
                Server::Result { error: Some(error), .. } if error == FILE_PATH_DENIED));
            file_request(&mut hub.borrow_mut(), client, "draft", &live.branch, handoff);
            assert!(matches!(file_response(&mut frames, "request", "draft").await,
                Server::File { name, data, .. } if name == "candidate.md" && data == "ZmlsZSBieXRlcw=="));
             file_request(&mut hub.borrow_mut(), client, "study", &live.branch, study);
             assert!(matches!(file_response(&mut frames, "request", "study").await,
                 Server::File { name, data, .. } if name == "art-pipeline.md" && data == "ZmlsZSBieXRlcw=="));

            let absolute = format!("file://{}/report.txt#L2C4", root.display());
            file_request(&mut hub.borrow_mut(), client, "good", &live.branch, &absolute);
            assert!(matches!(file_response(&mut frames, "request", "good").await,
                Server::File { id, name, mime, data, .. }
                    if id == "a" && name == "report.txt" && mime == "text/plain" && data == "ZmlsZSBieXRlcw=="));
            assert!(owner.try_recv().is_err(), "the file request reached the bridge");

            // A leave-and-return before the worker runs must not revive the request.
            {
                let mut hub = hub.borrow_mut();
                file_request(&mut hub, client, "stale", &live.branch, "report.txt");
                let mut other = live.clone();
                other.branch = "other-branch".into();
                file_state(&mut hub, bridge, &other, Some(&root));
                file_state(&mut hub, bridge, &live, Some(&root));
            }
            assert!(matches!(file_response(&mut frames, "request", "stale").await,
                Server::Result { error: Some(error), .. } if error == FILE_CHANGED));

            // The live project label alone cannot restore access.
            hub.borrow_mut().trusted_project = None;
            file_state(&mut hub.borrow_mut(), bridge, &live, None);
            file_response(&mut frames, "type", "state").await;
            file_request(&mut hub.borrow_mut(), client, "no-root", &live.branch, "report.txt");
            assert!(matches!(file_response(&mut frames, "request", "no-root").await, Server::Result { error: Some(_), .. }));
        }).await;
    }

    #[tokio::test]
    async fn file_side_answer_grants_only_current_body_links() {
        LocalSet::new().run_until(async {
            let fixture = FileFixture::new();
            let root = fixture.workspace();
            let path = ".local/migration-plan/working/06/art-pipeline.md";
            let other = ".local/migration-plan/working/06/other.md";
            std::fs::create_dir_all(root.join(path).parent().unwrap()).unwrap();
            fixture.put(path);
            fixture.put(other);
            let hub = Hub::new(fixture.0.join("catalog"), None);
            let (tx, _owner) = mpsc::channel(16);
            let bridge = hub.borrow_mut().join(Role::Bridge, tx);
            let (tx, mut frames) = mpsc::channel(16);
            let client = hub.borrow_mut().join(Role::Client, tx);
            let mut live = state();
            live.branch = "branch".into();
            live.session.project = root.display().to_string();
            live.controls = Some(serde_json::from_value(serde_json::json!({
                "running":false, "queue":[], "agents":[],
                "output":{"title":format!("Side question: [Other]({other})"),
                          "text":format!("[Environment art pipeline and findings]({path})"),
                          "status":"completed", "replyTo":"thread"}
            })).unwrap());
            file_state(&mut hub.borrow_mut(), bridge, &live, Some(&root));
            hub.borrow_mut().open(client, "a".into(), false);
            file_response(&mut frames, "type", "state").await;
            file_request(&mut hub.borrow_mut(), client, "side", &live.branch, path);
            assert!(matches!(file_response(&mut frames, "request", "side").await,
                Server::File { name, data, .. } if name == "art-pipeline.md" && data == "ZmlsZSBieXRlcw=="));
            file_request(&mut hub.borrow_mut(), client, "title", &live.branch, other);
            assert!(matches!(file_response(&mut frames, "request", "title").await,
                Server::Result { error: Some(error), .. } if error == FILE_UNAVAILABLE));
            live.controls.as_mut().unwrap().output = None;
            file_state(&mut hub.borrow_mut(), bridge, &live, Some(&root));
            file_response(&mut frames, "type", "state").await;
            file_request(&mut hub.borrow_mut(), client, "gone", &live.branch, path);
            assert!(matches!(file_response(&mut frames, "request", "gone").await,
                Server::Result { error: Some(error), .. } if error == FILE_UNAVAILABLE));
        }).await;
    }

    #[tokio::test]
    async fn file_history_and_subagent_pages_authorize_only_the_bound_reader() {
        LocalSet::new().run_until(async {
            let fixture = FileFixture::new();
            fixture.put("history.txt");
            fixture.put("agent.txt");
            fixture.put("checklist.txt");
            fixture.put("provider.txt");
            fixture.put("tool.txt");
            fixture.put("thought.txt");
            fixture.put("approval.txt");
            let projected = |role: &str, path: &str| sessions::Message {
                entry_id: None,
                role: role.into(),
                text: format!("[File]({path})"),
                tool: None,
                timestamp: None,
            };
            let hub = Hub::new(fixture.0.join("catalog"), None);
            let (tx, mut owner) = mpsc::channel(16);
            let bridge = hub.borrow_mut().join(Role::Bridge, tx);
            let (tx, mut frames) = mpsc::channel(16);
            let client = hub.borrow_mut().join(Role::Client, tx);
            let (tx, mut observer_frames) = mpsc::channel(16);
            let observer = hub.borrow_mut().join(Role::Client, tx);
            let mut live = with_controls();
            live.branch = "branch".into();
            live.history = Some(Default::default());
            live.provider_rows = vec![
                projected("assistant", "provider.txt"),
                projected("toolResult", "tool.txt"),
                projected("reasoningSummary", "thought.txt"),
                projected("providerApproval", "approval.txt"),
            ];
            live.controls.as_mut().unwrap().agents.push(omp_core::protocol::Agent {
                id: "helper".into(),
                chat: Some("v1".into()),
                label: "Helper".into(),
                status: "running".into(),
                can_message: true,
                can_stop: true,
                can_revive: false,
            });
            let root = fixture.workspace();
            file_state(&mut hub.borrow_mut(), bridge, &live, Some(&root));
            hub.borrow_mut().open(client, "a".into(), false);
            hub.borrow_mut().open(observer, "a".into(), false);
            file_response(&mut frames, "type", "state").await;
            file_response(&mut observer_frames, "type", "state").await;
            file_request(&mut hub.borrow_mut(), client, "live-prefix", &live.branch, "provider.txt");
            assert!(matches!(file_response(&mut frames, "request", "live-prefix").await,
                Server::File { name, .. } if name == "provider.txt"));
            assert!(hub.borrow_mut().receive(bridge, r#"{"type":"stream","id":"a","stream":""}"#));
            file_request(&mut hub.borrow_mut(), client, "settled-prefix", &live.branch, "provider.txt");
            assert!(matches!(file_response(&mut frames, "request", "settled-prefix").await,
                Server::Result { error: Some(error), .. } if error == FILE_UNAVAILABLE));

            assert!(hub.borrow_mut().receive(client, r#"{"type":"history","id":"a","request":"h","branch":"branch","before":[1,0]}"#));
            let Client::History { request, .. } = serde_json::from_str(&owner.try_recv().unwrap()).unwrap() else {
                panic!("history did not reach the bridge");
            };
            assert!(hub.borrow_mut().receive(bridge, &encode(&Server::History {
                id: "a".into(),
                request,
                branch: "branch".into(),
                history: Default::default(),
                messages: vec![sessions::Message { entry_id: None, role: "assistant".into(), text: "[History](history.txt)".into(), tool: None, timestamp: None }],
                images: Default::default(),
            })));
            assert!(matches!(file_response(&mut frames, "request", "h").await, Server::History { .. }));

            assert!(hub.borrow_mut().receive(client, r#"{"type":"agentchat","id":"a","request":"a1","target":"helper","version":""}"#));
            let Client::AgentChat { request, .. } = serde_json::from_str(&owner.try_recv().unwrap()).unwrap() else {
                panic!("subagent chat did not reach the bridge");
            };
            assert!(hub.borrow_mut().receive(bridge, &encode(&Server::AgentChat {
                id: "a".into(),
                request,
                target: "helper".into(),
                version: "v1".into(),
                messages: None,
                stream: None,
                details: Some(omp_core::protocol::AgentDetails {
                    model: Some("child/small".into()),
                    provider_rows: vec![
                        projected("assistant", "agent.txt"),
                        projected("toolCall", "tool.txt"),
                        projected("reasoningSummary", "thought.txt"),
                        projected("providerApproval", "approval.txt"),
                    ],
                    todos: vec![sessions::TodoPhase {
                        name: "[Private](checklist.txt)".into(),
                        tasks: vec![],
                    }],
                    ..Default::default()
                }),
                before: None,
            })));
            assert!(matches!(file_response(&mut frames, "request", "a1").await,
                Server::AgentChat { details: Some(d), .. }
                if d.model.as_deref() == Some("child/small")
                    && d.todos[0].name == "[Private](checklist.txt)"
                    && d.provider_rows[0] == projected("assistant", "agent.txt")));
            for path in ["checklist.txt", "tool.txt", "thought.txt", "approval.txt"] {
                file_request(&mut hub.borrow_mut(), client, path, &live.branch, path);
                assert!(matches!(file_response(&mut frames, "request", path).await,
                    Server::Result { error: Some(error), .. } if error == FILE_UNAVAILABLE));
            }

            for path in ["history.txt", "agent.txt"] {
                file_request(&mut hub.borrow_mut(), client, path, &live.branch, path);
                assert!(matches!(file_response(&mut frames, "request", path).await, Server::File { name, .. } if name == path));
                file_request(&mut hub.borrow_mut(), observer, path, &live.branch, path);
                assert!(matches!(file_response(&mut observer_frames, "request", path).await, Server::Result { error: Some(_), .. }));
                download_link(&mut hub.borrow_mut(), client, path, &live.branch, path);
                assert!(matches!(file_response(&mut frames, "request", path).await,
                    Server::Download { name, data, offset: 0, .. } if name == path && data == "ZmlsZSBieXRlcw=="));
                download_link(&mut hub.borrow_mut(), observer, path, &live.branch, path);
                assert!(matches!(file_response(&mut observer_frames, "request", path).await,
                    Server::DownloadError { error, .. } if error == FILE_UNAVAILABLE));
            }
            hub.borrow_mut().open(client, "a".into(), false);
            file_response(&mut frames, "type", "state").await;
            file_request(&mut hub.borrow_mut(), client, "reopened", &live.branch, "history.txt");
            assert!(matches!(file_response(&mut frames, "request", "reopened").await, Server::Result { error: Some(_), .. }));
        }).await;
    }

    const SENT_REPORT: &str = "local://upload-t0Ab12/1-report.md";
    const SENT_MODEL: &str = "local://upload-t0Ab12/2-model.glb";
    const HISTORY_REPORT: &str = "local://upload-t1Ab12/1-old.md";
    const ASSISTANT_REPORT: &str = "local://upload-t2Ab12/1-assistant.md";
    const TOOL_REPORT: &str = "local://upload-t2Ab12/2-tool.md";
    const BODY_REPORT: &str = "local://upload-t2Ab12/3-body.md";

    fn attachment_message(role: &str, text: String) -> sessions::Message {
        sessions::Message {
            entry_id: None,
            role: role.into(),
            text,
            tool: None,
            timestamp: None,
        }
    }

    fn sent_attachment_text(uri: &str) -> String {
        format!("Review this.\n\nAttached files:\n{uri}")
    }

    fn attachment_hub(
        fixture: &FileFixture,
        terminal: bool,
        rows: &[(&str, String)],
    ) -> (Rc<RefCell<Hub>>, PathBuf) {
        use serde_json::json;
        use std::{fs, os::unix::fs::PermissionsExt};

        let primary = fixture.0.join("sessions");
        let additional = terminal.then(|| fixture.0.join("companion/sessions"));
        fs::create_dir_all(
            additional
                .as_deref()
                .unwrap_or(&primary)
                .join(".companion-owners"),
        )
        .unwrap();
        let bucket = primary.join("bucket");
        fs::create_dir_all(&bucket).unwrap();
        let journal = bucket.join("2026-12-30_a.jsonl");
        let mut text = format!(
            "{}\n",
            json!({
                "type":"session", "id":"a", "cwd":fixture.workspace(), "title":"Attachment session"
            })
        );
        for (role, body) in rows {
            text += &format!(
                "{}\n",
                json!({
                    "type":"message", "message":{"role":role,"content":body}
                })
            );
        }
        fs::write(&journal, text).unwrap();

        let cli = fixture.0.join("cli");
        fs::write(
            &cli,
            r#"#!/bin/sh
test "$1" = "--companion-lifecycle" && test "$2" = "check" || exit 1
printf '{"result":"%s/bucket"}\n' "$OMP_COMPANION_MANAGED_SESSIONS"
"#,
        )
        .unwrap();
        fs::set_permissions(&cli, fs::Permissions::from_mode(0o700)).unwrap();
        let manager = Manager::for_test_stores(
            &primary,
            additional.as_deref(),
            cli,
            fixture.0.clone(),
            fixture.workspace(),
        )
        .unwrap();
        let hub = Hub::new(primary, additional);
        hub.borrow_mut().trusted_project = None;
        hub.borrow_mut().manager = Some(manager.into());
        (hub, journal)
    }

    fn put_attachment(journal: &Path, uri: &str, bytes: &[u8]) {
        let path = journal
            .with_extension("")
            .join("local")
            .join(uri.strip_prefix("local://").unwrap());
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, bytes).unwrap();
    }

    #[tokio::test]
    async fn task_files_require_the_paired_detail_exact_link_and_current_revision() {
        use omp_core::{
            explorer::{Query, Reply},
            handoffs::{Action, Brief, Kind},
        };
        LocalSet::new().run_until(async {
            let fixture = FileFixture::new();
            let (hub, journal) = attachment_hub(&fixture, false, &[]);
            let project = fixture.workspace().to_str().unwrap().to_owned();
            hub.borrow_mut().start_handoffs(&fixture.0.join("tasks.db")).unwrap();
            put_attachment(&journal, "local://plan.md", b"plan");
            put_attachment(&journal, "local://v2/change log.md", b"changes");
            put_attachment(&journal, "local://neighbor.md", b"not shared");
            fixture.put("plan.md");
            let (tx, mut owner) = mpsc::channel(16);
            let bridge = hub.borrow_mut().join(Role::Bridge, tx);
            let mut live = state();
            live.branch = "main".into();
            live.session.project.clone_from(&project);
            file_state(&mut hub.borrow_mut(), bridge, &live, None);
            let (tx, mut frames) = mpsc::channel(32);
            let (_revoke, token) = watch::channel(());
            let peer = hub.borrow_mut().join_socket(Role::Client, tx, Some(token), None);
            file_response(&mut frames, "type", "list").await;
            let (tx, mut unpaired) = mpsc::channel(16);
            let other = hub.borrow_mut().join(Role::Client, tx);
            file_response(&mut unpaired, "type", "list").await;

            let brief = Brief {
                kind: Kind::Review, title: "Review notes".into(),
                why: "Owner review".into(), findings: "Ready".into(),
                instructions: "Check changes".into(), blocked: "Publication".into(),
                revision: "Draft: local://plan.md (second pass)".into(),
                resources: vec!["[Changes](local://v2/change%20log.md)".into()],
                ..Default::default()
            };
            let agent = |request: &str, action: Action| {
                assert!(hub.borrow_mut().receive(bridge, &encode(&Server::Owner {
                    id: "a".into(), branch: "main".into(), request: request.into(),
                    run: "review-run".into(), action,
                })));
            };
            let response = async |rx: &mut mpsc::Receiver<Utf8Bytes>, request: &str| {
                tokio::time::timeout(Duration::from_secs(3), async {
                    loop {
                        let value: serde_json::Value = serde_json::from_str(&rx.recv().await.unwrap()).unwrap();
                        if value["request"] == request {
                            assert!(value["event"]["error"].is_null(), "{value}");
                            break value["event"]["detail"]["id"].as_str().unwrap().to_owned();
                        }
                    }
                }).await.unwrap()
            };
            agent("create", Action { op: "create".into(), brief: Some(brief.clone()), ..Default::default() });
            let task = response(&mut owner, "create").await;
            let request = |who, session: &str, revision, path: &str| {
                send_client(&mut hub.borrow_mut(), who, Client::Explorer {
                    request: "preview".into(), id: session.into(), project: project.clone(),
                    branch: String::new(), download: false,
                    query: Query::TaskFile { task: task.clone(), revision, path: path.into() },
                });
            };
            let preview = async |rx: &mut mpsc::Receiver<Utf8Bytes>| {
                let Server::Explorer { reply, .. } = file_response(rx, "request", "preview").await else {
                    panic!("expected document response");
                };
                reply
            };
            request(peer, "a", 1, "local://plan.md");
            assert!(matches!(preview(&mut frames).await, Reply::Error { .. }));
            send_client(&mut hub.borrow_mut(), peer, Client::Handoffs {
                request: "get".into(),
                action: Action { op: "get".into(), id: task.clone(), ..Default::default() },
            });
            assert!(matches!(file_response(&mut frames, "request", "get").await,
                Server::Handoffs { event, .. } if event.detail.as_ref().unwrap().task_files));
            request(other, "a", 1, "local://plan.md");
            assert!(matches!(preview(&mut unpaired).await, Reply::Error { .. }));
            for (session, revision, path) in [
                ("b", 1, "local://plan.md"), ("a", 2, "local://plan.md"),
                ("a", 1, "local://neighbor.md"), ("a", 1, "local://%70lan.md"),
            ] {
                request(peer, session, revision, path);
                assert!(matches!(preview(&mut frames).await, Reply::Error { .. }));
            }
            for (uri, expected) in [("local://plan.md", "cGxhbg=="), ("local://v2/change%20log.md", "Y2hhbmdlcw==")] {
                request(peer, "a", 1, uri);
                assert!(matches!(preview(&mut frames).await,
                    Reply::File { path, data, .. } if path == uri && data == expected));
            }
            assert!(hub.borrow().peers[&peer].selected.is_none());
            agent("revise", Action {
                op: "update".into(), id: task.clone(), version: 1,
                brief: Some(Brief { revision: "New revision".into(), ..brief }),
                reply: Some(omp_core::handoffs::Reply { text: "Updated".into(), ..Default::default() }),
                ..Default::default()
            });
            assert_eq!(response(&mut owner, "revise").await, task);
            request(peer, "a", 1, "local://plan.md");
            assert!(matches!(preview(&mut frames).await, Reply::Error { .. }));
        }).await;
    }

    #[tokio::test]
    async fn attachment_live_preview_download_and_model_stream_require_the_current_paired_chat() {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        use omp_core::protocol::DOWNLOAD_CHUNK;

        LocalSet::new().run_until(async {
            let fixture = FileFixture::new();
            let (hub, journal) = attachment_hub(&fixture, false, &[]);
            put_attachment(&journal, SENT_REPORT, b"# Report");
            let mut model = vec![0; DOWNLOAD_CHUNK + 1];
            model[..4].copy_from_slice(b"glTF");
            model[DOWNLOAD_CHUNK] = 0x7f;
            put_attachment(&journal, SENT_MODEL, &model);
            let (tx, _owner) = mpsc::channel(16);
            let bridge = hub.borrow_mut().join(Role::Bridge, tx);
            let (tx, mut frames) = mpsc::channel(16);
            let (_revoke, token) = watch::channel(());
            let peer = hub.borrow_mut().join_socket(Role::Client, tx, Some(token), None);
            let (tx, mut unpaired_frames) = mpsc::channel(16);
            let unpaired = hub.borrow_mut().join(Role::Client, tx);
            file_response(&mut frames, "type", "list").await;
            file_response(&mut unpaired_frames, "type", "list").await;

            let mut live = state();
            live.branch = "first".into();
            live.session.project = fixture.workspace().into_os_string().into_string().unwrap();
            live.messages = vec![attachment_message("user", format!("{}\n{SENT_MODEL}", sent_attachment_text(SENT_REPORT)))];
            file_state(&mut hub.borrow_mut(), bridge, &live, None);
            for (peer, frames) in [(peer, &mut frames), (unpaired, &mut unpaired_frames)] {
                hub.borrow_mut().open(peer, "a".into(), false);
                file_response(frames, "type", "state").await;
            }

            file_request(&mut hub.borrow_mut(), unpaired, "unpaired-preview", "first", SENT_REPORT);
            assert!(matches!(file_response(&mut unpaired_frames, "request", "unpaired-preview").await,
                Server::Result { error: Some(error), .. } if error == FILE_UNAVAILABLE));
            download_link(&mut hub.borrow_mut(), unpaired, "unpaired-download", "first", SENT_MODEL);
            assert!(matches!(file_response(&mut unpaired_frames, "request", "unpaired-download").await,
                Server::Result { error: Some(error), .. } if error == FILE_UNAVAILABLE));

            file_request(&mut hub.borrow_mut(), peer, "preview", "first", SENT_REPORT);
            assert!(matches!(file_response(&mut frames, "request", "preview").await,
                Server::File { name, mime, data, .. } if name == "report.md" && mime == "text/plain" && data == STANDARD.encode(b"# Report")));
            download_link(&mut hub.borrow_mut(), peer, "download", "first", SENT_REPORT);
            assert!(matches!(file_response(&mut frames, "request", "download").await,
                Server::Download { name, data, offset: 0, .. } if name == "report.md" && data == STANDARD.encode(b"# Report")));

            download_link(&mut hub.borrow_mut(), peer, "model", "first", SENT_MODEL);
            assert!(matches!(file_response(&mut frames, "request", "model").await,
                Server::Download { name, data, offset: 0, size, .. } if name == "model.glb" && size == model.len() as u64
                    && STANDARD.decode(&data).unwrap().as_slice() == &model[..DOWNLOAD_CHUNK]));
            download_ack(&mut hub.borrow_mut(), peer, "model", Some(DOWNLOAD_CHUNK as u64));
            assert!(matches!(file_response(&mut frames, "request", "model").await,
                Server::Download { name, data, offset, .. } if name == "model.glb" && offset == DOWNLOAD_CHUNK as u64 && data == "fw=="));

            live.session.project = fixture.0.to_str().unwrap().into();
            file_state(&mut hub.borrow_mut(), bridge, &live, None);
            file_response(&mut frames, "type", "state").await;
            file_request(&mut hub.borrow_mut(), peer, "wrong-project", "first", SENT_REPORT);
            assert!(matches!(file_response(&mut frames, "request", "wrong-project").await,
                Server::Result { error: Some(error), .. } if error == FILE_UNAVAILABLE));
        }).await;
    }

    #[tokio::test]
    async fn attachment_history_only_grants_the_readers_published_user_suffix() {
        LocalSet::new().run_until(async {
            let fixture = FileFixture::new();
            let (hub, journal) = attachment_hub(&fixture, false, &[]);
            for uri in [HISTORY_REPORT, ASSISTANT_REPORT, TOOL_REPORT, BODY_REPORT] {
                put_attachment(&journal, uri, b"history bytes");
            }
            let (tx, mut owner) = mpsc::channel(16);
            let bridge = hub.borrow_mut().join(Role::Bridge, tx);
            let (tx, mut frames) = mpsc::channel(16);
            let (_revoke, token) = watch::channel(());
            let peer = hub.borrow_mut().join_socket(Role::Client, tx, Some(token), None);
            let (tx, mut observer_frames) = mpsc::channel(16);
            let (_observer_revoke, token) = watch::channel(());
            let observer = hub.borrow_mut().join_socket(Role::Client, tx, Some(token), None);
            file_response(&mut frames, "type", "list").await;
            file_response(&mut observer_frames, "type", "list").await;

            let mut live = state();
            live.branch = "first".into();
            live.history = Some(Default::default());
            live.session.project = fixture.workspace().into_os_string().into_string().unwrap();
            let root = fixture.workspace();
            file_state(&mut hub.borrow_mut(), bridge, &live, Some(&root));
            for (peer, frames) in [(peer, &mut frames), (observer, &mut observer_frames)] {
                hub.borrow_mut().open(peer, "a".into(), false);
                file_response(frames, "type", "state").await;
            }
            assert!(hub.borrow_mut().receive(peer, r#"{"type":"history","id":"a","request":"history","branch":"first","before":[1,0]}"#));
            let Client::History { request, .. } = serde_json::from_str(&owner.try_recv().unwrap()).unwrap() else {
                panic!("history did not reach the terminal");
            };
            assert!(hub.borrow_mut().receive(bridge, &encode(&Server::History {
                id: "a".into(),
                request,
                branch: live.branch.clone(),
                history: Default::default(),
                messages: vec![
                    attachment_message("assistant", sent_attachment_text(ASSISTANT_REPORT)),
                    attachment_message("toolResult", sent_attachment_text(TOOL_REPORT)),
                    attachment_message("user", format!("{BODY_REPORT}\n\nAttached files:\n{HISTORY_REPORT}")),
                ],
                images: Default::default(),
            })));
            file_response(&mut frames, "request", "history").await;
            file_request(&mut hub.borrow_mut(), peer, "history-preview", "first", HISTORY_REPORT);
            assert!(matches!(file_response(&mut frames, "request", "history-preview").await,
                Server::File { name, data, .. } if name == "old.md" && data == "aGlzdG9yeSBieXRlcw=="));

            download_link(&mut hub.borrow_mut(), peer, "history-download", "first", HISTORY_REPORT);
            assert!(matches!(file_response(&mut frames, "request", "history-download").await,
                Server::Download { name, data, offset: 0, .. } if name == "old.md" && data == "aGlzdG9yeSBieXRlcw=="));
            download_link(&mut hub.borrow_mut(), observer, "not-published", "first", HISTORY_REPORT);
            assert!(matches!(file_response(&mut observer_frames, "request", "not-published").await,
                Server::Result { error: Some(error), .. } if error == FILE_UNAVAILABLE));
            for (request, branch, uri) in [
                ("assistant", "first", ASSISTANT_REPORT),
                ("tool", "first", TOOL_REPORT),
                ("body", "first", BODY_REPORT),
                ("wrong-branch", "old", HISTORY_REPORT),
            ] {
                download_link(&mut hub.borrow_mut(), peer, request, branch, uri);
                assert!(matches!(file_response(&mut frames, "request", request).await,
                    Server::Result { error: Some(error), .. } if error == FILE_UNAVAILABLE));
            }
            live.branch = "second".into();
            file_state(&mut hub.borrow_mut(), bridge, &live, Some(&root));
            file_response(&mut frames, "type", "state").await;
            file_request(&mut hub.borrow_mut(), peer, "changed-branch", "second", HISTORY_REPORT);
            assert!(matches!(file_response(&mut frames, "request", "changed-branch").await,
                Server::Result { error: Some(error), .. } if error == FILE_UNAVAILABLE));
        }).await;
    }

    #[tokio::test]
    async fn attachment_saved_terminal_history_uses_its_journal_not_the_managed_store() {
        LocalSet::new().run_until(async {
            let fixture = FileFixture::new();
            let (hub, journal) = attachment_hub(&fixture, true, &[
                ("user", sent_attachment_text(SENT_REPORT)),
                ("assistant", sent_attachment_text(ASSISTANT_REPORT)),
            ]);
            put_attachment(&journal, SENT_REPORT, b"# Terminal");
            put_attachment(&journal, ASSISTANT_REPORT, b"not sent");
            let (tx, mut frames) = mpsc::channel(16);
            let (_revoke, token) = watch::channel(());
            let peer = hub.borrow_mut().join_socket(Role::Client, tx, Some(token), None);
            file_response(&mut frames, "type", "list").await;
            hub.borrow_mut().open(peer, "a".into(), false);
            file_response(&mut frames, "type", "state").await;
            file_request(&mut hub.borrow_mut(), peer, "saved-preview", "", SENT_REPORT);
            assert!(matches!(file_response(&mut frames, "request", "saved-preview").await,
                Server::File { name, data, .. } if name == "report.md" && data == "IyBUZXJtaW5hbA=="));
            file_request(&mut hub.borrow_mut(), peer, "saved-forgery", "", ASSISTANT_REPORT);
            assert!(matches!(file_response(&mut frames, "request", "saved-forgery").await,
                Server::Result { error: Some(error), .. } if error == FILE_UNAVAILABLE));

            let (tx, _owner) = mpsc::channel(16);
            let bridge = hub.borrow_mut().join(Role::Bridge, tx);
            let mut live = state();
            live.branch = "live".into();
            live.session.project = fixture.workspace().into_os_string().into_string().unwrap();
            file_state(&mut hub.borrow_mut(), bridge, &live, None);
            file_response(&mut frames, "type", "state").await;
            hub.borrow_mut().open(peer, "a".into(), true);
            file_response(&mut frames, "type", "state").await;
            download_link(&mut hub.borrow_mut(), peer, "detached-download", "", SENT_REPORT);
            assert!(matches!(file_response(&mut frames, "request", "detached-download").await,
                Server::Download { name, data, offset: 0, .. } if name == "report.md" && data == "IyBUZXJtaW5hbA=="));
        }).await;
    }

    #[tokio::test]
    async fn file_saved_chat_requires_an_explicit_root_matching_the_current_header() {
        use serde_json::json;

        LocalSet::new().run_until(async {
            let fixture = FileFixture::new();
            fixture.put("report.txt");
            let root = fixture.workspace();
            let catalog = fixture.0.join("catalog");
            std::fs::create_dir(&catalog).unwrap();
            let journal = catalog.join("saved.jsonl");
            let replace = |cwd: &Path| {
                let header = json!({"type":"session","id":"a","title":"Saved","cwd":cwd});
                let row = json!({"type":"message","message":{"role":"user","content":"[Report](report.txt)"}});
                std::fs::write(&journal, format!("{header}\n{row}\n")).unwrap();
            };
            replace(&root);
            let hub = Hub::new(catalog, None);
            hub.borrow_mut().trusted_project = None;
            let (tx, mut frames) = mpsc::channel(16);
            let client = hub.borrow_mut().join(Role::Client, tx);
            file_response(&mut frames, "type", "list").await;
            hub.borrow_mut().open(client, "a".into(), false);
            file_response(&mut frames, "type", "state").await;
            file_request(&mut hub.borrow_mut(), client, "untrusted", "", "report.txt");
            assert!(matches!(file_response(&mut frames, "request", "untrusted").await, Server::Result { error: Some(_), .. }));

            hub.borrow_mut().trusted_project = Some(root.clone());
            hub.borrow_mut().open(client, "a".into(), false);
            file_response(&mut frames, "type", "state").await;
            file_request(&mut hub.borrow_mut(), client, "trusted", "", "report.txt");
            assert!(matches!(file_response(&mut frames, "request", "trusted").await, Server::File { name, .. } if name == "report.txt"));
            download_link(&mut hub.borrow_mut(), client, "saved-download", "", "report.txt");
            assert!(matches!(file_response(&mut frames, "request", "saved-download").await,
                Server::Download { name, data, offset: 0, .. } if name == "report.txt" && data == "ZmlsZSBieXRlcw=="));

            replace(&fixture.0);
            hub.borrow_mut().open(client, "a".into(), false);
            file_response(&mut frames, "type", "state").await;
            file_request(&mut hub.borrow_mut(), client, "replaced-journal", "", "report.txt");
            assert!(matches!(file_response(&mut frames, "request", "replaced-journal").await, Server::Result { error: Some(_), .. }));
        }).await;
    }

    #[tokio::test]
    async fn legacy_bridge_can_only_select_the_configured_image_directory() {
        let local = LocalSet::new();
        let _enter = local.enter();
        let hub = Hub::new(PathBuf::new(), None);
        let mut hub = hub.borrow_mut();
        let (tx, _owner) = mpsc::channel(8);
        let bridge = hub.join(Role::Bridge, tx);
        let mut live = state();
        live.stream = Some(r#"<img src="reports/chart.jpg" alt="Chart">"#.into());
        let job = |hub: &mut Hub, state: &State| {
            assert!(hub.receive(bridge, &state_frame(state)));
            hub.peers[&bridge].image_job.clone()
        };
        hub.trusted_project = None;
        assert!(job(&mut hub, &live).is_none());
        hub.trusted_project = Some("/work".into());
        let allowed = job(&mut hub, &live).unwrap();
        assert_eq!(allowed.sources, ["reports/chart.jpg"]);
        assert_eq!(allowed.root, PathBuf::from("/work"));
        live.session.project = "/work/other".into();
        assert!(job(&mut hub, &live).is_none());
    }

    #[test]
    fn saved_reasoning_fallback_restores_original_reply_boundaries() {
        use std::io::Write;
        const SENT: i64 = 1760000000123;
        let fixture = FileFixture::new();
        let mut saved = state();
        saved.session.live = false;
        let reply = |text: &str| sessions::Message {
            entry_id: None,
            role: "assistant".into(),
            text: text.into(),
            tool: None,
            timestamp: None,
        };
        saved.messages = vec![reply(""), reply("separate turn")];
        saved.messages[0].timestamp = Some(SENT);
        let image = "![Chart](chart.png)";
        let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
        png.resize(2048, 0);
        std::fs::write(fixture.workspace().join("chart.png"), png).unwrap();
        let padding = MAX_BYTES - state_frame(&saved).len() - 1024 - 64 - image.len();
        let mut journal = std::fs::File::create(fixture.workspace().join("chat.jsonl")).unwrap();
        let header = serde_json::json!({"type":"session","id":"a","title":"Saved","cwd":fixture.workspace()});
        writeln!(journal, "{header}").unwrap();
        write!(journal, r#"{{"type":"message","message":{{"role":"assistant","timestamp":{SENT},"content":[{{"type":"text","text":"{}"}}"#, "a".repeat(padding)).unwrap();
        for _ in 0..64 {
            write!(journal, r#",{{"type":"thinking","summary":false,"thinking":"checking"}},{{"type":"text","text":"b"}}"#).unwrap();
        }
        writeln!(journal, r#",{{"type":"text","text":"{image}"}}]}}}}"#).unwrap();
        writeln!(
            journal,
            r#"{{"type":"message","message":{{"role":"assistant","content":"separate turn"}}}}"#
        )
        .unwrap();
        drop(journal);
        let session = sessions::list(&fixture.workspace()).unwrap().pop().unwrap();
        let mut conversation =
            sessions::load_with_project_root(&session, &fixture.workspace()).unwrap();
        saved.messages = conversation.messages;
        saved.saved_replies = conversation.saved_replies;
        saved.images = conversation.images.into();
        assert_eq!(saved.saved_replies, [[0, 128]]);
        assert_eq!(
            saved.messages.iter().filter(|m| m.is_reasoning()).count(),
            64
        );
        let frame = saved_state_frame(&mut saved, &mut conversation.layout);
        let Server::State { state } = serde_json::from_str(&frame).unwrap() else {
            panic!("split fragments still exceeded the saved frame budget");
        };
        assert_eq!(state.messages.len(), 2);
        assert_eq!(state.messages[0].text.len(), padding + 64 + image.len());
        assert_eq!(state.messages[0].timestamp, Some(SENT));
        assert!(
            state.messages[0]
                .text
                .ends_with(&format!("{}{image}", "b".repeat(64)))
        );
        assert!(state.images.is_empty());
        assert!(state.saved_replies.is_empty());
        assert_eq!(state.messages[1], reply("separate turn"));
        assert_eq!(frame.len(), MAX_BYTES - 1024);
    }

    #[test]
    fn saved_album_ranges_remap_and_cannot_displace_dialogue_at_the_frame_limit() {
        let mut saved = state();
        saved.session.live = false;
        saved.messages = vec![
            sessions::Message {
                entry_id: None,
                role: "assistant".into(),
                text: String::new(),
                tool: None,
                timestamp: None,
            },
            sessions::Message {
                entry_id: None,
                role: "reasoning".into(),
                text: "Checking".into(),
                tool: None,
                timestamp: None,
            },
            sessions::Message {
                entry_id: None,
                role: "image".into(),
                text: "data:image/png;base64,AAAA".into(),
                tool: None,
                timestamp: None,
            },
        ];
        let attachment = saved.messages[2].clone();
        saved.messages.extend([attachment.clone(), attachment]);
        let padding = MAX_BYTES - try_state_frame(&saved).unwrap().len();
        saved.saved_replies = vec![[0, 2]];
        saved.saved_albums = vec![[3, 4]];
        saved.messages[0].text = "a".repeat(padding);
        let frame = saved_state_frame(&mut saved, &mut sessions::SavedLayout::default());
        assert!(frame.len() <= MAX_BYTES);
        let Server::State { state } = serde_json::from_str(&frame).unwrap() else {
            panic!("reply ranges made the saved dialogue unavailable");
        };
        assert_eq!(state.messages[0].text.len(), padding);
        assert_eq!(state.messages[1].role, "image");
        assert_eq!(state.saved_replies, [[0, 1]]);
        assert_eq!(state.saved_albums, [[2, 3]]);

        saved.saved_replies.clear();
        let remaining = MAX_BYTES - try_state_frame(&saved).unwrap().len();
        saved.messages[0].text.push_str(&"a".repeat(remaining));
        saved.saved_replies.push([0, 1]);
        let frame = saved_state_frame(&mut saved, &mut sessions::SavedLayout::default());
        let Server::State { state } = serde_json::from_str(&frame).unwrap() else {
            panic!("the reply lost its attachment at the legacy frame boundary");
        };
        assert_eq!(state, saved);

        // Fill even the compact frame, then add optional send times.
        saved.messages[0]
            .text
            .extend(std::iter::repeat_n('a', MAX_BYTES - frame.len()));
        for row in &mut saved.messages {
            row.timestamp = Some(1760000000123);
        }
        let frame = saved_state_frame(&mut saved, &mut sessions::SavedLayout::default());
        assert_eq!(frame.len(), MAX_BYTES);
        let Server::State { state } = serde_json::from_str(&frame).unwrap() else {
            panic!("send times made the saved dialogue unavailable");
        };
        assert!(state.messages.iter().all(|row| row.timestamp.is_none()));
        assert_eq!(state, saved);

        let albums = std::mem::take(&mut saved.saved_albums);
        let album_bytes = MAX_BYTES - compact_saved_state_frame(&saved).unwrap().len();
        saved.messages[0]
            .text
            .extend(std::iter::repeat_n('a', album_bytes));
        saved.saved_albums = albums;
        let frame = saved_state_frame(&mut saved, &mut sessions::SavedLayout::default());
        assert_eq!(frame.len(), MAX_BYTES);
        let Server::State { state } = serde_json::from_str(&frame).unwrap() else {
            panic!("sent albums made the saved dialogue unavailable");
        };
        assert!(state.saved_albums.is_empty());
        assert_eq!(state.saved_replies, [[0, 1]]);
        assert_eq!(state, saved);
    }

    #[tokio::test]
    async fn only_a_full_saved_journal_can_publish_saved_albums() {
        LocalSet::new()
            .run_until(async {
                let fixture = FileFixture::new();
                let root = fixture.workspace();
                let header = serde_json::json!({"type":"session","id":"a","cwd":root});
                let image = serde_json::json!({
                    "type":"image", "mimeType":"image/png", "data":"iVBORw0KGgpzZWNvbmQ="
                });
                let entry = serde_json::json!({
                    "type":"message", "message":{"role":"user","content":[
                        {"type":"text","text":"Photos"}, image, image
                    ]}
                });
                std::fs::write(root.join("chat.jsonl"), format!("{header}\n{entry}\n")).unwrap();
                let hub = Hub::new(root.clone(), None);
                let (tx, mut frames) = mpsc::channel(16);
                let client = hub.borrow_mut().join(Role::Client, tx);
                file_response(&mut frames, "type", "list").await;
                hub.borrow_mut().open(client, "a".into(), false);
                let Server::State { state: saved } =
                    file_response(&mut frames, "type", "state").await
                else {
                    panic!("opening the journal did not send its state");
                };
                assert_eq!(saved.saved_albums, [[1, 2]]);
                assert!(saved.saved_replies.is_empty());
                assert!(
                    saved.messages[1..]
                        .iter()
                        .all(|row| row.text.starts_with("data:image/png;"))
                );

                let (tx, _owner) = mpsc::channel(8);
                let bridge = hub.borrow_mut().join(Role::Bridge, tx);
                let mut live = state();
                live.session.project = root.display().to_string();
                live.messages = saved.messages;
                live.saved_albums = saved.saved_albums;
                file_state(&mut hub.borrow_mut(), bridge, &live, None);
                assert!(matches!(
                    file_response(&mut frames, "type", "state").await,
                    Server::State { state } if state.session.live && state.saved_albums.is_empty()
                ));

                hub.borrow_mut().open(client, "a".into(), true);
                assert!(matches!(
                    file_response(&mut frames, "type", "state").await,
                    Server::State { state } if state.saved_albums.is_empty() && state.messages.len() == 1
                ));
            })
            .await;
    }

    #[tokio::test]
    async fn saved_reasoning_does_not_displace_visible_file_links() {
        LocalSet::new().run_until(async {
            let fixture = FileFixture::new();
            fixture.put("shown.txt");
            fixture.put("reasoning.txt");
            let root = fixture.workspace();
            let catalog = fixture.0.join("catalog");
            std::fs::create_dir(&catalog).unwrap();
            let mut journal = format!("{}\n", serde_json::json!({"type":"session","id":"a","title":"Saved","cwd":root}));
            journal.push_str("{\"type\":\"message\",\"message\":{\"role\":\"user\",\"content\":\"[Shown](shown.txt)\"}}\n");
            journal.push_str(&"{\"type\":\"message\",\"message\":{\"role\":\"user\",\"content\":\"Next\"}}\n".repeat(999));
            let file = catalog.join("chat.jsonl");
            for variant in ["plain", "reasoning", "interleaved"] {
                let original = journal.len();
                let hidden = serde_json::json!({"type":"thinking","summary":false,"thinking":"[Hidden](reasoning.txt)"});
                let text = serde_json::json!({"type":"text","text":"More"});
                let mut content = vec![text.clone()];
                for _ in 0..64 {
                    if variant != "plain" {
                        content.push(hidden.clone());
                    }
                    if variant == "interleaved" {
                        content.push(text.clone());
                    }
                }
                journal.push_str(&serde_json::json!({"type":"message","message":{"role":"assistant","content":content}}).to_string());
                journal.push('\n');
                std::fs::write(&file, &journal).unwrap();
                let hub = Hub::new(catalog.clone(), None);
                hub.borrow_mut().trusted_project = Some(root.clone());
                let (tx, mut frames) = mpsc::channel(16);
                let client = hub.borrow_mut().join(Role::Client, tx);
                file_response(&mut frames, "type", "list").await;
                let (tx, _owner) = mpsc::channel(8);
                let bridge = hub.borrow_mut().join(Role::Bridge, tx);
                for saved_chat in [false, true] {
                    if saved_chat {
                        let mut live = state();
                        live.session.project = root.display().to_string();
                        assert!(hub.borrow_mut().receive(bridge, &state_frame(&live)));
                        file_response(&mut frames, "type", "state").await;
                    }
                    hub.borrow_mut().open(client, "a".into(), saved_chat);
                    file_response(&mut frames, "type", "state").await;
                    file_request(&mut hub.borrow_mut(), client, "shown", "", "shown.txt");
                    assert!(matches!(file_response(&mut frames, "request", "shown").await, Server::File { name, .. } if name == "shown.txt"), "visible file lost in {variant}, saved chat: {saved_chat}");
                    file_request(&mut hub.borrow_mut(), client, "hidden", "", "reasoning.txt");
                    assert!(matches!(file_response(&mut frames, "request", "hidden").await, Server::Result { error: Some(_), .. }));
                }
                journal.truncate(original);
            }
        }).await;
    }

    #[test]
    fn saved_reasoning_cannot_displace_an_otherwise_readable_reply() {
        let mut saved = state();
        saved.session.live = false;
        saved.messages = vec![
            sessions::Message {
                entry_id: None,
                role: "reasoning".into(),
                text: "r".repeat(4096),
                tool: None,
                timestamp: None,
            },
            sessions::Message {
                entry_id: None,
                role: "assistant".into(),
                text: "a".repeat(MAX_BYTES - 2048),
                tool: None,
                timestamp: None,
            },
        ];
        let frame = saved_state_frame(&mut saved, &mut sessions::SavedLayout::default());
        let Server::State { state } = serde_json::from_str(&frame).unwrap() else {
            panic!("reasoning made the saved reply unavailable");
        };
        assert_eq!(state.messages.last(), saved.messages.last());
    }

    #[test]
    fn reasoning_never_occupies_the_markdown_field_seen_by_legacy_peers() {
        for role in ["reasoning", "reasoningSummary"] {
            let message = sessions::Message {
                entry_id: None,
                role: role.into(),
                text: "![screenshot](private.png) [file](private.txt)".into(),
                tool: None,
                timestamp: None,
            };
            let wire = serde_json::to_value(&message).unwrap();
            assert_eq!(wire["text"], "");
            assert_eq!(wire["reasoningText"], message.text);
            assert_eq!(
                serde_json::from_value::<sessions::Message>(wire).unwrap(),
                message
            );
        }
    }

    #[tokio::test]
    async fn stream_forwards_display_fields_only() {
        let local = LocalSet::new();
        let _enter = local.enter();
        let hub = Hub::new(PathBuf::new(), None);
        let mut hub = hub.borrow_mut();
        let (tx, _owner) = mpsc::channel(8);
        let bridge = hub.join(Role::Bridge, tx);
        assert!(hub.receive(bridge, &state_frame(&state())));
        let (tx, mut client) = mpsc::channel(8);
        let peer = hub.join(Role::Client, tx);
        hub.open(peer, "a".into(), false);
        assert!(hub.receive(bridge, r#"{"type":"stream","id":"a","stream":"","reasoning":[{"text":"Visible","summary":false,"active":true,"thinkingSignature":"opaque"}],"providerRows":[{"role":"toolCall","text":"Before reasoning","tool":{"id":"","name":"edit","intent":"Editing","args":"opaque"}}],"replay":"opaque"}"#));
        let frame = std::iter::from_fn(|| client.try_recv().ok())
            .find(|raw| raw.contains("Visible"))
            .expect("missing projected stream");
        assert!(!frame.contains("opaque"));
        assert!(
            matches!(serde_json::from_str(&frame).unwrap(), Server::Stream { provider_rows, .. }
            if provider_rows[0].text == "Before reasoning")
        );
    }

    #[tokio::test]
    async fn command_preview_replays_only_the_current_tail_without_granting_file_access() {
        LocalSet::new().run_until(async {
            let fixture = FileFixture::new();
            fixture.put("preview-only.txt");
            let root = fixture.workspace();
            let hub = Hub::new(fixture.0.join("catalog"), None);
            let (tx, _owner) = mpsc::channel(16);
            let bridge = hub.borrow_mut().join(Role::Bridge, tx);
            let (tx, mut frames) = mpsc::channel(16);
            let client = hub.borrow_mut().join(Role::Client, tx);
            let mut live = state();
            live.branch = "current".into();
            live.session.project = root.display().to_string();
            file_state(&mut hub.borrow_mut(), bridge, &live, Some(&root));
            hub.borrow_mut().open(client, "a".into(), false);
            file_response(&mut frames, "type", "state").await;

            let tail = "[File](preview-only.txt)";
            for (branch, output) in [("current", "first tail"), ("current", tail), ("old", "stale")] {
                let stream = serde_json::json!({
                    "type": "stream", "id": "a", "branch": branch, "stream": "",
                    "commandPreview": {"id": "bash-1", "command": "printf output", "output": output,
                        "styledOutput": format!("\x1b[32m{output}\x1b[0m")},
                });
                assert!(hub.borrow_mut().receive(bridge, &stream.to_string()));
                if branch == "current" {
                    assert!(matches!(file_response(&mut frames, "type", "stream").await,
                        Server::Stream { command_preview: Some(p), .. }
                        if p.id == "bash-1" && p.command == "printf output" && p.output == output));
                }
            }
            assert!(frames.try_recv().is_err());
            hub.borrow_mut().open(client, "a".into(), false);
            assert!(matches!(file_response(&mut frames, "type", "state").await,
                Server::State { state } if state.command_preview.as_ref().is_some_and(|p|
                    p.output == tail && p.styled_output.as_deref() == Some("\x1b[32m[File](preview-only.txt)\x1b[0m"))));
            file_request(&mut hub.borrow_mut(), client, "preview-file", "current", "preview-only.txt");
            assert!(matches!(file_response(&mut frames, "request", "preview-file").await,
                Server::Result { error: Some(error), .. } if error == FILE_UNAVAILABLE));

            assert!(hub.borrow_mut().receive(bridge,
                r#"{"type":"stream","id":"a","branch":"current","stream":""}"#));
            assert!(matches!(file_response(&mut frames, "type", "stream").await,
                Server::Stream { command_preview: None, .. }));
            hub.borrow_mut().open(client, "a".into(), false);
            assert!(matches!(file_response(&mut frames, "type", "state").await,
                Server::State { state } if state.command_preview.is_none()));
        }).await;
    }

    #[test]
    fn combined_snapshot_and_partial_reply_stay_within_the_frame_limit() {
        let mut live = state();
        live.notice = Some("n".repeat(MAX_BYTES - 1024));
        assert!(state_frame(&live).len() < MAX_BYTES);
        live.stream = Some("s".repeat(1024));
        let frame = state_frame(&live);
        assert!(frame.len() <= MAX_BYTES);
        assert!(
            matches!(serde_json::from_str(&frame), Ok(Server::Error { id: Some(id), .. }) if id == "a")
        );
    }

    #[test]
    fn oversized_saved_preview_keeps_resume_and_only_visible_file_grants() {
        let mut saved = state();
        saved.session.live = false;
        saved.session.manageable = true;
        let row = |role: &str, text: &str| sessions::Message {
            entry_id: None,
            role: role.into(),
            text: text.into(),
            timestamp: None,
            tool: None,
        };
        saved.messages = vec![
            row("assistant", "[Old](old.md) ![Old](old.png)"),
            row("toolResult", &"x".repeat(MAX_BYTES)),
            row("user", "Next"),
            row("image", "first"),
            row("image", "second"),
            row("assistant", "[Current](new.md) ![Chart](new.png)"),
            row("image", "third"),
        ];
        saved.saved_replies = vec![[0, 1], [5, 6]];
        saved.saved_albums = vec![[3, 4]];
        saved.images = Arc::new(sessions::MarkdownImages::from([
            ("old.png".into(), "old".into()),
            ("new.png".into(), "new".into()),
        ]));
        let mut layout = sessions::SavedLayout::default();
        let frame = saved_state_frame(&mut saved, &mut layout);
        let Server::State { state } = serde_json::from_str(&frame).unwrap() else {
            panic!()
        };
        assert_eq!(state, saved);
        assert!(state.session.manageable && !state.session.live);
        assert_eq!(state.revision, "owner");
        assert_eq!(state.messages[0].text, "Next");
        assert_eq!(state.saved_replies, [[3, 4]]);
        assert_eq!(state.saved_albums, [[1, 2]]);
        assert!(state.images.contains_key("new.png") && !state.images.contains_key("old.png"));
        let root = Path::new("/work");
        let refs = files::saved_references(root, &saved.messages, &layout);
        assert!(refs.contains(&files::target(root, "new.md").unwrap()));
        assert!(!refs.contains(&files::target(root, "old.md").unwrap()));
    }

    #[test]
    fn oversized_last_saved_row_still_allows_resume_after_json_escaping() {
        let mut saved = state();
        saved.session.live = false;
        saved.session.manageable = true;
        saved.messages.push(sessions::Message {
            entry_id: None,
            role: "toolResult".into(),
            text: "\0".repeat(MAX_BYTES / 5),
            timestamp: None,
            tool: None,
        });
        let frame = saved_state_frame(&mut saved, &mut sessions::SavedLayout::default());
        let Server::State { state } = serde_json::from_str(&frame).unwrap() else {
            panic!()
        };
        assert!(state.session.manageable && state.messages.is_empty());
        assert_eq!(state.revision, "owner");
        assert!(state.notice.unwrap().contains("too large"));
    }

    #[test]
    fn oversized_history_error_names_the_session_that_could_not_open() {
        let mut saved = state();
        saved.session.live = false;
        saved.messages.push(omp_core::sessions::Message {
            entry_id: None,
            role: "assistant".into(),
            text: "a".repeat(MAX_BYTES),
            tool: None,
            timestamp: None,
        });
        let frame = encode(&Server::State { state: saved });
        assert!(
            matches!(serde_json::from_str(&frame), Ok(Server::Error { id: Some(id), .. }) if id == "a")
        );
    }

    #[tokio::test]
    async fn legacy_session_never_receives_a_prompt_without_its_file() {
        let local = LocalSet::new();
        let _enter = local.enter();
        let hub = Hub::new(PathBuf::new(), None);
        let mut hub = hub.borrow_mut();
        let (tx, mut owner) = mpsc::channel(8);
        let bridge = hub.join(Role::Bridge, tx);
        hub.receive(bridge, &state_frame(&state()));
        let (tx, mut client) = mpsc::channel(8);
        let peer = hub.join(Role::Client, tx);
        hub.open(peer, "a".into(), false);
        client.try_recv().unwrap();
        assert!(hub.receive(peer, r#"{"type":"submit","id":"a","request":"r","revision":"owner","text":"review","files":[{"name":"notes.txt","data":"YQ=="}]}"#));
        assert!(owner.try_recv().is_err());
        assert!(matches!(serde_json::from_str(&client.try_recv().unwrap()),
            Ok(Server::Result{request, error:Some(_), ..}) if request=="r"));
    }

    #[tokio::test]
    async fn running_attachments_are_routed_only_to_a_capable_bridge() {
        use serde_json::{Value, json};

        let local = LocalSet::new();
        let _enter = local.enter();
        let hub = Hub::new(PathBuf::new(), None);
        let mut hub = hub.borrow_mut();
        let (tx, mut owner) = mpsc::channel(8);
        let bridge = hub.join(Role::Bridge, tx);
        let mut live = with_controls();
        live.session.busy = true;
        live.receipts = Some("journal".into());
        let c = live.controls.as_mut().unwrap();
        c.running = true;
        c.images = true;
        c.files = true;
        hub.receive(bridge, &state_frame(&live));
        let (tx, mut client) = mpsc::channel(8);
        let peer = hub.join(Role::Client, tx);
        hub.open(peer, "a".into(), false);
        while client.try_recv().is_ok() {}

        let steer = json!({"op":"steerAttached", "text":"", "images":[{"mimeType":"image/gif","data":"R0lGODlh"}]});
        let queue = json!({"op":"followUpAttached", "text":"Review", "files":[{"name":"layout.pdf","data":"YQ=="}]});
        let route = |hub: &mut Hub, action: &Value| {
            let frame = json!({"type":"control","id":"a","request":"attached","revision":"owner","action":action});
            assert!(hub.receive(peer, &frame.to_string()));
        };
        route(&mut hub, &steer);
        assert!(owner.try_recv().is_err());
        assert!(matches!(
            serde_json::from_str(&client.try_recv().unwrap()),
            Ok(Server::Result { request, error:Some(_), .. }) if request == "attached"
        ));

        live.controls.as_mut().unwrap().running_attachments = true;
        hub.receive(bridge, &state_frame(&live));
        while client.try_recv().is_ok() {}
        for action in [&steer, &queue] {
            route(&mut hub, action);
            let forwarded: Value = serde_json::from_str(&owner.try_recv().unwrap()).unwrap();
            assert_eq!(&forwarded["action"], action);
            assert!(
                forwarded["command"]
                    .as_str()
                    .unwrap()
                    .starts_with("journal:")
            );
            let result = json!({"type":"result", "id":"a", "request":forwarded["request"]});
            assert!(hub.receive(bridge, &result.to_string()));
            assert!(matches!(
                serde_json::from_str(&client.try_recv().unwrap()),
                Ok(Server::Result { request, error:None, .. }) if request == "attached"
            ));
        }
    }

    #[tokio::test]
    async fn streamed_upload_requires_ack_and_uses_the_regular_receipt() {
        use serde_json::{Value, json};

        let local = LocalSet::new();
        let _enter = local.enter();
        let hub = Hub::new(PathBuf::new(), None);
        let mut hub = hub.borrow_mut();
        let (tx, mut owner) = mpsc::channel(8);
        let bridge = hub.join(Role::Bridge, tx);
        let mut live = with_controls();
        live.branch = "branch".into();
        live.receipts = Some("journal".into());
        live.controls.as_mut().unwrap().files = true;
        let (tx, mut client) = mpsc::channel(8);
        let peer = hub.join(Role::Client, tx);
        hub.receive(bridge, &state_frame(&live));
        hub.open(peer, "a".into(), false);
        while client.try_recv().is_ok() {}

        let start = |request: &str| {
            json!({
                "type": "uploadstart", "id": "a", "revision": "owner", "request": request,
                "index": 0, "attachment": {"kind": "file", "name": "example.txt", "size": 1},
            })
        };
        hub.receive(peer, &start("legacy").to_string());
        assert!(owner.try_recv().is_err());
        assert!(matches!(
            serde_json::from_str(&client.try_recv().unwrap()),
            Ok(Server::UploadAck { request, error: Some(error), .. })
                if request == "legacy" && error.contains("Update Arbalest CLI")
        ));

        live.controls.as_mut().unwrap().upload_chunks = true;
        hub.receive(bridge, &state_frame(&live));
        while client.try_recv().is_ok() {}
        let chunk = |request: &str| {
            json!({
                "type": "uploadchunk", "request": request, "index": 0, "offset": 0, "data": "eA==",
            })
        };
        hub.receive(peer, &start("early").to_string());
        let sent: Value = serde_json::from_str(&owner.try_recv().unwrap()).unwrap();
        hub.receive(peer, &chunk("early").to_string());
        let canceled: Value = serde_json::from_str(&owner.try_recv().unwrap()).unwrap();
        assert_eq!(
            canceled,
            json!({"type":"uploadcancel","id":"a","request":sent["request"]})
        );
        assert!(matches!(
            serde_json::from_str(&client.try_recv().unwrap()),
            Ok(Server::UploadAck { request, error: Some(_), .. }) if request == "early"
        ));

        let request = "3b671903-9b98-4724-9546-a632be82e3ee";
        hub.receive(peer, &start(request).to_string());
        let sent: Value = serde_json::from_str(&owner.try_recv().unwrap()).unwrap();
        assert_eq!(sent["branch"], "branch");
        let owner_key = &sent["request"];
        let ack = |hub: &mut Hub, offset: u64| {
            hub.receive(
                bridge,
                &json!({
                    "type":"uploadack", "request":owner_key, "index":0, "offset":offset,
                })
                .to_string(),
            );
        };
        ack(&mut hub, 0);
        assert!(matches!(
            serde_json::from_str(&client.try_recv().unwrap()),
            Ok(Server::UploadAck { request: r, offset: 0, error: None, .. }) if r == request
        ));
        hub.receive(peer, &chunk(request).to_string());
        let sent: Value = serde_json::from_str(&owner.try_recv().unwrap()).unwrap();
        assert_eq!(sent["data"], "eA==");
        assert_eq!(&sent["request"], owner_key);
        ack(&mut hub, 1);
        assert!(matches!(
            serde_json::from_str(&client.try_recv().unwrap()),
            Ok(Server::UploadAck { request: r, offset: 1, error: None, .. }) if r == request
        ));
        hub.receive(peer, &json!({
            "type":"uploadsubmit", "id":"a", "request":request, "revision":"owner", "text":"review", "mode":"submit",
        }).to_string());
        let routed: Value = serde_json::from_str(&owner.try_recv().unwrap()).unwrap();
        assert_eq!(&routed["request"], owner_key);
        assert_eq!(routed["command"], format!("journal:{request}"));
        hub.receive(
            bridge,
            &json!({"type":"result","id":"a","request":owner_key}).to_string(),
        );
        assert!(matches!(
            serde_json::from_str(&client.try_recv().unwrap()),
            Ok(Server::Result { request: r, error: None, .. }) if r == request
        ));
    }

    #[tokio::test]
    async fn queued_attachment_stream_is_private_and_gates_recall() {
        use serde_json::{Value, json};

        let local = LocalSet::new();
        let _enter = local.enter();
        let hub = Hub::new(PathBuf::new(), None);
        let mut hub = hub.borrow_mut();
        let (tx, mut owner) = mpsc::channel(8);
        let bridge = hub.join(Role::Bridge, tx);
        let mut live = with_controls();
        live.branch = "branch".into();
        let controls = live.controls.as_mut().unwrap();
        controls.upload_chunks = true;
        controls.steering = Some(1);
        controls.queue = vec!["Review".into()];
        controls.queue_targets = vec![Some(QueueTarget {
            id: "steer".into(),
            text: Some("Review".into()),
            attachments: vec!["notes.txt".into()],
        })];
        controls.queue_order = vec![Some("steer".into())];
        hub.receive(bridge, &state_frame(&live));

        let (tx, mut client) = mpsc::channel(8);
        let peer = hub.join(Role::Client, tx);
        let (tx, mut outsider) = mpsc::channel(8);
        let other = hub.join(Role::Client, tx);
        for client in [peer, other] {
            hub.open(client, "a".into(), false);
        }
        while client.try_recv().is_ok() {}
        while outsider.try_recv().is_ok() {}

        let control = |op: &str, request: &str| {
            json!({
                "type":"control", "id":"a", "revision":"owner", "request":request,
                "action":{"op":op, "targets":["steer"]},
            })
        };
        hub.receive(peer, &control("previewQueuedStream", "preview").to_string());
        let request: Value = serde_json::from_str(&owner.try_recv().unwrap()).unwrap();
        let key = &request["request"];
        hub.receive(
            bridge,
            &json!({
                "type":"queuepreviewstream", "id":"a", "request":key,
                "attachments":[{"kind":"file", "name":"notes.txt", "size":1}],
            })
            .to_string(),
        );
        assert!(matches!(
            serde_json::from_str(&client.try_recv().unwrap()),
            Ok(Server::QueuePreviewStream { request, .. }) if request == "preview"
        ));
        let next = r#"{"type":"queuepreviewnext","request":"preview","index":0,"offset":0}"#;
        hub.receive(other, next);
        assert!(matches!(
            serde_json::from_str(&outsider.try_recv().unwrap()),
            Ok(Server::QueuePreviewChunk { data, error: Some(_), .. }) if data.is_empty()
        ));
        hub.receive(peer, &control("recallQueued", "early").to_string());
        assert!(matches!(
            serde_json::from_str(&client.try_recv().unwrap()),
            Ok(Server::Result { request, error: Some(_), .. }) if request == "early"
        ));
        assert!(owner.try_recv().is_err());

        hub.receive(peer, next);
        let next: Value = serde_json::from_str(&owner.try_recv().unwrap()).unwrap();
        assert_eq!(&next["request"], key);
        hub.receive(
            bridge,
            &json!({
                "type":"queuepreviewchunk", "request":key, "index":0, "offset":0, "data":"eA==",
            })
            .to_string(),
        );
        assert!(matches!(
            serde_json::from_str(&client.try_recv().unwrap()),
            Ok(Server::QueuePreviewChunk { request, data, error: None, .. }) if request == "preview" && data == "eA=="
        ));
        hub.receive(peer, &control("recallQueued", "ready").to_string());
        let recall: Value = serde_json::from_str(&owner.try_recv().unwrap()).unwrap();
        assert_eq!(&recall["queuePreview"], key);
    }

    #[tokio::test]
    async fn a_steer_edit_routes_only_an_exact_recall_and_never_an_inline_change() {
        use serde_json::{Value, json};

        let local = LocalSet::new();
        let _enter = local.enter();
        let hub = Hub::new(PathBuf::new(), None);
        let mut hub = hub.borrow_mut();
        let (tx, mut owner) = mpsc::channel(8);
        let bridge = hub.join(Role::Bridge, tx);
        let mut live = with_controls();
        let controls = live.controls.as_mut().unwrap();
        controls.steering = Some(1);
        controls.queue = vec!["Preview".into(); 3];
        controls.queue_targets = ["steer", "earlier", "later"]
            .map(|id| {
                Some(QueueTarget {
                    id: id.into(),
                    text: Some(id.into()),
                    attachments: if id == "steer" {
                        vec!["file.txt".into()]
                    } else {
                        vec![]
                    },
                })
            })
            .into();
        controls.queue_order = ["earlier", "steer", "later"]
            .map(|id| Some(id.into()))
            .into();
        hub.receive(bridge, &state_frame(&live));
        let (tx, mut client) = mpsc::channel(8);
        let peer = hub.join(Role::Client, tx);
        hub.open(peer, "a".into(), false);
        while client.try_recv().is_ok() {}

        let route = |hub: &mut Hub, action: &Value| {
            let frame = json!({"type":"control","id":"a","request":"edit","revision":"owner","action":action});
            assert!(hub.receive(peer, &frame.to_string()));
        };
        for action in [
            json!({"op":"editQueued","target":"steer","text":"Edited steer"}),
            json!({"op":"editQueuedAttached","target":"steer","text":"Edited steer","remove":[0]}),
            json!({"op":"recallQueued","targets":["steer"]}),
            json!({"op":"previewQueued","targets":["later","steer"]}),
        ] {
            route(&mut hub, &action);
            assert!(owner.try_recv().is_err());
            assert!(matches!(
                serde_json::from_str(&client.try_recv().unwrap()),
                Ok(Server::Result { error: Some(_), .. })
            ));
        }

        let recall = json!({"op":"recallQueued","targets":["steer","later"]});
        route(&mut hub, &recall);
        let forwarded: Value = serde_json::from_str(&owner.try_recv().unwrap()).unwrap();
        assert_eq!(&forwarded["action"], &recall);
    }

    #[tokio::test]
    async fn queue_edits_target_the_original_attachment_slots() {
        use serde_json::{Value, json};

        let local = LocalSet::new();
        let _enter = local.enter();
        let hub = Hub::new(PathBuf::new(), None);
        let mut hub = hub.borrow_mut();
        let (tx, mut owner) = mpsc::channel(8);
        let bridge = hub.join(Role::Bridge, tx);
        let mut live = with_controls();
        let controls = live.controls.as_mut().unwrap();
        controls.steering = Some(0);
        controls.queue = vec!["Preview".into()];
        controls.queue_targets = vec![Some(QueueTarget {
            id: "queued".into(),
            text: Some("Caption".into()),
            attachments: vec!["report.pdf".into(), "report.pdf".into()],
        })];
        hub.receive(bridge, &state_frame(&live));
        let (tx, mut client) = mpsc::channel(8);
        let peer = hub.join(Role::Client, tx);
        hub.open(peer, "a".into(), false);
        while client.try_recv().is_ok() {}

        let edit = |hub: &mut Hub, target: &str, text: &str, remove: Value| {
            let action =
                json!({"op":"editQueuedAttached","target":target,"text":text,"remove":remove});
            let frame = json!({"type":"control","id":"a","request":"edit","revision":"owner","action":action});
            assert!(hub.receive(peer, &frame.to_string()));
        };
        for (target, text, remove) in [
            ("old-target", "Caption", json!([0])),
            ("queued", "Caption", json!([2])),
            ("queued", "Caption", json!([0, 0])),
            ("queued", " ", json!([0, 1])),
        ] {
            edit(&mut hub, target, text, remove);
            assert!(owner.try_recv().is_err());
            assert!(matches!(
                serde_json::from_str(&client.try_recv().unwrap()),
                Ok(Server::Result { request, error:Some(_), .. }) if request == "edit"
            ));
        }

        edit(&mut hub, "queued", "", json!([1]));
        let forwarded: Value = serde_json::from_str(&owner.try_recv().unwrap()).unwrap();
        assert_eq!(
            forwarded["action"],
            json!({"op":"editQueuedAttached","target":"queued","text":"","remove":[1]})
        );
    }

    #[tokio::test]
    async fn receipt_queries_require_the_selected_owner_and_matching_journal() {
        let local = LocalSet::new();
        let _enter = local.enter();
        let hub = Hub::new(PathBuf::new(), None);
        let mut hub = hub.borrow_mut();
        let (tx, mut owner) = mpsc::channel(8);
        let bridge = hub.join(Role::Bridge, tx);
        let mut session = state();
        hub.receive(bridge, &state_frame(&session));
        let (tx, mut frames) = mpsc::channel(8);
        let client = hub.join(Role::Client, tx);
        let scope = Uuid::new_v4().to_string();
        let command = format!("{scope}:{}", Uuid::new_v4());
        let query = serde_json::to_string(&Client::Receipt {
            id: "a".into(),
            request: "check".into(),
            command: command.clone(),
        })
        .unwrap();
        assert!(hub.receive(client, &query));
        assert!(matches!(
            serde_json::from_str(&frames.try_recv().unwrap()),
            Ok(Server::Result { error: Some(_), .. })
        ));
        hub.open(client, "a".into(), false);
        frames.try_recv().unwrap();
        assert!(hub.receive(client, &query));
        assert!(matches!(
            serde_json::from_str(&frames.try_recv().unwrap()),
            Ok(Server::Receipt {
                status: ReceiptStatus::Unknown,
                ..
            })
        ));
        assert!(owner.try_recv().is_err());

        session.receipts = Some(scope);
        session.session.busy = true;
        hub.receive(bridge, &state_frame(&session));
        while frames.try_recv().is_ok() {}
        assert!(hub.receive(client, &query));
        let Client::Receipt { request, .. } =
            serde_json::from_str(&owner.try_recv().unwrap()).unwrap()
        else {
            panic!()
        };
        assert_ne!(request, "check");
        let reply = |command| {
            encode(&Server::Receipt {
                id: "a".into(),
                request: request.clone(),
                command,
                status: ReceiptStatus::Settled,
            })
        };
        assert!(hub.receive(bridge, &reply("other".into())));
        assert!(frames.try_recv().is_err());
        assert!(hub.receive(bridge, &reply(command)));
        assert!(
            matches!(serde_json::from_str(&frames.try_recv().unwrap()), Ok(Server::Receipt { request, status: ReceiptStatus::Settled, .. }) if request == "check")
        );
    }

    #[tokio::test]
    async fn request_id_growth_cannot_lock_out_future_input() {
        let local = LocalSet::new();
        let _enter = local.enter();
        let hub = Hub::new(PathBuf::new(), None);
        let mut hub = hub.borrow_mut();
        let (tx, mut owner) = mpsc::channel(8);
        let bridge = hub.join(Role::Bridge, tx);
        hub.receive(bridge, &state_frame(&state()));
        let (tx, mut client) = mpsc::channel(8);
        let peer = hub.join(Role::Client, tx);
        hub.open(peer, "a".into(), false);
        client.try_recv().unwrap();
        let prefix = r#"{"type":"submit","id":"a","request":"r","revision":"owner","text":""#;
        let text = "x".repeat(MAX_BYTES - prefix.len() - 2);
        assert!(hub.receive(peer, &format!("{prefix}{text}\"}}")));
        assert!(
            owner.try_recv().is_err(),
            "oversized action reached the bridge"
        );
        let rejection = client.try_recv().unwrap();
        assert!(
            matches!(serde_json::from_str(&rejection), Ok(Server::Result { request, error: Some(_), .. }) if request == "r")
        );
        assert!(hub.receive(
            peer,
            r#"{"type":"submit","id":"a","request":"ok","revision":"owner","text":"retry"}"#
        ));
        assert!(
            matches!(serde_json::from_str(&owner.try_recv().unwrap()), Ok(Client::Submit {text,..}) if text == "retry")
        );
    }

    fn with_controls() -> State {
        let mut live = state();
        live.controls =
            Some(serde_json::from_str(r#"{"running":false,"queue":[],"agents":[]}"#).unwrap());
        live
    }

    #[tokio::test]
    async fn running_pickers_require_capability_and_no_dialog_to_list_models() {
        let local = LocalSet::new();
        let _enter = local.enter();
        let hub = Hub::new(PathBuf::new(), None);
        let mut hub = hub.borrow_mut();
        let (tx, mut owner) = mpsc::channel(8);
        let bridge = hub.join(Role::Bridge, tx);
        let mut live = with_controls();
        live.session.busy = true;
        let controls = live.controls.as_mut().unwrap();
        controls.running = true;
        controls.model = Some("test/first".into());
        hub.receive(bridge, &state_frame(&live));
        let (tx, mut client) = mpsc::channel(8);
        let peer = hub.join(Role::Client, tx);
        hub.open(peer, "a".into(), false);
        let list = r#"{"type":"models","id":"a","request":"list","revision":"owner"}"#;
        for supported in [false, true] {
            live.controls.as_mut().unwrap().running_model = supported;
            live.dialog = supported.then(|| omp_core::protocol::Dialog {
                id: "visible".into(),
                cols: 10,
                lines: vec!["Choose".into()],
                fallback: None,
            });
            hub.receive(bridge, &state_frame(&live));
            while client.try_recv().is_ok() {}
            assert!(hub.receive(peer, list));
            assert!(owner.try_recv().is_err());
            assert!(matches!(
                serde_json::from_str(&client.try_recv().unwrap()),
                Ok(Server::Result { request, error: Some(_), .. }) if request == "list"
            ));
        }
        live.dialog = None;
        hub.receive(bridge, &state_frame(&live));
        assert!(hub.receive(peer, list));
        assert!(matches!(
            serde_json::from_str(&owner.try_recv().unwrap()),
            Ok(Client::Models { id, revision, .. }) if id == "a" && revision == "owner"
        ));
    }

    #[tokio::test]
    async fn opening_a_running_session_gets_the_latest_stream_activity() {
        let local = LocalSet::new();
        let _enter = local.enter();
        let hub = Hub::new(PathBuf::new(), None);
        let mut hub = hub.borrow_mut();
        let (tx, _owner) = mpsc::channel(8);
        let bridge = hub.join(Role::Bridge, tx);
        let mut live = with_controls();
        live.session.busy = true;
        live.controls.as_mut().unwrap().running = true;
        live.controls.as_mut().unwrap().activity = Some("Working".into());
        assert!(hub.receive(bridge, &state_frame(&live)));
        assert!(hub.receive(
            bridge,
            r#"{"type":"stream","id":"a","stream":"","activity":"Reading files","reasoning":[{"text":"Checking","summary":false,"active":true}]}"#
        ));
        assert!(hub.receive(
            bridge,
            r#"{"type":"stream","id":"a","stream":"Partial reply","providerRows":[{"role":"toolResult","text":"Read sources"}],"reasoning":[{"text":"Checking","summary":false,"active":false}]}"#
        ));

        let (tx, mut client) = mpsc::channel(8);
        let peer = hub.join(Role::Client, tx);
        hub.open(peer, "a".into(), false);
        let opened = std::iter::from_fn(|| client.try_recv().ok())
            .find_map(|frame| match serde_json::from_str(&frame).unwrap() {
                Server::State { state } => Some(state),
                _ => None,
            })
            .expect("opening the live session did not send its state");
        assert_eq!(opened.stream.as_deref(), Some("Partial reply"));
        assert_eq!(opened.reasoning[0].text, "Checking");
        assert!(!opened.reasoning[0].active);
        assert_eq!(opened.provider_rows[0].text, "Read sources");
        assert!(opened.messages.is_empty());
        assert!(hub.receive(bridge, r#"{"type":"stream","id":"a","stream":"Corrected"}"#));
        let corrected = hub.peers[&bridge].state.as_ref().unwrap();
        assert!(corrected.reasoning.is_empty() && corrected.provider_rows.is_empty());
        assert_eq!(
            opened.controls.unwrap().activity.as_deref(),
            Some("Reading files")
        );
    }

    #[tokio::test]
    async fn goal_controls_require_current_target_and_eligible_verb() {
        use omp_core::protocol::{Goal, GoalControl, GoalStatus};
        use serde_json::{Value, json};

        let local = LocalSet::new();
        let _enter = local.enter();
        let hub = Hub::new(PathBuf::new(), None);
        let mut hub = hub.borrow_mut();
        let (tx, mut owner) = mpsc::channel(8);
        let bridge = hub.join(Role::Bridge, tx);
        let (tx, mut client) = mpsc::channel(8);
        let peer = hub.join(Role::Client, tx);
        let mut live = with_controls();
        assert!(hub.receive(bridge, &state_frame(&live)));
        hub.open(peer, "a".into(), false);

        let mut attempt = |hub: &mut Hub,
                           live: &State,
                           revision: &str,
                           target: &str,
                           verb: &str,
                           allowed: bool| {
            assert!(hub.receive(bridge, &state_frame(live)));
            while client.try_recv().is_ok() {}
            let action = json!({"op": "goal", "target": target, "verb": verb});
            let frame = json!({
                "type": "control", "id": "a", "request": "goal-action", "revision": revision,
                "action": action,
            });
            assert!(hub.receive(peer, &frame.to_string()));
            if allowed {
                let forwarded: Value = serde_json::from_str(&owner.try_recv().unwrap()).unwrap();
                assert_eq!(forwarded["id"], "a");
                assert_eq!(forwarded["action"], action);
                assert!(hub.receive(
                    bridge,
                    &encode(&Server::Result {
                        id: "a".into(),
                        request: forwarded["request"].as_str().unwrap().into(),
                        error: None,
                    }),
                ));
            } else {
                assert!(owner.try_recv().is_err(), "{verb} reached the terminal");
            }
            assert!(matches!(
                serde_json::from_str(&client.try_recv().unwrap()),
                Ok(Server::Result { id, request, error })
                    if id == "a" && request == "goal-action" && error.is_none() == allowed
            ));
        };

        attempt(&mut hub, &live, "owner", "target", "set", false);
        live.controls.as_mut().unwrap().goal = Some(GoalControl {
            target: String::new(),
            current: None,
        });
        attempt(&mut hub, &live, "owner", "", "set", false);

        for (target, status, eligible) in [
            ("empty", None, &["set"][..]),
            (
                "active",
                Some(GoalStatus::Active),
                &["set", "budget", "pause", "drop"],
            ),
            ("paused", Some(GoalStatus::Paused), &["resume", "drop"]),
            (
                "limited",
                Some(GoalStatus::BudgetLimited),
                &["set", "budget", "pause", "drop"],
            ),
            ("done", Some(GoalStatus::Complete), &["set"]),
        ] {
            live.controls.as_mut().unwrap().goal = Some(GoalControl {
                target: target.into(),
                current: status.map(|status| Goal {
                    id: "goal".into(),
                    objective: "Review inventory".into(),
                    status,
                    tokens_used: 101,
                    time_used_seconds: 10,
                    token_budget: Some(100),
                }),
            });
            for verb in ["set", "budget", "pause", "resume", "drop"] {
                attempt(
                    &mut hub,
                    &live,
                    "owner",
                    target,
                    verb,
                    eligible.contains(&verb),
                );
            }
        }

        // Even with a fresh revision, a target from a different branch must not act.
        live.branch = "other-branch".into();
        live.controls.as_mut().unwrap().goal = Some(GoalControl {
            target: "new-branch".into(),
            current: None,
        });
        attempt(&mut hub, &live, "owner", "done", "set", false);
        attempt(&mut hub, &live, "stale", "new-branch", "set", false);
        live.decision = Some(omp_core::protocol::Decision {
            id: "decision".into(),
            title: "Wait?".into(),
            options: vec!["Yes".into()],
            input: None,
            wait: None,
            launch: false,
            proposal: None,
            review: None,
            media: vec![],
        });
        attempt(&mut hub, &live, "owner", "new-branch", "set", false);
        live.decision = None;
        live.dialog = Some(omp_core::protocol::Dialog {
            id: "dialog".into(),
            cols: 20,
            lines: vec!["Wait?".into()],
            fallback: None,
        });
        attempt(&mut hub, &live, "owner", "new-branch", "set", false);
        live.dialog = None;
        live.session.busy = true;
        live.controls.as_mut().unwrap().running = true;
        attempt(&mut hub, &live, "owner", "new-branch", "set", true);

        assert!(hub.receive(
            peer,
            r#"{"type":"control","id":"a","request":"open-goal","revision":"owner","action":{"op":"goal","target":"new-branch","verb":"set"}}"#
        ));
        let forwarded: Value = serde_json::from_str(&owner.try_recv().unwrap()).unwrap();
        assert_eq!(forwarded["action"]["op"], "goal");
        assert!(hub.receive(
            peer,
            r#"{"type":"control","id":"a","request":"interrupt","revision":"owner","action":{"op":"interrupt"}}"#
        ));
        assert!(matches!(
            serde_json::from_str(&owner.try_recv().unwrap()),
            Ok(Client::Control {
                action: Control::Interrupt,
                ..
            })
        ));
    }

    #[tokio::test]
    async fn shutdown_requires_an_idle_managed_owner_and_fresh_selection() {
        let local = LocalSet::new();
        let _enter = local.enter();
        let hub = Hub::new(PathBuf::new(), None);
        let mut hub = hub.borrow_mut();
        let (tx, mut owner) = mpsc::channel(8);
        let bridge = hub.join(Role::Bridge, tx);
        let mut idle = with_controls();
        idle.session.managed = true;
        idle.commands.push("help".into());
        hub.receive(bridge, &state_frame(&idle));
        let (tx, mut client) = mpsc::channel(8);
        let peer = hub.join(Role::Client, tx);
        let shutdown = |revision: &str| {
            format!(
                r#"{{"type":"control","id":"a","request":"stop","revision":"{revision}","action":{{"op":"shutdown"}}}}"#
            )
        };
        let rejected = |hub: &mut Hub,
                        client: &mut mpsc::Receiver<Utf8Bytes>,
                        owner: &mut mpsc::Receiver<Utf8Bytes>,
                        revision: &str| {
            assert!(hub.receive(peer, &shutdown(revision)));
            assert!(owner.try_recv().is_err());
            assert!(matches!(
                serde_json::from_str(&client.try_recv().unwrap()),
                Ok(Server::Result {request, error: Some(_), ..}) if request == "stop"
            ));
        };
        rejected(&mut hub, &mut client, &mut owner, "owner");
        hub.open(peer, "a".into(), false);
        client.try_recv().unwrap();
        rejected(&mut hub, &mut client, &mut owner, "stale");

        let mut terminal = idle.clone();
        terminal.session.managed = false;
        let mut busy = idle.clone();
        busy.session.busy = true;
        let mut queued = idle.clone();
        queued
            .controls
            .as_mut()
            .unwrap()
            .queue
            .push("pending".into());
        let mut running_command = idle.clone();
        running_command.controls.as_mut().unwrap().running = true;
        let mut decision = idle.clone();
        decision.decision = Some(omp_core::protocol::Decision {
            id: "decision".into(),
            title: "Wait?".into(),
            options: vec!["Yes".into()],
            input: None,
            wait: None,
            launch: false,
            proposal: None,
            review: None,
            media: vec![],
        });
        let mut dialog = idle.clone();
        dialog.dialog = Some(omp_core::protocol::Dialog {
            id: "dialog".into(),
            cols: 20,
            lines: vec!["Wait?".into()],
            fallback: None,
        });
        for unsafe_state in [terminal, busy, queued, running_command, decision, dialog] {
            assert!(hub.receive(bridge, &state_frame(&unsafe_state)));
            while client.try_recv().is_ok() {}
            rejected(&mut hub, &mut client, &mut owner, "owner");
        }

        hub.receive(bridge, &state_frame(&idle));
        while client.try_recv().is_ok() {}
        assert!(hub.receive(
            peer,
            r#"{"type":"submit","id":"a","request":"submit","revision":"owner","text":"hello"}"#
        ));
        let Client::Submit { request, .. } =
            serde_json::from_str(&owner.try_recv().unwrap()).unwrap()
        else {
            panic!("prompt did not reach the owner");
        };
        rejected(&mut hub, &mut client, &mut owner, "owner");
        hub.receive(
            bridge,
            &encode(&Server::Result {
                id: "a".into(),
                request,
                error: None,
            }),
        );
        client.try_recv().unwrap();

        assert!(hub.receive(peer, &shutdown("owner")));
        assert!(matches!(
            serde_json::from_str(&owner.try_recv().unwrap()),
            Ok(Client::Control { action: Control::Shutdown, request, .. }) if request != "stop"
        ));
        rejected(&mut hub, &mut client, &mut owner, "owner");
    }

    #[tokio::test]
    async fn restore_catalog_first_list_includes_saved_and_already_live_sessions() {
        LocalSet::new()
            .run_until(async {
                let fixture = FileFixture::new();
                let root = fixture.0.join("sessions");
                std::fs::create_dir(&root).unwrap();
                for id in ["split", "background"] {
                    std::fs::write(
                        root.join(format!("{id}.jsonl")),
                        format!(r#"{{"type":"session","id":"{id}","cwd":"/work"}}"#),
                    )
                    .unwrap();
                }
                let hub = Hub::new(root, None);
                let (tx, mut reader) = mpsc::channel(8);
                hub.borrow_mut().join(Role::Client, tx);
                let (tx, _terminal) = mpsc::channel(8);
                let bridge = hub.borrow_mut().join(Role::Bridge, tx);
                // Do not yield to the first scan before the bridge publishes.
                assert!(hub.borrow_mut().receive(bridge, &state_frame(&state())));
                let first = file_response(&mut reader, "type", "list").await;
                let Server::List { sessions, .. } = first else {
                    panic!("expected a catalog");
                };
                assert!(sessions.iter().any(|s| s.id == "a" && s.live));
                for id in ["split", "background"] {
                    assert!(
                        sessions.iter().any(|s| s.id == id && !s.live),
                        "the first catalog omitted {id}"
                    );
                }
            })
            .await;
    }

    #[tokio::test]
    async fn restore_catalog_first_list_for_a_new_reader_waits_for_its_scan() {
        LocalSet::new()
            .run_until(async {
                let fixture = FileFixture::new();
                let root = fixture.0.join("sessions");
                std::fs::create_dir(&root).unwrap();
                let hub = Hub::new(root.clone(), None);
                let (tx, mut first) = mpsc::channel(8);
                hub.borrow_mut().join(Role::Client, tx);
                assert!(matches!(
                    file_response(&mut first, "type", "list").await,
                    Server::List { sessions, .. } if sessions.is_empty()
                ));

                for id in ["split", "background"] {
                    std::fs::write(
                        root.join(format!("{id}.jsonl")),
                        format!(r#"{{"type":"session","id":"{id}","cwd":"/work"}}"#),
                    )
                    .unwrap();
                }
                let (tx, mut second) = mpsc::channel(8);
                hub.borrow_mut().join(Role::Client, tx);
                let (tx, _terminal) = mpsc::channel(8);
                let bridge = hub.borrow_mut().join(Role::Bridge, tx);
                assert!(hub.borrow_mut().receive(bridge, &state_frame(&state())));

                let Server::List { sessions, .. } = file_response(&mut first, "type", "list").await
                else {
                    panic!("expected a catalog");
                };
                assert!(sessions.iter().any(|s| s.id == "a" && s.live));

                let Server::List { sessions, .. } = file_response(&mut second, "type", "list").await
                else {
                    panic!("expected a catalog");
                };
                assert!(sessions.iter().any(|s| s.id == "a" && s.live));
                for id in ["split", "background"] {
                    assert!(
                        sessions.iter().any(|s| s.id == id && !s.live),
                        "the new reader's first catalog omitted {id}"
                    );
                }
            })
            .await;
    }

    #[tokio::test]
    async fn restore_cancels_waiting_readers_and_shares_one_failed_launch() {
        let local = LocalSet::new();
        let _guard = local.enter();
        let hub = Hub::new(PathBuf::new(), None);
        let mut hub = hub.borrow_mut();
        hub.managing = true;
        let mut reader = || {
            let (tx, rx) = mpsc::channel(8);
            let peer = hub.join(Role::Client, tx);
            let p = hub.peers.get_mut(&peer).unwrap();
            p.selected = Some("a".into());
            p.saved_revision = Some(SavedRevision {
                project: "/work".into(),
                store: SavedStore::Managed(0),
                revision: "saved".into(),
            });
            assert!(hub.receive(
                peer,
                r#"{"type":"restore","id":"a","revision":"saved","request":"r"}"#
            ));
            (peer, rx)
        };
        let (closed, mut ignored) = reader();
        let (gone, _gone) = reader();
        let (_, mut waiting) = reader();
        assert!(hub.receive(closed, r#"{"type":"cancelrestore","request":"r"}"#));
        hub.leave(gone);
        hub.resume_finished(
            "a".into(),
            "/work".into(),
            "saved".into(),
            true,
            Err("Launch refused".into()),
        );
        assert!(matches!(
            serde_json::from_str(&waiting.try_recv().unwrap()),
            Ok(Server::Managed { session: None, error: Some(error), .. }) if error == "Launch refused"
        ));
        assert!(ignored.try_recv().is_err());
        assert!(!hub.managing && hub.restores.is_empty());
    }

    #[tokio::test]
    async fn restore_attachment_timeout_preserves_the_launch_until_attachment_or_manual_resume() {
        use serde_json::json;
        use std::{fs, os::unix::fs::PermissionsExt};
        use tokio::time::timeout;

        LocalSet::new()
            .run_until(async {
                for manual in [false, true] {
                    let fixture = FileFixture::new();
                    let root = fixture.0.join("sessions");
                    let project = fixture.workspace();
                    let cwd = project.to_str().unwrap();
                    let launcher = fixture.0.join("omp");
                    let log = fixture.0.join("launches");
                    let journal = root.join("bucket/a.jsonl");
                    fs::create_dir_all(root.join(".companion-owners")).unwrap();
                    fs::create_dir(journal.parent().unwrap()).unwrap();
                    let header = json!({"type": "session", "id": "a", "cwd": cwd});
                    fs::write(&journal, format!("{header}\n")).unwrap();
                    fs::write(
                        &launcher,
                        r#"#!/bin/sh
case "$2" in
    check) printf '{"result":"%s/bucket"}\n' "$OMP_COMPANION_MANAGED_SESSIONS";;
    resume|recover) printf '%s\n' "$3" >> "${0%/*}/launches"; printf '{"result":"%s"}\n' "$3";;
    *) exit 1;;
esac
"#,
                    )
                    .unwrap();
                    fs::set_permissions(&launcher, fs::Permissions::from_mode(0o700)).unwrap();
                    let manager =
                        Manager::for_test(&root, launcher, fixture.0.clone(), project.clone())
                            .unwrap();
                    let (store, revision) = manager.revision(cwd, "a", &journal).unwrap();
                    let hub = Hub::new(root, None);
                    hub.borrow_mut().manager = Some(Arc::new(manager));
                    let receive = |peer, frame: serde_json::Value| {
                        assert!(hub.borrow_mut().receive(peer, &frame.to_string()));
                    };
                    let restore = |peer, request| {
                        receive(
                            peer,
                            json!({"type": "restore", "id": "a", "revision": revision, "request": request}),
                        );
                    };
                    let (tx, mut reader) = mpsc::channel(16);
                    let client = hub.borrow_mut().join(Role::Client, tx);
                    file_response(&mut reader, "type", "list").await;
                    receive(client, json!({"type": "open", "id": "a"}));
                    file_response(&mut reader, "type", "state").await;

                    // Accept a real launch, but use a short attachment deadline.
                    let manager = hub.borrow().manager.clone().unwrap();
                    manager.resume(cwd, store, "a", &revision, true).unwrap();
                    assert_eq!(fs::read_to_string(&log).unwrap(), "a\n");
                    hub.borrow_mut().wait_for_owner(
                        "a".into(),
                        cwd.into(),
                        revision.clone(),
                        Duration::from_millis(1),
                    );
                    restore(client, "missing");
                    assert!(matches!(
                        file_response(&mut reader, "request", "missing").await,
                        Server::Managed { session: None, error: Some(error), .. } if error == RESUME_NO_OWNER
                    ));
                    hub.borrow_mut().leave(client);

                    let (tx, mut reader) = mpsc::channel(16);
                    let client = hub.borrow_mut().join(Role::Client, tx);
                    file_response(&mut reader, "type", "list").await;
                    receive(client, json!({"type": "open", "id": "a"}));
                    file_response(&mut reader, "type", "state").await;
                    restore(client, "reconnect");
                    // A repeated launch would refresh the catalog while waiting
                    // for its terminal; the original launch must remain alone.
                    let response = timeout(Duration::from_secs(2), reader.recv())
                        .await
                        .unwrap()
                        .unwrap();
                    assert_eq!(
                        fs::read_to_string(&log).unwrap(),
                        "a\n",
                        "automatic restore launched a second terminal"
                    );
                    assert!(matches!(
                        serde_json::from_str(&response),
                        Ok(Server::Managed { request, session: None, error: Some(error) })
                            if request == "reconnect" && error == RESUME_NO_OWNER
                    ));

                    if manual {
                        receive(
                            client,
                            json!({"type": "manage", "op": "resume", "project": cwd,
                                   "id": "a", "revision": revision, "request": "attach"}),
                        );
                        file_response(&mut reader, "type", "list").await;
                        assert_eq!(fs::read_to_string(&log).unwrap(), "a\na\n");
                    }

                    let (tx, _owner) = mpsc::channel(8);
                    let bridge = hub.borrow_mut().join(Role::Bridge, tx);
                    let mut live = state();
                    live.session.project = cwd.into();
                    assert!(hub.borrow_mut().receive(bridge, &state_frame(&live)));
                    file_response(&mut reader, "type", "state").await;
                    if !manual {
                        restore(client, "attach");
                    }
                    assert!(matches!(
                        file_response(&mut reader, "request", "attach").await,
                        Server::Managed { session: Some(id), error: None, .. } if id == "a"
                    ));
                }
            })
            .await;
    }

    #[tokio::test]
    async fn busy_subagent_chat_delivers_only_to_the_original_selection() {
        let local = LocalSet::new();
        let _enter = local.enter();
        let hub = Hub::new(PathBuf::new(), None);
        let mut hub = hub.borrow_mut();
        let (tx, mut owner) = mpsc::channel(8);
        let bridge = hub.join(Role::Bridge, tx);
        let (tx, _other_owner) = mpsc::channel(8);
        let unrelated_bridge = hub.join(Role::Bridge, tx);
        let mut live = with_controls();
        live.session.busy = true;
        live.controls
            .as_mut()
            .unwrap()
            .agents
            .push(omp_core::protocol::Agent {
                id: "agent".into(),
                label: "Helper".into(),
                status: "running".into(),
                can_message: true,
                can_stop: true,
                can_revive: false,
                chat: Some("v1".into()),
            });
        hub.receive(bridge, &state_frame(&live));
        let (tx, mut client) = mpsc::channel(8);
        let peer = hub.join(Role::Client, tx);
        let (tx, mut observer) = mpsc::channel(8);
        let other_peer = hub.join(Role::Client, tx);
        hub.open(peer, "a".into(), false);
        hub.open(other_peer, "a".into(), false);
        client.try_recv().unwrap();
        observer.try_recv().unwrap();

        assert!(hub.receive(
            peer,
            r#"{"type":"agentchat","id":"a","request":"wrong","target":"unknown","version":""}"#
        ));
        assert!(owner.try_recv().is_err());
        assert!(matches!(
            serde_json::from_str(&client.try_recv().unwrap()),
            Ok(Server::Result {request, error: Some(_), ..}) if request == "wrong"
        ));

        let mut request = |hub: &mut Hub| {
            assert!(hub.receive(
                peer,
                r#"{"type":"agentchat","id":"a","request":"chat","target":"agent","version":""}"#
            ));
            let Client::AgentChat { request, .. } =
                serde_json::from_str(&owner.try_recv().unwrap()).unwrap()
            else {
                panic!("chat request did not reach the owner");
            };
            request
        };
        let response = |request, target: &str| {
            encode(&Server::AgentChat {
                id: "a".into(),
                request,
                target: target.into(),
                version: "v2".into(),
                messages: None,
                stream: Some("Working".into()),
                details: None,
                before: None,
            })
        };
        let first = request(&mut hub);
        assert!(hub.receive(unrelated_bridge, &response(first.clone(), "agent")));
        assert!(hub.receive(bridge, &response(first.clone(), "unknown")));
        assert!(client.try_recv().is_err());
        assert!(hub.receive(bridge, &response(first, "agent")));
        assert!(matches!(
            serde_json::from_str(&client.try_recv().unwrap()),
            Ok(Server::AgentChat { request, target, version, stream: Some(text), .. })
                if request == "chat" && target == "agent" && version == "v2" && text == "Working"
        ));
        assert!(observer.try_recv().is_err());

        let second = request(&mut hub);
        hub.open(peer, "a".into(), false);
        client.try_recv().unwrap();
        assert!(hub.receive(bridge, &response(second, "agent")));
        assert!(client.try_recv().is_err());
    }

    #[tokio::test]
    async fn a_refresh_does_not_reopen_unrelated_missing_selections() {
        LocalSet::new().run_until(async {
            let hub = Hub::new(std::env::temp_dir().join(Uuid::new_v4().to_string()), None);
            let (tx,mut client) = mpsc::channel(8);
            let peer = hub.borrow_mut().join(Role::Client, tx);
            hub.borrow_mut().open(peer,"missing".into(), false);
            client.recv().await.unwrap();
            assert!(matches!(serde_json::from_str(&client.recv().await.unwrap()),Ok(Server::Error {id: Some(id),..}) if id=="missing"));
            hub.borrow_mut().refresh();
            client.recv().await.unwrap();
            assert!(client.try_recv().is_err(),"refresh repeated a completed open");
        }).await;
    }
}
