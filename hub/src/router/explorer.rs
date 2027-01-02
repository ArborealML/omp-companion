//! Workspace reads are independent of the narrower transcript-link permission.
use super::*;
use omp_core::explorer::{Query, Reply, tree};
use tokio::sync::oneshot;

mod github;

pub(super) struct Waiting {
    pub owner: PeerId,
    pub client: PeerId,
    pub tx: oneshot::Sender<Reply>,
}

fn error(message: &str) -> Reply {
    Reply::Error {
        message: message.into(),
    }
}

const UNAVAILABLE: &str =
    "This workspace is unavailable. Check the approved workspaces on the hub.";
const EDITS: &str = "Edit history is unavailable. Open a live session with the latest Arbalest CLI.";
const TASK_UNAVAILABLE: &str = "This file is unavailable in the requesting chat. Refresh the task or ask for a new copy.";

impl Hub {
    pub(super) fn explore(
        &mut self,
        peer: PeerId,
        request: String,
        project: String,
        id: String,
        branch: String,
        query: Query,
        download_file: bool,
    ) {
        let reject = |hub: &mut Self, message: &str| {
            hub.peers
                .get_mut(&peer)
                .unwrap()
                .send(encode(&Server::Explorer {
                    request: request.chars().take(100).collect(),
                    reply: error(message),
                }));
        };
        if self.download_id_conflicts(peer, &request) {
            return;
        }
        let client = &self.peers[&peer];
        let Some(manager) = self.manager.clone().filter(|m| {
            client.paired_authorized()
                && !project.is_empty()
                && m.approved_project(&project).is_some()
        }) else {
            return reject(self, UNAVAILABLE);
        };
        if request.is_empty()
            || request.len() > 100
            || id.len() > 512
            || branch.len() > 1024
            || serde_json::to_string(&query).unwrap().len() > 8192
        {
            return reject(self, "Invalid Explorer request.");
        }
        if download_file {
            let Query::Open { path } = query else {
                return reject(self, "Downloads require an Explorer file.");
            };
            if !tree::allowed(&path) {
                return reject(self, "This path is private or unavailable.");
            }
            // Workspace access does not depend on a transcript link. Bind the
            // ongoing transfer to the current selection and live branch epoch.
            let scope_id = client.selected.clone().unwrap_or_else(|| id.clone());
            let owner = self.file_scope(&scope_id);
            if client.loading_chat
                || (id == scope_id
                    && !branch.is_empty()
                    && owner.is_some_and(|scope| {
                        self.peers[&scope.owner]
                            .state
                            .as_ref()
                            .is_none_or(|state| state.branch != branch)
                    }))
            {
                return reject(self, FILE_CHANGED);
            }
            let Some(permit) = self.download_permit(peer, &request) else {
                return;
            };
            return self.start_download(
                peer,
                request,
                download::Scope::Explorer {
                    id: scope_id,
                    owner,
                    project: project.clone(),
                    manager: Arc::clone(&manager),
                },
                download::Source::Explorer {
                    manager,
                    project,
                    path,
                },
                permit,
            );
        }
        let Some(slot) = (client.exploring.is_none()
            && client
                .tx
                .as_ref()
                .is_some_and(|tx| tx.max_capacity() - tx.capacity() < 3))
        .then(|| self.explorer_slots.clone().try_acquire_owned().ok())
        .flatten() else {
            return reject(self, "Explorer is busy. Refresh to try again.");
        };
        let selection = client.selection;
        let document = if let Query::TaskFile { task, revision, path } = &query {
            let Some(journal) = self.task_journal(peer, &project, &id, task, *revision, path) else {
                return reject(self, TASK_UNAVAILABLE);
            };
            Some((journal.to_owned(), id.clone()))
        } else {
            None
        };
        let mut scope = None;
        let mut evidence = None;
        if let Query::Changes { path, record } = &query {
            let Some(current) = self.file_scope(&id) else {
                return reject(self, EDITS);
            };
            let Some(state) = &self.peers[&current.owner].state else {
                return reject(self, EDITS);
            };
            if client.loading_chat
                || client.selected.as_ref() != Some(&id)
                || !state.edit_history
                || branch.is_empty()
                || state.branch != branch
                || state.session.project != project
                || state.image_root.as_deref() != Some(Path::new(&project))
                || path.as_deref().is_some_and(|p| !tree::allowed(p))
                || record
                    .as_ref()
                    .is_some_and(|r| path.is_none() || r.is_empty() || r.len() > 256)
            {
                return reject(self, EDITS);
            }
            let key = Uuid::new_v4().to_string();
            let (tx, rx) = oneshot::channel();
            self.evidence.insert(
                key.clone(),
                Waiting {
                    owner: current.owner,
                    client: peer,
                    tx,
                },
            );
            let command = serde_json::json!({"type":"explorer", "id":id, "request":key, "branch":branch, "project":project, "query":query});
            self.peers
                .get_mut(&current.owner)
                .unwrap()
                .send(command.to_string().into());
            evidence = Some((key, rx));
            scope = Some(current);
        }
        self.peers.get_mut(&peer).unwrap().exploring = Some(request.clone());
        let weak = self.weak.clone();
        tokio::task::spawn_local(async move {
            let reply = if let Some((key, rx)) = evidence {
                let result = tokio::time::timeout(Duration::from_secs(10), rx).await;
                let Some(hub) = weak.upgrade() else { return };
                hub.borrow_mut().evidence.remove(&key);
                result.ok().and_then(Result::ok)
            } else {
                None
            };
            let client_request = request.clone();
            let worker = tokio::task::spawn_blocking(move || {
                let _slot = slot;
                let (reply, check) = match (document, query) {
                    (Some((journal, session)), Query::TaskFile { task, revision, path }) => {
                        let read = TaskRead { manager, project, task, revision, path, journal };
                        (read.open(&session), Some(read))
                    }
                    (_, query) => (execute(&manager, &project, query, reply), None),
                };
                (encode(&Server::Explorer { request: client_request, reply }), check)
            });
            // The worker keeps the slot even if the filesystem blocks beyond our deadline.
            let result = tokio::time::timeout(Duration::from_secs(15), worker).await;
            let Some(hub) = weak.upgrade() else { return };
            let mut hub = hub.borrow_mut();
            let same_owner = scope.is_none() || hub.file_scope(&id) == scope;
            let current = match &result {
                Ok(Ok((_, Some(read)))) => read.current(&hub, peer, &id),
                _ => true,
            };
            let Some(client) = hub.peers.get_mut(&peer) else {
                return;
            };
            client.exploring = None;
            if client.paired_authorized() {
                let frame = match result {
                    Ok(Ok((frame, _)))
                        if current && same_owner
                            && client.selection == selection
                            && (scope.is_none()
                                || (!client.loading_chat
                                    && client.selected.as_ref() == Some(&id))) =>
                    {
                        frame
                    }
                    _ => encode(&Server::Explorer {
                        request,
                        reply: error("The workspace changed or did not respond. Refresh Explorer."),
                    }),
                };
                client.send(frame);
            }
        });
    }
}

struct TaskRead {
    manager: Arc<Manager>,
    project: String,
    task: String,
    revision: u64,
    path: String,
    journal: PathBuf,
}

impl TaskRead {
    fn current(&self, hub: &Hub, peer: PeerId, id: &str) -> bool {
        hub.manager.as_ref().is_some_and(|m| m.same_workspace(&self.manager, &self.project))
            && hub.task_journal(peer, &self.project, id, &self.task, self.revision, &self.path)
                == Some(self.journal.as_path())
    }

    fn open(&self, id: &str) -> Reply {
        let Some(relative) = files::task_document(&self.path) else {
            return error(TASK_UNAVAILABLE);
        };
        if self.manager.revision(&self.project, id, &self.journal).is_none() {
            return error(TASK_UNAVAILABLE);
        }
        let Some(root) = files::open_root(&self.journal.with_extension("").join("local")) else {
            return error(TASK_UNAVAILABLE);
        };
        let mut reply = tree::open(&root, &relative);
        if let Reply::File { path, .. } = &mut reply {
            path.clone_from(&self.path);
        }
        reply
    }
}

fn execute(manager: &Manager, project: &str, query: Query, evidence: Option<Reply>) -> Reply {
    let Some(dir) = manager.workspace(project) else {
        return error(UNAVAILABLE);
    };
    let root = Path::new(project);
    let result = match query {
        Query::List {
            dir: folder,
            offset,
        } => tree::list(&dir, &folder, offset),
        Query::Find { query, offset } => tree::find(&dir, &query, offset),
        Query::Open { path } => tree::open(&dir, &path),
        Query::TaskFile { .. } => error(TASK_UNAVAILABLE),
        Query::Git { scope, path } => {
            crate::git_review::review(root, &dir, &scope, path.as_deref())
        }
        Query::Refs => crate::git_review::refs(root),
        Query::Github => github::lookup(manager, project),
        Query::Changes { path, record } => {
            let Some(Reply::Changes {
                mut edits,
                truncated,
                mut patch,
            }) = evidence
            else {
                return error(EDITS);
            };
            edits.retain(|e| tree::allowed(&e.path) && path.as_ref().is_none_or(|p| p == &e.path));
            let selected = edits
                .iter()
                .find(|e| record.as_ref().is_none_or(|r| r == &e.record));
            if let Some(p) = patch.as_mut() {
                if path.as_ref() != Some(&p.path)
                    || selected.is_none()
                    || (p.before.is_some() || p.after.is_some())
                        && !selected.is_some_and(|e| e.confirmed)
                    || [&p.before, &p.after]
                        .into_iter()
                        .flatten()
                        .any(|s| !tree::publishable(s.as_bytes()))
                {
                    return error("The recorded edit is private or unavailable.");
                }
                if p.note.is_none() {
                    p.note = match tree::bytes(&dir, &p.path) {
                        Some(bytes)
                            if Some(bytes.as_slice()) == p.after.as_deref().map(str::as_bytes) =>
                        {
                            None
                        }
                        Some(_) => Some("The current file differs from this edit.".into()),
                        None => Some("The current file is missing or cannot be compared.".into()),
                    };
                }
            }
            Reply::Changes {
                edits,
                truncated,
                patch,
            }
        }
    };
    if manager.workspace(project).is_none() {
        error(UNAVAILABLE)
    } else {
        result
    }
}
