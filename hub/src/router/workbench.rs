//! A workbench changes presentation metadata, never a session or workspace grant.
mod store;
#[cfg(test)]
mod tests;

use super::{Hub, Manager, Peer, PeerId, encode};
use omp_core::{
    drafts::{Action as DraftAction, Delivery, Event as DraftEvent},
    protocol::Server,
    workbench::{Action, Change, Device, Snapshot},
};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use store::{AppliedDraft, DENIED, ExpiredDrafts, STALE, Store};
use tokio::{sync::mpsc, time::MissedTickBehavior};
use tokio_tungstenite::tungstenite::Utf8Bytes;

const MAX_PENDING: usize = 8;
const MAX_REQUEST: usize = 100;
const BUSY: &str = "Too many workbench requests are waiting. Try again in a moment.";
const DRAFT_CLEANUP_INTERVAL: Duration = Duration::from_secs(60 * 60);

#[derive(Default)]
pub(super) struct Workbenches {
    path: Option<PathBuf>,
    paired: Option<tokio::sync::watch::Receiver<Arc<HashSet<String>>>>,
    store: Option<Store>,
    busy: bool,
    cleanup_due: bool,
    queue: VecDeque<Job>,
    settlements: VecDeque<Settlement>,
}

struct Job {
    peer: PeerId,
    request: String,
    selected: String,
    operation: Operation,
}

enum Operation {
    Workbench {
        revision: u64,
        action: Action,
    },
    Draft {
        session: String,
        action: DraftAction,
    },
    Bind {
        session: String,
        command: String,
        versions: Vec<String>,
        proceed: ForwardDelivery,
    },
}

type ForwardDelivery = Box<dyn FnOnce(&mut Hub) + Send>;

struct Settlement {
    session: String,
    command: String,
    succeeded: bool,
}

impl Job {
    fn error(self, error: String) -> Utf8Bytes {
        match self.operation {
            Operation::Workbench { .. } => response(self.request, None, Some(error)),
            Operation::Draft { session, .. }
                if store::valid_id(&self.selected) && store::valid_id(&session) =>
            {
                encode(&Server::Draft {
                    request: self.request,
                    selected: self.selected,
                    session,
                    event: DraftEvent::Error { message: error },
                })
            }
            Operation::Draft { .. } => encode(&Server::Error { id: None, error }),
            Operation::Bind { session, .. } => encode(&Server::Result {
                id: session,
                request: self.request,
                error: Some(error),
            }),
        }
    }
}

enum Frame {
    Reply { subscribe: bool, frame: Utf8Bytes },
    Subscribers(Vec<PeerId>, Utf8Bytes),
    Forward(ForwardDelivery),
}

type Subscribers = HashMap<String, Vec<PeerId>>;

fn response(request: String, snapshot: Option<Snapshot>, error: Option<String>) -> Utf8Bytes {
    encode(&Server::Workbench {
        request,
        snapshot,
        error,
    })
}

fn workbench_identity(client: &Peer) -> Option<&(String, String)> {
    client
        .device
        .as_ref()
        .filter(|_| client.paired_authorized())
}

impl Hub {
    pub(crate) fn start_workbenches(
        &mut self,
        path: &Path,
        paired: tokio::sync::watch::Receiver<Arc<HashSet<String>>>,
    ) {
        self.workbench.path = Some(path.to_owned());
        self.workbench.paired = Some(paired);
        let weak = self.weak.clone();
        tokio::task::spawn_local(async move {
            let mut interval = tokio::time::interval(DRAFT_CLEANUP_INTERVAL);
            interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                let Some(hub) = weak.upgrade() else { return };
                let mut hub = hub.borrow_mut();
                if hub.manager.is_some() {
                    hub.workbench.cleanup_due = true;
                    hub.next_workbench();
                }
            }
        });
    }

    pub(super) fn workbench(
        &mut self,
        peer: PeerId,
        request: String,
        selected: String,
        revision: u64,
        action: Action,
    ) {
        self.queue_workbench(Job {
            peer,
            request,
            selected,
            operation: Operation::Workbench { revision, action },
        });
    }

    pub(super) fn draft(
        &mut self,
        peer: PeerId,
        request: String,
        selected: String,
        session: String,
        action: DraftAction,
    ) {
        self.queue_workbench(Job {
            peer,
            request,
            selected,
            operation: Operation::Draft { session, action },
        });
    }

    pub(super) fn bind_draft_delivery(
        &mut self,
        peer: PeerId,
        id: String,
        request: String,
        command: String,
        delivery: Delivery,
        proceed: impl FnOnce(&mut Hub) + Send + 'static,
    ) {
        self.queue_workbench(Job {
            peer,
            request,
            selected: delivery.selected,
            operation: Operation::Bind {
                session: id,
                command,
                versions: delivery.versions,
                proceed: Box::new(proceed),
            },
        });
    }

    pub(super) fn settle_draft_delivery(
        &mut self,
        session: String,
        command: String,
        succeeded: bool,
    ) {
        if self.workbench.path.is_none() {
            return;
        }
        self.workbench.settlements.push_back(Settlement {
            session,
            command,
            succeeded,
        });
        self.next_workbench();
    }

    fn queue_workbench(&mut self, job: Job) {
        let Some(client) = self.peers.get_mut(&job.peer) else {
            return;
        };
        if job.request.is_empty() || job.request.len() > MAX_REQUEST {
            // Empty request IDs are reserved for pushes. Do not echo oversized IDs.
            return client.send(encode(&Server::Error {
                id: None,
                error: "This workbench request is not valid.".into(),
            }));
        }
        let paired = workbench_identity(client).is_some_and(|(id, _)| {
            self.workbench
                .paired
                .as_ref()
                .is_some_and(|devices| devices.borrow().contains(id))
        });
        // An auxiliary composer can send via its paired device without opening
        // a separate workbench subscription. The store still checks its opt-in.
        if !paired
            || (matches!(job.operation, Operation::Draft { .. }) && !client.workbench_subscribed)
            || self.manager.is_none()
        {
            return client.send(job.error(DENIED.into()));
        }
        let size = match &job.operation {
            Operation::Workbench { action, .. } => store::request_size(&job.selected, action),
            Operation::Draft { session, action } => {
                store::draft_request_size(&job.selected, session, action)
            }
            Operation::Bind {
                session, versions, ..
            } => store::draft_delivery_size(&job.selected, session, versions),
        };
        if let Err(error) = size {
            return client.send(job.error(error));
        }
        if self.workbench.queue.len() == MAX_PENDING {
            self.workbench.queue.retain(|job| {
                self.peers
                    .get(&job.peer)
                    .and_then(workbench_identity)
                    .is_some()
            });
            if self.workbench.queue.len() == MAX_PENDING {
                return self
                    .peers
                    .get_mut(&job.peer)
                    .unwrap()
                    .send(job.error(BUSY.into()));
            }
        }
        self.workbench.queue.push_back(job);
        self.next_workbench();
    }

    fn next_workbench(&mut self) {
        if self.workbench.busy {
            return;
        }
        if let Some(settlement) = self.workbench.settlements.pop_front() {
            let subscribers = self.workbench_subscribers(None);
            self.run_workbench(None, move |store, send| {
                let Settlement {
                    session,
                    command,
                    succeeded,
                } = settlement;
                if let Ok(store) = store
                    && let Ok(Some(bench)) = store.settle_draft_delivery(&session, &command, succeeded)
                {
                    push_draft_state(store, bench, session, &subscribers, &send);
                }
            });
            return;
        }
        if std::mem::take(&mut self.workbench.cleanup_due) && self.manager.is_some() {
            let subscribers = self.workbench_subscribers(None);
            self.run_workbench(None, move |store, send| {
                if let Ok(store) = store
                    && let Ok(expired) = store.cleanup_drafts()
                {
                    push_expired(store, expired, &subscribers, &send);
                }
            });
            return;
        }
        while let Some(job) = self.workbench.queue.pop_front() {
            let peer = job.peer;
            let Some(client) = self.peers.get(&peer) else {
                continue;
            };
            let Some((id, label)) = workbench_identity(client) else {
                continue;
            };
            let Some(manager) = &self.manager else {
                self.peers
                    .get_mut(&peer)
                    .unwrap()
                    .send(job.error(DENIED.into()));
                continue;
            };
            let actor = Device {
                id: id.clone(),
                label: label.clone(),
            };
            // The worker neither keeps the permission alive nor holds the connection open.
            let revoked = Arc::downgrade(client.revoked.as_ref().unwrap());
            let socket = client.tx.as_ref().unwrap().downgrade();
            let mut paired = self.workbench.paired.as_ref().unwrap().clone();
            let groups_valid = match &job.operation {
                Operation::Workbench {
                    action: Action::Edit { changes, .. },
                    ..
                } => self.workbench_groups_valid(manager, changes),
                _ => true,
            };
            let subscribers = match &job.operation {
                Operation::Workbench {
                    action: Action::Read | Action::IssueCode,
                    ..
                } => Subscribers::new(),
                Operation::Workbench { .. } => self.workbench_subscribers(Some(peer)),
                Operation::Draft { .. } => self.workbench_subscribers(None),
                Operation::Bind { .. } => Subscribers::new(),
            };
            self.run_workbench(Some(peer), move |store, send| {
                let connected = || {
                    revoked
                        .upgrade()
                        .is_some_and(|watch| matches!(watch.has_changed(), Ok(false)))
                        && socket.upgrade().is_some_and(|tx| !tx.is_closed())
                };
                if !connected() {
                    return;
                }
                let ids = paired.borrow_and_update().clone();
                let store = match store.and_then(|store| {
                    store.reconcile_devices(&ids)?;
                    Ok(store)
                }) {
                    Ok(store) => store,
                    Err(error) => {
                        reply(&send, false, job.error(error));
                        return;
                    }
                };
                let allowed = || {
                    connected()
                        && ids.contains(&actor.id)
                        && matches!(paired.has_changed(), Ok(false))
                };
                match job.operation {
                    Operation::Workbench { revision, action } => process(
                        store,
                        &actor,
                        job.request,
                        job.selected,
                        revision,
                        &action,
                        groups_valid,
                        subscribers,
                        allowed,
                        &send,
                    ),
                    Operation::Draft { session, action } => process_draft(
                        store,
                        &actor,
                        peer,
                        job.request,
                        job.selected,
                        session,
                        &action,
                        &subscribers,
                        allowed,
                        &send,
                    ),
                    Operation::Bind {
                        session,
                        command,
                        versions,
                        proceed,
                    } => match store.bind_draft_delivery(
                        &actor,
                        &job.selected,
                        &session,
                        &command,
                        &versions,
                        allowed,
                    ) {
                        Ok(()) => {
                            let _ = send.blocking_send(Frame::Forward(proceed));
                        }
                        Err(error) => {
                            reply(
                                &send,
                                false,
                                encode(&Server::Result {
                                    id: session,
                                    request: job.request,
                                    error: Some(error),
                                }),
                            );
                        }
                    },
                }
            });
            return;
        }
    }

    fn workbench_subscribers(&self, omit: Option<PeerId>) -> Subscribers {
        let mut subscribers = Subscribers::new();
        for (&peer, client) in &self.peers {
            if Some(peer) != omit
                && client.workbench_subscribed
                && let Some((id, _)) = workbench_identity(client)
            {
                subscribers.entry(id.clone()).or_default().push(peer);
            }
        }
        subscribers
    }

    fn run_workbench(
        &mut self,
        peer: Option<PeerId>,
        work: impl FnOnce(Result<&mut Store, String>, mpsc::Sender<Frame>) + Send + 'static,
    ) {
        self.workbench.busy = true;
        let mut store = self.workbench.store.take();
        let path = store
            .is_none()
            .then(|| self.workbench.path.as_ref().unwrap().clone());
        let weak = self.weak.clone();
        tokio::task::spawn_local(async move {
            // Stream snapshots instead of accumulating all responses to one job.
            let (send, mut frames) = mpsc::channel(1);
            let worker = tokio::task::spawn_blocking(move || {
                if let Some(path) = path {
                    // An idle hub should clean up an existing database, not create an empty one.
                    if peer.is_none() && !path.try_exists().unwrap_or(false) {
                        return store;
                    }
                    match Store::open(&path) {
                        Ok(open) => store = Some(open),
                        Err(error) => {
                            work(Err(error), send);
                            return store;
                        }
                    }
                }
                work(Ok(store.as_mut().unwrap()), send);
                store
            });
            while let Some(message) = frames.recv().await {
                let Some(hub) = weak.upgrade() else { return };
                let mut hub = hub.borrow_mut();
                if hub.manager.is_none() {
                    continue;
                }
                let paired = hub.workbench.paired.as_ref().unwrap().borrow().clone();
                let authorized = |client: &Peer| {
                    workbench_identity(client).is_some_and(|(id, _)| paired.contains(id))
                };
                match message {
                    Frame::Reply { subscribe, frame } => {
                        if let Some(id) = peer
                            && let Some(client) = hub.peers.get_mut(&id)
                            && authorized(client)
                        {
                            client.workbench_subscribed |= subscribe;
                            client.send(frame);
                        }
                    }
                    Frame::Subscribers(peers, frame) => {
                        for peer in peers {
                            if let Some(client) = hub
                                .peers
                                .get_mut(&peer)
                                .filter(|client| client.workbench_subscribed && authorized(client))
                            {
                                client.send(frame.clone());
                            }
                        }
                    }
                    Frame::Forward(proceed) => {
                        if peer
                            .and_then(|id| hub.peers.get(&id))
                            .is_some_and(authorized)
                        {
                            proceed(&mut hub);
                        }
                    }
                }
            }
            let stored = worker.await;
            let Some(hub) = weak.upgrade() else { return };
            let mut hub = hub.borrow_mut();
            hub.workbench.store = stored.ok().flatten();
            hub.workbench.busy = false;
            hub.next_workbench();
        });
    }

    fn workbench_groups_valid(&self, manager: &Manager, changes: &[Change]) -> bool {
        let groups = || {
            changes.iter().filter_map(|change| match change {
                Change::Group { group } => Some((group.project.as_str(), group.tabs.as_slice())),
                Change::Assign {
                    id,
                    group: Some(_),
                    project,
                } => Some((project.as_str(), std::slice::from_ref(id))),
                _ => None,
            })
        };
        if groups().next().is_none() {
            return true;
        }
        // Match the client catalog: only explicitly registered folders project to a workspace root.
        let folders = manager.folder_roots();
        let registered = |cwd: &str| folders.get(cwd).map(String::as_str);
        let mut tabs: HashMap<_, _> = groups()
            .flat_map(|(_, tabs)| tabs.iter().map(|id| (id.as_str(), CatalogTab::Missing)))
            .collect();
        let mut empty_projects: HashSet<_> = groups()
            .filter(|(_, tabs)| tabs.is_empty())
            .map(|(project, _)| project)
            .collect();
        if !empty_projects.is_empty() {
            for project in manager.projects() {
                empty_projects.remove(project.as_str());
            }
        }
        for owner in self.owners.values() {
            if let Some(state) = self.peers.get(owner).and_then(|p| p.state.as_ref()) {
                let session = &state.session;
                let project = registered(&session.project).unwrap_or(&session.project);
                empty_projects.remove(project);
                if let Some(tab) = tabs.get_mut(session.id.as_str()) {
                    *tab = CatalogTab::Live(project);
                }
            }
        }
        if self.catalog_current
            && (!empty_projects.is_empty()
                || tabs.values().any(|tab| matches!(tab, CatalogTab::Missing)))
        {
            for session in &self.saved {
                let requested = tabs.get_mut(session.id.as_str());
                if empty_projects.is_empty() && requested.is_none() {
                    continue;
                }
                let project = registered(&session.project).unwrap_or(&session.project);
                if !self.owners.contains_key(&session.id) {
                    empty_projects.remove(project);
                }
                if let Some(tab) = requested {
                    *tab = match *tab {
                        CatalogTab::Missing => CatalogTab::Saved(project),
                        live @ CatalogTab::Live(_) => live,
                        _ => CatalogTab::Ambiguous,
                    };
                }
            }
        }
        empty_projects.is_empty()
            && groups().all(|(workspace, members)| {
                members.iter().all(|id| {
                    matches!(
                        tabs[id.as_str()],
                        CatalogTab::Live(project) | CatalogTab::Saved(project)
                            if project == workspace
                    )
                })
            })
    }
}

#[derive(Clone, Copy)]
enum CatalogTab<'a> {
    Missing,
    Saved(&'a str),
    Live(&'a str),
    Ambiguous,
}

fn reply(send: &mpsc::Sender<Frame>, subscribe: bool, frame: Utf8Bytes) -> bool {
    send.blocking_send(Frame::Reply { subscribe, frame }).is_ok()
}

fn process(
    store: &mut Store,
    actor: &Device,
    request: String,
    selected: String,
    revision: u64,
    action: &Action,
    groups_valid: bool,
    mut subscribers: Subscribers,
    allowed: impl Fn() -> bool,
    send: &mpsc::Sender<Frame>,
) {
    let result = store.apply(actor, &selected, revision, action, groups_valid, &allowed);
    let (snapshot, error, update) = match result {
        Ok(applied) => (Some(applied.snapshot), None, applied.update),
        Err(error) => {
            let snapshot = (error == STALE && allowed())
                .then(|| store.current(&actor.id).ok())
                .flatten();
            (snapshot, Some(error), None)
        }
    };
    let subscribe = error.is_none() && matches!(action, Action::Read);
    if !reply(send, subscribe, response(request, snapshot, error)) {
        return;
    }
    // Never reuse the requesting socket's reply: it is the only snapshot that can carry a code.
    if let Some(update) = update.filter(|_| !subscribers.is_empty())
        && let Ok(devices) = store.affected(&update)
    {
        for device in devices {
            if let Some(peers) = subscribers.remove(&device)
                && let Ok(snapshot) = store.current(&device)
                && send
                    .blocking_send(Frame::Subscribers(
                        peers,
                        response(String::new(), Some(snapshot), None),
                    ))
                    .is_err()
            {
                return;
            }
        }
    }
}

fn process_draft(
    store: &mut Store,
    actor: &Device,
    peer: PeerId,
    request: String,
    selected: String,
    session: String,
    action: &DraftAction,
    subscribers: &Subscribers,
    allowed: impl Fn() -> bool,
    send: &mpsc::Sender<Frame>,
) {
    let AppliedDraft {
        event,
        changed,
        mut expired,
        deliveries,
    } = match store.draft(actor, &selected, &session, action, allowed) {
        Ok(applied) => applied,
        Err(message) => AppliedDraft {
            event: DraftEvent::Error { message },
            changed: false,
            expired: ExpiredDrafts::new(),
            deliveries: Vec::new(),
        },
    };
    if !deliveries.is_empty()
        && !reply(
            send,
            false,
            encode(&Server::Draft {
                request: request.clone(),
                selected: selected.clone(),
                session: session.clone(),
                event: DraftEvent::Deliveries {
                    commands: deliveries,
                },
            }),
        )
    {
        return;
    }
    let mut message = Server::Draft {
        request,
        selected,
        session,
        event,
    };
    if !reply(send, false, encode(&message)) || subscribers.is_empty() {
        return;
    }
    if let Server::Draft {
        request,
        selected,
        session,
        event: DraftEvent::State { .. },
    } = &mut message
    {
        // If this operation also expired heads in the same scope, its reply already
        // has the final state. Send that same state to the other eligible sockets.
        let count = expired.len();
        expired.retain(|(bench, tab)| {
            bench.as_str() != selected.as_str() || tab.as_str() != session.as_str()
        });
        if changed || expired.len() != count {
            let peers = draft_subscribers(store, selected, session, subscribers, Some(peer));
            if !peers.is_empty() {
                request.clear();
                if send
                    .blocking_send(Frame::Subscribers(peers, encode(&message)))
                    .is_err()
                {
                    return;
                }
            }
        }
    }
    push_expired(store, expired, subscribers, send);
}

fn push_expired(
    store: &Store,
    expired: ExpiredDrafts,
    subscribers: &Subscribers,
    send: &mpsc::Sender<Frame>,
) {
    if subscribers.is_empty() {
        return;
    }
    for (selected, session) in expired {
        if !push_draft_state(store, selected, session, subscribers, send) {
            return;
        }
    }
}

fn push_draft_state(
    store: &Store,
    selected: String,
    session: String,
    subscribers: &Subscribers,
    send: &mpsc::Sender<Frame>,
) -> bool {
    if !subscribers.is_empty() {
        let peers = draft_subscribers(store, &selected, &session, subscribers, None);
        if !peers.is_empty() && let Ok(event) = store.draft_state(&selected, &session) {
            return send
                .blocking_send(Frame::Subscribers(
                    peers,
                    encode(&Server::Draft {
                        request: String::new(),
                        selected,
                        session,
                        event,
                    }),
                ))
                .is_ok();
        }
    }
    true
}

fn draft_subscribers(
    store: &Store,
    selected: &str,
    session: &str,
    subscribers: &Subscribers,
    omit: Option<PeerId>,
) -> Vec<PeerId> {
    let Ok(devices) = store.draft_recipients(selected, session) else {
        return Vec::new();
    };
    devices
        .iter()
        .filter_map(|id| subscribers.get(id))
        .flatten()
        .copied()
        .filter(|&peer| Some(peer) != omit)
        .collect()
}
