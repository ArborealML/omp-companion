//! My Tasks is separate from the alert spool and from transcript checklists.
//! Serialize writes off the socket thread. Only the committed index is published.
mod delegate;
mod record;
mod resume;
mod store;
mod terminal;
#[cfg(test)]
mod tests;

use super::{Hub, Manager, PeerId, Role, encode, unique_saved};
use omp_core::{
    handoffs::{Action, Assignment, Event},
    protocol::{MAX_BYTES, Server, TaskAlert},
    terminal::Invocation,
};
use record::Summary;
use std::{
    cell::RefCell,
    collections::{HashMap, HashSet, VecDeque},
    path::Path,
    rc::Weak,
    sync::Arc,
    time::Duration,
};
use store::{DENIED, NO_WAIT, Outcome, STORE_ERROR, Store};
use terminal::{Admission, Claim, WaitChange};
pub(super) use terminal::{Claimed, LaunchPeers};
use tokio::sync::oneshot;
use uuid::Uuid;

const MAX_TASK_QUEUE: usize = 24;
const ADMISSION_ERROR: &str = "Cannot admit this task request. Check the connection and try again.";

#[derive(Default)]
pub(super) struct Tasks {
    store: Option<Store>,
    busy: bool,
    idle_job: Option<String>,
    queue: VecDeque<Mutation>,
    wait_change: Option<WaitChange>,
    terminal_stops: HashMap<String, HashSet<String>>,
    terminal_launches: HashMap<String, terminal::PendingLaunch>,
    terminal_finishes: HashSet<String>,
    lost_terminal_wait: bool,
    items: HashMap<String, Summary>,
    idle_items: HashMap<String, HashMap<String, usize>>,
    attached: HashMap<String, (PeerId, String)>,
    sent: HashSet<String>,
    attempted: HashSet<String>,
    checking: bool,
    manual: HashMap<String, &'static str>,
    delegations: HashMap<String, delegate::Dispatch>,
}

/// Only the last detail sent to this paired reader, never a list, a draft or a
/// client-supplied brief. Re-check the committed revision even after the read.
pub(super) struct TaskFiles {
    task: String,
    revision: u64,
    links: HashSet<String>,
}

impl TaskFiles {
    fn from_detail(item: &Assignment) -> Option<Self> {
        let brief = &item.brief;
        let links: HashSet<_> = [
            &brief.why, &brief.instructions, &brief.findings, &brief.blocked,
            &brief.recommendation, &brief.revision,
        ]
        .into_iter()
        .chain(&brief.resources)
        .filter(|text| text.contains("local://"))
        .flat_map(|text| omp_core::handoffs::links::candidates(text)
            .map(move |(range, _)| &text[range]))
        .filter(|target| omp_core::files::task_document(target).is_some())
        .map(str::to_owned)
        .collect();
        (!links.is_empty()).then(|| Self {
            task: item.id.clone(),
            revision: item.revision,
            links,
        })
    }
}

impl Hub {
    pub(super) fn task_journal(
        &self,
        peer: PeerId,
        project: &str,
        id: &str,
        task: &str,
        revision: u64,
        path: &str,
    ) -> Option<&Path> {
        let client = self.peers.get(&peer)?;
        let files = client.task_files.as_ref()?;
        let summary = self.tasks.items.get(task)?;
        let manager = self.manager.as_ref()?;
        if !client.paired_authorized()
            || files.task != task || files.revision != revision || !files.links.contains(path)
            || !summary.agent || summary.item.revision != revision
            || summary.item.session != id || summary.item.project != project
            || !summary.visible(manager)
        {
            return None;
        }
        let session = self.upload_session(id)?;
        (session.project == project).then_some(session.path.as_path())
    }
}

impl Tasks {
    fn session<'a>(&'a self, job: &'a Mutation) -> Option<&'a str> {
        match job {
            Mutation::Action(job) => self.action_session(job),
            Mutation::Claim { admission, .. } => self
                .items
                .get(&admission.claim.id)
                .map(|s| s.item.session.as_str()),
            Mutation::Finish { id, .. } => self.items.get(id).map(|s| s.item.session.as_str()),
        }
    }

    fn action_session<'a>(&'a self, job: &'a Job) -> Option<&'a str> {
        match &job.source {
            Source::Agent { session, .. } => Some(session),
            Source::Human if !job.action.session.is_empty() => Some(&job.action.session),
            _ => self
                .items
                .get(&job.action.id)
                .map(|record| record.item.session.as_str()),
        }
    }

    pub(super) fn blocks_idle(&self, id: &str, project: &str, owner: PeerId) -> bool {
        self.idle_job.as_deref() == Some(id)
            || self.queue.iter().any(|job| self.session(job) == Some(id))
            || self.delegations.values().any(|d| d.peer == owner)
            || self
                .idle_items
                .get(id)
                .is_some_and(|projects| projects.contains_key(project))
    }

    fn index_idle(
        items: &mut HashMap<String, HashMap<String, usize>>,
        record: &Summary,
        add: bool,
    ) {
        let item = &record.item;
        if item.session.is_empty() || !(item.status.open() || record.wait.is_some()) {
            return;
        }
        if add {
            *items
                .entry(item.session.clone())
                .or_default()
                .entry(item.project.clone())
                .or_default() += 1;
        } else if let Some(projects) = items.get_mut(&item.session) {
            let count = projects.get_mut(&item.project).unwrap();
            *count -= 1;
            if *count == 0 {
                projects.remove(&item.project);
            }
            if projects.is_empty() {
                items.remove(&item.session);
            }
        }
    }

    pub fn enabled(&self) -> bool {
        self.busy || self.store.is_some()
    }
    pub fn disconnect(&mut self, peer: PeerId) {
        self.attached.retain(|id, (owner, _)| {
            if *owner != peer {
                return true;
            }
            if let Some(launch) = self.terminal_launches.remove(id) {
                launch.revoke();
            }
            if let Some(summary) = self.items.get(id) {
                if let Some(delivery) = summary.wait.as_ref().and_then(|w| w.delivery.as_ref()) {
                    self.sent.remove(delivery);
                }
                self.lost_terminal_wait |= summary.item.brief.terminal.is_some()
                    && !summary.item.waiting.is_empty();
            }
            false
        });
        self.delegations.retain(|_, dispatch| dispatch.peer != peer);
    }
}

enum Source {
    Human,
    Agent {
        session: String,
        project: String,
        name: String,
        branch: String,
        managed: bool,
        run: String,
    },
    Settlement {
        session: String,
        error: Option<String>,
    },
}
impl Source {
    fn agent(&self) -> bool {
        matches!(self, Self::Agent { .. })
    }
    fn run(&self) -> &str {
        match self {
            Self::Agent { run, .. } => run,
            _ => "",
        }
    }
}
struct Job {
    peer: PeerId,
    request: String,
    source: Source,
    action: Action,
}

enum Mutation {
    Action(Job),
    Claim {
        admission: Admission,
        response: oneshot::Sender<Result<Claimed, &'static str>>,
    },
    Finish {
        id: String,
        exit: Option<i32>,
    },
}

fn now() -> i64 {
    jiff::Timestamp::now().as_millisecond()
}
fn error(reason: &str) -> Event {
    Event {
        error: Some(reason.into()),
        ..Default::default()
    }
}

#[derive(serde::Serialize)]
struct Packet<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    id: &'a str,
    request: &'a str,
    run: &'a str,
    event: &'a Event,
}

impl Hub {
    pub(crate) fn start_handoffs(&mut self, path: &Path) -> std::io::Result<()> {
        let (store, items) = Store::open(path).map_err(std::io::Error::other)?;
        self.tasks.store = Some(store);
        self.tasks.idle_items.clear();
        for record in items.values() {
            Tasks::index_idle(&mut self.tasks.idle_items, record, true);
        }
        self.tasks.items = items;
        self.recover_terminal_claims();
        self.schedule_recovery();
        Ok(())
    }

    // The claim is durable, but permission to launch is not. Keep the guard
    // until the PTY worker is ready to exec; dropping it settles as cancelled.
    pub(super) async fn claim_terminal_task(
        weak: Weak<RefCell<Self>>,
        peer: PeerId,
        project: String,
        id: String,
        revision: u64,
        command: Invocation,
    ) -> Result<Claimed, &'static str> {
        if project.len() > 4096
            || !Path::new(&project).is_absolute()
            || project.contains(char::is_control)
            || id.is_empty()
            || id.len() > 512
            || !command.valid()
        {
            return Err(DENIED);
        }
        let receiver = weak
            .upgrade()
            .ok_or(DENIED)?
            .borrow_mut()
            .queue_terminal_claim(
                peer,
                Claim {
                    id,
                    project,
                    revision,
                    command,
                },
            )?;
        receiver.await.map_err(|_| STORE_ERROR)?
    }

    pub(super) fn finish_terminal_task(&mut self, id: String, exit: Option<i32>) {
        self.queue_terminal_finish(id, exit);
    }

    pub(crate) fn task_alerts(&self) -> Vec<TaskAlert> {
        let Some(manager) = &self.manager else {
            return vec![];
        };
        let at = now();
        let mut workspaces = HashMap::new();
        let mut alerts: Vec<_> = self
            .tasks
            .items
            .values()
            .filter(|s| {
                s.agent
                    && !s.terminal_claimed
                    && s.item.status.open()
                    && s.item.later <= at
                    && *workspaces
                        .entry(&s.item.project)
                        .or_insert_with(|| manager.task_identity(&s.item.project))
                        == Some(s.workspace)
            })
            .map(|s| TaskAlert {
                id: s.item.id.clone(),
                session: s.item.session.clone(),
                project: s.item.project.clone(),
                at: s.item.created.max(s.item.later) as u64,
            })
            .collect();
        alerts.sort_unstable_by(|a, b| a.id.cmp(&b.id));
        alerts
    }

    fn guidance(&self, project: &str, task: &str) -> Vec<String> {
        let Some(manager) = &self.manager else {
            return vec![];
        };
        let mut rules: Vec<_> = self
            .tasks
            .items
            .values()
            .filter_map(|s| {
                let (scope, note) = s.guidance.as_ref()?;
                let applies = match scope.as_str() {
                    "general" => true,
                    "workspace" => s.item.project == project,
                    "task" => {
                        s.item.project == project && !task.is_empty() && s.item.brief.task == task
                    }
                    _ => false,
                };
                (applies && s.visible(manager)).then_some((s.item.updated, note))
            })
            .collect();
        rules.sort_unstable_by_key(|v| std::cmp::Reverse(v.0));
        rules
            .into_iter()
            .take(32)
            .map(|(_, note)| note.clone())
            .collect()
    }

    fn task_list(&self, agent: Option<(&str, &str)>) -> Event {
        let Some(manager) = &self.manager else {
            return error(DENIED);
        };
        let mut items = Vec::new();
        let mut workspaces = HashMap::new();
        for s in self.tasks.items.values() {
            if let Some((session, project)) = agent
                && (!s.agent || s.item.session != session || s.item.project != project)
            {
                continue;
            }
            if *workspaces
                .entry(&s.item.project)
                .or_insert_with(|| manager.task_identity(&s.item.project))
                != Some(s.workspace)
            {
                continue;
            }
            let mut item = s.item.clone();
            if agent.is_none() {
                self.project_terminal_wait(s, &mut item);
            }
            if let Some(reason) = self.tasks.manual.get(&item.id) {
                item.delivery = (*reason).into();
            }
            items.push(item);
        }
        items.sort_unstable_by_key(|a| (!a.status.open(), std::cmp::Reverse(a.updated)));
        Event {
            items,
            ..Default::default()
        }
    }

    pub(super) fn publish_lost_terminal_wait(&mut self) {
        if std::mem::take(&mut self.tasks.lost_terminal_wait) {
            self.publish_handoffs();
        }
    }

    pub(super) fn publish_handoffs(&mut self) {
        if !self.peers.values().any(|p| p.task_subscription) {
            return;
        }
        let frame = encode(&Server::Handoffs {
            request: String::new(),
            event: self.task_list(None),
        });
        for peer in self
            .peers
            .values_mut()
            .filter(|p| p.task_subscription && p.paired_authorized())
        {
            peer.send(frame.clone());
        }
    }

    fn current_job(&self, job: &Job) -> bool {
        if matches!(job.source, Source::Settlement { .. }) {
            return true;
        }
        let Some(peer) = self.peers.get(&job.peer) else {
            return false;
        };
        if let Source::Agent {
            session,
            branch,
            project,
            ..
        } = &job.source
        {
            return peer.role == Role::Bridge
                && self.owners.get(session) == Some(&job.peer)
                && peer.state.as_ref().is_some_and(|s| {
                    !branch.is_empty() && s.branch == *branch && s.session.project == *project
                })
                && self
                    .manager
                    .as_ref()
                    .is_some_and(|m| m.task_identity(project).is_some());
        }
        peer.paired_authorized()
    }

    pub(super) fn owner_action(&mut self, peer: PeerId, request: String, action: Action) {
        let job = Job {
            peer,
            request,
            source: Source::Human,
            action,
        };
        if !self.current_job(&job) || !self.tasks.enabled() || self.manager.is_none() {
            if let Some(p) = self.peers.get_mut(&peer) {
                p.send(encode(&Server::Handoffs {
                    request: job.request,
                    event: error(DENIED),
                }));
            }
            return;
        }
        if job.action.op == "list" {
            self.peers.get_mut(&peer).unwrap().task_subscription = true;
        }
        if job.action.op == "create" && !job.action.session.is_empty() {
            let session = &job.action.session;
            let project = &job.action.project;
            let matches = if let Some(owner) = self.owners.get(session) {
                self.peers[owner]
                    .state
                    .as_ref()
                    .is_some_and(|s| s.session.project == *project)
            } else {
                unique_saved(&self.saved, session).is_some_and(|s| s.project == *project)
            };
            if !matches {
                return self.task_result(
                    &job,
                    error("Open the original chat in its workspace first."),
                );
            }
        }
        self.enqueue_task(job);
    }

    pub(super) fn agent_action(
        &mut self,
        peer: PeerId,
        id: String,
        branch: String,
        request: String,
        run: String,
        action: Action,
    ) {
        let Some(state) = self.peers[&peer].state.as_ref() else {
            return;
        };
        if !self.tasks.enabled() || self.manager.is_none() {
            return;
        }
        let source = Source::Agent {
            session: id,
            project: state.session.project.clone(),
            name: state.session.title.clone(),
            branch,
            managed: state.session.managed,
            run,
        };
        let job = Job {
            peer,
            request,
            source,
            action,
        };
        if !self.current_job(&job) {
            return;
        }
        if !matches!(
            job.action.op.as_str(),
            "hello"
                | "list"
                | "get"
                | "create"
                | "update"
                | "withdraw"
                | "comment"
                | "wait"
                | "unwait"
                | "ack"
        ) {
            return self.task_result(&job, error(DENIED));
        }
        self.enqueue_task(job);
    }

    fn task_result(&mut self, job: &Job, mut event: Event) {
        if !self.current_job(job) {
            return;
        }
        if let Some(item) = &mut event.detail {
            if let Some(summary) = self.tasks.items.get(&item.id)
                && self.manager.as_ref().is_some_and(|m| summary.visible(m))
            {
                if !job.source.agent() {
                    self.project_terminal_wait(summary, item);
                }
                if let Some(reason) = self.tasks.manual.get(&item.id) {
                    item.delivery = (*reason).into();
                }
            } else {
                event = error(DENIED);
            }
        }
        let Some(peer) = self.peers.get_mut(&job.peer) else {
            return;
        };
        if let Source::Agent { session, run, .. } = &job.source {
            let packet = Packet {
                kind: "owner_result",
                id: session,
                request: &job.request,
                run,
                event: &event,
            };
            let data = serde_json::to_string(&packet).unwrap();
            if data.len() <= MAX_BYTES {
                peer.send(data.into());
            } else {
                peer.send(
                    serde_json::to_string(&Packet {
                        event: &error("Open one request at a time."),
                        ..packet
                    })
                    .unwrap()
                    .into(),
                );
            }
        } else if peer.paired_authorized() {
            if let Some(item) = &mut event.detail {
                peer.task_files = self.tasks.items.get(&item.id)
                    .filter(|summary| summary.agent)
                    .and_then(|_| TaskFiles::from_detail(item));
                item.task_files = peer.task_files.is_some();
            }
            peer.send(encode(&Server::Handoffs {
                request: job.request.clone(),
                event,
            }));
        }
    }

    fn enqueue_task(&mut self, job: Job) {
        if !matches!(job.source, Source::Settlement { .. })
            && (job.request.is_empty()
                || job.request.len() > 160
                || job.action.id.len() > 512
                || job.action.session.len() > 512
                || job.source.run().len() > 256
                || job.action.project.len() > 4096
                || !self.tasks.enabled())
        {
            return self.task_result(&job, error(ADMISSION_ERROR));
        }
        let terminal_stop = self.tasks.stop_terminal_wait(&job);
        if terminal_stop {
            self.publish_handoffs();
        }
        if !matches!(job.source, Source::Settlement { .. })
            && self.tasks.queue.len() >= MAX_TASK_QUEUE
            && (!terminal_stop || self.tasks.pending_wait_change(&job, "unwait"))
        {
            return self.task_result(&job, error(ADMISSION_ERROR));
        }
        if !terminal_stop
            && !matches!(job.source, Source::Settlement { .. })
            && let Some(id) = self.tasks.action_session(&job)
            && let Some(owner) = self.owners.get(id)
            && let Some(reason) = self.suspending(*owner, id)
        {
            return self.task_result(&job, error(reason));
        }
        self.tasks.queue.push_back(Mutation::Action(job));
        self.next_task();
        self.sync_idle_clocks();
    }

    fn next_task(&mut self) {
        while !self.tasks.busy
            && let Some(mutation) = self.tasks.queue.pop_front()
        {
            let job = match mutation {
                Mutation::Action(job) => job,
                Mutation::Claim {
                    admission,
                    response,
                } => {
                    self.write_terminal_claim(admission, response);
                    continue;
                }
                Mutation::Finish { id, exit } => {
                    self.write_terminal_finish(id, exit);
                    continue;
                }
            };
            if !self.current_job(&job) && !self.tasks.admitted_terminal_stop(&job) {
                continue;
            }
            let Some(manager) = self.manager.clone() else {
                self.task_result(&job, error(DENIED));
                continue;
            };
            if job.action.op == "list" {
                let event = if let Source::Agent {
                    session, project, ..
                } = &job.source
                {
                    let mut event = self.task_list(Some((session, project)));
                    event.rules = self.guidance(project, &job.action.id);
                    event
                } else {
                    self.task_list(None)
                };
                self.task_result(&job, event);
                continue;
            }
            if job.action.op == "hello" && job.action.id.is_empty() {
                self.task_result(&job, Event::default());
                continue;
            }
            let Some(store) = self.tasks.store.take() else {
                self.task_result(&job, error(DENIED));
                continue;
            };
            let session = self.tasks.action_session(&job).map(str::to_owned);
            let permission = self.peers.get(&job.peer).and_then(|p| p.revoked.clone());
            let owner = matches!(job.source, Source::Human);
            self.tasks.wait_change = WaitChange::of(&job);
            self.write_task(
                store,
                session,
                move |store| {
                    let allowed = || {
                        !owner
                            || permission
                                .as_ref()
                                .is_some_and(|p| matches!(p.has_changed(), Ok(false)))
                    };
                    let out = store
                        .apply(&job, &manager, allowed)
                        .unwrap_or_else(|_| Outcome::error(STORE_ERROR));
                    (job, out)
                },
                |hub, (job, out)| hub.task_applied(job, out),
            );
        }
    }

    fn write_task<T: Send + 'static>(
        &mut self,
        mut store: Store,
        session: Option<String>,
        write: impl FnOnce(&mut Store) -> T + Send + 'static,
        applied: impl FnOnce(&mut Self, T) + 'static,
    ) {
        self.tasks.busy = true;
        self.tasks.idle_job = session;
        let weak = self.weak.clone();
        // Keep My Tasks off the socket thread without using explorer's permits.
        tokio::task::spawn_local(async move {
            let outcome = tokio::task::spawn_blocking(move || {
                let out = write(&mut store);
                (store, out)
            })
            .await;
            let Some(hub) = weak.upgrade() else { return };
            let mut hub = hub.borrow_mut();
            hub.tasks.busy = false;
            hub.tasks.idle_job = None;
            hub.tasks.wait_change = None;
            if let Ok((store, out)) = outcome {
                hub.tasks.store = Some(store);
                applied(&mut hub, out);
            }
            hub.next_task();
            hub.sync_idle_clocks();
        });
    }

    fn index_task(&mut self, summary: Summary) {
        let id = &summary.item.id;
        self.tasks.manual.remove(id);
        if summary.wait.is_none() {
            self.tasks.attached.remove(id);
            if let Some(delivery) = self
                .tasks
                .items
                .get(id)
                .and_then(|s| s.wait.as_ref())
                .and_then(|w| w.delivery.as_ref())
            {
                self.tasks.sent.remove(delivery);
                self.tasks.attempted.remove(delivery);
            }
        }
        if let Some(previous) = self.tasks.items.get(id) {
            if let Some(wait) = &previous.wait
                && summary
                    .wait
                    .as_ref()
                    .is_none_or(|next| next.run != wait.run)
            {
                Tasks::clear_terminal_stop(&mut self.tasks.terminal_stops, id, &wait.run);
            }
            Tasks::index_idle(&mut self.tasks.idle_items, previous, false);
        }
        Tasks::index_idle(&mut self.tasks.idle_items, &summary, true);
        self.tasks.items.insert(id.clone(), summary);
    }

    fn task_applied(&mut self, job: Job, out: Outcome) {
        let Outcome {
            mut event,
            changed,
            delegate,
        } = out;
        let mut publish = changed.is_some();
        if let Some(summary) = changed {
            self.index_task(summary);
        }
        if self.tasks.admitted_terminal_stop(&job)
            && self.tasks.items.get(&job.action.id).is_none_or(|summary| {
                summary
                    .wait
                    .as_ref()
                    .is_none_or(|wait| wait.run != job.source.run())
            })
        {
            Tasks::clear_terminal_stop(
                &mut self.tasks.terminal_stops,
                &job.action.id,
                job.source.run(),
            );
        }
        if event.error.is_none()
            && matches!(job.action.op.as_str(), "hello" | "wait")
            && self
                .tasks
                .terminal_stopped(&job.action.id, job.source.run())
        {
            event = error(NO_WAIT);
        }
        if let Source::Agent {
            project,
            branch,
            run,
            ..
        } = &job.source
            && let Some(item) = &event.detail
        {
            event.rules = self.guidance(project, &item.brief.task);
            if event.error.is_none()
                && matches!(job.action.op.as_str(), "hello" | "wait")
                && self.current_job(&job)
                && let Some(wait) = self.tasks.items.get(&item.id).and_then(|s| s.wait.as_ref())
                && wait.run == *run
                && (job.action.op == "hello" || wait.branch == *branch)
            {
                if self.tasks.attached.get(&item.id).is_none_or(|(peer, attached)| {
                    *peer != job.peer || attached != branch
                }) {
                    self.tasks
                        .attached
                        .insert(item.id.clone(), (job.peer, branch.clone()));
                    if let Some(delivery) = &wait.delivery {
                        self.tasks.sent.remove(delivery);
                    }
                    publish |= item.brief.terminal.is_some() && !item.waiting.is_empty();
                }
                self.tasks.manual.remove(&item.id);
            }
        }
        if publish {
            self.publish_handoffs();
        }
        if delegate {
            self.delegate_task(job, event.detail.unwrap());
            return;
        }
        let ready = event
            .detail
            .as_ref()
            .and_then(|item| self.tasks.items.get(&item.id))
            .and_then(|s| s.wait.as_ref())
            .is_some_and(|w| w.delivery.is_some());
        if ready && let Some(item) = &event.detail {
            self.offer_result(item);
        }
        self.task_result(&job, event);
        if ready {
            self.schedule_recovery();
        }
    }
}
