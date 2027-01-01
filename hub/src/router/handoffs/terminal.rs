use super::*;
use omp_core::handoffs::Kind;
use record::{Record, Wait};
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Utf8Bytes;

pub(super) struct Claim {
    pub id: String,
    pub project: String,
    pub revision: u64,
    pub command: Invocation,
}

impl Claim {
    pub fn matches(&self, item: &Assignment, agent: bool, claimed: bool, expected: bool) -> bool {
        agent
            && claimed == expected
            && item.id == self.id
            && item.project == self.project
            && item.revision == self.revision
            && item.status.open()
            && item.brief.kind == Kind::Work
            && item.brief.terminal.as_ref() == Some(&self.command)
    }
}

pub(super) struct Waiter {
    pub owner: PeerId,
    pub session: String,
    pub branch: String,
    pub run: String,
    pub workspace: (u64, u64),
}

fn waiting(item: &Assignment, wait: &Wait) -> bool {
    wait.revision == item.revision && wait.delivery.is_none() && !wait.run.is_empty()
}

impl Waiter {
    fn matches_wait(&self, item: &Assignment, wait: &Wait, workspace: (u64, u64)) -> bool {
        self.workspace == workspace
            && self.session == item.session
            && self.branch == wait.branch
            && self.run == wait.run
            && waiting(item, wait)
    }

    pub fn matches(&self, record: &Record) -> bool {
        record
            .wait
            .as_ref()
            .is_some_and(|wait| self.matches_wait(&record.item, wait, record.workspace))
    }
}

pub(super) struct WaitChange {
    id: String,
    run: String,
    stop: bool,
}

impl WaitChange {
    pub fn of(job: &Job) -> Option<Self> {
        if !job.source.agent() || !matches!(job.action.op.as_str(), "wait" | "unwait") {
            return None;
        }
        Some(Self {
            id: job.action.id.clone(),
            run: job.source.run().to_owned(),
            stop: job.action.op == "unwait",
        })
    }
}

impl Tasks {
    pub(super) fn pending_wait_change(&self, job: &Job, op: &str) -> bool {
        let id = &job.action.id;
        let run = job.source.run();
        self.wait_change.as_ref().is_some_and(|active| {
            active.id == *id && active.run == run && active.stop == (op == "unwait")
        }) || self.queue.iter().any(|mutation| {
            matches!(mutation, Mutation::Action(other) if other.action.op == op
                && other.source.agent() && other.action.id == *id && other.source.run() == run)
        })
    }

    pub(super) fn stop_terminal_wait(&mut self, job: &Job) -> bool {
        let Source::Agent {
            session,
            project,
            run,
            ..
        } = &job.source
        else {
            return false;
        };
        let id = &job.action.id;
        if job.action.op != "unwait" || run.is_empty() {
            return false;
        }
        let Some(summary) = self.items.get(id).filter(|summary| {
            summary.item.session == *session
                && summary.item.project == *project
                && summary.item.brief.terminal.is_some()
        }) else {
            return false;
        };
        let wait = summary.wait.as_ref().filter(|wait| wait.run == *run);
        if wait.is_none() && !self.pending_wait_change(job, "wait") {
            return false;
        }
        // Revoke before queuing the write, including when registration is
        // still pending. Queue pressure and failed writes must not restore approval.
        self.terminal_stops
            .entry(id.clone())
            .or_default()
            .insert(run.clone());
        if let Some(wait) = wait {
            if let Some(launch) = self.terminal_launches.remove(id) {
                launch.revoke();
            }
            self.attached.remove(id);
            if let Some(delivery) = &wait.delivery {
                self.sent.remove(delivery);
            }
        }
        true
    }

    pub(super) fn terminal_stopped(&self, id: &str, run: &str) -> bool {
        self.terminal_stops
            .get(id)
            .is_some_and(|runs| runs.contains(run))
    }

    pub(super) fn admitted_terminal_stop(&self, job: &Job) -> bool {
        job.action.op == "unwait"
            && job.source.agent()
            && self.terminal_stopped(&job.action.id, job.source.run())
    }

    pub(super) fn clear_terminal_stop(
        stops: &mut HashMap<String, HashSet<String>>,
        id: &str,
        run: &str,
    ) {
        if let Some(runs) = stops.get_mut(id) {
            runs.remove(run);
            if runs.is_empty() {
                stops.remove(id);
            }
        }
    }
}

pub(super) struct Admission {
    peer: PeerId,
    pub claim: Claim,
    waiter: Waiter,
    live_branch: String,
    manager: Arc<Manager>,
}

impl Admission {
    fn current(&self, hub: &Hub, claimed: bool) -> bool {
        let Some((owner, branch, summary, wait)) =
            hub.terminal_waiter(self.peer, &self.claim, claimed)
        else {
            return false;
        };
        self.waiter.owner == owner
            && self.live_branch == branch
            && self
                .waiter
                .matches_wait(&summary.item, wait, summary.workspace)
            && hub.manager.as_ref().is_some_and(|current| {
                current.same_workspace(&self.manager, &self.claim.project)
                    && summary.visible(current)
            })
    }
}

pub(super) struct PendingLaunch(std::sync::Weak<AtomicBool>);

impl PendingLaunch {
    pub fn revoke(self) {
        if let Some(allowed) = self.0.upgrade() {
            allowed.store(false, Ordering::Release);
        }
    }
}

pub(in crate::router) struct LaunchPeers {
    client: mpsc::WeakSender<Utf8Bytes>,
    bridge: mpsc::WeakSender<Utf8Bytes>,
    allowed: Arc<AtomicBool>,
}

impl LaunchPeers {
    pub(in crate::router) fn begin(self) -> bool {
        [&self.client, &self.bridge]
            .into_iter()
            .all(|peer| peer.upgrade().is_some_and(|tx| !tx.is_closed()))
            && self.allowed.swap(false, Ordering::AcqRel)
    }
}

pub(in crate::router) struct Claimed {
    weak: Weak<RefCell<Hub>>,
    admission: Admission,
    handed_off: bool,
}

impl Claimed {
    pub(in crate::router) fn hand_off(mut self) -> Result<LaunchPeers, &'static str> {
        let hub = self.weak.upgrade().ok_or(DENIED)?;
        let mut hub = hub.borrow_mut();
        if !self.admission.current(&hub, true) {
            return Err(DENIED);
        }
        let socket = |peer| hub.peers[&peer].tx.as_ref().unwrap().downgrade();
        let allowed = Arc::new(AtomicBool::new(true));
        let launch = LaunchPeers {
            client: socket(self.admission.peer),
            bridge: socket(self.admission.waiter.owner),
            allowed: allowed.clone(),
        };
        hub.tasks
            .terminal_launches
            .insert(self.admission.claim.id.clone(), PendingLaunch(Arc::downgrade(&allowed)));
        self.handed_off = true;
        Ok(launch)
    }
}

impl Drop for Claimed {
    fn drop(&mut self) {
        if self.handed_off || self.weak.strong_count() == 0 {
            return;
        }
        // The approval caller may disappear while the durable write is running.
        let weak = self.weak.clone();
        let id = std::mem::take(&mut self.admission.claim.id);
        tokio::task::spawn_local(async move {
            if let Some(hub) = weak.upgrade() {
                hub.borrow_mut().finish_terminal_task(id, None);
            }
        });
    }
}

impl Hub {
    fn live_terminal_waiter<'a>(&'a self, summary: &'a Summary) -> Option<(PeerId, &'a str, &'a Wait)> {
        let item = &summary.item;
        let wait = summary.wait.as_ref()?;
        let (owner, branch) = self.tasks.attached.get(&item.id)?;
        let bridge = self.peers.get(owner)?;
        let state = bridge.state.as_ref()?;
        (waiting(item, wait)
            && self.owners.get(&item.session) == Some(owner)
            && bridge.role == Role::Bridge
            && bridge.tx.as_ref().is_some_and(|tx| !tx.is_closed())
            && state.session.id == item.session
            && state.session.project == item.project
            && state.session.live
            && !branch.is_empty()
            && state.branch == *branch
            && self.suspending(*owner, &item.session).is_none()
            && !self
                .requests
                .values()
                .any(|r| r.owner == *owner && matches!(r.kind, super::super::Kind::Shutdown(_)))
            && !self.tasks.terminal_stopped(&item.id, &wait.run))
        .then_some((*owner, branch.as_str(), wait))
    }

    pub(super) fn project_terminal_wait(&self, summary: &Summary, item: &mut Assignment) {
        if item.brief.terminal.is_some()
            && !item.waiting.is_empty()
            && self.live_terminal_waiter(summary).is_none()
        {
            item.waiting.clear();
        }
    }

    fn terminal_waiter(
        &self,
        peer: PeerId,
        claim: &Claim,
        claimed: bool,
    ) -> Option<(PeerId, &str, &Summary, &Wait)> {
        let summary = self.tasks.items.get(&claim.id)?;
        if !self.peers.get(&peer).is_some_and(|client| client.paired_authorized())
            || !claim.matches(&summary.item, summary.agent, summary.terminal_claimed, claimed)
        {
            return None;
        }
        let (owner, branch, wait) = self.live_terminal_waiter(summary)?;
        Some((owner, branch, summary, wait))
    }

    pub(super) fn queue_terminal_claim(
        &mut self,
        peer: PeerId,
        claim: Claim,
    ) -> Result<oneshot::Receiver<Result<Claimed, &'static str>>, &'static str> {
        if !self.tasks.enabled() || self.tasks.queue.len() >= MAX_TASK_QUEUE {
            return Err(DENIED);
        }
        let (owner, branch, summary, wait) =
            self.terminal_waiter(peer, &claim, false).ok_or(DENIED)?;
        let manager = self
            .manager
            .as_ref()
            .filter(|m| m.same_workspace(m, &claim.project))
            .ok_or(DENIED)?
            .clone();
        let waiter = Waiter {
            owner,
            session: summary.item.session.clone(),
            branch: wait.branch.clone(),
            run: wait.run.clone(),
            workspace: summary.workspace,
        };
        let live_branch = branch.to_owned();
        let (response, receiver) = oneshot::channel();
        self.tasks.queue.push_back(Mutation::Claim {
            admission: Admission {
                peer,
                claim,
                waiter,
                live_branch,
                manager,
            },
            response,
        });
        self.next_task();
        self.sync_idle_clocks();
        Ok(receiver)
    }

    pub(super) fn write_terminal_claim(
        &mut self,
        admission: Admission,
        response: oneshot::Sender<Result<Claimed, &'static str>>,
    ) {
        if response.is_closed() {
            return;
        }
        if !admission.current(self, false) {
            let _ = response.send(Err(DENIED));
            return;
        }
        let Some(store) = self.tasks.store.take() else {
            let _ = response.send(Err(STORE_ERROR));
            return;
        };
        let session = admission.waiter.session.clone();
        self.write_task(
            store,
            Some(session),
            move |store| {
                let out = store
                    .claim_terminal(&admission.claim, &admission.waiter, &admission.manager)
                    .unwrap_or(Err(STORE_ERROR));
                (admission, out)
            },
            move |hub, (admission, out)| {
                let result = out.map(|summary| {
                    hub.index_task(summary);
                    hub.publish_handoffs();
                    Claimed {
                        weak: hub.weak.clone(),
                        admission,
                        handed_off: false,
                    }
                });
                let _ = response.send(result);
            },
        );
    }

    pub(super) fn recover_terminal_claims(&mut self) {
        // A previous host may have launched the command. Do not reopen approval.
        for (id, summary) in &self.tasks.items {
            if summary.terminal_claimed && summary.item.status.open() {
                self.tasks.terminal_finishes.insert(id.clone());
                self.tasks.queue.push_back(Mutation::Finish {
                    id: id.clone(),
                    exit: None,
                });
            }
        }
        self.next_task();
    }

    pub(super) fn queue_terminal_finish(&mut self, id: String, exit: Option<i32>) {
        self.tasks.terminal_launches.remove(&id);
        if self
            .tasks
            .items
            .get(&id)
            .is_some_and(|summary| summary.terminal_claimed && summary.item.status.open())
            && self.tasks.terminal_finishes.insert(id.clone())
        {
            self.tasks.queue.push_back(Mutation::Finish { id, exit });
            self.next_task();
        }
    }

    pub(super) fn write_terminal_finish(&mut self, id: String, exit: Option<i32>) {
        let Some(store) = self.tasks.store.take() else {
            return;
        };
        let session = self.tasks.items.get(&id).map(|s| s.item.session.clone());
        self.write_task(
            store,
            session,
            move |store| {
                let out = store.finish_terminal(&id, exit);
                (id, out)
            },
            move |hub, (id, out)| match out {
                Ok(settled) => {
                    hub.tasks.terminal_finishes.remove(&id);
                    if let Some((summary, item)) = settled {
                        hub.index_task(summary);
                        hub.publish_handoffs();
                        hub.offer_result(&item);
                        hub.schedule_recovery();
                    }
                }
                Err(error) if temporary_storage_failure(error.as_ref()) => {
                    // Keep the actual process result while storage is unavailable.
                    // A retry only writes the settlement; it never invokes a command.
                    let weak = hub.weak.clone();
                    tokio::task::spawn_local(async move {
                        tokio::time::sleep(Duration::from_secs(2)).await;
                        if let Some(hub) = weak.upgrade() {
                            let mut hub = hub.borrow_mut();
                            hub.tasks.queue.push_back(Mutation::Finish { id, exit });
                            hub.next_task();
                        }
                    });
                }
                Err(_) => {
                    hub.tasks.manual.insert(id, STORE_ERROR);
                    hub.publish_handoffs();
                }
            },
        );
    }
}

fn temporary_storage_failure(error: &(dyn std::error::Error + 'static)) -> bool {
    use rusqlite::{Error, ErrorCode};
    matches!(
        error.downcast_ref::<Error>(),
        Some(Error::SqliteFailure(code, _))
            if matches!(
                code.code,
                ErrorCode::DatabaseBusy
                    | ErrorCode::DatabaseLocked
                    | ErrorCode::SystemIoFailure
                    | ErrorCode::DiskFull
                    | ErrorCode::ReadOnly
                    | ErrorCode::PermissionDenied
                    | ErrorCode::CannotOpen
            )
    )
}
