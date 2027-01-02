use super::*;
use crate::lifecycle::{IdleSettings, SleepReservation};
use omp_core::{idle::Policy, protocol::UpgradeStatus};
use tokio::{task::AbortHandle, time::Instant};

const TRANSITION: &str = "This session is suspending. Wait for the saved session to appear.";
const POLICY_CHANGED: &str = "Idle suspension settings changed. Review them and try again.";

fn visible_policy_revision(manager: &Manager, settings: &IdleSettings) -> String {
    // A policy write replaces the client's visible overrides. That view is
    // current only if neither the policy nor the workspace grants changed.
    manager.workspace_revision().map_or_else(
        || settings.revision.clone(),
        |workspaces| format!("{}:{workspaces}", settings.revision),
    )
}

pub(super) struct Idle {
    settings: Option<Arc<IdleSettings>>,
    clocks: HashMap<PeerId, Clock>,
    attempts: HashMap<PeerId, Attempt>,
    workers: Arc<Semaphore>,
}

impl Default for Idle {
    fn default() -> Self {
        Self {
            settings: None,
            clocks: HashMap::new(),
            attempts: HashMap::new(),
            workers: Arc::new(Semaphore::new(2)),
        }
    }
}

struct Clock {
    minutes: u32,
    deadline: Instant,
    task: AbortHandle,
}

impl Drop for Clock {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct Attempt {
    id: String,
    project: String,
    branch: String,
    revision: String,
    journal: String,
    request: String,
    // None is a legacy upgrade, not a user-requested sleep.
    minutes: Option<u32>,
    phase: Phase,
}

enum Phase {
    Preparing { invalidated: bool },
    Sent(SleepReservation),
    Recording,
    Accepted,
    Cancelling,
}

impl Hub {
    fn idle_settings(&self) -> Option<(&Manager, &Arc<IdleSettings>)> {
        let manager = self.manager.as_deref()?;
        let settings = self
            .idle
            .settings
            .as_ref()
            .or(manager.initial_idle.as_ref())?;
        Some((manager, settings))
    }

    fn idle_frame(&self, request: String, error: Option<&str>) -> Utf8Bytes {
        let (policy, revision) = self.idle_settings().map_or_else(
            || (Policy::default(), String::new()),
            |(manager, settings)| {
                let policy = Policy {
                    minutes: settings.policy.minutes,
                    workspaces: settings
                        .policy
                        .workspaces
                        .iter()
                        .filter_map(|(path, &minutes)| {
                            (manager.idle_root(path) == Some(path.as_str()))
                                .then(|| (path.clone(), minutes))
                        })
                        .collect(),
                };
                (policy, visible_policy_revision(manager, settings))
            },
        );
        encode(&Server::Idle {
            request,
            revision,
            policy,
            error: error.map(str::to_owned),
        })
    }

    pub(super) fn publish_idle_policy(&mut self) {
        if !self
            .peers
            .values()
            .any(|p| p.idle_subscribed && p.paired_authorized())
        {
            return;
        }
        let frame = self.idle_frame(String::new(), None);
        for peer in self
            .peers
            .values_mut()
            .filter(|p| p.idle_subscribed && p.paired_authorized())
        {
            peer.send(frame.clone());
        }
    }

    fn reply_idle(&mut self, peer: PeerId, request: String, error: Option<&str>) {
        if self.peers.get(&peer).is_some_and(Peer::paired_authorized) {
            let frame = self.idle_frame(request, error);
            self.peers.get_mut(&peer).unwrap().send(frame);
        }
    }

    pub(super) fn change_idle(
        &mut self,
        peer: PeerId,
        request: String,
        policy: Option<Policy>,
        revision: String,
    ) {
        if !self.peers[&peer].paired_authorized() {
            return;
        }
        if request.is_empty() || request.len() > 100 {
            return self.reply_idle(
                peer,
                request.chars().take(100).collect(),
                Some("Invalid idle suspension request."),
            );
        }
        self.peers.get_mut(&peer).unwrap().idle_subscribed = true;
        let Some((manager, current)) = self.idle_settings() else {
            return self.reply_idle(
                peer,
                request,
                Some("This host does not have idle suspension settings available."),
            );
        };
        let Some(policy) = policy else {
            return self.reply_idle(peer, request, None);
        };
        if visible_policy_revision(manager, current) != revision {
            return self.reply_idle(peer, request, Some(POLICY_CHANGED));
        }
        if self.managing {
            return self.reply_idle(
                peer,
                request,
                Some("Another workspace or session change is in progress. Try again."),
            );
        }
        let client = &self.peers[&peer];
        let watch = Arc::downgrade(client.revoked.as_ref().unwrap());
        let socket = client.tx.as_ref().unwrap().downgrade();
        let weak = self.weak.clone();
        let manager = self.manager.clone().unwrap();
        let previous = current.clone();
        // Use the same reservation as workspace changes so the validated
        // grants stay current through the merge and on-disk publish.
        self.managing = true;
        tokio::task::spawn_local(async move {
            let saved = tokio::task::spawn_blocking(move || {
                manager.save_idle(policy, &previous.policy, || {
                    socket.upgrade().is_some_and(|tx| !tx.is_closed())
                        && watch
                            .upgrade()
                            .is_some_and(|watch| matches!(watch.has_changed(), Ok(false)))
                })
            })
            .await
            .unwrap_or(Err(
                "Could not save the idle suspension settings on the host.",
            ));
            let Some(hub) = weak.upgrade() else {
                return;
            };
            let mut hub = hub.borrow_mut();
            hub.managing = false;
            match saved {
                Ok(settings) => {
                    hub.idle.settings = Some(Arc::new(settings));
                    hub.sync_idle_clocks();
                    hub.reply_idle(peer, request, None);
                    hub.publish_idle_policy();
                }
                Err(error) => hub.reply_idle(peer, request, Some(error)),
            }
            hub.start_restore();
        });
    }

    fn idle_minutes(&self, owner: PeerId) -> Option<u32> {
        let (manager, settings) = self.idle_settings()?;
        let bridge = self.peers.get(&owner)?;
        let state = bridge.state.as_ref()?;
        let root = manager.idle_root(&state.session.project)?;
        let minutes = settings
            .policy
            .workspaces
            .get(root)
            .copied()
            .unwrap_or(settings.policy.minutes);
        (minutes != 0 && self.suspension_blocker(owner).is_none()).then_some(minutes)
    }

    fn suspension_blocker(&self, owner: PeerId) -> Option<UpgradeStatus> {
        let bridge = &self.peers[&owner];
        let state = bridge.state.as_ref().unwrap();
        let id = &state.session.id;
        let project = &state.session.project;
        let Some(controls) = &state.controls else { return Some(UpgradeStatus::Failed) };
        if state.decision.is_some() || state.dialog.is_some() || controls.owner_waiting
            || self.tasks.blocks_idle(id, project, owner)
        {
            return Some(UpgradeStatus::Dialog);
        }
        if !controls.queue.is_empty() || !controls.queue_order.is_empty() || self.transfers.blocks_idle(owner) {
            return Some(UpgradeStatus::Input);
        }
        if controls.agents.iter().any(|a| a.status == "running") {
            return Some(UpgradeStatus::Jobs);
        }
        if state.starting || !clone_idle(state)
            || self.requests.values().any(|p| p.owner == owner && p.id == *id && p.kind.changes_session())
        {
            return Some(UpgradeStatus::Busy);
        }
        if !state.session.managed || !state.sleep_capable || state.branch.is_empty()
            || !state.journal_revision.as_deref().is_some_and(valid_revision)
            || bridge.tx.as_ref().is_none_or(|tx| tx.is_closed())
        {
            return Some(UpgradeStatus::Failed);
        }
        None
    }

    fn suspension_allowed(&self, owner: PeerId, minutes: Option<u32>) -> bool {
        if minutes.is_some() {
            return self.idle_minutes(owner) == minutes;
        }
        self.peers.get(&owner).and_then(|p| p.state.as_ref()).is_some_and(|state| {
            !state.rollout_capable && self.recovery.legacy_candidate(&state.session.id)
                && self.manager.as_ref().is_some_and(|m| m.idle_root(&state.session.project).is_some())
                && self.suspension_blocker(owner).is_none()
        })
    }

    pub(super) fn sync_idle_clocks(&mut self) {
        let owners: Vec<_> = self.owners.values().copied().collect();
        for owner in owners {
            self.sync_idle_clock(owner, false);
        }
    }

    pub(super) fn sync_idle_clock(&mut self, owner: PeerId, activity: bool) {
        if let Some(attempt) = self.idle.attempts.get(&owner) {
            if (activity || !self.suspension_allowed(owner, attempt.minutes))
                && let Phase::Preparing { invalidated } = &mut self.idle.attempts.get_mut(&owner).unwrap().phase
            {
                *invalidated = true;
            }
            return;
        }
        let Some(minutes) = self.idle_minutes(owner) else {
            self.idle.clocks.remove(&owner);
            return;
        };
        if !activity
            && self
                .idle
                .clocks
                .get(&owner)
                .is_some_and(|clock| clock.minutes == minutes)
        {
            return;
        }
        let deadline = Instant::now() + Duration::from_secs(u64::from(minutes) * 60);
        let weak = self.weak.clone();
        let task = tokio::task::spawn_local(async move {
            tokio::time::sleep_until(deadline).await;
            if let Some(hub) = weak.upgrade() {
                hub.borrow_mut().idle_elapsed(owner, deadline);
            }
        })
        .abort_handle();
        self.idle.clocks.insert(
            owner,
            Clock {
                minutes,
                deadline,
                task,
            },
        );
    }

    fn idle_elapsed(&mut self, owner: PeerId, deadline: Instant) {
        if !self
            .idle
            .clocks
            .get(&owner)
            .is_some_and(|clock| clock.deadline == deadline)
        {
            return;
        }
        self.idle.clocks.remove(&owner);
        let Some(minutes) = self.idle_minutes(owner) else {
            return;
        };
        self.prepare_suspend(owner, Some(minutes));
    }

    pub(super) fn legacy_blocker(&self, owner: PeerId) -> Option<UpgradeStatus> {
        let state = self.peers[&owner].state.as_ref().unwrap();
        if self.idle.attempts.get(&owner).is_some_and(|a| a.minutes.is_none()) {
            return Some(UpgradeStatus::Saving);
        }
        if self.managing || self.sleep_in_flight(&state.session.id) {
            return Some(UpgradeStatus::Busy);
        }
        if self.manager.as_ref().is_none_or(|m| m.idle_root(&state.session.project).is_none()) {
            return Some(UpgradeStatus::Failed);
        }
        self.suspension_blocker(owner)
    }

    pub(super) fn migrate_legacy(&mut self, owner: PeerId) {
        if !self.managing && !self.idle.attempts.contains_key(&owner)
            && self.suspension_allowed(owner, None)
        {
            self.prepare_suspend(owner, None);
        }
    }

    fn prepare_suspend(&mut self, owner: PeerId, minutes: Option<u32>) {
        let state = self.peers[&owner].state.as_ref().unwrap();
        let id = &state.session.id;
        let project = &state.session.project;
        let manager = self.manager.clone().unwrap();
        let Some(saved) = self
            .catalog_current
            .then(|| unique_saved(&self.saved, id))
            .flatten()
            .filter(|s| {
                s.project == *project
                    && matches!(
                        manager.saved_store(project, &s.path),
                        Some(SavedStore::Managed(_))
                    )
            })
        else {
            if minutes.is_none() && self.catalog_current && !self.scanning {
                self.migration_result(&id.clone(), UpgradeStatus::Failed);
            }
            self.refresh();
            self.sync_idle_clock(owner, false);
            return;
        };
        let journal = state.journal_revision.clone().unwrap();
        let path = saved.path.clone();
        let attempt = Attempt {
            id: id.clone(),
            project: project.clone(),
            branch: state.branch.clone(),
            revision: state.revision.clone(),
            journal: journal.clone(),
            request: Uuid::new_v4().to_string(),
            minutes,
            phase: Phase::Preparing { invalidated: false },
        };
        let (id, project) = (attempt.id.clone(), attempt.project.clone());
        self.idle.attempts.insert(owner, attempt);
        self.idle.clocks.remove(&owner);
        let worker = self.idle.workers.clone();
        let probe = self.recovery.probe.clone();
        let weak = self.weak.clone();
        tokio::task::spawn_local(async move {
            let _slot = worker
                .acquire_owned()
                .await
                .expect("idle worker pool is not closed");
            let Some(hub) = weak.upgrade() else {
                return;
            };
            if !hub.borrow().can_send_sleep(owner) {
                hub.borrow_mut().idle_prepared(owner, None);
                return;
            }
            drop(hub);
            if minutes.is_none() && probe.get_or_try_init(|| async {
                manager.supports_rollout().await.then_some(()).ok_or(())
            }).await.is_err() {
                if let Some(hub) = weak.upgrade() {
                    hub.borrow_mut().idle_prepared(owner, None);
                }
                return;
            }
            let prepared = tokio::task::spawn_blocking(move || {
                if !manager
                    .revision(&project, &id, &path)
                    .is_some_and(|(store, revision)| {
                        matches!(store, SavedStore::Managed(_)) && revision == journal
                    })
                {
                    return Ok(None);
                }
                if minutes.is_none() {
                    manager.reserve_migration(&project, &id)
                } else {
                    manager.reserve_sleep(&project, &id)
                }
            })
            .await;
            let prepared = match prepared {
                Ok(Ok(prepared)) => prepared,
                Ok(Err(error)) => {
                    eprintln!("Could not reserve idle suspension: {error}");
                    None
                }
                Err(_) => None,
            };
            if let Some(hub) = weak.upgrade() {
                hub.borrow_mut().idle_prepared(owner, prepared);
            } else if let Some(reservation) = prepared {
                let _ = tokio::task::spawn_blocking(move || reservation.finish(false)).await;
            }
        });
    }

    fn can_send_sleep(&self, owner: PeerId) -> bool {
        let Some(attempt) = self.idle.attempts.get(&owner) else {
            return false;
        };
        !self.managing
            && matches!(attempt.phase, Phase::Preparing { invalidated: false })
            && self.owners.get(&attempt.id) == Some(&owner)
            && self.suspension_allowed(owner, attempt.minutes)
            && self.peers[&owner].state.as_ref().is_some_and(|s| {
                s.revision == attempt.revision
                    && s.branch == attempt.branch
                    && s.journal_revision.as_ref() == Some(&attempt.journal)
                    && s.session.project == attempt.project
            })
    }

    fn idle_prepared(&mut self, owner: PeerId, reservation: Option<SleepReservation>) {
        let Some(reservation) = reservation else {
            if let Some(attempt) = self.idle.attempts.remove(&owner)
                && attempt.minutes.is_none()
                && matches!(attempt.phase, Phase::Preparing { invalidated: false })
                && self.owners.get(&attempt.id) == Some(&owner)
            {
                self.migration_result(&attempt.id, UpgradeStatus::Failed);
            }
            self.sync_idle_clock(owner, false);
            return;
        };
        if self.can_send_sleep(owner) {
            let attempt = self.idle.attempts.get_mut(&owner).unwrap();
            let frame = BridgeMessage::Sleep {
                id: &attempt.id,
                request: &attempt.request,
                revision: &attempt.revision,
                branch: &attempt.branch,
            }
            .encode();
            // A full socket queue is not a reason to evict an idle terminal.
            if self.peers[&owner]
                .tx
                .as_ref()
                .is_some_and(|tx| tx.try_send(frame).is_ok())
            {
                attempt.phase = Phase::Sent(reservation);
                return;
            }
        }
        self.finish_sleep_reservation(owner, reservation, false);
    }

    pub(super) fn sleep_in_flight(&self, id: &str) -> bool {
        self.idle.attempts.values().any(|attempt| attempt.id == id)
    }

    pub(super) fn suspending(&self, owner: PeerId, id: &str) -> Option<&'static str> {
        self.idle
            .attempts
            .get(&owner)
            .filter(|attempt| {
                attempt.id == id
                    && matches!(
                        attempt.phase,
                        Phase::Sent(_) | Phase::Recording | Phase::Accepted
                    )
            })
            .map(|_| TRANSITION)
    }

    pub(super) fn sleep_result(
        &mut self,
        owner: PeerId,
        id: &str,
        request: &str,
        error: Option<&str>,
    ) -> bool {
        let Some(attempt) = self
            .idle
            .attempts
            .get_mut(&owner)
            .filter(|a| a.id == id && a.request == request)
        else {
            return false;
        };
        if matches!(attempt.phase, Phase::Sent(_)) {
            let accepted = error.is_none();
            if attempt.minutes.is_none() {
                // Older workers check local work the hub cannot see. Only an
                // explicit refusal to suspend is a deferral, never a save error.
                let status = match error {
                    None => UpgradeStatus::Restarting,
                    Some("The session is not idle.") => UpgradeStatus::Busy,
                    Some(_) => UpgradeStatus::Failed,
                };
                if accepted {
                    attempt.phase = Phase::Accepted;
                } else {
                    self.idle.attempts.remove(&owner);
                    self.sync_idle_clock(owner, false);
                }
                self.migration_result(id, status);
                return true;
            }
            if accepted {
                self.recovery.forget(id);
            }
            let Phase::Sent(reservation) = std::mem::replace(&mut attempt.phase, Phase::Recording)
            else {
                unreachable!()
            };
            self.finish_sleep_reservation(owner, reservation, accepted);
        }
        true
    }

    fn finish_sleep_reservation(
        &mut self,
        owner: PeerId,
        reservation: SleepReservation,
        accepted: bool,
    ) {
        self.idle.attempts.get_mut(&owner).unwrap().phase = if accepted {
            Phase::Recording
        } else {
            Phase::Cancelling
        };
        let weak = self.weak.clone();
        tokio::task::spawn_local(async move {
            let recorded =
                match tokio::task::spawn_blocking(move || reservation.finish(accepted)).await {
                    Ok(Ok(())) => true,
                    Ok(Err(error)) => {
                        eprintln!("Could not finish idle suspension marker: {error}");
                        false
                    }
                    Err(_) => false,
                };
            let Some(hub) = weak.upgrade() else {
                return;
            };
            let mut hub = hub.borrow_mut();
            let attempt = &hub.idle.attempts[&owner];
            if accepted && hub.owners.get(&attempt.id) == Some(&owner) {
                // Wait for the bridge to release its live selection and lease.
                hub.idle.attempts.get_mut(&owner).unwrap().phase = Phase::Accepted;
            } else {
                let attempt = hub.idle.attempts.remove(&owner).unwrap();
                if accepted && recorded && hub.queue_sleep_readers(&attempt.id) {
                    hub.refresh();
                }
                hub.sync_idle_clock(owner, false);
            }
        });
    }

    pub(super) fn idle_owner_departed(&mut self, owner: PeerId, id: &str) {
        self.idle.clocks.remove(&owner);
        let Some(attempt) = self.idle.attempts.get_mut(&owner).filter(|a| a.id == id) else {
            return;
        };
        match &mut attempt.phase {
            Phase::Preparing { invalidated } => *invalidated = true,
            Phase::Accepted => {
                if attempt.minutes.is_some() {
                    self.queue_sleep_readers(id);
                }
                self.idle.attempts.remove(&owner);
            }
            Phase::Sent(_) => {
                // The socket may have failed after the owner accepted. Retain
                // the pending marker, without showing an unconfirmed sleep.
                self.idle.attempts.remove(&owner);
            }
            Phase::Recording | Phase::Cancelling => {}
        }
    }

    fn queue_sleep_readers(&mut self, id: &str) -> bool {
        if self.owners.contains_key(id) {
            return false;
        }
        let mut waiting = false;
        for client in self
            .peers
            .values_mut()
            .filter(|p| p.selected.as_deref() == Some(id) && !p.loading_chat)
        {
            client.waiting_for_scan = true;
            waiting = true;
        }
        waiting
    }
}

#[cfg(test)]
mod tests;
