//! The hub pins one immutable executable at startup. A reconnect is not proof
//! that the *worker* (as opposed to its supervisor) adopted that executable.
use super::*;
use omp_core::protocol::{Rollout, UpgradeStatus as Status};

const REPORT_TIMEOUT: Duration = Duration::from_secs(10);
const ATTENTION: u8 = 3;

pub(super) struct Progress {
    status: Status,
    failures: u8,
    challenge: Option<String>,
    answered: bool,
    missed: u8,
}

impl Default for Progress {
    fn default() -> Self {
        Self::load(None, None)
    }
}

impl Progress {
    pub(super) fn load(saved: Option<String>, failures: Option<u8>) -> Self {
        let status = match saved.and_then(|s| serde_json::from_str(&s).ok()) {
            // A previous socket's acknowledgment cannot attest a new owner.
            Some(Status::Restarting) => Status::Restarting,
            Some(Status::Failed) => Status::Failed,
            _ => Status::Pending,
        };
        Self {
            status,
            failures: failures.unwrap_or(0),
            challenge: None,
            answered: false,
            missed: 0,
        }
    }
}

impl Recovery {
    pub(in crate::router) fn rollout_inventory(
        &self,
        owners: &HashMap<String, PeerId>,
    ) -> Vec<Rollout> {
        let mut rows: Vec<_> = self
            .running
            .iter()
            .map(|(id, entry)| {
                let p = &entry.upgrade;
                let status = if owners.contains_key(id) || p.status == Status::Restarting {
                    p.status
                } else {
                    Status::Offline
                };
                Rollout {
                    id: id.clone(),
                    status,
                    failed: p.failures >= ATTENTION,
                }
            })
            .collect();
        rows.sort_unstable_by(|a, b| a.id.cmp(&b.id));
        rows
    }

    fn record(&mut self, id: &str, status: Status, failures: u8) -> bool {
        let Some(entry) = self.running.get_mut(id) else {
            return false;
        };
        let p = &mut entry.upgrade;
        if (p.status, p.failures) == (status, failures) {
            return false;
        }
        let changed = p.status != status || (p.failures >= ATTENTION) != (failures >= ATTENTION);
        p.status = status;
        p.failures = failures;
        if self
            .db
            .as_ref()
            .unwrap()
            .execute(
                "INSERT OR REPLACE INTO rollout(id,target,status,failures) VALUES(?1,?2,?3,?4)",
                params![
                    id,
                    self.target,
                    serde_json::to_string(&status).unwrap(),
                    failures
                ],
            )
            .is_err()
        {
            eprintln!("Could not save managed upgrade progress. Check hub storage.");
        }
        changed
    }

    pub(in crate::router) fn hold_rollout(&mut self, id: &str) {
        self.record(id, Status::Failed, ATTENTION);
    }

    pub(in crate::router) fn disconnect_worker(&mut self, id: &str) {
        if let Some(entry) = self.running.get_mut(id) {
            let p = &mut entry.upgrade;
            p.challenge = None;
            p.missed = 0;
            if !matches!(p.status, Status::Restarting | Status::Failed) {
                p.status = Status::Pending;
            }
        }
    }

    pub(in crate::router) fn legacy_candidate(&self, id: &str) -> bool {
        self.running
            .get(id)
            .is_some_and(|entry| entry.upgrade.status == Status::Legacy)
    }
}

impl Hub {
    pub(in crate::router) fn offer_installation(&mut self, peer: PeerId) {
        let Some(manager) = self.manager.as_ref() else {
            return;
        };
        let bridge = self.peers.get_mut(&peer).unwrap();
        let state = bridge.state.as_ref().unwrap();
        let id = &state.session.id;
        if !bridge.installation && (!state.sleep_capable || state.rollout_capable) {
            if self.recovery.tracked(id) && !state.starting {
                self.recovery.disconnect_worker(id);
                self.recovery.hold_rollout(id);
            }
            return;
        }
        let rollout = if !state.starting && state.session.managed {
            self.recovery.running.get_mut(id).map(|entry| {
                let p = &mut entry.upgrade;
                let request = Uuid::new_v4().to_string();
                p.challenge = Some(request.clone());
                p.answered = false;
                let delay = REPORT_TIMEOUT * (1 << p.failures.min(3));
                let weak = self.weak.clone();
                let id = id.clone();
                tokio::task::spawn_local(async move {
                    tokio::time::sleep(delay).await;
                    if let Some(hub) = weak.upgrade() {
                        hub.borrow_mut().check_installation(peer, &id, &request);
                    }
                });
                p.challenge.as_deref().unwrap()
            })
        } else {
            None
        };
        if !bridge.installation {
            return;
        }
        let project = &state.session.project;
        let message = BridgeMessage::Installation {
            id,
            executable: manager.executable(),
            rollout,
            launch: manager.workspace(project).is_some(),
            handoffs: self.tasks.enabled() && manager.approved_project(project).is_some(),
        }
        .encode();
        if rollout.is_some() {
            // Backpressure must not evict a working bridge for a retryable notice.
            if let Some(tx) = &bridge.tx {
                let _ = tx.try_send(message);
            }
        } else {
            bridge.send(message);
        }
    }

    pub(in crate::router) fn upgrade_report(
        &mut self,
        peer: PeerId,
        id: &str,
        request: &str,
        status: Status,
    ) {
        if self.owners.get(id) != Some(&peer)
            || matches!(status, Status::Legacy | Status::Offline)
            || !self.peers[&peer].installation
            || !self.peers[&peer]
                .state
                .as_ref()
                .is_some_and(|s| s.rollout_capable && !s.starting)
        {
            return;
        }
        let Some(entry) = self.recovery.running.get_mut(id) else {
            return;
        };
        let p = &mut entry.upgrade;
        if p.challenge.as_deref() != Some(request) {
            return;
        }
        p.missed = 0;
        let failures = match status {
            Status::Current => {
                p.challenge = None;
                0
            }
            Status::Failed if !p.answered || p.status != Status::Failed => {
                p.failures.saturating_add(1).min(ATTENTION)
            }
            Status::Failed | Status::Saving | Status::Restarting | Status::Pending => p.failures,
            _ => 0,
        };
        p.answered = true;
        if self.recovery.record(id, status, failures) {
            self.publish_list();
        }
    }

    fn check_installation(&mut self, peer: PeerId, id: &str, request: &str) {
        if self.owners.get(id) != Some(&peer) {
            return;
        }
        let Some(entry) = self.recovery.running.get(id) else {
            return;
        };
        let p = &entry.upgrade;
        if p.challenge.as_deref() != Some(request) {
            return;
        }
        let state = self.peers[&peer].state.as_ref().unwrap();
        if state.starting || !state.session.managed {
            return;
        }
        if !p.answered {
            let missed = p.missed.saturating_add(1);
            let status = if state.rollout_capable || !state.sleep_capable {
                Status::Failed
            } else if let Some(reason) = self.legacy_blocker(peer) {
                reason
            } else if missed >= 2 {
                Status::Legacy
            } else {
                Status::Pending
            };
            let failures = match status {
                Status::Failed | Status::Saving => p.failures.saturating_add(1).min(ATTENTION),
                Status::Legacy | Status::Pending => p.failures,
                _ => 0,
            };
            self.recovery.running.get_mut(id).unwrap().upgrade.missed = missed;
            if self.recovery.record(id, status, failures) {
                self.publish_list();
            }
            if status == Status::Legacy {
                self.migrate_legacy(peer);
            }
        }
        self.offer_installation(peer);
    }

    pub(in crate::router) fn migration_result(&mut self, id: &str, status: Status) {
        let Some(entry) = self.recovery.running.get_mut(id) else {
            return;
        };
        let p = &mut entry.upgrade;
        if status == Status::Restarting {
            p.challenge = None;
        }
        let failures = if status == Status::Failed {
            p.failures.saturating_add(1).min(ATTENTION)
        } else {
            0
        };
        if self.recovery.record(id, status, failures) {
            self.publish_list();
        }
    }
}
