use super::super::read_catalog;
use super::*;
use crate::lifecycle::{ResumeOutcome, SavedStore};
use std::io::{Read, Seek, SeekFrom};

const STOPPED: &str = "Reply saved · agent stopped. Resume the original chat manually.";
const SLEEPING: &str = "Reply saved · agent suspended. Resume the original chat manually.";
const MANUAL: &str = "Reply saved · open the original chat to continue.";

// A bounded tail is only a launch precondition, not permission to start a
// model turn. The CLI must prove the marker belongs to the active ancestry
// and present the same run again after opening the original journal.
fn suspended(path: &Path, item: &Assignment, wait: &record::Wait) -> Option<()> {
    let mut file = std::fs::File::open(path).ok()?;
    let start = file.metadata().ok()?.len().saturating_sub(512 * 1024);
    file.seek(SeekFrom::Start(start)).ok()?;
    let mut tail = Vec::new();
    file.take(512 * 1024 + 1).read_to_end(&mut tail).ok()?;
    if tail.len() > 512 * 1024 || !tail.ends_with(b"\n") {
        return None;
    }
    let mut lines = tail.split(|b| *b == b'\n');
    if start != 0 {
        lines.next();
    }
    let mut suspended_call = None;
    for line in lines.rev().filter(|l| !l.is_empty()) {
        let row: serde_json::Value = serde_json::from_slice(line).ok()?;
        if row["type"] == "custom" && row["customType"] == "companion-owner-wait" {
            let marker = &row["data"];
            return (marker["state"] == "waiting"
                && marker["session"] == item.session
                && marker["project"] == item.project
                && marker["assignment"] == item.id
                && marker["run"] == wait.run
                && marker["leaf"] == row["parentId"]
                && marker["branch"] == wait.branch
                && marker["revision"] == wait.revision
                && suspended_call
                    .as_deref()
                    .is_some_and(|call| marker["call"] == call))
            .then_some(());
        }
        if row["type"] == "message" && suspended_call.is_none() {
            let message = &row["message"];
            let details = &message["details"]["waitingOwner"];
            if message["role"] == "toolResult"
                && message["toolName"] == "wait"
                && details["id"] == item.id
                && details["run"] == wait.run
                && details["suspended"] == true
            {
                suspended_call = Some(message["toolCallId"].as_str()?.to_owned());
                continue;
            }
        }
        if matches!(
            row["type"].as_str(),
            Some("message" | "compaction" | "branch_summary" | "reset_boundary" | "custom_message")
        ) {
            return None;
        }
    }
    None
}

impl Hub {
    pub(super) fn offer_result(&mut self, item: &Assignment) {
        let Some(summary) = self.tasks.items.get(&item.id) else {
            return;
        };
        let Some(wait) = &summary.wait else { return };
        let Some(delivery) = &wait.delivery else {
            return;
        };
        let Some((peer, branch)) = self.tasks.attached.get(&item.id) else {
            return;
        };
        if self.tasks.sent.contains(delivery)
            || self.owners.get(&item.session) != Some(peer)
            || self.manager.as_ref().is_none_or(|m| !summary.visible(m))
            || wait.revision != item.revision
            || self.suspending(*peer, &item.session).is_some()
            || self
                .requests
                .values()
                .any(|r| r.owner == *peer && matches!(r.kind, super::super::Kind::Shutdown(_)))
        {
            return;
        }
        let Some(bridge) = self.peers.get_mut(peer) else {
            return;
        };
        if bridge
            .state
            .as_ref()
            .is_none_or(|s| s.branch != *branch || s.session.project != item.project)
        {
            return;
        }
        let mut shared = item.clone();
        shared.draft = Default::default();
        shared.draft_revision = 0;
        shared.history.retain(|e| {
            !matches!(
                e.op.as_str(),
                "delegate" | "delegated" | "delegation_failed"
            )
        });
        let event = Event {
            detail: Some(shared),
            ..Default::default()
        };
        let frame = serde_json::to_string(&Packet {
            kind: "owner_ready",
            id: &item.session,
            request: delivery,
            run: &wait.run,
            event: &event,
        })
        .unwrap();
        if frame.len() <= MAX_BYTES {
            self.tasks.sent.insert(delivery.clone());
            bridge.send(frame.into());
        }
    }

    pub(in crate::router) fn schedule_recovery(&mut self) {
        if self.tasks.checking
            || !self.tasks.items.values().any(|s| {
                s.wait.as_ref().is_some_and(|w| {
                    w.delivery
                        .as_ref()
                        .is_some_and(|d| !self.tasks.attempted.contains(d))
                        && !self.owners.contains_key(&s.item.session)
                })
            })
        {
            return;
        }
        self.tasks.checking = true;
        let weak = self.weak.clone();
        tokio::task::spawn_local(async move {
            // Allow a surviving writer to reconnect after a hub restart.
            tokio::time::sleep(Duration::from_secs(2)).await;
            let Some(hub) = weak.upgrade() else { return };
            let mut hub = hub.borrow_mut();
            hub.tasks.checking = false;
            hub.recover_next();
        });
    }

    fn recover_next(&mut self) {
        let Some(manager) = self.manager.clone() else {
            return;
        };
        if self.managing || self.tasks.busy {
            return self.schedule_recovery();
        }
        let Some((item, wait, delivery)) = self.tasks.items.values().find_map(|s| {
            let wait = s.wait.as_ref()?;
            let delivery = wait.delivery.as_ref()?;
            (!self.tasks.attempted.contains(delivery) && !self.owners.contains_key(&s.item.session))
                .then(|| (s.item.clone(), wait.clone(), delivery.clone()))
        }) else {
            return;
        };
        if self.recovery.pending(&item.session) {
            return self.schedule_recovery();
        }
        self.tasks.attempted.insert(delivery);
        // A task reply cannot bypass a failed or crash-limited recovery.
        if !wait.managed
            || self.recovery.tracked(&item.session)
            || wait.revision != item.revision
            || !self.tasks.items[&item.id].visible(&manager)
            || self.attaching.contains_key(&item.session)
            || self.sleep_in_flight(&item.session)
        {
            self.tasks.manual.insert(item.id, MANUAL);
            self.publish_handoffs();
            return self.schedule_recovery();
        }
        self.managing = true;
        let weak = self.weak.clone();
        let root = self.root.clone();
        let additional = self.additional.clone();
        let (id, project, session) = (item.id.clone(), item.project.clone(), item.session.clone());
        tokio::task::spawn_local(async move {
            let checked = tokio::task::spawn_blocking(move || {
                let saved = read_catalog(&root, additional.as_deref()).ok()?;
                let path = &unique_saved(&saved, &item.session)?.path;
                let (store, revision) = manager.revision(&item.project, &item.session, path)?;
                if !matches!(store, SavedStore::Managed(_)) {
                    return None;
                }
                suspended(path, &item, &wait)?;
                Some((manager, store, revision, wait.run))
            })
            .await
            .ok()
            .flatten();
            let Some(hub) = weak.upgrade() else { return };
            let checked = checked.filter(|(manager, _, _, run)| {
                let hub = hub.borrow();
                !hub.owners.contains_key(&session)
                    && !hub.sleep_in_flight(&session)
                    && !hub.tasks.busy
                    && hub.tasks.items.get(&id).is_some_and(|s| {
                        s.visible(manager) && s.wait.as_ref().is_some_and(|w| w.run == *run)
                    })
            });
            if let Some((manager, store, revision, _)) = checked {
                let (p, s, revision_at_launch) =
                    (project.clone(), session.clone(), revision.clone());
                let outcome = tokio::task::spawn_blocking(move || {
                    manager.resume(&p, store, &s, &revision_at_launch, true)
                })
                .await
                .unwrap_or_else(|_| Err(MANUAL.into()));
                let mut hub = hub.borrow_mut();
                let reason = match &outcome {
                    Ok(ResumeOutcome::Stopped) => Some(STOPPED),
                    Ok(ResumeOutcome::Sleeping) => Some(SLEEPING),
                    Err(_) => Some(MANUAL),
                    _ => None,
                };
                if let Some(reason) = reason {
                    hub.tasks.manual.insert(id, reason);
                    hub.publish_handoffs();
                }
                hub.resume_finished(session, project, revision, true, outcome);
                hub.schedule_recovery();
            } else {
                let mut hub = hub.borrow_mut();
                hub.managing = false;
                if !hub.owners.contains_key(&session) {
                    hub.tasks.manual.insert(id, MANUAL);
                    hub.publish_handoffs();
                }
                hub.start_restore();
                hub.schedule_recovery();
            }
        });
    }
}
