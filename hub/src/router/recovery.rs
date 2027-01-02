//! A saved journal is not a request to run it. Only an authenticated, managed
//! owner can create intent. The private hub registry holds no turn or input.
use super::*;
use rusqlite::{Connection, params};
use tokio::task::AbortHandle;

mod rollout;

const GRACE: Duration = Duration::from_secs(10);
const MAX_ATTEMPTS: i64 = 3;
const QUIET_SECONDS: i64 = 300;
const HELD: &str = "Automatic recovery paused. Choose Resume to try again.";

#[derive(Default)]
pub(super) struct Recovery {
    db: Option<Connection>,
    running: HashMap<String, Intent>,
    target: String,
    pub(super) probe: Arc<tokio::sync::OnceCell<()>>,
}

struct Intent {
    project: String,
    scope: String,
    timer: Option<AbortHandle>,
    upgrade: rollout::Progress,
}

impl Drop for Intent {
    fn drop(&mut self) {
        if let Some(timer) = self.timer.take() {
            timer.abort();
        }
    }
}

impl Recovery {
    fn open(path: &Path, target: &str) -> rusqlite::Result<Self> {
        let db = Connection::open(path)?;
        // The registry has a single hub writer. Never wait for a competing
        // connection on the socket thread. Commit only ownership transitions.
        db.busy_timeout(Duration::ZERO)?;
        db.execute_batch(
            "PRAGMA synchronous=FULL;
             PRAGMA foreign_keys=ON;
             CREATE TABLE IF NOT EXISTS running (
               id TEXT PRIMARY KEY, project TEXT NOT NULL, scope TEXT NOT NULL,
               attempts INTEGER NOT NULL DEFAULT 0, last_attempt INTEGER NOT NULL DEFAULT 0);
             CREATE TABLE IF NOT EXISTS rollout (
               id TEXT PRIMARY KEY REFERENCES running(id) ON DELETE CASCADE,
               target TEXT NOT NULL, status TEXT NOT NULL, failures INTEGER NOT NULL);",
        )?;
        let mut running = HashMap::new();
        {
            let mut stmt = db.prepare("SELECT r.id,r.project,r.scope,u.status,u.failures
                FROM running r LEFT JOIN rollout u ON r.id=u.id AND u.target=?1")?;
            let mut rows = stmt.query([target])?;
            while let Some(row) = rows.next()? {
                running.insert(row.get(0)?, Intent {
                    project: row.get(1)?, scope: row.get(2)?, timer: None,
                    upgrade: rollout::Progress::load(row.get(3)?, row.get(4)?),
                });
            }
        }
        Ok(Self { db: Some(db), running, target: target.to_owned(), probe: Arc::default() })
    }

    pub(super) fn enabled(&self) -> bool {
        self.db.is_some()
    }

    pub(super) fn tracked(&self, id: &str) -> bool {
        self.running.contains_key(id)
    }

    pub(super) fn pending(&self, id: &str) -> bool {
        self.running.get(id).is_some_and(|entry| entry.timer.is_some())
    }

    pub(super) fn forget(&mut self, id: &str) {
        if self.running.remove(id).is_some()
            && self.db.as_ref().unwrap().execute("DELETE FROM running WHERE id=?1", [id]).is_err()
        {
            eprintln!("Could not clear managed recovery intent. Check hub storage.");
        }
    }

    pub(super) fn observe(&mut self, state: &State, manager: Option<&Manager>) {
        let Some(db) = &self.db else { return };
        let session = &state.session;
        let id = &session.id;
        let Some(scope) = manager.filter(|_| session.managed)
            .and_then(|m| m.recovery_scope(&session.project, id)) else {
            self.forget(id);
            return;
        };
        if let Some(entry) = self.running.get_mut(id)
            && entry.project == session.project && entry.scope == scope
        {
            if let Some(timer) = entry.timer.take() {
                timer.abort();
            }
            return;
        }
        // A replacement can register while still starting. Keep existing intent for
        // the same approved identity, but never adopt an unaccepted new launch.
        if state.starting {
            self.forget(id);
            return;
        }
        if db.execute("INSERT OR REPLACE INTO running(id,project,scope) VALUES(?1,?2,?3)",
            params![id, session.project, scope]).is_err()
        {
            self.forget(id);
            eprintln!("Could not save managed recovery intent. Check hub storage.");
            return;
        }
        self.running.insert(id.clone(), Intent {
            project: session.project.clone(), scope, timer: None,
            upgrade: rollout::Progress::default(),
        });
    }

    pub(super) fn reauthorize(&mut self, manager: &Manager) {
        let revoked: Vec<_> = self.running.iter().filter_map(|(id, entry)| {
            (manager.recovery_scope(&entry.project, id).as_ref() != Some(&entry.scope))
                .then(|| id.clone())
        }).collect();
        for id in revoked {
            self.forget(&id);
        }
    }

    // Charge before launch, including if the hub itself dies before the reply.
    // A quick successful registration is not evidence of a stable worker.
    fn reserve(&self, id: &str, now: i64) -> bool {
        self.db.as_ref().is_some_and(|db| matches!(db.execute(
            "UPDATE running SET attempts=CASE WHEN last_attempt<=?2 THEN 1 ELSE attempts+1 END,
             last_attempt=?3 WHERE id=?1 AND (last_attempt<=?2 OR attempts<?4)",
            params![id, now - QUIET_SECONDS, now, MAX_ATTEMPTS]), Ok(1)))
    }

    pub(super) fn reset_attempts(&self, id: &str) {
        if let Some(db) = &self.db
            && db.execute("UPDATE running SET attempts=0,last_attempt=0 WHERE id=?1", [id]).is_err()
        {
            eprintln!("Could not reset managed recovery attempts. Check hub storage.");
        }
    }
}

impl Hub {
    pub(crate) fn start_session_recovery(&mut self, path: &Path) -> std::io::Result<()> {
        let Some(manager) = self.manager.as_deref() else { return Ok(()) };
        self.recovery = Recovery::open(path, manager.executable()).map_err(std::io::Error::other)?;
        self.recovery.reauthorize(manager);
        if !self.recovery.running.is_empty() {
            self.refresh();
            for id in self.recovery.running.keys().cloned().collect::<Vec<_>>() {
                self.schedule_session_recovery(&id);
            }
        }
        Ok(())
    }

    pub(super) fn schedule_session_recovery(&mut self, id: &str) {
        let Some(entry) = self.recovery.running.get_mut(id) else { return };
        if entry.timer.is_some() || self.owners.contains_key(id) {
            return;
        }
        let weak = self.weak.clone();
        let id = id.to_owned();
        entry.timer = Some(tokio::task::spawn_local(async move {
            tokio::time::sleep(GRACE).await;
            loop {
                let Some(hub) = weak.upgrade() else { return };
                if hub.borrow_mut().begin_session_recovery(&id) {
                    return;
                }
                drop(hub);
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        }).abort_handle());
    }

    // Share the management gate with explicit Resume, archive, task delivery
    // and workspace changes. The timer can be cancelled up to this handoff.
    fn begin_session_recovery(&mut self, id: &str) -> bool {
        if self.managing || self.scanning || self.sleep_in_flight(id) {
            return false;
        }
        let Some(entry) = self.recovery.running.get_mut(id) else { return true };
        entry.timer.take();
        if self.owners.contains_key(id) || self.attaching.contains_key(id) {
            return true;
        }
        let project = entry.project.clone();
        let target = self.manager.clone().filter(|manager| {
            manager.recovery_scope(&project, id).as_ref() == Some(&entry.scope)
        }).zip(unique_saved(&self.saved, id)).filter(|(manager, s)| {
            self.catalog_current && s.project == project
                && matches!(manager.saved_store(&project, &s.path), Some(SavedStore::Managed(_)))
        });
        let Some((manager, saved)) = target else {
            if self.catalog_current {
                self.recovery.forget(id);
            }
            self.finish_restores(id, "", Some(RESTORE_REOPEN), false);
            return true;
        };
        let path = saved.path.clone();
        self.managing = true;
        let id = id.to_owned();
        let weak = self.weak.clone();
        tokio::task::spawn_local(async move {
            let checked = {
                let (manager, project, id) = (manager.clone(), project.clone(), id.clone());
                tokio::task::spawn_blocking(move || manager.revision(&project, &id, &path))
                    .await.ok().flatten()
            };
            let Some(hub) = weak.upgrade() else { return };
            let Some((store @ SavedStore::Managed(_), revision)) = checked else {
                let mut hub = hub.borrow_mut();
                if !hub.owners.contains_key(&id) {
                    hub.recovery.hold_rollout(&id);
                }
                hub.resume_finished(id, project, String::new(), true, Err(RESTORE_REOPEN.into()));
                return;
            };
            let launch = {
                let hub = hub.borrow();
                !hub.owners.contains_key(&id) && !hub.attaching.contains_key(&id)
                    && !hub.sleep_in_flight(&id) && !hub.recovery.pending(&id)
                    && hub.manager.as_ref().is_some_and(|m| Arc::ptr_eq(m, &manager))
                    && hub.recovery.reserve(&id, jiff::Timestamp::now().as_second())
            };
            let outcome = if launch {
                let (project, id, revision) = (project.clone(), id.clone(), revision.clone());
                flatten_management(tokio::task::spawn_blocking(move || {
                    manager.resume(&project, store, &id, &revision, true)
                }).await)
            } else {
                Err(HELD.to_owned())
            };
            let mut hub = hub.borrow_mut();
            match &outcome {
                Ok(ResumeOutcome::Stopped | ResumeOutcome::Sleeping) => hub.recovery.forget(&id),
                Err(_) if launch => hub.schedule_session_recovery(&id),
                Err(_) if !hub.owners.contains_key(&id) && !hub.attaching.contains_key(&id) => {
                    hub.recovery.hold_rollout(&id);
                    hub.publish_list();
                }
                _ => {}
            }
            hub.resume_finished(id, project, revision, true, outcome);
        });
        true
    }
}
