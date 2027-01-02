use super::*;
use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
};
use tokio::{sync::mpsc, task::LocalSet, time};

struct Fixture {
    _dir: tempfile::TempDir,
    profile: PathBuf,
    root: PathBuf,
    workspace: PathBuf,
    project: PathBuf,
    journal: PathBuf,
    launcher: PathBuf,
}

impl Fixture {
    fn new(in_subfolder: bool) -> Self {
        let dir = tempfile::Builder::new().prefix("omp-idle-").tempdir().unwrap();
        let profile = dir.path().canonicalize().unwrap();
        let root = profile.join("sessions");
        let workspace = profile.join("workspace");
        let project = if in_subfolder { workspace.join("child") } else { workspace.clone() };
        let journal = root.join("bucket/a.jsonl");
        let launcher = profile.join("omp");
        fs::create_dir_all(root.join(".companion-owners")).unwrap();
        fs::create_dir(journal.parent().unwrap()).unwrap();
        fs::create_dir_all(&project).unwrap();
        let header = json!({"type":"session", "id":"a", "cwd": project});
        fs::write(&journal, format!("{header}\n")).unwrap();
        fs::write(&launcher, r#"#!/bin/sh
case "$2" in
    rollout-capability) test -f "${0%/*}/capable" && printf 'arbalest-rollout-v1\n' ;;
    check) printf '{"result":"%s/bucket"}\n' "$OMP_COMPANION_MANAGED_SESSIONS" ;;
    resume|recover) printf '%s\n' "$3" >> "${0%/*}/launches"; printf '{"result":"%s"}\n' "$3" ;;
    *) exit 1 ;;
esac
"#).unwrap();
        fs::set_permissions(&launcher, fs::Permissions::from_mode(0o700)).unwrap();
        Self { _dir: dir, profile, root, workspace, project, journal, launcher }
    }

    fn hub(&self) -> Rc<RefCell<Hub>> {
        let mut manager = Manager::for_test(&self.root, self.launcher.clone(), self.profile.clone(), self.workspace.clone()).unwrap();
        if self.project != self.workspace && manager.idle_root(self.project.to_str().unwrap()).is_none() {
            let (updated, project) = manager.prepare_folder(self.workspace.to_str().unwrap(), "child", || true).unwrap();
            assert_eq!(project, self.project.to_str().unwrap());
            manager = updated.unwrap();
        }
        let hub = Hub::new(self.root.clone(), None);
        hub.borrow_mut().manager = Some(Arc::new(manager));
        hub
    }

    fn recovering(&self) -> Rc<RefCell<Hub>> {
        let hub = self.hub();
        hub.borrow_mut().start_session_recovery(&self.profile.join("recovery.sqlite3")).unwrap();
        hub
    }

    fn registry_hub(&self) -> Rc<RefCell<Hub>> {
        let profile = self.profile.join("registry");
        let companion = profile.join("companion");
        fs::create_dir_all(&companion).unwrap();
        fs::set_permissions(&profile, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&companion, fs::Permissions::from_mode(0o700)).unwrap();
        let file = companion.join("workspaces.json");
        if !file.exists() {
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(file)
                .unwrap()
                .write_all(&serde_json::to_vec(&[&self.workspace]).unwrap())
                .unwrap();
        }
        let manager = Manager::for_test_registry(&self.root, self.launcher.clone(), profile)
            .unwrap();
        let hub = Hub::new(self.root.clone(), None);
        hub.borrow_mut().manager = Some(Arc::new(manager));
        hub
    }

    fn live(&self, hub: &Rc<RefCell<Hub>>) -> Value {
        let manager = hub.borrow().manager.clone().unwrap();
        let (_, stamp) = manager.revision(self.project.to_str().unwrap(), "a", &self.journal).unwrap();
        json!({"type":"state", "state": {
            "revision":"live", "sleepCapable":true, "branch":"head", "journalRevision":stamp,
            "session":{"id":"a","project":self.project,"title":"Live","live":true,"busy":false,"managed":true},
            "messages":[], "commands":[], "controls":{"running":false,"queue":[],"agents":[]}
        }})
    }

    fn launches(&self) -> String {
        match fs::read_to_string(self.profile.join("launches")) {
            Ok(log) => log,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(e) => panic!("read launcher log: {e}"),
        }
    }
}

fn send(hub: &Rc<RefCell<Hub>>, peer: PeerId, frame: Value) {
    assert!(hub.borrow_mut().receive(peer, &frame.to_string()));
}

async fn frame(rx: &mut mpsc::Receiver<Utf8Bytes>, mut accept: impl FnMut(&Value) -> bool) -> Value {
    time::timeout(Duration::from_secs(3), async {
        loop {
            let value = serde_json::from_str(&rx.recv().await.unwrap()).unwrap();
            if accept(&value) {
                return value;
            }
        }
    }).await.expect("expected hub or bridge frame")
}

async fn reader(hub: &Rc<RefCell<Hub>>, paired: Option<watch::Receiver<()>>) -> (PeerId, mpsc::Receiver<Utf8Bytes>) {
    let (tx, mut rx) = mpsc::channel(32);
    let peer = hub.borrow_mut().join_socket(Role::Client, tx, paired, None);
    frame(&mut rx, |f| f["type"] == "list").await;
    (peer, rx)
}

fn bridge(hub: &Rc<RefCell<Hub>>, pending_state: Value) -> (PeerId, mpsc::Receiver<Utf8Bytes>) {
    let (tx, rx) = mpsc::channel(16);
    let peer = hub.borrow_mut().join(Role::Bridge, tx);
    send(hub, peer, pending_state);
    (peer, rx)
}

async fn open(hub: &Rc<RefCell<Hub>>, peer: PeerId, rx: &mut mpsc::Receiver<Utf8Bytes>) -> Value {
    send(hub, peer, json!({"type":"open","id":"a"}));
    frame(rx, |f| f["type"] == "state").await["state"].clone()
}

async fn restore(hub: &Rc<RefCell<Hub>>, peer: PeerId, rx: &mut mpsc::Receiver<Utf8Bytes>, revision: &Value, request: &str) {
    send(hub, peer, json!({"type":"restore","id":"a","request":request,"revision":revision}));
    let reply = frame(rx, |f| f["type"] == "managed" && f["request"] == request).await;
    assert!(reply["session"].is_null());
    assert!(reply["error"].is_null());
}

async fn advance(seconds: u64) {
    time::advance(Duration::from_secs(seconds)).await;
    tokio::task::yield_now().await;
}

// Advance only the reconnect deadline. Let the disk worker and launch receipt
// use real time, including when the next owner is deliberately delayed.
async fn recover(hub: &Rc<RefCell<Hub>>) {
    time::pause();
    tokio::task::yield_now().await;
    advance(11).await;
    time::resume();
    time::timeout(Duration::from_secs(3), async {
        loop {
            {
                let h = hub.borrow();
                if !h.scanning && !h.managing && !h.recovery.pending("a") {
                    return;
                }
            }
            time::sleep(Duration::from_millis(5)).await;
        }
    }).await.expect("managed recovery did not settle");
}

async fn installation(rx: &mut mpsc::Receiver<Utf8Bytes>) -> Value {
    let notice = frame(rx, |f| f["type"] == "installation").await;
    assert!(notice["rollout"].is_string());
    notice["rollout"].clone()
}

fn progress(hub: &Rc<RefCell<Hub>>) -> Value {
    let h = hub.borrow();
    json!(h.recovery.rollout_inventory(&h.owners))[0].clone()
}

#[tokio::test]
async fn rollout_requires_a_fresh_worker_report_and_keeps_failures_across_hub_restarts() {
    LocalSet::new().run_until(async {
        let f = Fixture::new(false);
        let hub = f.recovering();
        let (_grant, watch) = watch::channel(());
        let (_paired, mut private) = reader(&hub, Some(watch)).await;
        let (_other, mut public) = reader(&hub, None).await;
        let mut live = f.live(&hub);
        live["state"]["installation"] = true.into();
        live["state"]["rolloutCapable"] = true.into();
        let (owner, mut terminal) = bridge(&hub, live.clone());
        let first = installation(&mut terminal).await;
        let report = |request: &Value, status: &str| json!({"type":"upgrade","id":"a","request":request,"status":status});
        send(&hub, owner, report(&first, "jobs"));
        let paired = frame(&mut private, |v| v["rollout"][0]["status"] == "jobs").await;
        assert_eq!(paired["rollout"], json!([{"id":"a","status":"jobs","failed":false}]));
        assert!(!paired.to_string().contains(f.launcher.to_str().unwrap()));
        while let Ok(text) = public.try_recv() {
            assert!(!text.contains("rollout"));
        }
        time::pause();
        tokio::task::yield_now().await;
        advance(11).await;
        let retry = installation(&mut terminal).await;
        send(&hub, owner, report(&first, "current"));
        assert_eq!(progress(&hub)["status"], "jobs");
        send(&hub, owner, report(&retry, "failed"));
        send(&hub, owner, report(&retry, "failed"));
        assert_eq!(progress(&hub)["failed"], false);
        // Drop the next two replies. A reporting worker must never get a
        // legacy sleep request, even if all reports are lost.
        for seconds in [11, 21, 41] {
            tokio::task::yield_now().await;
            advance(seconds).await;
            assert_eq!(serde_json::from_str::<Value>(&terminal.try_recv().unwrap()).unwrap()["type"], "installation");
        }
        time::resume();
        assert_eq!(progress(&hub)["failed"], true);
        drop(hub);
        let hub = f.recovering();
        let (owner, mut terminal) = bridge(&hub, live.clone());
        let fresh = installation(&mut terminal).await;
        assert_eq!(progress(&hub)["failed"], true);
        send(&hub, owner, report(&retry, "current"));
        assert_eq!(progress(&hub)["failed"], true);
        send(&hub, owner, report(&fresh, "current"));
        assert_eq!(progress(&hub), json!({"id":"a","status":"current","failed":false}));
        hub.borrow_mut().leave(owner);
        let (owner, mut terminal) = bridge(&hub, live);
        let next = installation(&mut terminal).await;
        send(&hub, owner, report(&fresh, "current"));
        assert_eq!(progress(&hub)["status"], "pending");
        send(&hub, owner, report(&next, "current"));
        recover(&hub).await;
        assert!(f.launches().is_empty());
    }).await;
}

#[tokio::test]
async fn rollout_migrates_idle_legacy_once_without_a_client_or_sleep_marker() {
    LocalSet::new().run_until(async {
        let f = Fixture::new(false);
        fs::write(f.profile.join("capable"), "").unwrap();
        let hub = f.recovering();
        let mut live = f.live(&hub);
        live["state"]["installation"] = true.into();
        let mut blocked = live.clone();
        blocked["state"]["controls"]["ownerWaiting"] = true.into();
        let (owner, mut terminal) = bridge(&hub, blocked);
        installation(&mut terminal).await;
        recover(&hub).await;
        assert_eq!(progress(&hub)["status"], "dialog");
        let mut queued = live.clone();
        queued["state"]["controls"]["queue"] = json!(["pending"]);
        send(&hub, owner, queued);
        recover(&hub).await;
        assert_eq!(progress(&hub)["status"], "input");
        send(&hub, owner, live);
        recover(&hub).await;
        let sleep = frame(&mut terminal, |f| f["type"] == "sleep").await;
        assert_eq!(sleep["branch"], "head");
        send(&hub, owner, json!({"type":"result","id":"a","request":sleep["request"]}));
        assert_eq!(progress(&hub)["status"], "restarting");
        assert!(f.launches().is_empty(), "the old writer has not disconnected");
        hub.borrow_mut().leave(owner);
        drop(hub);
        let hub = f.recovering();
        recover(&hub).await;
        assert_eq!(f.launches(), "a\n");
        let manager = hub.borrow().manager.clone().unwrap();
        assert!(!manager.sleeping(f.project.to_str().unwrap(), "a").unwrap());
    }).await;
}

#[tokio::test]
async fn legacy_refusal_defers_but_failed_saves_need_attention_and_both_retry() {
    LocalSet::new().run_until(async {
        let f = Fixture::new(false);
        fs::write(f.profile.join("capable"), "").unwrap();
        let hub = f.recovering();
        let mut live = f.live(&hub);
        live["state"]["installation"] = true.into();
        let (owner, mut terminal) = bridge(&hub, live);
        recover(&hub).await;
        for (error, status, attention) in [
            ("The session could not be saved for suspension.", "failed", false),
            ("The session could not be saved for suspension.", "failed", false),
            ("Unknown error", "failed", true),
            ("The session is not idle.", "busy", false),
            ("The session is not idle.", "busy", false),
        ] {
            time::pause();
            tokio::task::yield_now().await;
            advance(81).await;
            time::resume();
            let sleep = frame(&mut terminal, |f| f["type"] == "sleep").await;
            send(&hub, owner, json!({"type":"result","id":"a","request":sleep["request"],"error":error}));
            assert_eq!(progress(&hub), json!({"id":"a","status":status,"failed":attention}));
            assert!(!hub.borrow().sleep_in_flight("a"));
            assert!(f.launches().is_empty());
        }
        recover(&hub).await;
        let retry = frame(&mut terminal, |f| f["type"] == "sleep").await;
        send(&hub, owner, json!({"type":"result","id":"a","request":retry["request"]}));
        assert_eq!(progress(&hub)["status"], "restarting");
        assert!(f.launches().is_empty());
    }).await;
}

#[tokio::test]
async fn rollout_does_not_suspend_for_an_old_target_or_over_a_stop_or_sleep() {
    LocalSet::new().run_until(async {
        for case in ["unsupported", "stopped", "sleeping", "uncertain"] {
            let f = Fixture::new(false);
            let hub = f.recovering();
            let manager = hub.borrow().manager.clone().unwrap();
            let cwd = f.project.to_str().unwrap();
            if case != "unsupported" {
                fs::write(f.profile.join("capable"), "").unwrap();
                if case == "stopped" {
                    manager.record_stop(cwd, "a").unwrap();
                } else {
                    let marker = manager.reserve_sleep(cwd, "a").unwrap().unwrap();
                    if case == "sleeping" { marker.finish(true).unwrap(); }
                }
            }
            let mut live = f.live(&hub);
            live["state"]["installation"] = true.into();
            let (_owner, mut terminal) = bridge(&hub, live);
            recover(&hub).await;
            recover(&hub).await;
            time::timeout(Duration::from_secs(3), async {
                while hub.borrow().sleep_in_flight("a") { time::sleep(Duration::from_millis(5)).await; }
            }).await.unwrap();
            assert_eq!(progress(&hub)["status"], "failed", "{case}");
            while let Ok(text) = terminal.try_recv() {
                assert_ne!(serde_json::from_str::<Value>(&text).unwrap()["type"], "sleep", "{case}");
            }
            assert!(f.launches().is_empty());
        }
    }).await;
}

#[tokio::test]
async fn automatic_recovery_tracks_only_observed_managed_owners_and_bounds_crashes() {
    LocalSet::new().run_until(async {
        let f = Fixture::new(false);
        let hub = f.recovering();
        let mut state = f.live(&hub);
        state["state"]["session"]["managed"] = false.into();
        let (owner, _terminal) = bridge(&hub, state.clone());
        hub.borrow_mut().leave(owner);
        recover(&hub).await;
        assert!(f.launches().is_empty());

        state["state"]["session"]["managed"] = true.into();
        state["state"]["session"]["busy"] = true.into();
        state["state"]["starting"] = true.into();
        let (owner, _terminal) = bridge(&hub, state.clone());
        hub.borrow_mut().leave(owner);
        recover(&hub).await;
        assert!(f.launches().is_empty(), "unaccepted one-shot startup");
        state["state"]["starting"] = false.into();
        bridge(&hub, state.clone());
        drop(hub);

        for count in 1..=4 {
            let hub = f.recovering();
            recover(&hub).await;
            assert_eq!(f.launches(), "a\n".repeat(count.min(3)));
            if count < 4 {
                // A short-lived registration must not reset the crash budget.
                bridge(&hub, state.clone());
            }
        }
    }).await;
}

#[tokio::test]
async fn automatic_recovery_rejoins_survivors_and_never_takes_over_an_independent_terminal() {
    LocalSet::new().run_until(async {
        let f = Fixture::new(true);
        let hub = f.recovering();
        let mut live = f.live(&hub);
        bridge(&hub, live.clone());
        drop(hub);
        let hub = f.recovering();
        let (client, mut view) = reader(&hub, None).await;
        let saved = open(&hub, client, &mut view).await;
        send(&hub, client, json!({"type":"restore","id":"a","request":"tab","revision":saved["revision"]}));
        let (owner, _terminal) = bridge(&hub, live.clone());
        let joined = frame(&mut view, |r| r["request"] == "tab").await;
        assert_eq!(joined["session"], "a");
        recover(&hub).await;
        assert!(f.launches().is_empty());
        hub.borrow_mut().leave(owner);
        live["state"]["session"]["managed"] = false.into();
        let (external, _terminal) = bridge(&hub, live);
        hub.borrow_mut().leave(external);
        drop(hub);
        recover(&f.recovering()).await;
        assert!(f.launches().is_empty());
    }).await;
}

#[tokio::test]
async fn automatic_recovery_respects_unacknowledged_stop_and_explicit_refusal() {
    LocalSet::new().run_until(async {
        for refused in [false, true] {
            let f = Fixture::new(false);
            let hub = f.recovering();
            let (client, mut view) = reader(&hub, None).await;
            let (owner, mut terminal) = bridge(&hub, f.live(&hub));
            open(&hub, client, &mut view).await;
            send(&hub, client, json!({"type":"control","action":{"op":"shutdown"},
                "id":"a","revision":"live","request":"stop"}));
            let stop = frame(&mut terminal, |f| f["type"] == "control").await;
            if refused {
                send(&hub, owner, json!({"type":"result","request":stop["request"],"id":"a","error":"Busy"}));
            }
            drop(hub);
            recover(&f.recovering()).await;
            assert_eq!(f.launches(), if refused { "a\n" } else { "" });
        }
    }).await;
}

#[tokio::test]
async fn automatic_recovery_rejects_sleep_changed_access_removed_and_ambiguous_journals() {
    LocalSet::new().run_until(async {
        for case in ["pending", "sleep", "workspace", "removed", "ambiguous", "wrong-project"] {
            let f = Fixture::new(false);
            let hub = f.recovering();
            bridge(&hub, f.live(&hub));
            let manager = hub.borrow().manager.clone().unwrap();
            drop(hub);
            match case {
                "pending" | "sleep" => {
                    let reservation = manager.reserve_sleep(f.project.to_str().unwrap(), "a").unwrap().unwrap();
                    if case == "sleep" { reservation.finish(true).unwrap(); }
                }
                "workspace" => {
                    fs::rename(&f.workspace, f.profile.join("previous")).unwrap();
                    fs::create_dir(&f.workspace).unwrap();
                }
                "removed" => fs::remove_file(&f.journal).unwrap(),
                "ambiguous" => { fs::copy(&f.journal, f.journal.with_file_name("other.jsonl")).unwrap(); }
                "wrong-project" => fs::write(&f.journal, "{\"type\":\"session\",\"id\":\"a\",\"cwd\":\"/other\"}\n").unwrap(),
                _ => unreachable!(),
            }
            recover(&f.recovering()).await;
            assert!(f.launches().is_empty(), "{case}");
        }
    }).await;
}

#[tokio::test]
async fn idle_workspace_changes_fence_writes_and_preserve_hidden_overrides() {
    LocalSet::new()
        .run_until(async {
            let fixture = Fixture::new(false);
            let hub = fixture.registry_hub();
            let root = fixture.workspace.to_str().unwrap();
            let (_permission, watch) = watch::channel(());
            let (first, mut policy_view) = reader(&hub, Some(watch.clone())).await;
            let (second, mut workspace_view) = reader(&hub, Some(watch.clone())).await;
            let policy = |request: &str, revision: &Value, policy: Value| {
                json!({"type": "idle", "request": request, "revision": revision, "policy": policy})
            };
            let workspace = |request: &str, allow: bool| {
                let hub = hub.borrow();
                let revision = hub.manager.as_ref().unwrap().workspace_revision().unwrap();
                json!({"type": "workspace", "request": request, "revision": revision, "path": root, "allow": allow})
            };
            let read = policy("read", &json!(""), Value::Null);
            send(&hub, first, read.clone());
            let initial = frame(&mut policy_view, |f| f["request"] == "read").await;
            send(&hub, first, policy("set-never", &initial["revision"],
                json!({"minutes": 60, "workspaces": {(root): 0}})));
            let saved = frame(&mut policy_view, |f| f["request"] == "set-never").await;
            assert!(saved["error"].is_null());

            send(&hub, second, workspace("remove", false));
            send(&hub, first, policy("race-remove", &saved["revision"],
                json!({"minutes": 45, "workspaces": {}})));
            assert!(frame(&mut policy_view, |f| f["request"] == "race-remove").await["error"].is_string());
            assert!(frame(&mut workspace_view, |f| f["request"] == "remove").await["error"].is_null());

            send(&hub, first, policy("read-hidden", &json!(""), Value::Null));
            let hidden = frame(&mut policy_view, |f| f["request"] == "read-hidden").await;
            assert_eq!(hidden["policy"]["workspaces"], json!({}));
            assert_ne!(hidden["revision"], saved["revision"]);
            send(&hub, first, policy("write-hidden", &hidden["revision"],
                json!({"minutes": 45, "workspaces": {}})));
            send(&hub, second, workspace("race-reapprove", true));
            assert!(frame(&mut workspace_view, |f| f["request"] == "race-reapprove").await["error"].is_string());
            let hidden = frame(&mut policy_view, |f| f["request"] == "write-hidden").await;
            assert!(hidden["error"].is_null());
            assert_eq!(hidden["policy"]["workspaces"], json!({}));

            send(&hub, second, workspace("reapprove", true));
            assert!(frame(&mut workspace_view, |f| f["request"] == "reapprove").await["error"].is_null());
            send(&hub, first, policy("stale-hidden", &hidden["revision"],
                json!({"minutes": 30, "workspaces": {}})));
            let stale = frame(&mut policy_view, |f| f["request"] == "stale-hidden").await;
            assert!(stale["error"].is_string());
            assert_ne!(stale["revision"], hidden["revision"]);
            assert_eq!(stale["policy"], json!({"minutes": 45, "workspaces": {(root): 0}}));

            drop(hub);
            let hub = fixture.registry_hub();
            let (first, mut policy_view) = reader(&hub, Some(watch)).await;
            send(&hub, first, read);
            assert_eq!(
                frame(&mut policy_view, |f| f["request"] == "read").await["policy"],
                json!({"minutes": 45, "workspaces": {(root): 0}})
            );
        })
        .await;
}

#[tokio::test]
async fn idle_requires_a_full_quiet_interval_after_each_blocker() {
    LocalSet::new().run_until(async {
        let fixture = Fixture::new(false);
        let hub = fixture.hub();
        let (client, mut view) = reader(&hub, None).await;
        let live = fixture.live(&hub);
        time::pause();
        let (owner, mut terminal) = bridge(&hub, live.clone());
        assert_eq!(open(&hub, client, &mut view).await["revision"], "live");
        advance(3599).await;
        assert!(terminal.try_recv().is_err());
        for (field, blocked) in [
            ("queue", json!(["queued follow-up"])),
            ("ownerWaiting", json!(true)),
            ("agents", json!([{"id":"child","label":"Child","status":"running","canMessage":false,"canStop":true,"canRevive":false}])),
        ] {
            let mut state = live.clone();
            state["state"]["controls"][field] = blocked;
            send(&hub, owner, state);
            advance(7200).await;
            assert!(terminal.try_recv().is_err(), "sleep while {field} blocks the session");
            send(&hub, owner, live.clone());
            advance(3599).await;
            assert!(terminal.try_recv().is_err(), "the clock did not restart after {field}");
        }
        let mut busy = live.clone();
        busy["state"]["session"]["busy"] = json!(true);
        send(&hub, owner, busy);
        advance(7200).await;
        assert!(terminal.try_recv().is_err());
        send(&hub, owner, live);
        assert!(!hub.borrow_mut().receive(client, r#"{"type":"sleep","id":"a","request":"forged","branch":"head","revision":"live"}"#));
        assert!(terminal.try_recv().is_err());
        advance(3599).await;
        assert!(terminal.try_recv().is_err());
        advance(1).await;
        time::resume();
        let command = frame(&mut terminal, |f| f["type"] == "sleep").await;
        assert_eq!(command["revision"], "live");
        assert_eq!(command["branch"], "head");
        assert_ne!(command["request"], "forged");
        send(&hub, owner, json!({"type":"result","request":command["request"],"id":"a","error":"Background job still running"}));
        assert_eq!(open(&hub, client, &mut view).await["session"]["live"], true);
    }).await;
}

#[tokio::test]
async fn parked_subagents_do_not_block_sleep() {
    LocalSet::new()
        .run_until(async {
            let fixture = Fixture::new(false);
            let hub = fixture.hub();
            let (_client, _view) = reader(&hub, None).await;
            let mut live = fixture.live(&hub);
            live["state"]["controls"]["agents"] = json!([{
                "id": "parked", "label": "Parked child", "status": "parked",
                "canMessage": false, "canStop": true, "canRevive": true
            }]);
            time::pause();
            let (_owner, mut terminal) = bridge(&hub, live);
            advance(3599).await;
            assert!(terminal.try_recv().is_err());
            advance(1).await;
            time::resume();
            assert_eq!(frame(&mut terminal, |f| f["type"] == "sleep").await["id"], "a");
        })
        .await;
}

#[tokio::test]
async fn concurrent_resume_refuses_older_saved_revisions() {
    LocalSet::new()
        .run_until(async {
            let fixture = Fixture::new(false);
            let hub = fixture.hub();
            let (stale, mut stale_view) = reader(&hub, None).await;
            let (late_stale, mut late_stale_view) = reader(&hub, None).await;
            let (fresh, mut view) = reader(&hub, None).await;
            let (same, mut same_view) = reader(&hub, None).await;
            let older = open(&hub, stale, &mut stale_view).await;
            assert_eq!(open(&hub, late_stale, &mut late_stale_view).await["revision"], older["revision"]);

            // A write to the same journal changes its saved revision.
            writeln!(
                fs::OpenOptions::new().append(true).open(&fixture.journal).unwrap(),
                r#"{{"type":"title","title":"Updated title"}}"#
            ).unwrap();
            let newer = open(&hub, fresh, &mut view).await;
            assert_ne!(newer["revision"], older["revision"]);
            assert_eq!(open(&hub, same, &mut same_view).await["revision"], newer["revision"]);

            let resume = |request: &str, state: &Value| json!({
                "type": "manage", "op": "resume", "id": "a", "project": fixture.project,
                "request": request, "revision": state["revision"]
            });
            send(&hub, fresh, resume("fresh", &newer));
            send(&hub, stale, resume("stale", &older));
            frame(&mut view, |f| f["type"] == "list" && fixture.launches() == "a\n").await;

            send(&hub, late_stale, resume("late-stale", &older));
            send(&hub, same, resume("same", &newer));
            let (_owner, _terminal) = bridge(&hub, fixture.live(&hub));
            for (rx, request) in [(&mut view, "fresh"), (&mut same_view, "same")] {
                let result = frame(rx, |f| f["type"] == "managed" && f["request"] == request).await;
                assert_eq!(result["session"], "a");
                assert!(result["error"].is_null());
            }
            for (rx, request) in [(&mut stale_view, "stale"), (&mut late_stale_view, "late-stale")] {
                let result = frame(rx, |f| f["type"] == "managed" && f["request"] == request).await;
                assert!(result["session"].is_null());
                assert_eq!(result["error"], RESTORE_REOPEN);
            }
            assert_eq!(fixture.launches(), "a\n");
        })
        .await;
}

#[tokio::test]
async fn accepted_sleep_refreshes_readers_survives_restart_and_wakes_once() {
    LocalSet::new().run_until(async {
        let fixture = Fixture::new(false);
        let hub = fixture.hub();
        let (first, mut view) = reader(&hub, None).await;
        let (second, mut other_view) = reader(&hub, None).await;
        let live = fixture.live(&hub);
        time::pause();
        let (owner, mut terminal) = bridge(&hub, live.clone());
        // The second client was not viewing the session when it became live.
        frame(&mut view, |f| f["type"] == "list" && f["sessions"][0]["live"] == true).await;
        open(&hub, first, &mut view).await;
        open(&hub, second, &mut other_view).await;
        advance(3600).await;
        time::resume();
        let command = frame(&mut terminal, |f| f["type"] == "sleep").await;
        send(&hub, owner, json!({"type":"result","request":"stale","id":"a"}));
        let manager = hub.borrow().manager.clone().unwrap();
        assert!(!manager.sleeping(fixture.project.to_str().unwrap(), "a").unwrap());
        send(&hub, owner, json!({"type":"result","request":command["request"],"id":"a"}));
        hub.borrow_mut().leave(owner);
        let saved = frame(&mut view, |f| f["type"] == "state").await;
        let also_saved = frame(&mut other_view, |f| f["type"] == "state").await;
        for state in [&saved["state"], &also_saved["state"]] {
            assert_eq!(state["sleeping"], true);
            assert_eq!(state["session"]["live"], false);
        }
        restore(&hub, first, &mut view, &saved["state"]["revision"], "reconnect").await;
        assert!(fixture.launches().is_empty());
        drop(hub);

        let hub = fixture.hub();
        let (first, mut view) = reader(&hub, None).await;
        let (second, mut other_view) = reader(&hub, None).await;
        let saved = open(&hub, first, &mut view).await;
        assert_eq!(saved["sleeping"], true);
        assert_eq!(open(&hub, second, &mut other_view).await["sleeping"], true);
        restore(&hub, first, &mut view, &saved["revision"], "after-restart").await;
        let resume = |revision: &Value, request: &str| json!({"type":"manage","op":"resume","id":"a",
            "project":fixture.project,"revision":revision,"request":request});
        send(&hub, first, resume(&json!("stale"), "stale"));
        assert!(frame(&mut view, |f| f["type"] == "managed" && f["request"] == "stale").await["error"].is_string());
        assert!(fixture.launches().is_empty());
        send(&hub, first, resume(&saved["revision"], "wake-one"));
        send(&hub, second, resume(&saved["revision"], "wake-two"));
        frame(&mut view, |f| f["type"] == "list" && fixture.launches() == "a\n").await;
        let (owner, _terminal) = bridge(&hub, live);
        assert_eq!(frame(&mut view, |f| f["type"] == "managed" && f["request"] == "wake-one").await["session"], "a");
        assert_eq!(frame(&mut other_view, |f| f["type"] == "managed" && f["request"] == "wake-two").await["session"], "a");
        assert_eq!(fixture.launches(), "a\n");
        hub.borrow_mut().leave(owner);
        assert_ne!(open(&hub, first, &mut view).await["sleeping"], true);
    }).await;
}

#[tokio::test]
async fn an_open_owner_task_blocks_sleep_without_a_bridge_wait() {
    LocalSet::new().run_until(async {
        let fixture = Fixture::new(false);
        let hub = fixture.hub();
        hub.borrow_mut().start_handoffs(&fixture.profile.join("tasks.db")).unwrap();
        let (_permission, watch) = watch::channel(());
        let (client, mut view) = reader(&hub, Some(watch)).await;
        let (owner, mut terminal) = bridge(&hub, fixture.live(&hub));
        send(&hub, client, json!({"type": "handoffs", "request": "assign", "action": {
            "op": "create", "project": fixture.project, "session": "a", "brief": {"title": "Check the change"}
        }}));
        let task = frame(&mut view, |f| f["type"] == "handoffs" && f["request"] == "assign").await;
        assert_eq!(task["event"]["detail"]["status"], "assigned");
        let task = &task["event"]["detail"];

        time::pause();
        advance(7200).await;
        assert!(terminal.try_recv().is_err());
        time::resume();

        send(&hub, client, json!({"type": "handoffs", "request": "decline", "action": {
            "op": "decline", "id": task["id"], "version": task["version"], "reply": {"text": "No longer needed"}
        }}));
        let declined = frame(&mut view, |f| f["type"] == "handoffs" && f["request"] == "decline").await;
        assert_eq!(declined["event"]["detail"]["status"], "declined");
        assert!(hub.borrow().owners.contains_key("a"));

        time::pause();
        advance(3599).await;
        assert!(terminal.try_recv().is_err());
        advance(1).await;
        time::resume();
        assert_eq!(frame(&mut terminal, |f| f["type"] == "sleep").await["id"], "a");
        hub.borrow_mut().leave(owner);
    }).await;
}

#[tokio::test]
async fn a_restart_with_an_unconfirmed_sleep_does_not_launch_or_claim_suspension() {
    LocalSet::new().run_until(async {
        let fixture = Fixture::new(false);
        let hub = fixture.hub();
        let manager = hub.borrow().manager.clone().unwrap();
        let reservation = manager.reserve_sleep(fixture.project.to_str().unwrap(), "a").unwrap().unwrap();
        // The socket or broker disappeared after offering sleep, before its result.
        drop(reservation);
        drop(hub);
        let hub = fixture.hub();
        let (client, mut view) = reader(&hub, None).await;
        let saved = open(&hub, client, &mut view).await;
        assert_ne!(saved["sleeping"], true);
        restore(&hub, client, &mut view, &saved["revision"], "uncertain").await;
        assert!(fixture.launches().is_empty());
    }).await;
}

#[tokio::test]
async fn explicit_stop_takes_precedence_over_an_earlier_sleep() {
    LocalSet::new().run_until(async {
        let fixture = Fixture::new(false);
        let hub = fixture.hub();
        let manager = hub.borrow().manager.clone().unwrap();
        manager.reserve_sleep(fixture.project.to_str().unwrap(), "a").unwrap().unwrap().finish(true).unwrap();
        let (client, mut view) = reader(&hub, None).await;
        let (owner, mut terminal) = bridge(&hub, fixture.live(&hub));
        open(&hub, client, &mut view).await;
        send(&hub, client, json!({"type":"control","action":{"op":"shutdown"},"id":"a","revision":"live","request":"explicit-stop"}));
        let stop = frame(&mut terminal, |f| f["type"] == "control").await;
        assert_eq!(stop["action"]["op"], "shutdown");
        send(&hub, owner, json!({"type":"result","request":stop["request"],"id":"a"}));
        let result = frame(&mut view, |f| f["type"] == "result" && f["request"] == "explicit-stop").await;
        assert!(result["error"].is_null());
        hub.borrow_mut().leave(owner);
        drop(hub);
        let hub = fixture.hub();
        let (client, mut view) = reader(&hub, None).await;
        let state = open(&hub, client, &mut view).await;
        assert_ne!(state["sleeping"], true);
        restore(&hub, client, &mut view, &state["revision"], "stopped").await;
        assert!(fixture.launches().is_empty());
    }).await;
}

#[tokio::test]
async fn idle_settings_require_pairing_and_revision_and_inherit_into_subfolders() {
    LocalSet::new().run_until(async {
        let fixture = Fixture::new(true);
        let hub = fixture.hub();
        let (_permission, watch) = watch::channel(());
        let (first, mut view) = reader(&hub, Some(watch.clone())).await;
        let (second, mut other) = reader(&hub, Some(watch.clone())).await;
        let (_old, mut old_socket) = reader(&hub, Some(watch.clone())).await;
        let (unpaired, mut unpaired_view) = reader(&hub, None).await;
        let read = json!({"type":"idle","request":"read","revision":""});
        for peer in [first, second, unpaired] {
            send(&hub, peer, read.clone());
        }
        let initial = frame(&mut view, |f| f["type"] == "idle").await;
        assert_eq!(initial["policy"]["minutes"], 60);
        let revision = &initial["revision"];
        frame(&mut other, |f| f["type"] == "idle").await;
        let project = fixture.project.to_str().unwrap();
        let workspace = fixture.workspace.to_str().unwrap();
        let write = |request: &str, revision: &Value, policy: Value| json!({"type":"idle","request":request,"revision":revision,"policy":policy});
        for (request, policy) in [
            ("not-root", json!({"minutes":0,"workspaces":{(project):1}})),
            ("out-of-range", json!({"minutes":525601,"workspaces":{}})),
        ] {
            send(&hub, first, write(request, revision, policy));
            let rejected = frame(&mut view, |f| f["type"] == "idle" && f["request"] == request).await;
            assert!(rejected["error"].is_string());
            assert_eq!(rejected["revision"], *revision);
        }
        let policy = json!({"minutes":0,"workspaces":{(workspace):1}});
        send(&hub, first, write("save", revision, policy.clone()));
        let saved = frame(&mut view, |f| f["type"] == "idle" && f["request"] == "save").await;
        assert!(saved["error"].is_null());
        assert_eq!(saved["policy"], policy);
        assert_ne!(saved["revision"], *revision);
        let broadcast = frame(&mut other, |f| f["type"] == "idle" && f["request"] == "").await;
        assert_eq!(broadcast["revision"], saved["revision"]);
        send(&hub, second, write("stale", revision, json!({"minutes":60,"workspaces":{}})));
        assert!(frame(&mut other, |f| f["type"] == "idle" && f["request"] == "stale").await["error"].is_string());
        for rx in [&mut old_socket, &mut unpaired_view] {
            while let Ok(text) = rx.try_recv() {
                assert_ne!(serde_json::from_str::<Value>(&text).unwrap()["type"], "idle");
            }
        }
        drop(hub);
        let hub = fixture.hub();
        let (first, mut view) = reader(&hub, Some(watch)).await;
        send(&hub, first, read);
        assert_eq!(frame(&mut view, |f| f["type"] == "idle").await["policy"], policy);
        let live = fixture.live(&hub);
        time::pause();
        let (_owner, mut terminal) = bridge(&hub, live);
        advance(59).await;
        assert!(terminal.try_recv().is_err());
        advance(1).await;
        time::resume();
        assert_eq!(frame(&mut terminal, |f| f["type"] == "sleep").await["id"], "a");
    }).await;
}
