use super::*;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use omp_core::handoffs::{Brief, Kind, Reply, Status};
use omp_core::terminal::{Action as Shell, Event as Output, Exit};
use serde_json::{Value, json};
use std::{fs, path::PathBuf, rc::Rc, sync::Arc};
use tokio::sync::{mpsc, watch};
use tokio_tungstenite::tungstenite::Utf8Bytes;

struct Workspace {
    dir: tempfile::TempDir,
    manager: Manager,
    project: String,
    db: PathBuf,
}
impl Workspace {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().canonicalize().unwrap();
        let root = path.join("sessions");
        let workspace = path.join("work");
        fs::create_dir_all(root.join(".companion-owners")).unwrap();
        fs::create_dir(&workspace).unwrap();
        let manager = Manager::for_test(
            &root,
            std::env::current_exe().unwrap(),
            path.clone(),
            workspace.clone(),
        )
        .unwrap();
        Self {
            dir,
            manager,
            project: workspace.to_str().unwrap().into(),
            db: path.join("tasks.db"),
        }
    }
    fn open(&self) -> Store {
        Store::open(&self.db).unwrap().0
    }
    fn agent(&self, request: &str, op: &str, item: &Assignment) -> Job {
        Job {
            peer: 1,
            request: request.into(),
            source: Source::Agent {
                session: "a".into(),
                project: self.project.clone(),
                name: "Build".into(),
                branch: "main".into(),
                managed: true,
                run: "waiting-run".into(),
            },
            action: Action {
                op: op.into(),
                id: item.id.clone(),
                version: item.version,
                ..Default::default()
            },
        }
    }
    fn create(&self) -> Job {
        let mut job = self.agent("create", "create", &Assignment::default());
        job.action.brief = Some(Brief {
            title: "Check the build".into(),
            why: "Device required".into(),
            findings: "Host tests pass".into(),
            instructions: "Test rotation".into(),
            blocked: "Releasing".into(),
            task: "stable-link".into(),
            ..Default::default()
        });
        job
    }
    fn terminal(&self) -> Job {
        let mut job = self.create();
        job.action.brief.as_mut().unwrap().terminal = Some(Invocation {
            argv: vec!["/usr/bin/true".into()],
            elevated: false,
        });
        job
    }

    fn apply(&self, job: &Job) -> Event {
        self.open()
            .apply(job, &self.manager, || true)
            .unwrap()
            .event
    }
}
fn human(op: &str, item: &Assignment, text: &str) -> Job {
    Job {
        peer: 2,
        request: op.into(),
        source: Source::Human,
        action: Action {
            op: op.into(),
            id: item.id.clone(),
            version: item.version,
            reply: Some(Reply {
                text: text.into(),
                ..Default::default()
            }),
            ..Default::default()
        },
    }
}

#[test]
fn restart_retains_one_linked_assignment_and_rejects_replays_with_different_content() {
    let w = Workspace::new();
    let mut job = w.create();
    let item = w.apply(&job).detail.unwrap();
    assert_eq!(item.brief.task, "stable-link");
    assert_eq!(w.apply(&job).detail.unwrap().id, item.id);
    job.action.brief.as_mut().unwrap().title = "Different task".into();
    assert!(w.apply(&job).error.is_some());
    let mut duplicate = w.create();
    duplicate.request = "different-key".into();
    assert_eq!(w.apply(&duplicate).items[0].id, item.id);
    let mut unneeded = w.create();
    unneeded.request = "no-reason".into();
    unneeded.action.brief.as_mut().unwrap().why.clear();
    assert!(w.apply(&unneeded).error.is_some());
    assert_eq!(Store::open(&w.db).unwrap().1.len(), 1);
}

#[test]
fn different_devices_race_against_revision_bound_review_and_private_draft() {
    let w = Workspace::new();
    let mut job = w.create();
    let b = job.action.brief.as_mut().unwrap();
    b.kind = Kind::Review;
    b.revision = "patch-A".into();
    b.evidence_required = true;
    let item = w.apply(&job).detail.unwrap();
    let paused = w
        .apply(&human("pause", &item, "private notes"))
        .detail
        .unwrap();
    assert_eq!(paused.status, Status::Paused);
    let mut update = w.agent("revise", "update", &paused);
    let mut brief = item.brief.clone();
    brief.revision = "patch-B".into();
    update.action.brief = Some(brief);
    update.action.reply = Some(Reply {
        text: "Revised patch".into(),
        ..Default::default()
    });
    let agent = w.apply(&update).detail.unwrap();
    assert!(
        !serde_json::to_string(&agent)
            .unwrap()
            .contains("private notes")
    );
    let current = w.apply(&human("get", &item, "")).detail.unwrap();
    assert_eq!(current.draft.text, "private notes");
    assert_ne!(current.draft_revision, current.revision);
    let mut answer = human("complete", &paused, "OK");
    answer.action.reply.as_mut().unwrap().choice = "accept".into();
    assert!(w.apply(&answer).error.is_some());
    answer.action.version = current.version;
    assert!(w.apply(&answer).error.is_some());
    answer
        .action
        .reply
        .as_mut()
        .unwrap()
        .files
        .push(omp_core::protocol::Upload {
            name: "report.txt".into(),
            data: Arc::new("YQ==".into()),
        });
    assert_eq!(w.apply(&answer).detail.unwrap().status, Status::Completed);
    let loser = w.apply(&human("decline", &current, "Changed my mind"));
    assert!(loser.error.is_some());
    assert_eq!(loser.detail.unwrap().status, Status::Completed);
    assert_eq!(
        w.apply(&answer)
            .detail
            .unwrap()
            .history
            .last()
            .unwrap()
            .revision,
        2
    );
}

#[test]
fn reply_before_wait_is_delivered_once_and_stop_prevents_recovery() {
    let w = Workspace::new();
    let item = w.apply(&w.create()).detail.unwrap();
    let question = w
        .apply(&human("clarify", &item, "Which phone?"))
        .detail
        .unwrap();
    assert_eq!(question.status, Status::Clarifying);
    let wait = w.agent("register", "wait", &item);
    w.apply(&wait);
    let pending = || Store::open(&w.db).unwrap().1[&item.id].wait.clone();
    let delivery = pending().unwrap().delivery.unwrap();
    let mut ack = w.agent("ack", "ack", &item);
    ack.action.session = "unrelated".into();
    assert!(w.apply(&ack).error.is_some());
    ack.action.session = delivery;
    assert!(w.apply(&ack).error.is_none());
    let mut comment = w.agent("answer", "comment", &question);
    comment.action.reply = Some(Reply {
        text: "A test phone".into(),
        ..Default::default()
    });
    let updated = w.apply(&comment).detail.unwrap();
    assert_eq!(updated.status, Status::Active);
    let mut wait = w.agent("another", "wait", &updated);
    assert!(w.apply(&wait).error.is_some());
    if let Source::Agent { run, .. } = &mut wait.source {
        *run = "other-run".into();
    }
    assert_eq!(w.apply(&wait).detail.unwrap().waiting, ["Build"]);
    wait.action.op = "unwait".into();
    wait.request = "cancel".into();
    assert!(w.apply(&wait).error.is_none());
    assert_eq!(
        w.apply(&human("complete", &updated, "Passed"))
            .detail
            .unwrap()
            .status,
        Status::Completed
    );
    assert!(pending().is_none());
}

#[test]
fn only_the_requester_and_currently_authorized_owner_receive_details() {
    let w = Workspace::new();
    let item = w.apply(&w.create()).detail.unwrap();
    let mut other = w.agent("another-session", "get", &item);
    if let Source::Agent { session, .. } = &mut other.source {
        *session = "b".into();
    }
    assert!(w.apply(&other).detail.is_none());
    let get = human("get", &item, "");
    assert!(
        w.open()
            .apply(&get, &w.manager, || false)
            .unwrap()
            .event
            .detail
            .is_none()
    );
    fs::rename(&w.project, w.dir.path().join("retired")).unwrap();
    fs::create_dir(&w.project).unwrap();
    assert!(w.apply(&get).detail.is_none());
}

#[test]
fn delegation_retry_never_resubmits_and_is_hidden_from_requester() {
    let w = Workspace::new();
    let item = w.apply(&w.create()).detail.unwrap();
    let mut delegate = human("delegate", &item, "private to target");
    let send = |job: &Job| w.open().apply(job, &w.manager, || true).unwrap();
    assert!(send(&delegate).delegate);
    let before = send(&delegate);
    assert!(!before.delegate && before.event.error.is_some());
    let mut settle = human("delegate", &item, "");
    settle.source = Source::Settlement {
        session: "b".into(),
        error: None,
    };
    assert_eq!(send(&settle).event.launched.as_deref(), Some("b"));
    let after = send(&delegate);
    assert!(!after.delegate && after.event.launched.as_deref() == Some("b"));
    delegate.action.session = "changed".into();
    assert!(send(&delegate).event.error.is_some());
    let detail = w.apply(&w.agent("get", "get", &item));
    assert!(
        !serde_json::to_string(&detail)
            .unwrap()
            .contains("private to target")
    );
}

#[test]
fn legacy_terminal_summary_loads_only_the_current_settlement() {
    use omp_core::handoffs::Entry;
    use rusqlite::{Connection, params};

    let w = Workspace::new();
    for exit in [Some(0), Some(15), None] {
        let job = w.terminal();
        let workspace = w.manager.task_identity(&w.project).unwrap();
        let mut record = record::Record::create(&job.source, &job.action, workspace, 1).unwrap();
        record.item.history.push(Entry {
            op: "comment".into(),
            revision: record.item.revision,
            reply: Reply { text: "synthetic private note".into(), ..Default::default() },
            ..Default::default()
        });
        record.claim_terminal(2);
        record.finish_terminal(exit, 3);
        record.item.history.last_mut().unwrap().reply.choice = "private fixture field".into();

        let mut summary = record.summary();
        assert_eq!(summary.item.history.len(), 1);
        let entry = summary.item.history.pop().unwrap();
        assert_eq!(entry.op, if exit.is_some() { "terminal_exit" } else { "terminal_cancelled" });
        assert_eq!(entry.reply, Reply { text: exit.map_or_else(String::new, |code| code.to_string()), ..Default::default() });

        let db = Connection::open(&w.db).unwrap();
        // Initialize the same schema, but store a list row from before terminal
        // settlements were projected into the summary.
        let _ = w.open();
        db.execute(
            "INSERT INTO assignments(id,summary,record) VALUES (?1,?2,?3)",
            params![
                summary.item.id,
                serde_json::to_vec(&summary).unwrap(),
                serde_json::to_vec(&record).unwrap(),
            ],
        ).unwrap();
        let (_, items) = Store::open(&w.db).unwrap();
        assert_eq!(items[&summary.item.id].item.history, vec![entry]);
    }
}

#[test]
fn terminal_task_accepts_only_agent_creation_and_cannot_be_changed_or_completed_by_reply() {
    let w = Workspace::new();
    let mut job = w.terminal();
    let mut forged = w.terminal();
    forged.source = Source::Human;
    forged.action.project = w.project.clone();
    assert!(w.apply(&forged).error.is_some());

    job.action.brief.as_mut().unwrap().kind = Kind::Input;
    assert!(w.apply(&job).error.is_some());
    job.action.brief.as_mut().unwrap().kind = Kind::Work;
    job.action
        .brief
        .as_mut()
        .unwrap()
        .terminal
        .as_mut()
        .unwrap()
        .argv[0] = "true".into();
    assert!(w.apply(&job).error.is_some());

    let item = w.apply(&w.terminal()).detail.unwrap();
    let mut update = w.agent("revise-command", "update", &item);
    update.action.brief = Some(item.brief.clone());
    update
        .action
        .brief
        .as_mut()
        .unwrap()
        .terminal
        .as_mut()
        .unwrap()
        .elevated = true;
    update.action.reply = Some(Reply {
        text: "Changed request".into(),
        ..Default::default()
    });
    assert!(w.apply(&update).error.is_some());
    assert!(
        w.apply(&human("complete", &item, "I ran it"))
            .error
            .is_some()
    );
    assert!(w.apply(&human("terminal_exit", &item, "0")).error.is_some());
    assert!(
        w.open()
            .finish_terminal(&item.id, Some(0))
            .unwrap()
            .is_none()
    );

    let mut decline = human("decline", &item, "");
    decline.action.reply = None;
    let declined = w.apply(&decline).detail.unwrap();
    assert_eq!(declined.status, Status::Declined);
    assert_eq!(declined.history.last().unwrap().op, "decline");
}

struct TerminalHub {
    hub: Rc<RefCell<Hub>>,
    client: PeerId,
    bridge: PeerId,
    _client_rx: mpsc::Receiver<Utf8Bytes>,
    _pairing: watch::Sender<()>,
    bridge_rx: mpsc::Receiver<Utf8Bytes>,
}

impl TerminalHub {
    fn new(w: &Workspace) -> Self {
        Self::with_branch(w, "main")
    }

    fn with_branch(w: &Workspace, branch: &str) -> Self {
        let hub = Hub::new(w.dir.path().join("sessions"), None);
        let (pairing, watch) = watch::channel(());
        let (client_tx, client_rx) = mpsc::channel(MAX_TASK_QUEUE + 8);
        let (client, bridge, bridge_rx) = {
            let mut state = hub.borrow_mut();
            state.manager = Some(Arc::new(w.manager.clone()));
            state.start_handoffs(&w.db).unwrap();
            let client = state.join_socket(Role::Client, client_tx, Some(watch), None);
            let (bridge, bridge_rx) = Self::bridge(&mut state, &w.project, branch);
            (client, bridge, bridge_rx)
        };
        Self {
            hub,
            client,
            bridge,
            _client_rx: client_rx,
            _pairing: pairing,
            bridge_rx,
        }
    }

    fn bridge(
        hub: &mut Hub,
        project: &str,
        branch: &str,
    ) -> (PeerId, mpsc::Receiver<Utf8Bytes>) {
        let (tx, rx) = mpsc::channel(16);
        let peer = hub.join_socket(Role::Bridge, tx, None, None);
        hub.peers.get_mut(&peer).unwrap().state = Some(serde_json::from_value(json!({
            "revision": "live",
            "branch": branch,
            "session": {"id": "a", "title": "Build", "project": project, "live": true, "busy": false, "managed": true},
            "messages": [],
            "commands": []
        })).unwrap());
        hub.owners.insert("a".into(), peer);
        (peer, rx)
    }

    fn reconnect_bridge(&mut self, w: &Workspace, branch: &str) {
        (self.bridge, self.bridge_rx) = Self::bridge(&mut self.hub.borrow_mut(), &w.project, branch);
    }

    fn agent(&self, item: &Assignment, op: &str, session: &str, run: &str) {
        let mut hub = self.hub.borrow_mut();
        let branch = hub.peers[&self.bridge]
            .state
            .as_ref()
            .unwrap()
            .branch
            .clone();
        hub.agent_action(
            self.bridge,
            item.session.clone(),
            branch,
            format!("{run}:{op}"),
            run.into(),
            Action {
                op: op.into(),
                id: item.id.clone(),
                session: session.into(),
                version: item.version,
                ..Default::default()
            },
        );
    }

    async fn frame(&mut self, kind: &str) -> Value {
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let frame: Value =
                    serde_json::from_str(&self.bridge_rx.recv().await.unwrap()).unwrap();
                if frame["type"] == kind {
                    return frame;
                }
            }
        })
        .await
        .unwrap()
    }

    async fn claim(
        &self,
        project: &str,
        item: &Assignment,
        revision: u64,
        command: Invocation,
    ) -> Result<(), &'static str> {
        Hub::claim_terminal_task(
            Rc::downgrade(&self.hub),
            self.client,
            project.to_owned(),
            item.id.clone(),
            revision,
            command,
        )
        .await?
        .hand_off()
        .map(|_| ())
    }
}

async fn terminal_frame(rx: &mut mpsc::Receiver<Utf8Bytes>) -> Output {
    tokio::time::timeout(Duration::from_secs(4), async {
        loop {
            let value: Value = serde_json::from_str(&rx.recv().await.unwrap()).unwrap();
            if value["type"] == "terminal" {
                return serde_json::from_value(value["event"].clone()).unwrap();
            }
        }
    })
    .await
    .unwrap()
}

fn terminal_request(host: &TerminalHub, peer: PeerId, project: &str, action: Shell) {
    host.hub
        .borrow_mut()
        .terminal(peer, "test".into(), project.into(), action);
}

fn terminal_device(
    host: &TerminalHub,
    registry: &RefCell<crate::devices::Devices>,
    token: &str,
) -> (PeerId, mpsc::Receiver<Utf8Bytes>) {
    let (pairing, id, label) = registry.borrow().authenticate(token.as_bytes()).unwrap();
    let (tx, rx) = mpsc::channel(24);
    let mut hub = host.hub.borrow_mut();
    hub.terminal_grants = Some(registry.borrow().terminal_grants());
    let peer = hub.join_socket(Role::Client, tx, Some(pairing), Some((id, label)));
    (peer, rx)
}

fn run_task(item: &Assignment) -> Shell {
    Shell::RunTask {
        id: item.id.clone(),
        cwd: item.project.clone(),
        revision: item.revision,
        command: item.brief.terminal.clone().unwrap(),
    }
}

async fn terminal_prompt(
    host: &TerminalHub,
    peer: PeerId,
    project: &str,
    id: &str,
    mut cursor: u64,
    (prompt, private): (&[u8], bool),
    rx: &mut mpsc::Receiver<Utf8Bytes>,
) -> u64 {
    let mut output = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            terminal_request(host, peer, project, Shell::Read { id: id.into(), cursor });
            let Output::Output { cursor: next, data, exit, password, .. } = terminal_frame(rx).await
            else {
                panic!("terminal no longer attached");
            };
            assert_eq!(exit, None, "task exited before its prompt");
            cursor = next;
            STANDARD.decode_vec(data, &mut output).unwrap();
            if output.windows(prompt.len()).any(|part| part == prompt) && password == private {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("PTY prompt and mode");
    cursor
}

#[cfg(unix)]
#[tokio::test]
async fn terminal_task_requires_shell_access_and_keeps_the_pty_private() {
    use crate::devices::{pair_for_test, registry_for_test, set_terminal_for_test};
    tokio::task::LocalSet::new()
        .run_until(async {
            let w = Workspace::new();
            let mut job = w.terminal();
            let command = Invocation {
                argv: vec![
                    "/bin/sh".into(),
                    "-c".into(),
                    concat!(
                        "test -t 0 && test -t 1 && test -t 2 && test -n \"$TERM\" && ",
                        "test \"$PWD\" = \"$1\" && test \"$(pwd -P)\" = \"$1\" && ",
                        "test \"$2\" = 'literal *; $(ignored)' && test \"$#\" = 3 && ",
                        "test -z \"$3\" || exit 83; ",
                        "printf 'Input: '; IFS= read -r line; ",
                        // The confirmed argv is part of the assignment. Keep the
                        // actual input sentinel out of it to detect a PTY leak.
                        "test \"$line\" = 'private 'input || exit 84; ",
                        "printf 'result-%s' \"$line\"; exit 17"
                    ).into(),
                    "fixture-name".into(),
                    w.project.clone(),
                    "literal *; $(ignored)".into(),
                    String::new(),
                ],
                elevated: false,
            };
            job.action.brief.as_mut().unwrap().terminal = Some(command);
            let item = w.apply(&job).detail.unwrap();
            let mut host = TerminalHub::new(&w);
            host.agent(&item, "wait", "", "waiting-run");
            assert!(host.frame("owner_result").await["event"]["error"].is_null());
            let registry = registry_for_test(w.dir.path().join("devices"));
            let (device, token) = pair_for_test(&registry, "Desktop");
            let (peer, mut rx) = terminal_device(&host, &registry, &token);
            let send = |action| terminal_request(&host, peer, &w.project, action);
            send(run_task(&item));
            assert!(matches!(terminal_frame(&mut rx).await, Output::Error { .. }));
            set_terminal_for_test(&registry, &device, true);
            send(run_task(&item));
            let Output::Attached { tab, cursor, .. } = terminal_frame(&mut rx).await else {
                panic!("missing task terminal")
            };
            send(run_task(&item));
            assert!(matches!(terminal_frame(&mut rx).await, Output::Error { .. }));
            send(Shell::Offer { id: tab.id.clone() });
            assert!(matches!(terminal_frame(&mut rx).await, Output::Error { .. }));
            terminal_prompt(&host, peer, &w.project, &tab.id, cursor, (b"Input: ", false), &mut rx).await;
            send(Shell::Write {
                id: tab.id.clone(),
                data: STANDARD.encode("private input"),
                paste: true,
            });
            assert_eq!(terminal_frame(&mut rx).await, Output::Done);
            send(Shell::Write {
                id: tab.id,
                data: STANDARD.encode(b"\r"),
                paste: false,
            });
            assert_eq!(terminal_frame(&mut rx).await, Output::Done);
            let result = host.frame("owner_ready").await;
            assert!(!result.to_string().contains("private input"));
            let item: Assignment =
                serde_json::from_value(result["event"]["detail"].clone()).unwrap();
            assert_eq!(item.status, Status::Completed);
            let entry = item.history.last().unwrap();
            assert_eq!(entry.op, "terminal_exit");
            assert_eq!(
                entry.reply,
                Reply {
                    text: "17".into(),
                    ..Default::default()
                }
            );
        })
        .await;
}

#[cfg(unix)]
#[tokio::test]
async fn terminal_task_administrator_authentication_and_exit_survive_reconnect() {
    use crate::devices::{pair_for_test, registry_for_test, set_terminal_for_test};
    use std::os::unix::fs::PermissionsExt as _;

    tokio::task::LocalSet::new()
        .run_until(async {
            let w = Workspace::new();
            let administrator = w.dir.path().join("administrator-fixture");
            let program = w.dir.path().join("command-fixture");
            for (path, body) in [
                (&administrator, concat!(
                    "#!/bin/sh\n",
                    "test \"$1\" = -k && test \"$2\" = -- && test \"$#\" = 5 || exit 80\n",
                    "test -t 0 && test -t 1 && test -t 2 && test \"$TERM\" = xterm-256color || exit 81\n",
                    "stty -echo </dev/tty || exit 82\n",
                    "printf 'Fixture authentication: ' >/dev/tty\n",
                    "IFS= read -r supplied </dev/tty\n",
                    "stty echo </dev/tty\n",
                    "test \"$supplied\" = 'fixture private input' || exit 83\n",
                    "shift 2\n",
                    "exec \"$@\"\n",
                )),
                (&program, concat!(
                    "#!/bin/sh\n",
                    "test \"$#\" = 2 && test \"$1\" = 'literal *; $(ignored)' && ",
                    "test \"$PWD\" = \"$2\" && test \"$(pwd -P)\" = \"$2\" || exit 84\n",
                    "printf 'fixture complete\\n'\n",
                )),
            ] {
                fs::write(path, body).unwrap();
                fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
            }
            let mut job = w.terminal();
            job.action.brief.as_mut().unwrap().terminal = Some(Invocation {
                argv: vec![
                    program.to_str().unwrap().into(),
                    "literal *; $(ignored)".into(),
                    w.project.clone(),
                ],
                elevated: true,
            });
            let item = w.apply(&job).detail.unwrap();
            let mut host = TerminalHub::new(&w);
            host.hub.borrow_mut().terminal_test_administrator(administrator.to_str().unwrap().into());
            let registry = registry_for_test(w.dir.path().join("devices"));
            let (device, token) = pair_for_test(&registry, "Approving phone");
            set_terminal_for_test(&registry, &device, true);
            let (peer, mut rx) = terminal_device(&host, &registry, &token);
            host.agent(&item, "wait", "", "waiting-run");
            assert!(host.frame("owner_result").await["event"]["error"].is_null());
            assert!(!host.hub.borrow().task_list(None).items[0].waiting.is_empty());

            host.hub.borrow_mut().leave(host.bridge);
            assert!(host.hub.borrow().task_list(None).items[0].waiting.is_empty());
            host.reconnect_bridge(&w, "resumed:0:0");
            terminal_request(&host, peer, &w.project, run_task(&item));
            assert!(matches!(terminal_frame(&mut rx).await, Output::Error { .. }));

            host.agent(&item, "hello", "main", "waiting-run");
            assert!(host.frame("owner_result").await["event"]["error"].is_null());
            assert!(!host.hub.borrow().task_list(None).items[0].waiting.is_empty());
            terminal_request(&host, peer, &w.project, run_task(&item));
            let Output::Attached { tab, cursor, .. } = terminal_frame(&mut rx).await else {
                panic!("administrator request did not attach");
            };
            terminal_prompt(
                &host, peer, &w.project, &tab.id, cursor, (b"Fixture authentication: ", true), &mut rx,
            ).await;

            host.hub.borrow_mut().leave(peer);
            drop(rx);
            host.hub.borrow_mut().leave(host.bridge);
            let (other_device, observer_token) = pair_for_test(&registry, "Observer");
            set_terminal_for_test(&registry, &other_device, true);
            let (other, mut other_rx) = terminal_device(&host, &registry, &observer_token);
            terminal_request(&host, other, &w.project, Shell::List);
            assert_eq!(terminal_frame(&mut other_rx).await, Output::List { tabs: vec![] });
            terminal_request(&host, other, &w.project, Shell::Attach {
                id: tab.id.clone(), cancel_offer: false,
            });
            assert!(matches!(terminal_frame(&mut other_rx).await, Output::Error { .. }));

            let (peer, mut rx) = terminal_device(&host, &registry, &token);
            terminal_request(&host, peer, &w.project, Shell::Attach {
                id: tab.id.clone(), cancel_offer: false,
            });
            let Output::Attached { mut cursor, .. } = terminal_frame(&mut rx).await else {
                panic!("same device could not reattach to its task");
            };
            terminal_request(&host, peer, &w.project, Shell::Write {
                id: tab.id.clone(),
                data: STANDARD.encode("fixture private input\r"),
                paste: false,
            });
            assert_eq!(terminal_frame(&mut rx).await, Output::Done);
            let mut output = Vec::new();
            tokio::time::timeout(Duration::from_secs(3), async {
                loop {
                    terminal_request(&host, peer, &w.project, Shell::Read { id: tab.id.clone(), cursor });
                    let Output::Output { cursor: next, data, exit, .. } = terminal_frame(&mut rx).await else {
                        panic!("missing task output");
                    };
                    cursor = next;
                    STANDARD.decode_vec(data, &mut output).unwrap();
                    if let Some(exit) = exit {
                        assert_eq!(exit, Exit::Code(0));
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }).await.unwrap();
            let output = String::from_utf8(output).unwrap();
            assert!(output.contains("fixture complete"));
            assert!(!output.contains("fixture private input"));

            host.reconnect_bridge(&w, "next-incarnation:0:0");
            host.agent(&item, "hello", "main", "waiting-run");
            let ready = host.frame("owner_ready").await;
            assert_eq!(ready["run"], "waiting-run");
            assert!(!ready.to_string().contains("fixture private input"));
            assert!(!ready.to_string().contains("fixture complete"));
            let completed: Assignment = serde_json::from_value(ready["event"]["detail"].clone()).unwrap();
            assert_eq!(completed.status, Status::Completed);
            assert_eq!(completed.terminal_result_entry().unwrap().reply.text, "0");
            let _ = host.frame("owner_result").await;
            terminal_request(&host, peer, &w.project, run_task(&item));
            assert!(matches!(terminal_frame(&mut rx).await, Output::Error { .. }));
        })
        .await;
}

#[cfg(unix)]
#[tokio::test]
async fn terminal_task_close_and_interrupt_report_cancellation_not_an_exit_code() {
    use crate::devices::{pair_for_test, registry_for_test, set_terminal_for_test};

    tokio::task::LocalSet::new()
        .run_until(async {
            for close in [false, true] {
                let w = Workspace::new();
                let mut job = w.terminal();
                job.action.brief.as_mut().unwrap().terminal = Some(Invocation {
                    argv: vec![
                        "/bin/sh".into(), "-c".into(),
                        "trap - INT; printf 'Input: '; IFS= read -r ignored; exit 59".into(),
                    ],
                    elevated: false,
                });
                let item = w.apply(&job).detail.unwrap();
                let mut host = TerminalHub::new(&w);
                let registry = registry_for_test(w.dir.path().join("devices"));
                let (device, token) = pair_for_test(&registry, "Desktop");
                set_terminal_for_test(&registry, &device, true);
                let (peer, mut rx) = terminal_device(&host, &registry, &token);
                host.agent(&item, "wait", "", "waiting-run");
                assert!(host.frame("owner_result").await["event"]["error"].is_null());
                terminal_request(&host, peer, &w.project, run_task(&item));
                let Output::Attached { tab, cursor, .. } = terminal_frame(&mut rx).await else {
                    panic!("missing task terminal");
                };
                terminal_prompt(&host, peer, &w.project, &tab.id, cursor, (b"Input: ", false), &mut rx).await;
                let action = if close {
                    Shell::Close { id: tab.id }
                } else {
                    Shell::Write { id: tab.id, data: STANDARD.encode(b"\x03"), paste: false }
                };
                terminal_request(&host, peer, &w.project, action);
                assert_eq!(terminal_frame(&mut rx).await, Output::Done);
                let ready = host.frame("owner_ready").await;
                let cancelled: Assignment = serde_json::from_value(ready["event"]["detail"].clone()).unwrap();
                assert_eq!(cancelled.status, Status::Withdrawn);
                let entry = cancelled.terminal_result_entry().unwrap();
                assert_eq!(entry.op, "terminal_cancelled");
                assert_eq!(entry.reply, Reply::default());
                terminal_request(&host, peer, &w.project, run_task(&item));
                assert!(matches!(terminal_frame(&mut rx).await, Output::Error { .. }));
            }
        })
        .await;
}

#[tokio::test]
async fn competing_terminal_approvals_deliver_only_the_host_exit_to_the_waiter() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let w = Workspace::new();
            let item = w.apply(&w.terminal()).detail.unwrap();
            let command = item.brief.terminal.clone().unwrap();
            let mut host = TerminalHub::new(&w);
            assert!(
                host.claim(&w.project, &item, item.revision, command.clone())
                    .await
                    .is_err()
            );
            host.agent(&item, "wait", "", "waiting-run");
            assert!(host.frame("owner_result").await["event"]["error"].is_null());

            let mut different = command.clone();
            different.argv.push("changed".into());
            assert!(
                host.claim(&w.project, &item, item.revision, different)
                    .await
                    .is_err()
            );
            assert!(
                host.claim(&w.project, &item, item.revision + 1, command.clone())
                    .await
                    .is_err()
            );
            assert!(
                host.claim(
                    &format!("{}/.", w.project),
                    &item,
                    item.revision,
                    command.clone()
                )
                .await
                .is_err()
            );
            let (first, second) = tokio::join!(
                host.claim(&w.project, &item, item.revision, command.clone()),
                host.claim(&w.project, &item, item.revision, command.clone()),
            );
            assert!(first.is_ok() ^ second.is_ok());

            // A different job can win a CLI wait race while the terminal is running.
            host.agent(&item, "unwait", "", "waiting-run");
            assert!(host.frame("owner_result").await["event"]["error"].is_null());
            host.agent(&item, "wait", "", "new-run");
            assert!(host.frame("owner_result").await["event"]["error"].is_null());
            assert!(
                host.claim(&w.project, &item, item.revision, command.clone())
                    .await
                    .is_err()
            );

            host.hub
                .borrow_mut()
                .finish_terminal_task(item.id.clone(), Some(17));
            host.hub
                .borrow_mut()
                .finish_terminal_task(item.id.clone(), None);
            let ready = host.frame("owner_ready").await;
            assert_eq!(ready["run"], "new-run");
            let finished: Assignment =
                serde_json::from_value(ready["event"]["detail"].clone()).unwrap();
            let entry = finished.history.last().unwrap();
            assert_eq!(entry.op, "terminal_exit");
            assert_eq!(
                entry.reply,
                Reply {
                    text: "17".into(),
                    ..Default::default()
                }
            );
            host.agent(
                &finished,
                "ack",
                ready["request"].as_str().unwrap(),
                "new-run",
            );
            assert!(host.frame("owner_result").await["event"]["error"].is_null());
            assert!(
                host.claim(&w.project, &item, item.revision, command)
                    .await
                    .is_err()
            );
        })
        .await;
}

#[tokio::test]
async fn restart_cancels_an_unsettled_terminal_claim_without_reopening_approval() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let w = Workspace::new();
            let item = w.apply(&w.terminal()).detail.unwrap();
            let command = item.brief.terminal.clone().unwrap();
            let mut host = TerminalHub::new(&w);
            host.agent(&item, "wait", "", "waiting-run");
            assert!(host.frame("owner_result").await["event"]["error"].is_null());
            host.claim(&w.project, &item, item.revision, command.clone())
                .await
                .unwrap();
            drop(host);

            let mut host = TerminalHub::with_branch(&w, "new-incarnation:0:0");
            host.agent(&item, "hello", "fork-incarnation:0:0", "waiting-run");
            assert!(host.frame("owner_result").await["event"]["error"].is_string());

            host.agent(&item, "hello", "main", "waiting-run");
            let ready = host.frame("owner_ready").await;
            let cancelled: Assignment =
                serde_json::from_value(ready["event"]["detail"].clone()).unwrap();
            assert_eq!(cancelled.status, Status::Withdrawn);
            let entry = cancelled.history.last().unwrap();
            assert_eq!(entry.op, "terminal_cancelled");
            assert_eq!(entry.reply, Reply::default());
            assert_eq!(ready["run"], "waiting-run");
            let _ = host.frame("owner_result").await;
            host.agent(
                &item,
                "ack",
                ready["request"].as_str().unwrap(),
                "waiting-run",
            );
            let result = host.frame("owner_result").await;
            assert!(result["event"]["error"].is_null());
            assert_eq!(
                result["event"]["detail"]["delivery"],
                "Delivered to the agent"
            );
            assert!(
                host.claim(&w.project, &item, item.revision, command)
                    .await
                    .is_err()
            );
            host.agent(&item, "hello", "main", "waiting-run");
            let result = host.frame("owner_result").await;
            assert!(result["event"]["error"].is_string());
            assert!(host.bridge_rx.try_recv().is_err());
        })
        .await;
}

#[tokio::test]
async fn stopping_a_terminal_wait_while_the_queue_is_full_prevents_later_approval() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let w = Workspace::new();
            let item = w.apply(&w.terminal()).detail.unwrap();
            let mut host = TerminalHub::new(&w);
            host.agent(&item, "wait", "", "waiting-run");
            assert!(host.frame("owner_result").await["event"]["error"].is_null());

            // This read takes the store off the socket thread. Fill the normal
            // queue before yielding so the stop arrives under real admission pressure.
            host.agent(&item, "get", "", "waiting-run");
            {
                let mut hub = host.hub.borrow_mut();
                for index in 0..MAX_TASK_QUEUE {
                    hub.owner_action(
                        host.client,
                        format!("fill-{index}"),
                        Action {
                            op: "list".into(),
                            ..Default::default()
                        },
                    );
                }
            }
            host.agent(&item, "unwait", "", "waiting-run");

            tokio::time::timeout(Duration::from_secs(2), async {
                let last = format!("fill-{}", MAX_TASK_QUEUE - 1);
                loop {
                    let frame: Value =
                        serde_json::from_str(&host._client_rx.recv().await.unwrap()).unwrap();
                    if frame["request"] == last {
                        break;
                    }
                }
            })
            .await
            .unwrap();
            assert!(
                host.claim(
                    &w.project,
                    &item,
                    item.revision,
                    item.brief.terminal.clone().unwrap()
                )
                .await
                .is_err()
            );

            // Cancellation must be durable, not just an in-memory launch denial.
            let _ = host.frame("owner_result").await; // get
            let stopped = host.frame("owner_result").await;
            assert!(stopped["event"]["error"].is_null());
            host.agent(&item, "wait", "", "different-run");
            assert!(host.frame("owner_result").await["event"]["error"].is_null());
        })
        .await;
}

#[tokio::test]
async fn terminal_task_wait_revokes_a_granted_but_unused_launch() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let w = Workspace::new();
            let item = w.apply(&w.terminal()).detail.unwrap();
            let mut host = TerminalHub::new(&w);
            host.agent(&item, "wait", "", "waiting-run");
            assert!(host.frame("owner_result").await["event"]["error"].is_null());
            let permit = Hub::claim_terminal_task(
                Rc::downgrade(&host.hub),
                host.client,
                w.project.clone(),
                item.id.clone(),
                item.revision,
                item.brief.terminal.clone().unwrap(),
            )
            .await
            .unwrap()
            .hand_off()
            .unwrap();
            host.agent(&item, "unwait", "", "waiting-run");
            assert!(!permit.begin());
            assert!(host.frame("owner_result").await["event"]["error"].is_null());
        })
        .await;
}

#[tokio::test]
async fn releasing_the_wait_during_a_durable_claim_prevents_handoff() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let w = Workspace::new();
            let item = w.apply(&w.terminal()).detail.unwrap();
            let mut host = TerminalHub::new(&w);
            host.agent(&item, "wait", "", "waiting-run");
            assert!(host.frame("owner_result").await["event"]["error"].is_null());

            let commit = host
                .hub
                .borrow_mut()
                .queue_terminal_claim(
                    host.client,
                    Claim {
                        id: item.id.clone(),
                        project: w.project.clone(),
                        revision: item.revision,
                        command: item.brief.terminal.clone().unwrap(),
                    },
                )
                .unwrap();
            host.agent(&item, "unwait", "", "waiting-run");
            assert!(commit.await.unwrap().unwrap().hand_off().is_err());
            assert!(host.frame("owner_result").await["event"]["error"].is_null());

            host.agent(&item, "wait", "", "new-run");
            let ready = host.frame("owner_ready").await;
            assert_eq!(ready["run"], "new-run");
            assert_eq!(ready["event"]["detail"]["status"], "withdrawn");
        })
        .await;
}
