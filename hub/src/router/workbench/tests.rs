use super::*;
use crate::router::Role;
use omp_core::{
    drafts::{Content, File},
    protocol::Client,
    workbench::{Group, Layout},
};
use serde_json::json;
use std::{cell::RefCell, fs, rc::Rc, time::Duration};
use tokio::{sync::watch, task::LocalSet, time::timeout};

struct Fixture {
    dir: tempfile::TempDir,
    hub: Rc<RefCell<Hub>>,
    workspace: PathBuf,
    unregistered: PathBuf,
    _paired: watch::Sender<Arc<HashSet<String>>>,
}

struct Socket {
    peer: PeerId,
    revoke: watch::Sender<()>,
    rx: mpsc::Receiver<Utf8Bytes>,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let profile = dir.path().canonicalize().unwrap();
        let root = profile.join("sessions");
        let workspace = profile.join("work");
        let registered = workspace.join("registered");
        let unregistered = workspace.join("unregistered");
        let journals = root.join("bucket");
        fs::create_dir_all(&journals).unwrap();
        fs::create_dir_all(root.join(".companion-owners")).unwrap();
        fs::create_dir_all(&registered).unwrap();
        fs::create_dir(&unregistered).unwrap();
        for (id, cwd) in [("registered", &registered), ("unregistered", &unregistered)] {
            let header = json!({"type":"session", "id":id, "cwd":cwd});
            fs::write(journals.join(format!("{id}.jsonl")), format!("{header}\n")).unwrap();
        }
        let manager = Manager::for_test(
            &root,
            std::env::current_exe().unwrap(),
            profile.clone(),
            workspace.clone(),
        )
        .unwrap();
        let (updated, _) = manager
            .prepare_folder(workspace.to_str().unwrap(), "registered", || true)
            .unwrap();
        let hub = Hub::new(root, None);
        hub.borrow_mut().manager = Some(Arc::new(updated.unwrap()));
        let (paired, ids) = watch::channel(Arc::new(["a", "b", "c"].map(String::from).into()));
        hub.borrow_mut()
            .start_workbenches(&profile.join("workbenches.sqlite3"), ids);
        Self {
            dir,
            hub,
            workspace,
            unregistered,
            _paired: paired,
        }
    }

    fn socket(&self, role: Role, paired: bool, device: Option<&str>) -> Socket {
        let (tx, rx) = mpsc::channel(32);
        let (revoke, watch) = watch::channel(());
        let device = device.map(|id| (id.into(), format!("Device {id}")));
        let peer = self
            .hub
            .borrow_mut()
            .join_socket(role, tx, paired.then_some(watch), device);
        Socket { peer, revoke, rx }
    }

    fn device(&self, id: &str) -> Socket {
        self.socket(Role::Client, true, Some(id))
    }

    fn send(&self, socket: &Socket, request: &str, at: Option<&Snapshot>, action: Action) {
        let (selected, revision) =
            at.map_or((String::new(), 0), |at| (at.selected.clone(), at.revision));
        self.hub
            .borrow_mut()
            .workbench(socket.peer, request.into(), selected, revision, action);
    }

    fn draft(
        &self,
        socket: &Socket,
        request: &str,
        selected: &str,
        session: &str,
        action: DraftAction,
    ) {
        let message = serde_json::to_string(&Client::Draft {
            request: request.into(),
            selected: selected.into(),
            session: session.into(),
            action,
        })
        .unwrap();
        assert!(self.hub.borrow_mut().receive(socket.peer, &message));
    }

    async fn read(&self, socket: &mut Socket) -> Snapshot {
        self.send(socket, "read", None, Action::Read);
        socket.snapshot("read").await
    }
}

impl Socket {
    async fn message(&mut self, accept: impl Fn(&serde_json::Value) -> bool) -> serde_json::Value {
        timeout(Duration::from_secs(3), async {
            loop {
                let frame = self.rx.recv().await.unwrap();
                let value = serde_json::from_str(&frame).unwrap();
                if accept(&value) {
                    return value;
                }
            }
        })
        .await
        .expect("expected hub frame")
    }

    async fn reply(&mut self, request: &str) -> (Option<Snapshot>, Option<String>) {
        let message = self.message(|message| message["type"] == "workbench").await;
        assert_eq!(message["request"], request);
        let snapshot = serde_json::from_value(message["snapshot"].clone()).unwrap();
        let error = message["error"].as_str().map(str::to_owned);
        (snapshot, error)
    }

    async fn snapshot(&mut self, request: &str) -> Snapshot {
        let (snapshot, error) = self.reply(request).await;
        assert_eq!(error, None);
        snapshot.unwrap()
    }

    async fn draft(&mut self, request: &str, selected: &str, session: &str) -> DraftEvent {
        let message = self.message(|message| message["type"] == "draft").await;
        assert_eq!(message["request"], request);
        assert_eq!(message["selected"], selected);
        assert_eq!(message["session"], session);
        serde_json::from_value(message["event"].clone()).unwrap()
    }

    fn no_draft(&mut self) {
        while let Ok(frame) = self.rx.try_recv() {
            let value: serde_json::Value = serde_json::from_str(&frame).unwrap();
            assert_ne!(value["type"], "draft", "{value}");
        }
    }

    fn no_workbench(&mut self) {
        while let Ok(frame) = self.rx.try_recv() {
            let value: serde_json::Value = serde_json::from_str(&frame).unwrap();
            assert_ne!(value["type"], "workbench", "{value}");
        }
    }
}

fn edit(changes: Vec<Change>) -> Action {
    Action::Edit {
        batch: uuid::Uuid::new_v4().to_string(),
        changes,
    }
}

fn open(id: &str) -> Change {
    Change::Open { id: id.into() }
}

fn rename(name: &str) -> Action {
    Action::Rename { name: name.into() }
}

#[tokio::test(flavor = "current_thread")]
async fn only_a_paired_client_with_a_device_on_a_managed_hub_can_read() {
    LocalSet::new()
        .run_until(async {
            let f = Fixture::new();
            let mut a = f.device("a");
            assert_eq!(f.read(&mut a).await.device, "a");
            for (role, paired, id) in [
                (Role::Client, false, Some("a")),
                (Role::Client, true, None),
                (Role::Alerts, true, Some("a")),
                (Role::Bridge, true, Some("a")),
            ] {
                let mut denied = f.socket(role, paired, id);
                f.send(&denied, "denied", None, Action::Read);
                assert_eq!(denied.reply("denied").await, (None, Some(DENIED.into())));
            }
            f.hub.borrow_mut().manager = None;
            f.send(&a, "unmanaged", None, Action::Read);
            assert_eq!(a.reply("unmanaged").await, (None, Some(DENIED.into())));
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn revoked_and_disconnected_sockets_cannot_commit_waiting_changes() {
    LocalSet::new()
        .run_until(async {
            let f = Fixture::new();
            let mut current = f.device("a");
            let before = f.read(&mut current).await;
            let mut revoked = f.device("a");
            let mut gone = f.device("a");
            f.send(&revoked, "in-flight", Some(&before), rename("Revoked"));
            f.send(&gone, "queued", Some(&before), rename("Gone"));
            revoked.revoke.send_replace(());
            f.hub.borrow_mut().leave(gone.peer);
            assert_eq!(f.read(&mut current).await, before);
            revoked.no_workbench();
            gone.no_workbench();
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn revocation_retires_membership_and_live_invitations_even_across_restart() {
    LocalSet::new()
        .run_until(async {
            use crate::devices::{pair_for_test, registry_for_test, revoke_for_test};
            for restart in [false, true] {
                let f = Fixture::new();
                let registry = registry_for_test(f.dir.path().join("paired"));
                let (a, _) = pair_for_test(&registry, "Desktop");
                let (b, _) = pair_for_test(&registry, "Phone");
                let (c, _) = pair_for_test(&registry, "Laptop");
                f.hub.borrow_mut().workbench.paired = Some(registry.borrow().paired_ids());
                let mut desktop = f.device(&a);
                let mut phone = f.device(&b);
                let mut laptop = f.device(&c);
                let home = f.read(&mut desktop).await;
                let other = f.read(&mut phone).await;
                let third = f.read(&mut laptop).await;
                f.send(&desktop, "invite", Some(&home), Action::IssueCode);
                let id = desktop.snapshot("invite").await.code.unwrap();
                f.send(
                    &phone,
                    "link",
                    Some(&other),
                    Action::Link { id, merge: false },
                );
                let linked = phone.snapshot("link").await;
                let shared = desktop.snapshot("").await;
                f.send(&phone, "invite", Some(&linked), Action::IssueCode);
                let code = phone.snapshot("invite").await.code.unwrap();
                f.hub.borrow_mut().leave(phone.peer);
                if restart {
                    while f.hub.borrow().workbench.busy {
                        tokio::task::yield_now().await;
                    }
                    f.hub.borrow_mut().workbench.store = None;
                }
                revoke_for_test(&registry, b).await;
                f.send(
                    &desktop,
                    "leave",
                    Some(&shared),
                    Action::Unlink { device: a.clone() },
                );
                assert!(desktop.reply("leave").await.1.is_some());
                let retained = f.read(&mut desktop).await;
                assert_eq!(retained.selected, shared.selected);
                assert_eq!(retained.entries[0].devices.len(), 1);
                f.send(
                    &laptop,
                    "reuse",
                    Some(&third),
                    Action::Link {
                        id: code,
                        merge: false,
                    },
                );
                assert!(laptop.reply("reuse").await.1.is_some());
            }
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn link_code_is_private_and_only_affected_subscribers_get_updates() {
    LocalSet::new()
        .run_until(async {
            let f = Fixture::new();
            let mut owner = f.device("a");
            let mut owner_other_socket = f.device("a");
            let mut member = f.device("b");
            let mut unrelated = f.device("c");
            let mut not_subscribed = f.device("a");
            let owner_home = f.read(&mut owner).await;
            f.read(&mut owner_other_socket).await;
            let member_home = f.read(&mut member).await;
            let unrelated_home = f.read(&mut unrelated).await;

            f.send(
                &unrelated,
                "cannot-switch",
                Some(&unrelated_home),
                Action::Switch {
                    id: owner_home.selected.clone(),
                },
            );
            let (snapshot, error) = unrelated.reply("cannot-switch").await;
            assert_eq!(snapshot, None);
            assert!(error.is_some());

            f.send(&owner, "code", Some(&owner_home), Action::IssueCode);
            let code = owner.snapshot("code").await.code.unwrap();
            f.send(
                &member,
                "join",
                Some(&member_home),
                Action::Link {
                    id: code,
                    merge: false,
                },
            );
            let joined = member.snapshot("join").await;
            assert_eq!(joined.selected, owner_home.selected);
            assert_eq!(joined.code, None);
            let owner_shared = owner.snapshot("").await;
            assert_eq!(owner_other_socket.snapshot("").await, owner_shared);
            assert_eq!(owner_shared.code, None);

            f.send(&owner, "next-code", Some(&owner_shared), Action::IssueCode);
            assert!(owner.snapshot("next-code").await.code.is_some());
            f.send(
                &owner,
                "edit",
                Some(&owner_shared),
                edit(vec![open("registered")]),
            );
            let edited = owner.snapshot("edit").await;
            assert_eq!(owner_other_socket.snapshot("").await, edited);
            let pushed = member.snapshot("").await;
            assert_eq!(pushed.layout.tabs, ["registered"]);
            assert_eq!(pushed.code, None);

            f.send(
                &owner,
                "unlink",
                Some(&edited),
                Action::Unlink { device: "b".into() },
            );
            owner.snapshot("unlink").await;
            let removed = member.snapshot("").await;
            assert_eq!(removed.selected, member_home.selected);
            assert_eq!(removed.layout, Layout::default());
            assert!(
                removed
                    .entries
                    .iter()
                    .all(|entry| entry.id != edited.selected)
            );
            assert_eq!(f.read(&mut unrelated).await, unrelated_home);
            not_subscribed.no_workbench();
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn delete_updates_only_affected_devices_and_leaves_saved_sessions_alone() {
    LocalSet::new()
        .run_until(async {
            let f = Fixture::new();
            let mut owner = f.device("a");
            let mut member = f.device("b");
            let mut unrelated = f.device("c");
            owner.message(|message| message["type"] == "list").await;
            let journal = f.dir.path().join("sessions/bucket/registered.jsonl");
            let saved = fs::read(&journal).unwrap();
            let home = f.read(&mut owner).await;
            let member_home = f.read(&mut member).await;
            let unrelated_home = f.read(&mut unrelated).await;

            f.send(&owner, "code", Some(&home), Action::IssueCode);
            let code = owner.snapshot("code").await.code.unwrap();
            f.send(
                &member,
                "join",
                Some(&member_home),
                Action::Link {
                    id: code,
                    merge: false,
                },
            );
            let shared = member.snapshot("join").await;
            let home = owner.snapshot("").await;
            f.send(
                &owner,
                "create",
                Some(&home),
                Action::Create {
                    name: "Temporary".into(),
                    duplicate: false,
                },
            );
            let private = owner.snapshot("create").await;
            f.send(
                &owner,
                "open",
                Some(&private),
                edit(vec![open("registered")]),
            );
            let private = owner.snapshot("open").await;
            let mut owner_other_socket = f.device("a");
            assert_eq!(f.read(&mut owner_other_socket).await, private);

            f.send(&unrelated, "forged", Some(&private), Action::Delete);
            assert_eq!(
                unrelated.reply("forged").await,
                (Some(unrelated_home.clone()), Some(STALE.into())),
            );
            f.send(&owner, "delete", Some(&private), Action::Delete);
            let restored = owner.snapshot("delete").await;
            assert_eq!(restored.selected, home.selected);
            assert_eq!(restored.entries, home.entries);
            assert_eq!(restored.layout, home.layout);
            assert_eq!(owner_other_socket.snapshot("").await, restored);
            let member_update = member.snapshot("").await;
            assert_eq!(member_update.selected, shared.selected);
            assert_eq!(member_update.entries, shared.entries);
            assert_eq!(member_update.layout, shared.layout);
            assert_eq!(member_update.revision, restored.revision);
            assert!(member_update.revision > shared.revision);
            assert_eq!(f.read(&mut unrelated).await, unrelated_home);
            assert!(
                f.hub
                    .borrow()
                    .saved
                    .iter()
                    .any(|session| session.id == "registered")
            );
            assert_eq!(fs::read(journal).unwrap(), saved);
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn stale_edit_gets_current_snapshot_without_applying_changes() {
    LocalSet::new()
        .run_until(async {
            let f = Fixture::new();
            let mut a = f.device("a");
            let at = f.read(&mut a).await;
            f.send(&a, "first", Some(&at), edit(vec![open("registered")]));
            f.send(&a, "stale", Some(&at), edit(vec![open("unregistered")]));
            let current = a.snapshot("first").await;
            let (snapshot, error) = a.reply("stale").await;
            assert_eq!(snapshot, Some(current.clone()));
            assert_eq!(error.as_deref(), Some(STALE));
            assert_eq!(current.layout.tabs, ["registered"]);
            assert_eq!(f.read(&mut a).await, current);
        })
        .await;
}

const DRAFT_TAB: &str = "registered";

fn save_draft(id: &str, replaces: Vec<String>, text: &str, files: Vec<File>) -> DraftAction {
    DraftAction::Save {
        id: id.into(),
        replaces,
        content: Content {
            text: text.into(),
            files,
        },
    }
}

#[tokio::test(flavor = "current_thread")]
async fn sent_version_retires_after_client_loss_even_when_only_a_receipt_survives() {
    use crate::router::{state_frame, tests::state};
    use omp_core::{drafts::Delivery, protocol::ReceiptStatus};
    use uuid::Uuid;

    LocalSet::new().run_until(async {
        for lose_owner in [false, true] {
            let f = Fixture::new();
            let mut client = f.device("a");
            let home = f.read(&mut client).await;
            f.send(&client, "open", Some(&home), edit(vec![open(DRAFT_TAB)]));
            let home = client.snapshot("open").await;
            f.send(&client, "enable", Some(&home), Action::Drafts { enabled: true });
            let bench = client.snapshot("enable").await.selected;
            let version = Uuid::new_v4().to_string();
            f.draft(&client, "save", &bench, DRAFT_TAB, save_draft(&version, vec![], "once", vec![]));
            assert!(matches!(client.draft("save", &bench, DRAFT_TAB).await, DraftEvent::State { .. }));
            let mut owner = f.socket(Role::Bridge, false, None);
            let mut session = state();
            session.session.id = DRAFT_TAB.into();
            session.session.project = f.workspace.join(DRAFT_TAB).to_str().unwrap().into();
            let journal = Uuid::new_v4();
            session.receipts = Some(journal.to_string());
            assert!(f.hub.borrow_mut().receive(owner.peer, &state_frame(&session)));
            f.hub.borrow_mut().open(client.peer, DRAFT_TAB.into(), false);
            let input = Uuid::new_v4().to_string();
            let command = format!("{journal}:{input}");
            let send = Client::SendDraft {
                delivery: Delivery { selected: bench.clone(), versions: vec![version] },
                action: Box::new(Client::Submit {
                    id: DRAFT_TAB.into(), revision: session.revision.clone(), request: input,
                    text: "once".into(), images: vec![], files: vec![],
                }),
            };
            assert!(f.hub.borrow_mut().receive(client.peer, &serde_json::to_string(&send).unwrap()));
            let routed = owner.message(|v| v["type"] == "submit").await;
            assert_eq!(routed["command"], command);
            f.hub.borrow_mut().leave(client.peer);
            if lose_owner {
                f.hub.borrow_mut().leave(owner.peer);
                owner = f.socket(Role::Bridge, false, None);
                assert!(f.hub.borrow_mut().receive(owner.peer, &state_frame(&session)));
            } else {
                assert!(f.hub.borrow_mut().receive(owner.peer, &encode(&Server::Result {
                    id: DRAFT_TAB.into(), request: routed["request"].as_str().unwrap().into(), error: None,
                })));
            }
            let mut reopened = f.device("a");
            f.read(&mut reopened).await;
            f.draft(&reopened, "restore", &bench, DRAFT_TAB, DraftAction::Read);
            if lose_owner {
                assert_eq!(reopened.draft("restore", &bench, DRAFT_TAB).await,
                    DraftEvent::Deliveries { commands: vec![command.clone()] });
                assert!(matches!(reopened.draft("restore", &bench, DRAFT_TAB).await,
                    DraftEvent::State { versions } if versions.len() == 1));
                f.hub.borrow_mut().open(reopened.peer, DRAFT_TAB.into(), false);
                let query = Client::Receipt { id: DRAFT_TAB.into(), request: "check".into(), command: command.clone() };
                assert!(f.hub.borrow_mut().receive(reopened.peer, &serde_json::to_string(&query).unwrap()));
                let checked = owner.message(|v| v["type"] == "receipt").await;
                assert_eq!(checked["command"], command);
                assert!(f.hub.borrow_mut().receive(owner.peer, &encode(&Server::Receipt {
                    id: DRAFT_TAB.into(), request: checked["request"].as_str().unwrap().into(),
                    command, status: ReceiptStatus::Settled,
                })));
            }
            assert_eq!(reopened.draft(if lose_owner { "" } else { "restore" }, &bench, DRAFT_TAB).await,
                DraftEvent::State { versions: vec![] });
        }
    }).await;
}

#[tokio::test(flavor = "current_thread")]
async fn draft_preference_is_revision_checked_and_not_copied_to_a_duplicate_bench() {
    LocalSet::new()
        .run_until(async {
            let f = Fixture::new();
            let mut a = f.device("a");
            let home = f.read(&mut a).await;
            assert!(home.drafts_supported);
            assert!(!home.drafts);
            f.send(&a, "enable", Some(&home), Action::Drafts { enabled: true });
            f.send(&a, "stale", Some(&home), Action::Drafts { enabled: false });
            let enabled = a.snapshot("enable").await;
            assert!(enabled.drafts);
            assert!(enabled.revision > home.revision);
            assert_eq!(
                a.reply("stale").await,
                (Some(enabled.clone()), Some(STALE.into()))
            );
            f.send(
                &a,
                "already-on",
                Some(&enabled),
                Action::Drafts { enabled: true },
            );
            assert_eq!(a.snapshot("already-on").await, enabled);

            f.send(
                &a,
                "duplicate",
                Some(&enabled),
                Action::Create {
                    name: "Copy".into(),
                    duplicate: true,
                },
            );
            let copy = a.snapshot("duplicate").await;
            assert!(!copy.drafts);
            f.send(
                &a,
                "return",
                Some(&copy),
                Action::Switch { id: home.selected },
            );
            assert!(a.snapshot("return").await.drafts);
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn draft_frames_round_trip_and_push_only_to_opted_in_primary_sockets_on_the_bench() {
    LocalSet::new()
        .run_until(async {
            let f = Fixture::new();
            let mut a = f.device("a");
            let mut b = f.device("b");
            let mut c = f.device("c");
            let mut auxiliary = f.device("a");
            let mut local = f.socket(Role::Client, false, Some("a"));
            let ahome = f.read(&mut a).await;
            let bhome = f.read(&mut b).await;
            let chome = f.read(&mut c).await;

            // An opted-in primary with the same tab ID on a different bench cannot see this draft.
            f.send(&c, "open", Some(&chome), edit(vec![open(DRAFT_TAB)]));
            let chome = c.snapshot("open").await;
            f.send(&c, "enable", Some(&chome), Action::Drafts { enabled: true });
            c.snapshot("enable").await;

            f.send(&a, "open", Some(&ahome), edit(vec![open(DRAFT_TAB)]));
            let ahome = a.snapshot("open").await;
            f.send(&a, "invite", Some(&ahome), Action::IssueCode);
            let id = a.snapshot("invite").await.code.unwrap();
            f.send(&b, "link", Some(&bhome), Action::Link { id, merge: false });
            let linked = b.snapshot("link").await;
            let shared = a.snapshot("").await;
            let bench = &shared.selected;
            f.send(
                &a,
                "enable",
                Some(&shared),
                Action::Drafts { enabled: true },
            );
            assert!(a.snapshot("enable").await.drafts);
            let b_disabled = b.snapshot("").await;
            assert_eq!(&linked.selected, bench);
            assert!(!b_disabled.drafts);

            for client in [&mut auxiliary, &mut local] {
                f.draft(client, "denied", bench, DRAFT_TAB, DraftAction::Read);
                assert_eq!(
                    client.draft("denied", bench, DRAFT_TAB).await,
                    DraftEvent::Error {
                        message: DENIED.into()
                    }
                );
            }
            f.draft(&b, "disabled", bench, DRAFT_TAB, DraftAction::Read);
            assert!(matches!(
                b.draft("disabled", bench, DRAFT_TAB).await,
                DraftEvent::Error { .. }
            ));
            f.draft(&c, "another-bench", bench, DRAFT_TAB, DraftAction::Read);
            assert!(matches!(
                c.draft("another-bench", bench, DRAFT_TAB).await,
                DraftEvent::Error { .. }
            ));

            let first = uuid::Uuid::new_v4().to_string();
            f.draft(
                &a,
                "first",
                bench,
                DRAFT_TAB,
                save_draft(&first, vec![], "First", vec![]),
            );
            let first_state = a.draft("first", bench, DRAFT_TAB).await;
            f.read(&mut a).await;
            b.no_draft();
            c.no_draft();
            auxiliary.no_draft();
            local.no_draft();

            f.send(
                &b,
                "enable",
                Some(&b_disabled),
                Action::Drafts { enabled: true },
            );
            assert!(b.snapshot("enable").await.drafts);
            assert!(a.snapshot("").await.drafts);
            f.draft(&b, "current", bench, DRAFT_TAB, DraftAction::Read);
            assert_eq!(b.draft("current", bench, DRAFT_TAB).await, first_state);

            let file = File {
                id: "letter".into(),
                name: "letter.txt".into(),
                size: 3,
                image: false,
            };
            f.draft(
                &a,
                "begin",
                bench,
                DRAFT_TAB,
                DraftAction::Begin { file: file.clone() },
            );
            assert_eq!(
                a.draft("begin", bench, DRAFT_TAB).await,
                DraftEvent::Offset {
                    id: file.id.clone(),
                    offset: 0
                }
            );
            f.draft(
                &a,
                "chunk",
                bench,
                DRAFT_TAB,
                DraftAction::Chunk {
                    id: file.id.clone(),
                    offset: 0,
                    data: "YWJj".into(),
                },
            );
            assert_eq!(
                a.draft("chunk", bench, DRAFT_TAB).await,
                DraftEvent::Offset {
                    id: file.id.clone(),
                    offset: 3
                }
            );
            f.draft(
                &b,
                "private",
                bench,
                DRAFT_TAB,
                DraftAction::Fetch {
                    id: file.id.clone(),
                    offset: 0,
                },
            );
            assert!(matches!(
                b.draft("private", bench, DRAFT_TAB).await,
                DraftEvent::Error { .. }
            ));

            let second = uuid::Uuid::new_v4().to_string();
            let publish = save_draft(&second, vec![first], "With attachment", vec![file.clone()]);
            f.draft(&a, "publish", bench, DRAFT_TAB, publish.clone());
            let published = a.draft("publish", bench, DRAFT_TAB).await;
            let DraftEvent::State { versions } = &published else {
                panic!("expected published state")
            };
            assert_eq!(versions.len(), 1);
            assert_eq!(versions[0].id, second);
            assert_eq!(versions[0].author, "Device a");
            assert_eq!(versions[0].content.text, "With attachment");
            assert_eq!(versions[0].content.files, [file.clone()]);
            assert_eq!(b.draft("", bench, DRAFT_TAB).await, published);

            f.draft(
                &b,
                "fetch",
                bench,
                DRAFT_TAB,
                DraftAction::Fetch {
                    id: file.id.clone(),
                    offset: 1,
                },
            );
            assert_eq!(
                b.draft("fetch", bench, DRAFT_TAB).await,
                DraftEvent::Chunk {
                    id: file.id,
                    offset: 1,
                    data: "YmM=".into()
                }
            );
            f.draft(&a, "retry", bench, DRAFT_TAB, publish);
            assert_eq!(a.draft("retry", bench, DRAFT_TAB).await, published);
            f.read(&mut a).await;
            b.no_draft();
            c.no_draft();
            auxiliary.no_draft();
            local.no_draft();

            f.hub.borrow_mut().leave(b.peer);
            let mut reconnect = f.device("b");
            f.draft(
                &a,
                "clear",
                bench,
                DRAFT_TAB,
                DraftAction::Clear {
                    versions: vec![second],
                },
            );
            assert_eq!(
                a.draft("clear", bench, DRAFT_TAB).await,
                DraftEvent::State { versions: vec![] }
            );
            f.read(&mut a).await;
            reconnect.no_draft();
            f.draft(
                &reconnect,
                "not-subscribed",
                bench,
                DRAFT_TAB,
                DraftAction::Read,
            );
            assert_eq!(
                reconnect.draft("not-subscribed", bench, DRAFT_TAB).await,
                DraftEvent::Error {
                    message: DENIED.into()
                }
            );
            assert!(f.read(&mut reconnect).await.drafts);
            f.draft(&reconnect, "empty", bench, DRAFT_TAB, DraftAction::Read);
            let empty = DraftEvent::State { versions: vec![] };
            assert_eq!(reconnect.draft("empty", bench, DRAFT_TAB).await, empty);

            let third = uuid::Uuid::new_v4().to_string();
            f.draft(
                &a,
                "third",
                bench,
                DRAFT_TAB,
                save_draft(&third, vec![], "Then clear", vec![]),
            );
            f.draft(
                &reconnect,
                "clear-third",
                bench,
                DRAFT_TAB,
                DraftAction::Clear {
                    versions: vec![third],
                },
            );
            let third = a.draft("third", bench, DRAFT_TAB).await;
            assert_ne!(third, empty);
            assert_eq!(reconnect.draft("", bench, DRAFT_TAB).await, third);
            assert_eq!(
                reconnect.draft("clear-third", bench, DRAFT_TAB).await,
                empty
            );
            assert_eq!(a.draft("", bench, DRAFT_TAB).await, empty);

            let linked = f.read(&mut reconnect).await;
            f.send(
                &reconnect,
                "switch-away",
                Some(&linked),
                Action::Switch { id: bhome.selected },
            );
            let away = reconnect.snapshot("switch-away").await;
            f.send(
                &reconnect,
                "open-away",
                Some(&away),
                edit(vec![open(DRAFT_TAB)]),
            );
            let away = reconnect.snapshot("open-away").await;
            f.send(
                &reconnect,
                "enable-away",
                Some(&away),
                Action::Drafts { enabled: true },
            );
            reconnect.snapshot("enable-away").await;
            let fourth = uuid::Uuid::new_v4().to_string();
            f.draft(
                &a,
                "fourth",
                bench,
                DRAFT_TAB,
                save_draft(&fourth, vec![], "Selected only", vec![]),
            );
            assert_ne!(a.draft("fourth", bench, DRAFT_TAB).await, empty);
            f.read(&mut a).await;
            reconnect.no_draft();

            f.hub.borrow_mut().manager = None;
            f.draft(&a, "unmanaged", bench, DRAFT_TAB, DraftAction::Read);
            assert_eq!(
                a.draft("unmanaged", bench, DRAFT_TAB).await,
                DraftEvent::Error {
                    message: DENIED.into()
                }
            );
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn drafts_queued_after_a_tab_close_or_from_a_revoked_socket_cannot_commit() {
    LocalSet::new()
        .run_until(async {
            let f = Fixture::new();
            let mut a = f.device("a");
            let mut second = f.device("a");
            let home = f.read(&mut a).await;
            f.send(&a, "open", Some(&home), edit(vec![open(DRAFT_TAB)]));
            let home = a.snapshot("open").await;
            f.send(&a, "enable", Some(&home), Action::Drafts { enabled: true });
            let enabled = a.snapshot("enable").await;
            f.read(&mut second).await;
            let bench = &enabled.selected;
            let id = uuid::Uuid::new_v4().to_string();
            f.send(
                &a,
                "close",
                Some(&enabled),
                edit(vec![Change::Close {
                    id: DRAFT_TAB.into(),
                }]),
            );
            f.draft(
                &second,
                "too-late",
                bench,
                DRAFT_TAB,
                save_draft(&id, vec![], "Do not save", vec![]),
            );
            let closed = a.snapshot("close").await;
            assert!(matches!(
                second.draft("too-late", bench, DRAFT_TAB).await,
                DraftEvent::Error { .. }
            ));

            f.send(&a, "reopen", Some(&closed), edit(vec![open(DRAFT_TAB)]));
            a.snapshot("reopen").await;
            f.draft(
                &second,
                "revoked",
                bench,
                DRAFT_TAB,
                save_draft(&id, vec![], "Still private", vec![]),
            );
            second.revoke.send_replace(());
            f.draft(&a, "current", bench, DRAFT_TAB, DraftAction::Read);
            assert_eq!(
                a.draft("current", bench, DRAFT_TAB).await,
                DraftEvent::State { versions: vec![] }
            );
            second.no_draft();
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn idle_hub_expires_draft_content_and_notifies_the_subscribed_socket() {
    LocalSet::new()
        .run_until(async {
            let f = Fixture::new();
            let mut a = f.device("a");
            let home = f.read(&mut a).await;
            f.send(&a, "open", Some(&home), edit(vec![open(DRAFT_TAB)]));
            let home = a.snapshot("open").await;
            f.send(&a, "enable", Some(&home), Action::Drafts { enabled: true });
            let enabled = a.snapshot("enable").await;
            let bench = &enabled.selected;
            let id = uuid::Uuid::new_v4().to_string();
            f.draft(
                &a,
                "save",
                bench,
                DRAFT_TAB,
                save_draft(&id, vec![], "Expires", vec![]),
            );
            assert!(matches!(a.draft("save", bench, DRAFT_TAB).await,
            DraftEvent::State { versions } if versions.len() == 1));

            let db = rusqlite::Connection::open(f.dir.path().join("workbenches.sqlite3")).unwrap();
            db.execute("UPDATE draft_heads SET saved=0", []).unwrap();
            tokio::time::pause();
            tokio::time::advance(DRAFT_CLEANUP_INTERVAL).await;
            assert_eq!(
                a.draft("", bench, DRAFT_TAB).await,
                DraftEvent::State { versions: vec![] }
            );
            assert_eq!(
                db.query_row("SELECT count(*) FROM draft_heads", [], |row| row
                    .get::<_, i64>(0))
                    .unwrap(),
                0
            );
        })
        .await;
}

fn group(id: &str, project: &Path, tabs: &[&str]) -> Change {
    Change::Group {
        group: Group {
            id: id.into(),
            project: project.to_str().unwrap().into(),
            name: id.into(),
            tabs: tabs.iter().map(|id| (*id).into()).collect(),
        },
    }
}

#[tokio::test(flavor = "current_thread")]
async fn groups_follow_the_catalog_and_registered_folder_mapping() {
    LocalSet::new()
        .run_until(async {
            let f = Fixture::new();
            let mut a = f.device("a");
            a.message(|message| message["type"] == "list").await;
            let at = f.read(&mut a).await;
            let valid = edit(vec![
                open("registered"),
                group("under-root", &f.workspace, &["registered"]),
                group("visible-but-not-approved", &f.unregistered, &[]),
            ]);
            f.send(&a, "valid", Some(&at), valid);
            let current = a.snapshot("valid").await;
            assert_eq!(current.layout.groups.len(), 2);
            assert_eq!(current.layout.groups[0].tabs, ["registered"]);
            assert!(
                f.hub
                    .borrow()
                    .manager
                    .as_ref()
                    .unwrap()
                    .approved_project(f.unregistered.to_str().unwrap())
                    .is_none()
            );
            for invalid in [
                edit(vec![
                    open("unregistered"),
                    group("prefix-only", &f.workspace, &["unregistered"]),
                ]),
                edit(vec![group("not-open", &f.unregistered, &["unregistered"])]),
                edit(vec![
                    open("unknown"),
                    group("not-in-catalog", &f.workspace, &["unknown"]),
                ]),
            ] {
                f.send(&a, "invalid", Some(&current), invalid);
                let (snapshot, error) = a.reply("invalid").await;
                assert_eq!(snapshot, None);
                assert!(error.is_some());
            }
            assert_eq!(f.read(&mut a).await, current);
        })
        .await;
}
