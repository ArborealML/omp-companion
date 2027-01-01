use std::{cell::RefCell, fs, os::unix::fs::PermissionsExt as _, rc::Rc};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use omp_core::protocol::Client;
use stencil_term::{Capture, CaptureFormat, Config, Screen};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Utf8Bytes;

use super::*;
use crate::{
    devices::{Devices, pair_for_test, registry_for_test, set_terminal_for_test},
    router::Role,
};

mod automatic_attach;

fn event(rx: &mut mpsc::Receiver<Utf8Bytes>, expected_request: &str) -> Event {
    loop {
        let frame = rx.try_recv().expect("terminal request did not reply");
        if let Server::Terminal { request, event, .. } = serde_json::from_str(&frame).unwrap() {
            assert_eq!(request, expected_request);
            return event;
        }
    }
}

#[tokio::test]
async fn shell_permission_needs_pairing_and_is_limited_to_approved_roots() {
    tokio::task::LocalSet::new()
        .run_until(check_permissions())
        .await;
}

async fn check_permissions() {
    let temp = tempfile::tempdir().unwrap();
    let sessions = temp.path().join("sessions");
    fs::create_dir_all(sessions.join(".companion-owners")).unwrap();
    let workspace = temp.path().join("workspace");
    let nested = workspace.join("nested");
    fs::create_dir_all(&nested).unwrap();
    let manager = Manager::for_test(
        &sessions,
        std::env::current_exe().unwrap(),
        temp.path().to_owned(),
        workspace.clone(),
    )
    .unwrap();
    let hub = Hub::new(sessions, None);
    let mut hub = hub.borrow_mut();
    hub.manager = Some(Arc::new(manager));
    let registry = registry_for_test(temp.path().join("devices"));
    let (device, _) = pair_for_test(&registry, "Owner");
    set_terminal_for_test(&registry, &device, true);
    hub.terminal_grants = Some(registry.borrow().terminal_grants());
    let (revoke, paired) = watch::channel(());
    let mut join = |device: Option<(&str, watch::Receiver<()>)>| {
        let (tx, rx) = mpsc::channel(8);
        let (pairing, identity) = device.map_or((None, None), |(id, watch)| {
            (Some(watch), Some((id.to_owned(), id.to_owned())))
        });
        let peer = hub.join_socket(Role::Client, tx, pairing, identity);
        (peer, rx)
    };
    let (owner, mut owner_rx) = join(Some((&device, paired.clone())));
    let (other, mut other_rx) = join(Some(("other", paired)));
    let (unpaired, mut unpaired_rx) = join(None);
    let workspace = workspace.to_str().unwrap();
    let expect_denied = |rx: &mut mpsc::Receiver<Utf8Bytes>, request| {
        assert!(matches!(event(rx, request), Event::Error { .. }));
    };

    hub.terminal(owner, "allowed".into(), workspace.into(), Action::List);
    assert_eq!(
        event(&mut owner_rx, "allowed"),
        Event::List { tabs: vec![] }
    );
    hub.terminal(other, "wrong-device".into(), workspace.into(), Action::List);
    expect_denied(&mut other_rx, "wrong-device");
    hub.terminal(unpaired, "unpaired".into(), workspace.into(), Action::List);
    expect_denied(&mut unpaired_rx, "unpaired");
    hub.terminal(
        owner,
        "nested".into(),
        nested.to_str().unwrap().into(),
        Action::List,
    );
    expect_denied(&mut owner_rx, "nested");
    hub.terminal(owner, "legacy".into(), "".into(), Action::List);
    expect_denied(&mut owner_rx, "legacy");
    hub.terminal(
        owner,
        "traversal".into(),
        workspace.into(),
        Action::Start {
            path: "../".into(),
            kind: Kind::Personal,
            cols: 80,
            rows: 24,
        },
    );
    assert!(matches!(
        event(&mut owner_rx, "traversal"),
        Event::Error { .. }
    ));
    assert!(owner_rx.try_recv().is_err());

    set_terminal_for_test(&registry, &device, false);
    hub.refresh_terminals();
    hub.terminal(
        owner,
        "grant-removed".into(),
        workspace.into(),
        Action::List,
    );
    expect_denied(&mut owner_rx, "grant-removed");
    set_terminal_for_test(&registry, &device, true);
    revoke.send_replace(());
    hub.terminal(
        owner,
        "pairing-removed".into(),
        workspace.into(),
        Action::List,
    );
    expect_denied(&mut owner_rx, "pairing-removed");
}

struct OpenShell {
    hub: Rc<RefCell<Hub>>,
    registry: Rc<RefCell<Devices>>,
    _temp: tempfile::TempDir,
    owner: PeerId,
    device: String,
    token: String,
    project: String,
    other_project: String,
    id: String,
    cursor: u64,
    rx: mpsc::Receiver<Utf8Bytes>,
}

impl OpenShell {
    async fn start() -> Self {
        Self::start_kind(Kind::Personal).await
    }

    async fn start_kind(kind: Kind) -> Self {
        let temp = tempfile::Builder::new()
            .prefix("omp-terminal-")
            .tempdir()
            .unwrap();
        let root = temp.path().canonicalize().unwrap();
        let sessions = root.join("sessions");
        fs::create_dir_all(sessions.join(".companion-owners")).unwrap();
        let workspace = root.join("workspace");
        let other_workspace = root.join("other");
        fs::create_dir(&workspace).unwrap();
        fs::create_dir(&other_workspace).unwrap();
        let profile = root.join("profile");
        let companion = profile.join("companion");
        fs::create_dir_all(&companion).unwrap();
        for dir in [&profile, &companion] {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let workspace_list = companion.join("workspaces.json");
        fs::write(
            &workspace_list,
            serde_json::to_vec(&[&workspace, &other_workspace]).unwrap(),
        )
        .unwrap();
        fs::set_permissions(workspace_list, fs::Permissions::from_mode(0o600)).unwrap();
        let manager =
            Manager::for_test_registry(&sessions, std::env::current_exe().unwrap(), profile)
                .unwrap();
        let project = workspace.to_str().unwrap().to_owned();
        let other_project = other_workspace.to_str().unwrap().to_owned();
        let registry = registry_for_test(temp.path().join("devices"));
        let (device, token) = pair_for_test(&registry, "Owner");
        set_terminal_for_test(&registry, &device, true);
        let (pairing, id, label) = registry.borrow().authenticate(token.as_bytes()).unwrap();
        let hub = Hub::new(sessions, None);
        let (tx, mut rx) = mpsc::channel(32);
        let owner = {
            let mut hub = hub.borrow_mut();
            hub.manager = Some(Arc::new(manager));
            // Let the request and worker see only the latest grant snapshot.
            hub.terminal_grants = Some(registry.borrow().terminal_grants());
            let owner = hub.join_socket(Role::Client, tx, Some(pairing), Some((id, label)));
            hub.terminal(
                owner,
                "start".into(),
                project.clone(),
                Action::Start {
                    path: String::new(),
                    kind,
                    cols: 80,
                    rows: 24,
                },
            );
            owner
        };
        let Event::Attached { tab, cursor, .. } = terminal_reply(&mut rx, "start").await else {
            panic!("shell did not start");
        };
        Self {
            hub,
            registry,
            _temp: temp,
            owner,
            device,
            token,
            project,
            other_project,
            id: tab.id,
            cursor,
            rx,
        }
    }

    fn request(&self, request: &str, action: Action) {
        self.request_from(self.owner, request, action);
    }

    fn request_from(&self, peer: PeerId, request: &str, action: Action) {
        let frame = serde_json::to_string(&Client::Terminal {
            request: request.into(),
            project: self.project.clone(),
            action,
        })
        .unwrap();
        assert!(self.hub.borrow_mut().receive(peer, &frame));
    }

    fn connect(&self, token: &str) -> (PeerId, mpsc::Receiver<Utf8Bytes>) {
        let (pairing, id, label) = self
            .registry
            .borrow()
            .authenticate(token.as_bytes())
            .unwrap();
        let (tx, rx) = mpsc::channel(32);
        let peer =
            self.hub
                .borrow_mut()
                .join_socket(Role::Client, tx, Some(pairing), Some((id, label)));
        (peer, rx)
    }

    fn deny_then_allow(&self, device: &str) {
        set_terminal_for_test(&self.registry, device, false);
        set_terminal_for_test(&self.registry, device, true);
    }
}

async fn terminal_reply(rx: &mut mpsc::Receiver<Utf8Bytes>, expected_request: &str) -> Event {
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let frame = rx.recv().await.expect("terminal peer disconnected");
            if let Server::Terminal { request, event, .. } = serde_json::from_str(&frame).unwrap() {
                assert_eq!(request, expected_request);
                return event;
            }
        }
    })
    .await
    .expect("terminal request did not reply")
}

#[tokio::test]
async fn coalesced_shell_denial_discards_old_tab_and_pending_reply() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let mut shell = OpenShell::start().await;
            let (other, _) = pair_for_test(&shell.registry, "Other device");
            set_terminal_for_test(&shell.registry, &other, true);
            shell.deny_then_allow(&other);
            set_terminal_for_test(&shell.registry, &shell.device, true);
            shell.request("unaffected", Action::List);
            let Event::List { tabs } = event(&mut shell.rx, "unaffected") else {
                panic!("listing shells failed");
            };
            assert!(tabs.iter().any(|tab| tab.id == shell.id && tab.controlled));

            shell.request(
                "pending",
                Action::Read {
                    id: shell.id.clone(),
                    cursor: shell.cursor,
                },
            );
            shell.deny_then_allow(&shell.device);
            shell.request("list", Action::List);
            assert_eq!(event(&mut shell.rx, "list"), Event::List { tabs: vec![] });
            assert!(matches!(
                terminal_reply(&mut shell.rx, "pending").await,
                Event::Error { .. }
            ));
        })
        .await;
}

#[tokio::test]
async fn worker_rejects_old_grant_before_router_refresh() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let shell = OpenShell::start().await;
            shell.deny_then_allow(&shell.device);
            let reply = {
                let hub = shell.hub.borrow();
                let tab = &hub.terminals.tabs[&shell.id];
                let lease = Arc::downgrade(&tab.controller.as_ref().unwrap().lease);
                tab.worker.submit(
                    "old-grant".into(),
                    shell.project.clone(),
                    Command::Read(shell.cursor),
                    lease,
                )
            };
            let result = match reply {
                Ok(reply) => tokio::time::timeout(Duration::from_secs(3), reply.receive())
                    .await
                    .expect("worker did not reject the request"),
                Err(error) => Err(error),
            };
            assert!(matches!(result, Err(DENIED | STOPPED)));
        })
        .await;
}

fn offered(rx: &mut mpsc::Receiver<Utf8Bytes>, id: &str) -> String {
    let Event::Offered {
        id: offered_id,
        code,
    } = event(rx, "offer")
    else {
        panic!("terminal was not offered");
    };
    assert_eq!(id, offered_id);
    code
}

fn write(id: &str, command: &str) -> Action {
    Action::Write {
        id: id.into(),
        data: STANDARD.encode(command),
        paste: false,
    }
}

async fn wait_for_output(
    hub: &RefCell<Hub>,
    peer: PeerId,
    project: &str,
    id: &str,
    mut cursor: u64,
    rx: &mut mpsc::Receiver<Utf8Bytes>,
    text: &str,
) {
    tokio::time::timeout(Duration::from_secs(3), async {
        let mut output = Vec::new();
        loop {
            hub.borrow_mut().terminal(
                peer,
                "read".into(),
                project.into(),
                Action::Read {
                    id: id.into(),
                    cursor,
                },
            );
            let Event::Output {
                cursor: next, data, ..
            } = terminal_reply(rx, "read").await
            else {
                panic!("terminal did not return output");
            };
            output.extend(STANDARD.decode(data).unwrap());
            if String::from_utf8_lossy(&output).contains(text) {
                return;
            }
            cursor = next;
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("shell did not print the expected output");
}

#[tokio::test]
async fn service_terminal_transfers_between_devices_and_keeps_running() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let mut shell = OpenShell::start_kind(Kind::Service).await;
            let (device, token) = pair_for_test(&shell.registry, "Recipient");
            set_terminal_for_test(&shell.registry, &device, true);
            let (recipient, mut rx) = shell.connect(&token);

            shell.request(
                "run",
                write(&shell.id, "printf 'transfer-before-%s\\n' 'offer'\n"),
            );
            assert_eq!(terminal_reply(&mut shell.rx, "run").await, Event::Done);
            wait_for_output(
                &shell.hub,
                shell.owner,
                &shell.project,
                &shell.id,
                shell.cursor,
                &mut shell.rx,
                "transfer-before-offer",
            )
            .await;
            shell.request(
                "pending",
                Action::Read {
                    id: shell.id.clone(),
                    cursor: shell.cursor,
                },
            );

            let old_lease = shell.hub.borrow().terminals.tabs[&shell.id]
                .controller
                .as_ref()
                .unwrap()
                .lease
                .clone();
            shell.request(
                "offer",
                Action::Offer {
                    id: shell.id.clone(),
                },
            );
            let code = offered(&mut shell.rx, &shell.id);
            assert_eq!(
                terminal_reply(&mut shell.rx, "pending").await,
                failure(NOT_ATTACHED)
            );

            // A delayed worker job with a reference to the old lease still cannot type.
            let stale = shell.hub.borrow().terminals.tabs[&shell.id]
                .worker
                .submit(
                    "old-write".into(),
                    shell.project.clone(),
                    Command::Write {
                        data: STANDARD.encode("exit 9\n"),
                        paste: false,
                    },
                    Arc::downgrade(&old_lease),
                )
                .unwrap();
            let result = tokio::time::timeout(Duration::from_secs(3), stale.receive())
                .await
                .unwrap();
            assert!(matches!(result, Err(NOT_ATTACHED)));

            shell.request("old-write", write(&shell.id, "exit 8\n"));
            assert_eq!(event(&mut shell.rx, "old-write"), failure(NOT_ATTACHED));
            shell.request("list-offered", Action::List);
            let Event::List { tabs } = event(&mut shell.rx, "list-offered") else {
                panic!("could not list terminals");
            };
            assert!(matches!(tabs.as_slice(), [tab] if tab.id == shell.id && !tab.controlled));
            let (owner_window, mut owner_window_rx) = shell.connect(&shell.token);
            shell.request_from(
                owner_window,
                "same-device",
                Action::Claim { code: code.clone() },
            );
            assert_eq!(
                event(&mut owner_window_rx, "same-device"),
                failure(INVALID_CODE)
            );
            shell.request_from(recipient, "hidden", Action::List);
            assert_eq!(event(&mut rx, "hidden"), Event::List { tabs: vec![] });

            let (second, mut second_rx) = shell.connect(&token);
            shell.request_from(
                recipient,
                "claim",
                Action::Claim {
                    code: code.replace('-', "").to_ascii_lowercase(),
                },
            );
            shell.request_from(
                second,
                "competing-claim",
                Action::Claim { code: code.clone() },
            );
            assert_eq!(
                event(&mut second_rx, "competing-claim"),
                failure(INVALID_CODE)
            );
            let Event::Attached {
                tab,
                screen,
                history,
                cursor,
            } = terminal_reply(&mut rx, "claim").await
            else {
                panic!("recipient could not claim the terminal");
            };
            assert_eq!(tab.id, shell.id);
            assert_eq!(tab.kind, Kind::Service);
            assert!(tab.controlled);
            let mut screen =
                Screen::restore(&STANDARD.decode(screen).unwrap(), Config::default()).unwrap();
            if !history.is_empty() {
                screen
                    .restore_history(&STANDARD.decode(history).unwrap())
                    .unwrap();
            }
            let capture = Capture {
                scrollback: true,
                surfaces: false,
            };
            assert!(
                screen
                    .capture(CaptureFormat::Text, capture)
                    .contains("transfer-before-offer")
            );

            shell.request_from(recipient, "replay", Action::Claim { code: code.clone() });
            assert_eq!(event(&mut rx, "replay"), failure(INVALID_CODE));
            shell.request(
                "not-owner",
                Action::Attach {
                    id: shell.id.clone(),
                    cancel_offer: true,
                },
            );
            assert_eq!(event(&mut shell.rx, "not-owner"), failure(TAB_NOT_FOUND));

            shell.request_from(
                second,
                "owned",
                Action::Attach {
                    id: shell.id.clone(),
                    cancel_offer: true,
                },
            );
            assert_eq!(event(&mut second_rx, "owned"), failure(IN_USE));
            shell.request_from(
                recipient,
                "run",
                write(&shell.id, "printf 'transfer-after-%s\\n' 'claim'\n"),
            );
            assert_eq!(terminal_reply(&mut rx, "run").await, Event::Done);
            wait_for_output(
                &shell.hub,
                recipient,
                &shell.project,
                &shell.id,
                cursor,
                &mut rx,
                "transfer-after-claim",
            )
            .await;

            shell.hub.borrow_mut().leave(recipient);
            shell.request_from(
                second,
                "reconnect",
                Action::Attach {
                    id: shell.id.clone(),
                    cancel_offer: false,
                },
            );
            assert!(matches!(
                terminal_reply(&mut second_rx, "reconnect").await,
                Event::Attached { tab, .. } if tab.id == shell.id
            ));
            shell.request_from(
                second,
                "offer",
                Action::Offer {
                    id: shell.id.clone(),
                },
            );
            let code = offered(&mut second_rx, &shell.id);
            shell.request("take-back", Action::Claim { code });
            assert!(matches!(
                terminal_reply(&mut shell.rx, "take-back").await,
                Event::Attached { tab, .. } if tab.id == shell.id
            ));
            shell.request_from(second, "old-owner", write(&shell.id, "exit 7\n"));
            assert_eq!(event(&mut second_rx, "old-owner"), failure(TAB_NOT_FOUND));
        })
        .await;
}

#[tokio::test]
async fn terminal_transfer_codes_require_grant_and_workspace_and_can_be_canceled_or_expire() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let mut shell = OpenShell::start().await;
            let (device, token) = pair_for_test(&shell.registry, "Recipient");
            let (recipient, mut rx) = shell.connect(&token);
            shell.request(
                "offer",
                Action::Offer {
                    id: shell.id.clone(),
                },
            );
            let code = offered(&mut shell.rx, &shell.id);

            shell.request_from(
                recipient,
                "not-granted",
                Action::Claim { code: code.clone() },
            );
            assert_eq!(event(&mut rx, "not-granted"), failure(DENIED));
            set_terminal_for_test(&shell.registry, &device, true);
            shell.hub.borrow_mut().terminal(
                recipient,
                "wrong-workspace".into(),
                shell.other_project.clone(),
                Action::Claim { code: code.clone() },
            );
            assert_eq!(event(&mut rx, "wrong-workspace"), failure(INVALID_CODE));

            shell.request(
                "cancel",
                Action::Attach {
                    id: shell.id.clone(),
                    cancel_offer: true,
                },
            );
            assert!(matches!(
                terminal_reply(&mut shell.rx, "cancel").await,
                Event::Attached { .. }
            ));
            shell.request_from(recipient, "canceled", Action::Claim { code });
            assert_eq!(event(&mut rx, "canceled"), failure(INVALID_CODE));

            tokio::time::pause();
            shell.request(
                "offer",
                Action::Offer {
                    id: shell.id.clone(),
                },
            );
            let code = offered(&mut shell.rx, &shell.id);
            tokio::time::advance(OFFER_LIFETIME).await;
            shell.request_from(recipient, "expired", Action::Claim { code });
            assert_eq!(event(&mut rx, "expired"), failure(INVALID_CODE));
            tokio::time::resume();
            shell.request(
                "reattach",
                Action::Attach {
                    id: shell.id.clone(),
                    cancel_offer: false,
                },
            );
            assert!(matches!(
                terminal_reply(&mut shell.rx, "reattach").await,
                Event::Attached { .. }
            ));

            shell.request(
                "offer",
                Action::Offer {
                    id: shell.id.clone(),
                },
            );
            let code = offered(&mut shell.rx, &shell.id);
            shell.hub.borrow_mut().leave(shell.owner);
            shell.request_from(recipient, "take", Action::Claim { code });
            assert!(matches!(
                terminal_reply(&mut rx, "take").await,
                Event::Attached { tab, .. } if tab.id == shell.id
            ));
        })
        .await;
}

#[tokio::test]
async fn denying_either_device_revokes_transferred_terminal_even_after_reallow() {
    tokio::task::LocalSet::new()
        .run_until(async {
            for revoke_origin in [false, true] {
                let mut shell = OpenShell::start().await;
                let (device, token) = pair_for_test(&shell.registry, "Recipient");
                set_terminal_for_test(&shell.registry, &device, true);
                let (recipient, mut rx) = shell.connect(&token);
                shell.request(
                    "offer",
                    Action::Offer {
                        id: shell.id.clone(),
                    },
                );
                let code = offered(&mut shell.rx, &shell.id);
                shell.request_from(recipient, "claim", Action::Claim { code });
                assert!(matches!(
                    terminal_reply(&mut rx, "claim").await,
                    Event::Attached { .. }
                ));

                shell.deny_then_allow(if revoke_origin {
                    &shell.device
                } else {
                    &device
                });
                // The worker must reject a stale lease even before the next router refresh.
                let reply = {
                    let hub = shell.hub.borrow();
                    let tab = &hub.terminals.tabs[&shell.id];
                    tab.worker.submit(
                        "stale".into(),
                        shell.project.clone(),
                        Command::Write {
                            data: STANDARD.encode("exit 6\n"),
                            paste: false,
                        },
                        Arc::downgrade(&tab.controller.as_ref().unwrap().lease),
                    )
                };
                let result = match reply {
                    Ok(reply) => tokio::time::timeout(Duration::from_secs(3), reply.receive())
                        .await
                        .unwrap(),
                    Err(message) => Err(message),
                };
                assert!(matches!(result, Err(DENIED | STOPPED)));

                shell.request_from(recipient, "revoked", Action::List);
                assert_eq!(event(&mut rx, "revoked"), Event::List { tabs: vec![] });
                shell.request_from(
                    recipient,
                    "closed",
                    Action::Attach {
                        id: shell.id.clone(),
                        cancel_offer: true,
                    },
                );
                assert_eq!(event(&mut rx, "closed"), failure(TAB_NOT_FOUND));
            }
        })
        .await;
}
