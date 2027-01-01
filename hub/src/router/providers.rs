use std::collections::HashSet;

use omp_core::providers::{Action, Event};

use super::*;
use crate::providers::{self as helper, Answer, Initial};

const MAX_REQUEST_BYTES: usize = 256;
const MAX_REQUESTS: usize = 1024;

#[derive(Default)]
pub(super) struct Requests {
    seen: HashSet<String>,
    active: Option<Flow>,
}

impl Requests {
    pub(super) fn disconnect(&mut self) {
        self.active = None;
    }
}

struct Flow {
    request: String,
    state: FlowState,
    answer: Option<oneshot::Sender<Vec<u8>>>,
}

enum FlowState {
    Active { _cancel: oneshot::Sender<()> },
    Cancelled,
    InvalidAnswer,
}

impl Flow {
    fn active(&self) -> bool {
        matches!(self.state, FlowState::Active { .. })
    }

    fn stop(&mut self, state: FlowState) {
        self.state = state;
        self.answer = None;
    }
}

impl Peer {
    fn provider_event(&mut self, request: String, event: Event) {
        self.send(encode(&Server::Providers { request, event }));
    }

    fn provider_flow(&self, request: &str) -> Option<&Flow> {
        self.provider_requests.active.as_ref().filter(|active| active.request == request)
    }
}

impl Hub {
    pub(super) fn providers(&mut self, peer: PeerId, request: String, action: Action) {
        let client = self.peers.get_mut(&peer).unwrap();
        if request.is_empty() || request.len() > MAX_REQUEST_BYTES {
            return;
        }
        if !client.paired_authorized() {
            if !matches!(action, Action::Answer { .. } | Action::Cancel) {
                client.provider_event(request, Event::Error {
                    message: "Pair this device to manage providers.".into(),
                });
            }
            return;
        }
        if matches!(action, Action::Answer { .. } | Action::Cancel) {
            let Some(active) = client
                .provider_requests
                .active
                .as_mut()
                .filter(|active| active.request == request && active.active())
            else {
                return;
            };
            match action {
                Action::Cancel => active.stop(FlowState::Cancelled),
                Action::Answer { .. } => {
                    if let Some(answer) = active.answer.take() {
                        match helper::encode(&action) {
                            Ok(line) => {
                                let _ = answer.send(line);
                            }
                            Err(_) => active.stop(FlowState::InvalidAnswer),
                        }
                    }
                }
                _ => unreachable!(),
            }
            return;
        }
        // Never send a competing terminal receipt for the flow already using
        // this nonce. Never let a retired nonce authorize a new helper.
        if client.provider_flow(&request).is_some() {
            return;
        }
        let requests = &mut client.provider_requests;
        if requests.seen.len() == MAX_REQUESTS || !requests.seen.insert(request.clone()) {
            return client.provider_event(request, Event::Error {
                message: "Start a new provider request, or reconnect if the connection has reached its request limit.".into(),
            });
        }
        let Some(manager) = self.manager.clone() else {
            return client.provider_event(request, Event::Error {
                message: "This host does not have a managed Arbalest CLI profile.".into(),
            });
        };
        if requests.active.is_some() {
            return client.provider_event(request, helper::error(SettingsError::Busy));
        }
        let (Ok(settings_slot), Ok(provider_slot)) = (
            self.settings_slots.clone().try_acquire_owned(),
            self.provider_slot.clone().try_acquire_owned(),
        ) else {
            return client.provider_event(request, helper::error(SettingsError::Busy));
        };
        let initial = match Initial::encode(&action) {
            Ok(initial) => initial,
            Err(error) => return client.provider_event(request, helper::error(error)),
        };
        let (cancel, cancelled) = oneshot::channel();
        requests.active = Some(Flow {
            request: request.clone(),
            state: FlowState::Active { _cancel: cancel },
            answer: None,
        });
        let revoked = client.revoked.as_deref().unwrap().clone();
        let weak = self.weak.clone();
        tokio::task::spawn_local(async move {
            let authorized = || {
                weak.upgrade().is_some_and(|hub| {
                    hub.borrow().peers.get(&peer).is_some_and(|client| {
                        client.paired_authorized()
                            && client.provider_flow(&request).is_some_and(Flow::active)
                    })
                })
            };
            let cancelled = async move {
                // Drop the worker's revocation receiver before waiting for
                // the helper to reap, so it cannot delay device revocation.
                let mut revoked = revoked;
                tokio::select! {
                    _ = revoked.changed() => {},
                    _ = cancelled => {},
                }
            };
            let challenge = |event| {
                let hub = weak.upgrade().ok_or(SettingsError::Stale)?;
                hub.borrow_mut().provider_challenge(peer, &request, event)
            };
            let result = manager
                .providers(initial, (settings_slot, provider_slot), authorized, cancelled, challenge)
                .await;
            let Some(hub) = weak.upgrade() else { return };
            let mut hub = hub.borrow_mut();
            let Some(client) = hub.peers.get_mut(&peer) else { return };
            if client.provider_flow(&request).is_none() {
                return;
            }
            let active = client.provider_requests.active.take().unwrap();
            if client.paired_authorized() {
                let event = match active.state {
                    FlowState::Active { .. } => result.unwrap_or_else(helper::error),
                    FlowState::Cancelled => Event::Done,
                    FlowState::InvalidAnswer => helper::error(SettingsError::Invalid),
                };
                client.provider_event(request, event);
            }
        });
    }

    fn provider_challenge(&mut self, peer: PeerId, request: &str, event: Event) -> Result<Answer, SettingsError> {
        let Some(client) = self.peers.get_mut(&peer).filter(|client| client.paired_authorized()) else {
            return Err(SettingsError::Stale);
        };
        let Some(active) = client
            .provider_requests
            .active
            .as_mut()
            .filter(|active| active.request == request && active.active())
        else {
            return Err(SettingsError::Stale);
        };
        let answer = if matches!(event, Event::Challenge { input: true, .. }) {
            let (send, receive) = oneshot::channel();
            active.answer = Some(send);
            Some(receive)
        } else {
            None
        };
        client.provider_event(request.to_owned(), event);
        if client.paired_authorized() {
            Ok(answer)
        } else {
            Err(SettingsError::Stale)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{fs, os::unix::fs::PermissionsExt};

    use tokio::{sync::mpsc, task::LocalSet, time::timeout};

    use super::*;

    struct Fixture {
        _temp: tempfile::TempDir,
        profile: PathBuf,
        hub: Rc<RefCell<Hub>>,
    }

    impl Fixture {
        fn new(script: &str) -> Self {
            let temp = tempfile::tempdir().unwrap();
            let dir = fs::canonicalize(temp.path()).unwrap();
            let root = dir.join("sessions");
            fs::create_dir_all(root.join(".companion-owners")).unwrap();
            let profile = dir.join("profile");
            fs::create_dir(&profile).unwrap();
            let omp = dir.join("omp");
            fs::write(&omp, format!("#!/bin/sh\nset -eu\n{script}")).unwrap();
            fs::set_permissions(&omp, fs::Permissions::from_mode(0o700)).unwrap();
            let manager = Manager::for_test(&root, omp, profile.clone(), None).unwrap();
            let hub = Hub::new(root, None);
            hub.borrow_mut().manager = Some(Arc::new(manager));
            Self { _temp: temp, profile, hub }
        }

        fn connect(&self, paired: bool) -> (PeerId, watch::Sender<()>, mpsc::Receiver<Utf8Bytes>) {
            let (revocation, revoked) = watch::channel(());
            let (tx, rx) = mpsc::channel(32);
            let peer = self.hub.borrow_mut().join_socket(Role::Client, tx, paired.then_some(revoked), None);
            (peer, revocation, rx)
        }

        fn send(&self, peer: PeerId, request: &str, action: Action) {
            let frame = serde_json::to_string(&Client::Providers {
                request: request.into(),
                action,
            }).unwrap();
            assert!(self.hub.borrow_mut().receive(peer, &frame));
        }
    }

    async fn reply(rx: &mut mpsc::Receiver<Utf8Bytes>, expected: &str) -> Event {
        timeout(Duration::from_secs(2), async {
            loop {
                let text = rx.recv().await.unwrap();
                if let Server::Providers { request, event } = serde_json::from_str(&text).unwrap() {
                    assert_eq!(request, expected);
                    return event;
                }
            }
        })
        .await
        .expect("missing provider event")
    }

    fn login() -> Action {
        Action::Login { provider: "example".into(), method: "example-device".into() }
    }

    fn answer(value: &str) -> Action {
        Action::Answer { value: value.into() }
    }

    #[tokio::test]
    async fn providers_list_uses_the_profile_without_an_approved_workspace() {
        LocalSet::new().run_until(async {
            let fixture = Fixture::new(r#"
[ "$1" = --companion-lifecycle ]
[ "$2" = providers ]
[ "$PWD" = "$PI_CODING_AGENT_DIR" ]
[ "$PWD" = "$OMP_COMPANION_MANAGED_CWD" ]
[ "${OMP_HUB_TOKEN-unset}" = unset ]
[ "${OMP_BRIDGE_TOKEN-unset}" = unset ]
printf 'launch\n' >> starts
printf 'ARBALEST-PROVIDERS/1\n'
IFS= read -r request
case "$request" in *'"op":"list"'*) ;; *) exit 1 ;; esac
printf '%s\n' '{"kind":"catalog","providers":[],"selected":{"provider":"test","model":"model"}}'
"#);
            let (shared, _shared, mut shared_rx) = fixture.connect(false);
            let (paired, _paired, mut paired_rx) = fixture.connect(true);
            fixture.send(shared, "shared", Action::List);
            assert!(matches!(reply(&mut shared_rx, "shared").await, Event::Error { message } if message.contains("Pair")));
            fixture.send(paired, "paired", Action::List);
            assert!(matches!(reply(&mut paired_rx, "paired").await, Event::Catalog { selected: Some(selected), .. } if selected.model == "model"));
            assert_eq!(fs::read_to_string(fixture.profile.join("starts")).unwrap(), "launch\n");
        }).await;
    }

    #[tokio::test]
    async fn providers_login_binds_continuations_to_the_open_socket_and_nonce() {
        LocalSet::new().run_until(async {
            let fixture = Fixture::new(r#"
printf 'ARBALEST-PROVIDERS/1\n'
IFS= read -r request
printf '%s\n' '{"kind":"challenge","message":"Use the browser","url":"https://auth.openai.com/verify","code":"test","input":false,"secret":false}'
printf '%s\n' '{"kind":"challenge","message":"Paste the authorization code","input":true,"secret":true}'
IFS= read -r response
case "$response" in *'"value":"fresh secret"'*) ;; *) exit 1 ;; esac
printf '%s\n' '{"kind":"done"}'
"#);
            let (old, _old, mut old_rx) = fixture.connect(true);
            let (fresh, _fresh, mut fresh_rx) = fixture.connect(true);
            fixture.send(old, "cancelled", login());
            assert!(matches!(reply(&mut old_rx, "cancelled").await, Event::Challenge { input: false, url: Some(_), .. }));
            assert!(matches!(reply(&mut old_rx, "cancelled").await, Event::Challenge { input: true, secret: true, .. }));
            fixture.send(old, "cancelled", Action::Cancel);
            assert_eq!(reply(&mut old_rx, "cancelled").await, Event::Done);
            fixture.send(old, "cancelled", login());
            assert!(matches!(reply(&mut old_rx, "cancelled").await, Event::Error { .. }));

            fixture.send(fresh, "fresh", login());
            fixture.send(fresh, "fresh", answer("answer before any challenge"));
            assert!(matches!(reply(&mut fresh_rx, "fresh").await, Event::Challenge { input: false, .. }));
            assert!(matches!(reply(&mut fresh_rx, "fresh").await, Event::Challenge { input: true, .. }));
            fixture.send(fresh, "cancelled", answer("stale nonce"));
            fixture.send(fresh, "cancelled", Action::Cancel);
            fixture.send(old, "fresh", answer("stale connection"));
            fixture.send(old, "fresh", Action::Cancel);
            fixture.send(fresh, "fresh", answer("fresh secret"));
            fixture.send(fresh, "fresh", answer("repeated answer"));
            assert_eq!(reply(&mut fresh_rx, "fresh").await, Event::Done);
        }).await;
    }

    #[tokio::test]
    async fn providers_browser_login_can_finish_while_a_paste_prompt_is_open() {
        LocalSet::new().run_until(async {
            let fixture = Fixture::new(r#"
printf 'ARBALEST-PROVIDERS/1\n'
IFS= read -r request
printf '%s\n' '{"kind":"challenge","message":"Paste the answer if needed","input":true,"secret":true}'
printf '%s\n' '{"kind":"done"}'
"#);
            let (peer, _revoked, mut rx) = fixture.connect(true);
            fixture.send(peer, "browser", login());
            assert!(matches!(reply(&mut rx, "browser").await, Event::Challenge { input: true, .. }));
            assert_eq!(reply(&mut rx, "browser").await, Event::Done);
        }).await;
    }

    #[tokio::test]
    async fn providers_abandons_a_login_on_disconnect_or_revocation() {
        LocalSet::new().run_until(async {
            for revoke in [false, true] {
                let fixture = Fixture::new(r#"
printf 'ARBALEST-PROVIDERS/1\n'
IFS= read -r request
case "$request" in
  *'"op":"list"'*) printf '%s\n' '{"kind":"catalog","providers":[]}' ;;
  *)
    printf '%s\n' '{"kind":"challenge","message":"Paste the answer","input":true,"secret":true}'
    IFS= read -r response
    : > received-answer
    printf '%s\n' '{"kind":"done"}'
    ;;
esac
"#);
                let (old, revoked, mut old_rx) = fixture.connect(true);
                let (new, _new, mut new_rx) = fixture.connect(true);
                fixture.send(old, "old", login());
                assert!(matches!(reply(&mut old_rx, "old").await, Event::Challenge { input: true, .. }));
                fixture.send(new, "blocked", Action::List);
                assert!(matches!(reply(&mut new_rx, "blocked").await, Event::Error { message } if message.contains("in progress")));
                if revoke {
                    revoked.send_replace(());
                    fixture.send(old, "old", answer("revoked answer"));
                } else {
                    fixture.hub.borrow_mut().leave(old);
                }

                let capacity = fixture.hub.borrow().provider_slot.clone();
                // A disconnected login cannot hold the host until the OAuth deadline.
                let slot = timeout(Duration::from_secs(2), capacity.acquire()).await.unwrap().unwrap();
                drop(slot);
                assert!(old_rx.try_recv().is_err());
                fixture.send(new, "new", Action::List);
                assert!(matches!(reply(&mut new_rx, "new").await, Event::Catalog { .. }));
                assert!(!fixture.profile.join("received-answer").exists());
            }
        }).await;
    }

    #[tokio::test]
    async fn providers_requires_a_matching_handshake_before_sending_keys() {
        LocalSet::new().run_until(async {
            let fixture = Fixture::new(r#"
printf 'NOT-ARBALEST-REPLY/1\n'
if IFS= read -r request; then : > received-key; fi
"#);
            let (peer, _revoked, mut rx) = fixture.connect(true);
            fixture.send(peer, "key", Action::Key { provider: "test".into(), key: "private-test-key".into() });
            assert!(matches!(reply(&mut rx, "key").await, Event::Error { message } if message.contains("Update")));
            assert!(!fixture.profile.join("received-key").exists());
        }).await;
    }

    #[tokio::test]
    async fn providers_does_not_forward_a_challenge_with_an_insecure_url() {
        LocalSet::new().run_until(async {
            let fixture = Fixture::new(r#"
printf 'ARBALEST-PROVIDERS/1\n'
IFS= read -r request
printf '%s\n' '{"kind":"challenge","message":"Use the browser","url":"http://127.0.0.1/authorize","input":false,"secret":false}'
"#);
            let (peer, _revoked, mut rx) = fixture.connect(true);
            fixture.send(peer, "unsafe", login());
            assert!(matches!(reply(&mut rx, "unsafe").await, Event::Error { .. }));
        }).await;
    }

    #[tokio::test]
    async fn providers_rechecks_the_profile_before_sending_a_continuation() {
        LocalSet::new().run_until(async {
            let fixture = Fixture::new(r#"
printf 'ARBALEST-PROVIDERS/1\n'
IFS= read -r request
printf '%s\n' '{"kind":"challenge","message":"Paste the answer","input":true,"secret":true}'
IFS= read -r response
: > received-answer
printf '%s\n' '{"kind":"done"}'
"#);
            let (peer, _revoked, mut rx) = fixture.connect(true);
            fixture.send(peer, "old-profile", login());
            assert!(matches!(reply(&mut rx, "old-profile").await, Event::Challenge { .. }));
            let old_profile = fixture.profile.with_file_name("old-profile");
            fs::rename(&fixture.profile, &old_profile).unwrap();
            fs::create_dir(&fixture.profile).unwrap();
            fixture.send(peer, "old-profile", answer("not for this profile"));
            assert!(matches!(reply(&mut rx, "old-profile").await, Event::Error { message } if message.contains("profile")));
            assert!(!old_profile.join("received-answer").exists());
            assert!(!fixture.profile.join("received-answer").exists());
        }).await;
    }
}
