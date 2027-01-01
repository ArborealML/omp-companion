use super::*;
use crate::collaboration::{Policy, State, store::Store, writer::Executable};
use omp_core::{
    collaboration::{access::AccessResponse, funding::CallLimits, identity::{JoinChallenge, MemberCredential}},
    verified_transport as transport,
};
use rustls::{ClientConfig, RootCertStore, ServerConfig, crypto::ring, pki_types::{PrivatePkcs8KeyDer, ServerName}};
use std::{cell::Cell, fs, os::unix::fs::DirBuilderExt, sync::Arc, task::Waker};
use tokio::{io::{DuplexStream, duplex}, sync::Notify};
use tokio_rustls::{TlsAcceptor, TlsConnector, client, server};
use tokio_tungstenite::{accept_async_with_config, client_async_with_config, tungstenite::protocol::{Role, WebSocketConfig}};

struct Fixture {
    _temp: tempfile::TempDir,
    host: Shared,
    owner: MemberCredential,
}

impl Fixture {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("protected");
        let independent = temp.path().join("independent");
        for path in [&root, &independent] {
            fs::DirBuilder::new().mode(0o700).create(path).unwrap();
        }
        // The transport never launches a writer. Supply inert bytes to build
        // the real host policy without using any installed executable.
        let writer_path = temp.path().join("synthetic-writer");
        let bytes = b"synthetic bytes, never executed";
        fs::write(&writer_path, bytes).unwrap();
        let digest = ::ring::digest::digest(&::ring::digest::SHA256, bytes);
        let writer = Rc::new(Executable::verify(&writer_path, digest.as_ref().try_into().unwrap()).ok().unwrap());
        let store = Store::create(&root, &independent, "synthetic-pin").unwrap();
        let mut state = State::default();
        let owner = state.identities.bootstrap_owner("owner-person", "owner-enrollment", "Owner", "Laptop").unwrap();
        let policy = Policy { routes: Vec::new(), limits: CallLimits { input: 64, output: 32 }, writer, root };
        let mut host = Host { store, state, presence: Default::default(), partials: Default::default(), policy, closed: false, epoch: 0, authority: None };
        host.persist("test", "setup", now(), None).unwrap();
        Self { _temp: temp, host: Rc::new(RefCell::new(host)), owner }
    }

    fn request(&self, token: &str, action: Action) -> Reply {
        let mut socket = Socket { id: id(), token: token.into(), foreground: true, pages: Default::default() };
        self.host.borrow_mut().request(&mut socket, action, now()).unwrap()
    }
}

#[derive(Default)]
struct Pause {
    allowance: Cell<Option<usize>>,
    handed_off: Cell<usize>,
    blocked: Notify,
    writer: RefCell<Option<Waker>>,
}

impl Pause {
    fn resume(&self) {
        self.allowance.set(None);
        if let Some(waker) = self.writer.borrow_mut().take() {
            waker.wake();
        }
    }
}

struct Paused {
    stream: DuplexStream,
    control: Rc<Pause>,
}

impl AsyncRead for Paused {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_read(cx, data)
    }
}

impl AsyncWrite for Paused {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let allowance = this.control.allowance.get();
        if allowance == Some(0) {
            this.control.writer.replace(Some(cx.waker().clone()));
            this.control.blocked.notify_one();
            return Poll::Pending;
        }
        let data = &data[..allowance.unwrap_or(data.len()).min(data.len())];
        let result = Pin::new(&mut this.stream).poll_write(cx, data);
        if let Poll::Ready(Ok(n)) = result {
            this.control.handed_off.set(this.control.handed_off.get() + n);
            this.control.allowance.set(allowance.map(|remaining| remaining - n));
        }
        result
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }
}

type ServerWs = WebSocketStream<server::TlsStream<transport::Tunnel<Gated<Paused>>>>;
type ClientWs = WebSocketStream<client::TlsStream<transport::Tunnel<DuplexStream>>>;

async fn tunnel() -> (ServerWs, ClientWs, Gate, Rc<Pause>) {
    let (server, client) = duplex(64 * 1024);
    let control = Rc::new(Pause::default());
    let (server, gate) = wrap(Paused { stream: server, control: control.clone() });
    let server = WebSocketStream::from_raw_socket(server, Role::Server, Some(transport::limits())).await;
    let client = WebSocketStream::from_raw_socket(client, Role::Client, Some(transport::limits())).await;

    let rcgen::CertifiedKey { cert, signing_key } = rcgen::generate_simple_self_signed(vec![transport::SERVER_NAME.into()]).unwrap();
    let provider = Arc::new(ring::default_provider());
    let mut roots = RootCertStore::empty();
    roots.add(cert.der().clone()).unwrap();
    let server_tls = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13]).unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into()).unwrap();
    let client_tls = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13]).unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let acceptor = TlsAcceptor::from(Arc::new(server_tls));
    let connector = TlsConnector::from(Arc::new(client_tls));
    let name = ServerName::try_from(transport::SERVER_NAME).unwrap();
    let (server, client) = tokio::join!(
        acceptor.accept(transport::Tunnel::new(server)),
        connector.connect(name, transport::Tunnel::new(client)),
    );
    let limits = WebSocketConfig::default().max_frame_size(Some(MAX_BYTES)).max_message_size(Some(MAX_BYTES));
    let (server, client) = tokio::join!(
        accept_async_with_config(server.unwrap(), Some(limits)),
        client_async_with_config("ws://localhost/v3/member", client.unwrap(), Some(limits)),
    );
    (server.unwrap(), client.unwrap().0, gate, control)
}

async fn send(socket: &mut ClientWs, id: &str, action: Action) {
    let request = Request { version: VERSION, required: [CAPABILITY.into()], request_id: id.into(), action };
    socket.send(Message::Text(serde_json::to_string(&request).unwrap().into())).await.unwrap();
}

async fn receive(socket: &mut ClientWs, id: &str) -> Reply {
    let Some(Ok(Message::Text(text))) = socket.next().await else { panic!("expected a member reply") };
    let response: Response = serde_json::from_str(&text).unwrap();
    assert_eq!(response.request_id, id);
    assert_eq!(response.version, VERSION);
    response.result.unwrap()
}

#[tokio::test]
async fn a_partially_written_tls_reply_stops_at_the_next_raw_write() {
    timeout(Duration::from_secs(5), async {
        for cutoff in ["epoch", "member", "authority", "owner dropped"] {
            let Fixture { _temp, host, owner } = Fixture::new();
            let (server, mut client, gate, control) = tunnel().await;
            let worker = serve(server, host.clone(), gate, owner.token, || {});
            let peer = async {
                send(&mut client, "good", Action::Options {}).await;
                assert!(matches!(receive(&mut client, "good").await, Reply::Options { person_id, .. } if person_id == "owner-person"));
                let before = control.handed_off.get();
                control.allowance.set(Some(7));
                send(&mut client, "held", Action::Options {}).await;
                control.blocked.notified().await;
                assert_eq!(control.handed_off.get(), before + 7);
                match cutoff {
                    "epoch" => host.borrow_mut().persist("test", "unrelated", now(), None).unwrap(),
                    "member" => { host.borrow_mut().state.identities.revoke_local(&owner.device.device_id, now()).unwrap(); }
                    "authority" => host.borrow_mut().closed = true,
                    "owner dropped" => drop(host),
                    _ => unreachable!(),
                }
                control.resume();
                assert!(matches!(client.next().await, None | Some(Err(_) | Ok(Message::Close(_)))));
                assert_eq!(control.handed_off.get(), before + 7, "raw bytes written after {cutoff} cutoff");
            };
            tokio::join!(worker, peer);
        }
    }).await.unwrap();
}

#[tokio::test]
async fn a_consumed_invite_delivers_only_its_issued_credential() {
    timeout(Duration::from_secs(5), async {
        let fixture = Fixture::new();
        let Reply::Identity { response: IdentityResponse::JoinChallenge { challenge: JoinChallenge {
            person_id, challenge_id, expires_at, proof, ..
        } } } = fixture.request("", Action::Identity { action: IdentityAction::BeginJoin {
            display_name: "New member".into(), label: "Synthetic device".into(),
        } }) else { panic!("no join challenge") };
        let owner = &fixture.owner.token;
        let Reply::Access { response: AccessResponse::Workspace { workspace } } = fixture.request(owner, Action::Access {
            action: AccessAction::CreateWorkspace { name: "Shared".into(), default_agent_name: "Agent".into() },
        }) else { panic!("no workspace") };
        let Reply::Access { response: AccessResponse::Invite { invite } } = fixture.request(owner, Action::Access {
            action: AccessAction::CreateInvite { workspace_id: workspace.workspace_id, recipient_id: person_id.clone(), expires_at },
        }) else { panic!("no invite") };
        fixture.request(&proof, Action::Access { action: AccessAction::BindInvite { invite_id: invite.invite_id.clone() } });
        fixture.request(owner, Action::Access {
            action: AccessAction::ApproveInvite { invite_id: invite.invite_id.clone(), challenge_id },
        });
        let (server, mut client, gate, _) = tunnel().await;
        let commits = Cell::new(0);
        let worker = serve(server, fixture.host.clone(), gate, proof.clone(), || commits.set(commits.get() + 1));
        let peer = async {
            send(&mut client, "claim", Action::Access { action: AccessAction::ClaimInvite { invite_id: invite.invite_id } }).await;
            let Reply::Joined { credential } = receive(&mut client, "claim").await else { panic!("no member credential") };
            assert_eq!(credential.device.person_id, person_id);
            assert!(!admitted(&fixture.host, &proof));
            assert!(admitted(&fixture.host, &credential.token));
            let fence = Fence {
                host: Rc::downgrade(&fixture.host), epoch: fixture.host.borrow().epoch,
                until: Some(now()), proof: Proof::Issued(credential.token), partial_chat: None,
            };
            assert!(!fence.current(&fixture.host.borrow()));
            assert!(matches!(client.next().await, None | Some(Err(_) | Ok(Message::Close(_)))));
        };
        tokio::join!(worker, peer);
        assert_eq!(commits.get(), 1);
    }).await.unwrap();
}

#[tokio::test]
async fn bad_capability_version_and_personal_frames_do_not_commit() {
    timeout(Duration::from_secs(5), async {
        let fixture = Fixture::new();
        let epoch = fixture.host.borrow().epoch;
        let valid = Request {
            version: VERSION, required: [CAPABILITY.into()], request_id: "join".into(),
            action: Action::Identity { action: IdentityAction::BeginJoin { display_name: "Fixture".into(), label: "Device".into() } },
        };
        let mut old_version = serde_json::to_value(&valid).unwrap();
        old_version["version"] = (VERSION + 1).into();
        let mut wrong_capability = serde_json::to_value(&valid).unwrap();
        wrong_capability["required"][0] = "personal_alerts".into();
        for input in [old_version.to_string(), wrong_capability.to_string(), r#"{"type":"list"}"#.into()] {
            let (server, mut client, gate, _) = tunnel().await;
            let worker = serve(server, fixture.host.clone(), gate, String::new(), || panic!("invalid frame committed"));
            let peer = async {
                client.send(Message::Text(input.into())).await.unwrap();
                assert!(matches!(client.next().await, None | Some(Err(_) | Ok(Message::Close(_)))));
            };
            tokio::join!(worker, peer);
        }
        assert_eq!(fixture.host.borrow().epoch, epoch);
    }).await.unwrap();
}
