#![cfg(target_os = "linux")]

use super::*;
use omp_core::collaboration::{
    ChatPage, Input, Operation, Receipt,
    access::{ChatRights, ChatSummary, SharePreview, WorkspaceSummary},
    funding::{CallBudget, FundingMode},
    identity::{IdentityAction, MemberCredential},
};
use std::{
    fs,
    net::Ipv4Addr,
    os::unix::fs::DirBuilderExt,
    path::Path,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

mod joined;

const PIN: &str = "synthetic-joined-authority";
const LIMITS: CallLimits = CallLimits { input: 16 * 1024, output: 1024 };
const TEST_TIMEOUT: Duration = Duration::from_secs(10);

fn route() -> ModelRoute {
    ModelRoute { provider: "recording".into(), route: "restricted".into(), model: "synthetic-text".into() }
}

fn executable() -> writer::Executable {
    let path = std::env::var_os("OMP_TEST_RESTRICTED_WRITER").expect("set the restricted writer fixture path");
    let hex = std::env::var("OMP_TEST_RESTRICTED_WRITER_SHA256").expect("set the fixture's pinned SHA-256 digest");
    assert_eq!(hex.len(), 64);
    let digest = std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap());
    writer::Executable::verify(Path::new(&path), &digest).unwrap()
}

struct Fixture {
    shared: Shared,
    owner: Socket,
    owner_id: String,
    independent: PathBuf,
    _temp: tempfile::TempDir,
}

impl Fixture {
    fn new(listener: &TcpListener) -> Self {
        let temp = tempfile::tempdir().unwrap();
        let local = temp.path().join("collaboration");
        let independent = temp.path().join("independent");
        for dir in [&local, &independent] {
            fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
        }
        let store = Store::create(&local, &independent, PIN).unwrap();
        let route = route();
        let gateway = broker::Gateway::new(broker::GatewayPolicy {
            transport: broker::Transport::ProtocolFixture,
            address: listener.local_addr().unwrap(),
            route: route.clone(),
            limits: LIMITS,
            timeout: Duration::from_secs(3),
        }).unwrap();
        let mut host = Host {
            store,
            authority: None,
            state: State::default(),
            presence: Default::default(),
            partials: Default::default(),
            policy: Policy { root: local, writer: Rc::new(executable()), routes: vec![(route.clone(), gateway)], limits: LIMITS },
            closed: false,
            epoch: 0,
        };
        let owner_id = id();
        let owner = host.state.identities.bootstrap_owner(&owner_id, &id(), "Mira", "Laptop").unwrap();
        host.state.funding.set_quota(&owner_id, &route.provider, 12);
        host.persist(&owner.device.device_id, "bootstrap", now(), None).unwrap();
        Self { shared: Rc::new(RefCell::new(host)), owner: socket(owner.token), owner_id, independent, _temp: temp }
    }

    fn reopen(self) -> Self {
        let Self { shared, owner, owner_id, independent, _temp } = self;
        let Host { store, policy, .. } = Rc::try_unwrap(shared).ok().unwrap().into_inner();
        drop(store);
        let store = Store::open(&policy.root, &independent, PIN).unwrap();
        let state = store.read().unwrap();
        let shared = Rc::new(RefCell::new(Host { store, state, policy, authority: None, presence: Default::default(), partials: Default::default(), closed: false, epoch: 0 }));
        Self { shared, owner: socket(owner.token), owner_id, independent, _temp }
    }

    fn workspace(&mut self) -> WorkspaceSummary {
        let AccessResponse::Workspace { workspace } = access(&self.shared, &mut self.owner, AccessAction::CreateWorkspace {
            name: "Atlas".into(), default_agent_name: "Rowan".into(),
        }) else { panic!("expected created workspace") };
        workspace
    }

    fn chat(&mut self, workspace: &WorkspaceSummary, title: &str) -> ChatSummary {
        let AccessResponse::Chat { chat, .. } = access(&self.shared, &mut self.owner, AccessAction::CreateRestrictedChat {
            workspace_id: workspace.workspace_id.clone(), agent_id: None, title: title.into(), allow_later_readers: true,
        }) else { panic!("expected created chat") };
        chat
    }

    fn allowance(&mut self, chat: &ChatSummary, beneficiary: &str) -> u64 {
        let expected_revision = page(&self.shared, &mut self.owner, chat).funding_revision;
        let Reply::Funding { revision, .. } = request(&self.shared, &mut self.owner, Action::Funding {
            expected_revision,
            action: FundingAction::GrantAllowance {
                chat_id: chat.chat_id.clone(), beneficiary_id: beneficiary.into(), route: route(),
                budget: CallBudget { calls: 5, limits: LIMITS }, expires_at: now() + 600,
            },
        }).unwrap() else { panic!("expected a model allowance") };
        revision
    }
}

fn socket(token: String) -> Socket {
    Socket { id: id(), token, foreground: true, pages: BTreeMap::new() }
}

fn request(shared: &Shared, socket: &mut Socket, action: Action) -> Result<Reply> {
    shared.borrow_mut().request(socket, action, now())
}

fn access(shared: &Shared, socket: &mut Socket, action: AccessAction) -> AccessResponse {
    let Reply::Access { response } = request(shared, socket, Action::Access { action }).unwrap()
    else { panic!("expected an access response") };
    response
}

fn page_action(chat: &ChatSummary) -> Action {
    Action::Page { chat_id: chat.chat_id.clone(), stamp: chat.stamp(Permission::Read).unwrap(), before: None }
}

fn page(shared: &Shared, socket: &mut Socket, chat: &ChatSummary) -> ChatPage {
    let Reply::Page { page } = request(shared, socket, page_action(chat)).unwrap()
    else { panic!("expected a chat page") };
    page
}

fn submit(shared: &Shared, socket: &mut Socket, chat: &ChatSummary, operation_id: &str, permission: Permission, input: Input) -> Result<Receipt> {
    let operation = Operation { chat_id: chat.chat_id.clone(), operation_id: operation_id.into(), stamp: chat.stamp(permission).unwrap(), input };
    let Reply::Receipt { receipt } = request(shared, socket, Action::Submit { operation })?
    else { panic!("expected an operation receipt") };
    Ok(receipt)
}

fn outcome(shared: &Shared, socket: &mut Socket, chat_id: &str, operation_id: &str) -> Result<Receipt> {
    let Reply::Receipt { receipt } = request(shared, socket, Action::Outcome {
        chat_id: chat_id.into(), operation_id: operation_id.into(),
    })? else { panic!("expected an operation outcome") };
    Ok(receipt)
}

fn prompt(text: &str, funding_revision: u64) -> Input {
    Input::Prompt { text: text.into(), draft_revision: 1, funding_revision, mode: FundingMode::Allowance }
}

fn join_guest(f: &mut Fixture, workspace: &WorkspaceSummary) -> MemberCredential {
    use AccessAction::*;
    let mut guest = socket(String::new());
    let Reply::Identity { response: IdentityResponse::JoinChallenge { challenge } } = request(&f.shared, &mut guest, Action::Identity {
        action: IdentityAction::BeginJoin { display_name: "Jules".into(), label: "Guest phone".into() },
    }).unwrap() else { panic!("expected a join challenge") };
    let AccessResponse::Invite { invite } = access(&f.shared, &mut f.owner, CreateInvite {
        workspace_id: workspace.workspace_id.clone(), recipient_id: challenge.person_id.clone(), expires_at: now() + 600,
    }) else { panic!("expected a recipient-bound invitation") };
    let invite_id = invite.invite_id;
    guest.token = challenge.proof;
    assert_eq!(request(&f.shared, &mut guest, Action::Access { action: Catalog {} }).err(), Some(Error::Unavailable));
    access(&f.shared, &mut guest, BindInvite { invite_id: invite_id.clone() });
    access(&f.shared, &mut f.owner, ApproveInvite { invite_id: invite_id.clone(), challenge_id: challenge.challenge_id });
    let Reply::Joined { credential } = request(&f.shared, &mut guest, Action::Access {
        action: ClaimInvite { invite_id: invite_id.clone() },
    }).unwrap() else { panic!("expected one joined credential") };
    assert_eq!((credential.device.person_id.as_str(), credential.device.device_id.as_str()),
        (challenge.person_id.as_str(), challenge.device_id.as_str()));
    assert_eq!(request(&f.shared, &mut guest, Action::Access {
        action: ClaimInvite { invite_id: invite_id.clone() },
    }).err(), Some(Error::Unavailable));
    guest.token = credential.token.clone();
    assert_eq!(access(&f.shared, &mut guest, Catalog {}), AccessResponse::Catalog { workspaces: vec![] });
    let AccessResponse::Workspace { workspace: joined } = access(&f.shared, &mut guest, JoinWorkspace { invite_id })
    else { panic!("expected a separate workspace membership") };
    assert_eq!(joined.workspace_id, workspace.workspace_id);
    assert!(joined.chats.is_empty());
    credential
}

fn share_offer(f: &mut Fixture, chat: &ChatSummary, recipient: &str, rights: ChatRights) -> SharePreview {
    use AccessAction::*;
    let chat_id = chat.chat_id.clone();
    let prior = page(&f.shared, &mut f.owner, chat).tip;
    let AccessResponse::SharePreview { preview } = access(&f.shared, &mut f.owner,
        PreviewShare { chat_id: chat_id.clone(), recipient_id: recipient.into(), rights })
    else { panic!("expected an exact history preview") };
    assert_eq!(preview.stamp.history_tip, prior);
    assert_eq!((&preview.chat_id, &preview.title, &preview.provider), (&chat_id, &chat.title, &route().provider));
    access(&f.shared, &mut f.owner, OfferShare {
        chat_id, preview_id: preview.preview_id.clone(), expires_at: now() + 600,
    });
    preview
}

async fn listener() -> TcpListener {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap()
}

struct ModelRequest {
    stream: TcpStream,
    body: serde_json::Value,
}

impl ModelRequest {
    async fn read(listener: &TcpListener) -> Self {
        let (mut stream, peer) = listener.accept().await.unwrap();
        assert!(peer.ip().is_loopback());
        let size = stream.read_u32().await.unwrap() as usize;
        assert!(size <= LIMITS.input as usize + 1024);
        let mut raw = vec![0; size];
        stream.read_exact(&mut raw).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(body["meta"]["version"], 2);
        assert_eq!(body["meta"]["token_limits"], serde_json::to_value(LIMITS).unwrap());
        assert_eq!(body["meta"]["route"], serde_json::to_value(route()).unwrap());
        assert_eq!(body["meta"]["limits"]["output"], LIMITS.output);
        assert_eq!(body["meta"]["limits"]["input"].as_u64().unwrap() as usize,
            serde_json::to_vec(&body["messages"]).unwrap().len());
        assert!(Uuid::parse_str(body["meta"]["call_id"].as_str().unwrap()).is_ok());
        Self { stream, body }
    }

    fn context(&self, expected: &[(&str, &str, &str, &str)]) {
        let messages = self.body["messages"].as_array().unwrap();
        assert_eq!(messages.len(), expected.len());
        for (message, &(role, author_id, author, text)) in messages.iter().zip(expected) {
            assert_eq!(*message, serde_json::json!({ "role": role, "author_id": author_id, "author": author, "text": text }));
        }
    }

    async fn frame(&mut self, reply: serde_json::Value) -> std::io::Result<()> {
        let raw = serde_json::to_vec(&serde_json::json!({
            "version": 2, "call_id": self.body["meta"]["call_id"], "route": route(), "reply": reply,
            "tokens": {"input": self.body["meta"]["limits"]["input"], "output": 1},
        })).unwrap();
        self.stream.write_u32(raw.len() as u32).await?;
        self.stream.write_all(&raw).await
    }

    async fn reply(mut self, reply: serde_json::Value) -> std::io::Result<()> {
        self.frame(reply).await?;
        self.stream.shutdown().await
    }
}
