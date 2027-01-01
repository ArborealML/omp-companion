use super::*;
use omp_core::collaboration::{
    ChatPage, Operation, access::{ChatRights, ChatSummary}, funding::{CallBudget, FundingMode, FundingReply},
    identity::{DeviceCeiling, IdentityAction, MemberCredential},
};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt}, net::{TcpListener, TcpStream}, time::{sleep, timeout},
};

const LIMITS: CallLimits = CallLimits { input: 16 * 1024, output: 1024 };
const QUESTION: &str = "Which result should we keep?";

fn route() -> ModelRoute {
    ModelRoute { provider: "recording".into(), route: "restricted".into(), model: "synthetic-text".into() }
}

struct Fixture {
    state: State,
    chat: ChatSummary,
    person: String,
    device: String,
    owner_token: String,
    allowance: String,
    prompt: String,
}

impl Fixture {
    fn new(at: i64, expires_at: i64) -> Self {
        let mut state = State::default();
        let person = id();
        let owner = state.identities.bootstrap_owner(&person, &id(), "Mira", "Laptop").unwrap();
        let device = owner.device.device_id;
        let actor = Actor { person_id: &person, device_id: &device, can_manage: true, rights: ChatRights::ALL };
        let facts = || AccessFacts { restricted_profile_revision: Some(POLICY), ..Default::default() };
        let (AccessResponse::Workspace { workspace }, _) = state.access.apply(actor, at, AccessAction::CreateWorkspace {
            name: "Atlas".into(), default_agent_name: "Rowan".into(),
        }, facts()).unwrap() else { panic!("expected a workspace") };
        let (AccessResponse::Chat { chat, .. }, _) = state.access.apply(actor, at, AccessAction::CreateRestrictedChat {
            workspace_id: workspace.workspace_id.clone(), agent_id: None, title: "Release notes".into(), allow_later_readers: false,
        }, facts()).unwrap() else { panic!("expected a restricted chat") };
        let conversation = Conversation { audience: chat.audience_revision, funding_revision: 1, ..Default::default() };
        state.funding.configure_chat(&chat.chat_id, &workspace.workspace_id, route(), conversation.context()).unwrap();
        state.funding.record_wake(&chat.chat_id, &person).unwrap();
        state.funding.set_quota(&person, "recording", 4);
        state.chats.insert(chat.chat_id.clone(), conversation);
        let FundingReply::Allowance { allowance } = state.funding.action(&person, &device, FundingAction::GrantAllowance {
            chat_id: chat.chat_id.clone(), beneficiary_id: person.clone(), route: route(),
            budget: CallBudget { calls: 1, limits: LIMITS }, expires_at,
        }, at).unwrap() else { panic!("expected one call of sponsorship") };
        let mut fixture = Self { state, chat, person, device, owner_token: owner.token, allowance: allowance.allowance_id, prompt: id() };
        let op = Operation { operation_id: fixture.prompt.clone(), ..fixture.operation(Permission::Prompt, Input::Prompt {
            text: "Synthetic starting prompt".into(), draft_revision: 1, funding_revision: 1, mode: FundingMode::Allowance,
        }) };
        fixture.state.submit(actor_for(&fixture.person, &fixture.device, true), op, at, LIMITS).unwrap();
        fixture
    }

    fn link_phone(&mut self, at: i64) -> MemberCredential {
        use IdentityAction::*;
        let identities = &mut self.state.identities;
        let IdentityResponse::LinkChallenge { challenge } =
            identities.apply(None, at, BeginLink { label: "Phone".into() }).unwrap()
        else { panic!("expected a phone link challenge") };
        identities.apply(Some(&self.device), at, ApproveLink {
            challenge_id: challenge.challenge_id.clone(),
            ceiling: DeviceCeiling { rights: ChatRights::ALL, can_manage: false },
        }).unwrap();
        let IdentityResponse::MemberCredential { credential } =
            identities.apply(None, at, ClaimLink { challenge_id: challenge.challenge_id, proof: challenge.proof }).unwrap()
        else { panic!("expected a phone credential") };
        credential
    }

    fn operation(&self, permission: Permission, input: Input) -> Operation {
        Operation { chat_id: self.chat.chat_id.clone(), operation_id: id(), stamp: self.chat.stamp(permission).unwrap(), input }
    }

    fn page(&self, state: &State, at: i64) -> ChatPage {
        state.page(actor_for(&self.person, &self.device, true), self.chat.chat_id.clone(), self.chat.stamp(Permission::Read).unwrap(), None, at).unwrap()
    }

    fn refill(&self) -> FundingAction {
        FundingAction::RefillAllowance { chat_id: self.chat.chat_id.clone(), allowance_id: self.allowance.clone(), additional_calls: 1 }
    }

    fn exhaust(&mut self, at: i64) -> String {
        let call = self.state.funding.reserve(&self.prompt, None, at).unwrap();
        let handoff = funding::Handoff { payer_id: &self.person, route: &call.route, limits: LIMITS };
        let ticket = self.state.funding.arm(&call.call_id, &handoff, at).unwrap();
        self.state.funding.confirm_started(&ticket).unwrap();
        self.state.funding.complete(&call.call_id).unwrap();
        let chat = self.state.chats.get_mut(&self.chat.chat_id).unwrap();
        chat.run = Some(Run {
            prompt: self.prompt.clone(), call: call.call_id.clone(), admitted: true, continuation: None,
            question: None, answer: None, steer: None, interrupt: None, fenced: false, accepting_steer: false,
            target: Target { run: fresh(), command: opaque(&self.prompt).unwrap(), claim: fresh(),
                audience: number(self.chat.audience_revision).unwrap(), grant: NonZeroU32::MIN, journal: NonZeroU32::MIN },
        });
        chat.update(self.state.records.get_mut(&self.prompt).unwrap(), D::Running);
        self.state.prepare_question(&self.chat.chat_id, at, LIMITS).unwrap();
        call.call_id
    }
}

fn actor_for<'a>(person_id: &'a str, device_id: &'a str, can_manage: bool) -> Actor<'a> {
    Actor { person_id, device_id, can_manage, rights: ChatRights::ALL }
}

#[test]
fn paused_continuation_requires_a_current_manager_and_uses_the_original_allowance() {
    let at = now();
    let mut f = Fixture::new(at, at + 60);
    let original = f.exhaust(at);
    let chat = &f.chat.chat_id;
    let actor = actor_for(&f.person, &f.device, true);
    let held = f.page(&f.state, at);
    assert!(held.paused && held.question.is_none());
    assert_eq!(held.queue[0].disposition, D::Running);
    let early = f.operation(Permission::Manage, Input::Resume { tip: held.tip });
    assert_eq!(f.state.submit(actor, early, at, LIMITS).err(), Some(Error::Funding(FundingError::ConsentBudget)));
    let next_payer = id();
    f.state.funding.action(&f.person, &f.device, FundingAction::PinPayer { chat_id: chat.clone(), payer_id: Some(next_payer.clone()) }, at).unwrap();
    let refill = f.refill();
    f.state.funding.action(&f.person, &f.device, refill, at).unwrap();
    let page = f.page(&f.state, at);
    assert!(page.paused && page.question.is_none());
    assert_eq!(page.selection.payer_id.as_deref(), Some(next_payer.as_str()));
    assert_eq!(page.active_payer_id.as_deref(), Some(f.person.as_str()));
    assert_eq!(page.tip, held.tip);
    let forbidden = f.operation(Permission::Manage, Input::Resume { tip: held.tip });
    let reader = actor_for(&f.person, &f.device, false);
    assert_eq!(f.state.submit(reader, forbidden, at, LIMITS).err(), Some(Error::Unavailable));
    let note = f.operation(Permission::Discuss, Input::People { text: "New history position".into() });
    f.state.submit(actor, note, at, LIMITS).unwrap();
    let stale = f.operation(Permission::Manage, Input::Resume { tip: held.tip });
    assert_eq!(f.state.submit(actor, stale, at, LIMITS).err(), Some(Error::Stale));
    let tip = f.page(&f.state, at).tip;
    let allowed = f.operation(Permission::Manage, Input::Resume { tip });
    f.state.submit(actor, allowed, at, LIMITS).unwrap();
    let run = f.state.chats[chat].run.as_ref().unwrap();
    let Some(Continuation::Reserved(next)) = &run.continuation else { panic!("expected a reserved continuation") };
    assert_ne!(*next, original);
    let call = f.state.funding.call(next).unwrap();
    assert_eq!(call.payer_id, f.person);
    assert_eq!(call.step, 1);
    assert_eq!(call.state, FundingCallState::Reserved);
    assert!(f.page(&f.state, at).question.is_none(), "the writer has not acknowledged the offer yet");
}

#[test]
fn expired_or_withdrawn_continuation_can_stop_but_never_reserve_again() {
    for withdraw in [false, true] {
        let at = now();
        let expires_at = at + 60;
        let mut f = Fixture::new(at, expires_at);
        let original = f.exhaust(at);
        let chat = &f.chat.chat_id;
        let actor = actor_for(&f.person, &f.device, true);
        let (cutoff, error) = if withdraw {
            f.state.funding.action(&f.person, &f.device, FundingAction::WithdrawAllowance {
                chat_id: chat.clone(), allowance_id: f.allowance.clone(),
            }, at).unwrap();
            (at, FundingError::WithdrawnConsent)
        } else { (expires_at, FundingError::ExpiredConsent) };
        let held = f.page(&f.state, cutoff);
        let resume = f.operation(Permission::Manage, Input::Resume { tip: held.tip });
        assert_eq!(f.state.submit(actor, resume, cutoff, LIMITS).err(), Some(Error::Funding(error)));
        let stop = f.operation(Permission::Manage, Input::Interrupt { run_id: held.run_id.unwrap(), tip: held.tip });
        let stop_id = stop.operation_id.clone();
        assert_eq!(f.state.submit(actor, stop, cutoff, LIMITS).unwrap().disposition, D::Stopping);
        assert_eq!(f.page(&f.state, cutoff).queue[0].disposition, D::Stopping);
        f.state.lost(chat, withdraw).unwrap();
        let result = if withdraw { D::Interrupted } else { D::Unconfirmed };
        assert_eq!(f.state.outcome(actor, chat, &stop_id).unwrap().disposition, result);
        assert_eq!(f.state.outcome(actor, chat, &f.prompt).unwrap().disposition, result);
        let settled = f.page(&f.state, cutoff);
        assert!(settled.paused && settled.question.is_none());
        assert_eq!(f.state.funding.call(&original).unwrap().state, FundingCallState::Complete);
        if !withdraw {
            let resume = f.operation(Permission::Manage, Input::Resume { tip: settled.tip });
            assert_eq!(f.state.submit(actor, resume, cutoff, LIMITS).err(), Some(Error::Stale));
        }
    }
}

fn packaged_host(f: &mut Fixture, address: std::net::SocketAddr, at: i64) -> (tempfile::TempDir, Shared) {
    use std::os::unix::fs::DirBuilderExt;
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("local");
    let independent = temp.path().join("independent");
    for dir in [&root, &independent] {
        std::fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
    }
    let executable = std::env::var_os("OMP_TEST_RESTRICTED_WRITER").unwrap();
    let digest = std::env::var("OMP_TEST_RESTRICTED_WRITER_SHA256").unwrap();
    let digest = std::array::from_fn(|i| u8::from_str_radix(&digest[i * 2..i * 2 + 2], 16).unwrap());
    let writer = Rc::new(writer::Executable::verify(std::path::Path::new(&executable), &digest).unwrap());
    let gateway = Gateway::new(broker::GatewayPolicy {
        address, route: route(), limits: LIMITS, timeout: Duration::from_secs(3),
        transport: broker::Transport::ProtocolFixture,
    }).unwrap();
    let mut host = Host { authority: None, store: Store::create(&root, &independent, "synthetic-continuation").unwrap(),
        state: std::mem::take(&mut f.state), presence: Default::default(), partials: Default::default(), closed: false, epoch: 0,
        policy: Policy { root, writer, limits: LIMITS, routes: vec![(route(), gateway)] } };
    host.persist("test", "setup", at, None).unwrap();
    (temp, Rc::new(RefCell::new(host)))
}

#[test]
#[ignore = "requires a pinned restricted writer"]
fn funding_hold_is_committed_once_and_audience_hold_never_retries_on_funding_change() {
    let at = now();
    let mut f = Fixture::new(at, at + 60);
    let (_temp, shared) = packaged_host(&mut f, (std::net::Ipv4Addr::LOCALHOST, 1).into(), at);
    let mut host = shared.borrow_mut();
    let chat_id = &f.chat.chat_id;
    let change_payer = |host: &mut Host, payer_id| host.change(&f.device, "pin", at, |s, _, _| {
        s.funding.action(&f.person, &f.device, FundingAction::PinPayer { chat_id: chat_id.clone(), payer_id }, at)?;
        s.chats.get_mut(chat_id).unwrap().funding_revision += 1;
        Ok(())
    }).unwrap();
    change_payer(&mut host, Some(id()));
    assert_eq!(claim(&mut host, chat_id).err(), Some(Error::Funding(FundingError::MissingConsent)));
    let tip = host.state.chats[chat_id].tip();
    let epoch = host.epoch;
    for _ in 0..3 {
        assert_eq!(claim(&mut host, chat_id).err(), Some(Error::Funding(FundingError::MissingConsent)));
    }
    assert_eq!(host.epoch, epoch);
    assert_eq!(f.page(&host.state, at).queue[0].disposition, D::Held);
    host.change(&f.device, "audience", at, |s, _, _| {
        let chat = s.chats.get_mut(chat_id).unwrap();
        let change = access::ChatInvalidation {
            chat_id: chat_id.clone(), person_id: id(), audience_revision: chat.audience + 1,
            audience_changed: true, access_revision: 1, lost_rights: ChatRights::default(),
        };
        chat.invalidate_queue(&mut s.records, &mut s.funding, chat_id, None, Some(&change))
    }).unwrap();
    change_payer(&mut host, Some(f.person.clone()));
    let epoch = host.epoch;
    assert_eq!(claim(&mut host, chat_id).err(), Some(Error::Held));
    assert_eq!(host.epoch, epoch);
    assert_eq!(f.page(&host.state, at).tip, tip);
}

struct RecordedCall {
    stream: TcpStream,
    body: Value,
}

impl RecordedCall {
    async fn read(listener: &TcpListener) -> Self {
        let (mut stream, peer) = listener.accept().await.unwrap();
        assert!(peer.ip().is_loopback());
        let size = stream.read_u32().await.unwrap() as usize;
        assert!(size <= LIMITS.input as usize + 1024);
        let mut bytes = vec![0; size];
        stream.read_exact(&mut bytes).await.unwrap();
        let body = serde_json::from_slice(&bytes).unwrap();
        Self { stream, body }
    }

    fn texts(&self) -> Vec<&str> {
        self.body["messages"].as_array().unwrap().iter().map(|m| m["text"].as_str().unwrap()).collect()
    }

    async fn reply(mut self, reply: Value) {
        let bytes = serde_json::to_vec(&json!({
            "version":2, "route":route(), "call_id":self.body["meta"]["call_id"], "reply":reply,
            "tokens":{"input":self.body["meta"]["limits"]["input"],"output":1},
        })).unwrap();
        self.stream.write_u32(bytes.len() as u32).await.unwrap();
        self.stream.write_all(&bytes).await.unwrap();
        self.stream.shutdown().await.unwrap();
    }
}

#[tokio::test]
#[ignore = "requires a pinned restricted writer and Linux namespace support"]
async fn joined_writer_offers_one_question_after_refill_and_explicit_resume() {
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let at = now();
    let mut f = Fixture::new(at, at + 60);
    let (_temp, shared) = packaged_host(&mut f, listener.local_addr().unwrap(), at);
    let chat = &f.chat.chat_id;
    let actor = actor_for(&f.person, &f.device, true);
    let record = async {
        let mut first = Value::Null;
        for step in 0..2 {
            let req = RecordedCall::read(&listener).await;
            assert_eq!(req.body["meta"]["payer_id"], f.person);
            let call = &req.body["meta"]["call_id"];
            let reply = if step == 0 {
                assert_eq!(req.texts(), ["Synthetic starting prompt"]);
                first = call.clone();
                json!({"type":"question", "text":QUESTION, "choices":["Keep", "Discard"]})
            } else {
                assert_ne!(*call, first);
                assert_eq!(req.texts(), ["Synthetic starting prompt", QUESTION, "Keep"]);
                json!({"type":"final", "text":"One continued reply"})
            };
            req.reply(reply).await;
        }
    };
    let controls = async {
        let paused = loop {
            let page = f.page(&shared.borrow().state, now());
            if page.paused { break page }
            tokio::time::sleep(Duration::from_millis(5)).await;
        };
        assert!(paused.question.is_none());
        assert!(paused.events.iter().all(|e| e.destination != Destination::Question));
        shared.borrow_mut().change(&f.device, "refill", now(), |s, _, _| {
            Ok(s.funding.action(&f.person, &f.device, f.refill(), now())?)
        }).unwrap();
        // Let the original writer pass a liveness check: funding alone must
        // not offer the question or advance the history position.
        tokio::time::sleep(Duration::from_millis(1150)).await;
        let refilled = f.page(&shared.borrow().state, now());
        assert!(refilled.paused && refilled.question.is_none());
        assert_eq!(refilled.tip, paused.tip);
        let submit = |op| shared.borrow_mut().change(&f.device, "submit", now(), |s, _, _| s.submit(actor, op, now(), LIMITS)).unwrap();
        submit(f.operation(Permission::Manage, Input::Resume { tip: paused.tip }));
        let question = loop {
            if let Some(question) = f.page(&shared.borrow().state, now()).question { break question }
            tokio::time::sleep(Duration::from_millis(5)).await;
        };
        assert_eq!(Some(&question.run_id), paused.run_id.as_ref());
        submit(f.operation(Permission::Answer, Input::Answer {
            run_id: question.run_id, question_id: question.id, version: question.version, choice_id: question.choices[0].id.clone(),
        }));
    };
    let (driven, (), ()) = timeout(Duration::from_secs(5), async { tokio::join!(drive(&shared, chat), record, controls) }).await.unwrap();
    driven.unwrap();
    let end = f.page(&shared.borrow().state, now());
    assert_eq!(end.events.iter().filter(|e| e.destination == Destination::Question).count(), 1);
    assert_eq!(end.events.iter().filter(|e| e.destination == Destination::Reply).count(), 1);
    assert!(end.run_id.is_none());
    assert!(timeout(Duration::from_millis(25), listener.accept()).await.is_err(), "unexpected model replay");
}

#[tokio::test]
#[ignore = "requires a pinned restricted writer and Linux namespace support"]
async fn revoking_the_answering_device_leaves_the_live_question_for_the_other_device() {
    use omp_core::collaboration::attention::{AlertKind, AttentionResponse};

    const REVOKED: &str = "revoked-phone-choice";
    const KEPT: &str = "chosen-laptop-choice";
    const FINAL: &str = "reply-to-the-laptop-choice";
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let at = now();
    let mut f = Fixture::new(at, at + 60);
    let credential = f.link_phone(at);
    let refill = f.refill();
    f.state.funding.action(&f.person, &f.device, refill, at).unwrap();
    let (_temp, shared) = packaged_host(&mut f, listener.local_addr().unwrap(), at);
    let chat = &f.chat.chat_id;
    let socket = |token| Socket { id: id(), token, foreground: true, pages: BTreeMap::new() };
    let mut phone = socket(credential.token);
    let mut laptop = socket(f.owner_token.clone());
    let request = |socket: &mut Socket, action| shared.borrow_mut().request(socket, action, now());
    let page = |socket: &mut Socket| request(socket, Action::Page {
        chat_id: chat.clone(), stamp: f.chat.stamp(Permission::Read).unwrap(), before: None,
    });
    let submit = |socket: &mut Socket, operation| request(socket, Action::Submit { operation });
    let outcome = |socket: &mut Socket, operation_id: String| request(socket, Action::Outcome { chat_id: chat.clone(), operation_id });

    let record = async {
        let first = RecordedCall::read(&listener).await;
        assert_eq!(first.texts(), ["Synthetic starting prompt"]);
        let first_id = first.body["meta"]["call_id"].clone();
        first.reply(json!({"type":"question", "text":QUESTION, "choices":[REVOKED, KEPT]})).await;
        let continuation = RecordedCall::read(&listener).await;
        assert_ne!(continuation.body["meta"]["call_id"], first_id);
        assert_eq!(continuation.body["meta"]["payer_id"], f.person);
        assert_eq!(continuation.texts(), ["Synthetic starting prompt", QUESTION, KEPT]);
        continuation.reply(json!({"type":"final", "text":FINAL})).await;
    };

    let controls = async {
        let question = loop {
            let Reply::Page { page } = page(&mut phone).unwrap() else { panic!("expected the phone's chat page") };
            if let Some(question) = page.question { break question; }
            sleep(Duration::from_millis(5)).await;
        };
        let Reply::Attention { response: AttentionResponse::Inbox { items } } =
            request(&mut phone, Action::Attention { action: AttentionAction::Inbox {} }).unwrap()
        else { panic!("expected the phone's question alert") };
        let [alert] = items.as_slice() else { panic!("expected just the question alert") };
        assert_eq!(alert.kind, AlertKind::Question);
        let open_alert = || Action::Attention { action: AttentionAction::Open { item_id: alert.item_id.clone() } };
        let answer = |choice: usize| Input::Answer {
            run_id: question.run_id.clone(), question_id: question.id.clone(), version: question.version,
            choice_id: question.choices[choice].id.clone(),
        };
        // No await from the claim through revocation: the live writer cannot
        // consume this answer until the dispatcher polls again.
        let phone_op = f.operation(Permission::Answer, answer(0));
        let phone_id = phone_op.operation_id.clone();
        let Reply::Receipt { receipt } = submit(&mut phone, phone_op).unwrap() else { panic!("expected a phone claim") };
        assert_eq!((receipt.disposition, receipt.sequence), (D::AnswerPending, None));
        assert!(matches!(request(&mut laptop, Action::Identity {
            action: IdentityAction::RevokeDevice { device_id: credential.device.device_id },
        }), Ok(Reply::Identity { response: IdentityResponse::DeviceRevoked { .. } })));

        assert_eq!(page(&mut phone).err(), Some(Error::Unavailable));
        assert_eq!(outcome(&mut phone, phone_id.clone()).err(), Some(Error::Unavailable));
        assert_eq!(request(&mut phone, open_alert()).err(), Some(Error::Unavailable));
        assert_eq!(submit(&mut phone, f.operation(Permission::Answer, answer(0))).err(), Some(Error::Unavailable));
        let Reply::Receipt { receipt } = outcome(&mut laptop, phone_id.clone()).unwrap() else { panic!("expected the revoked claim's outcome") };
        assert_eq!((receipt.disposition, receipt.sequence), (D::Unused, None));

        let Reply::Page { page } = page(&mut laptop).unwrap() else { panic!("expected the laptop's chat page") };
        assert!(!page.paused);
        assert!(page.events.iter().all(|event| event.destination != Destination::Answer));
        let reopened = page.question.unwrap();
        assert_eq!((&reopened.run_id, &reopened.id, reopened.version), (&question.run_id, &question.id, question.version));
        assert!(!reopened.pending);
        assert!(matches!(request(&mut laptop, open_alert()), Ok(Reply::Attention {
            response: AttentionResponse::Opened { chat_id },
        }) if chat_id == *chat));
        let laptop_op = f.operation(Permission::Answer, answer(1));
        let laptop_id = laptop_op.operation_id.clone();
        let Reply::Receipt { receipt } = submit(&mut laptop, laptop_op).unwrap() else { panic!("expected a laptop claim") };
        assert_eq!(receipt.disposition, D::AnswerPending);
        (phone_id, laptop_id)
    };

    let (driven, (), (phone_id, laptop_id)) = timeout(Duration::from_secs(5), async {
        tokio::join!(drive(&shared, chat), record, controls)
    }).await.unwrap();
    driven.unwrap();
    let Reply::Page { page } = page(&mut laptop).unwrap() else { panic!("expected the completed laptop view") };
    assert!(page.run_id.is_none() && page.question.is_none());
    let mut answers = page.events.iter().filter(|event| event.destination == Destination::Answer);
    let answer = answers.next().expect("the laptop's answer should be consumed");
    assert_eq!(answer.text, KEPT);
    assert!(answers.next().is_none(), "only the live device's answer may be consumed");
    assert_eq!(page.events.iter().filter(|event| event.destination == Destination::Reply && event.text == FINAL).count(), 1);
    for (operation, expected, sequence) in [(phone_id, D::Unused, None), (laptop_id, D::Consumed, Some(answer.sequence))] {
        let Reply::Receipt { receipt } = outcome(&mut laptop, operation).unwrap() else { panic!("expected a durable answer outcome") };
        assert_eq!((receipt.disposition, receipt.sequence), (expected, sequence));
    }
    let pending = listener.into_std().unwrap().accept().err().map(|err| err.kind());
    assert_eq!(pending, Some(std::io::ErrorKind::WouldBlock), "unexpected model connection after revocation");
}
