use super::*;
use omp_core::collaboration::{Destination, Disposition as D, Question};
use serde_json::json;
use tokio::{sync::oneshot, task::LocalSet, time::sleep};

const ALPHA: &str = "alpha-prompt-marker";
const BETA: &str = "beta-prompt-marker";
const PEOPLE: &str = "discussion-only-marker";
const QUESTION: &str = "Which result should we keep?";
const CHOSEN: &str = "alpha-chosen-marker";
const UNCHOSEN: &str = "alpha-unchosen-marker";
const FINAL: &str = "alpha-first-reply-marker";
const SECOND: &str = "alpha-second-prompt-marker";
const SECOND_FINAL: &str = "alpha-second-reply-marker";

async fn offered_question(shared: &Shared, socket: &mut Socket, chat: &ChatSummary) -> Question {
    loop {
        if let Some(question) = page(shared, socket, chat).question { return question; }
        sleep(Duration::from_millis(5)).await;
    }
}

fn answer_for(question: &Question, choice: usize) -> Input {
    Input::Answer {
        run_id: question.run_id.clone(), question_id: question.id.clone(), version: question.version,
        choice_id: question.choices[choice].id.clone(),
    }
}

#[tokio::test]
#[ignore = "requires a pinned restricted writer"]
async fn refreshing_the_latest_page_keeps_only_contiguous_socket_read_evidence() {
    use omp_core::collaboration::{PAGE, attention::{ReadRange, AttentionResponse}};
    let listener = listener().await;
    let mut f = Fixture::new(&listener);
    let workspace = f.workspace();
    let chat = f.chat(&workspace, "History");
    for i in 0..PAGE * 2 + 1 {
        submit(&f.shared, &mut f.owner, &chat, &id(), Permission::Discuss, Input::People { text: format!("Note {i}") }).unwrap();
    }
    let AccessResponse::Catalog { workspaces } = access(&f.shared, &mut f.owner, AccessAction::Catalog {}) else { panic!() };
    assert!(workspaces[0].activity.is_empty(), "own notes are not unread");
    let newest = page(&f.shared, &mut f.owner, &chat);
    let before = |sequence| Action::Page {
        chat_id: chat.chat_id.clone(), stamp: chat.stamp(Permission::Read).unwrap(),
        before: Some(omp_core::collaboration::access::HistoryTip { sequence, ..newest.tip }),
    };
    let seen = || Action::Attention { action: AttentionAction::ReadThrough {
        chat_id: chat.chat_id.clone(), range: ReadRange { first: 1, through: newest.tip.sequence },
    } };
    request(&f.shared, &mut f.owner, before(1)).unwrap();
    assert!(matches!(request(&f.shared, &mut f.owner, seen()), Err(Error::Stale)));
    request(&f.shared, &mut f.owner, before(newest.older.unwrap().sequence)).unwrap();
    page(&f.shared, &mut f.owner, &chat);
    let mut other = socket(f.owner.token.clone());
    assert!(matches!(request(&f.shared, &mut other, seen()), Err(Error::Stale)));
    assert!(matches!(request(&f.shared, &mut f.owner, seen()),
        Ok(Reply::Attention { response: AttentionResponse::Read { through } }) if through == newest.tip.sequence));
}

#[tokio::test]
#[ignore = "requires a pinned restricted writer and Linux namespace support"]
async fn joined_calls_keep_authored_context_isolated_and_never_replay_a_lost_reply() {
    LocalSet::new().run_until(async {
        timeout(TEST_TIMEOUT, joined_calls()).await.expect("joined collaboration timed out");
    }).await;
}

#[tokio::test]
#[ignore = "requires a pinned restricted writer and Linux namespace support"]
async fn stop_retains_only_confirmed_output_and_holds_the_next_prompt_across_restart() {
    for (prefix, confirm) in [(true, true), (false, true), (true, false)] {
        timeout(TEST_TIMEOUT, stop_stream(prefix, confirm)).await.expect("stop timed out");
    }
}

async fn stop_stream(prefix: bool, confirm: bool) {
    let listener = listener().await;
    let mut f = Fixture::new(&listener);
    let workspace = f.workspace();
    let chat = f.chat(&workspace, "Release notes");
    let owner_id = f.owner_id.clone();
    let revision = f.allowance(&chat, &owner_id);
    let first = id();
    let second = id();
    let stop = id();
    submit(&f.shared, &mut f.owner, &chat, &first, Permission::Prompt, prompt(ALPHA, revision)).unwrap();
    submit(&f.shared, &mut f.owner, &chat, &second, Permission::Prompt, prompt(SECOND, revision)).unwrap();
    let shared = &f.shared;
    let owner = &mut f.owner;
    let control = async {
        let mut req = ModelRequest::read(&listener).await;
        req.context(&[("user", &owner_id, "Mira", ALPHA)]);
        if prefix {
            req.frame(json!({"type":"delta","text":FINAL})).await.unwrap();
            while page(shared, owner, &chat).partial.is_none() { sleep(Duration::from_millis(5)).await; }
        }
        let snapshot = page(shared, owner, &chat);
        let input = Input::Interrupt { run_id: snapshot.run_id.unwrap(), tip: snapshot.tip };
        assert_eq!(submit(shared, owner, &chat, &stop, Permission::Manage, input).unwrap().disposition, D::Stopping);
        assert_eq!(req.stream.read(&mut [0]).await.unwrap(), 0, "missing cancellation signal");
        assert_eq!(outcome(shared, owner, &chat.chat_id, &stop).unwrap().disposition, D::Stopping);
        assert!(page(shared, owner, &chat).partial.is_none());
        if confirm {
            req.frame(json!({"type":"delta","text":"late-marker"})).await.unwrap();
            req.reply(json!({"type":"interrupted"})).await.unwrap();
        }
    };
    let (result, ()) = tokio::join!(dispatch::drive(shared, &chat.chat_id), control);
    assert_eq!(result.is_ok(), confirm);
    let mut f = f.reopen();
    f.shared.borrow_mut().recover().unwrap();
    let held = page(&f.shared, &mut f.owner, &chat);
    assert!(held.paused && held.partial.is_none());
    let disposition = if confirm { D::Interrupted } else { D::Unconfirmed };
    for op in [&first, &stop] {
        assert_eq!(outcome(&f.shared, &mut f.owner, &chat.chat_id, op).unwrap().disposition, disposition);
    }
    assert_eq!(held.queue.last().unwrap().id, second);
    let replies: Vec<_> = held.events.iter().filter(|e| e.destination == Destination::Reply).collect();
    assert_eq!(replies.len(), usize::from(prefix && confirm));
    if let Some(reply) = replies.first() {
        assert_eq!(reply.text, FINAL);
        assert_eq!(reply.parent.as_ref(), Some(&first));
        assert_eq!(reply.disposition, D::Interrupted);
    }
    assert!(dispatch::drive(&f.shared, &chat.chat_id).await.is_err());
    let resume = submit(&f.shared, &mut f.owner, &chat, &id(), Permission::Manage, Input::Resume { tip: held.tip });
    if !confirm {
        assert!(resume.is_err());
        assert!(timeout(Duration::from_millis(25), listener.accept()).await.is_err());
        return;
    }
    resume.unwrap();
    let recording = async {
        let req = ModelRequest::read(&listener).await;
        let mut expected = vec![("user", owner_id.as_str(), "Mira", ALPHA)];
        if prefix { expected.push(("assistant", chat.agent.agent_id.as_str(), "Rowan", FINAL)); }
        expected.push(("user", &owner_id, "Mira", SECOND));
        req.context(&expected);
        req.reply(json!({"type":"final","text":SECOND_FINAL})).await.unwrap();
    };
    let (result, ()) = tokio::join!(dispatch::drive(&f.shared, &chat.chat_id), recording);
    result.unwrap();
    assert_eq!(outcome(&f.shared, &mut f.owner, &chat.chat_id, &second).unwrap().disposition, D::Completed);
}

async fn joined_calls() {
    let listener = listener().await;
    let mut f = Fixture::new(&listener);
    let workspace = f.workspace();
    let alpha = f.chat(&workspace, "Release notes");
    let beta = f.chat(&workspace, "Launch review");
    let owner_id = f.owner_id.clone();
    let alpha_revision = f.allowance(&alpha, &owner_id);
    let beta_revision = f.allowance(&beta, &owner_id);
    let alpha_op = id();
    let beta_op = id();
    let answer_op = id();
    let second_op = id();
    let shared = &f.shared;
    let owner = &mut f.owner;
    let first = submit(shared, owner, &alpha, &alpha_op, Permission::Prompt, prompt(ALPHA, alpha_revision)).unwrap();
    assert_eq!(first.disposition, D::Waiting);
    let repeated = submit(shared, owner, &alpha, &alpha_op, Permission::Prompt, prompt(ALPHA, alpha_revision)).unwrap();
    assert!(first == repeated);
    submit(shared, owner, &beta, &beta_op, Permission::Prompt, prompt(BETA, beta_revision)).unwrap();

    let recording = async {
        let mut calls = Vec::new();
        let req = ModelRequest::read(&listener).await;
        req.context(&[("user", &owner_id, "Mira", ALPHA)]);
        assert_eq!(req.body["meta"]["payer_id"], owner_id);
        calls.push(req.body["meta"]["call_id"].clone());
        req.reply(json!({"type":"question", "text":QUESTION, "choices":[CHOSEN, UNCHOSEN]})).await.unwrap();

        let req = ModelRequest::read(&listener).await;
        req.context(&[
            ("user", &owner_id, "Mira", ALPHA),
            ("assistant", &alpha.agent.agent_id, "Rowan", QUESTION),
            ("user", &owner_id, "Mira", CHOSEN),
        ]);
        assert_eq!(req.body["meta"]["payer_id"], owner_id);
        calls.push(req.body["meta"]["call_id"].clone());
        req.reply(json!({"type":"final", "text":FINAL})).await.unwrap();

        let req = ModelRequest::read(&listener).await;
        req.context(&[("user", &owner_id, "Mira", BETA)]);
        calls.push(req.body["meta"]["call_id"].clone());
        drop(req); // The peer received the entire request but lost the result.

        let req = ModelRequest::read(&listener).await;
        req.context(&[
            ("user", &owner_id, "Mira", ALPHA),
            ("assistant", &alpha.agent.agent_id, "Rowan", QUESTION),
            ("user", &owner_id, "Mira", CHOSEN),
            ("assistant", &alpha.agent.agent_id, "Rowan", FINAL),
            ("user", &owner_id, "Mira", SECOND),
        ]);
        calls.push(req.body["meta"]["call_id"].clone());
        req.reply(json!({"type":"final", "text":SECOND_FINAL})).await.unwrap();
        assert!(calls.iter().enumerate().all(|(i, call)| !calls[..i].contains(call)));
    };

    let work = async {
        let answer = async {
            let question = offered_question(shared, owner, &alpha).await;
            assert_eq!(question.text, QUESTION);
            let AccessResponse::Catalog { workspaces } = access(shared, owner, AccessAction::Catalog {}) else { panic!() };
            assert_eq!(workspaces[0].activity.get(&alpha.chat_id), Some(&omp_core::collaboration::access::ChatActivity::Answer));
            assert_eq!(question.choices.iter().map(|c| c.text.as_str()).collect::<Vec<_>>(), [CHOSEN, UNCHOSEN]);
            submit(shared, owner, &alpha, &id(), Permission::Discuss, Input::People { text: PEOPLE.into() }).unwrap();
            let answer = |version| Input::Answer {
                run_id: question.run_id.clone(), question_id: question.id.clone(), version,
                choice_id: question.choices[0].id.clone(),
            };
            assert_eq!(submit(shared, owner, &alpha, &id(), Permission::Answer, answer(question.version + 1)).err(), Some(Error::Stale));
            let pending = submit(shared, owner, &alpha, &answer_op, Permission::Answer, answer(question.version)).unwrap();
            assert_eq!(pending.disposition, D::AnswerPending);
            let repeated = submit(shared, owner, &alpha, &answer_op, Permission::Answer, answer(question.version)).unwrap();
            assert!(pending == repeated);
            assert_eq!(submit(shared, owner, &alpha, &id(), Permission::Answer, answer(question.version)).err(), Some(Error::Conflict));
        };
        let (driven, ()) = tokio::join!(dispatch::drive(shared, &alpha.chat_id), answer);
        driven.unwrap();
        assert_eq!(outcome(shared, owner, &alpha.chat_id, &alpha_op).unwrap().disposition, D::Completed);
        assert_eq!(outcome(shared, owner, &alpha.chat_id, &answer_op).unwrap().disposition, D::Consumed);

        let _ = dispatch::drive(shared, &beta.chat_id).await;
        assert_eq!(outcome(shared, owner, &beta.chat_id, &beta_op).unwrap().disposition, D::Unconfirmed);
        let beta_page = page(shared, owner, &beta);
        assert!(beta_page.paused);
        assert!(beta_page.events.iter().all(|event| event.destination != Destination::Reply));

        let funding_revision = page(shared, owner, &alpha).funding_revision;
        submit(shared, owner, &alpha, &second_op, Permission::Prompt, prompt(SECOND, funding_revision)).unwrap();
        dispatch::drive(shared, &alpha.chat_id).await.unwrap();
        let page = page(shared, owner, &alpha);
        for (destination, expected) in [
            (Destination::Agent, ALPHA), (Destination::Answer, CHOSEN), (Destination::People, PEOPLE),
            (Destination::Reply, FINAL), (Destination::Reply, SECOND_FINAL),
        ] {
            assert_eq!(page.events.iter().filter(|event| event.destination == destination && event.text == expected).count(), 1);
        }
    };

    tokio::join!(recording, work);
    let mut f = f.reopen();
    assert_eq!(outcome(&f.shared, &mut f.owner, &beta.chat_id, &beta_op).unwrap().disposition, D::Unconfirmed);
    let _ = dispatch::drive(&f.shared, &beta.chat_id).await;
    assert!(timeout(Duration::from_millis(25), listener.accept()).await.is_err(), "unexpected model replay");
}

#[tokio::test]
#[ignore = "requires a pinned restricted writer and Linux namespace support"]
async fn joined_recovery_fences_an_answer_claimed_before_consumption() {
    timeout(TEST_TIMEOUT, recover_claimed_answer()).await.expect("joined answer recovery timed out");
}

async fn recover_claimed_answer() {
    use omp_core::collaboration::attention::{AlertKind, AttentionResponse};
    let listener = listener().await;
    let mut f = Fixture::new(&listener);
    let workspace = f.workspace();
    let interrupted = f.chat(&workspace, "Release notes");
    let independent = f.chat(&workspace, "Launch review");
    let owner_id = f.owner_id.clone();
    let revision = f.allowance(&interrupted, &owner_id);
    let independent_revision = f.allowance(&independent, &owner_id);
    let prompt_op = id();
    let answer_op = id();
    submit(&f.shared, &mut f.owner, &interrupted, &prompt_op, Permission::Prompt, prompt(ALPHA, revision)).unwrap();

    let (question, alert_id) = {
        let driver = dispatch::drive(&f.shared, &interrupted.chat_id);
        tokio::pin!(driver);
        tokio::select! {
            biased;
            claimed = async {
                let req = ModelRequest::read(&listener).await;
                req.context(&[("user", &owner_id, "Mira", ALPHA)]);
                req.reply(json!({"type":"question", "text":QUESTION, "choices":[CHOSEN, UNCHOSEN]})).await.unwrap();
                let question = offered_question(&f.shared, &mut f.owner, &interrupted).await;
                let Reply::Attention { response: AttentionResponse::Inbox { items } } =
                    request(&f.shared, &mut f.owner, Action::Attention { action: AttentionAction::Inbox {} }).unwrap()
                else { panic!("expected a question alert") };
                let [item] = items.as_slice() else { panic!("expected just one question alert") };
                assert_eq!(item.kind, AlertKind::Question);
                let receipt = submit(&f.shared, &mut f.owner, &interrupted, &answer_op, Permission::Answer, answer_for(&question, 0)).unwrap();
                assert_eq!((receipt.disposition, receipt.sequence), (D::AnswerPending, None));
                let snapshot = page(&f.shared, &mut f.owner, &interrupted);
                assert!(snapshot.question.unwrap().pending);
                assert!(snapshot.events.iter().all(|event| event.destination != Destination::Answer));
                (question, item.item_id.clone())
            } => claimed,
            result = &mut driver => panic!("writer stopped before an answer was claimed: {result:?}"),
        }
        // Drop the controller without polling it again or running its normal exit path.
    };
    let mut f = f.reopen();
    assert_eq!(outcome(&f.shared, &mut f.owner, &interrupted.chat_id, &answer_op).unwrap().disposition, D::AnswerPending);
    f.shared.borrow_mut().recover().unwrap();
    // Check the recovered decision from disk, not just from the recovery process's memory.
    let mut f = f.reopen();
    f.shared.borrow_mut().recover().unwrap();
    let snapshot = page(&f.shared, &mut f.owner, &interrupted);
    assert!(snapshot.paused && snapshot.question.is_none() && snapshot.partial.is_none());
    assert_eq!(snapshot.events.iter().filter(|event| event.destination == Destination::Question).count(), 1);
    assert!(snapshot.events.iter().all(|event| !matches!(event.destination, Destination::Answer | Destination::Reply)));
    assert_eq!(outcome(&f.shared, &mut f.owner, &interrupted.chat_id, &prompt_op).unwrap().disposition, D::Unconfirmed);
    let retry = submit(&f.shared, &mut f.owner, &interrupted, &answer_op, Permission::Answer, answer_for(&question, 0)).unwrap();
    assert_eq!((retry.disposition, retry.sequence), (D::Unconfirmed, None));
    assert_eq!(submit(&f.shared, &mut f.owner, &interrupted, &id(), Permission::Answer, answer_for(&question, 0)).err(), Some(Error::Stale));
    assert_eq!(submit(&f.shared, &mut f.owner, &interrupted, &id(), Permission::Manage, Input::Resume { tip: snapshot.tip }).err(), Some(Error::Stale));
    assert_eq!(request(&f.shared, &mut f.owner, Action::Attention { action: AttentionAction::Open { item_id: alert_id } }).err(), Some(Error::Unavailable));
    assert_eq!(dispatch::drive(&f.shared, &interrupted.chat_id).await.err(), Some(Error::Held));

    let independent_op = id();
    submit(&f.shared, &mut f.owner, &independent, &independent_op, Permission::Prompt, prompt(BETA, independent_revision)).unwrap();
    let record = async {
        let req = ModelRequest::read(&listener).await;
        req.context(&[("user", &owner_id, "Mira", BETA)]);
        req.reply(json!({"type":"final", "text":"Independent reply"})).await.unwrap();
    };
    let (driven, ()) = tokio::join!(dispatch::drive(&f.shared, &independent.chat_id), record);
    driven.unwrap();
    assert_eq!(outcome(&f.shared, &mut f.owner, &independent.chat_id, &independent_op).unwrap().disposition, D::Completed);
    let pending = listener.into_std().unwrap().accept().err().map(|err| err.kind());
    assert_eq!(pending, Some(std::io::ErrorKind::WouldBlock), "unexpected model connection after recovery");
}

#[tokio::test]
#[ignore = "requires a pinned restricted writer and Linux namespace support"]
async fn joined_losing_answer_right_preserves_another_readers_pending_answer() {
    timeout(TEST_TIMEOUT, joined_answer_right_cutoff()).await.expect("joined answer-right cutoff timed out");
}

async fn joined_answer_right_cutoff() {
    use AccessAction::*;

    let listener = listener().await;
    let mut f = Fixture::new(&listener);
    let workspace = f.workspace();
    let chat = f.chat(&workspace, "Release notes");
    let credential = join_guest(&mut f, &workspace);
    let guest_id = credential.device.person_id;
    let mut guest = socket(credential.token);
    let preview = share_offer(&mut f, &chat, &guest_id, ChatRights { answer: true, ..ChatRights::READ });
    let AccessResponse::Chat { chat: guest_chat, readers } = access(&f.shared, &mut guest, AcceptShare {
        chat_id: chat.chat_id.clone(), offer_id: preview.preview_id,
    }) else { panic!("expected an answer grant") };
    let grant = readers.iter().find(|r| r.person_id == guest_id).unwrap().grant_generation;
    let AccessResponse::Chat { chat, .. } = access(&f.shared, &mut f.owner, OpenChat { chat_id: chat.chat_id })
    else { panic!("expected the owner's current chat stamp") };
    let owner_id = f.owner_id.clone();
    let revision = f.allowance(&chat, &owner_id);
    let answer_op = id();
    submit(&f.shared, &mut f.owner, &chat, &id(), Permission::Prompt, prompt(ALPHA, revision)).unwrap();

    let shared = &f.shared;
    let owner = &mut f.owner;
    let record = async {
        let first = ModelRequest::read(&listener).await;
        first.context(&[("user", &owner_id, "Mira", ALPHA)]);
        first.reply(json!({"type":"question", "text":QUESTION, "choices":[CHOSEN, UNCHOSEN]})).await.unwrap();
        let next = ModelRequest::read(&listener).await;
        next.context(&[
            ("user", &owner_id, "Mira", ALPHA),
            ("assistant", &chat.agent.agent_id, "Rowan", QUESTION),
            ("user", &owner_id, "Mira", CHOSEN),
        ]);
        next.reply(json!({"type":"final", "text":FINAL})).await.unwrap();
    };
    let cutoff = async {
        let question = offered_question(shared, owner, &chat).await;
        assert_eq!(page(shared, &mut guest, &guest_chat).question.unwrap().choices.len(), 2);
        let pending = submit(shared, owner, &chat, &answer_op, Permission::Answer, answer_for(&question, 0)).unwrap();
        assert_eq!(pending.disposition, D::AnswerPending);
        // Keep this reader in the audience; only their right to answer changes.
        access(shared, owner, RevokeChatRights {
            chat_id: chat.chat_id.clone(), person_id: guest_id, grant_generation: grant, retain: ChatRights::READ,
        });
        assert_eq!(submit(shared, &mut guest, &guest_chat, &id(), Permission::Answer, answer_for(&question, 1)).err(), Some(Error::Unavailable));
        let guest_question = page(shared, &mut guest, &guest_chat).question.unwrap();
        assert_eq!(guest_question.id, question.id);
        assert!(guest_question.choices.is_empty());
        let still_pending = outcome(shared, owner, &chat.chat_id, &answer_op).unwrap();
        assert!(still_pending == pending, "revoking someone else's answer right canceled the owner's claim");
    };
    let (driven, (), ()) = tokio::join!(dispatch::drive(shared, &chat.chat_id), record, cutoff);
    driven.unwrap();
    let receipt = outcome(shared, owner, &chat.chat_id, &answer_op).unwrap();
    assert_eq!(receipt.disposition, D::Consumed);
    let view = page(shared, &mut guest, &guest_chat);
    let mut answers = view.events.iter().filter(|event| event.destination == Destination::Answer);
    let answer = answers.next().unwrap();
    assert_eq!((answer.text.as_str(), Some(answer.sequence)), (CHOSEN, receipt.sequence));
    assert!(answers.next().is_none());
    let pending = listener.into_std().unwrap().accept().err().map(|err| err.kind());
    assert_eq!(pending, Some(std::io::ErrorKind::WouldBlock), "unexpected model connection after answer-right cutoff");
}

#[tokio::test]
#[ignore = "requires a pinned restricted writer and Linux namespace support"]
async fn joined_guest_scope_and_revocation_fence_live_model_output() {
    LocalSet::new().run_until(async {
        timeout(TEST_TIMEOUT, joined_guest()).await.expect("joined collaboration timed out");
    }).await;
}

async fn joined_guest() {
    use AccessAction::*;
    const SHARED_NOTE: &str = "published-shared-note";
    const PRIVATE_NOTE: &str = "never-shared-note";
    const GUEST_PROMPT: &str = "funded-guest-prompt";
    const LATE_REPLY: &str = "revoked-agent-text";

    let listener = listener().await;
    let mut f = Fixture::new(&listener);
    let workspace = f.workspace();
    let shared_chat = f.chat(&workspace, "Release notes");
    let private_chat = f.chat(&workspace, "Launch review");
    let private_op = id();
    submit(&f.shared, &mut f.owner, &private_chat, &private_op, Permission::Discuss, Input::People { text: PRIVATE_NOTE.into() }).unwrap();
    let credential = join_guest(&mut f, &workspace);
    let guest_id = credential.device.person_id;
    let mut guest = socket(credential.token);
    assert_eq!(request(&f.shared, &mut guest, page_action(&shared_chat)).err(), Some(Error::Unavailable));

    let stale = share_offer(&mut f, &shared_chat, &guest_id, ChatRights::ALL);
    submit(&f.shared, &mut f.owner, &shared_chat, &id(), Permission::Discuss, Input::People { text: SHARED_NOTE.into() }).unwrap();
    let accept = |offer_id: String| AcceptShare { chat_id: shared_chat.chat_id.clone(), offer_id };
    assert_eq!(request(&f.shared, &mut guest, Action::Access { action: accept(stale.preview_id) }).err(), Some(Error::Unavailable));
    let preview = share_offer(&mut f, &shared_chat, &guest_id, ChatRights::ALL);
    let AccessResponse::ShareOffer { preview: offered, .. } = access(&f.shared, &mut guest,
        ReadShareOffer { chat_id: shared_chat.chat_id.clone(), offer_id: preview.preview_id.clone() })
    else { panic!("expected offered history terms") };
    assert_eq!(offered, preview);
    let AccessResponse::Chat { chat: guest_chat, readers } = access(&f.shared, &mut guest, accept(preview.preview_id))
    else { panic!("expected exactly one shared chat") };
    let grant = readers.iter().find(|r| r.person_id == guest_id).unwrap().grant_generation;
    assert!(page(&f.shared, &mut guest, &guest_chat).events.iter().any(|e| e.text == SHARED_NOTE));
    let AccessResponse::Catalog { workspaces } = access(&f.shared, &mut guest, Catalog {})
    else { panic!("expected filtered catalog") };
    assert_eq!(workspaces.len(), 1);
    assert_eq!(workspaces[0].chats.iter().map(|c| c.chat_id.as_str()).collect::<Vec<_>>(), [guest_chat.chat_id.as_str()]);
    assert_eq!(workspaces[0].activity.len(), 1);
    assert_eq!(workspaces[0].activity[&guest_chat.chat_id], omp_core::collaboration::access::ChatActivity::Unread);
    let through = page(&f.shared, &mut guest, &guest_chat).tip.sequence;
    request(&f.shared, &mut guest, Action::Attention { action: AttentionAction::MarkRead {
        chat_id: guest_chat.chat_id.clone(), through,
    } }).unwrap();
    let AccessResponse::Catalog { workspaces } = access(&f.shared, &mut guest, Catalog {}) else { panic!() };
    assert!(workspaces[0].activity.is_empty());
    let AccessResponse::Agent { chats, .. } = access(&f.shared, &mut guest, InspectAgent { agent_id: guest_chat.agent.agent_id.clone() })
    else { panic!("expected a filtered agent result") };
    assert_eq!(chats.iter().map(|c| c.chat_id.as_str()).collect::<Vec<_>>(), [guest_chat.chat_id.as_str()]);
    for hidden in [&private_chat.chat_id, &id()] {
        assert_eq!(request(&f.shared, &mut guest, Action::Access { action: OpenChat { chat_id: hidden.clone() } }).err(), Some(Error::Unavailable));
        assert_eq!(outcome(&f.shared, &mut guest, hidden, &private_op).err(), Some(Error::Unavailable));
    }
    assert_eq!(request(&f.shared, &mut guest, page_action(&private_chat)).err(), Some(Error::Unavailable));

    let AccessResponse::Chat { chat: owner_chat, .. } = access(&f.shared, &mut f.owner, OpenChat { chat_id: guest_chat.chat_id.clone() })
    else { panic!("expected current owner grant") };
    let funding_revision = f.allowance(&owner_chat, &guest_id);
    let Reply::Funding { revision, .. } = request(&f.shared, &mut f.owner, Action::Funding {
        expected_revision: funding_revision,
        action: FundingAction::PinPayer { chat_id: guest_chat.chat_id.clone(), payer_id: Some(f.owner_id.clone()) },
    }).unwrap() else { panic!("expected pinned sponsor") };
    let prompt_id = id();
    assert_eq!(submit(&f.shared, &mut guest, &guest_chat, &prompt_id, Permission::Prompt, prompt(GUEST_PROMPT, revision)).unwrap().disposition, D::Waiting);

    let shared = &f.shared;
    let owner = &mut f.owner;
    let owner_id = &f.owner_id;
    let (seen, observed) = oneshot::channel();
    let (send_late, revoked) = oneshot::channel();
    let recording = async {
        let mut req = ModelRequest::read(&listener).await;
        req.context(&[("user", &guest_id, "Jules", GUEST_PROMPT)]);
        assert_eq!(req.body["meta"]["payer_id"], owner_id.as_str());
        req.frame(json!({"type":"delta", "text":"revoked-"})).await.unwrap();
        req.frame(json!({"type":"delta", "text":"agent"})).await.unwrap();
        seen.send(()).unwrap();
        revoked.await.unwrap();
        if let Err(error) = req.reply(json!({"type":"final", "text":LATE_REPLY})).await {
            assert!(matches!(error.kind(), std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset));
        }
    };
    let revoke = async {
        observed.await.unwrap();
        loop {
            let snapshot = page(shared, &mut guest, &guest_chat);
            if let Some(prefix) = snapshot.partial && prefix.version == 2 {
                assert_eq!(prefix.text, "revoked-agent");
                assert_eq!(snapshot.run_id.as_ref(), Some(&prefix.run_id));
                assert!(!snapshot.events.iter().any(|e| e.text.contains("revoked-agent")));
                break;
            }
            sleep(Duration::from_millis(5)).await;
        }
        access(shared, owner, RevokeChatRights {
            chat_id: guest_chat.chat_id.clone(), person_id: guest_id.clone(), grant_generation: grant, retain: ChatRights::default(),
        });
        assert_eq!(request(shared, &mut guest, page_action(&guest_chat)).err(), Some(Error::Unavailable));
        assert_eq!(outcome(shared, &mut guest, &guest_chat.chat_id, &prompt_id).err(), Some(Error::Unavailable));
        assert!(shared.borrow().partial(&guest_chat.chat_id, now()).is_none());
        send_late.send(()).unwrap();
    };
    let (_, (), ()) = tokio::join!(dispatch::drive(shared, &guest_chat.chat_id), recording, revoke);
    let AccessResponse::Catalog { workspaces } = access(&f.shared, &mut guest, Catalog {})
    else { panic!("expected workspace membership without a chat grant") };
    assert_eq!(workspaces.len(), 1);
    assert!(workspaces[0].chats.is_empty());
    let AccessResponse::Chat { chat: current, .. } = access(&f.shared, &mut f.owner, OpenChat { chat_id: owner_chat.chat_id })
    else { panic!("expected the owner to retain read access") };
    let current_page = page(&f.shared, &mut f.owner, &current);
    assert!(current_page.events.iter().all(|e| e.destination != Destination::Reply && e.text != LATE_REPLY));
    assert!(current_page.partial.is_none());
    assert!(current_page.events.iter().any(|e| e.text == GUEST_PROMPT && e.disposition != D::Completed));
    let _ = dispatch::drive(&f.shared, &current.chat_id).await;
    assert!(timeout(Duration::from_millis(25), listener.accept()).await.is_err(), "untrusted turn replayed after revoke");
}
