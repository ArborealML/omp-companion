use super::*;
use AttentionAction::*;
use AttentionResponse::{Opened, Read, Updated};

const STUDIO: &str = "studio-chat";
const HOME: &str = "home-chat";
const MIRA: Actor<'static> = actor("mira", "laptop", ChatRights::ALL);
const MIRA_PHONE: Actor<'static> = actor("mira", "phone", ChatRights::ALL);
const JULES: Actor<'static> = actor("jules", "phone", ChatRights::ALL);
const ROWAN: Actor<'static> = actor("rowan", "laptop", ChatRights::READ);

const fn actor<'a>(person_id: &'a str, device_id: &'a str, rights: ChatRights) -> Actor<'a> {
    Actor { person_id, device_id, can_manage: false, rights }
}

fn reader(person_id: &str, rights: ChatRights) -> Reader {
    Reader { person_id: person_id.into(), rights, grant_generation: 1 }
}

fn chat<'a>(chat_id: &'a str, readers: &'a [Reader]) -> ChatScope<'a> {
    ChatScope { chat_id, readers }
}

fn studio_readers() -> [Reader; 3] {
    [reader("mira", ChatRights::ALL), reader("jules", ChatRights::ALL), reader("rowan", ChatRights::READ)]
}

fn invalidation(person_id: &str, lost_rights: ChatRights) -> ChatInvalidation {
    ChatInvalidation {
        chat_id: STUDIO.into(), person_id: person_id.into(), audience_revision: 2,
        audience_changed: lost_rights.read, access_revision: 2, lost_rights,
    }
}

struct Client<'a> {
    actor: Actor<'a>,
    socket_id: &'a str,
    foreground: bool,
}

fn view<'a>(actor: Actor<'a>, socket_id: &'a str) -> Client<'a> {
    Client { actor, socket_id, foreground: true }
}

fn listener(actor: Actor<'_>) -> Client<'_> {
    Client { actor, socket_id: "alerts", foreground: false }
}

#[derive(Default)]
struct Fixture {
    state: AttentionState,
    presence: PresenceState,
}

impl Fixture {
    fn send(&mut self, client: Client<'_>, now: i64, action: AttentionAction, scopes: &[ChatScope<'_>]) -> Result<AttentionResponse> {
        self.send_validated(client, now, action, scopes, None)
    }

    fn send_validated(&mut self, client: Client<'_>, now: i64, action: AttentionAction, scopes: &[ChatScope<'_>], validated_range: Option<ReadRange>) -> Result<AttentionResponse> {
        self.state.apply(&mut self.presence, client.actor, now, action, scopes, AttentionFacts {
            socket_id: client.socket_id, foreground: client.foreground, validated_range,
        })
    }

    fn roster(&mut self, who: Actor<'_>, now: i64, scope: ChatScope<'_>) -> Vec<(String, bool)> {
        let AttentionResponse::Participants { readers } = self.send(listener(who), now,
            Participants { chat_id: scope.chat_id.into() }, &[scope]).unwrap() else { panic!("not a roster") };
        readers.into_iter().map(|person| (person.person_id, person.present)).collect()
    }

    fn inbox(&mut self, who: Actor<'_>, now: i64, action: AttentionAction, scopes: &[ChatScope<'_>]) -> Vec<InboxItem> {
        let AttentionResponse::Inbox { items } = self.send(listener(who), now, action, scopes).unwrap()
            else { panic!("not an Inbox") };
        items
    }

    fn request(&mut self, client: Client<'_>, now: i64, scope: ChatScope<'_>, recipient_id: &str) -> Result<AttentionResponse> {
        self.send(client, now, RequestJoin { chat_id: scope.chat_id.into(), recipient_id: recipient_id.into() }, &[scope])
    }

    fn restart(&mut self) {
        let bytes = serde_json::to_vec(&self.state).unwrap();
        self.state = serde_json::from_slice(&bytes).unwrap();
        self.presence = PresenceState::default();
    }
}

fn renew(chat_id: &str) -> AttentionAction {
    RenewPresence { chat_id: chat_id.into() }
}

fn open(item: &InboxItem) -> AttentionAction {
    Open { item_id: item.item_id.clone() }
}

fn dismiss(item: &InboxItem) -> AttentionAction {
    Dismiss { item_id: item.item_id.clone() }
}

fn question(version: u64) -> AlertCause {
    AlertCause::Question { question_id: "question".into(), version }
}

#[test]
fn presence_counts_people_not_devices_and_fences_sockets() {
    let readers = studio_readers();
    let home_readers = [reader("mira", ChatRights::ALL)];
    let studio = chat(STUDIO, &readers);
    let home = chat(HOME, &home_readers);
    let mut f = Fixture::default();
    assert_eq!(f.send(listener(MIRA), 100, renew(STUDIO), &[studio]), Err(Unavailable));
    assert_eq!(f.send(view(MIRA, "desktop"), 100, renew(STUDIO), &[studio]), Ok(Updated {}));
    assert_eq!(f.send(view(MIRA_PHONE, "phone"), 101, renew(STUDIO), &[studio]), Ok(Updated {}));
    assert_eq!(f.send(view(MIRA, "desktop"), 102, renew(HOME), &[home]), Ok(Updated {}));
    assert_eq!(f.send(view(JULES, "desktop"), 103, renew(STUDIO), &[studio]), Err(Unavailable));
    assert_eq!(f.send(view(JULES, "desktop"), 103, Participants { chat_id: HOME.into() }, &[home]), Err(Unavailable));
    assert_eq!(f.roster(ROWAN, 103, studio), [("mira".into(), true), ("jules".into(), false), ("rowan".into(), false)]);
    f.presence.revoke_device("mira", "phone");
    f.presence.disconnect(MIRA_PHONE, "desktop");
    assert_eq!(f.roster(ROWAN, 104, studio)[0], ("mira".into(), true));
    assert_eq!(f.send(view(MIRA, "desktop"), 105, Leave { chat_id: HOME.into() }, &[home]), Ok(Updated {}));
    assert_eq!(f.roster(MIRA, 105, home), [("mira".into(), false)]);
    assert_eq!(f.roster(ROWAN, 129, studio)[0], ("mira".into(), true));
    assert_eq!(f.roster(ROWAN, 130, studio)[0], ("mira".into(), false));
    f.presence.expire(130);
    assert_eq!(f.send(view(MIRA_PHONE, "reconnect"), 131, renew(STUDIO), &[studio]), Ok(Updated {}));
    f.presence.disconnect(MIRA, "desktop");
    assert_eq!(f.roster(ROWAN, 132, studio)[0], ("mira".into(), true));
    f.restart();
    assert_eq!(f.roster(ROWAN, 133, studio)[0], ("mira".into(), false));
}

#[test]
fn read_advances_only_over_proven_ranges_and_merges_across_devices() {
    let readers = studio_readers();
    let studio = chat(STUDIO, &readers);
    let home = chat(HOME, &readers);
    let mut f = Fixture::default();
    let read = |chat_id: &str| ReadState { chat_id: chat_id.into() };
    let seen = |first, through| ReadThrough { chat_id: STUDIO.into(), range: ReadRange { first, through } };
    assert_eq!(f.send_validated(view(MIRA, "desktop"), 1, seen(1, 9), &[studio], Some(ReadRange { first: 1, through: 8 })), Err(InvalidRange));
    assert_eq!(f.send_validated(listener(MIRA), 2, seen(1, 4), &[studio], Some(ReadRange { first: 1, through: 4 })), Err(Unavailable));
    assert_eq!(f.send_validated(view(MIRA, "desktop"), 2, seen(9, 12), &[studio], Some(ReadRange { first: 9, through: 12 })), Ok(Read { through: 0 }));
    assert_eq!(f.send_validated(view(MIRA_PHONE, "phone"), 3, seen(7, 10), &[studio], Some(ReadRange { first: 7, through: 10 })), Ok(Read { through: 0 }));
    assert_eq!(f.send_validated(view(MIRA, "desktop"), 4, seen(1, 5), &[studio], Some(ReadRange { first: 1, through: 5 })), Ok(Read { through: 5 }));
    f.restart();
    assert_eq!(f.send_validated(view(MIRA_PHONE, "phone"), 5, seen(5, 6), &[studio], Some(ReadRange { first: 5, through: 6 })), Ok(Read { through: 12 }));
    assert_eq!(f.send_validated(view(MIRA, "desktop"), 6, seen(1, 3), &[studio], Some(ReadRange { first: 1, through: 3 })), Ok(Read { through: 12 }));
    let mark = |through| MarkRead { chat_id: STUDIO.into(), through };
    assert_eq!(f.send(listener(MIRA), 7, mark(15), &[studio]), Err(InvalidRange));
    assert_eq!(f.send_validated(listener(MIRA), 8, mark(15), &[studio], Some(ReadRange { first: 1, through: 15 })), Ok(Read { through: 15 }));
    assert_eq!(f.send(listener(MIRA_PHONE), 9, read(STUDIO), &[studio]), Ok(Read { through: 15 }));
    assert_eq!(f.send(listener(JULES), 9, read(STUDIO), &[studio]), Ok(Read { through: 0 }));
    assert_eq!(f.send(listener(MIRA), 9, read(HOME), &[home]), Ok(Read { through: 0 }));
    assert_eq!(f.send(listener(MIRA), 9, read(STUDIO), &[home]), Err(Unavailable));
}

#[test]
fn join_interleavings_leave_one_or_no_outstanding_request() {
    let readers = studio_readers();
    let studio = chat(STUDIO, &readers);
    for entry_first in [false, true] {
        let mut f = Fixture::default();
        if entry_first {
            assert_eq!(f.send(view(JULES, "jules"), 1, renew(STUDIO), &[studio]), Ok(Updated {}));
        }
        assert_eq!(f.request(view(MIRA, "desktop"), 1, studio, "jules"), Ok(Updated {}));
        assert_eq!(f.request(view(MIRA_PHONE, "phone"), 1, studio, "jules"), Ok(Updated {}));
        let items = f.inbox(JULES, 1, Inbox {}, &[studio]);
        if entry_first {
            assert!(items.is_empty());
        } else {
            let [item] = items.as_slice() else { panic!("expected one join") };
            assert_eq!(item.kind, AlertKind::JoinRequested);
            assert_eq!(f.send(listener(MIRA), 1, open(item), &[studio]), Err(Unavailable));
            assert_eq!(f.send(listener(JULES), 1, open(item), &[studio]), Ok(Opened { chat_id: STUDIO.into() }));
            assert_eq!(f.send(view(JULES, "jules"), 1, renew(STUDIO), &[studio]), Ok(Updated {}));
            assert_eq!(f.send(listener(JULES), 1, open(item), &[studio]), Err(Unavailable));
        }
        f.presence.disconnect(JULES, "jules");
        assert!(f.inbox(JULES, 2, Inbox {}, &[studio]).is_empty());
    }
    let mut f = Fixture::default();
    assert_eq!(f.request(view(ROWAN, "rowan"), 1, studio, "jules"), Err(Unavailable));
    assert_eq!(f.request(view(MIRA, "desktop"), 1, studio, "absent-person"), Err(Unavailable));
    assert_eq!(f.request(view(actor("mira", "limited", ChatRights::READ), "limited"), 1, studio, "jules"), Err(Unavailable));
}

#[test]
fn dismiss_and_mute_follow_the_person_not_the_device() {
    let readers = studio_readers();
    let studio = chat(STUDIO, &readers);
    let home = chat(HOME, &readers);
    let mut f = Fixture::default();
    assert_eq!(f.request(view(JULES, "jules"), 100, studio, "mira"), Ok(Updated {}));
    assert_eq!(f.request(view(JULES, "jules"), 100, home, "mira"), Ok(Updated {}));
    let items = f.inbox(MIRA, 101, Inbox {}, &[studio]);
    assert_eq!(items.len(), 1);
    assert_eq!(f.send(listener(JULES), 101, dismiss(&items[0]), &[studio]), Err(Unavailable));
    assert_eq!(f.send(listener(MIRA_PHONE), 101, dismiss(&items[0]), &[studio]), Ok(Updated {}));
    f.restart();
    assert!(f.inbox(MIRA, 102, Inbox {}, &[studio]).is_empty());
    assert_eq!(f.send(listener(MIRA), 102, open(&items[0]), &[studio]), Err(Unavailable));
    assert_eq!(f.send(listener(MIRA), 102, ReadState { chat_id: STUDIO.into() }, &[studio]), Ok(Read { through: 0 }));
    assert_eq!(f.inbox(MIRA, 102, Inbox {}, &[home]).len(), 1);
    assert_eq!(f.request(view(JULES, "jules"), 102, studio, "mira"), Ok(Updated {}));
    assert!(f.inbox(MIRA, 102, Inbox {}, &[studio]).is_empty());
    assert_eq!(f.send(listener(MIRA_PHONE), 130, SetMute { chat_id: STUDIO.into(), muted: true }, &[studio]), Ok(Updated {}));
    f.restart();
    assert_eq!(f.request(view(JULES, "jules"), 131, studio, "mira"), Ok(Updated {}));
    f.state.notify(studio, "mira", question(1), 132, 900).unwrap();
    assert!(f.inbox(MIRA, 132, Notifications {}, &[studio]).is_empty());
    assert_eq!(f.inbox(MIRA_PHONE, 132, Inbox {}, &[studio]).into_iter().map(|item| item.kind).collect::<Vec<_>>(), [AlertKind::Question]);
    assert_eq!(f.send(listener(MIRA), 133, SetMute { chat_id: STUDIO.into(), muted: false }, &[studio]), Ok(Updated {}));
    assert_eq!(f.inbox(MIRA, 133, Notifications {}, &[studio]).len(), 1);
    assert_eq!(f.inbox(MIRA, 400, Inbox {}, &[home]).len(), 0);
    f.state.expire(400);
    assert_eq!(f.request(view(JULES, "jules"), 400, home, "mira"), Ok(Updated {}));
    let [new_item] = f.inbox(MIRA, 400, Inbox {}, &[home]).try_into().unwrap();
    assert_eq!(f.send(listener(MIRA), 400, open(&new_item), &[studio, home]), Ok(Opened { chat_id: HOME.into() }));
}

#[test]
fn rate_limit_is_per_authenticated_person_across_devices_and_chats() {
    let readers = studio_readers();
    let mut f = Fixture::default();
    for name in ["chat-a", "chat-b", "chat-c", "chat-d"] {
        assert_eq!(f.request(view(MIRA, "desktop"), 100, chat(name, &readers), "jules"), Ok(Updated {}));
    }
    assert_eq!(f.request(view(MIRA_PHONE, "phone"), 100, chat("chat-a", &readers), "jules"), Ok(Updated {}));
    f.restart();
    assert_eq!(f.request(view(MIRA_PHONE, "phone"), 159, chat(HOME, &readers), "jules"), Err(RateLimited));
    assert_eq!(f.request(view(JULES, "jules"), 159, chat(HOME, &readers), "mira"), Ok(Updated {}));
    assert_eq!(f.request(view(MIRA_PHONE, "phone"), 160, chat(HOME, &readers), "jules"), Ok(Updated {}));
}

#[test]
fn question_settlement_wins_over_delayed_delivery_and_dismiss_is_not_settlement() {
    let readers = studio_readers();
    let studio = chat(STUDIO, &readers);
    let mut f = Fixture::default();
    assert_eq!(f.state.notify(studio, "rowan", question(1), 1, 30), Err(Unavailable));
    f.state.notify(studio, "mira", question(1), 1, 30).unwrap();
    f.state.notify(studio, "jules", question(1), 1, 30).unwrap();
    let [mira_item] = f.inbox(MIRA, 1, Inbox {}, &[studio]).try_into().unwrap();
    let [jules_item] = f.inbox(JULES, 1, Inbox {}, &[studio]).try_into().unwrap();
    assert_ne!(mira_item.item_id, jules_item.item_id);
    assert_eq!(f.send(view(JULES, "jules"), 2, renew(STUDIO), &[studio]), Ok(Updated {}));
    assert!(f.inbox(JULES, 2, Notifications {}, &[studio]).is_empty());
    assert_eq!(f.inbox(JULES, 2, Inbox {}, &[studio]), [InboxItem { item_id: jules_item.item_id.clone(), kind: AlertKind::Question }]);
    assert!(f.inbox(actor("jules", "limited", ChatRights::READ), 2, Inbox {}, &[studio]).is_empty());
    assert_eq!(f.send(listener(MIRA_PHONE), 3, dismiss(&mira_item), &[studio]), Ok(Updated {}));
    f.state.notify(studio, "mira", question(1), 3, 60).unwrap();
    assert!(f.inbox(MIRA, 3, Inbox {}, &[studio]).is_empty());
    assert_eq!(f.send(listener(JULES), 3, open(&jules_item), &[studio]), Ok(Opened { chat_id: STUDIO.into() }));
    f.state.settle(STUDIO, &question(1));
    f.state.settle(STUDIO, &question(2));
    f.restart();
    f.state.notify(studio, "jules", question(2), 4, 60).unwrap();
    assert_eq!(f.send(listener(JULES), 4, open(&jules_item), &[studio]), Err(Unavailable));
    assert!(f.inbox(JULES, 4, Inbox {}, &[studio]).is_empty());
    f.state.notify(studio, "jules", question(3), 4, 60).unwrap();
    let [new_item] = f.inbox(JULES, 4, Inbox {}, &[studio]).try_into().unwrap();
    assert_ne!(new_item.item_id, jules_item.item_id);
}

#[test]
fn turns_deduplicate_without_leaking_a_chat_or_private_fields() {
    let readers = studio_readers();
    let home_readers = [reader("mira", ChatRights::ALL)];
    let studio = chat(STUDIO, &readers);
    let home = chat(HOME, &home_readers);
    let mut f = Fixture::default();
    let completed = || AlertCause::TurnCompleted { turn_id: "same-private-cause".into() };
    let failed = || AlertCause::TurnFailed { turn_id: "same-private-cause".into() };
    f.state.notify(studio, "jules", failed(), 1, 30).unwrap();
    f.state.notify(studio, "jules", completed(), 2, 90).unwrap();
    f.state.notify(home, "mira", completed(), 2, 90).unwrap();
    let [item] = f.inbox(JULES, 2, Inbox {}, &[studio, home]).try_into().unwrap();
    let wire = serde_json::to_value(&item).unwrap();
    assert_eq!(wire, serde_json::json!({"item_id": item.item_id, "kind": "turn_failed"}));
    assert_eq!(f.send(listener(JULES), 2, open(&item), &[studio, home]), Ok(Opened { chat_id: STUDIO.into() }));
    assert_eq!(f.send(listener(JULES), 2, open(&item), &[home]), Err(Unavailable));
    let [home_item] = f.inbox(MIRA, 2, Inbox {}, &[home]).try_into().unwrap();
    assert_eq!(f.send(listener(JULES), 2, open(&home_item), &[studio, home]), Err(Unavailable));
    assert_eq!(f.send(listener(JULES), 2, Open { item_id: "guessed".into() }, &[studio, home]), Err(Unavailable));
    let mut another_hub = Fixture::default();
    another_hub.state.notify(studio, "jules", failed(), 1, 30).unwrap();
    assert_eq!(another_hub.send(listener(JULES), 2, open(&item), &[studio]), Err(Unavailable));
    f.state.expire(30);
    f.restart();
    f.state.notify(studio, "jules", completed(), 31, 90).unwrap();
    assert!(f.inbox(JULES, 31, Inbox {}, &[studio]).is_empty());
    assert!(serde_json::from_value::<AttentionAction>(serde_json::json!({
        "kind": "request_join", "chat_id": STUDIO, "recipient_id": "jules", "person_id": "mira",
    })).is_err());
}

#[test]
fn losing_chat_access_invalidates_presence_and_items_across_restart_and_regrant() {
    let readers = studio_readers();
    let current_readers = [reader("mira", ChatRights::ALL), reader("rowan", ChatRights::READ)];
    let studio = chat(STUDIO, &readers);
    let removed = chat(STUDIO, &current_readers);
    let other = chat(HOME, &readers);
    for removal_first in [false, true] {
        let mut f = Fixture::default();
        f.send(view(JULES, "jules"), 1, renew(STUDIO), &[studio]).unwrap();
        f.send(view(JULES, "jules"), 1, renew(HOME), &[other]).unwrap();
        f.state.notify(studio, "jules", question(1), 1, 100).unwrap();
        let [copied] = f.inbox(JULES, 1, Inbox {}, &[studio]).try_into().unwrap();
        if !removal_first {
            assert_eq!(f.request(view(JULES, "jules"), 2, studio, "mira"), Ok(Updated {}));
            assert_eq!(f.inbox(MIRA, 2, Inbox {}, &[studio]).len(), 1);
        }
        f.state.invalidate(&mut f.presence, &invalidation("jules", ChatRights::ALL));
        assert_eq!(f.request(view(JULES, "jules"), 2, removed, "mira"), Err(Unavailable));
        assert_eq!(f.send(listener(JULES), 2, open(&copied), &[removed, other]), Err(Unavailable));
        assert_eq!(f.roster(MIRA, 2, other)[1], ("jules".into(), true));
        // Restore the original reader set to model a new grant, not a rollback of attention.
        assert_eq!(f.roster(MIRA, 2, studio)[1], ("jules".into(), false));
        f.restart();
        assert!(f.inbox(MIRA, 3, Inbox {}, &[studio]).is_empty());
        assert_eq!(f.send(listener(JULES), 3, open(&copied), &[studio]), Err(Unavailable));
    }
}

#[test]
fn losing_answer_does_not_erase_independent_attention() {
    let readers = studio_readers();
    let without_answer = ChatRights { answer: false, ..ChatRights::ALL };
    let changed_readers = [reader("mira", without_answer), reader("jules", ChatRights::ALL)];
    let studio = chat(STUDIO, &readers);
    let changed = chat(STUDIO, &changed_readers);
    let mut f = Fixture::default();
    f.state.notify(studio, "mira", question(1), 1, 100).unwrap();
    f.state.notify(studio, "mira", AlertCause::TurnCompleted { turn_id: "turn".into() }, 2, 100).unwrap();
    f.request(view(JULES, "jules"), 3, studio, "mira").unwrap();
    f.state.invalidate(&mut f.presence, &invalidation("mira", ChatRights { answer: true, ..ChatRights::default() }));
    let kinds = |items: Vec<InboxItem>| items.into_iter().map(|item| item.kind).collect::<Vec<_>>();
    assert_eq!(kinds(f.inbox(MIRA, 4, Inbox {}, &[changed])), [AlertKind::JoinRequested, AlertKind::TurnCompleted]);
    assert_eq!(kinds(f.inbox(MIRA, 4, Inbox {}, &[studio])), [AlertKind::JoinRequested, AlertKind::TurnCompleted]);
}
