use std::collections::{BTreeMap, BTreeSet, VecDeque};

use omp_core::collaboration::{
    access::{ChatPermission, ChatRights, Reader},
    attention::{
        AlertCause, AlertKind, AttentionAction, AttentionError, AttentionResponse, InboxItem,
        Participant, ReadRange,
    },
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::access::{Actor, ChatInvalidation};
use AttentionError::{InvalidRange, RateLimited, Unavailable};

type Result<T, E = AttentionError> = std::result::Result<T, E>;

const PRESENCE_SECONDS: i64 = 30;
const JOIN_SECONDS: i64 = 5 * 60;
const JOIN_COOLDOWN: i64 = 30;
const JOIN_WINDOW: i64 = 60;
const MAX_JOINS_PER_WINDOW: usize = 4;

/// This is a current, trusted reader set for one restricted chat, not a roster supplied
/// by a client. Read it under the same authority gate as the attention operation or send.
#[derive(Clone, Copy)]
pub(super) struct ChatScope<'a> {
    pub(super) chat_id: &'a str,
    pub(super) readers: &'a [Reader],
}

impl ChatScope<'_> {
    fn rights(self, person_id: &str) -> ChatRights {
        self.readers
            .iter()
            .find(|reader| reader.person_id == person_id)
            .map_or(ChatRights::default(), |reader| reader.rights)
    }

    fn effective_rights(self, actor: Actor<'_>) -> ChatRights {
        self.rights(actor.person_id).intersect(actor.rights)
    }
}

pub(super) struct AttentionFacts<'a> {
    /// Unique for the lifetime of this authenticated socket. Never a client request ID.
    pub(super) socket_id: &'a str,
    /// The caller validated a visible, foreground view for this action. An alerts-only
    /// listener cannot supply this fact.
    pub(super) foreground: bool,
    /// The caller validated this exact range against this actor and chat's committed
    /// history. A view range must have been viewed on this socket; an explicit mark
    /// may cover any published prefix. Never include a partial reply or an applied cursor.
    pub(super) validated_range: Option<ReadRange>,
}

/// Stage changes under the same serialized authority as chat access and history. Publish
/// staged presence only when accompanying durable changes commit. Never serialize leases.
#[derive(Clone, Default)]
pub(super) struct PresenceState {
    sockets: BTreeMap<String, SocketPresence>,
}

#[derive(Clone)]
struct SocketPresence {
    person_id: String,
    device_id: String,
    chats: BTreeMap<String, i64>,
}

impl PresenceState {
    fn renew(&mut self, actor: Actor<'_>, socket_id: &str, chat_id: &str, now: i64) -> Result<()> {
        let until = now.saturating_add(PRESENCE_SECONDS);
        if let Some(socket) = self.sockets.get_mut(socket_id) {
            if !socket.belongs_to(actor) {
                return Err(Unavailable);
            }
            if let Some(expiry) = socket.chats.get_mut(chat_id) {
                *expiry = (*expiry).max(until);
            } else {
                socket.chats.insert(chat_id.into(), until);
            }
        } else {
            self.sockets.insert(socket_id.into(), SocketPresence {
                person_id: actor.person_id.into(),
                device_id: actor.device_id.into(),
                chats: BTreeMap::from([(chat_id.into(), until)]),
            });
        }
        Ok(())
    }

    fn leave(&mut self, actor: Actor<'_>, socket_id: &str, chat_id: &str) {
        if let Some(socket) = self.sockets.get_mut(socket_id).filter(|socket| socket.belongs_to(actor)) {
            socket.chats.remove(chat_id);
            if socket.chats.is_empty() {
                self.sockets.remove(socket_id);
            }
        }
    }

    pub(super) fn disconnect(&mut self, actor: Actor<'_>, socket_id: &str) {
        if self.sockets.get(socket_id).is_some_and(|socket| socket.belongs_to(actor)) {
            self.sockets.remove(socket_id);
        }
    }

    pub(super) fn revoke_device(&mut self, person_id: &str, device_id: &str) {
        self.sockets.retain(|_, socket| socket.person_id != person_id || socket.device_id != device_id);
    }

    fn revoke_chat(&mut self, person_id: &str, chat_id: &str) {
        self.sockets.retain(|_, socket| {
            if socket.person_id == person_id {
                socket.chats.remove(chat_id);
            }
            !socket.chats.is_empty()
        });
    }

    pub(super) fn expire(&mut self, now: i64) {
        self.sockets.retain(|_, socket| {
            socket.chats.retain(|_, expiry| *expiry > now);
            !socket.chats.is_empty()
        });
    }

    fn present(&self, person_id: &str, chat_id: &str, now: i64) -> bool {
        self.sockets.values().any(|socket| socket.person_id == person_id && socket.visible(chat_id, now))
    }

    fn participants(&self, scope: ChatScope<'_>, now: i64) -> Vec<Participant> {
        let present: BTreeSet<_> = self.sockets.values()
            .filter(|socket| socket.visible(scope.chat_id, now))
            .map(|socket| socket.person_id.as_str())
            .collect();
        scope.readers.iter().filter(|reader| reader.rights.read).map(|reader| Participant {
            person_id: reader.person_id.clone(),
            present: present.contains(reader.person_id.as_str()),
        }).collect()
    }
}

impl SocketPresence {
    fn belongs_to(&self, actor: Actor<'_>) -> bool {
        self.person_id == actor.person_id && self.device_id == actor.device_id
    }

    fn visible(&self, chat_id: &str, now: i64) -> bool {
        self.chats.get(chat_id).is_some_and(|expiry| *expiry > now)
    }
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AttentionState {
    chats: BTreeMap<String, ChatAttention>,
    join_rate: BTreeMap<String, VecDeque<i64>>,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ChatAttention {
    people: BTreeMap<String, PersonAttention>,
    settled: BTreeSet<String>,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersonAttention {
    read: ReadPosition,
    muted: bool,
    notices: BTreeMap<String, Item>,
    joins: BTreeMap<String, Item>,
}

impl PersonAttention {
    fn close_joins(&mut self) {
        for item in self.joins.values_mut() {
            item.closed = true;
        }
    }
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ReadPosition {
    through: u64,
    // Disjoint viewed ranges beyond the first gap. Applied positions and partials
    // never enter this state, and no person's read state is shared with other readers.
    later: BTreeMap<u64, u64>,
}

impl ReadPosition {
    pub(super) fn covers(&self, range: ReadRange) -> bool {
        range.first > 0 && range.first <= range.through && (range.through <= self.through
            || self.later.range(..=range.first).next_back().is_some_and(|(_, &end)| end >= range.through))
    }

    pub(super) fn see(&mut self, ReadRange { first, through }: ReadRange) {
        if through <= self.through {
            return;
        }
        if first <= self.through + 1 {
            self.through = through;
            while let Some((&start, &end)) = self.later.first_key_value() {
                if start > self.through.saturating_add(1) {
                    break;
                }
                self.later.pop_first();
                self.through = self.through.max(end);
            }
            return;
        }
        let mut start = first;
        let mut end = through;
        if let Some((&previous, &last)) = self.later.range(..=first).next_back() {
            if last >= first - 1 {
                if last >= through {
                    return;
                }
                start = previous;
                self.later.remove(&previous);
            }
        }
        while let Some((&next, &last)) = self.later.range(start..).next() {
            if next > end.saturating_add(1) {
                break;
            }
            self.later.remove(&next);
            end = end.max(last);
        }
        self.later.insert(start, end);
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Item {
    id: String,
    kind: AlertKind,
    created_at: i64,
    expires_at: i64,
    closed: bool,
}

impl Item {
    fn new(kind: AlertKind, now: i64, expires_at: i64) -> Self {
        Self { id: Uuid::new_v4().to_string(), kind, created_at: now, expires_at, closed: false }
    }

    fn active(&self, now: i64) -> bool {
        !self.closed && self.expires_at > now
    }
}

fn cause_key(cause: &AlertCause) -> (String, AlertKind) {
    match cause {
        AlertCause::Question { question_id, version } => (format!("question:{version}:{question_id}"), AlertKind::Question),
        AlertCause::TurnCompleted { turn_id } => (format!("turn:{turn_id}"), AlertKind::TurnCompleted),
        AlertCause::TurnFailed { turn_id } => (format!("turn:{turn_id}"), AlertKind::TurnFailed),
    }
}

impl AttentionState {
    pub(super) fn read_through_for(&self, chat_id: &str, person: &str) -> u64 {
        self.chats.get(chat_id).and_then(|chat| chat.people.get(person)).map_or(0, |p| p.read.through)
    }

    pub(super) fn apply(
        &mut self,
        presence: &mut PresenceState,
        actor: Actor<'_>,
        now: i64,
        action: AttentionAction,
        scopes: &[ChatScope<'_>],
        facts: AttentionFacts<'_>,
    ) -> Result<AttentionResponse> {
        use AttentionAction::*;
        use AttentionResponse::Updated;
        match action {
            Participants { chat_id } => {
                let scope = Self::require_scope(scopes, actor, &chat_id, ChatPermission::Read)?;
                Ok(AttentionResponse::Participants { readers: presence.participants(scope, now) })
            }
            RenewPresence { chat_id } => {
                Self::require_scope(scopes, actor, &chat_id, ChatPermission::Read)?;
                if !facts.foreground {
                    return Err(Unavailable);
                }
                presence.renew(actor, facts.socket_id, &chat_id, now)?;
                if let Some(person) = self.person_mut(&chat_id, actor.person_id) {
                    person.close_joins();
                }
                Ok(Updated {})
            }
            Leave { chat_id } => {
                Self::require_scope(scopes, actor, &chat_id, ChatPermission::Read)?;
                presence.leave(actor, facts.socket_id, &chat_id);
                Ok(Updated {})
            }
            ReadState { chat_id } => {
                Self::require_scope(scopes, actor, &chat_id, ChatPermission::Read)?;
                let through = self.read_through_for(&chat_id, actor.person_id);
                Ok(AttentionResponse::Read { through })
            }
            ReadThrough { chat_id, range } => {
                Self::require_scope(scopes, actor, &chat_id, ChatPermission::Read)?;
                if !facts.foreground {
                    return Err(Unavailable);
                }
                self.read_through(actor.person_id, &chat_id, range, facts.validated_range)
            }
            MarkRead { chat_id, through } => {
                Self::require_scope(scopes, actor, &chat_id, ChatPermission::Read)?;
                self.read_through(actor.person_id, &chat_id, ReadRange { first: 1, through }, facts.validated_range)
            }
            RequestJoin { chat_id, recipient_id } => {
                let scope = Self::require_scope(scopes, actor, &chat_id, ChatPermission::Discuss)?;
                if actor.person_id == recipient_id || !scope.rights(&recipient_id).read {
                    return Err(Unavailable);
                }
                self.request_join(presence, actor.person_id, &recipient_id, &chat_id, now)?;
                Ok(Updated {})
            }
            Inbox {} | Notifications {} => {
                let delivery = matches!(action, Notifications {});
                let state = &*self;
                let mut items: Vec<_> = scopes.iter().copied().filter(|scope| {
                    !delivery || (!state.muted(scope.chat_id, actor.person_id)
                        && !presence.present(actor.person_id, scope.chat_id, now))
                }).flat_map(|scope| state.visible_items(scope, actor, now)).collect();
                items.sort_unstable_by(|a, b| b.created_at.cmp(&a.created_at).then_with(|| a.id.cmp(&b.id)));
                Ok(AttentionResponse::Inbox { items: items.into_iter().map(|item| InboxItem {
                    item_id: item.id.clone(), kind: item.kind,
                }).collect() })
            }
            Open { item_id } => {
                let chat_id = self.item_chat(scopes, actor, now, &item_id).ok_or(Unavailable)?;
                Ok(AttentionResponse::Opened { chat_id: chat_id.into() })
            }
            Dismiss { item_id } => {
                let chat_id = self.item_chat(scopes, actor, now, &item_id).ok_or(Unavailable)?;
                let person = self.person_mut(chat_id, actor.person_id).ok_or(Unavailable)?;
                let item = person.notices.values_mut().chain(person.joins.values_mut())
                    .find(|item| item.id == item_id).ok_or(Unavailable)?;
                item.closed = true;
                Ok(Updated {})
            }
            SetMute { chat_id, muted } => {
                Self::require_scope(scopes, actor, &chat_id, ChatPermission::Read)?;
                let person = self.person_entry(&chat_id, actor.person_id);
                person.muted = muted;
                if muted {
                    person.close_joins();
                }
                Ok(Updated {})
            }
        }
    }

    fn require_scope<'a>(
        scopes: &[ChatScope<'a>],
        actor: Actor<'_>,
        chat_id: &str,
        permission: ChatPermission,
    ) -> Result<ChatScope<'a>> {
        scopes.iter().copied().find(|scope| scope.chat_id == chat_id
            && scope.effective_rights(actor).allows(permission)).ok_or(Unavailable)
    }

    fn person_mut(&mut self, chat_id: &str, person_id: &str) -> Option<&mut PersonAttention> {
        self.chats.get_mut(chat_id)?.people.get_mut(person_id)
    }

    fn person_entry(&mut self, chat_id: &str, person_id: &str) -> &mut PersonAttention {
        let chat = get_or_default(&mut self.chats, chat_id);
        get_or_default(&mut chat.people, person_id)
    }

    fn item_chat<'a>(&self, scopes: &[ChatScope<'a>], actor: Actor<'_>, now: i64, item_id: &str) -> Option<&'a str> {
        scopes.iter().copied().find(|&scope| {
            self.visible_items(scope, actor, now).any(|item| item.id == item_id)
        }).map(|scope| scope.chat_id)
    }

    fn muted(&self, chat_id: &str, person_id: &str) -> bool {
        self.chats.get(chat_id).and_then(|chat| chat.people.get(person_id)).is_some_and(|person| person.muted)
    }

    fn read_through(&mut self, person_id: &str, chat_id: &str, range: ReadRange, validated: Option<ReadRange>) -> Result<AttentionResponse> {
        if range.first == 0 || range.through < range.first || validated != Some(range) {
            return Err(InvalidRange);
        }
        let read = &mut self.person_entry(chat_id, person_id).read;
        read.see(range);
        Ok(AttentionResponse::Read { through: read.through })
    }

    fn request_join(&mut self, presence: &PresenceState, sender: &str, recipient: &str, chat_id: &str, now: i64) -> Result<()> {
        if self.muted(chat_id, recipient) || presence.present(recipient, chat_id, now) {
            return Ok(());
        }
        if let Some(join) = self.chats.get(chat_id).and_then(|chat| chat.people.get(recipient))
            .and_then(|person| person.joins.get(sender))
        {
            // Do not tell the sender whether the recipient dismissed the first request.
            if join.active(now) || join.created_at > now.saturating_sub(JOIN_COOLDOWN) {
                return Ok(());
            }
        }
        let sent = self.join_rate.entry(sender.into()).or_default();
        Self::trim_rate(sent, now);
        if sent.len() >= MAX_JOINS_PER_WINDOW {
            return Err(RateLimited);
        }
        sent.push_back(now);
        self.person_entry(chat_id, recipient).joins.insert(sender.into(),
            Item::new(AlertKind::JoinRequested, now, now.saturating_add(JOIN_SECONDS)));
        Ok(())
    }

    fn trim_rate(sent: &mut VecDeque<i64>, now: i64) {
        while sent.front().is_some_and(|time| *time <= now.saturating_sub(JOIN_WINDOW)) {
            sent.pop_front();
        }
    }

    fn visible_items<'a>(&'a self, scope: ChatScope<'a>, actor: Actor<'a>, now: i64) -> impl Iterator<Item = &'a Item> {
        let rights = scope.effective_rights(actor);
        self.chats.get(scope.chat_id).filter(|_| rights.read).into_iter()
            .flat_map(move |chat| chat.people.get(actor.person_id).into_iter().flat_map(move |person| {
                person.notices.iter().filter_map(move |(cause, item)| {
                    (item.active(now) && !chat.settled.contains(cause)
                        && (item.kind != AlertKind::Question || rights.answer)).then_some(item)
                }).chain(person.joins.iter().filter_map(move |(sender, item)| {
                    (item.active(now) && !person.muted && scope.rights(sender).allows(ChatPermission::Discuss)).then_some(item)
                }))
            }))
    }

    /// Only the committed question/turn path calls this. Select actual eligible answerers
    /// or the actual turn initiator there; supplied cause IDs never come from Inbox clients.
    pub(super) fn notify(&mut self, scope: ChatScope<'_>, recipient: &str, cause: AlertCause, now: i64, expires_at: i64) -> Result<()> {
        let rights = scope.rights(recipient);
        if !rights.read || (matches!(cause, AlertCause::Question { .. }) && !rights.answer) {
            return Err(Unavailable);
        }
        let (key, kind) = cause_key(&cause);
        let chat = self.chats.entry(scope.chat_id.into()).or_default();
        if !chat.settled.contains(&key) {
            chat.people.entry(recipient.into()).or_default().notices.entry(key)
                .or_insert_with(|| Item::new(kind, now, expires_at));
        }
        Ok(())
    }

    /// Keep the settlement even if no device received an alert. A delayed insertion for
    /// that cause must not resurrect an open question or an alert for a settled event.
    pub(super) fn settle(&mut self, chat_id: &str, cause: &AlertCause) {
        self.chats.entry(chat_id.into()).or_default().settled.insert(cause_key(cause).0);
    }

    pub(super) fn invalidate(&mut self, presence: &mut PresenceState, change: &ChatInvalidation) {
        let ChatInvalidation { chat_id, person_id, lost_rights, .. } = change;
        if lost_rights.read {
            presence.revoke_chat(person_id, chat_id);
        }
        let Some(chat) = self.chats.get_mut(chat_id) else { return };
        if let Some(person) = chat.people.get_mut(person_id) {
            if lost_rights.read {
                person.close_joins();
            }
            if lost_rights.read || lost_rights.answer {
                for item in person.notices.values_mut() {
                    if lost_rights.read || item.kind == AlertKind::Question {
                        item.closed = true;
                    }
                }
            }
        }
        if lost_rights.read || lost_rights.discuss {
            for person in chat.people.values_mut() {
                if let Some(item) = person.joins.get_mut(person_id) {
                    item.closed = true;
                }
            }
        }
    }

    /// Expiry does not need a timer to enforce visibility. This drops only expired join
    /// and rate state; system-alert causes survive expiry so an event replay cannot reissue them.
    pub(super) fn expire(&mut self, now: i64) {
        let cooldown_cutoff = now.saturating_sub(JOIN_COOLDOWN);
        for chat in self.chats.values_mut() {
            for person in chat.people.values_mut() {
                person.joins.retain(|_, item| item.active(now) || item.created_at > cooldown_cutoff);
            }
        }
        self.join_rate.retain(|_, sent| {
            Self::trim_rate(sent, now);
            !sent.is_empty()
        });
    }
}

fn get_or_default<'a, T: Default>(map: &'a mut BTreeMap<String, T>, key: &str) -> &'a mut T {
    if map.contains_key(key) {
        map.get_mut(key).unwrap()
    } else {
        map.entry(key.into()).or_default()
    }
}

#[cfg(test)]
mod tests;
