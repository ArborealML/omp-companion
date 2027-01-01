use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadRange {
    pub first: u64,
    pub through: u64,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AttentionAction {
    Participants { chat_id: String },
    RenewPresence { chat_id: String },
    Leave { chat_id: String },
    ReadState { chat_id: String },
    ReadThrough { chat_id: String, range: ReadRange },
    MarkRead { chat_id: String, through: u64 },
    RequestJoin { chat_id: String, recipient_id: String },
    Inbox {},
    Notifications {},
    Open { item_id: String },
    Dismiss { item_id: String },
    SetMute { chat_id: String, muted: bool },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttentionError {
    Unavailable,
    InvalidRange,
    RateLimited,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AttentionResponse {
    Updated {},
    Participants { readers: Vec<Participant> },
    Read { through: u64 },
    Inbox { items: Vec<InboxItem> },
    Opened { chat_id: String },
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Participant {
    pub person_id: String,
    pub present: bool,
}

/// An opaque handle on the originating hub. It is not a chat identifier or a grant.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InboxItem {
    pub item_id: String,
    pub kind: AlertKind,
}

/// A client selects generic system copy from this enum. It never renders alert payload text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertKind {
    Question,
    TurnCompleted,
    TurnFailed,
    JoinRequested,
}

/// Causes are supplied by the hub from committed chat events, not by attention requests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AlertCause {
    Question { question_id: String, version: u64 },
    TurnCompleted { turn_id: String },
    TurnFailed { turn_id: String },
}
