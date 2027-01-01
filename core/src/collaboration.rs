//! A member socket never carries a personal command, a terminal frame or raw session data.
pub mod access;
pub mod attention;
pub mod funding;
pub mod identity;

use access::{AccessAction, AccessResponse, AccessStamp, HistoryTip};
use attention::{AttentionAction, AttentionResponse};
use funding::{CallLimits, FundingAction, FundingError, FundingMode, FundingReply, FundingSelection, ModelRoute};
use identity::{IdentityAction, IdentityResponse, MemberCredential};
use serde::{Deserialize, Serialize};

pub const PATH: &str = "/v3/member";
pub const VERSION: u16 = 1;
pub const CAPABILITY: &str = "restricted_chat";
pub const MAX_BYTES: usize = 1024 * 1024;
pub const MAX_TEXT: usize = 8192;
pub const PAGE: usize = 8;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub version: u16,
    pub required: [String; 1],
    pub request_id: String,
    pub action: Action,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Response {
    pub version: u16,
    pub request_id: String,
    pub result: Result<Reply, Error>,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    Options {},
    Identity { action: IdentityAction },
    Access { action: AccessAction },
    Funding { action: FundingAction, expected_revision: u64 },
    Attention { action: AttentionAction },
    Page { chat_id: String, stamp: AccessStamp, before: Option<HistoryTip> },
    Submit { operation: Operation },
    Outcome { chat_id: String, operation_id: String },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Operation {
    pub chat_id: String,
    pub operation_id: String,
    pub stamp: AccessStamp,
    pub input: Input,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Input {
    People { text: String },
    Prompt { text: String, draft_revision: u64, funding_revision: u64, mode: FundingMode },
    Answer { run_id: String, question_id: String, version: u32, choice_id: String },
    Steer { run_id: String, text: String },
    Interrupt { run_id: String, tip: HistoryTip },
    Resume { tip: HistoryTip },
    Cancel { prompt_id: String },
    Reconfirm { prompt_id: String, funding_revision: u64, approval_id: Option<String> },
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Reply {
    Options { routes: Vec<ModelRoute>, limits: CallLimits, revision: u64, person_id: String },
    Identity { response: IdentityResponse },
    Joined { credential: MemberCredential },
    Access { response: AccessResponse },
    Funding { response: FundingReply, revision: u64 },
    Attention { response: AttentionResponse },
    Page { page: ChatPage },
    Receipt { receipt: Receipt },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Error {
    Unavailable,
    Stale,
    Invalid,
    Conflict,
    Held,
    Funding(FundingError),
}

impl From<access::AccessError> for Error {
    fn from(error: access::AccessError) -> Self {
        use access::AccessError::*;
        match error {
            Unavailable | NotShareable => Self::Unavailable,
            Invalid => Self::Invalid,
            Stale => Self::Stale,
            Conflict => Self::Conflict,
        }
    }
}

impl From<FundingError> for Error {
    fn from(error: FundingError) -> Self {
        match error {
            FundingError::Unavailable => Self::Unavailable,
            _ => Self::Funding(error),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Disposition {
    Published,
    Waiting,
    Held,
    Running,
    AnswerPending,
    Consumed,
    Canceled,
    Unused,
    Stopping,
    Interrupted,
    Completed,
    Failed,
    Unconfirmed,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub operation_id: String,
    pub sequence: Option<u64>,
    pub disposition: Disposition,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Destination { People, Agent, Steer, Answer, Question, Reply, Audience }

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    pub id: String,
    pub sequence: u64,
    pub at: i64,
    pub author_id: String,
    pub destination: Destination,
    pub parent: Option<String>,
    pub text: String,
    pub disposition: Disposition,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Choice { pub id: String, pub text: String }

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Question {
    pub text: String,
    pub id: String,
    pub run_id: String,
    pub version: u32,
    pub choices: Vec<Choice>,
    pub expires_at: i64,
    pub pending: bool,
}

/// A replaceable prefix, never a history event or a read position.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PartialReply {
    pub run_id: String,
    pub version: u64,
    pub text: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChatPage {
    pub chat_id: String,
    /// Current readers and human authors of this page and queue only.
    pub people: std::collections::BTreeMap<String, String>,
    pub tip: HistoryTip,
    pub older: Option<HistoryTip>,
    pub events: Vec<Event>,
    pub queue: Vec<Event>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partial: Option<PartialReply>,
    pub run_id: Option<String>,
    pub question: Option<Question>,
    pub paused: bool,
    pub selection: FundingSelection,
    pub active_payer_id: Option<String>,
    pub funding_revision: u64,
    pub policy_revision: u64,
}
