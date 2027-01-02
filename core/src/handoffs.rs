//! Personal hub assignments. The host, not the model, establishes identity and scope.
use crate::protocol::Upload;
use serde::{Deserialize, Serialize};

pub mod links;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    #[default]
    Work,
    Decision,
    Review,
    Input,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    #[default]
    Assigned,
    Active,
    Paused,
    Clarifying,
    Completed,
    Declined,
    Returned,
    Withdrawn,
}
impl Status {
    pub fn open(self) -> bool {
        matches!(
            self,
            Self::Assigned | Self::Active | Self::Paused | Self::Clarifying
        )
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Brief {
    pub kind: Kind,
    pub title: String,
    pub why: String,
    pub findings: String,
    pub instructions: String,
    pub blocked: String,
    pub choices: Vec<String>,
    pub recommendation: String,
    pub criteria: Vec<String>,
    pub resources: Vec<String>,
    pub revision: String,
    pub evidence_required: bool,
    pub priority: u8,
    pub due: i64,
    pub task: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal: Option<crate::terminal::Invocation>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Reply {
    pub text: String,
    pub choice: String,
    pub checked: Vec<usize>,
    pub files: Vec<Upload>,
    pub scope: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Entry {
    pub at: i64,
    pub author: String,
    pub op: String,
    pub reply: Reply,
    pub revision: u64,
}

/// The host's terminal settlement, separate from the assignment's lifecycle status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TerminalOutcome {
    Exit(i32),
    Cancelled,
}

impl Entry {
    pub fn terminal_outcome(&self) -> Option<TerminalOutcome> {
        match self.op.as_str() {
            "terminal_exit" => self.reply.text.parse().ok().map(TerminalOutcome::Exit),
            "terminal_cancelled" => Some(TerminalOutcome::Cancelled),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Assignment {
    pub id: String,
    pub version: u64,
    pub revision: u64,
    pub project: String,
    pub session: String,
    pub requester: String,
    pub created: i64,
    pub updated: i64,
    pub brief: Brief,
    pub status: Status,
    pub later: i64,
    pub waiting: Vec<String>,
    pub delivery: String,
    pub history: Vec<Entry>,
    pub draft: Reply,
    pub draft_revision: u64,
    /// Advertised only on paired details with authorized session documents.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub task_files: bool,
}

impl Assignment {
    /// Also reads settlements saved before list summaries included the result.
    pub fn terminal_result_entry(&self) -> Option<&Entry> {
        self.brief.terminal.as_ref()?;
        let entry = self.history.last().filter(|entry| entry.revision == self.revision)?;
        match (self.status, entry.terminal_outcome()?) {
            (Status::Completed, TerminalOutcome::Exit(_))
            | (Status::Withdrawn, TerminalOutcome::Cancelled) => Some(entry),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Action {
    pub op: String,
    pub id: String,
    pub version: u64,
    pub project: String,
    pub session: String,
    pub brief: Option<Brief>,
    pub reply: Option<Reply>,
    pub until: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Event {
    pub items: Vec<Assignment>,
    pub detail: Option<Assignment>,
    pub error: Option<String>,
    pub rules: Vec<String>,
    pub launched: Option<String>,
}
