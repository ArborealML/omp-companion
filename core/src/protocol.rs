//! The two sockets use the same frames in opposite directions. Only the OMP
//! bridge publishes live state. File requests refer to links in the selected
//! transcript; they do not grant access to host paths.
use serde::{Deserialize, Serialize};

mod review;
pub use review::*;

use crate::sessions::{MarkdownImages, Message, TodoPhase};
use std::sync::Arc;

pub const CLIENT_PATH: &str = "/v2/client";
pub const BRIDGE_PATH: &str = "/v2/bridge";
pub const ALERTS_PATH: &str = "/v2/alerts";
pub const TASK_ALERTS_HEADER: &str = "x-omp-task-alerts";
pub const MAX_BYTES: usize = 16 * 1024 * 1024;
pub const DOWNLOAD_CHUNK: usize = 768 * 1024;
pub const UPLOAD_CHUNK: usize = 768 * 1024;
pub const MAX_DOWNLOAD_BYTES: u64 = 8 * 1024 * 1024 * 1024;
// Older clients compare this exact wire text to detect uncertain actions.
pub const OWNER_DISCONNECTED: &str = "OMP disconnected. Check the session before trying again.";

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum AlertKind {
    Wait,
    Done,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Alert {
    pub id: String,
    pub session: String,
    pub kind: AlertKind,
    pub at: u64,
}

/// Only sent over the opt-in, paired-device alerts feed. No assignment content.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TaskAlert {
    pub id: String,
    pub project: String,
    pub session: String,
    /// Creation or snooze-expiry time, not the last change or waiter arrival.
    pub at: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Inbox {
    pub alerts: Vec<Alert>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending: Vec<Alert>,
    pub gap: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub task_alerts: Vec<TaskAlert>,
}

pub fn valid_token(token: &str) -> bool {
    (32..=256).contains(&token.len()) && token.bytes().all(|b| b.is_ascii_alphanumeric())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Summary {
    pub id: String,
    pub title: String,
    pub project: String,
    pub live: bool,
    pub busy: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub managed: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub manageable: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub forkable: bool,
}

/// Only paired readers receive this inventory. No executable paths or diagnostics.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Rollout {
    pub id: String,
    pub status: UpgradeStatus,
    pub failed: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum UpgradeStatus {
    Current,
    Pending,
    Busy,
    Input,
    Dialog,
    Jobs,
    Scheduled,
    Saving,
    Restarting,
    Failed,
    Legacy,
    Offline,
}

/// Bounded previews for the foreground navigator. Open the session on a
/// dedicated connection to read options or answer; a preview grants no input.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Overview {
    pub id: String,
    pub question: Option<(String, String)>,
    pub activity: Option<String>,
    pub agents: usize,
    pub reply: Option<(String, String)>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LaunchSettings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effort: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct LaunchModel {
    pub id: String,
    #[serde(default)]
    pub levels: Vec<String>,
    #[serde(default)]
    pub window: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resident: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unavailable: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Proposal {
    pub settings: LaunchSettings,
    pub models: Vec<LaunchModel>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Decision {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review: Option<ApprovalReview>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub launch: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposal: Option<Proposal>,
    pub title: String,
    pub options: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input: Option<DialogInput>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub media: Vec<DecisionMedia>,
}

impl Decision {
    /// Only an explicit last choice on a launch review may create a session.
    pub fn response(
        &self,
        id: String,
        request: String,
        choice: Option<usize>,
        text: Option<String>,
    ) -> Client {
        let decision = self.id.clone();
        match (choice, text) {
            (Some(choice), Some(text))
                if self.launch && Some(choice) == self.options.len().checked_sub(1) =>
            {
                Client::Launch {
                    id,
                    request,
                    decision,
                    choice,
                    text,
                    settings: self.proposal.as_ref().map(|p| p.settings.clone()),
                }
            }
            (choice, text) => Client::Answer {
                id,
                request,
                decision,
                choice,
                text,
            },
        }
    }
}

/// Display-only illustrations. Only the hub resolves project-relative sources;
/// a reader never treats question text or a media source as a file permission.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum DecisionMedia {
    Image { label: String, source: Arc<String> },
    Mermaid { label: String, source: Arc<String> },
    Unavailable { label: String, source: Arc<String> },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DialogInput {
    pub value: String,
    pub multiline: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Agent {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chat: Option<String>,
    pub label: String,
    pub status: String,
    pub can_message: bool,
    pub can_stop: bool,
    pub can_revive: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Inspection {
    pub id: String,
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Effort {
    pub current: Option<String>,
    pub levels: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(from = "ProgressFields")]
pub struct AirProgress {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phase: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prefill: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decode: Option<String>,
}

#[derive(Deserialize)]
struct ProgressFields {
    phase: Option<String>,
    prefill: Option<String>,
    decode: Option<String>,
}

impl From<ProgressFields> for AirProgress {
    fn from(fields: ProgressFields) -> Self {
        let mut progress = Self {
            phase: fields.phase,
            prefill: fields.prefill,
            decode: fields.decode,
        };
        progress.sanitize();
        progress
    }
}

impl AirProgress {
    pub fn sanitize(&mut self) {
        fn decimal(text: &str, digits: usize) -> Option<f64> {
            let (whole, fraction) = text.split_once('.').unwrap_or((text, ""));
            if whole.is_empty()
                || (whole.len() > 1 && whole.starts_with('0'))
                || !whole.bytes().all(|b| b.is_ascii_digit())
                || text.ends_with('.')
                || fraction.len() > digits
                || !fraction.bytes().all(|b| b.is_ascii_digit())
            {
                return None;
            }
            text.parse().ok()
        }
        if self.phase.as_deref().is_some_and(|label| {
            !matches!(
                label,
                "Submitting"
                    | "Queued"
                    | "Switching model"
                    | "Waiting for AIR"
                    | "Waiting for AIR restart"
                    | "Reasoning"
                    | "Responding"
                    | "Preparing Tool"
            ) && !(label.len() <= 32
                && label
                    .strip_prefix("Reading Context (")
                    .and_then(|p| p.strip_suffix("%)"))
                    .filter(|p| p.contains('.'))
                    .and_then(|p| decimal(p, 1))
                    .is_some_and(|n| n <= 100.))
        }) {
            self.phase = None;
        }
        for rate in [&mut self.prefill, &mut self.decode] {
            if rate.as_deref().is_some_and(|text| {
                text.len() > 27
                    || !text
                        .strip_suffix(" tok/s")
                        .and_then(|s| decimal(s.strip_prefix('~').unwrap_or(s), 3))
                        .is_some_and(|n| n > 0. && n <= 9_007_199_254_740_991.)
            }) {
                *rate = None;
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Controls {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reviews: bool,
    // Bridge input only. The hub adds diagnostics to paired settings responses, never chat frames.
    #[serde(default, rename = "loadFailures", skip_serializing)]
    pub load_failures: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effort: Option<Effort>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activity: Option<String>,
    #[serde(
        default,
        rename = "airProgress",
        skip_serializing_if = "Option::is_none"
    )]
    pub air_progress: Option<AirProgress>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub goal: Option<GoalControl>,
    #[serde(default, rename = "runningInput")]
    pub running_input: bool,
    #[serde(
        default,
        rename = "ownerWaiting",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub owner_waiting: bool,
    #[serde(default, rename = "runningCompletion")]
    pub running_completion: bool,
    #[serde(
        default,
        rename = "runningModel",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub running_model: bool,
    #[serde(
        default,
        rename = "runningAttachments",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub running_attachments: bool,
    #[serde(default)]
    pub immediate: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<CommandOutput>,
    pub running: bool,
    pub queue: Vec<String>,
    #[serde(
        default,
        rename = "queueTargets",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub queue_targets: Vec<Option<QueueTarget>>,
    /// Admission order, independent of the two display lanes. Nulls fence
    /// entries that cannot be represented in the remote composer.
    #[serde(default, rename = "queueOrder", skip_serializing_if = "Vec::is_empty")]
    pub queue_order: Vec<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub steering: Option<usize>,
    #[serde(default)]
    pub images: bool,
    #[serde(default)]
    pub files: bool,
    #[serde(
        default,
        rename = "uploadChunks",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub upload_chunks: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recall: Option<usize>,
    pub agents: Vec<Agent>,
    pub inspection: Option<Inspection>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GoalControl {
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current: Option<Goal>,
}

impl GoalControl {
    pub fn allows(&self, verb: GoalVerb) -> bool {
        match self.current.as_ref().map(|goal| goal.status) {
            None | Some(GoalStatus::Complete) => verb == GoalVerb::Set,
            Some(GoalStatus::Active | GoalStatus::BudgetLimited) => matches!(
                verb,
                GoalVerb::Set | GoalVerb::Budget | GoalVerb::Pause | GoalVerb::Drop
            ),
            Some(GoalStatus::Paused) => matches!(verb, GoalVerb::Resume | GoalVerb::Drop),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Goal {
    pub id: String,
    pub objective: String,
    pub status: GoalStatus,
    pub tokens_used: u64,
    pub time_used_seconds: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_budget: Option<u64>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum GoalStatus {
    Active,
    Paused,
    BudgetLimited,
    Complete,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum GoalVerb {
    Set,
    Budget,
    Pause,
    Resume,
    Drop,
}

pub enum QueueEdit<'a> {
    Inline {
        text: &'a str,
        attachments: &'a [String],
    },
    Recall(&'a [Option<String>]),
}

impl Controls {
    fn editable_queue_row(&self, target: &str) -> Option<(usize, &QueueTarget)> {
        if target.is_empty() || target.len() > 128 {
            return None;
        }
        let mut matches = self
            .queue_targets
            .iter()
            .take(self.queue.len())
            .enumerate()
            .filter_map(|(index, row)| row.as_ref().filter(|r| r.id == target).map(|r| (index, r)));
        let row = matches.next()?;
        matches.next().is_none().then_some(row)
    }

    pub fn queue_edit(&self, target: &str) -> Option<QueueEdit<'_>> {
        let (index, row) = self.editable_queue_row(target)?;
        let text = row.text.as_deref()?;
        // A legacy snapshot without a lane boundary cannot prove this is a follow-up.
        if index >= self.steering? {
            Some(QueueEdit::Inline {
                text,
                attachments: &row.attachments,
            })
        } else {
            self.queue_suffix(target).map(QueueEdit::Recall)
        }
    }

    pub fn recall_from(&self, target: &str) -> Option<&[Option<String>]> {
        match self.queue_edit(target)? {
            QueueEdit::Recall(suffix) => Some(suffix),
            QueueEdit::Inline { .. } => None,
        }
    }

    pub fn matches_recall(&self, targets: &[String]) -> bool {
        targets
            .first()
            .and_then(|id| self.recall_from(id))
            .is_some_and(|suffix| {
                suffix
                    .iter()
                    .map(Option::as_ref)
                    .eq(targets.iter().map(Some))
            })
    }

    fn queue_suffix(&self, target: &str) -> Option<&[Option<String>]> {
        // The CLI projects at most 128 targets plus one barrier.
        if self.queue_order.len() > 129 {
            return None;
        }
        let start = self
            .queue_order
            .iter()
            .position(|id| id.as_deref() == Some(target))?;
        let suffix = &self.queue_order[start..];
        if suffix.len() > 128 {
            return None;
        }
        for (i, id) in suffix.iter().enumerate() {
            if self.queue_order[..start + i].contains(id) {
                return None;
            }
            self.editable_queue_row(id.as_deref()?)?.1.text.as_ref()?;
        }
        Some(suffix)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct QueueTarget {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Turn {
    pub id: String,
    pub role: String,
    pub text: String,
    pub editable: bool,
    pub images: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CommandOutput {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub id: String,
    #[serde(default, rename = "replyTo", skip_serializing_if = "Option::is_none")]
    pub reply_to: Option<String>,
    pub title: String,
    pub text: String,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Policy {
    pub wait: bool,
    pub done: bool,
    pub error: bool,
    pub seconds: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "op", rename_all = "camelCase")]
pub enum Control {
    Interrupt,
    Shutdown,
    Model {
        target: String,
    },
    Effort {
        target: String,
    },
    Goal {
        target: String,
        verb: GoalVerb,
    },
    Recall,
    PreviewQueued {
        targets: Vec<String>,
    },
    PreviewQueuedStream {
        targets: Vec<String>,
    },
    RecallQueued {
        targets: Vec<String>,
    },
    CancelQueued {
        target: String,
    },
    EditQueued {
        target: String,
        text: String,
    },
    // New operation names keep an older hub from dropping the new fields.
    EditQueuedAttached {
        target: String,
        text: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        remove: Vec<usize>,
    },
    Rewind {
        target: String,
    },
    EditTurn {
        target: String,
        text: String,
    },
    ForkTurn {
        target: String,
    },
    Steer {
        text: String,
    },
    FollowUp {
        text: String,
    },
    SteerAttached {
        text: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        images: Vec<Attachment>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        files: Vec<Upload>,
    },
    FollowUpAttached {
        text: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        images: Vec<Attachment>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        files: Vec<Upload>,
    },
    Immediate {
        text: String,
    },
    Reply {
        target: String,
        text: String,
    },
    Inspect {
        target: String,
    },
    Message {
        target: String,
        text: String,
    },
    Stop {
        target: String,
    },
    Revive {
        target: String,
    },
    Notify {
        policy: Policy,
    },
    Dialog {
        target: String,
        key: String,
        x: u16,
        y: u16,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Lifecycle {
    New,
    Resume,
    Fork,
    Clone,
    Archive,
    Delete,
}

impl Lifecycle {
    pub fn name(self) -> &'static str {
        match self {
            Self::New => "new",
            Self::Resume => "resume",
            Self::Fork => "fork",
            Self::Clone => "clone",
            Self::Archive => "archive",
            Self::Delete => "delete",
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum DialogFallback {
    Interactive,
    Recovery,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Dialog {
    pub id: String,
    pub cols: u16,
    pub lines: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback: Option<DialogFallback>,
}

// Cursor within one incarnation of the active branch. A single model
// message can project to multiple text, tool and image rows.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct History {
    pub before: [usize; 2],
    pub positions: Vec<[usize; 2]>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContextUsage {
    pub tokens: u64,
    pub window: u64,
}

/// Display only. Never use child activity or checklist text to authorize file access.
#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentDetails {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effort: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context: Option<ContextUsage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub activity: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub todos: Vec<TodoPhase>,
    /// Ordered live rows before the partial reply. Not part of the saved page.
    #[serde(
        default,
        rename = "providerRows",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub provider_rows: Vec<Message>,
}

/// Display text only. A stream frame replaces the entire partial block list.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Reasoning {
    /// Bridge-local block identity, stable across deltas and reconnects.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub id: String,
    pub text: String,
    pub summary: bool,
    pub active: bool,
}

mod preview;
pub use preview::CommandPreview;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct State {
    pub revision: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub installation: bool,
    #[serde(default, rename = "rolloutCapable", skip_serializing)]
    pub rollout_capable: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub cloneable: bool,
    // Published by the authenticated bridge for its settled, durable branch.
    // Readers send the live revision, not the host journal identity.
    #[serde(default, rename = "journalRevision", skip_serializing)]
    pub journal_revision: Option<String>,
    /// The live owner can verify a saved checkpoint on demand during a turn.
    #[serde(default, rename = "cloneCheckpoint", skip_serializing)]
    pub clone_checkpoint: bool,
    #[serde(default, rename = "sleepCapable", skip_serializing)]
    pub sleep_capable: bool,
    /// The managed bridge is open, but its startup hooks have not settled.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub starting: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub sleeping: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipts: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub turns: bool,
    pub session: Summary,
    pub messages: Vec<Message>,
    /// Inclusive raw message indexes for saved replies that need shared actions.
    #[serde(
        default,
        rename = "savedReplies",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub saved_replies: Vec<[usize; 2]>,
    /// Inclusive raw message indexes for typed image attachments from one saved user send.
    #[serde(default, rename = "savedAlbums", skip_serializing_if = "Vec::is_empty")]
    pub saved_albums: Vec<[usize; 2]>,
    /// Read-only output folders approved by a paired client for this live branch.
    #[serde(
        default,
        rename = "sharedFolders",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub shared_folders: Vec<String>,
    #[serde(default, skip_serializing_if = "MarkdownImages::is_empty")]
    pub images: Arc<MarkdownImages>,
    // Provided by the authenticated local terminal, never by a client or
    // a saved session header. It is not part of the client-facing state.
    #[serde(default, rename = "imageRoot", skip_serializing)]
    pub image_root: Option<std::path::PathBuf>,
    #[serde(
        default,
        rename = "editHistory",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub edit_history: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dialog: Option<Dialog>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub branch: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history: Option<History>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub todos: Vec<TodoPhase>,
    pub commands: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub controls: Option<Controls>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<Policy>,
    pub decision: Option<Decision>,
    pub notice: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<ContextUsage>,
    #[serde(
        default,
        rename = "compactedAt",
        skip_serializing_if = "Option::is_none"
    )]
    pub compacted_at: Option<i64>,
    #[serde(
        default,
        rename = "compactionNotice",
        skip_serializing_if = "Option::is_none"
    )]
    pub compaction_notice: Option<String>,
    /// Ordered live rows before the current reasoning and partial reply.
    #[serde(
        default,
        rename = "providerRows",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub provider_rows: Vec<Message>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reasoning: Vec<Reasoning>,
    #[serde(
        default,
        rename = "commandPreview",
        skip_serializing_if = "Option::is_none"
    )]
    pub command_preview: Option<CommandPreview>,
    pub stream: Option<String>,
}

impl State {
    // Match an overview to the actual reply across independent pane sockets.
    // The bridge may prepend an omission notice; readers strip it and may
    // prepend older pages. Match from the end, not by displayed row number.
    pub fn latest_reply(&self) -> Option<([u8; 16], &str)> {
        use ring::digest;
        let (offset, message) = self
            .messages
            .iter()
            .rev()
            .enumerate()
            .find(|(_, m)| m.role == "assistant" && !m.text.trim().is_empty())?;
        let mut hash = digest::Context::new(&digest::SHA256);
        if let Some(pos) = self
            .history
            .as_ref()
            .and_then(|h| h.positions.iter().rev().nth(offset))
        {
            for n in pos {
                hash.update(&(*n as u64).to_le_bytes());
            }
        }
        hash.update(message.text.as_bytes());
        Some((
            hash.finish().as_ref()[..16].try_into().unwrap(),
            message.text.trim(),
        ))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Attachment {
    pub mime_type: String,
    pub data: Arc<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Upload {
    pub name: String,
    pub data: Arc<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum UploadAttachment {
    Image { mime: String, size: u64 },
    File { name: String, size: u64 },
}

impl UploadAttachment {
    pub fn size(&self) -> u64 {
        match self {
            Self::Image { size, .. } | Self::File { size, .. } => *size,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UploadMode {
    Submit,
    Steer,
    Followup,
}

/// A missing value removes the override from the selected settings layer.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettingEdit {
    pub revision: String,
    pub id: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "setting_value"
    )]
    pub value: Option<serde_json::Value>,
}

fn setting_value<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<serde_json::Value>, D::Error> {
    let value = serde_json::Value::deserialize(deserializer)?;
    if value.is_boolean() || value.is_number() || value.is_string() {
        Ok(Some(value))
    } else {
        Err(serde::de::Error::custom("Expected a scalar setting"))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SettingsSnapshot {
    pub revision: String,
    pub entries: Vec<SettingEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SettingEntry {
    pub id: String,
    pub group: String,
    pub label: String,
    pub description: String,
    pub kind: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "setting_value"
    )]
    pub value: Option<serde_json::Value>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "setting_value"
    )]
    pub saved: Option<serde_json::Value>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "setting_value"
    )]
    pub inherited: Option<serde_json::Value>,
    pub source: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub options: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Client {
    Review {
        id: String,
        request: String,
        decision: String,
        action: ReviewAction,
    },
    Terminal {
        request: String,
        project: String,
        action: crate::terminal::Action,
    },
    Draft {
        request: String,
        selected: String,
        session: String,
        action: crate::drafts::Action,
    },
    SendDraft {
        delivery: crate::drafts::Delivery,
        action: Box<Client>,
    },
    Workbench {
        request: String,
        selected: String,
        revision: u64,
        action: crate::workbench::Action,
    },
    Handoffs {
        request: String,
        action: crate::handoffs::Action,
    },
    Air {
        request: String,
        action: crate::air::Action,
    },
    Tune {
        request: String,
        model: String,
        provider: String,
        advisor: String,
        acquire: bool,
    },
    Providers {
        request: String,
        action: crate::providers::Action,
    },
    Usage {
        request: String,
    },
    Idle {
        request: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        policy: Option<crate::idle::Policy>,
        #[serde(default)]
        revision: String,
    },
    Workspace {
        request: String,
        revision: String,
        path: String,
        allow: bool,
    },
    /// An opaque offer from this selection, never a client-supplied path.
    Image {
        ticket: String,
    },
    ImageChunk {
        ticket: String,
        offset: u64,
    },
    Editor {
        request: String,
        project: String,
        path: String,
        operation: crate::editor::Operation,
    },
    Explorer {
        request: String,
        project: String,
        id: String,
        branch: String,
        query: crate::explorer::Query,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        download: bool,
    },
    Settings {
        request: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        project: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        edit: Option<SettingEdit>,
    },
    Receipt {
        id: String,
        request: String,
        command: String,
    },
    AgentChat {
        id: String,
        request: String,
        target: String,
        version: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        before: Option<[usize; 2]>,
    },
    NewInFolder {
        request: String,
        project: String,
        path: String,
    },
    Manage {
        id: String,
        #[serde(default)]
        project: String,
        revision: String,
        request: String,
        op: Lifecycle,
    },
    /// Reconcile the selected tab, not the work that ran in it. Only send
    /// after Management advertises restore support on this connection.
    Restore {
        id: String,
        revision: String,
        request: String,
    },
    CancelRestore {
        request: String,
    },
    Control {
        id: String,
        revision: String,
        request: String,
        action: Control,
    },
    Complete {
        id: String,
        revision: String,
        request: String,
        text: String,
    },
    Models {
        id: String,
        revision: String,
        request: String,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        catalog: bool,
    },
    Turns {
        id: String,
        revision: String,
        request: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        before: Option<String>,
    },
    Dismiss {
        alert: String,
    },
    DismissMany {
        alerts: Vec<String>,
    },
    History {
        id: String,
        request: String,
        branch: String,
        before: [usize; 2],
    },
    ShareFolder {
        id: String,
        request: String,
        branch: String,
        folder: String,
        allow: bool,
    },
    File {
        id: String,
        request: String,
        branch: String,
        target: String,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        download: bool,
    },
    DownloadNext {
        request: String,
        /// The next byte to read, or None to stop the transfer.
        offset: Option<u64>,
    },
    UploadStart {
        id: String,
        revision: String,
        request: String,
        index: usize,
        attachment: UploadAttachment,
    },
    UploadChunk {
        request: String,
        index: usize,
        offset: u64,
        data: String,
    },
    UploadSubmit {
        id: String,
        revision: String,
        request: String,
        text: String,
        mode: UploadMode,
    },
    UploadCancel {
        request: String,
    },
    QueuePreviewNext {
        request: String,
        index: usize,
        offset: u64,
    },
    List {
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        overview: bool,
    },
    Open {
        id: String,
        #[serde(
            default,
            rename = "savedChat",
            skip_serializing_if = "std::ops::Not::not"
        )]
        saved_chat: bool,
    },
    Submit {
        id: String,
        revision: String,
        request: String,
        text: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        images: Vec<Attachment>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        files: Vec<Upload>,
    },
    Launch {
        id: String,
        request: String,
        decision: String,
        choice: usize,
        text: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        settings: Option<LaunchSettings>,
    },
    Answer {
        id: String,
        request: String,
        decision: String,
        choice: Option<usize>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        text: Option<String>,
    },
}

// Settlement describes the input handler, not completion of the model turn.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum ReceiptStatus {
    NotAdmitted,
    Admitted,
    Settled,
    Failed,
    Unknown,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModelHints {
    /// Effective token limits in item order, only for model lists.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub windows: Vec<u64>,
    /// Absent for legacy, resident-only lists. Empty means no active AIR routes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub air_resident: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "std::collections::HashMap::is_empty")]
    pub air_unavailable: std::collections::HashMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Server {
    ReviewSettings {
        id: String,
        request: String,
        settings: ReviewSettings,
    },
    Terminal {
        request: String,
        project: String,
        event: crate::terminal::Event,
    },
    Draft {
        request: String,
        selected: String,
        session: String,
        event: crate::drafts::Event,
    },
    Workbench {
        request: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        snapshot: Option<crate::workbench::Snapshot>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    Idle {
        request: String,
        policy: crate::idle::Policy,
        revision: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    Handoffs {
        request: String,
        event: crate::handoffs::Event,
    },
    Owner {
        id: String,
        branch: String,
        request: String,
        #[serde(default)]
        run: String,
        action: crate::handoffs::Action,
    },
    Air {
        request: String,
        event: crate::air::Event,
    },
    Tuned {
        request: String,
        project: Option<String>,
        session: Option<String>,
        error: Option<String>,
    },
    Providers {
        request: String,
        event: crate::providers::Event,
    },
    Usage {
        request: String,
        snapshot: Option<crate::usage::Snapshot>,
    },
    QueuePreview {
        id: String,
        request: String,
        images: Vec<Attachment>,
        files: Vec<Upload>,
    },
    QueuePreviewStream {
        id: String,
        request: String,
        attachments: Vec<UploadAttachment>,
    },
    QueuePreviewChunk {
        request: String,
        index: usize,
        offset: u64,
        data: String,
        error: Option<String>,
    },
    UploadAck {
        request: String,
        index: usize,
        offset: u64,
        error: Option<String>,
    },
    #[serde(skip_serializing)]
    Checkpoint {
        id: String,
        request: String,
        #[serde(rename = "journalRevision")]
        journal_revision: Option<String>,
    },
    Image {
        ticket: String,
        data: Option<Arc<str>>,
    },
    ImageChunk {
        ticket: String,
        offset: u64,
        size: u64,
        mime: String,
        data: String,
    },
    Editor {
        request: String,
        reply: crate::editor::Result,
    },
    Explorer {
        request: String,
        reply: crate::explorer::Reply,
    },
    Overview {
        entries: Vec<Overview>,
    },
    Receipt {
        id: String,
        request: String,
        command: String,
        status: ReceiptStatus,
    },
    AgentChat {
        id: String,
        request: String,
        target: String,
        version: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        messages: Option<Vec<Message>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        stream: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        details: Option<AgentDetails>,
        #[serde(skip_serializing_if = "Option::is_none")]
        before: Option<[usize; 2]>,
    },
    Management {
        #[serde(default)]
        projects: Vec<String>,
        /// Present only when the hub supports starting agents from Explorer.
        /// Keys are working directories, values are their approved workspace roots.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        folders: Option<std::collections::BTreeMap<String, String>>,
        /// Only offered to paired clients on a host with an editable list.
        #[serde(
            default,
            rename = "workspaceRevision",
            skip_serializing_if = "Option::is_none"
        )]
        workspace_revision: Option<String>,
        #[serde(default)]
        restore: bool,
        #[serde(default)]
        settings: u8,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        idle: bool,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        workbench: bool,
        #[serde(default, rename = "draftDelivery", skip_serializing_if = "std::ops::Not::not")]
        draft_delivery: bool,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        shell: bool,
        #[serde(default)]
        providers: bool,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        usage: bool,
        #[serde(default)]
        handoffs: bool,
        #[serde(default)]
        air: bool,
        #[serde(
            default,
            rename = "airStatus",
            skip_serializing_if = "std::ops::Not::not"
        )]
        air_status: bool,
        #[serde(default)]
        explorer: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        editor: Option<String>,
    },
    Workspace {
        request: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    Settings {
        request: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        snapshot: Option<SettingsSnapshot>,
        #[serde(skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    Turns {
        id: String,
        request: String,
        items: Vec<Turn>,
        before: Option<String>,
    },
    Forked {
        id: String,
        request: String,
        session: String,
    },
    Managed {
        request: String,
        session: Option<String>,
        error: Option<String>,
    },
    Completions {
        id: String,
        request: String,
        items: Vec<String>,
        #[serde(flatten)]
        hints: ModelHints,
    },
    History {
        id: String,
        request: String,
        branch: String,
        history: History,
        messages: Vec<Message>,
        #[serde(default, skip_serializing_if = "MarkdownImages::is_empty")]
        images: MarkdownImages,
    },
    File {
        id: String,
        request: String,
        name: String,
        mime: String,
        data: String,
    },
    Download {
        request: String,
        name: String,
        size: u64,
        offset: u64,
        data: String,
        sha256: String,
    },
    DownloadError {
        request: String,
        error: String,
    },
    AlertsEnabled,
    List {
        sessions: Vec<Summary>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        rollout: Vec<Rollout>,
    },
    /// Bridge-only reply to an installation challenge on this connection.
    Upgrade {
        id: String,
        request: String,
        status: UpgradeStatus,
    },
    State {
        state: State,
    },
    Stream {
        id: String,
        stream: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        branch: Option<String>,
        #[serde(
            default,
            rename = "airProgress",
            skip_serializing_if = "Option::is_none"
        )]
        air_progress: Option<AirProgress>,
        #[serde(
            default,
            rename = "providerRows",
            skip_serializing_if = "Vec::is_empty"
        )]
        provider_rows: Vec<Message>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        reasoning: Vec<Reasoning>,
        /// Replaces the current tail; omission clears it.
        #[serde(
            default,
            rename = "commandPreview",
            skip_serializing_if = "Option::is_none"
        )]
        command_preview: Option<CommandPreview>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        activity: Option<String>,
    },
    Launched {
        id: String,
        request: String,
        session: Option<String>,
        error: Option<String>,
    },
    Result {
        id: String,
        request: String,
        error: Option<String>,
    },
    Error {
        id: Option<String>,
        error: String,
    },
}
