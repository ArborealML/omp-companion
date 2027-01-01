use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChatRights {
    pub read: bool,
    pub discuss: bool,
    pub prompt: bool,
    pub answer: bool,
}

impl ChatRights {
    pub const READ: Self = Self {
        read: true,
        discuss: false,
        prompt: false,
        answer: false,
    };
    pub const ALL: Self = Self {
        read: true,
        discuss: true,
        prompt: true,
        answer: true,
    };

    pub fn intersect(self, other: Self) -> Self {
        Self {
            read: self.read && other.read,
            discuss: self.discuss && other.discuss,
            prompt: self.prompt && other.prompt,
            answer: self.answer && other.answer,
        }
    }

    pub fn allows(self, permission: ChatPermission) -> bool {
        self.read
            && match permission {
                ChatPermission::Read => true,
                ChatPermission::Discuss => self.discuss,
                ChatPermission::Prompt => self.prompt,
                ChatPermission::Answer => self.answer,
                ChatPermission::Manage => false,
            }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChatPermission {
    Read,
    Discuss,
    Prompt,
    Answer,
    Manage,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessStamp {
    pub audience_revision: u64,
    pub membership_generation: u64,
    pub permission_generation: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PermissionGenerations {
    pub read: u64,
    pub discuss: u64,
    pub prompt: u64,
    pub answer: u64,
    pub manage: u64,
}

impl PermissionGenerations {
    pub fn get(self, permission: ChatPermission) -> u64 {
        match permission {
            ChatPermission::Read => self.read,
            ChatPermission::Discuss => self.discuss,
            ChatPermission::Prompt => self.prompt,
            ChatPermission::Answer => self.answer,
            ChatPermission::Manage => self.manage,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistoryTip {
    pub sequence: u64,
    // Advance for in-place changes to the published view, even when no row is appended.
    pub revision: u64,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AccessAction {
    Catalog {},
    OpenChat { chat_id: String },
    InspectAgent { agent_id: String },
    CreateWorkspace { name: String, default_agent_name: String },
    CreateRestrictedChat {
        workspace_id: String,
        agent_id: Option<String>,
        title: String,
        allow_later_readers: bool,
    },
    RenameAgent { agent_id: String, name: String },
    CreateInvite { workspace_id: String, recipient_id: String, expires_at: i64 },
    BindInvite { invite_id: String },
    ReadInvite { invite_id: String },
    ApproveInvite { invite_id: String, challenge_id: String },
    ClaimInvite { invite_id: String },
    JoinWorkspace { invite_id: String },
    CancelInvite { invite_id: String },
    DeclineInvite { invite_id: String },
    PreviewShare { chat_id: String, recipient_id: String, rights: ChatRights },
    OfferShare { chat_id: String, preview_id: String, expires_at: i64 },
    ReadShareOffer { chat_id: String, offer_id: String },
    AcceptShare { chat_id: String, offer_id: String },
    CancelShare { chat_id: String, offer_id: String },
    DeclineShare { chat_id: String, offer_id: String },
    RevokeChatRights {
        chat_id: String,
        person_id: String,
        grant_generation: u64,
        retain: ChatRights,
    },
    RemoveMember { workspace_id: String, person_id: String, membership_generation: u64 },
}

impl AccessAction {
    pub fn chat_id(&self) -> Option<&str> {
        match self {
            Self::OpenChat { chat_id }
            | Self::PreviewShare { chat_id, .. }
            | Self::OfferShare { chat_id, .. }
            | Self::ReadShareOffer { chat_id, .. }
            | Self::AcceptShare { chat_id, .. }
            | Self::CancelShare { chat_id, .. }
            | Self::DeclineShare { chat_id, .. }
            | Self::RevokeChatRights { chat_id, .. } => Some(chat_id),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessError {
    Unavailable,
    Invalid,
    Stale,
    NotShareable,
    Conflict,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AccessResponse {
    Catalog { workspaces: Vec<WorkspaceSummary> },
    Workspace { workspace: WorkspaceSummary },
    Chat { chat: ChatSummary, readers: Vec<Reader> },
    Agent { agent: AgentSummary, chats: Vec<ChatSummary> },
    Invite { invite: InviteView },
    SharePreview { preview: SharePreview },
    ShareOffer { preview: SharePreview, expires_at: i64 },
    Updated {},
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceSummary {
    pub workspace_id: String,
    pub name: String,
    pub membership_generation: u64,
    pub members: Option<Vec<Member>>,
    pub default_agent: Option<AgentSummary>,
    pub chats: Vec<ChatSummary>,
    /// Catalog only. Computed for this reader and device, never a read receipt.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub activity: std::collections::BTreeMap<String, ChatActivity>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChatActivity {
    Answer,
    Unread,
    Working,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Member {
    pub person_id: String,
    pub membership_generation: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentSummary {
    pub agent_id: String,
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChatSummary {
    pub chat_id: String,
    pub workspace_id: String,
    pub title: String,
    pub agent: AgentSummary,
    pub rights: ChatRights,
    pub audience_revision: u64,
    pub membership_generation: u64,
    pub permission_generations: PermissionGenerations,
}

impl ChatSummary {
    pub fn stamp(&self, permission: ChatPermission) -> Option<AccessStamp> {
        let permission_generation = self.permission_generations.get(permission);
        (permission_generation != 0).then_some(AccessStamp {
            audience_revision: self.audience_revision,
            membership_generation: self.membership_generation,
            permission_generation,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reader {
    pub person_id: String,
    pub rights: ChatRights,
    pub grant_generation: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvitePhase {
    Issued,
    Bound,
    Approved,
    Claimed,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InviteView {
    pub invite_id: String,
    pub workspace_id: String,
    pub workspace_name: String,
    pub issuer_id: String,
    pub recipient_id: String,
    // An attempt identifier, never the invitation secret or a credential.
    pub challenge_id: Option<String>,
    pub phase: InvitePhase,
    pub expires_at: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FutureAudience {
    EntirePublishedHistory,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreviewStamp {
    pub history_tip: HistoryTip,
    pub audience_revision: u64,
    pub access_revision: u64,
    pub recipient_membership_generation: u64,
    pub agent_revision: u64,
    pub funding_revision: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SharePreview {
    pub preview_id: String,
    pub workspace_id: String,
    pub chat_id: String,
    pub title: String,
    pub agent: AgentSummary,
    pub issuer_id: String,
    pub recipient_id: String,
    pub rights: ChatRights,
    pub readers: Vec<Reader>,
    pub provider: String,
    pub funding: String,
    pub future_audience: FutureAudience,
    pub stamp: PreviewStamp,
}
