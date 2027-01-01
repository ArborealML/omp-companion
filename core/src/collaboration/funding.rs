//! Funding messages carry choices and limits, not provider credentials or permission to prompt.

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelRoute {
    pub provider: String,
    pub route: String,
    pub model: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FundingContext {
    pub audience_revision: u64,
    pub policy_revision: u64,
}

/// Each approved ceiling applies to both tokens and bytes, independently.
/// The gateway must enforce token counts on the actual model input and generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallLimits {
    pub input: u32,
    pub output: u32,
}

/// The input and output limits are per call, not a currency estimate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallBudget {
    pub calls: u32,
    pub limits: CallLimits,
}

/// The hub supplies the authenticated author and device separately. Do not log this value.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FundingPrompt {
    pub chat_id: String,
    pub operation_id: String,
    pub draft_revision: u64,
    pub context: FundingContext,
    pub text: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum PayerRule {
    LastWaker,
    Person { person_id: String },
}

impl Default for PayerRule {
    fn default() -> Self {
        Self::LastWaker
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum FundingMode {
    Allowance,
    PerPrompt { approval_id: String },
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum FundingAction {
    SelectProvider { chat_id: String, route: ModelRoute },
    PinPayer { chat_id: String, payer_id: Option<String> },
    WorkspaceDefault { workspace_id: String, rule: PayerRule },
    ProviderOverride { workspace_id: String, provider: String, rule: Option<PayerRule> },
    GrantAllowance {
        chat_id: String,
        beneficiary_id: String,
        route: ModelRoute,
        budget: CallBudget,
        expires_at: i64,
    },
    RefillAllowance { chat_id: String, allowance_id: String, additional_calls: u32 },
    WithdrawAllowance { chat_id: String, allowance_id: String },
    ViewAllowance { chat_id: String, allowance_id: String },
    RequestApproval { prompt: FundingPrompt, budget: CallBudget, expires_at: i64 },
    ReviewApproval { chat_id: String, approval_id: String },
    ApprovePrompt { chat_id: String, approval_id: String },
    WithdrawApproval { chat_id: String, approval_id: String },
    ListManagement { chat_id: String, after: Option<String> },
    View { chat_id: String },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FundingSelection {
    pub route: ModelRoute,
    pub payer_id: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowanceView {
    pub allowance_id: String,
    pub payer_id: String,
    pub beneficiary_id: String,
    pub route: ModelRoute,
    pub budget: CallBudget,
    pub remaining_calls: u32,
    pub expires_at: i64,
    pub withdrawn: bool,
}

/// A payer's own authorizations. Exact draft text requires a separate review request.
#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum FundingManagementEntry {
    Allowance {
        allowance: AllowanceView,
        beneficiary_name: String,
        can_refill: bool,
    },
    Approval {
        approval_id: String,
        approved: bool,
        beneficiary_name: String,
        route: ModelRoute,
        budget: CallBudget,
        expires_at: i64,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FundingCallState {
    Reserved,
    PossiblySpent,
    Complete,
    Released,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FundingCall {
    pub call_id: String,
    pub operation_id: String,
    pub step: u32,
    pub payer_id: String,
    pub route: ModelRoute,
    pub limits: CallLimits,
    pub state: FundingCallState,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum FundingReply {
    Updated,
    Selection { selection: FundingSelection, allowance: Option<AllowanceView> },
    Allowance { allowance: AllowanceView },
    Management { entries: Vec<FundingManagementEntry>, next: Option<String> },
    ApprovalRequested { approval_id: String },
    ApprovalPreview {
        approval_id: String,
        approved: bool,
        prompt: FundingPrompt,
        beneficiary_id: String,
        payer_id: String,
        route: ModelRoute,
        budget: CallBudget,
        expires_at: i64,
    },
    Approved { approval_id: String },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FundingError {
    Unavailable,
    InvalidLimits,
    Conflict,
    StaleContext,
    StaleSelection,
    MissingPayer,
    MissingConsent,
    ExpiredConsent,
    WithdrawnConsent,
    StaleConsent,
    ConsentBudget,
    Quota,
    HeadBlocked,
    NotReady,
    PossiblySpent,
}
