//! Personal hub quota display. No account identifiers, credentials or raw provider payloads.
use serde::{Deserialize, Serialize};

#[derive(Debug, Default, Copy, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Billing {
    #[default]
    Unknown,
    Metered,
    Unlimited,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Limit {
    pub label: String,
    /// None applies to the provider; a display-only counter does not gate a model.
    pub model: Option<String>,
    /// Whole percentage consumed, not remaining context.
    pub percent: Option<u16>,
    pub resets_at: Option<u64>,
    pub amount: Option<String>,
    pub billing: Billing,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub provider: String,
    /// Provider observation time in milliseconds since the Unix epoch, or zero if unknown.
    pub fetched_at: u64,
    pub limits: Vec<Limit>,
    pub billing: Billing,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    pub reports: Vec<Report>,
}
