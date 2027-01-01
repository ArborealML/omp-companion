//! Personal hub quota display. No account identifiers, credentials or raw provider payloads.
use serde::{Deserialize, Serialize};

pub const DISPLAY_ONLY: &str = ":display-only";
pub const AGY_GEMINI: &str = ":agy:gemini";
pub const AGY_CLAUDE_GPT: &str = ":agy:claude-gpt";

#[derive(Debug, Default, Copy, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Billing {
    #[default]
    Unknown,
    Metered,
    Unlimited,
}

#[derive(Debug, Default, Copy, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum State {
    #[default]
    Available,
    Missing,
    NotInstalled,
    Disabled,
    Restricted,
    Disconnected,
    Exhausted,
    Stale,
    Unavailable,
}

impl State {
    fn is_available(&self) -> bool { *self == Self::Available }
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
    #[serde(default, skip_serializing_if = "State::is_available")]
    pub state: State,
}

impl Limit {
    pub fn remaining(&self) -> Option<u16> {
        match self.state {
            State::Exhausted => Some(0),
            State::Available => self.percent.map(|used| 100u16.saturating_sub(used)),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub provider: String,
    /// Provider observation time in milliseconds since the Unix epoch, or zero if unknown.
    pub fetched_at: u64,
    pub limits: Vec<Limit>,
    pub billing: Billing,
    #[serde(default, skip_serializing_if = "State::is_available")]
    pub state: State,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Snapshot {
    pub reports: Vec<Report>,
    /// The redacted CLI probe failed; native quota may still be present.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub omp_unavailable: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quota_from_an_older_hub_still_displays_remaining_headroom() {
        let snapshot: Snapshot = serde_json::from_str(r#"{"reports":[{
            "provider":"openai-codex", "fetchedAt":10, "billing":"unknown",
            "limits":[{"label":"Five hours","percent":23,"billing":"unknown"},
                      {"label":"Weekly","percent":115,"billing":"unknown"}]
        }]}"#).unwrap();
        assert!(!snapshot.omp_unavailable);
        assert_eq!(snapshot.reports[0].state, State::Available);
        assert_eq!(snapshot.reports[0].limits[0].remaining(), Some(77));
        assert_eq!(snapshot.reports[0].limits[1].remaining(), Some(0));
    }
}
