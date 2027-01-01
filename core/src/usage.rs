//! Personal hub quota display. No account identifiers, credentials or raw provider payloads.
use serde::{Deserialize, Serialize};

pub const DISPLAY_ONLY: &str = ":display-only";
pub const AGY_GEMINI: &str = ":agy:gemini";
pub const AGY_CLAUDE_GPT: &str = ":agy:claude-gpt";

pub const STALE_AFTER_MS: u64 = 10 * 60_000;
pub const OBSERVATION_GAP_MS: u64 = 20 * 60_000;
const MIN_PACE_MS: u64 = 5 * 60_000;
const PACE_LOOKBACK_MS: u64 = 60 * 60_000;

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
    /// None means the hub does not support history; Some(empty) is a real empty history.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history: Option<Vec<Series>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Series {
    /// A hub-local sequence number, unrelated to any credential identity.
    pub id: u64,
    /// Indices into this snapshot only, not an account identifier.
    pub report: usize,
    pub limit: usize,
    /// The provider reports a pool, not a verifiable individual account.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub pooled: bool,
    /// The latest point still represents a usable reading in this snapshot.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub current: bool,
    pub points: Vec<Sample>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Sample {
    /// Provider observation time, not the time a client requested it.
    pub at: u64,
    pub used: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reset: Option<u64>,
    #[serde(default, skip_serializing_if = "Break::is_continuous")]
    pub break_before: Break,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Break {
    #[default]
    Continuous,
    Reset,
    Gap,
}

impl Break {
    fn is_continuous(&self) -> bool { *self == Self::Continuous }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Pace {
    Stale,
    Learning,
    Flat,
    Exhausted,
    Rising { points_per_hour: f64, exhaustion_at: u64, reset_at: Option<u64> },
}

impl Series {
    pub fn pace(&self, now: u64) -> Pace {
        let Some(last) = self.points.last() else { return Pace::Learning; };
        if !self.current || now.saturating_sub(last.at) >= STALE_AFTER_MS
            || last.reset.is_some_and(|reset| reset <= now)
        {
            return Pace::Stale;
        }
        if last.used >= 100 { return Pace::Exhausted; }
        let mut first = last;
        for point in self.points[..self.points.len() - 1].iter().rev() {
            if first.break_before != Break::Continuous || point.at >= first.at || point.used > first.used
                || first.at - point.at > OBSERVATION_GAP_MS || last.at - point.at > PACE_LOOKBACK_MS
                || point.reset.is_some_and(|reset| reset <= first.at)
            {
                break;
            }
            first = point;
        }
        let elapsed = last.at - first.at;
        if elapsed < MIN_PACE_MS { return Pace::Learning; }
        let used = last.used - first.used;
        if used == 0 { return Pace::Flat; }
        let exhaustion = (elapsed * u64::from(100 - last.used)).div_ceil(u64::from(used));
        Pace::Rising {
            points_per_hour: f64::from(used) * 3_600_000. / elapsed as f64,
            exhaustion_at: last.at.saturating_add(exhaustion),
            reset_at: last.reset,
        }
    }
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
        assert!(snapshot.history.is_none());
        assert_eq!(snapshot.reports[0].state, State::Available);
        assert_eq!(snapshot.reports[0].limits[0].remaining(), Some(77));
        assert_eq!(snapshot.reports[0].limits[1].remaining(), Some(0));
    }

    #[test]
    fn forecast_uses_only_recent_observations_in_the_same_cycle() {
        let minute = 60_000;
        let reset = 41 * minute;
        let point = |min, used, break_before| Sample { at: min * minute, used, reset: Some(reset), break_before };
        let mut series = Series { id: 1, report: 0, limit: 0, pooled: false, current: true, points: vec![
            point(1, 90, Break::Continuous), point(8, 20, Break::Reset), point(18, 40, Break::Continuous),
        ] };
        assert_eq!(series.pace(18 * minute), Pace::Rising {
            points_per_hour: 120., exhaustion_at: 48 * minute, reset_at: Some(reset),
        });
        assert_eq!(series.pace(28 * minute), Pace::Stale);
        series.points[2].break_before = Break::Gap;
        assert_eq!(series.pace(18 * minute), Pace::Learning);
        series.points[2] = point(18, 20, Break::Continuous);
        assert_eq!(series.pace(18 * minute), Pace::Flat);
        series.points[2] = point(18, 100, Break::Continuous);
        assert_eq!(series.pace(18 * minute), Pace::Exhausted);
        series.current = false;
        assert_eq!(series.pace(18 * minute), Pace::Stale);
    }
}
