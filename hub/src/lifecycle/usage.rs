use std::{env, process::Stdio, time::Duration};

use omp_core::usage::{Billing, DISPLAY_ONLY, Limit, Report, Snapshot, State};
use serde_json::Value;
use tokio::{io::AsyncReadExt, process::Command, time::{self, timeout}};

use super::{Manager, still_available};

mod native;
pub(super) use native::NativeHost;

const PROBE_TIMEOUT: Duration = Duration::from_secs(20);
const REAP_TIMEOUT: Duration = Duration::from_secs(1);
const MAX_OUTPUT: usize = 2 * 1024 * 1024;
const MAX_DIAGNOSTIC: u64 = 8 * 1024;
const MAX_REPORTS: usize = 128;
const MAX_LIMITS: usize = 1024;
const MAX_NUMBER: u64 = (1 << 53) - 1;
const CODEX: &str = "openai-codex";

impl Manager {
    pub(crate) fn same_usage_profile(&self, other: &Self) -> bool {
        self.profile == other.profile && self.profile_identity == other.profile_identity
            && self.omp == other.omp && self.native_usage == other.native_usage
    }

    pub(crate) fn usage_profile_available(&self) -> bool {
        still_available(&self.profile, self.profile_identity)
    }

    pub(crate) fn native_usage_available(&self) -> bool {
        self.native_usage.as_ref().is_some_and(NativeHost::available)
    }

    pub(crate) async fn read_usage(&self, authorized: impl Fn() -> bool) -> Option<(Snapshot, Vec<Option<u64>>, bool)> {
        let available = || authorized() && self.usage_profile_available();
        if !available() { return None; }
        let (omp, native) = tokio::join!(
            self.redacted_usage(&available),
            async {
                match &self.native_usage {
                    Some(host) => Some(host.read(self, &available).await),
                    None => None,
                }
            }
        );
        if !available() { return None; }
        let Some(mut native) = native else { return omp.map(|(snapshot, ids)| (snapshot, ids, false)); };
        if !self.native_usage_available() {
            // The native command may finish before OMP. Recheck its account
            // home before publishing anything from the completed probe.
            native.limits.clear();
            native.fetched_at = 0;
            native.state = State::Unavailable;
        }
        let (mut snapshot, mut ids) = omp.unwrap_or_else(|| (
            Snapshot { omp_unavailable: true, ..Snapshot::default() }, Vec::new(),
        ));
        // The native account is not an OMP credential pool. In particular, a
        // missing extension report must not appear as a second native account.
        let mut index = 0;
        snapshot.reports.retain(|report| {
            if report.provider == native.provider {
                ids.remove(index);
                false
            } else {
                index += 1;
                true
            }
        });
        snapshot.reports.push(native);
        ids.push(None);
        Some((snapshot, ids, true))
    }

    async fn redacted_usage(&self, available: &impl Fn() -> bool) -> Option<(Snapshot, Vec<Option<u64>>)> {
        let mut command = self.cli_command();
        command
            .args(["usage", "--json", "--redact", "--no-extensions"])
            .current_dir(&self.profile)
            .env_clear()
            // The normal CLI loads home and config-root .env files as well as the
            // agent directory. Keep all of those lookups in the managed profile,
            // and use the nonempty default sentinel so dotenv cannot select another one.
            .env("HOME", &self.profile)
            .env("USERPROFILE", &self.profile)
            .env("PI_CONFIG_DIR", ".")
            .env("OMP_PROFILE", "default")
            .env("PI_PROFILE", "default")
            .env("PI_CODING_AGENT_DIR", &self.profile)
            .env("XDG_CONFIG_HOME", &self.profile)
            .env("XDG_DATA_HOME", &self.profile)
            .env("XDG_STATE_HOME", &self.profile)
            .env("XDG_CACHE_HOME", &self.profile)
            .env("OMP_SKIP_SETUP", "1");
        if let Some(path) = env::var_os("PATH") { command.env("PATH", path); }
        let output = probe(command, false, available).await?;
        output.success.then(|| project(&output.stdout)).flatten()
    }
}

struct ProbeOutput {
    success: bool,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

async fn probe(mut command: Command, diagnostics: bool, available: &impl Fn() -> bool) -> Option<ProbeOutput> {
    if !available() { return None; }
    for name in ["TMPDIR", "TMP", "TEMP", "SystemRoot", "WINDIR"] {
        if let Some(value) = env::var_os(name) { command.env(name, value); }
    }
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(if diagnostics { Stdio::piped() } else { Stdio::null() })
        .kill_on_drop(true)
        .spawn().ok()?;
    let stdout = child.stdout.take()?;
    let stderr = child.stderr.take();
    let exchange = async {
        let output = async {
            let mut output = Vec::new();
            stdout.take((MAX_OUTPUT + 1) as u64).read_to_end(&mut output).await.ok()?;
            (output.len() <= MAX_OUTPUT).then_some(output)
        };
        let diagnostic = async {
            let mut bytes = Vec::new();
            if let Some(stderr) = stderr {
                stderr.take(MAX_DIAGNOSTIC).read_to_end(&mut bytes).await.ok()?;
            }
            Some(bytes)
        };
        let (stdout, stderr) = tokio::try_join!(
            async { output.await.ok_or(()) },
            async { diagnostic.await.ok_or(()) },
        ).ok()?;
        Some(ProbeOutput { success: child.wait().await.ok()?.success(), stdout, stderr })
    };
    // The hub owns both probes. Cancel them if its managed profile changes.
    let cancelled = async {
        while available() { time::sleep(Duration::from_millis(100)).await; }
    };
    let output = tokio::select! {
        biased;
        _ = cancelled => None,
        result = timeout(PROBE_TIMEOUT, exchange) => result.ok().flatten(),
    };
    if output.is_none() { let _ = timeout(REAP_TIMEOUT, child.kill()).await; }
    output.filter(|_| available())
}

fn identifier(value: &Value) -> Option<&str> {
    value.as_str().filter(|text| {
        text.len() <= 96 && text.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
            && text.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    })
}

fn millis(value: &Value) -> Option<u64> {
    value.as_u64().filter(|ms| (1..=MAX_NUMBER).contains(ms))
}

fn number(value: &Value) -> Option<f64> {
    value.as_f64().filter(|&n| (0.0..=MAX_NUMBER as f64).contains(&n))
}

fn used_percent(fraction: f64) -> u16 {
    let percent = (fraction * 100.0).round().min(u16::MAX.into()) as u16;
    if fraction < 1.0 { percent.min(99) } else { percent }
}

fn state_hint(row: &Value) -> State {
    match row["status"].as_str() {
        _ if row["disabled"] == true => State::Disabled,
        _ if row["stale"] == true => State::Stale,
        Some("exhausted") => State::Exhausted,
        Some("disabled") => State::Disabled,
        Some("stale") => State::Stale,
        Some("disconnected") => State::Disconnected,
        Some("unavailable") => State::Unavailable,
        _ => State::Available,
    }
}

fn billing_hint(row: &Value) -> Option<Billing> {
    match row["billing"].as_str() {
        Some("unlimited") => Some(Billing::Unlimited),
        Some("metered") => Some(Billing::Metered),
        _ if row["unlimited"].as_bool() == Some(true) => Some(Billing::Unlimited),
        _ if row["metered"].as_bool() == Some(true) || row["tokenBasedBilling"].as_bool() == Some(true) => Some(Billing::Metered),
        _ => None,
    }
}

fn has_note(row: &Value, expected: &str) -> bool {
    row["notes"].as_array().is_some_and(|notes| notes.iter().any(|note| note.as_str() == Some(expected)))
}

fn numeric_amount(used: Option<f64>, cap: Option<f64>, remaining: Option<f64>, unit: &Value) -> Option<String> {
    let unit = match unit.as_str()? {
        "tokens" => "tokens",
        "requests" => "requests",
        "credits" => "credits",
        "usd" => "USD",
        "minutes" => "minutes",
        "bytes" => "bytes",
        _ => return None,
    };
    // Prefer the provider's balance. Only derive exact counts, not fractional
    // charges where subtraction can introduce spurious decimal places.
    let remaining = remaining.or_else(|| {
        let (used, cap) = used.zip(cap)?;
        (used.fract() == 0. && cap.fract() == 0.).then(|| (cap - used).max(0.))
    });
    match (remaining, cap, used) {
        (Some(left), Some(cap), _) => Some(format!("{left} of {cap} {unit} remaining")),
        (Some(left), _, _) => Some(format!("{left} {unit} remaining")),
        (_, Some(cap), Some(used)) => Some(format!("{used} {unit} used · {cap} {unit} limit")),
        (_, Some(cap), _) => Some(format!("{cap} {unit} limit")),
        (_, _, Some(used)) => Some(format!("{used} {unit} used")),
        _ => None,
    }
}

fn window_name(row: &Value) -> Option<String> {
    let id = row["window"]["id"].as_str().or_else(|| row["scope"]["windowId"].as_str())?;
    match id {
        "weekly" => return Some("Weekly".into()),
        "monthly" => return Some("Monthly".into()),
        "daily" => return Some("Daily".into()),
        "interval" => return Some("Interval".into()),
        "retry-after" => return Some("Retry window".into()),
        _ => (),
    }
    let (count, unit) = id.split_at_checked(id.bytes().take_while(u8::is_ascii_digit).count())?;
    let count = count.parse::<u32>().ok().filter(|n| (1..=10_000).contains(n))?;
    let unit = match unit {
        "s" => "Second",
        "m" => "Minute",
        "h" => "Hour",
        "d" => "Day",
        "w" => "Week",
        "mo" => "Month",
        _ => return None,
    };
    Some(format!("{count} {unit}{}", if count == 1 { "" } else { "s" }))
}

fn limit_id(row: &Value) -> &str {
    row["id"].as_str().unwrap_or("")
}

fn codex_plan_window(row: &Value) -> bool {
    matches!(limit_id(row), "openai-codex:primary" | "openai-codex:secondary")
}

fn claude_scope(row: &Value) -> Option<(String, Option<String>)> {
    match limit_id(row) {
        "anthropic:5h" => Some(("Claude 5 Hour".into(), None)),
        "anthropic:7d" => Some(("Claude 7 Day".into(), None)),
        "anthropic:extra" => Some(("Claude Extra Usage".into(), Some(DISPLAY_ONLY.into()))),
        id => {
            let tier = id.strip_prefix("anthropic:7d:")?;
            let name = match tier {
                "opus" => "Opus",
                "sonnet" => "Sonnet",
                "fable" => "Fable",
                "mythos" => "Mythos",
                _ => return Some(("Claude weekly model limit".into(), Some(DISPLAY_ONLY.into()))),
            };
            Some((format!("Claude 7 Day ({name})"), Some(format!(":tier:{tier}"))))
        }
    }
}

fn safe_title<'a>(row: &'a Value, provider: &str) -> Option<&'a str> {
    if provider == "kiro" && limit_id(row) == "kiro:credits" { return Some("Kiro credits"); }
    let label = row["label"].as_str()?;
    // OMP redacts identity fields, not provider-generated labels. Unrecognized
    // labels can contain customer plan, product or meter names; show the
    // normalized window instead of passing through free text.
    match label {
        "5 Hour" | "Five hours" => Some("5 Hours"),
        "7 Day" | "7 Days" => Some("Weekly"),
        "Weekly" | "Monthly" | "Daily" | "Interval" | "Usage window" | "Monthly allowance"
        | "Premium Requests" | "AI Credits" | "Credit balance" | "Extra usage balance"
        | "Cursor Models" | "Other Models" | "Personal Usage" | "On-Demand Usage"
        | "Other Models (prepaid credit)" | "Prompt Credits" | "Flow Credits" | "Flex Credits"
        | "Synthetic Credits" | "Overage credits" | "Daily Quota" | "ClinePass"
        | "Grok Build (Weekly)" | "API (Weekly)" | "Concurrency"
        | "Requests (rolling 5h)" | "Requests (soft cap)" | "Requests (burst ceiling)" => Some(label),
        _ if provider == "xai-oauth" && limit_id(row).starts_with("xai-oauth:product:") => Some("Weekly product quota"),
        _ => None,
    }
}

fn codex_scope(row: &Value, plan_windows: bool) -> (String, Option<String>) {
    let id = limit_id(row);
    let suffix = id.rsplit(':').next().unwrap_or("");
    let window_name = || window_name(row).unwrap_or_else(|| {
        match suffix {
            "primary" => "Primary window",
            "secondary" => "Secondary window",
            _ => "Usage limit",
        }.into()
    });
    match id {
        "openai-codex:primary" | "openai-codex:secondary" => (window_name(), None),
        "openai-codex:spend-cap" => ("Spend cap".into(), plan_windows.then(|| DISPLAY_ONLY.into())),
        "openai-codex:spark:primary" | "openai-codex:spark:secondary" => {
            (window_name(), Some("gpt-5.3-codex-spark".into()))
        }
        // Other features are not routed chat meters, and their raw names come
        // from the provider's free text rather than the model catalog.
        _ => (format!("Additional quota ({})", window_name()), Some(DISPLAY_ONLY.into())),
    }
}

fn project_limit(row: &Value, provider: &str, plan_windows: bool) -> Option<Limit> {
    row.as_object()?;
    let amount = &row["amount"];
    let used = number(&amount["used"]);
    let cap = number(&amount["limit"]);
    let remaining = number(&amount["remaining"]);
    let fraction = number(&amount["usedFraction"])
        .or_else(|| used.zip(cap.filter(|cap| *cap > 0.0)).map(|(used, cap)| used / cap))
        .or_else(|| used.filter(|_| amount["unit"] == "percent").map(|used| used / 100.0))
        .or_else(|| number(&amount["remainingFraction"]).filter(|n| *n <= 1.0).map(|remaining| 1.0 - remaining))
        .or_else(|| remaining.zip(cap.filter(|cap| *cap > 0.0)).map(|(left, cap)| (1.0 - left / cap).max(0.0)))
        .or_else(|| (amount["unit"] == "percent").then_some(remaining).flatten().map(|left| (1.0 - left / 100.0).max(0.0)));
    let billing = billing_hint(row).or_else(|| billing_hint(amount)).unwrap_or_else(|| {
        // Copilot represents an explicit unlimited quota by this exact marker.
        // Do not return the note or try to interpret arbitrary prose.
        if provider == "github-copilot" && has_note(row, "Unlimited") {
            Billing::Unlimited
        } else if amount["unit"] == "usd" && (used.is_some() || cap.is_some() || remaining.is_some()) {
            Billing::Metered
        } else {
            Billing::Unknown
        }
    });
    let state = state_hint(row);
    let percent = match state {
        State::Exhausted => Some(100),
        State::Available | State::Stale if billing != Billing::Unlimited => fraction.map(used_percent),
        _ => None,
    };
    let (label, model) = if provider == CODEX {
        codex_scope(row, plan_windows)
    } else if let Some(scoped) = (provider == "anthropic").then(|| claude_scope(row)).flatten() {
        scoped
    } else {
        let model = row["scope"]["modelId"].as_str().filter(|model| !model.is_empty()).map(|_| {
            identifier(&row["scope"]["modelId"]).unwrap_or(DISPLAY_ONLY).to_owned()
        });
        let title = safe_title(row, provider).map(str::to_owned)
            .or_else(|| window_name(row))
            .unwrap_or_else(|| "Usage limit".into());
        (title, model)
    };
    Some(Limit {
        label,
        model,
        percent,
        resets_at: (state != State::Disabled).then(|| millis(&row["window"]["resetsAt"])).flatten(),
        amount: matches!(state, State::Available | State::Exhausted | State::Stale)
            .then(|| numeric_amount(used, cap, remaining, &amount["unit"])).flatten(),
        billing,
        state,
    })
}

fn project_report(row: &Value) -> Option<Report> {
    let provider = identifier(&row["provider"])?;
    let raw_limits = row["limits"].as_array().map_or(&[][..], Vec::as_slice);
    let plan_windows = provider == CODEX && raw_limits.iter().any(codex_plan_window);
    let limits: Vec<_> = raw_limits.iter()
        .filter_map(|limit| project_limit(limit, provider, plan_windows)).collect();
    let billing = billing_hint(row).or_else(|| billing_hint(&row["metadata"])).unwrap_or_else(|| {
        if provider == "stencil" && has_note(row, "Usage on this account is not metered.") {
            Billing::Unlimited
        } else if provider == "anthropic" && row["metadata"]["spendOnly"].as_bool() == Some(true) {
            Billing::Metered
        } else if !limits.is_empty() && raw_limits.len() == limits.len()
            && limits.iter().all(|limit| limit.billing == Billing::Unlimited)
        {
            Billing::Unlimited
        } else {
            Billing::Unknown
        }
    });
    Some(Report {
        provider: provider.into(),
        fetched_at: millis(&row["fetchedAt"]).unwrap_or_default(),
        state: match state_hint(row) {
            State::Available if limits.is_empty() && billing == Billing::Unknown => State::Missing,
            state => state,
        },
        limits,
        billing,
    })
}

fn project(data: &[u8]) -> Option<(Snapshot, Vec<Option<u64>>)> {
    let payload: Value = serde_json::from_slice(data).ok()?;
    let reports = payload["reports"].as_array()?;
    let unavailable = [
        ("accountsWithoutUsage", State::Missing),
        ("disabledCredentials", State::Disabled),
        ("orgPolicyRejectedAccounts", State::Restricted),
    ].map(|(field, state)| (payload[field].as_array().map_or(&[][..], Vec::as_slice), state));
    let limit_count = reports.iter().map(|row| row["limits"].as_array().map_or(0, Vec::len)).sum::<usize>();
    if reports.len() + unavailable.iter().map(|(rows, _)| rows.len()).sum::<usize>() > MAX_REPORTS
        || limit_count > MAX_LIMITS
    {
        // Do not silently present a partial picture of the account pool.
        return None;
    }
    // Only the provider name and the reason category survive from an
    // account that has no report.
    let (reports, ids) = reports.iter().filter_map(|row| {
        // This durable row ID is for in-process series matching only. It is
        // never a field of Report, nor a value sent to a client.
        let id = row["metadata"]["credentialId"].as_u64().filter(|id| (1..=MAX_NUMBER).contains(id));
        Some((project_report(row)?, id))
    }).chain(unavailable.into_iter().flat_map(|(rows, state)| rows.iter().filter_map(move |row| {
        Some((Report {
            provider: identifier(&row["provider"])?.into(),
            fetched_at: 0,
            limits: Vec::new(),
            billing: Billing::Unknown,
            state,
        }, None))
    }))).unzip();
    Some((Snapshot { reports, ..Snapshot::default() }, ids))
}

#[cfg(test)]
mod tests;
