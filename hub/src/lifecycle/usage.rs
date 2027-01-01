use std::{env, process::Stdio, time::Duration};

use omp_core::usage::{Billing, Limit, Report, Snapshot};
use serde_json::Value;
use tokio::{io::AsyncReadExt, time::{self, timeout}};

use super::{Manager, still_available};

const PROBE_TIMEOUT: Duration = Duration::from_secs(20);
const REAP_TIMEOUT: Duration = Duration::from_secs(1);
const MAX_OUTPUT: usize = 2 * 1024 * 1024;
const MAX_REPORTS: usize = 128;
const MAX_LIMITS: usize = 1024;
const MAX_NUMBER: u64 = (1 << 53) - 1;
const CODEX: &str = "openai-codex";
const DISPLAY_ONLY: &str = ":display-only";

impl Manager {
    pub(crate) fn same_usage_profile(&self, other: &Self) -> bool {
        self.profile == other.profile && self.profile_identity == other.profile_identity && self.omp == other.omp
    }

    pub(crate) fn usage_profile_available(&self) -> bool {
        still_available(&self.profile, self.profile_identity)
    }

    pub(crate) async fn read_usage(&self, authorized: impl Fn() -> bool) -> Option<Snapshot> {
        if !self.usage_profile_available() || !authorized() {
            return None;
        }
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
            .env("OMP_SKIP_SETUP", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        for name in ["PATH", "TMPDIR", "TMP", "TEMP", "SystemRoot", "WINDIR"] {
            if let Some(value) = env::var_os(name) {
                command.env(name, value);
            }
        }
        let mut child = command.spawn().ok()?;
        let stdout = child.stdout.take()?;
        let exchange = async {
            let mut output = Vec::new();
            stdout.take((MAX_OUTPUT + 1) as u64).read_to_end(&mut output).await.ok()?;
            if output.len() > MAX_OUTPUT || !child.wait().await.ok()?.success() {
                return None;
            }
            Some(output)
        };
        // The job is shared: keep it running when a different waiter is still
        // authorized, but stop it when the last waiter disconnects or is revoked.
        let cancelled = async {
            loop {
                time::sleep(Duration::from_millis(100)).await;
                if !authorized() {
                    break;
                }
            }
        };
        let output = tokio::select! {
            biased;
            _ = cancelled => None,
            result = timeout(PROBE_TIMEOUT, exchange) => result.ok().flatten(),
        };
        let Some(output) = output else {
            let _ = timeout(REAP_TIMEOUT, child.kill()).await;
            return None;
        };
        if !authorized() || !self.usage_profile_available() {
            return None;
        }
        project(&output)
    }
}

fn identifier(value: &Value) -> Option<&str> {
    value.as_str().filter(|text| {
        text.len() <= 96 && text.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
            && text.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    })
}

fn label(value: &Value) -> Option<&str> {
    value.as_str().map(str::trim).filter(|text| {
        text.len() <= 80 && text.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
            && text.bytes().all(|b| b.is_ascii_alphanumeric() || b" -_().+%".contains(&b))
    })
}

fn millis(value: &Value) -> Option<u64> {
    value.as_u64().filter(|ms| (1..=MAX_NUMBER).contains(ms))
}

fn number(value: &Value) -> Option<f64> {
    value.as_f64().filter(|&n| (0.0..=MAX_NUMBER as f64).contains(&n))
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
    match (used, cap, remaining) {
        (Some(used), Some(cap), _) => Some(format!("{used} / {cap} {unit}")),
        (_, _, Some(remaining)) => Some(format!("{remaining} {unit} left")),
        (Some(used), _, _) => Some(format!("{used} {unit} used")),
        (_, Some(cap), _) => Some(format!("{cap} {unit} limit")),
        _ => None,
    }
}

fn window_name(row: &Value) -> Option<String> {
    let id = row["window"]["id"].as_str().or_else(|| row["scope"]["windowId"].as_str())?;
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
    match provider {
        // These providers can build the title from a plan, product or meter
        // name in an upstream payload. Use only known public titles or a window.
        "kimi-code" | "kimi-code-global" => None,
        "kiro" if limit_id(row) == "kiro:credits" => Some("Kiro credits"),
        "xai-oauth" if limit_id(row).starts_with("xai-oauth:product:") => {
            Some(match row["label"].as_str() {
                Some("Grok Build (Weekly)") => "Grok Build (Weekly)",
                Some("API (Weekly)") => "API (Weekly)",
                _ => "Weekly product quota",
            })
        }
        _ => label(&row["label"]),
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
        .or_else(|| number(&amount["remainingFraction"]).filter(|n| *n <= 1.0).map(|remaining| 1.0 - remaining));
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
    let percent = fraction.filter(|_| billing != Billing::Unlimited)
        .map(|fraction| (fraction * 100.0).round().min(u16::MAX.into()) as u16);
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
        resets_at: millis(&row["window"]["resetsAt"]),
        amount: numeric_amount(used, cap, remaining, &amount["unit"]),
        billing,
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
        limits,
        billing,
    })
}

fn project(data: &[u8]) -> Option<Snapshot> {
    let payload: Value = serde_json::from_slice(data).ok()?;
    let generated_at = millis(&payload["generatedAt"]).unwrap_or_default();
    let reports = payload["reports"].as_array()?;
    let missing = payload["accountsWithoutUsage"].as_array().map_or(&[][..], Vec::as_slice);
    let limit_count = reports.iter().map(|row| row["limits"].as_array().map_or(0, Vec::len)).sum::<usize>();
    if reports.len() + missing.len() > MAX_REPORTS || limit_count > MAX_LIMITS {
        // Do not silently present a partial picture of the account pool.
        return None;
    }
    // Only the provider name survives from an account that has no report.
    let reports = reports.iter().filter_map(project_report)
        .chain(missing.iter().filter_map(|row| Some(Report {
            provider: identifier(&row["provider"])?.into(),
            fetched_at: generated_at,
            limits: Vec::new(),
            billing: Billing::Unknown,
        })))
        .collect();
    Some(Snapshot { reports })
}

#[cfg(test)]
mod tests;
