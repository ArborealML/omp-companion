use serde_json::json;

use super::*;

fn snapshot(payload: Value) -> Snapshot {
    project(&serde_json::to_vec(&payload).unwrap()).unwrap().0
}

#[test]
fn usage_projects_only_public_fields() {
    let fetched_at = 1_768_000_000_000_u64;
    let resets_at = fetched_at + 3_600_000;
    let snap = snapshot(json!({
        "generatedAt": fetched_at + 1000,
        "reports": [{
            "provider": "example", "fetchedAt": fetched_at,
            "raw": {"secret": "raw-private"}, "notes": ["report-private"],
            "metadata": {"accountId": "account-private", "endpoint": "endpoint-private"},
            "resetCredits": {"nextCreditId": "credit-private"},
            "limits": [{
                "id": "limit-private", "label": "Usage window",
                "scope": {"provider": "example", "modelId": "actual-model", "orgId": "org-private"},
                "amount": {"used": 1, "limit": 4, "unit": "requests", "raw": "amount-private"},
                "window": {"resetsAt": resets_at, "id": "window-private", "resetLabel": "reset-private"},
                "notes": ["limit-note-private"], "modelUsages": [{"modelId": "breakdown-private"}],
            }, {
                "label": "Account private name", "scope": {"modelId": "token\nprivate"},
                "amount": {"used": 5, "unit": "unknown-private"},
                "window": {"label": "fallback@private.test", "resetsAt": -1},
            }],
        }],
        "accountsWithoutUsage": [{"provider": "example", "email": "unreported-private", "policy": { "state": "policy-private" }}],
        "disabledCredentials": [{ "provider": "example", "cause": "disabled-private" }],
        "orgPolicyRejectedAccounts": [{ "provider": "example", "email": "rejected-private" }],
        "capacity": { "value": "capacity-private" },
    }));
    assert_eq!(snap.reports[0].fetched_at, fetched_at);
    assert_eq!(snap.reports[0].limits[0], Limit {
        label: "Usage window".into(), model: Some("actual-model".into()), percent: Some(25),
        resets_at: Some(resets_at), amount: Some("3 of 4 requests remaining".into()), billing: Billing::Unknown,
        state: State::Available,
    });
    let unsafe_limit = &snap.reports[0].limits[1];
    assert_eq!(unsafe_limit.label, "Usage limit");
    assert_eq!(unsafe_limit.model.as_deref(), Some(DISPLAY_ONLY));
    assert_eq!(unsafe_limit.resets_at, None);
    assert_eq!(unsafe_limit.amount, None);
    assert_eq!(snap.reports[1], Report {
        provider: "example".into(), fetched_at: 0, limits: vec![], billing: Billing::Unknown,
        state: State::Missing,
    });
    assert_eq!(snap.reports[2].state, State::Disabled);
    assert_eq!(snap.reports[3].state, State::Restricted);
    assert!(!serde_json::to_string(&snap).unwrap().contains("private"));
}

#[test]
fn usage_tracks_used_percent_and_explicit_billing_without_inventing_limits() {
    let snap = snapshot(json!({"reports": [
        {"provider":"example", "limits":[
            {"amount":{"usedFraction":0.245, "used":80, "limit":100, "unit":"requests"}},
            {"amount":{"used":130, "unit":"percent"}},
            {"amount":{"remainingFraction":0.75}},
            {"amount":{"remaining":0, "limit":0,"unit":"credits"}},
            {"amount":{"used":0, "unit":"percent"}},
            {"amount":{"usedFraction":"0.3", "remainingFraction":2, "used":-3,"unit":"percent"}},
            {"amount":{"usedFraction":1000}},
        ]},
        {"provider":"github-copilot", "metadata":{"tokenBasedBilling":true}, "limits":[
            {"amount":{"unit":"requests"}, "notes":["Unlimited", "unrelated diagnostic"]},
        ]},
        {"provider":"github-copilot", "metadata":{"tokenBasedBilling":false}, "limits":[
            {"amount":{"unit":"requests"}, "notes":["Not Unlimited"]},
        ]},
        {"provider":"stencil", "notes":["Usage on this account is not metered."]},
        {"provider":"example", "billing":"unlimited"},
        {"provider":"example", "unlimited":false},
        {"provider":"example", "limits":[{"amount":{"unit":"usd", "remaining":1.25}}]},
    ]}));
    let reports = snap.reports;
    assert_eq!(reports[0].billing, Billing::Unknown);
    assert_eq!(reports[0].limits.iter().map(|limit| limit.percent).collect::<Vec<_>>(),
        [Some(25), Some(130), Some(25), None, Some(0), None, Some(u16::MAX)]);
    assert_eq!(reports[1].billing, Billing::Metered);
    assert_eq!(reports[1].limits[0].billing, Billing::Unlimited);
    assert_eq!(reports[2].billing, Billing::Unknown);
    assert_eq!(reports[2].limits[0].billing, Billing::Unknown);
    assert_eq!(reports[3].billing, Billing::Unlimited);
    assert_eq!(reports[4].billing, Billing::Unlimited);
    assert_eq!(reports[5].billing, Billing::Unknown);
    assert_eq!(reports[6].limits[0].amount.as_deref(), Some("1.25 USD remaining"));
    assert_eq!(reports[6].limits[0].billing, Billing::Metered);
    assert!(!serde_json::to_string(&reports).unwrap().contains("diagnostic"));
}

#[test]
fn usage_keeps_provider_model_counters_separate() {
    let snap = snapshot(json!({"reports":[
        {"provider":"openai-codex", "limits":[
            {"id":"openai-codex:primary", "label":"5 hours", "window":{"id":"5h"}, "amount":{"usedFraction":0.7}},
            {"id":"openai-codex:spark:primary", "label":"private", "scope":{"modelId":"bengalfox"}, "window":{"id":"5h"}, "amount":{"usedFraction":0.1}},
            {"id":"openai-codex:private:secondary", "scope":{"modelId":"private"}, "window":{"id":"7d"}, "amount":{"usedFraction":0.2}},
            {"id":"openai-codex:spend-cap", "amount":{"unit":"credits", "used":100, "limit":100}},
        ]},
        {"provider":"openai-codex", "limits":[
            {"id":"openai-codex:spend-cap", "amount":{"unit":"credits", "used":2, "limit":4}},
        ]},
        {"provider":"openai-codex", "limits":[
            {"id":"openai-codex:primary", "label":"different private spelling", "scope":{"windowId":"5h"}},
        ]},
        {"provider":"anthropic", "limits":[
            {"id":"anthropic:5h", "amount":{"usedFraction":0.1}},
            {"id":"anthropic:7d:fable", "label":"private", "amount":{"usedFraction":0.2}},
            {"id":"anthropic:7d:private", "label":"private", "amount":{"usedFraction":0.4}},
            {"id":"anthropic:extra", "amount":{"usedFraction":1.0,"unit":"usd"}},
        ]},
        {"provider":"anthropic", "metadata":{"spendOnly":true}, "limits":[{"id":"anthropic:extra"}]},
    ]}));
    let limits = &snap.reports[0].limits;
    assert_eq!(limits[0].label, snap.reports[2].limits[0].label);
    assert_eq!(limits.iter().map(|l| l.model.as_deref()).collect::<Vec<_>>(),
        [None, Some("gpt-5.3-codex-spark"), Some(DISPLAY_ONLY), Some(DISPLAY_ONLY)]);
    assert_eq!(snap.reports[1].limits[0].model, None);
    assert_eq!(snap.reports[1].limits[0].percent, Some(50));
    let claude = &snap.reports[3];
    assert_eq!(claude.billing, Billing::Unknown);
    assert_eq!(claude.limits.iter().map(|l| l.model.as_deref()).collect::<Vec<_>>(),
        [None, Some(":tier:fable"), Some(DISPLAY_ONLY), Some(DISPLAY_ONLY)]);
    assert_eq!(snap.reports[4].billing, Billing::Metered);
    assert!(!serde_json::to_string(&snap).unwrap().contains("private"));
}

#[test]
fn usage_respects_explicit_exhaustion_and_does_not_round_nonzero_allowance_to_zero() {
    let snap = snapshot(json!({"reports":[{"provider":"example", "limits":[
        {"status":"exhausted", "amount":{"remainingFraction":0.9}},
        {"amount":{"remainingFraction":0.001}},
        {"amount":{"remaining":4, "limit":10, "unit":"credits"}},
        {"amount":{"remaining":50, "unit":"percent"}},
        {"status":"disabled", "amount":{"remainingFraction":0.2}, "window":{"resetsAt":500}},
        {"status":"stale", "amount":{"remainingFraction":0.9}},
    ]}]}));
    let limits = &snap.reports[0].limits;
    assert_eq!(limits.iter().map(Limit::remaining).collect::<Vec<_>>(),
        [Some(0), Some(1), Some(40), Some(50), None, None]);
    assert_eq!(limits[4].resets_at, None);
    assert_eq!(limits[5].state, State::Stale);
}

#[test]
fn usage_rejects_diagnostics_and_distinguishes_empty_snapshots() {
    assert!(project(b"Unstructured provider diagnostic").is_none());
    assert!(project(br#"{"error":"Private stderr"}"#).is_none());
    assert!(project(br#"{"reports":[]}"#).unwrap().0.reports.is_empty());
}

#[test]
fn history_ids_survive_filtered_rows_but_never_serialize() {
    let (snap, ids) = project(br#"{"reports":[
        {"provider":"broken/provider","metadata":{"credentialId":12}},
        {"provider":"known","metadata":{"credentialId":7164}},
        {"provider":"unknown"}
    ],"accountsWithoutUsage":[{"provider":"missing","credentialId":48}]}"#).unwrap();
    assert_eq!(ids, [Some(7164), None, None]);
    assert_eq!(snap.reports.iter().map(|report| report.provider.as_str()).collect::<Vec<_>>(),
        ["known", "unknown", "missing"]);
    let wire = serde_json::to_string(&snap).unwrap();
    assert!(!wire.contains("7164") && !wire.contains("credentialId"));
}

#[test]
fn usage_does_not_publish_a_truncated_pool() {
    let too_many_accounts = vec![json!({"provider": "example"}); MAX_REPORTS + 1];
    let payload = json!({"reports": [], "accountsWithoutUsage": too_many_accounts});
    assert!(project(&serde_json::to_vec(&payload).unwrap()).is_none());
    let too_many_counters = vec![json!({"amount": {"unit": "percent", "used": 1}}); MAX_LIMITS + 1];
    let payload = json!({"reports": [{"provider": "example", "limits": too_many_counters}]});
    assert!(project(&serde_json::to_vec(&payload).unwrap()).is_none());
}
