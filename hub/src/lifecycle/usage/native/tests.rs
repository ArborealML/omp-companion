use super::*;

fn native(stdout: &str, stderr: &str, success: bool) -> Report {
    project_native(&ProbeOutput { success, stdout: stdout.as_bytes().to_vec(), stderr: stderr.as_bytes().to_vec() }, 1_768_000_000_000)
}

#[test]
fn native_usage_projects_known_pools_without_copying_personal_payloads() {
    let result = native(concat!("\x1b[32m⠙ fetching\x1b[0m\r\n", r#"{
        "status":"SUCCESS", "response":"private@example.test",
        "command":{"name":"usage","data":{"groups":[
            {"name":"gemini models", "description":"private description", "buckets":[
                {"window":"weekly","id":"private_id","remaining_fraction":0.9},
                {"window":"5h","remaining_fraction":0.001,"reset_time":"2026-12-18T15:56:35.250+01:00"},
                {"window":"private-meter","remaining_fraction":0}
            ]},
            {"name":"Claude and GPT models","buckets":[
                {"window":"weekly","remaining_fraction":0},
                {"window":"5h","disabled":true,"remaining_fraction":0,"reset_time":"2026-12-18T14:56:35Z"}
            ]},
            {"name":"private group","buckets":[{"window":"weekly","remaining_fraction":0}]}
        ]}}
    }"#, "\x1b[0m\n"), "private stderr", true);
    assert_eq!(result.state, State::Available);
    assert_eq!(result.limits.iter().map(|l| l.model.as_deref()).collect::<Vec<_>>(),
        [Some(AGY_GEMINI), Some(AGY_GEMINI), Some(AGY_CLAUDE_GPT), Some(AGY_CLAUDE_GPT)]);
    assert_eq!(result.limits.iter().map(Limit::remaining).collect::<Vec<_>>(), [Some(1), Some(90), None, Some(0)]);
    assert_eq!(result.limits[0].resets_at, Some(1_797_605_795_250));
    assert_eq!(result.limits[2].state, State::Disabled);
    assert_eq!(result.limits[2].resets_at, None);
    assert_eq!(result.limits[3].state, State::Exhausted);
    assert!(!serde_json::to_string(&result).unwrap().contains("private"));
}

#[test]
fn native_usage_never_treats_missing_or_invalid_counters_as_exhausted() {
    let result = native(r#"{"status":"SUCCESS","command":{"data":{"groups":[
        {"name":"Gemini Models","buckets":[{"window":"weekly","remaining_fraction":-1}]},
        {"name":"Claude and GPT models","buckets":[{"window":"5h","remaining_fraction":0.5,"reset_time":"bad"}]}
    ]}}}"#, "", true);
    assert_eq!(result.limits[0].state, State::Missing);
    assert_eq!(result.limits[1].state, State::Missing);
    assert_eq!(result.limits[2].remaining(), Some(50));
    assert_eq!(result.limits[2].resets_at, None);
    assert_eq!(result.limits[3].state, State::Missing);
}

#[test]
fn native_usage_distinguishes_disconnected_empty_and_failed_probes() {
    assert_eq!(native("", "Error: not logged in: private@example.test", false).state, State::Disconnected);
    assert_eq!(native(r#"{"status":"UNAUTHENTICATED"}"#, "", true).state, State::Disconnected);
    let empty = r#"{"status":"SUCCESS","command":{"data":{"groups":[]}}}"#;
    assert_eq!(native(empty, "", true).state, State::Missing);
    assert_eq!(native(empty, "", false).state, State::Unavailable);
    assert_eq!(native(&format!("{empty}{{}}"), "", true).state, State::Unavailable);
    assert_eq!(native(r#"{"status":"SUCCESS","command":{"data":{"groups":[
        {"name":"Gemini Models","buckets":[{"window":"weekly","remaining_fraction":0},
            {"window":"weekly","remaining_fraction":1}]}
    ]}}}"#, "", true).state, State::Unavailable);
}
