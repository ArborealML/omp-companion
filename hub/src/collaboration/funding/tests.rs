use super::*;

const CHAT: &str = "chat";
const AUTHOR: &str = "author";
const AUTHOR_DEVICE: &str = "author-device";
const OLD: &str = "old-payer";
const NEW: &str = "new-payer";
const NOW: i64 = 10;
const EXPIRY: i64 = 100;
const CONTEXT: FundingContext = FundingContext { audience_revision: 1, policy_revision: 1 };
const LIMITS: CallLimits = CallLimits { input: 32, output: 16 };

fn route(provider: &str) -> ModelRoute {
    ModelRoute { provider: provider.into(), route: "inference".into(), model: "bounded-text".into() }
}

fn prompt(operation_id: &str) -> FundingPrompt {
    FundingPrompt {
        chat_id: CHAT.into(), operation_id: operation_id.into(), draft_revision: 1,
        context: CONTEXT, text: "synthetic approved text".into(),
    }
}

fn ledger() -> FundingLedger {
    let mut ledger = FundingLedger::default();
    ledger.configure_chat(CHAT, "workspace", route("nova"), CONTEXT).unwrap();
    ledger.record_wake(CHAT, OLD).unwrap();
    ledger
}

fn set(ledger: &mut FundingLedger, action: FundingAction) {
    ledger.action("owner", "owner-device", action, NOW).unwrap();
}

fn pin(ledger: &mut FundingLedger, payer: Option<&str>) {
    set(ledger, FundingAction::PinPayer { chat_id: CHAT.into(), payer_id: payer.map(str::to_owned) });
}

fn grant(ledger: &mut FundingLedger, payer: &str, provider: &str, calls: u32) -> String {
    let FundingReply::Allowance { allowance } = ledger.action(payer, payer, FundingAction::GrantAllowance {
        chat_id: CHAT.into(), beneficiary_id: AUTHOR.into(), route: route(provider),
        budget: CallBudget { calls, limits: LIMITS }, expires_at: EXPIRY,
    }, NOW).unwrap() else { panic!("expected allowance") };
    allowance.allowance_id
}

fn withdraw(ledger: &mut FundingLedger, payer: &str, allowance_id: &str) {
    ledger.action(payer, payer, FundingAction::WithdrawAllowance {
        chat_id: CHAT.into(), allowance_id: allowance_id.into(),
    }, NOW).unwrap();
}

fn approve(ledger: &mut FundingLedger, prompt: FundingPrompt, payer: &str) -> String {
    let FundingReply::ApprovalRequested { approval_id } = ledger.action(AUTHOR, AUTHOR_DEVICE,
        FundingAction::RequestApproval {
            prompt, budget: CallBudget { calls: 2, limits: LIMITS }, expires_at: EXPIRY,
        }, NOW).unwrap() else { panic!("expected approval request") };
    assert_eq!(ledger.action(AUTHOR, AUTHOR_DEVICE, FundingAction::ApprovePrompt {
        chat_id: CHAT.into(), approval_id: approval_id.clone(),
    }, NOW).err(), Some(Error::Unavailable));
    ledger.action(payer, payer, FundingAction::ApprovePrompt {
        chat_id: CHAT.into(), approval_id: approval_id.clone(),
    }, NOW).unwrap();
    approval_id
}

fn enqueue(ledger: &mut FundingLedger, op: &str) -> Result<FundingCall> {
    ledger.enqueue(AUTHOR, AUTHOR_DEVICE, prompt(op), FundingMode::Allowance, LIMITS, NOW)
}

fn handoff(call: &FundingCall) -> Handoff<'_> {
    Handoff { payer_id: &call.payer_id, route: &call.route, limits: call.limits }
}

fn send(ledger: &mut FundingLedger, call: &FundingCall) {
    let request = handoff(call);
    let ticket = ledger.arm(&call.call_id, &request, NOW).unwrap();
    ledger.check_write(&ticket, &request, NOW).unwrap();
    ledger.confirm_started(&ticket).unwrap();
    ledger.complete(&call.call_id).unwrap();
}

#[test]
fn selects_pin_then_provider_override_then_workspace_rule() {
    let mut ledger = ledger();
    let payer = |state: &FundingLedger| state.selection(CHAT).unwrap().payer_id.unwrap();
    assert_eq!(payer(&ledger), OLD);
    set(&mut ledger, FundingAction::WorkspaceDefault {
        workspace_id: "workspace".into(), rule: PayerRule::Person { person_id: "default".into() },
    });
    assert_eq!(payer(&ledger), "default");
    set(&mut ledger, FundingAction::ProviderOverride {
        workspace_id: "workspace".into(), provider: "nova".into(), rule: Some(PayerRule::LastWaker),
    });
    assert_eq!(payer(&ledger), OLD);
    pin(&mut ledger, Some(NEW));
    ledger.record_wake(CHAT, "later-waker").unwrap();
    assert_eq!(payer(&ledger), NEW);
    pin(&mut ledger, None);
    assert_eq!(payer(&ledger), "later-waker");
    set(&mut ledger, FundingAction::SelectProvider { chat_id: CHAT.into(), route: route("second") });
    assert_eq!(payer(&ledger), "default");
    assert_eq!(ledger.selection(CHAT).unwrap().route.provider, "second");
}

#[test]
fn turns_hold_in_order_without_fallback_when_selected_payer_has_no_authority() {
    let mut ledger = ledger();
    ledger.set_quota(OLD, "nova", 4);
    grant(&mut ledger, OLD, "nova", 4);
    let a = enqueue(&mut ledger, "a").unwrap();
    let b = enqueue(&mut ledger, "b").unwrap();
    assert_eq!(ledger.arm(&b.call_id, &handoff(&b), NOW).err(), Some(Error::HeadBlocked));

    pin(&mut ledger, Some(NEW));
    assert_eq!(ledger.call(&a.call_id).unwrap().state, FundingCallState::Released);
    assert_eq!(ledger.arm(&a.call_id, &handoff(&a), NOW).err(), Some(Error::NotReady));
    assert_eq!(ledger.reserve("a", None, NOW), Err(Error::MissingConsent));
    assert_eq!(ledger.reserve("b", None, NOW), Err(Error::HeadBlocked));
    assert_eq!(enqueue(&mut ledger, "c"), Err(Error::HeadBlocked));

    grant(&mut ledger, NEW, "nova", 2);
    assert_eq!(ledger.reserve("a", None, NOW), Err(Error::Quota));
    ledger.set_quota(NEW, "nova", 2);
    let a2 = ledger.reserve("a", None, NOW).unwrap();
    assert_eq!(a2.payer_id, NEW);
    assert_ne!(a2.call_id, a.call_id);
    send(&mut ledger, &a2);
    ledger.finish("a").unwrap();
    let b2 = ledger.reserve("b", None, NOW).unwrap();
    assert_eq!(b2.payer_id, NEW);
    assert_ne!(b2.call_id, b.call_id);
    send(&mut ledger, &b2);
    ledger.finish("b").unwrap();
    assert_eq!(enqueue(&mut ledger, "c"), Err(Error::ConsentBudget));
}

#[test]
fn payer_cutover_between_arm_and_first_write_requires_live_zero_byte_proof() {
    let mut ledger = ledger();
    for payer in [OLD, NEW] {
        ledger.set_quota(payer, "nova", 1);
        grant(&mut ledger, payer, "nova", 2);
    }
    let first = enqueue(&mut ledger, "first").unwrap();
    let request = handoff(&first);
    let arm = ledger.arm(&first.call_id, &request, NOW).unwrap();
    pin(&mut ledger, Some(NEW));
    assert_eq!(ledger.check_write(&arm, &request, NOW), Err(Error::StaleSelection));
    assert_eq!(ledger.reserve("first", None, NOW), Err(Error::PossiblySpent));
    assert_eq!(ledger.cancel("first", AUTHOR), Err(Error::PossiblySpent));
    ledger.prove_unused(&arm).unwrap();
    assert_eq!(ledger.call(&first.call_id).unwrap().state, FundingCallState::Released);
    let replacement = ledger.reserve("first", None, NOW).unwrap();
    assert_eq!(replacement.payer_id, NEW);
    send(&mut ledger, &replacement);
    ledger.finish("first").unwrap();
    pin(&mut ledger, None);
    assert_eq!(enqueue(&mut ledger, "reuses-proven-unused-quota").unwrap().payer_id, OLD);
}

#[test]
fn first_positive_write_pins_original_route_payer_and_continuation() {
    let mut ledger = ledger();
    ledger.set_quota(OLD, "nova", 3);
    let original_grant = grant(&mut ledger, OLD, "nova", 3);
    ledger.set_quota(NEW, "next", 2);
    grant(&mut ledger, NEW, "next", 2);
    let first = enqueue(&mut ledger, "first").unwrap();
    let ticket = ledger.arm(&first.call_id, &handoff(&first), NOW).unwrap();
    ledger.check_write(&ticket, &handoff(&first), NOW).unwrap();
    ledger.confirm_started(&ticket).unwrap();

    pin(&mut ledger, Some(NEW));
    set(&mut ledger, FundingAction::SelectProvider { chat_id: CHAT.into(), route: route("next") });
    ledger.check_write(&ticket, &handoff(&first), NOW).unwrap();
    assert_eq!(ledger.prove_unused(&ticket), Err(Error::PossiblySpent));
    ledger.complete(&first.call_id).unwrap();

    let continuation = ledger.reserve_continuation("first", 1, LIMITS, NOW).unwrap();
    assert_eq!(continuation.payer_id, OLD);
    assert_eq!(continuation.route.provider, "nova");
    assert_eq!(ledger.authority(&continuation.call_id).unwrap().payer_device_id, OLD);
    send(&mut ledger, &continuation);
    let second = enqueue(&mut ledger, "second").unwrap();
    assert_eq!(second.payer_id, NEW);
    assert_eq!(second.route.provider, "next");
    assert_eq!(ledger.arm(&second.call_id, &handoff(&second), NOW).err(), Some(Error::HeadBlocked));

    withdraw(&mut ledger, OLD, &original_grant);
    assert_eq!(ledger.reserve_continuation("first", 2, LIMITS, NOW), Err(Error::WithdrawnConsent));
    ledger.finish("first").unwrap();
    send(&mut ledger, &second);
}

#[test]
fn uncertain_armed_call_survives_restore_without_replay_or_refund() {
    let mut ledger = ledger();
    ledger.set_quota(OLD, "nova", 1);
    grant(&mut ledger, OLD, "nova", 2);
    let first = enqueue(&mut ledger, "a").unwrap();
    let ticket = ledger.arm(&first.call_id, &handoff(&first), NOW).unwrap();
    ledger.check_write(&ticket, &handoff(&first), NOW).unwrap();
    let persisted = serde_json::to_vec(&ledger).unwrap();
    let mut restored: FundingLedger = serde_json::from_slice(&persisted).unwrap();
    assert_eq!(restored.call(&first.call_id).unwrap().state, FundingCallState::PossiblySpent);
    assert_eq!(restored.arm(&first.call_id, &handoff(&first), NOW).err(), Some(Error::PossiblySpent));
    assert_eq!(restored.reserve("a", None, NOW), Err(Error::PossiblySpent));
    assert_eq!(restored.cancel("a", AUTHOR), Err(Error::PossiblySpent));
    assert_eq!(restored.complete(&first.call_id), Err(Error::PossiblySpent));
    restored.settle_spent(&first.call_id).unwrap();
    assert_eq!(restored.call(&first.call_id).unwrap().state, FundingCallState::PossiblySpent);
    assert_eq!(enqueue(&mut restored, "b"), Err(Error::Quota));
    assert_eq!(enqueue(&mut restored, "a"), Err(Error::Conflict));
}

#[test]
fn exact_approval_rejects_edit_device_expiry_and_selection_aba() {
    let mut ledger = ledger();
    ledger.set_quota(OLD, "nova", 2);
    grant(&mut ledger, OLD, "nova", 2);
    let original = prompt("a");
    let approval_id = approve(&mut ledger, original.clone(), OLD);
    let mode = FundingMode::PerPrompt { approval_id };
    let edited = FundingPrompt { draft_revision: 2, text: "edited text".into(), ..original.clone() };
    assert_eq!(ledger.enqueue(AUTHOR, AUTHOR_DEVICE, edited, mode.clone(), LIMITS, NOW), Err(Error::StaleConsent));
    assert_eq!(ledger.enqueue(AUTHOR, "other-device", original.clone(), mode.clone(), LIMITS, NOW), Err(Error::StaleConsent));
    assert_eq!(ledger.enqueue(AUTHOR, AUTHOR_DEVICE, original.clone(), mode.clone(), LIMITS, EXPIRY), Err(Error::ExpiredConsent));
    let first = ledger.enqueue(AUTHOR, AUTHOR_DEVICE, original.clone(), mode, LIMITS, NOW).unwrap();
    pin(&mut ledger, Some(NEW));
    pin(&mut ledger, None);
    assert_eq!(ledger.call(&first.call_id).unwrap().state, FundingCallState::Released);
    assert_eq!(ledger.reserve("a", None, NOW), Err(Error::StaleConsent));
    let new_approval = approve(&mut ledger, original, OLD);
    let replacement = ledger.reserve("a", Some(&new_approval), NOW).unwrap();
    send(&mut ledger, &replacement);
    let continuation = ledger.reserve_continuation("a", 1, LIMITS, NOW).unwrap();
    send(&mut ledger, &continuation);
    assert_eq!(ledger.reserve_continuation("a", 2, LIMITS, NOW), Err(Error::ConsentBudget));
}

#[test]
fn checks_actual_route_cap_expiry_and_withdrawal_at_every_write() {
    let mut ledger = ledger();
    ledger.set_quota(OLD, "nova", 1);
    let allowance_id = grant(&mut ledger, OLD, "nova", 2);
    let first = enqueue(&mut ledger, "a").unwrap();
    let mut different_destination = route("nova");
    different_destination.route = "fallback".into();
    assert_eq!(ledger.arm(&first.call_id, &Handoff { route: &different_destination, ..handoff(&first) }, NOW).err(), Some(Error::StaleSelection));
    let over_cap = CallLimits { input: LIMITS.input + 1, ..LIMITS };
    assert_eq!(ledger.arm(&first.call_id, &Handoff { limits: over_cap, ..handoff(&first) }, NOW).err(), Some(Error::InvalidLimits));
    let ticket = ledger.arm(&first.call_id, &handoff(&first), NOW).unwrap();
    ledger.check_write(&ticket, &handoff(&first), NOW).unwrap();
    ledger.confirm_started(&ticket).unwrap();
    assert_eq!(ledger.check_write(&ticket, &handoff(&first), EXPIRY), Err(Error::ExpiredConsent));
    withdraw(&mut ledger, OLD, &allowance_id);
    assert_eq!(ledger.check_write(&ticket, &handoff(&first), NOW), Err(Error::WithdrawnConsent));
    assert_eq!(ledger.prove_unused(&ticket), Err(Error::PossiblySpent));
}

#[test]
fn context_change_requires_reconfirmation_and_fresh_funding() {
    let mut ledger = ledger();
    ledger.set_quota(OLD, "nova", 1);
    grant(&mut ledger, OLD, "nova", 1);
    let first = enqueue(&mut ledger, "a").unwrap();
    let next = FundingContext { audience_revision: 2, ..CONTEXT };
    ledger.configure_chat(CHAT, "workspace", route("nova"), next).unwrap();
    assert_eq!(ledger.call(&first.call_id).unwrap().state, FundingCallState::Released);
    assert_eq!(ledger.reserve("a", None, NOW), Err(Error::StaleContext));
    let copy = || FundingPrompt { context: next, ..prompt("a") };
    assert_eq!(ledger.reconfirm(AUTHOR, AUTHOR_DEVICE, copy(), None, NOW), Err(Error::StaleConsent));
    grant(&mut ledger, OLD, "nova", 1);
    let renewed = ledger.reconfirm(AUTHOR, AUTHOR_DEVICE, copy(), None, NOW).unwrap();
    send(&mut ledger, &renewed);
}

#[test]
fn smaller_prompt_approval_caps_both_reservations_without_relaxing_actual_handoff() {
    let mut ledger = ledger();
    ledger.set_quota(OLD, "nova", 2);
    let approval_id = approve(&mut ledger, prompt("small"), OLD);
    let host = CallLimits { input: 1024, output: 8 };
    let cap = CallLimits { input: LIMITS.input, output: host.output };
    let call = ledger.enqueue(AUTHOR, AUTHOR_DEVICE, prompt("small"), FundingMode::PerPrompt { approval_id }, host, NOW).unwrap();
    assert_eq!(call.limits, cap);
    assert_eq!(ledger.reserve("small", None, NOW).unwrap(), call);
    assert_eq!(ledger.arm(&call.call_id, &Handoff { limits: host, ..handoff(&call) }, NOW).err(), Some(Error::InvalidLimits));
    send(&mut ledger, &call);
    let next = ledger.reserve_continuation("small", 1, host, NOW).unwrap();
    assert_eq!(next.limits, cap);
    assert_eq!(ledger.reserve_continuation("small", 1, host, NOW).unwrap(), next);
    send(&mut ledger, &next);
}

#[test]
fn no_quota_or_sequence_is_taken_by_an_unfunded_enqueue() {
    let mut ledger = ledger();
    ledger.set_quota(OLD, "nova", 1);
    grant(&mut ledger, OLD, "nova", 2);
    let before = serde_json::to_vec(&ledger).unwrap();
    let invalid = CallLimits { output: 0, ..LIMITS };
    assert_eq!(ledger.enqueue(AUTHOR, AUTHOR_DEVICE, prompt("again"), FundingMode::Allowance, invalid, NOW), Err(Error::InvalidLimits));
    assert_eq!(serde_json::to_vec(&ledger).unwrap(), before);
    let funded = enqueue(&mut ledger, "winner").unwrap();
    assert_eq!(enqueue(&mut ledger, "again"), Err(Error::Quota));
    ledger.cancel("winner", AUTHOR).unwrap();
    assert_eq!(ledger.call(&funded.call_id).unwrap().state, FundingCallState::Released);
    assert!(enqueue(&mut ledger, "again").is_ok());
}

#[test]
fn removing_then_restoring_a_member_cap_does_not_refill_spent_calls() {
    let mut ledger = ledger();
    ledger.set_quota("host-owner", "nova", 4);
    let caps = |total| [(OLD.into(), [("nova".into(), total)].into())].into();
    assert!(ledger.configure_member_quotas("host-owner", caps(1)));
    grant(&mut ledger, OLD, "nova", 3);
    let first = enqueue(&mut ledger, "first").unwrap();
    send(&mut ledger, &first);
    ledger.finish("first").unwrap();

    assert!(ledger.configure_member_quotas("host-owner", BTreeMap::new()));
    assert_eq!(enqueue(&mut ledger, "second"), Err(Error::Quota));
    assert!(ledger.configure_member_quotas("host-owner", caps(1)));
    assert_eq!(enqueue(&mut ledger, "second"), Err(Error::Quota));
    assert!(ledger.configure_member_quotas("host-owner", caps(2)));
    enqueue(&mut ledger, "second").unwrap();
    assert_eq!(ledger.quota("host-owner", "nova").unwrap().cap, 4);
}

#[test]
fn funding_management_lists_only_the_payers_current_beneficiaries_and_devices() {
    let mut ledger = ledger();
    let allowance_id = grant(&mut ledger, OLD, "nova", 2);
    grant(&mut ledger, NEW, "nova", 2);
    let FundingReply::ApprovalRequested { approval_id } = ledger.action(AUTHOR, AUTHOR_DEVICE, FundingAction::RequestApproval {
        prompt: prompt("pending"), budget: CallBudget { calls: 1, limits: LIMITS }, expires_at: EXPIRY,
    }, NOW).unwrap() else { panic!("expected approval request") };
    let eligible = |person: &str, device: Option<&str>| {
        (person == AUTHOR && device.is_none_or(|device| device == AUTHOR_DEVICE)).then_some("Fixture Author")
    };
    let list = |ledger: &FundingLedger, actor, device| {
        let FundingReply::Management { entries, .. } = ledger.list_management(actor, device, CHAT, None, NOW, false, eligible).unwrap()
            else { panic!("expected funding list") };
        entries
    };
    assert!(list(&ledger, AUTHOR, AUTHOR_DEVICE).is_empty());
    let listed = list(&ledger, OLD, "payer-tablet");
    assert_eq!(listed.len(), 2);
    assert!(listed.iter().any(|item| matches!(item, FundingManagementEntry::Approval {
        approval_id: listed, approved: false, beneficiary_name, ..
    } if *listed == approval_id && beneficiary_name == "Fixture Author")));
    assert!(listed.iter().any(|item| matches!(item, FundingManagementEntry::Allowance {
        allowance, can_refill: false, ..
    } if allowance.allowance_id == allowance_id)));
    assert!(list(&ledger, OLD, OLD).iter().any(|item| matches!(item, FundingManagementEntry::Allowance { can_refill: true, .. })));
    let FundingReply::Management { entries, next } = ledger.list_management(OLD, OLD, CHAT, None, NOW, false, |_, device| {
        device.is_none().then_some("Fixture Author")
    }).unwrap() else { panic!("expected funding list") };
    assert!(matches!(entries.as_slice(), [FundingManagementEntry::Allowance { .. }]) && next.is_none());

    let review = || FundingAction::ReviewApproval { chat_id: CHAT.into(), approval_id: approval_id.clone() };
    let withdraw = || FundingAction::WithdrawApproval { chat_id: CHAT.into(), approval_id: approval_id.clone() };
    assert_eq!(ledger.action(AUTHOR, "author-tablet", review(), NOW).err(), Some(Error::Unavailable));
    assert_eq!(ledger.action(AUTHOR, "author-tablet", withdraw(), NOW).err(), Some(Error::Unavailable));
    assert!(matches!(ledger.action(OLD, "payer-tablet", review(), NOW), Ok(FundingReply::ApprovalPreview { .. })));
    ledger.action(OLD, "payer-tablet", withdraw(), NOW).unwrap();
    assert!(matches!(list(&ledger, OLD, OLD).as_slice(), [FundingManagementEntry::Allowance { .. }]));
    ledger.revoke_device(OLD);
    assert!(matches!(
        ledger.list_management(OLD, OLD, CHAT, None, NOW, false, eligible), Err(Error::Unavailable)
    ));
    assert!(list(&ledger, OLD, "payer-tablet").is_empty());
}

#[test]
fn management_pages_do_not_return_prompt_text_or_repeat_requests() {
    let mut ledger = ledger();
    for n in 0..=MANAGEMENT_PAGE_SIZE {
        ledger.action(AUTHOR, AUTHOR_DEVICE, FundingAction::RequestApproval {
            prompt: prompt(&n.to_string()), budget: CallBudget { calls: 1, limits: LIMITS }, expires_at: EXPIRY,
        }, NOW).unwrap();
    }
    let list = |after: Option<&str>| ledger.list_management(OLD, OLD, CHAT, after, NOW, false, |_, _| Some("Fixture Author")).unwrap();
    let first = list(None);
    assert!(!serde_json::to_string(&first).unwrap().contains("synthetic approved text"));
    let FundingReply::Management { entries, next: Some(after) } = first else { panic!("expected another page") };
    assert_eq!(entries.len(), MANAGEMENT_PAGE_SIZE);
    let FundingReply::Management { entries: remaining, next: None } = list(Some(&after)) else { panic!("expected final page") };
    let [FundingManagementEntry::Approval { approval_id, .. }] = remaining.as_slice() else { panic!("expected one remaining approval") };
    assert!(!entries.iter().any(|item| matches!(item, FundingManagementEntry::Approval { approval_id: first, .. } if first == approval_id)));
}

#[test]
fn original_payer_can_find_and_withdraw_a_continuing_approval_after_a_payer_change() {
    let mut ledger = ledger();
    ledger.set_quota(OLD, "nova", 2);
    let draft = prompt("active");
    let approval_id = approve(&mut ledger, draft.clone(), OLD);
    let first = ledger.enqueue(AUTHOR, AUTHOR_DEVICE, draft, FundingMode::PerPrompt {
        approval_id: approval_id.clone(),
    }, LIMITS, NOW).unwrap();
    send(&mut ledger, &first);
    pin(&mut ledger, Some(NEW));

    let FundingReply::Management { entries, .. } = ledger.list_management(OLD, OLD, CHAT, None, NOW, false,
        |_, _| Some("Fixture Author")).unwrap() else { panic!("expected funding list") };
    assert!(matches!(entries.as_slice(), [FundingManagementEntry::Approval { approved: true, approval_id: listed, .. }] if *listed == approval_id));
    assert!(matches!(ledger.action(AUTHOR, AUTHOR_DEVICE, FundingAction::ReviewApproval {
        chat_id: CHAT.into(), approval_id: approval_id.clone(),
    }, NOW), Err(Error::StaleConsent)));
    ledger.action(OLD, "other-payer-device", FundingAction::WithdrawApproval { chat_id: CHAT.into(), approval_id }, NOW).unwrap();
    assert_eq!(ledger.reserve_continuation("active", 1, LIMITS, NOW), Err(Error::WithdrawnConsent));
}

#[test]
fn device_cutoff_withdraws_unsigned_exact_requests_but_preserves_other_devices() {
    let mut ledger = ledger();
    ledger.set_quota(OLD, "nova", 2);
    grant(&mut ledger, OLD, "nova", 2);
    let first = enqueue(&mut ledger, "head").unwrap();
    let FundingReply::ApprovalRequested { approval_id } = ledger.action(AUTHOR, AUTHOR_DEVICE,
        FundingAction::RequestApproval {
            prompt: prompt("draft"), budget: CallBudget { calls: 1, limits: LIMITS }, expires_at: EXPIRY,
        }, NOW).unwrap() else { panic!("expected approval request") };

    ledger.revoke_device(AUTHOR_DEVICE);
    assert_eq!(ledger.head_id(CHAT), Some("head"));
    assert_eq!(ledger.arm(&first.call_id, &handoff(&first), NOW).err(), Some(Error::Unavailable));
    assert_eq!(ledger.action(OLD, OLD, FundingAction::ApprovePrompt {
        chat_id: CHAT.into(), approval_id,
    }, NOW).err(), Some(Error::WithdrawnConsent));

    ledger.cancel("head", AUTHOR).unwrap();
    assert_eq!(ledger.head_id(CHAT), None);
    let sibling = ledger.enqueue(AUTHOR, "sibling-device", prompt("new"), FundingMode::Allowance, LIMITS, NOW).unwrap();
    assert_eq!(ledger.head_id(CHAT), Some("new"));
    ledger.revoke_device(OLD);
    assert_eq!(ledger.arm(&sibling.call_id, &handoff(&sibling), NOW).err(), Some(Error::WithdrawnConsent));
}

#[test]
fn publication_rechecks_original_consent_quota_and_scope_after_send() {
    let mut ledger = ledger();
    ledger.set_quota(OLD, "nova", 1);
    grant(&mut ledger, OLD, "nova", 2);
    let first = enqueue(&mut ledger, "a").unwrap();
    assert_eq!(ledger.check_publication(&first.call_id, NOW), Err(Error::NotReady));
    send(&mut ledger, &first);
    pin(&mut ledger, Some(NEW));
    ledger.check_publication(&first.call_id, NOW).unwrap();
    assert_eq!(ledger.check_publication(&first.call_id, EXPIRY), Err(Error::ExpiredConsent));
    ledger.set_quota(OLD, "nova", 0);
    assert_eq!(ledger.check_publication(&first.call_id, NOW), Err(Error::Quota));
    ledger.set_quota(OLD, "nova", 1);
    ledger.revoke_person(CHAT, AUTHOR);
    assert_eq!(ledger.check_publication(&first.call_id, NOW), Err(Error::WithdrawnConsent));
    assert_eq!(ledger.selection(CHAT).unwrap().payer_id.as_deref(), Some(NEW));
    ledger.configure_chat(CHAT, "workspace", route("nova"),
        FundingContext { audience_revision: 2, ..CONTEXT }).unwrap();
    assert_eq!(ledger.check_publication(&first.call_id, NOW), Err(Error::StaleContext));
}

#[test]
fn prospective_last_waker_sees_only_their_allowance_without_changing_selection() {
    let mut ledger = ledger();
    grant(&mut ledger, OLD, "nova", 2);
    let author_grant = grant(&mut ledger, AUTHOR, "nova", 3);
    let view = |ledger: &mut FundingLedger| ledger.prospective_action(
        AUTHOR, AUTHOR_DEVICE, FundingAction::View { chat_id: CHAT.into() }, NOW,
    ).unwrap();
    let FundingReply::Selection { selection, allowance } = view(&mut ledger) else { panic!("expected selection") };
    assert_eq!(selection.payer_id.as_deref(), Some(AUTHOR));
    assert_eq!(allowance.unwrap().allowance_id, author_grant);
    assert_eq!(ledger.selection(CHAT).unwrap().payer_id.as_deref(), Some(OLD));

    pin(&mut ledger, Some(OLD));
    let FundingReply::Selection { selection, allowance } = view(&mut ledger) else { panic!("expected selection") };
    assert_eq!(selection.payer_id.as_deref(), Some(OLD));
    assert_eq!(allowance.unwrap().payer_id, OLD);
    pin(&mut ledger, None);
    ledger.set_quota(OLD, "nova", 2);
    enqueue(&mut ledger, "holds-the-queue").unwrap();
    let FundingReply::Selection { selection, .. } = view(&mut ledger) else { panic!("expected selection") };
    assert_eq!(selection.payer_id.as_deref(), Some(OLD));
}

fn prospective_request(ledger: &mut FundingLedger, op: &str) -> (FundingPrompt, String) {
    let prompt = prompt(op);
    let FundingReply::ApprovalRequested { approval_id } = ledger.prospective_action(
        AUTHOR, AUTHOR_DEVICE, FundingAction::RequestApproval {
            prompt: prompt.clone(), budget: CallBudget { calls: 2, limits: LIMITS }, expires_at: EXPIRY,
        }, NOW,
    ).unwrap() else { panic!("expected approval request") };
    (prompt, approval_id)
}

#[test]
fn only_the_predicted_wake_preserves_its_exact_approval() {
    let mut ledger = ledger();
    ledger.set_quota(AUTHOR, "nova", 2);
    let (draft, approval_id) = prospective_request(&mut ledger, "next");
    let review = || FundingAction::ReviewApproval { chat_id: CHAT.into(), approval_id: approval_id.clone() };
    let approve = || FundingAction::ApprovePrompt { chat_id: CHAT.into(), approval_id: approval_id.clone() };
    assert!(matches!(ledger.prospective_action(AUTHOR, AUTHOR_DEVICE, review(), NOW),
        Ok(FundingReply::ApprovalPreview { approved: false, payer_id, .. }) if payer_id == AUTHOR));
    assert_eq!(ledger.prospective_action(OLD, OLD, approve(), NOW).err(), Some(Error::Unavailable));
    ledger.prospective_action(AUTHOR, AUTHOR_DEVICE, approve(), NOW).unwrap();
    assert!(matches!(ledger.prospective_action(AUTHOR, AUTHOR_DEVICE, review(), NOW),
        Ok(FundingReply::ApprovalPreview { approved: true, prompt, .. }) if prompt == draft));
    assert_eq!(ledger.selection(CHAT).unwrap().payer_id.as_deref(), Some(OLD));
    let mode = FundingMode::PerPrompt { approval_id };
    assert_eq!(ledger.enqueue(AUTHOR, AUTHOR_DEVICE, draft.clone(), mode.clone(), LIMITS, NOW), Err(Error::StaleConsent));
    ledger.record_wake(CHAT, AUTHOR).unwrap();
    let funded = ledger.enqueue(AUTHOR, AUTHOR_DEVICE, draft, mode, LIMITS, NOW).unwrap();
    assert_eq!(funded.payer_id, AUTHOR);
}

#[test]
fn competing_wake_or_payer_rule_change_fences_a_prospective_approval() {
    for intervening_wake in [true, false] {
        let mut ledger = ledger();
        let (draft, approval_id) = prospective_request(&mut ledger, "next");
        let review = || FundingAction::ReviewApproval { chat_id: CHAT.into(), approval_id: approval_id.clone() };
        ledger.prospective_action(AUTHOR, AUTHOR_DEVICE, FundingAction::ApprovePrompt { chat_id: CHAT.into(), approval_id: approval_id.clone() }, NOW).unwrap();
        if intervening_wake {
            ledger.record_wake(CHAT, NEW).unwrap();
        } else {
            pin(&mut ledger, Some(OLD));
            pin(&mut ledger, None);
        }
        assert_eq!(ledger.prospective_action(AUTHOR, AUTHOR_DEVICE, review(), NOW).err(), Some(Error::StaleConsent));
        ledger.set_quota(AUTHOR, "nova", 2);
        ledger.record_wake(CHAT, AUTHOR).unwrap();
        assert_eq!(ledger.enqueue(AUTHOR, AUTHOR_DEVICE, draft, FundingMode::PerPrompt { approval_id }, LIMITS, NOW), Err(Error::StaleConsent));
    }
}

#[test]
fn sponsored_approval_status_is_visible_to_its_originating_device() {
    let mut ledger = ledger();
    pin(&mut ledger, Some(OLD));
    let (draft, approval_id) = prospective_request(&mut ledger, "sponsored");
    let review = || FundingAction::ReviewApproval { chat_id: CHAT.into(), approval_id: approval_id.clone() };
    assert_eq!(ledger.prospective_action(AUTHOR, "different-device", review(), NOW).err(), Some(Error::Unavailable));
    assert!(matches!(ledger.prospective_action(AUTHOR, AUTHOR_DEVICE, review(), NOW), Ok(FundingReply::ApprovalPreview { approved: false, .. })));
    ledger.prospective_action(OLD, OLD, FundingAction::ApprovePrompt { chat_id: CHAT.into(), approval_id: approval_id.clone() }, NOW).unwrap();
    assert!(matches!(ledger.prospective_action(AUTHOR, AUTHOR_DEVICE, review(), NOW),
        Ok(FundingReply::ApprovalPreview { approved: true, prompt, .. }) if prompt == draft));
}

#[test]
fn funding_wire_refuses_caller_selected_authority() {
    assert!(serde_json::from_str::<FundingAction>(r#"{
        "type":"approve_prompt", "chat_id":"chat", "approval_id":"approval", "payer_id":"victim"
    }"#).is_err());
    assert!(serde_json::from_str::<FundingAction>(r#"{
        "type":"pin_payer", "chat_id":"chat", "payer_id":"person", "credential":"unexpected"
    }"#).is_err());
}
