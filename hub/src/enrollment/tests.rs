use omp_core::enrollment::{Attempt, Identity, Purpose};

use super::{model::{Operation, State}, *};

const NOW: i64 = 1700000000;

fn send(state: &mut State, operation: Operation, now: i64) -> Response {
    state.apply(operation, now, || {}).map_or_else(denied, |change| change.response)
}

fn call(state: &mut State, request: Request, now: i64) -> Response {
    send(state, Operation::Network(request), now)
}

fn is_denied(reply: Response, expected: Refusal) {
    assert!(matches!(reply, Response::Denied { reason } if reason == expected));
}

fn offer(reply: Response) -> (String, String, i64) {
    let Response::Offer { offer, code, expires_at } = reply else { panic!("offer not issued"); };
    (offer, code, expires_at)
}

fn joined(state: &mut State, code: &str, temporary: bool) -> (Attempt, String) {
    let Response::Joined { attempt, proof } = call(state, Request::Join {
        label: "Fixture phone".into(), code: code.to_uppercase(), purpose: Purpose::PersonalLink, temporary,
    }, NOW) else { panic!("attempt not received"); };
    (attempt, proof)
}

fn claim(state: &mut State, attempt: &Attempt, proof: &str) -> Response {
    call(state, Request::Claim { attempt: attempt.id.clone(), proof: proof.into() }, NOW)
}

fn token(reply: Response) -> String {
    let Response::Credential { token } = reply else { panic!("no staged key"); };
    token
}

fn activation(attempt: &Attempt, proof: &str, token: &str) -> Request {
    Request::Activate { attempt: attempt.id.clone(), proof: proof.into(), token: token.into() }
}

fn active(response: Response) -> Identity {
    let Response::Active { identity } = response else { panic!("enrollment not active"); };
    identity
}

fn bootstrap(state: &mut State, temporary: bool) -> (Identity, String) {
    let (_, code, _) = offer(send(state, Operation::OwnerOffer("Fixture owner".into()), NOW));
    let (attempt, proof) = joined(state, &code, temporary);
    assert!(matches!(send(state, Operation::AdminApprove {
        attempt: attempt.id.clone(), phrase: attempt.phrase.clone(),
    }, NOW), Response::Done));
    let key = token(claim(state, &attempt, &proof));
    let identity = active(call(state, activation(&attempt, &proof, &key), NOW));
    (identity, key)
}

fn create(state: &mut State, owner: &str) -> (String, String, i64) {
    offer(call(state, Request::CreateOffer { token: owner.into(), purpose: Purpose::PersonalLink }, NOW))
}

fn approve(state: &mut State, owner: &str, offer: &str, attempt: &Attempt) -> Response {
    call(state, Request::Approve { token: owner.into(), offer: offer.into(), attempt: attempt.id.clone(), phrase: attempt.phrase.clone() }, NOW)
}

#[test]
fn only_the_exact_approved_attempt_can_claim_once_and_activate() {
    let mut state = State::default();
    let (_, owner) = bootstrap(&mut state, false);
    let (offer_id, code, _) = create(&mut state, &owner);
    is_denied(call(&mut state, Request::Join { code: code.clone(), purpose: Purpose::PrivateAccess, label: "Fixture".into(), temporary: false }, NOW), Refusal::WrongPurpose);
    let (pending, proof) = joined(&mut state, &code, false);
    let (other, other_proof) = joined(&mut state, &code, false);
    is_denied(claim(&mut state, &pending, &proof), Refusal::Unauthorized);
    is_denied(call(&mut state, Request::Approve { token: owner.clone(), offer: offer_id.clone(), attempt: pending.id.clone(), phrase: "0000 0000".into() }, NOW), Refusal::Unauthorized);
    assert!(matches!(approve(&mut state, &owner, &offer_id, &pending), Response::Done));
    is_denied(approve(&mut state, &owner, &offer_id, &other), Refusal::Conflict);
    is_denied(claim(&mut state, &pending, &other_proof), Refusal::Unauthorized);
    is_denied(claim(&mut state, &other, &other_proof), Refusal::Unauthorized);
    let key = token(claim(&mut state, &pending, &proof));
    is_denied(claim(&mut state, &pending, &proof), Refusal::Claimed);
    is_denied(call(&mut state, Request::Identify { token: key.clone() }, NOW), Refusal::Unauthorized);
    is_denied(call(&mut state, Request::InspectOffer { token: owner.clone(), offer: offer_id.clone() }, NOW), Refusal::Claimed);
    is_denied(call(&mut state, activation(&pending, &proof, &owner), NOW), Refusal::Unauthorized);
    let identity = active(call(&mut state, activation(&pending, &proof, &key), NOW));
    let repeated = active(call(&mut state, activation(&pending, &proof, &key), NOW));
    let status = active(call(&mut state, Request::Status { attempt: pending.id.clone(), proof }, NOW));
    let inspected = active(call(&mut state, Request::InspectOffer { token: owner.clone(), offer: offer_id.clone() }, NOW));
    is_denied(call(&mut state, Request::CancelOffer { token: owner, offer: offer_id }, NOW), Refusal::Conflict);
    assert_eq!(repeated.enrollment, identity.enrollment);
    assert_eq!(status.enrollment, identity.enrollment);
    assert_eq!(inspected.enrollment, identity.enrollment);
}

#[test]
fn revoking_approver_at_either_handoff_prevents_new_enrollment() {
    for after_claim in [false, true] {
        let mut state = State::default();
        let (identity, owner) = bootstrap(&mut state, false);
        let (offer_id, code, _) = create(&mut state, &owner);
        let (pending, proof) = joined(&mut state, &code, false);
        assert!(matches!(approve(&mut state, &owner, &offer_id, &pending), Response::Done));
        let staged = after_claim.then(|| token(claim(&mut state, &pending, &proof)));
        assert!(matches!(call(&mut state, Request::Revoke { token: owner, enrollment: identity.enrollment }, NOW), Response::Done));
        match staged {
            None => {
                is_denied(claim(&mut state, &pending, &proof), Refusal::Cancelled);
                assert_eq!(state.projection().len(), 1);
            }
            Some(key) => {
                is_denied(call(&mut state, activation(&pending, &proof, &key), NOW), Refusal::Cancelled);
                is_denied(call(&mut state, Request::Identify { token: key }, NOW), Refusal::Unauthorized);
            }
        }
    }
}

#[test]
fn lost_claim_expires_and_temporary_disconnect_does_not_revoke_durable_devices() {
    let mut state = State::default();
    let (owner_id, owner) = bootstrap(&mut state, false);
    let (offer_id, code, expiry) = create(&mut state, &owner);
    let (pending, proof) = joined(&mut state, &code, false);
    assert!(matches!(approve(&mut state, &owner, &offer_id, &pending), Response::Done));
    let staged = token(claim(&mut state, &pending, &proof));
    is_denied(call(&mut state, activation(&pending, &proof, &staged), expiry), Refusal::Expired);
    assert!(matches!(send(&mut state, Operation::Sweep, expiry), Response::Done));
    is_denied(call(&mut state, Request::Identify { token: staged }, expiry), Refusal::Unauthorized);
    assert!(matches!(call(&mut state, Request::Disconnect { token: owner.clone() }, NOW), Response::Done));
    assert_eq!(active(call(&mut state, Request::Identify { token: owner }, NOW)).enrollment, owner_id.enrollment);

    let (identity, temporary) = bootstrap(&mut state, true);
    assert!(identity.temporary);
    assert!(active(call(&mut state, Request::Identify { token: temporary.clone() }, NOW + 20)).temporary);
    is_denied(call(&mut state, Request::CreateOffer { token: temporary.clone(), purpose: Purpose::PersonalLink }, NOW), Refusal::Unauthorized);
    is_denied(send(&mut state, Operation::Associate { enrollment: identity.enrollment, legacy: "synthetic-id".into() }, NOW), Refusal::Unauthorized);
    assert!(matches!(call(&mut state, Request::Disconnect { token: temporary.clone() }, NOW), Response::Done));
    is_denied(call(&mut state, Request::Identify { token: temporary }, NOW), Refusal::Cancelled);
    let (_, expiring) = bootstrap(&mut state, true);
    is_denied(call(&mut state, Request::Identify { token: expiring }, NOW + 3600), Refusal::Expired);
}

#[test]
fn cancelling_a_staged_claim_never_delivers_another_key() {
    let mut state = State::default();
    let (_, owner) = bootstrap(&mut state, false);
    let (offer_id, code, _) = create(&mut state, &owner);
    let (pending, proof) = joined(&mut state, &code, false);
    assert!(matches!(approve(&mut state, &owner, &offer_id, &pending), Response::Done));
    let key = token(claim(&mut state, &pending, &proof));
    assert!(matches!(call(&mut state, Request::CancelAttempt { attempt: pending.id.clone(), proof: proof.clone() }, NOW), Response::Done));
    is_denied(claim(&mut state, &pending, &proof), Refusal::Cancelled);
    is_denied(call(&mut state, activation(&pending, &proof, &key), NOW), Refusal::Cancelled);
    is_denied(call(&mut state, Request::Identify { token: key }, NOW), Refusal::Unauthorized);
}
