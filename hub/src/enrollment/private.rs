//! Private offers are short-lived and stay in memory. The device registry is
//! changed only after the selected phone returns its new key over verified TLS.
use std::{cell::RefCell, collections::{BTreeMap, VecDeque}, time::{Duration, Instant}};

use omp_core::enrollment::{Attempt, Purpose, Refusal, Request, Response};
use subtle::ConstantTimeEq;

use crate::devices::{self, Devices, PrivateFamily, ShellGrant};
use super::{denied, model::{self, GUESS_WINDOW, MAX_ATTEMPTS, MAX_GUESSES, MAX_OFFERS, OFFER_LIFETIME}, store};

const ATTEMPT_PREFIX: &str = "private-";

#[derive(Default)]
pub(super) struct Offers {
    offers: BTreeMap<String, Offer>,
    attempts: BTreeMap<String, Pending>,
    guesses: VecDeque<Instant>,
}

struct Offer {
    issuer: String,
    family: PrivateFamily,
    code: [u8; 32],
    until: Instant,
    expires_at: i64,
    selected: Option<String>,
    cancelled: bool,
}

struct Pending {
    offer: String,
    label: String,
    proof: [u8; 32],
    phrase: String,
    stage: Stage,
}

enum Stage {
    Waiting,
    Approved(Option<ShellGrant>),
    Claimed { digest: [u8; 32], grant: Option<ShellGrant> },
    Active { id: String, needs_sync: bool },
    Cancelled,
}

type Decision = Result<Response, Refusal>;

pub(super) fn handles(request: &Request) -> bool {
    match request {
        Request::CreateOffer { purpose, .. } | Request::Join { purpose, .. } => *purpose == Purpose::PrivateAccess,
        Request::InspectOffer { token, .. } | Request::CancelOffer { token, .. } | Request::Approve { token, .. } =>
            devices::is_device_token(token.as_bytes()),
        Request::ApprovePrivate { .. } | Request::IdentifyPrivateLink { .. } | Request::ListPrivate { .. }
        | Request::RevokePrivate { .. } => true,
        Request::Status { attempt, .. } | Request::CancelAttempt { attempt, .. }
        | Request::Claim { attempt, .. } | Request::Activate { attempt, .. } => attempt.starts_with(ATTEMPT_PREFIX),
        _ => false,
    }
}

pub(super) async fn process(registry: &RefCell<Devices>, request: Request) -> Response {
    let offers = {
        let devices = registry.borrow();
        let authority = devices.authority();
        if !devices.private_linking() {
            return denied(if matches!(request, Request::Join { .. }) { Refusal::WrongPurpose } else { Refusal::Unavailable });
        }
        if !authority.private_current() { return denied(Refusal::Unavailable); }
        if authority.paused && matches!(request, Request::CreateOffer { .. } | Request::Join { .. }
            | Request::ApprovePrivate { .. } | Request::Claim { .. } | Request::Activate { .. }) {
            return denied(Refusal::Unavailable);
        }
        authority.private_offers.clone()
    };
    if let Request::RevokePrivate { token, enrollment } = request {
        let authorized = {
            let devices = registry.borrow();
            actor(&devices, &token).is_ok_and(|(_, family)| devices.family_is(&enrollment, &family))
        };
        if !authorized { return denied(Refusal::Unauthorized); }
        if let Some(response) = super::revoke_local(registry, &enrollment).await { return response; }
        let result = registry.borrow_mut().revoke(&enrollment);
        let Ok((revoked, synced)) = result else { return denied(Refusal::Unavailable); };
        revoked.closed().await;
        return synced.map_or_else(|_| denied(Refusal::Unavailable), |()| Response::Done);
    }
    let result = offers.borrow_mut().apply(&mut registry.borrow_mut(), request, Instant::now());
    result.unwrap_or_else(denied)
}

fn actor(devices: &Devices, token: &str) -> Result<(String, PrivateFamily), Refusal> {
    if !devices::is_device_token(token.as_bytes()) { return Err(Refusal::WrongPurpose); }
    let (_, id, _) = devices.authenticate_verified(token.as_bytes()).ok_or(Refusal::Unauthorized)?;
    let family = devices.family(&id).ok_or(Refusal::Unauthorized)?;
    Ok((id, family))
}

impl Offer {
    fn eligible(&self, devices: &Devices, now: Instant) -> Result<(), Refusal> {
        if self.until <= now { return Err(Refusal::Expired); }
        if self.cancelled || !devices.family_is(&self.issuer, &self.family) { return Err(Refusal::Cancelled); }
        Ok(())
    }
}

impl Pending {
    fn preview(&self, offer: &Offer, id: &str) -> Attempt {
        Attempt {
            id: id.into(), label: self.label.clone(), phrase: self.phrase.clone(),
            person: offer.family.person.clone(), name: offer.family.name.clone(),
            temporary: false, expires_at: offer.expires_at,
        }
    }
}

impl Offers {
    fn prune(&mut self, now: Instant) {
        self.offers.retain(|_, offer| offer.until > now);
        self.attempts.retain(|_, attempt| self.offers.contains_key(&attempt.offer));
        while self.guesses.front().is_some_and(|last| now.duration_since(*last) >= GUESS_WINDOW) {
            self.guesses.pop_front();
        }
    }

    fn offer(&self, id: &str) -> Result<&Offer, Refusal> {
        self.offers.get(id).ok_or(Refusal::Expired)
    }

    fn owned_offer(&self, devices: &Devices, token: &str, id: &str, now: Instant) -> Result<&Offer, Refusal> {
        let (issuer, _) = actor(devices, token)?;
        let offer = self.offer(id)?;
        if offer.issuer != issuer { return Err(Refusal::Unauthorized); }
        offer.eligible(devices, now)?;
        Ok(offer)
    }

    fn attempt(&self, id: &str, proof: &str) -> Result<&Pending, Refusal> {
        let pending = self.attempts.get(id).ok_or(Refusal::Expired)?;
        if !model::token_shape(proof, "") || !bool::from(pending.proof.ct_eq(&model::sha(proof))) {
            return Err(Refusal::Unauthorized);
        }
        if matches!(pending.stage, Stage::Cancelled) { return Err(Refusal::Cancelled); }
        Ok(pending)
    }

    fn apply(&mut self, devices: &mut Devices, request: Request, now: Instant) -> Decision {
        self.prune(now);
        match request {
            Request::IdentifyPrivateLink { token } => {
                let (id, family) = actor(devices, &token)?;
                Ok(Response::PrivateIdentity { identity: family.identity(&id), shell: devices.shell_grant(&id).is_some() })
            }
            Request::ListPrivate { token } => {
                let (_, family) = actor(devices, &token)?;
                Ok(Response::PrivateDevices { devices: devices.family_devices(&family) })
            }
            Request::CreateOffer { token, .. } => {
                let (issuer, family) = actor(devices, &token)?;
                if self.offers.len() >= MAX_OFFERS { return Err(Refusal::RateLimited); }
                let id = model::uuid();
                let code = model::secret::<6>()?;
                let key = model::sha(&code);
                if self.offers.values().any(|offer| bool::from(offer.code.ct_eq(&key))) { return Err(Refusal::Conflict); }
                let expires_at = store::now().map_err(|_| Refusal::Unavailable)? + OFFER_LIFETIME;
                self.offers.insert(id.clone(), Offer {
                    issuer, family, code: key, until: now + Duration::from_secs(OFFER_LIFETIME as u64),
                    expires_at, selected: None, cancelled: false,
                });
                Ok(Response::Offer { offer: id, code: format!("{}-{}-{}", &code[..5], &code[5..10], &code[10..]), expires_at })
            }
            Request::Join { code, label, temporary, .. } => self.join(devices, &code, &label, temporary, now),
            Request::InspectOffer { token, offer } => {
                let record = self.owned_offer(devices, &token, &offer, now)?;
                if let Some(pending) = record.selected.as_ref().and_then(|id| self.attempts.get(id)) {
                    match &pending.stage {
                        Stage::Active { id, needs_sync } => return active(devices, id, *needs_sync),
                        Stage::Claimed { .. } => return Err(Refusal::Claimed),
                        Stage::Cancelled => return Err(Refusal::Cancelled),
                        _ => (),
                    }
                }
                let attempts = self.attempts.iter().filter_map(|(id, pending)| {
                    (pending.offer == offer && record.selected.as_ref().is_none_or(|chosen| chosen == id)
                        && matches!(pending.stage, Stage::Waiting | Stage::Approved(_))).then(|| pending.preview(record, id))
                }).collect();
                Ok(Response::Attempts { attempts })
            }
            Request::ApprovePrivate { token, offer, attempt, phrase, shell } => {
                let record = self.owned_offer(devices, &token, &offer, now)?;
                let pending = self.attempts.get(&attempt).ok_or(Refusal::Unauthorized)?;
                if pending.offer != offer || !bool::from(pending.phrase.as_bytes().ct_eq(phrase.as_bytes())) {
                    return Err(Refusal::Unauthorized);
                }
                if record.selected.as_deref() == Some(attempt.as_str()) && let Stage::Approved(grant) = &pending.stage {
                    if shell != grant.is_some() { return Err(Refusal::Conflict); }
                    check_grant(devices, record, grant.as_ref())?;
                    return Ok(Response::Done);
                }
                if record.selected.is_some() || !matches!(pending.stage, Stage::Waiting) { return Err(Refusal::Conflict); }
                let grant = if shell { Some(devices.shell_grant(&record.issuer).ok_or(Refusal::Unauthorized)?) } else { None };
                self.offers.get_mut(&offer).expect("owned offer").selected = Some(attempt.clone());
                self.attempts.get_mut(&attempt).expect("known attempt").stage = Stage::Approved(grant);
                Ok(Response::Done)
            }
            Request::CancelOffer { token, offer } => {
                let record = self.owned_offer(devices, &token, &offer, now)?;
                if record.selected.as_ref().and_then(|id| self.attempts.get(id)).is_some_and(|pending| matches!(pending.stage, Stage::Active { .. })) {
                    return Err(Refusal::Conflict);
                }
                self.offers.get_mut(&offer).expect("owned offer").cancelled = true;
                Ok(Response::Done)
            }
            Request::Status { attempt, proof } => {
                let pending = self.attempt(&attempt, &proof)?;
                if let Stage::Active { id, needs_sync } = &pending.stage { return active(devices, id, *needs_sync); }
                let offer = self.offer(&pending.offer)?;
                offer.eligible(devices, now)?;
                if offer.selected.as_deref().is_some_and(|selected| selected != attempt.as_str()) { return Err(Refusal::Cancelled); }
                match &pending.stage {
                    Stage::Waiting => Ok(Response::Pending),
                    Stage::Approved(grant) => {
                        check_grant(devices, offer, grant.as_ref())?;
                        Ok(Response::Approved)
                    }
                    Stage::Claimed { .. } => Err(Refusal::Claimed),
                    _ => unreachable!("active and cancelled attempts handled above"),
                }
            }
            Request::CancelAttempt { attempt, proof } => {
                let pending = self.attempt(&attempt, &proof)?;
                if matches!(pending.stage, Stage::Active { .. }) { return Err(Refusal::Conflict); }
                self.attempts.get_mut(&attempt).expect("checked attempt").stage = Stage::Cancelled;
                Ok(Response::Done)
            }
            Request::Claim { attempt, proof } => {
                let pending = self.attempt(&attempt, &proof)?;
                let offer = self.offer(&pending.offer)?;
                offer.eligible(devices, now)?;
                if offer.selected.as_deref() != Some(attempt.as_str()) { return Err(Refusal::Unauthorized); }
                let grant = match &pending.stage {
                    Stage::Approved(grant) => grant,
                    Stage::Claimed { .. } | Stage::Active { .. } => return Err(Refusal::Claimed),
                    _ => return Err(Refusal::Unauthorized),
                };
                check_grant(devices, offer, grant.as_ref())?;
                let token = devices::new_token().map_err(|_| Refusal::Unavailable)?;
                let stage = Stage::Claimed { digest: devices::token_digest(token.as_bytes()), grant: grant.clone() };
                self.attempts.get_mut(&attempt).expect("checked attempt").stage = stage;
                Ok(Response::Credential { token })
            }
            Request::Activate { attempt, proof, token } => self.activate(devices, &attempt, &proof, &token, now),
            _ => Err(Refusal::WrongPurpose),
        }
    }

    fn join(&mut self, devices: &Devices, code: &str, label: &str, temporary: bool, now: Instant) -> Decision {
        if temporary { return Err(Refusal::WrongPurpose); }
        let label = model::clean_label(label)?;
        if self.guesses.len() >= MAX_GUESSES { return Err(Refusal::RateLimited); }
        let found = model::offer_code(code).map(|code| model::sha(&code)).and_then(|key| {
            self.offers.iter().find(|(_, offer)| bool::from(offer.code.ct_eq(&key)))
        });
        let Some((id, offer)) = found else {
            self.guesses.push_back(now);
            return Err(Refusal::Unauthorized);
        };
        offer.eligible(devices, now)?;
        if offer.selected.is_some() { return Err(Refusal::Claimed); }
        if self.attempts.values().filter(|pending| &pending.offer == id).count() >= MAX_ATTEMPTS {
            return Err(Refusal::RateLimited);
        }
        let attempt = format!("{ATTEMPT_PREFIX}{}", model::uuid());
        let proof = model::secret::<32>()?;
        let phrase = model::secret::<6>()?;
        let pending = Pending {
            offer: id.clone(), label: label.into(), proof: model::sha(&proof),
            phrase: format!("{} {} {}", &phrase[..4], &phrase[4..8], &phrase[8..]), stage: Stage::Waiting,
        };
        let response = pending.preview(offer, &attempt);
        self.attempts.insert(attempt, pending);
        Ok(Response::Joined { attempt: response, proof })
    }

    fn activate(&mut self, devices: &mut Devices, attempt: &str, proof: &str, token: &str, now: Instant) -> Decision {
        let pending = self.attempt(attempt, proof)?;
        let identity = match &pending.stage {
            Stage::Active { id, needs_sync } => {
                let (_, current, _) = devices.authenticate_verified(token.as_bytes()).ok_or(Refusal::Unauthorized)?;
                if &current != id { return Err(Refusal::Unauthorized); }
                let identity = devices.qr_identity(id).ok_or(Refusal::Cancelled)?;
                if !*needs_sync { return Ok(Response::Active { identity }); }
                (identity, devices.sync_registry())
            }
            Stage::Claimed { digest, grant } => {
                if !devices::is_device_token(token.as_bytes()) || !bool::from(digest.ct_eq(&devices::token_digest(token.as_bytes()))) {
                    return Err(Refusal::Unauthorized);
                }
                let offer = self.offer(&pending.offer)?;
                offer.eligible(devices, now)?;
                if offer.selected.as_deref() != Some(attempt) { return Err(Refusal::Unauthorized); }
                check_grant(devices, offer, grant.as_ref())?;
                devices.add_private_phone(&offer.issuer, &offer.family, &pending.label, *digest, grant.is_some())
                    .map_err(|_| Refusal::Unavailable)?
            }
            _ => return Err(Refusal::Unauthorized),
        };
        let (identity, synced) = identity;
        self.attempts.get_mut(attempt).expect("checked attempt").stage = Stage::Active {
            id: identity.enrollment.clone(), needs_sync: synced.is_err(),
        };
        synced.map_err(|_| Refusal::Unavailable)?;
        Ok(Response::Active { identity })
    }
}

fn active(devices: &Devices, id: &str, needs_sync: bool) -> Decision {
    if needs_sync { return Err(Refusal::Unavailable); }
    Ok(Response::Active { identity: devices.qr_identity(id).ok_or(Refusal::Cancelled)? })
}

fn check_grant(devices: &Devices, offer: &Offer, grant: Option<&ShellGrant>) -> Result<(), Refusal> {
    if grant.is_some_and(|grant| !grant.is_current(&devices.terminal_grants(), &offer.issuer)) {
        return Err(Refusal::Unauthorized);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn offer(offers: &mut Offers, devices: &mut Devices, token: &str, now: Instant) -> (String, String) {
        let Response::Offer { offer, code, .. } = offers.apply(devices, Request::CreateOffer {
            token: token.into(), purpose: Purpose::PrivateAccess,
        }, now).unwrap() else { panic!("no private offer"); };
        (offer, code)
    }

    fn join(code: &str) -> Request {
        Request::Join { code: code.into(), purpose: Purpose::PrivateAccess, label: "Phone".into(), temporary: false }
    }

    fn rejected(reply: Decision, refusal: Refusal) {
        assert!(matches!(reply, Err(reason) if reason == refusal));
    }

    #[test]
    fn private_qr_bounds_attempts_and_expires_without_a_usable_key() {
        let root = tempfile::tempdir().unwrap();
        let registry = devices::registry_for_test(root.path().join("devices"));
        let (_, token) = devices::pair_for_test(&registry, "Laptop");
        let mut devices = registry.borrow_mut();
        devices.configure_private_links(true, true);
        let mut offers = Offers::default();
        let now = Instant::now();
        let (offer, code) = offer(&mut offers, &mut devices, &token, now);
        for _ in 0..MAX_GUESSES {
            rejected(offers.apply(&mut devices, join("not-a-code"), now), Refusal::Unauthorized);
        }
        rejected(offers.apply(&mut devices, join(&code), now), Refusal::RateLimited);
        let later = now + GUESS_WINDOW;
        let Response::Joined { attempt, proof } = offers.apply(&mut devices, join(&code), later).unwrap()
            else { panic!("valid QR could not join after rate window"); };
        for _ in 1..MAX_ATTEMPTS {
            assert!(matches!(offers.apply(&mut devices, join(&code), later), Ok(Response::Joined { .. })));
        }
        rejected(offers.apply(&mut devices, join(&code), later), Refusal::RateLimited);
        assert!(matches!(offers.apply(&mut devices, Request::ApprovePrivate {
            token, offer, attempt: attempt.id.clone(), phrase: attempt.phrase, shell: false,
        }, later), Ok(Response::Done)));
        let Response::Credential { token } = offers.apply(&mut devices, Request::Claim {
            attempt: attempt.id.clone(), proof: proof.clone(),
        }, later).unwrap() else { panic!("approved key not issued"); };
        rejected(offers.apply(&mut devices, Request::Activate { attempt: attempt.id, proof, token: token.clone() },
            now + Duration::from_secs(OFFER_LIFETIME as u64)), Refusal::Expired);
        assert!(devices.authenticate_verified(token.as_bytes()).is_none());
    }

    #[test]
    fn private_qr_rechecks_issuer_at_claim_and_activation() {
        for claim_first in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let registry = devices::registry_for_test(root.path().join("devices"));
            let (issuer, token) = devices::pair_for_test(&registry, "Laptop");
            let mut devices = registry.borrow_mut();
            devices.configure_private_links(true, true);
            let mut offers = Offers::default();
            let now = Instant::now();
            let (offer, code) = offer(&mut offers, &mut devices, &token, now);
            let Response::Joined { attempt, proof } = offers.apply(&mut devices, join(&code), now).unwrap()
                else { panic!("phone could not join"); };
            assert!(matches!(offers.apply(&mut devices, Request::ApprovePrivate {
                token, offer, attempt: attempt.id.clone(), phrase: attempt.phrase, shell: false,
            }, now), Ok(Response::Done)));
            let claim = || Request::Claim { attempt: attempt.id.clone(), proof: proof.clone() };
            let staged = claim_first.then(|| {
                let Response::Credential { token } = offers.apply(&mut devices, claim(), now).unwrap()
                    else { panic!("approved key not issued"); };
                token
            });
            let (_, synced) = devices.revoke(&issuer).unwrap();
            synced.unwrap();
            if let Some(token) = staged {
                rejected(offers.apply(&mut devices, Request::Activate { attempt: attempt.id, proof, token: token.clone() }, now),
                    Refusal::Cancelled);
                assert!(devices.authenticate_verified(token.as_bytes()).is_none());
            } else {
                rejected(offers.apply(&mut devices, claim(), now), Refusal::Cancelled);
            }
        }
    }
}
