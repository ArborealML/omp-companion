use std::{collections::BTreeMap, io, sync::Arc, time::Duration};

use omp_core::enrollment::{Attempt, Device, Identity, Purpose, Refusal, Request, Response, TOKEN_PREFIX};
use ring::{digest, rand::{SecureRandom, SystemRandom}};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use uuid::Uuid;

pub(super) const OFFER_LIFETIME: i64 = 600;
const TEMPORARY_LIFETIME: i64 = 3600;
pub(super) const MAX_OFFERS: usize = 32;
pub(super) const MAX_ATTEMPTS: usize = 8;
const MAX_DEVICES: usize = 256;
pub(super) const GUESS_WINDOW: Duration = Duration::from_secs(60);
pub(super) const MAX_GUESSES: usize = 12;

type Digest = [u8; 32];
type Decision = Result<Change, Refusal>;

pub(super) struct Change {
    pub response: Response,
    pub audit: Option<(&'static str, String)>,
}

impl Change {
    fn read(response: Response) -> Self {
        Self { response, audit: None }
    }

    fn write(response: Response, action: &'static str, subject: String) -> Self {
        Self { response, audit: Some((action, subject)) }
    }
}

pub(super) enum Operation {
    Network(Request),
    OwnerOffer(String),
    AdminAttempts,
    AdminDevices,
    AdminApprove { attempt: String, phrase: String },
    Associate { enrollment: String, legacy: String },
    RevokeLocal(String),
    IdentifyPrivate(String),
    Sweep,
    Repaired(Vec<String>),
}

impl Operation {
    pub(super) fn expands_authority(&self) -> bool {
        matches!(self,
            Self::OwnerOffer(_) | Self::AdminApprove { .. } | Self::Associate { .. } |
            Self::Network(Request::CreateOffer { .. } | Request::Join { .. } |
                Request::Approve { .. } | Request::Claim { .. } | Request::Activate { .. }))
    }
}

#[derive(Default, Serialize, Deserialize)]
pub(super) struct State {
    owner: Option<Person>,
    offers: BTreeMap<String, Offer>,
    attempts: BTreeMap<String, Pending>,
    enrollments: BTreeMap<String, Enrollment>,
    generation: u64,
}

#[derive(Serialize, Deserialize)]
struct Person {
    id: String,
    name: String,
}

#[derive(Serialize, Deserialize)]
struct Offer {
    person: String,
    purpose: Purpose,
    approver: Approver,
    code: Digest,
    expires_at: i64,
    selected: Option<String>,
    consumed: bool,
    cancelled: bool,
}

#[derive(Serialize, Deserialize)]
enum Approver { Local, Linked(String) }

#[derive(Serialize, Deserialize)]
struct Pending {
    offer: String,
    purpose: Purpose,
    label: String,
    proof: Digest,
    phrase: String,
    temporary: bool,
    stage: Stage,
}

#[derive(Serialize, Deserialize)]
enum Stage { Waiting, Approved, Claimed(String), Active(String), Cancelled }

#[derive(Serialize, Deserialize)]
struct Enrollment {
    person: String,
    label: String,
    key: Digest,
    expires_at: Option<i64>,
    active: bool,
    denied: Option<u64>,
    legacy: Option<String>,
    legacy_removed: bool,
}

#[derive(Clone)]
pub(super) struct Link {
    pub legacy: Option<String>,
    pub denied: bool,
    pub repair: bool,
    pub owner: Option<Arc<(String, String)>>,
}

#[cfg(target_os = "linux")]
pub(super) struct SharedOwner<'a> {
    pub person: &'a str,
    pub name: &'a str,
    pub label: &'a str,
}

impl Enrollment {
    fn usable(&self, now: i64) -> bool {
        self.active && !self.expired(now) && self.denied.is_none()
    }

    fn expired(&self, now: i64) -> bool {
        self.expires_at.is_some_and(|until| until <= now)
    }
}

pub(super) fn sha(value: &str) -> Digest {
    digest::digest(&digest::SHA256, value.as_bytes()).as_ref().try_into().expect("SHA-256 length")
}

fn random_hex<const N: usize>() -> io::Result<String> {
    use std::fmt::Write as _;
    let mut bytes = [0; N];
    SystemRandom::new().fill(&mut bytes).map_err(|_| io::Error::other("Randomness unavailable."))?;
    let mut text = String::with_capacity(N * 2);
    for byte in bytes { write!(&mut text, "{byte:02x}").expect("write to String"); }
    Ok(text)
}

pub(super) fn secret<const N: usize>() -> Result<String, Refusal> {
    random_hex::<N>().map_err(|_| Refusal::Unavailable)
}

pub(super) fn token_shape(token: &str, prefix: &str) -> bool {
    token.strip_prefix(prefix).is_some_and(|rest| rest.len() == 64 && rest.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
}

pub(super) fn uuid() -> String { Uuid::new_v4().to_string() }

pub(super) fn clean_label(value: &str) -> Result<&str, Refusal> {
    let value = value.trim();
    if value.is_empty() || value.len() > 120 || value.chars().any(char::is_control) {
        Err(Refusal::Invalid)
    } else {
        Ok(value)
    }
}

pub(super) fn offer_code(input: &str) -> Option<String> {
    let mut code = String::with_capacity(12);
    if input.len() > 32 { return None; }
    for byte in input.bytes() {
        match byte {
            b' ' | b'-' => (),
            byte if byte.is_ascii_hexdigit() && code.len() < 12 => code.push(char::from(byte.to_ascii_lowercase())),
            _ => return None,
        }
    }
    (code.len() == 12).then_some(code)
}

impl State {
    pub(super) fn projection(&self) -> BTreeMap<String, Link> {
        let owner = self.owner.as_ref().map(|person| Arc::new((person.id.clone(), person.name.clone())));
        self.enrollments.iter().filter(|(_, device)| device.active).map(|(id, device)| (id.clone(), Link {
            legacy: device.legacy.clone(), denied: device.denied.is_some(),
            repair: device.denied.is_some() && device.legacy.is_some() && !device.legacy_removed,
            owner: owner.as_ref().filter(|person| person.0 == device.person).cloned(),
        })).collect()
    }

    #[cfg(target_os = "linux")]
    pub(super) fn shared_owner(&self, enrollment: &str) -> Option<SharedOwner<'_>> {
        let owner = self.owner.as_ref()?;
        let device = self.enrollments.get(enrollment)?;
        if !device.active || device.expires_at.is_some() || device.denied.is_some() || device.person != owner.id {
            return None;
        }
        Some(SharedOwner { person: &owner.id, name: &owner.name, label: &device.label })
    }

    #[cfg(target_os = "linux")]
    pub(super) fn private_pairing_needs_review(&self, owner: &str, legacy: &str) -> bool {
        !self.enrollments.values().any(|device| {
            device.active && device.legacy.as_deref() == Some(legacy)
                // An interrupted revocation may leave a record in devices.json.
                && (device.denied.is_some() || (device.person == owner && device.expires_at.is_none()))
        })
    }

    fn owner(&self) -> Result<&Person, Refusal> {
        self.owner.as_ref().ok_or(Refusal::Unavailable)
    }

    fn enrollment(&self, id: &str) -> Result<&Enrollment, Refusal> {
        self.enrollments.get(id).ok_or(Refusal::Unauthorized)
    }

    fn authenticate(&self, token: &str, now: i64) -> Result<(&str, &Enrollment), Refusal> {
        if !token_shape(token, TOKEN_PREFIX) { return Err(Refusal::WrongPurpose); }
        let key = sha(token);
        let (id, device) = self.enrollments.iter().find(|(_, device)| {
            device.active && bool::from(device.key.ct_eq(&key))
        }).ok_or(Refusal::Unauthorized)?;
        Self::check_active(device, now)?;
        Ok((id, device))
    }

    fn check_active(device: &Enrollment, now: i64) -> Result<(), Refusal> {
        if device.denied.is_some() { return Err(Refusal::Cancelled); }
        if device.expired(now) { return Err(Refusal::Expired); }
        if !device.active { return Err(Refusal::Unauthorized); }
        Ok(())
    }

    fn manager(&self, token: &str, now: i64) -> Result<(&str, &Enrollment), Refusal> {
        let (id, device) = self.authenticate(token, now)?;
        if device.expires_at.is_some() { return Err(Refusal::Unauthorized); }
        Ok((id, device))
    }

    fn authorized_offer(&self, id: &str, offer: &Offer, now: i64) -> Result<(), Refusal> {
        match &offer.approver {
            Approver::Linked(approver) if approver == id => self.eligible(offer, now),
            _ => Err(Refusal::Unauthorized),
        }
    }

    fn eligible(&self, offer: &Offer, now: i64) -> Result<(), Refusal> {
        personal(offer.purpose)?;
        if offer.cancelled { return Err(Refusal::Cancelled); }
        if offer.expires_at <= now { return Err(Refusal::Expired); }
        if self.owner()?.id != offer.person { return Err(Refusal::Unauthorized); }
        if let Approver::Linked(id) = &offer.approver {
            let device = self.enrollment(id)?;
            Self::check_active(device, now)?;
            if device.person != offer.person || device.expires_at.is_some() {
                return Err(Refusal::Unauthorized);
            }
        }
        Ok(())
    }

    fn identity(&self, id: &str, device: &Enrollment) -> Result<Response, Refusal> {
        let person = self.owner()?;
        if person.id != device.person { return Err(Refusal::Unauthorized); }
        Ok(Response::Active { identity: Identity {
            enrollment: id.into(), person: person.id.clone(), name: person.name.clone(), temporary: device.expires_at.is_some(),
        } })
    }

    fn preview(&self, id: &str, pending: &Pending, offer: &Offer) -> Result<Attempt, Refusal> {
        let person = self.owner()?;
        Ok(Attempt { id: id.into(), label: pending.label.clone(), phrase: pending.phrase.clone(),
            person: person.id.clone(), name: person.name.clone(), temporary: pending.temporary, expires_at: offer.expires_at })
    }

    fn new_offer(&mut self, person: String, approver: Approver, now: i64) -> Decision {
        if self.offers.len() >= MAX_OFFERS { return Err(Refusal::Conflict); }
        let id = uuid();
        let code = secret::<6>()?;
        let expires_at = now + OFFER_LIFETIME;
        let digest = sha(&code);
        if self.offers.values().any(|offer| bool::from(offer.code.ct_eq(&digest))) { return Err(Refusal::Conflict); }
        self.offers.insert(id.clone(), Offer { person, purpose: Purpose::PersonalLink, approver, code: digest, expires_at, selected: None, consumed: false, cancelled: false });
        Ok(Change::write(Response::Offer { offer: id.clone(), code: format!("{}-{}-{}", &code[..5], &code[5..10], &code[10..]), expires_at }, "offer", id))
    }

    fn owner_offer(&mut self, name: &str, now: i64) -> Decision {
        let name = clean_label(name)?;
        if let Some(owner) = &self.owner {
            if owner.name != name { return Err(Refusal::Conflict); }
            return self.new_offer(owner.id.clone(), Approver::Local, now);
        }
        let id = uuid();
        let result = self.new_offer(id.clone(), Approver::Local, now)?;
        self.owner = Some(Person { id, name: name.into() });
        Ok(result)
    }

    fn offer(&self, id: &str) -> Result<&Offer, Refusal> {
        self.offers.get(id).ok_or(Refusal::Expired)
    }

    fn join(&mut self, code: &str, purpose: Purpose, label: &str, temporary: bool, now: i64) -> Decision {
        personal(purpose)?;
        let label = clean_label(label)?;
        let key = sha(&offer_code(code).ok_or(Refusal::Invalid)?);
        let (offer_id, offer) = self.offers.iter().find(|(_, offer)| bool::from(offer.code.ct_eq(&key))).ok_or(Refusal::Unauthorized)?;
        self.eligible(offer, now)?;
        if offer.selected.is_some() || offer.consumed { return Err(Refusal::Claimed); }
        if self.attempts.values().filter(|attempt| &attempt.offer == offer_id).count() >= MAX_ATTEMPTS { return Err(Refusal::RateLimited); }
        let id = uuid();
        let proof = secret::<32>()?;
        let phrase = secret::<6>()?;
        let pending = Pending { offer: offer_id.clone(), purpose, label: label.into(), proof: sha(&proof),
            phrase: format!("{} {} {}", &phrase[..4], &phrase[4..8], &phrase[8..]), temporary, stage: Stage::Waiting };
        let attempt = self.preview(&id, &pending, offer)?;
        self.attempts.insert(id.clone(), pending);
        Ok(Change::write(Response::Joined { attempt, proof }, "attempt", id))
    }

    fn inspect(&self, offer_id: Option<&str>, now: i64) -> Decision {
        let attempts = self.attempts.iter().filter_map(|(id, pending)| {
            if offer_id.is_some_and(|offer| offer != pending.offer) || !matches!(pending.stage, Stage::Waiting | Stage::Approved) { return None; }
            let offer = self.offers.get(&pending.offer)?;
            if offer_id.is_none() && !matches!(offer.approver, Approver::Local) { return None; }
            self.eligible(offer, now).ok()?;
            if offer.selected.as_ref().is_some_and(|selected| selected != id) { return None; }
            self.preview(id, pending, offer).ok()
        }).collect();
        Ok(Change::read(Response::Attempts { attempts }))
    }

    fn approve(&mut self, offer_id: &str, attempt: &str, phrase: &str, now: i64) -> Decision {
        let pending = self.attempts.get(attempt).ok_or(Refusal::Unauthorized)?;
        personal(pending.purpose)?;
        if pending.offer != offer_id || !bool::from(pending.phrase.as_bytes().ct_eq(phrase.as_bytes())) { return Err(Refusal::Unauthorized); }
        let offer = self.offer(offer_id)?;
        self.eligible(offer, now)?;
        if offer.selected.as_deref() == Some(attempt) && matches!(pending.stage, Stage::Approved) { return Ok(Change::read(Response::Done)); }
        if offer.selected.is_some() || offer.consumed || !matches!(pending.stage, Stage::Waiting) { return Err(Refusal::Conflict); }
        self.offers.get_mut(offer_id).expect("validated offer").selected = Some(attempt.into());
        self.attempts.get_mut(attempt).expect("validated attempt").stage = Stage::Approved;
        Ok(Change::write(Response::Done, "approve", attempt.into()))
    }

    fn attempt(&self, attempt: &str, proof: &str) -> Result<&Pending, Refusal> {
        if !token_shape(proof, "") { return Err(Refusal::Unauthorized); }
        let pending = self.attempts.get(attempt).ok_or(Refusal::Expired)?;
        if !bool::from(pending.proof.ct_eq(&sha(proof))) { return Err(Refusal::Unauthorized); }
        personal(pending.purpose)?;
        if matches!(pending.stage, Stage::Cancelled) { return Err(Refusal::Cancelled); }
        Ok(pending)
    }

    fn status(&self, attempt: &str, proof: &str, now: i64) -> Decision {
        let pending = self.attempt(attempt, proof)?;
        if let Stage::Active(id) = &pending.stage {
            let device = self.enrollment(id)?;
            Self::check_active(device, now)?;
            return Ok(Change::read(self.identity(id, device)?));
        }
        let offer = self.offer(&pending.offer)?;
        self.eligible(offer, now)?;
        if offer.selected.as_deref().is_some_and(|selected| selected != attempt) { return Err(Refusal::Cancelled); }
        match pending.stage {
            Stage::Waiting => Ok(Change::read(Response::Pending)),
            Stage::Approved => Ok(Change::read(Response::Approved)),
            Stage::Claimed(_) => Err(Refusal::Claimed),
            _ => unreachable!(),
        }
    }

    fn claim(&mut self, attempt: &str, proof: &str, now: i64) -> Decision {
        let pending = self.attempt(attempt, proof)?;
        let offer = self.offer(&pending.offer)?;
        self.eligible(offer, now)?;
        if offer.selected.as_deref() != Some(attempt) { return Err(Refusal::Unauthorized); }
        if offer.consumed { return Err(Refusal::Claimed); }
        if !matches!(pending.stage, Stage::Approved) { return Err(Refusal::Unauthorized); }
        if self.enrollments.values().filter(|device| device.denied.is_none() && !device.expired(now)).count() >= MAX_DEVICES { return Err(Refusal::Conflict); }
        let offer_id = pending.offer.clone();
        let id = uuid();
        let token = format!("{TOKEN_PREFIX}{}", secret::<32>()?);
        let device = Enrollment { person: offer.person.clone(), label: pending.label.clone(), key: sha(&token),
            expires_at: pending.temporary.then_some(now + TEMPORARY_LIFETIME), active: false,
            denied: None, legacy: None, legacy_removed: false };
        self.enrollments.insert(id.clone(), device);
        self.attempts.get_mut(attempt).expect("validated attempt").stage = Stage::Claimed(id);
        self.offers.get_mut(&offer_id).expect("validated offer").consumed = true;
        Ok(Change::write(Response::Credential { token }, "claim", attempt.into()))
    }

    fn activate(&mut self, attempt: &str, proof: &str, token: &str, now: i64) -> Decision {
        let pending = self.attempt(attempt, proof)?;
        let (id, already_active) = match &pending.stage {
            Stage::Claimed(id) => (id, false),
            Stage::Active(id) => (id, true),
            _ => return Err(Refusal::Unauthorized),
        };
        let device = self.enrollment(id)?;
        if !token_shape(token, TOKEN_PREFIX) || !bool::from(device.key.ct_eq(&sha(token))) { return Err(Refusal::Unauthorized); }
        if already_active {
            Self::check_active(device, now)?;
            return Ok(Change::read(self.identity(id, device)?));
        }
        let offer = self.offer(&pending.offer)?;
        self.eligible(offer, now)?;
        if !offer.consumed || offer.selected.as_deref() != Some(attempt) || offer.person != device.person || device.denied.is_some() {
            return Err(Refusal::Unauthorized);
        }
        if device.expired(now) { return Err(Refusal::Expired); }
        let identity = self.identity(id, device)?;
        let id = id.clone();
        self.enrollments.get_mut(&id).expect("validated enrollment").active = true;
        self.attempts.get_mut(attempt).expect("validated attempt").stage = Stage::Active(id.clone());
        Ok(Change::write(identity, "activate", id))
    }

    fn cancel_offer(&mut self, id: &str) -> Decision {
        let offer = self.offers.get_mut(id).ok_or(Refusal::Expired)?;
        if let Some(attempt) = offer.selected.as_ref().and_then(|id| self.attempts.get_mut(id)) {
            match &attempt.stage {
                Stage::Active(_) => return Err(Refusal::Conflict),
                Stage::Claimed(id) => { self.enrollments.remove(id); }
                _ => (),
            }
            attempt.stage = Stage::Cancelled;
        }
        offer.cancelled = true;
        Ok(Change::write(Response::Done, "cancel_offer", id.into()))
    }

    fn cancel_attempt(&mut self, id: &str, proof: &str) -> Decision {
        let pending = self.attempt(id, proof)?;
        let staged = match &pending.stage {
            Stage::Claimed(device) => Some(device.clone()),
            Stage::Active(_) => return Err(Refusal::Conflict),
            _ => None,
        };
        if let Some(device) = staged { self.enrollments.remove(&device); }
        self.attempts.get_mut(id).expect("validated attempt").stage = Stage::Cancelled;
        Ok(Change::write(Response::Done, "cancel_attempt", id.into()))
    }

    fn deny(&mut self, id: &str, before: impl FnOnce()) -> Decision {
        let device = self.enrollments.get_mut(id).ok_or(Refusal::Unauthorized)?;
        if device.denied.is_some() { return Ok(Change::read(Response::Done)); }
        before();
        self.generation += 1;
        device.denied = Some(self.generation);
        Ok(Change::write(Response::Done, "revoke", id.into()))
    }

    fn sweep(&mut self, now: i64) -> Decision {
        let expired_offers = self.offers.values().any(|offer| offer.expires_at <= now);
        let mut changed = expired_offers;
        if expired_offers {
            self.offers.retain(|_, offer| offer.expires_at > now);
            self.attempts.retain(|_, pending| {
                if self.offers.contains_key(&pending.offer) { return true; }
                if let Stage::Claimed(id) = &pending.stage { self.enrollments.remove(id); }
                false
            });
        }
        for device in self.enrollments.values_mut() {
            if device.active && device.expired(now) && device.denied.is_none() {
                self.generation += 1;
                device.denied = Some(self.generation);
                changed = true;
            }
        }
        Ok(if changed { Change::write(Response::Done, "expire", String::new()) } else { Change::read(Response::Done) })
    }

    fn list(&self, person: &str, now: i64) -> Decision {
        let devices = self.enrollments.iter().filter(|(_, device)| device.person == person && device.usable(now))
            .map(|(id, device)| Device { id: id.clone(), label: device.label.clone(), temporary: device.expires_at.is_some(), private: device.legacy.is_some() }).collect();
        Ok(Change::read(Response::Devices { devices }))
    }

    pub(super) fn apply(&mut self, op: Operation, now: i64, fence: impl FnOnce()) -> Decision {
        match op {
            Operation::OwnerOffer(name) => return self.owner_offer(&name, now),
            Operation::AdminAttempts => return self.inspect(None, now),
            Operation::AdminDevices => return self.list(&self.owner()?.id, now),
            Operation::AdminApprove { attempt, phrase } => {
                let offer = self.attempts.get(&attempt).ok_or(Refusal::Unauthorized)?.offer.clone();
                if !matches!(self.offer(&offer)?.approver, Approver::Local) { return Err(Refusal::Unauthorized); }
                return self.approve(&offer, &attempt, &phrase, now);
            }
            Operation::Associate { enrollment, legacy } => {
                let device = self.enrollment(&enrollment)?;
                Self::check_active(device, now)?;
                if device.expires_at.is_some() { return Err(Refusal::Unauthorized); }
                if device.legacy.as_deref() == Some(&legacy) { return Ok(Change::read(Response::Done)); }
                if device.legacy.is_some() || self.enrollments.values().any(|device| device.legacy.as_deref() == Some(&legacy)) { return Err(Refusal::Conflict); }
                fence();
                self.enrollments.get_mut(&enrollment).expect("validated enrollment").legacy = Some(legacy);
                return Ok(Change::write(Response::Done, "associate", enrollment));
            }
            Operation::RevokeLocal(id) => return self.deny(&id, fence),
            Operation::IdentifyPrivate(legacy) => {
                let (id, device) = self.enrollments.iter().find(|(_, device)| device.legacy.as_deref() == Some(&legacy)).ok_or(Refusal::Unauthorized)?;
                Self::check_active(device, now)?;
                return Ok(Change::read(self.identity(id, device)?));
            }
            Operation::Sweep => return self.sweep(now),
            Operation::Repaired(ids) => {
                for id in ids { self.enrollments.get_mut(&id).expect("known repair").legacy_removed = true; }
                return Ok(Change::write(Response::Done, "remove_legacy", String::new()));
            }
            Operation::Network(request) => match request {
                Request::CreateOffer { token, purpose } => {
                    personal(purpose)?;
                    let (id, device) = self.manager(&token, now)?;
                    return self.new_offer(device.person.clone(), Approver::Linked(id.into()), now);
                }
                Request::InspectOffer { token, offer } => {
                    let (id, _) = self.manager(&token, now)?;
                    let record = self.offer(&offer)?;
                    self.authorized_offer(id, record, now)?;
                    if let Some(pending) = record.selected.as_ref().and_then(|id| self.attempts.get(id)) {
                        personal(pending.purpose)?;
                        match &pending.stage {
                            Stage::Active(id) => {
                                let device = self.enrollment(id)?;
                                Self::check_active(device, now)?;
                                return Ok(Change::read(self.identity(id, device)?));
                            }
                            Stage::Claimed(_) => return Err(Refusal::Claimed),
                            Stage::Cancelled => return Err(Refusal::Cancelled),
                            Stage::Waiting | Stage::Approved => (),
                        }
                    }
                    return self.inspect(Some(&offer), now);
                }
                Request::Join { code, purpose, label, temporary } => return self.join(&code, purpose, &label, temporary, now),
                Request::Approve { token, offer, attempt, phrase } => {
                    let (id, _) = self.manager(&token, now)?;
                    self.authorized_offer(id, self.offer(&offer)?, now)?;
                    return self.approve(&offer, &attempt, &phrase, now);
                }
                Request::CancelOffer { token, offer } => {
                    let (id, _) = self.manager(&token, now)?;
                    self.authorized_offer(id, self.offer(&offer)?, now)?;
                    return self.cancel_offer(&offer);
                }
                Request::Status { attempt, proof } => return self.status(&attempt, &proof, now),
                Request::CancelAttempt { attempt, proof } => return self.cancel_attempt(&attempt, &proof),
                Request::Claim { attempt, proof } => return self.claim(&attempt, &proof, now),
                Request::Activate { attempt, proof, token } => return self.activate(&attempt, &proof, &token, now),
                Request::Identify { token } => {
                    let (id, device) = self.authenticate(&token, now)?;
                    return Ok(Change::read(self.identity(id, device)?));
                }
                Request::IdentifyPrivate { .. } | Request::IdentifyPrivateLink { .. } | Request::ApprovePrivate { .. }
                | Request::ListPrivate { .. } | Request::RevokePrivate { .. } => return Err(Refusal::WrongPurpose),
                Request::List { token } => {
                    let (_, actor) = self.manager(&token, now)?;
                    return self.list(&actor.person, now);
                }
                Request::Revoke { token, enrollment } => {
                    let (_, actor) = self.manager(&token, now)?;
                    if self.enrollment(&enrollment)?.person != actor.person { return Err(Refusal::Unauthorized); }
                    return self.deny(&enrollment, fence);
                }
                Request::MakeTemporary { token } => {
                    let (id, device) = self.authenticate(&token, now)?;
                    if device.expires_at.is_some() { return Ok(Change::read(Response::Done)); }
                    if device.legacy.is_some() { return Err(Refusal::Conflict); }
                    let id = id.to_owned();
                    self.enrollments.get_mut(&id).expect("validated enrollment").expires_at = Some(now + TEMPORARY_LIFETIME);
                    return Ok(Change::write(Response::Done, "temporary", id));
                }
                Request::Disconnect { token } => {
                    let (id, device) = self.authenticate(&token, now)?;
                    if device.expires_at.is_none() { return Ok(Change::read(Response::Done)); }
                    return self.deny(&id.to_owned(), fence);
                }
            },
        }
    }
}

fn personal(purpose: Purpose) -> Result<(), Refusal> {
    match purpose { Purpose::PersonalLink => Ok(()), Purpose::PrivateAccess => Err(Refusal::WrongPurpose) }
}
