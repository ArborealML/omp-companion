use std::{collections::BTreeMap, fmt::Write as _};

use omp_core::collaboration::{
    access::ChatRights,
    identity::{
        DeviceCeiling, DeviceRevocation, IdentityAction, IdentityError, IdentityResponse,
        JOIN_TOKEN_PREFIX, JoinChallenge, LINK_TOKEN_PREFIX, LinkChallenge, MEMBER_TOKEN_PREFIX,
        MemberCredential, MemberDevice, valid_join_proof, valid_link_proof, valid_token,
    },
};
use ring::{
    digest::{self, SHA256},
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use super::access::Actor;
use IdentityError::{AtCapacity, Conflict, Invalid, Unavailable};

type Result<T, E = IdentityError> = std::result::Result<T, E>;
type Digest = [u8; 32];

const CHALLENGE_SECONDS: i64 = 600;
const MAX_PENDING: usize = 64;
const MAX_DEVICES: usize = 256;
const OWNER_CEILING: DeviceCeiling = DeviceCeiling { rights: ChatRights::ALL, can_manage: true };
const MEMBER_CEILING: DeviceCeiling = DeviceCeiling { rights: ChatRights::ALL, can_manage: false };

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Identities {
    owner_id: Option<String>,
    people: BTreeMap<String, String>,
    devices: BTreeMap<String, Device>,
    joins: BTreeMap<String, PendingJoin>,
    links: BTreeMap<String, PendingLink>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Device {
    person_id: String,
    label: String,
    ceiling: DeviceCeiling,
    owner_enrollment: Option<String>,
    credential: Credential,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Credential {
    Active { digest: Digest },
    Revoked { at: i64 },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingJoin {
    person_id: String,
    challenge_id: String,
    display_name: String,
    label: String,
    expires_at: i64,
    proof: Digest,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingLink {
    label: String,
    expires_at: i64,
    proof: Digest,
    approval: Option<LinkApproval>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LinkApproval {
    issuer_device_id: String,
    person_id: String,
    ceiling: DeviceCeiling,
}

impl Identities {
    // Caller must verify the current local owner enrollment before issuing this separate token.
    pub(super) fn bootstrap_owner(
        &mut self,
        person_id: &str,
        enrollment_id: &str,
        display_name: &str,
        label: &str,
    ) -> Result<MemberCredential> {
        if person_id.is_empty() || enrollment_id.is_empty() {
            return Err(Invalid);
        }
        if self.owner_id.as_deref().is_some_and(|owner| owner != person_id)
            || self.devices.values().any(|device| device.owner_enrollment.as_deref() == Some(enrollment_id))
        {
            return Err(Conflict);
        }
        let display_name = clean_label(display_name)?;
        let label = clean_label(label)?;
        self.check_device_capacity()?;
        let token = new_secret(MEMBER_TOKEN_PREFIX)?;
        let device_id = new_id();
        if self.owner_id.is_none() {
            self.owner_id = Some(person_id.to_owned());
            self.people.insert(person_id.to_owned(), display_name.to_owned());
        }
        Ok(self.install_device(device_id, person_id.to_owned(), label.to_owned(), OWNER_CEILING, Some(enrollment_id.to_owned()), token))
    }

    pub(super) fn actor(&self, device_id: &str, _now: i64) -> Option<Actor<'_>> {
        let (id, device) = self.devices.get_key_value(device_id)?;
        device.active().then(|| device.actor(id))
    }

    pub(super) fn authenticate(&self, token: &str, _now: i64) -> Option<Actor<'_>> {
        if !valid_token(token) {
            return None;
        }
        let digest = hash(token);
        let (id, device) = self.devices.iter().find(|(_, device)| {
            matches!(&device.credential, Credential::Active { digest: key } if bool::from(key.ct_eq(&digest)))
        })?;
        Some(device.actor(id))
    }

    pub(super) fn authenticate_join(&self, proof: &str, now: i64) -> Option<Actor<'_>> {
        if !valid_join_proof(proof) {
            return None;
        }
        let digest = hash(proof);
        let (device_id, pending) = self.joins.iter().find(|(_, pending)| {
            pending.expires_at > now && bool::from(pending.proof.ct_eq(&digest))
        })?;
        Some(Actor {
            person_id: &pending.person_id, device_id, rights: ChatRights::default(), can_manage: false,
        })
    }

    // Challenge metadata is internal. Validate the proof in the same serialized request.
    pub(super) fn challenge(&self, device_id: &str) -> Option<&str> {
        self.joins.get(device_id).map(|join| join.challenge_id.as_str())
    }

    pub(super) fn join_expires_at(&self, device_id: &str) -> Option<i64> {
        self.joins.get(device_id).map(|join| join.expires_at)
    }

    pub(super) fn link_expires_at(&self, challenge_id: &str) -> Option<i64> {
        self.links.get(challenge_id).map(|link| link.expires_at)
    }

    pub(super) fn display_name(&self, person_id: &str) -> Option<&str> {
        self.people.get(person_id).map(String::as_str)
    }

    pub(super) fn owner_enrollment(&self, device_id: &str) -> Option<&str> {
        self.devices.get(device_id)?.owner_enrollment.as_deref()
    }

    // Call only for the exact provisional device whose Access ClaimInvite succeeds. Commit
    // both mutations together or roll both back; this method does not accept invite credentials.
    pub(super) fn complete_join(&mut self, device_id: &str, now: i64) -> Result<MemberCredential> {
        if !self.join_expires_at(device_id).is_some_and(|expires_at| expires_at > now) {
            return Err(Unavailable);
        }
        if self.owner_id.is_none() {
            return Err(Unavailable);
        }
        self.check_device_capacity()?;
        let token = new_secret(MEMBER_TOKEN_PREFIX)?;
        let (device_id, pending) = self.joins.remove_entry(device_id).expect("validated pending join");
        self.people.insert(pending.person_id.clone(), pending.display_name);
        Ok(self.install_device(device_id, pending.person_id, pending.label, MEMBER_CEILING, None, token))
    }

    pub(super) fn apply(
        &mut self,
        member_device: Option<&str>,
        now: i64,
        action: IdentityAction,
    ) -> Result<IdentityResponse> {
        use IdentityAction::*;
        match (member_device, action) {
            (None, BeginJoin { display_name, label }) => self.begin_join(now, &display_name, &label),
            (None, BeginLink { label }) => self.begin_link(now, &label),
            (None, ClaimLink { challenge_id, proof }) => self.claim_link(now, &challenge_id, &proof),
            (Some(device), ApproveLink { challenge_id, ceiling }) => {
                self.approve_link(device, now, &challenge_id, ceiling)
            }
            (Some(device), OwnDevices {}) => self.own_devices(device, now),
            (Some(device), RevokeDevice { device_id }) => self.revoke(device, &device_id, now),
            _ => Err(Unavailable),
        }
    }

    fn begin_join(&mut self, now: i64, display_name: &str, label: &str) -> Result<IdentityResponse> {
        let display_name = clean_label(display_name)?;
        let label = clean_label(label)?;
        let expires_at = self.pending_expiration(now)?;
        let proof = new_secret(JOIN_TOKEN_PREFIX)?;
        let person_id = new_id();
        let device_id = new_id();
        let challenge_id = new_id();
        self.prune_pending(now);
        self.joins.insert(device_id.clone(), PendingJoin {
            person_id: person_id.clone(), challenge_id: challenge_id.clone(), display_name: display_name.to_owned(),
            label: label.to_owned(), expires_at, proof: hash(&proof),
        });
        Ok(IdentityResponse::JoinChallenge { challenge: JoinChallenge {
            person_id, device_id, challenge_id, display_name: display_name.to_owned(), expires_at, proof,
        } })
    }

    fn begin_link(&mut self, now: i64, label: &str) -> Result<IdentityResponse> {
        let label = clean_label(label)?;
        let expires_at = self.pending_expiration(now)?;
        let proof = new_secret(LINK_TOKEN_PREFIX)?;
        let challenge_id = new_id();
        self.prune_pending(now);
        self.links.insert(challenge_id.clone(), PendingLink {
            label: label.to_owned(), expires_at, proof: hash(&proof), approval: None,
        });
        Ok(IdentityResponse::LinkChallenge { challenge: LinkChallenge { challenge_id, expires_at, proof } })
    }

    fn approve_link(&mut self, device_id: &str, now: i64, challenge_id: &str, ceiling: DeviceCeiling) -> Result<IdentityResponse> {
        let actor = self.actor(device_id, now).ok_or(Unavailable)?;
        let available = DeviceCeiling { rights: actor.rights, can_manage: actor.can_manage };
        if !ceiling_subset(ceiling, available) {
            return Err(Unavailable);
        }
        let link = self.links.get(challenge_id).filter(|link| link.expires_at > now).ok_or(Unavailable)?;
        if link.approval.is_some() {
            return Err(Conflict);
        }
        let approval = LinkApproval { issuer_device_id: device_id.to_owned(), person_id: actor.person_id.to_owned(), ceiling };
        self.links.get_mut(challenge_id).expect("validated link challenge").approval = Some(approval);
        Ok(IdentityResponse::LinkApproved { challenge_id: challenge_id.to_owned() })
    }

    fn claim_link(&mut self, now: i64, challenge_id: &str, proof: &str) -> Result<IdentityResponse> {
        if !valid_link_proof(proof) {
            return Err(Unavailable);
        }
        let pending = self.links.get(challenge_id).filter(|link| link.expires_at > now).ok_or(Unavailable)?;
        if !bool::from(pending.proof.ct_eq(&hash(proof))) {
            return Err(Unavailable);
        }
        let approval = pending.approval.as_ref().ok_or(Unavailable)?;
        let actor = self.actor(&approval.issuer_device_id, now).ok_or(Unavailable)?;
        let available = DeviceCeiling { rights: actor.rights, can_manage: actor.can_manage };
        if actor.person_id != approval.person_id || !ceiling_subset(approval.ceiling, available) {
            return Err(Unavailable);
        }
        self.check_device_capacity()?;
        let token = new_secret(MEMBER_TOKEN_PREFIX)?;
        let device_id = new_id();
        let pending = self.links.remove(challenge_id).expect("validated pending link");
        let approval = pending.approval.expect("validated link approval");
        let credential = self.install_device(device_id, approval.person_id, pending.label, approval.ceiling, None, token);
        Ok(IdentityResponse::MemberCredential { credential })
    }

    fn own_devices(&self, caller: &str, now: i64) -> Result<IdentityResponse> {
        let actor = self.actor(caller, now).ok_or(Unavailable)?;
        let devices = self.devices.iter()
            .filter(|(_, device)| device.person_id == actor.person_id && device.active())
            .map(|(id, device)| device.view(id))
            .collect();
        Ok(IdentityResponse::OwnDevices { devices })
    }

    fn revoke(&mut self, caller: &str, target: &str, now: i64) -> Result<IdentityResponse> {
        let actor = self.actor(caller, now).ok_or(Unavailable)?;
        let device = self.devices.get(target).filter(|device| device.active()).ok_or(Unavailable)?;
        let available = DeviceCeiling { rights: actor.rights, can_manage: actor.can_manage };
        if device.person_id != actor.person_id || !ceiling_subset(device.ceiling, available) {
            return Err(Unavailable);
        }
        Ok(IdentityResponse::DeviceRevoked { device: self.revoke_local(target, now)? })
    }

    pub(super) fn revoke_local(&mut self, device_id: &str, now: i64) -> Result<DeviceRevocation> {
        let device = self.devices.get_mut(device_id).ok_or(Unavailable)?;
        if device.active() {
            device.credential = Credential::Revoked { at: now };
        }
        Ok(DeviceRevocation { person_id: device.person_id.clone(), device_id: device_id.to_owned() })
    }

    fn pending_expiration(&self, now: i64) -> Result<i64> {
        let pending_links = self.links.values().filter(|link| link.expires_at > now).count();
        let pending_joins = self.joins.values().filter(|join| join.expires_at > now).count();
        if pending_links + pending_joins >= MAX_PENDING {
            return Err(AtCapacity);
        }
        now.checked_add(CHALLENGE_SECONDS).ok_or(Invalid)
    }

    fn prune_pending(&mut self, now: i64) {
        self.joins.retain(|_, join| join.expires_at > now);
        self.links.retain(|_, link| link.expires_at > now);
    }

    fn check_device_capacity(&self) -> Result<()> {
        if self.devices.values().filter(|device| device.active()).take(MAX_DEVICES).count() == MAX_DEVICES {
            return Err(AtCapacity);
        }
        Ok(())
    }

    fn install_device(&mut self, device_id: String, person_id: String, label: String, ceiling: DeviceCeiling, owner_enrollment: Option<String>, token: String) -> MemberCredential {
        let device = Device {
            person_id, label, ceiling, owner_enrollment, credential: Credential::Active { digest: hash(&token) },
        };
        let result = MemberCredential { device: device.view(&device_id), token };
        self.devices.insert(device_id, device);
        result
    }
}

impl Device {
    fn active(&self) -> bool {
        matches!(self.credential, Credential::Active { .. })
    }

    fn actor<'a>(&'a self, id: &'a str) -> Actor<'a> {
        Actor { person_id: &self.person_id, device_id: id, can_manage: self.ceiling.can_manage, rights: self.ceiling.rights }
    }

    fn view(&self, id: &str) -> MemberDevice {
        MemberDevice { person_id: self.person_id.clone(), device_id: id.to_owned(), label: self.label.clone(), ceiling: self.ceiling }
    }
}

fn ceiling_subset(requested: DeviceCeiling, available: DeviceCeiling) -> bool {
    (requested.rights.read || requested.rights == ChatRights::default())
        && requested.rights.intersect(available.rights) == requested.rights
        && (!requested.can_manage || available.can_manage)
}

fn clean_label(label: &str) -> Result<&str> {
    let label = label.trim();
    if label.is_empty() || label.len() > 120 || label.chars().any(char::is_control) {
        return Err(Invalid);
    }
    Ok(label)
}

fn hash(secret: &str) -> Digest {
    digest::digest(&SHA256, secret.as_bytes()).as_ref().try_into().expect("SHA-256 output length")
}

fn new_secret(prefix: &str) -> Result<String> {
    let mut bytes = [0; 32];
    SystemRandom::new().fill(&mut bytes).map_err(|_| Unavailable)?;
    let mut token = String::with_capacity(prefix.len() + bytes.len() * 2);
    token.push_str(prefix);
    for byte in bytes {
        write!(&mut token, "{byte:02x}").expect("write to String");
    }
    Ok(token)
}

fn new_id() -> String {
    Uuid::new_v4().simple().to_string()
}

#[cfg(test)]
#[path = "identity/tests.rs"]
mod tests;
