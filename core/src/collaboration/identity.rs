use serde::{Deserialize, Serialize};

use super::access::ChatRights;

pub const MEMBER_TOKEN_PREFIX: &str = "ompmember_";
pub const JOIN_TOKEN_PREFIX: &str = "ompjoin_";
pub const LINK_TOKEN_PREFIX: &str = "ompmemberlink_";

pub fn valid_token(token: &str) -> bool {
    token_shape(token, MEMBER_TOKEN_PREFIX)
}

pub fn valid_join_proof(token: &str) -> bool {
    token_shape(token, JOIN_TOKEN_PREFIX)
}

pub fn valid_link_proof(token: &str) -> bool {
    token_shape(token, LINK_TOKEN_PREFIX)
}

fn token_shape(token: &str, prefix: &str) -> bool {
    token.strip_prefix(prefix).is_some_and(|secret| {
        secret.len() == 64 && secret.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum IdentityAction {
    BeginJoin {
        display_name: String,
        label: String,
    },
    BeginLink {
        label: String,
    },
    ApproveLink {
        challenge_id: String,
        ceiling: DeviceCeiling,
    },
    ClaimLink {
        challenge_id: String,
        proof: String,
    },
    OwnDevices {},
    RevokeDevice {
        device_id: String,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum IdentityResponse {
    JoinChallenge { challenge: JoinChallenge },
    LinkChallenge { challenge: LinkChallenge },
    LinkApproved { challenge_id: String },
    MemberCredential { credential: MemberCredential },
    OwnDevices { devices: Vec<MemberDevice> },
    DeviceRevoked { device: DeviceRevocation },
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceCeiling {
    pub rights: ChatRights,
    pub can_manage: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemberDevice {
    pub person_id: String,
    pub device_id: String,
    pub label: String,
    pub ceiling: DeviceCeiling,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemberCredential {
    pub device: MemberDevice,
    pub token: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JoinChallenge {
    pub person_id: String,
    pub device_id: String,
    pub challenge_id: String,
    pub display_name: String,
    pub expires_at: i64,
    pub proof: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinkChallenge {
    pub challenge_id: String,
    pub expires_at: i64,
    pub proof: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceRevocation {
    pub person_id: String,
    pub device_id: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityError {
    Unavailable,
    Invalid,
    Conflict,
    AtCapacity,
}
