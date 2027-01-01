//! Personal device enrollment on a verified hub channel. None of these
//! messages can open a personal session or install a legacy pairing.
use serde::{Deserialize, Serialize};

pub const PATH: &str = "/v3/devices";
pub const VERSION: u16 = 1;
pub const MAX_BYTES: usize = 64 * 1024;
pub const CAPABILITY: &str = "personal_link";
pub const TOKEN_PREFIX: &str = "omplink";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireRequest {
    pub version: u16,
    pub required: Vec<String>,
    pub request: Request,
}

impl WireRequest {
    pub fn new(request: Request) -> Self {
        Self { version: VERSION, required: vec![CAPABILITY.into()], request }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireResponse {
    pub version: u16,
    pub response: Response,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Purpose {
    PersonalLink,
    PrivateAccess,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    CreateOffer { token: String, purpose: Purpose },
    InspectOffer { token: String, offer: String },
    Join { code: String, purpose: Purpose, label: String, temporary: bool },
    Approve { token: String, offer: String, attempt: String, phrase: String },
    CancelOffer { token: String, offer: String },
    Status { attempt: String, proof: String },
    CancelAttempt { attempt: String, proof: String },
    Claim { attempt: String, proof: String },
    Activate { attempt: String, proof: String, token: String },
    Identify { token: String },
    IdentifyPrivate { token: String },
    List { token: String },
    Revoke { token: String, enrollment: String },
    MakeTemporary { token: String },
    Disconnect { token: String },
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Response {
    Offer { offer: String, code: String, expires_at: i64 },
    Attempts { attempts: Vec<Attempt> },
    Joined { attempt: Attempt, proof: String },
    Pending,
    Approved,
    Credential { token: String },
    Active { identity: Identity },
    Devices { devices: Vec<Device> },
    Done,
    Denied { reason: Refusal },
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attempt {
    pub id: String,
    pub label: String,
    pub phrase: String,
    pub person: String,
    pub name: String,
    pub temporary: bool,
    pub expires_at: i64,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Device {
    pub id: String,
    pub label: String,
    pub temporary: bool,
    pub private: bool,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    pub enrollment: String,
    pub person: String,
    pub name: String,
    pub temporary: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Refusal {
    Unavailable,
    Invalid,
    Unauthorized,
    WrongPurpose,
    Expired,
    Cancelled,
    Claimed,
    Conflict,
    RateLimited,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_wire_fixture_requires_version_capability_purpose_and_exact_fields() {
        let join = r#"{"version":1,"required":["personal_link"],"request":{"type":"join","code":"12345-67890-ab","purpose":"personal_link","label":"Phone","temporary":true}}"#;
        let frame: WireRequest = serde_json::from_str(join).unwrap();
        assert_eq!(frame.version, VERSION);
        assert_eq!(frame.required, [CAPABILITY]);
        assert!(matches!(frame.request, Request::Join { temporary: true, .. }));
        for change in [
            join.replace("\"version\":1,", ""),
            join.replace("\"required\":[\"personal_link\"],", ""),
            join.replace(",\"purpose\":\"personal_link\"", ""),
            join.replace(",\"temporary\":true", ",\"temporary\":true,\"terminal\":true"),
        ] {
            assert!(serde_json::from_str::<WireRequest>(&change).is_err());
        }
        assert!(serde_json::from_str::<WireRequest>(
            r#"{"version":1,"required":["personal_link"],"request":{"type":"credential","token":"fixture"}}"#,
        ).is_err());
    }
}
