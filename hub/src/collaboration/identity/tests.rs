use omp_core::collaboration::access::{AccessAction, AccessError, AccessResponse};

use super::{super::access::{AccessFacts, AccessState}, *};
use IdentityAction::*;

const NOW: i64 = 100;
const OWNER_ID: &str = "c7ceeb1e-4d62-470e-9155-1ecd0d44f457";
const READ_CEILING: DeviceCeiling = DeviceCeiling { rights: ChatRights::READ, can_manage: false };

fn owner(state: &mut Identities, enrollment: &str) -> MemberCredential {
    state.bootstrap_owner(OWNER_ID, enrollment, "Mira", "Laptop").unwrap()
}

fn join_attempt(state: &mut Identities, name: &str) -> JoinChallenge {
    let IdentityResponse::JoinChallenge { challenge } = state.apply(None, NOW, BeginJoin {
        display_name: name.to_owned(), label: "Guest phone".to_owned(),
    }).unwrap() else { panic!("expected join challenge") };
    challenge
}

fn link_attempt(state: &mut Identities) -> LinkChallenge {
    let IdentityResponse::LinkChallenge { challenge } = state.apply(None, NOW, BeginLink { label: "Tablet".into() }).unwrap()
    else { panic!("expected link challenge") };
    challenge
}

fn approve(challenge: &LinkChallenge, ceiling: DeviceCeiling) -> IdentityAction {
    ApproveLink { challenge_id: challenge.challenge_id.clone(), ceiling }
}

fn claim(challenge: &LinkChallenge, proof: &str) -> IdentityAction {
    ClaimLink { challenge_id: challenge.challenge_id.clone(), proof: proof.to_owned() }
}

fn revoke(credential: &MemberCredential) -> IdentityAction {
    RevokeDevice { device_id: credential.device.device_id.clone() }
}

fn persisted(state: &Identities, secrets: &[&str]) -> Identities {
    let encoded = serde_json::to_string(state).unwrap();
    assert!(secrets.iter().all(|secret| !encoded.contains(secret)));
    serde_json::from_str(&encoded).unwrap()
}

#[test]
fn local_owner_tokens_are_separate_from_personal_enrollments_and_revoke_independently() {
    let mut identities = Identities::default();
    let laptop = owner(&mut identities, "verified-owner-laptop");
    let phone = owner(&mut identities, "verified-owner-phone");
    assert_ne!(laptop.token, phone.token);
    assert_ne!(laptop.device.device_id, phone.device.device_id);
    assert_eq!(identities.display_name(OWNER_ID), Some("Mira"));
    assert_eq!(identities.owner_enrollment(&laptop.device.device_id), Some("verified-owner-laptop"));
    assert!(valid_token(&laptop.token));
    for value in [
        "verified-owner-laptop".to_owned(),
        format!("omplink{}", &laptop.token[MEMBER_TOKEN_PREFIX.len()..]),
        format!("{}{}", JOIN_TOKEN_PREFIX, &laptop.token[MEMBER_TOKEN_PREFIX.len()..]),
        format!("{MEMBER_TOKEN_PREFIX}{}", "A".repeat(64)),
        format!("{} ", laptop.token),
    ] {
        assert!(identities.authenticate(&value, NOW).is_none());
    }
    assert!(identities.authenticate_join(&laptop.token, NOW).is_none());
    assert_eq!(identities.bootstrap_owner("different-owner", "foreign", "Mira", "Phone").err(), Some(Conflict));

    let mut restored = persisted(&identities, &[&laptop.token, &phone.token]);
    let active = restored.authenticate(&laptop.token, NOW).unwrap();
    assert_eq!(active.person_id, OWNER_ID);
    assert!(active.can_manage);
    assert_eq!(restored.actor(&laptop.device.device_id, NOW).unwrap().device_id, active.device_id);
    let result = restored.apply(Some(&phone.device.device_id), NOW, revoke(&laptop)).unwrap();
    let IdentityResponse::DeviceRevoked { device } = result else { panic!("expected revocation") };
    assert_eq!(device.device_id, laptop.device.device_id);
    let mut restored = persisted(&restored, &[&laptop.token, &phone.token]);
    assert!(restored.authenticate(&laptop.token, NOW).is_none());
    assert!(restored.actor(&laptop.device.device_id, NOW).is_none());
    assert!(restored.authenticate(&phone.token, NOW).is_some());
    assert_eq!(restored.bootstrap_owner(OWNER_ID, "verified-owner-laptop", "Mira", "Laptop").err(), Some(Conflict));
}

#[test]
fn forwarded_invitation_cannot_replace_the_independent_join_subject_or_proof() {
    let mut identities = Identities::default();
    let owner = owner(&mut identities, "verified-owner-laptop");
    let intended = join_attempt(&mut identities, "Jules");
    let forwarded = join_attempt(&mut identities, "Jules");
    assert_ne!(intended.person_id, forwarded.person_id);
    assert_ne!(intended.device_id, forwarded.device_id);
    assert_ne!(intended.challenge_id, forwarded.challenge_id);
    assert!(identities.authenticate(&intended.proof, NOW).is_none());
    assert!(identities.authenticate_join(&intended.challenge_id, NOW).is_none());
    assert!(identities.actor(&intended.device_id, NOW).is_none());
    assert!(identities.display_name(&intended.person_id).is_none());
    assert_eq!(identities.apply(Some(&intended.device_id), NOW, OwnDevices {}).err(), Some(Unavailable));

    let owner_actor = identities.authenticate(&owner.token, NOW).unwrap();
    let mut access = AccessState::default();
    let AccessResponse::Workspace { workspace } = access.apply(owner_actor, NOW, AccessAction::CreateWorkspace {
        name: "Atlas".into(), default_agent_name: "Rowan".into(),
    }, AccessFacts { restricted_profile_revision: Some(1), ..AccessFacts::default() }).unwrap().0 else {
        panic!("expected workspace")
    };
    let AccessResponse::Invite { invite } = access.apply(owner_actor, NOW, AccessAction::CreateInvite {
        workspace_id: workspace.workspace_id, recipient_id: intended.person_id.clone(), expires_at: NOW + 60,
    }, AccessFacts::default()).unwrap().0 else { panic!("expected invite") };
    let bind = || AccessAction::BindInvite { invite_id: invite.invite_id.clone() };
    let approve = |challenge_id: &str| AccessAction::ApproveInvite {
        invite_id: invite.invite_id.clone(), challenge_id: challenge_id.to_owned(),
    };
    let trusted_challenge = |device_id: &str| AccessFacts {
        challenge_id: identities.challenge(device_id), issuer_is_current: true, ..AccessFacts::default()
    };
    let wrong_actor = identities.authenticate_join(&forwarded.proof, NOW).unwrap();
    assert_eq!(access.apply(wrong_actor, NOW, bind(), trusted_challenge(wrong_actor.device_id)).err(), Some(AccessError::Unavailable));
    let intended_actor = identities.authenticate_join(&intended.proof, NOW).unwrap();
    assert_eq!(intended_actor.rights, ChatRights::default());
    assert!(!intended_actor.can_manage);
    access.apply(intended_actor, NOW, bind(), trusted_challenge(intended_actor.device_id)).unwrap();
    assert_eq!(access.apply(owner_actor, NOW, approve(&forwarded.challenge_id), AccessFacts::default()).err(), Some(AccessError::Unavailable));
    access.apply(owner_actor, NOW, approve(&intended.challenge_id), AccessFacts::default()).unwrap();
    access.apply(intended_actor, NOW, AccessAction::ClaimInvite { invite_id: invite.invite_id.clone() }, trusted_challenge(intended_actor.device_id)).unwrap();

    assert_eq!(identities.join_expires_at(&intended.device_id), Some(intended.expires_at));
    let member = identities.complete_join(&intended.device_id, NOW).unwrap();
    assert_eq!(identities.join_expires_at(&intended.device_id), None);
    assert_eq!(member.device.person_id, intended.person_id);
    assert_eq!(member.device.device_id, intended.device_id);
    assert_eq!(identities.display_name(&member.device.person_id), Some("Jules"));
    assert!(identities.authenticate_join(&intended.proof, NOW).is_none());
    assert!(identities.challenge(&intended.device_id).is_none());
    assert_eq!(identities.complete_join(&intended.device_id, NOW).err(), Some(Unavailable));
    let member_actor = identities.authenticate(&member.token, NOW).unwrap();
    let catalog = access.apply(member_actor, NOW, AccessAction::Catalog {}, AccessFacts::default()).unwrap().0;
    assert_eq!(catalog, AccessResponse::Catalog { workspaces: vec![] });
    let AccessResponse::Workspace { workspace } = access.apply(member_actor, NOW,
        AccessAction::JoinWorkspace { invite_id: invite.invite_id },
        AccessFacts { issuer_is_current: true, ..AccessFacts::default() },
    ).unwrap().0 else { panic!("expected workspace membership") };
    assert!(workspace.chats.is_empty());
    assert!(workspace.members.is_none());
    let IdentityResponse::OwnDevices { devices } = identities.apply(Some(&owner.device.device_id), NOW, OwnDevices {}).unwrap()
    else { panic!("expected own devices") };
    assert_eq!(devices, vec![owner.device.clone()]);
    assert_eq!(identities.apply(Some(&owner.device.device_id), NOW, revoke(&member)).err(), Some(Unavailable));
    assert!(identities.authenticate(&member.token, NOW).is_some());
}

#[test]
fn link_proof_is_bound_to_one_approved_attempt_and_cannot_raise_its_ceiling() {
    let mut identities = Identities::default();
    let owner = owner(&mut identities, "verified-owner-laptop");
    let root = owner.device.device_id.as_str();
    let link = link_attempt(&mut identities);
    let other_link = link_attempt(&mut identities);
    let join = join_attempt(&mut identities, "Jules");
    assert_eq!(identities.apply(None, NOW, claim(&link, &link.proof)).err(), Some(Unavailable));
    assert_eq!(identities.apply(None, NOW, approve(&link, READ_CEILING)).err(), Some(Unavailable));
    identities.apply(Some(root), NOW, approve(&link, READ_CEILING)).unwrap();
    assert_eq!(identities.apply(Some(root), NOW, approve(&link, OWNER_CEILING)).err(), Some(Conflict));
    for wrong in [&other_link.proof, &join.proof, &owner.token] {
        assert_eq!(identities.apply(None, NOW, claim(&link, wrong)).err(), Some(Unavailable));
    }
    assert!(identities.authenticate(&link.proof, NOW).is_none());
    assert!(identities.authenticate_join(&link.proof, NOW).is_none());

    let mut identities = persisted(&identities, &[&owner.token, &link.proof, &join.proof]);
    assert_eq!(identities.link_expires_at(&link.challenge_id), Some(link.expires_at));
    let IdentityResponse::MemberCredential { credential } = identities.apply(None, NOW, claim(&link, &link.proof)).unwrap()
    else { panic!("expected member credential") };
    assert_eq!(identities.link_expires_at(&link.challenge_id), None);
    let linked = identities.authenticate(&credential.token, NOW).unwrap();
    assert_eq!(linked.person_id, OWNER_ID);
    assert_eq!(linked.rights, ChatRights::READ);
    assert!(!linked.can_manage);
    assert_ne!(linked.device_id, root);
    let linked_id = credential.device.device_id.as_str();
    assert_eq!(identities.apply(None, NOW, claim(&link, &link.proof)).err(), Some(Unavailable));
    assert_eq!(identities.apply(Some(linked_id), NOW, approve(&other_link, OWNER_CEILING)).err(), Some(Unavailable));
    assert_eq!(identities.apply(Some(linked_id), NOW, approve(&other_link, MEMBER_CEILING)).err(), Some(Unavailable));
    assert_eq!(identities.apply(Some(linked_id), NOW, revoke(&owner)).err(), Some(Unavailable));
    assert!(identities.authenticate(&owner.token, NOW).is_some());
    identities.apply(Some(linked_id), NOW, approve(&other_link, READ_CEILING)).unwrap();
    let IdentityResponse::OwnDevices { devices } = identities.apply(Some(root), NOW, OwnDevices {}).unwrap()
    else { panic!("expected own devices") };
    assert_eq!(devices.len(), 2);
    assert!(devices.iter().all(|device| device.person_id == OWNER_ID));
}

#[test]
fn revoked_link_approver_cannot_be_used_after_restore_and_expiry_is_exact() {
    let mut identities = Identities::default();
    let owner = owner(&mut identities, "verified-owner-laptop");
    let second = self::owner(&mut identities, "verified-owner-phone");
    let link = link_attempt(&mut identities);
    let expires = link_attempt(&mut identities);
    let join = join_attempt(&mut identities, "Jules");
    identities.apply(Some(&owner.device.device_id), NOW, approve(&link, READ_CEILING)).unwrap();
    identities.apply(Some(&second.device.device_id), NOW, approve(&expires, READ_CEILING)).unwrap();
    identities.revoke_local(&owner.device.device_id, NOW + 1).unwrap();
    let mut identities = persisted(&identities, &[&owner.token, &link.proof]);
    assert_eq!(identities.apply(None, NOW + 1, claim(&link, &link.proof)).err(), Some(Unavailable));
    assert_eq!(identities.apply(None, expires.expires_at, claim(&expires, &expires.proof)).err(), Some(Unavailable));
    assert!(identities.authenticate_join(&join.proof, join.expires_at).is_none());
    assert_eq!(identities.complete_join(&join.device_id, join.expires_at).err(), Some(Unavailable));
    assert!(identities.authenticate(&second.token, join.expires_at).is_some());
}

#[test]
fn identity_wire_rejects_caller_selected_subject_role_and_unbound_credential_issuance() {
    for text in [
        r#"{"kind":"begin_join","display_name":"Jules","label":"Phone","person_id":"mira"}"#,
        r#"{"kind":"approve_link","challenge_id":"challenge","device_id":"mira","ceiling":{"rights":{"read":true,"discuss":false,"prompt":false,"answer":false},"can_manage":false}}"#,
        r#"{"kind":"claim_link","challenge_id":"challenge","proof":"secret","person_id":"mira"}"#,
        r#"{"kind":"complete_join","device_id":"phone","invite_id":"atlas"}"#,
        r#"{"kind":"bootstrap_owner","person_id":"mira","device_id":"phone"}"#,
    ] {
        assert!(serde_json::from_str::<IdentityAction>(text).is_err(), "accepted {text}");
    }
    assert!(matches!(serde_json::from_str::<IdentityAction>(r#"{"kind":"own_devices"}"#), Ok(OwnDevices {})));
}
