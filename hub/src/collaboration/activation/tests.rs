use super::*;
use omp_core::collaboration::{
    funding::{CallBudget, FundingAction, FundingContext, FundingError, FundingMode, FundingPrompt},
    identity::{IdentityAction, IdentityResponse},
};
use std::os::unix::fs::{DirBuilderExt, symlink};

const PIN: &str = "synthetic-pin";
const PROVIDER: &str = "synthetic";
const ENROLLMENT: &str = "4153dfd9-a91e-4ea2-9ba7-a26793b1deee";

fn model_identity() -> crate::collaboration::broker::GatewayIdentity {
    let server = rcgen::generate_simple_self_signed(vec!["arbalest-gateway.invalid".into()]).unwrap();
    let client = rcgen::generate_simple_self_signed(vec!["fixture.invalid".into()]).unwrap();
    crate::collaboration::broker::GatewayIdentity {
        server_der: server.cert.der().to_vec(), client_der: client.cert.der().to_vec(),
        client_pkcs8: client.signing_key.serialize_der(),
    }
}

struct Fixture {
    _temp: tempfile::TempDir,
    config: Config,
    owner: CollaborationOwner,
}

impl Fixture {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("collaboration");
        let authority = temp.path().join("independent");
        let personal = temp.path().join("personal-independent");
        for dir in [&root, &authority, &personal] {
            fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
        }
        let config = Config {
            create: true, root, authority, owner_enrollment: ENROLLMENT.into(),
            writer: Writer { path: temp.path().join("synthetic-writer"), sha256: "ab".repeat(32) },
            limits: CallLimits { input: 512, output: 64 },
            routes: vec![Route {
                address: "127.0.0.1:3000".parse().unwrap(), timeout_seconds: 5,
                identity: model_identity(),
                route: ModelRoute { provider: PROVIDER.into(), route: "local".into(), model: "text".into() },
            }],
            owner_quota: [(PROVIDER.into(), 8)].into(),
        };
        let owner = CollaborationOwner {
            person: "69a4cd10-70c5-4dd3-a71e-29381da0d37f".into(), name: "Fixture Owner".into(),
            label: "Fixture phone".into(), authority_root: personal,
        };
        Self { _temp: temp, config, owner }
    }

    fn load(&self) -> Result<(Store, State)> {
        load_state(&self.config, &self.owner, PIN, || true)
    }
}

#[test]
fn bootstrapped_member_key_is_private_and_never_reissued() {
    let mut f = Fixture::new();
    let owner_file = f.config.root.join(OWNER_FILE);
    f.config.create = false;
    assert!(f.load().is_err());
    assert!(!owner_file.exists());

    f.config.create = true;
    let (store, state) = f.load().unwrap();
    let saved = fs::read(&owner_file).unwrap();
    let credential: MemberCredential = serde_json::from_slice(&saved).unwrap();
    assert_eq!(fs::metadata(&owner_file).unwrap().mode() & 0o777, 0o600);
    assert_eq!(credential.device.person_id, f.owner.person);
    assert_eq!(credential.device.label, f.owner.label);
    let actor = state.identities.authenticate(&credential.token, 0).unwrap();
    assert!(actor.can_manage);
    assert_eq!(actor.device_id, credential.device.device_id);
    drop(store);
    assert!(f.load().is_err());
    assert_eq!(fs::read(&owner_file).unwrap(), saved);

    // A client may import and remove the initial handoff file. Recovery uses
    // the sealed identity, and does not put its raw key back on the host.
    fs::remove_file(&owner_file).unwrap();
    f.config.create = false;
    let (_store, state) = f.load().unwrap();
    assert!(state.identities.authenticate(&credential.token, 0).is_some());
    assert!(!owner_file.exists());
}

#[test]
fn reopened_host_refuses_route_quota_writer_limit_or_enrollment_drift() {
    let mut f = Fixture::new();
    drop(f.load().unwrap());
    f.config.create = false;
    let route = f.config.routes[0].address;
    f.config.routes[0].address.set_port(route.port() + 1);
    assert!(f.load().is_err());
    f.config.routes[0].address = route;

    f.config.owner_quota.insert(PROVIDER.into(), 9);
    assert!(f.load().is_err());
    f.config.owner_quota.insert(PROVIDER.into(), 8);

    f.config.writer.sha256.replace_range(0..2, "11");
    assert!(f.load().is_err());
    f.config.writer.sha256.replace_range(0..2, "ab");

    f.config.limits.output += 1;
    assert!(f.load().is_err());
    f.config.limits.output -= 1;

    let enrollment = std::mem::replace(&mut f.config.owner_enrollment, Uuid::new_v4().to_string());
    assert!(f.load().is_err());
    f.config.owner_enrollment = enrollment;
    assert!(f.load().is_ok());
    assert!(load_state(&f.config, &f.owner, PIN, || false).is_err());
}

#[test]
fn activation_roots_must_not_adopt_personal_or_existing_paths() {
    let mut f = Fixture::new();
    let owner = fs::metadata(&f.config.root).unwrap().uid();
    let private = f._temp.path().join("private-sessions");
    fs::create_dir(&private).unwrap();
    assert!(f.config.check_roots(owner, [&*private]).is_ok());
    assert!(f.config.check_roots(owner, [f.config.root.as_path()]).is_err());
    assert!(f.config.check_roots(owner, [f.config.authority.join("sessions").as_path()]).is_err());
    assert!(f.config.check_roots(owner, [f._temp.path()]).is_err());
    let alias = f._temp.path().join("linked-root");
    symlink(&f.config.root, &alias).unwrap();
    let root = std::mem::replace(&mut f.config.root, alias);
    assert!(f.config.check_roots(owner, [&*private]).is_err());
    f.config.root = root;
    let stale = f.config.root.join(OWNER_FILE);
    fs::write(&stale, b"old bootstrap evidence").unwrap();
    assert!(f.config.check_roots(owner, [&*private]).is_err());
    assert_eq!(fs::read(stale).unwrap(), b"old bootstrap evidence");
}

#[test]
fn activation_config_must_be_private_and_unlinked() {
    let f = Fixture::new();
    let path = f._temp.path().join("activation.json");
    let mut doc = serde_json::to_value(&f.config).unwrap();
    doc["create"] = serde_json::Value::Bool(true);
    let file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path).unwrap();
    serde_json::to_writer(file, &doc).unwrap();
    assert!(Config::read(&path).unwrap().0.create);

    let alias = f._temp.path().join("alias.json");
    fs::hard_link(&path, &alias).unwrap();
    assert!(Config::read(&path).is_err());
    fs::remove_file(&alias).unwrap();
    symlink(&path, &alias).unwrap();
    assert!(Config::read(&alias).is_err());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(Config::read(&path).is_err());
}

#[test]
fn member_quota_file_must_be_private_and_matches_the_existing_activation() {
    let mut f = Fixture::new();
    let path = f._temp.path().join("activation.json");
    let sidecar = f._temp.path().join(format!("activation.json{MEMBER_QUOTA_SUFFIX}"));
    let uid = fs::metadata(&f.config.root).unwrap().uid();
    assert!(MemberQuotaConfig::read(&path, &f.config, uid).unwrap().is_none());

    let file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&sidecar).unwrap();
    serde_json::to_writer(file, &serde_json::json!({
        "version": 1, "owner_enrollment": ENROLLMENT, "caps": []
    })).unwrap();
    assert!(MemberQuotaConfig::read(&path, &f.config, uid).is_err());
    f.config.create = false;
    assert!(MemberQuotaConfig::read(&path, &f.config, uid).unwrap().is_some());
    assert!(MemberQuotaConfig::read(&path, &f.config, uid.wrapping_add(1)).is_err());

    fs::set_permissions(&sidecar, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(MemberQuotaConfig::read(&path, &f.config, uid).is_err());
    fs::remove_file(&sidecar).unwrap();
    symlink("absent.json", &sidecar).unwrap();
    assert!(MemberQuotaConfig::read(&path, &f.config, uid).is_err());
    fs::remove_file(&sidecar).unwrap();
    let file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&sidecar).unwrap();
    serde_json::to_writer(file, &serde_json::json!({
        "version": 1, "owner_enrollment": Uuid::new_v4().to_string(), "caps": []
    })).unwrap();
    assert!(MemberQuotaConfig::read(&path, &f.config, uid).is_err());
}

#[test]
fn local_member_caps_require_enrollment_and_preserve_debits_across_restarts() {
    const AT: i64 = 10;
    const CHAT: &str = "member-quota-fixture";
    let mut f = Fixture::new();
    let (mut store, mut state) = f.load().unwrap();
    let IdentityResponse::JoinChallenge { challenge } = state.identities.apply(None, AT, IdentityAction::BeginJoin {
        display_name: "Fixture guest".into(), label: "Fixture tablet".into(),
    }).unwrap() else { panic!("expected join challenge") };
    let cap = |person_id: &str, provider: &str, calls| MemberQuota { person_id: person_id.into(), provider: provider.into(), calls };
    let quotas = |caps| Some(MemberQuotaConfig { version: 1, owner_enrollment: ENROLLMENT.into(), caps });
    assert!(apply_member_quotas(&mut state, &f.config, &f.owner, quotas(vec![cap(&challenge.person_id, PROVIDER, 1)])).is_err());
    let guest = state.identities.complete_join(&challenge.device_id, AT).unwrap().device;
    for invalid in [
        vec![cap(&f.owner.person, PROVIDER, 1)],
        vec![cap(&guest.person_id, "unknown-provider", 1)],
        vec![cap(&guest.person_id, PROVIDER, 0)],
        vec![cap(&guest.person_id, PROVIDER, 1), cap(&guest.person_id, PROVIDER, 2)],
    ] {
        assert!(apply_member_quotas(&mut state, &f.config, &f.owner, quotas(invalid)).is_err());
    }
    let configured = || quotas(vec![cap(&guest.person_id, PROVIDER, 1)]);
    let route = f.config.routes[0].route.clone();
    let limits = f.config.limits;
    let context = FundingContext { audience_revision: 1, policy_revision: 1 };
    state.funding.configure_chat(CHAT, "workspace", route.clone(), context).unwrap();
    state.funding.record_wake(CHAT, &guest.person_id).unwrap();
    state.funding.action(&guest.person_id, &guest.device_id, FundingAction::GrantAllowance {
        chat_id: CHAT.into(), beneficiary_id: guest.person_id.clone(), route,
        budget: CallBudget { calls: 3, limits }, expires_at: AT + 60,
    }, AT).unwrap();
    let enqueue = |state: &mut State, operation: &str| state.funding.enqueue(&guest.person_id, &guest.device_id, FundingPrompt {
        chat_id: CHAT.into(), operation_id: operation.into(), draft_revision: 1, context,
        text: "synthetic restricted prompt".into(),
    }, FundingMode::Allowance, limits, AT);
    assert_eq!(enqueue(&mut state, "first"), Err(FundingError::Quota));
    store.commit(&state, AT, "fixture", "join").unwrap();
    drop(store);

    f.config.create = false;
    let (mut store, mut state) = f.load().unwrap();
    assert!(apply_member_quotas(&mut state, &f.config, &f.owner, configured()).unwrap());
    let first = enqueue(&mut state, "first").unwrap();
    store.commit(&state, AT, "fixture", "reserve").unwrap();
    drop(store);

    let (mut store, mut state) = f.load().unwrap();
    assert!(apply_member_quotas(&mut state, &f.config, &f.owner, None).unwrap());
    assert_eq!(state.funding.check_reserved(&first.call_id, AT), Err(FundingError::Quota));
    store.commit(&state, AT, "fixture", "disable-member-quota").unwrap();
    drop(store);

    let (_store, mut state) = f.load().unwrap();
    assert!(apply_member_quotas(&mut state, &f.config, &f.owner, configured()).unwrap());
    assert!(!apply_member_quotas(&mut state, &f.config, &f.owner, configured()).unwrap());
    assert_eq!(enqueue(&mut state, "second"), Err(FundingError::Quota));
}

#[test]
fn gateway_policy_requires_exact_local_routes_and_positive_quota() {
    let mut f = Fixture::new();
    assert!(f.config.gateways().is_ok());
    f.config.routes[0].identity.client_pkcs8 = model_identity().client_pkcs8;
    assert!(f.config.gateways().is_err());
    f.config.routes[0].identity = model_identity();
    f.config.routes[0].address = "192.0.2.1:3000".parse().unwrap();
    assert!(f.config.gateways().is_err());
    f.config.routes[0].address = "[::1]:3000".parse().unwrap();
    let other = Route {
        address: "[::1]:3001".parse().unwrap(), timeout_seconds: 5, route: f.config.routes[0].route.clone(),
        identity: model_identity(),
    };
    f.config.routes.push(other);
    assert!(f.config.gateways().is_err());
    f.config.routes.pop();
    f.config.owner_quota.insert(PROVIDER.into(), 0);
    assert!(f.config.gateways().is_err());
}
