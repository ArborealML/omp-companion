//! Opt-in configuration for a qualified host. No personal token or provider secret enters this store.
use std::{
    cell::RefCell,
    collections::BTreeMap,
    fs::{self, File, Metadata, OpenOptions},
    io::{self, Read},
    net::SocketAddr,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Component, Path, PathBuf},
    rc::{Rc, Weak},
    time::Duration,
};

use omp_core::collaboration::{
    Error,
    funding::{CallLimits, ModelRoute},
    identity::MemberCredential,
};
use ring::digest::{SHA256, digest};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use uuid::Uuid;

use crate::{devices::Devices, enrollment::CollaborationOwner};

use super::{Host, POLICY, Policy, Result, Shared, State, broker::{Gateway, GatewayPolicy}, now, store::Store, writer::Executable};

const MAX_CONFIG: u64 = 64 * 1024;
const MAX_ROUTES: usize = 32;
const OWNER_FILE: &str = "owner.json";
const MEMBER_QUOTA_SUFFIX: &str = ".member-quotas.json";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Config {
    #[serde(skip_serializing)]
    create: bool,
    root: PathBuf,
    authority: PathBuf,
    owner_enrollment: String,
    writer: Writer,
    limits: CallLimits,
    routes: Vec<Route>,
    owner_quota: BTreeMap<String, u32>,
}

/// Read only on compatible restart. This file is not part of the sealed base policy.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MemberQuotaConfig {
    version: u32,
    owner_enrollment: String,
    caps: Vec<MemberQuota>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MemberQuota {
    person_id: String,
    provider: String,
    calls: u32,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Writer {
    path: PathBuf,
    sha256: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Route {
    address: SocketAddr,
    identity: super::broker::GatewayIdentity,
    route: ModelRoute,
    timeout_seconds: u64,
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Seal {
    version: u64,
    owner_person: String,
    configuration: [u8; 32],
}

pub(super) struct Authority {
    registry: Weak<RefCell<Devices>>,
    owner_enrollment: String,
    owner_person: String,
    pin: String,
}

impl Authority {
    pub(super) fn current(&self) -> bool {
        self.registry.upgrade().is_some_and(|registry| registry.try_borrow().is_ok_and(|devices| {
            devices.authority().collaboration_current(&self.owner_enrollment, &self.pin, &self.owner_person)
        }))
    }
}

pub(in crate::collaboration) fn start(
    path: &Path, registry: &Rc<RefCell<Devices>>, pin: &str, private_sessions: &Path,
) -> Result<Shared> {
    let (config, source_owner) = Config::read(path)?;
    let (owner, personal_root) = {
        let devices = registry.try_borrow().map_err(unavailable)?;
        let review = config.create.then(|| devices.private_pairing_ids());
        let owner = match devices.authority().collaboration_owner(&config.owner_enrollment, pin, review).ok_or(Error::Unavailable)? {
            Ok(owner) => owner,
            Err(unreviewed) => {
                eprintln!(
                    "Shared chat needs local review of these private pairings: {}. Use `omp-hub devices`, then `omp-hub associate-device <enrollment-id> <legacy-id>` or `omp-hub revoke <legacy-id>` for each pairing.",
                    unreviewed.join(", "),
                );
                return Err(Error::Unavailable);
            }
        };
        (owner, devices.enrollment_root().to_owned())
    };
    let private_sessions = canonical_location(private_sessions)?;
    let personal_root = personal_root.canonicalize().map_err(unavailable)?;
    let extra_sessions = crate::lifecycle::additional_sessions(&private_sessions).map_err(unavailable)?;
    config.check_roots(source_owner, [&personal_root, &owner.authority_root, &private_sessions]
        .into_iter().map(PathBuf::as_path).chain(extra_sessions.as_deref()))?;
    let routes = config.gateways()?;
    let member_quotas = MemberQuotaConfig::read(path, &config, source_owner)?;
    let load_writer = || Executable::verify(&config.writer.path, &decode_sha256(&config.writer.sha256)?).map(Rc::new).map_err(unavailable);
    let authority = Authority {
        registry: Rc::downgrade(registry), owner_enrollment: config.owner_enrollment.clone(),
        owner_person: owner.person.clone(), pin: pin.to_owned(),
    };
    let load = || load_state(&config, &owner, pin, || authority.current());
    // Do not stage a newly configured binary on reopen until the entire
    // policy has matched the committed seal. On first activation validate
    // the binary before creating any authority or delivering a key.
    let reopened = if config.create { None } else { Some(load()?) };
    let writer = load_writer()?;
    // The lifetime registry lock excludes the previous listener and its
    // shared-token sockets. Commit the cutoff before activating the new host.
    {
        let devices = registry.try_borrow().map_err(unavailable)?;
        devices.authority().record_paired_only(devices.enrollment_root()).map_err(unavailable)?;
    }
    let (store, mut state) = match reopened {
        Some(stored) => stored,
        None => load()?,
    };
    let quota_changed = apply_member_quotas(&mut state, &config, &owner, member_quotas)?;
    let mut host = Host {
        store, state, authority: Some(authority), presence: Default::default(), partials: Default::default(),
        policy: Policy { root: config.root, writer, routes, limits: config.limits }, closed: false, epoch: 0,
    };
    if quota_changed {
        host.current()?;
        host.persist("local-operator", "member-quotas", now(), None)?;
    }
    host.recover()?;
    host.current()?;
    Ok(Rc::new(RefCell::new(host)))
}

fn unavailable<T>(_: T) -> Error { Error::Unavailable }

fn require(condition: bool) -> Result<()> {
    condition.then_some(()).ok_or(Error::Unavailable)
}

impl Config {
    fn read(path: &Path) -> Result<(Self, u32)> {
        read_private_config(path)
    }

    fn check_roots<'a>(&self, owner: u32, private: impl IntoIterator<Item = &'a Path>) -> Result<()> {
        for root in [&self.root, &self.authority] {
            require(root.is_absolute() && root.canonicalize().map_err(unavailable)? == *root)?;
            let stat = fs::symlink_metadata(root).map_err(unavailable)?;
            require(stat.is_dir() && stat.mode() & 0o077 == 0 && stat.uid() == owner)?;
        }
        disjoint(&self.root, &self.authority)?;
        for private in private {
            disjoint(&self.root, private)?;
            disjoint(&self.authority, private)?;
        }
        if self.create {
            // Fresh dedicated storage only. A previous credential, lease or
            // any other interrupted provisioning evidence is never adopted.
            for root in [&self.root, &self.authority] {
                require(fs::read_dir(root).map_err(unavailable)?.next().is_none())?;
            }
        }
        Ok(())
    }

    fn gateways(&self) -> Result<Vec<(ModelRoute, Gateway)>> {
        require(Uuid::parse_str(&self.owner_enrollment).is_ok() && self.writer.path.is_absolute())?;
        require(!self.routes.is_empty() && self.routes.len() <= MAX_ROUTES)?;
        require(self.owner_quota.values().all(|cap| *cap > 0)
            && self.owner_quota.keys().all(|provider| self.routes.iter().any(|entry| &entry.route.provider == provider)))?;
        let mut gateways = Vec::with_capacity(self.routes.len());
        for entry in &self.routes {
            require(self.owner_quota.contains_key(&entry.route.provider) && !gateways.iter().any(|(route, _)| route == &entry.route))?;
            let gateway = Gateway::new(GatewayPolicy {
                address: entry.address, route: entry.route.clone(), limits: self.limits,
                transport: entry.identity.transport().map_err(unavailable)?,
                timeout: Duration::from_secs(entry.timeout_seconds),
            }).map_err(|_| Error::Unavailable)?;
            gateways.push((entry.route.clone(), gateway));
        }
        Ok(gateways)
    }

    fn seal(&self, owner: &CollaborationOwner) -> Result<Seal> {
        let bytes = serde_json::to_vec(self).map_err(unavailable)?;
        let configuration = digest(&SHA256, &bytes).as_ref().try_into().expect("SHA-256 digest length");
        Ok(Seal { version: POLICY, owner_person: owner.person.clone(), configuration })
    }
}

impl MemberQuotaConfig {
    fn read(activation: &Path, config: &Config, owner: u32) -> Result<Option<Self>> {
        let mut path = activation.as_os_str().to_owned();
        path.push(MEMBER_QUOTA_SUFFIX);
        let path = PathBuf::from(path);
        match fs::symlink_metadata(&path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(unavailable(error)),
            Ok(_) => (),
        }
        require(!config.create)?;
        disjoint(&config.root, &path)?;
        disjoint(&config.authority, &path)?;
        let (quota, uid): (Self, u32) = read_private_config(&path)?;
        require(owner == uid && quota.version == 1 && quota.owner_enrollment == config.owner_enrollment)?;
        Ok(Some(quota))
    }
}

fn apply_member_quotas(state: &mut State, config: &Config, owner: &CollaborationOwner, member_quotas: Option<MemberQuotaConfig>) -> Result<bool> {
    let mut caps = BTreeMap::<String, BTreeMap<String, u32>>::new();
    if let Some(member_quotas) = member_quotas {
        for MemberQuota { person_id, provider, calls } in member_quotas.caps {
            require(person_id != owner.person && state.identities.display_name(&person_id).is_some()
                && calls != 0 && config.owner_quota.contains_key(&provider))?;
            require(caps.entry(person_id).or_default().insert(provider, calls).is_none())?;
        }
    }
    Ok(state.funding.configure_member_quotas(&owner.person, caps))
}

fn read_private_config<T: DeserializeOwned>(path: &Path) -> Result<(T, u32)> {
    require(path.is_absolute() && path.canonicalize().map_err(unavailable)? == path)?;
    let metadata = fs::symlink_metadata(path).map_err(unavailable)?;
    require(config_file(&metadata))?;
    let file = File::open(path).map_err(unavailable)?;
    require(same_config(&metadata, &file.metadata().map_err(unavailable)?))?;
    let mut bytes = Vec::new();
    (&file).take(MAX_CONFIG + 1).read_to_end(&mut bytes).map_err(unavailable)?;
    require(bytes.len() as u64 <= MAX_CONFIG && same_config(&metadata, &file.metadata().map_err(unavailable)?)
        && same_config(&metadata, &fs::symlink_metadata(path).map_err(unavailable)?))?;
    Ok((serde_json::from_slice(&bytes).map_err(unavailable)?, metadata.uid()))
}

fn config_file(meta: &Metadata) -> bool {
    meta.is_file() && meta.nlink() == 1 && meta.mode() & 0o077 == 0 && meta.len() <= MAX_CONFIG
}

fn same_config(before: &Metadata, after: &Metadata) -> bool {
    config_file(after) && (before.dev(), before.ino(), before.uid(), before.len(), before.ctime(), before.ctime_nsec())
        == (after.dev(), after.ino(), after.uid(), after.len(), after.ctime(), after.ctime_nsec())
}

fn decode_sha256(text: &str) -> Result<[u8; 32]> {
    fn digit(byte: u8) -> Result<u8> {
        match byte {
            b'0'..=b'9' => Ok(byte - b'0'),
            b'a'..=b'f' => Ok(byte - b'a' + 10),
            _ => Err(Error::Unavailable),
        }
    }
    require(text.len() == 64)?;
    let mut digest = [0; 32];
    for (out, bytes) in digest.iter_mut().zip(text.as_bytes().chunks_exact(2)) {
        *out = (digit(bytes[0])? << 4) | digit(bytes[1])?;
    }
    Ok(digest)
}

fn canonical_location(path: &Path) -> Result<PathBuf> {
    let absolute = std::path::absolute(path).map_err(unavailable)?;
    require(!absolute.components().any(|part| part == Component::ParentDir))?;
    // The primary private sessions directory may not have been created yet.
    // Resolve its existing parent rather than creating or assuming its path.
    for ancestor in absolute.ancestors() {
        match ancestor.canonicalize() {
            Ok(prefix) => return Ok(prefix.join(absolute.strip_prefix(ancestor).map_err(unavailable)?)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(unavailable(error)),
        }
    }
    Err(Error::Unavailable)
}

fn disjoint(first: &Path, second: &Path) -> Result<()> {
    require(!first.starts_with(second) && !second.starts_with(first))?;
    // Canonical paths resolve symbolic links but not bind mounts. Reject an
    // alias of either root in the other path's ancestry as well.
    fn includes(path: &Path, root: &Path) -> Result<bool> {
        let root = fs::metadata(root);
        let root = match root {
            Ok(root) => (root.dev(), root.ino()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(unavailable(error)),
        };
        for path in path.ancestors() {
            match fs::metadata(path) {
                Ok(meta) if (meta.dev(), meta.ino()) == root => return Ok(true),
                Ok(_) => (),
                Err(error) if error.kind() == io::ErrorKind::NotFound => (),
                Err(error) => return Err(unavailable(error)),
            }
        }
        Ok(false)
    }
    require(!includes(first, second)? && !includes(second, first)?)
}

fn write_owner(root: &Path, credential: &MemberCredential) -> Result<()> {
    let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600)
        .open(root.join(OWNER_FILE)).map_err(unavailable)?;
    file.set_permissions(fs::Permissions::from_mode(0o600)).map_err(unavailable)?;
    serde_json::to_writer(&mut file, credential).map_err(unavailable)?;
    file.sync_all().map_err(unavailable)?;
    File::open(root).and_then(|directory| directory.sync_all()).map_err(unavailable)
}

fn load_state(config: &Config, owner: &CollaborationOwner, pin: &str, current: impl Fn() -> bool) -> Result<(Store, State)> {
    let seal = config.seal(owner)?;
    require(current())?;
    if config.create {
        let mut store = Store::create(&config.root, &config.authority, pin).map_err(unavailable)?;
        let mut state = State { activation: Some(seal), ..State::default() };
        let credential = state.identities.bootstrap_owner(&owner.person, &config.owner_enrollment, &owner.name, &owner.label)
            .map_err(|_| Error::Unavailable)?;
        for (provider, cap) in &config.owner_quota {
            state.funding.set_quota(&owner.person, provider, *cap);
        }
        require(current() && store.current())?;
        // Store the key before making it usable. A crash before commit leaves
        // no active member key, and only a committed seal permits reopening.
        write_owner(&config.root, &credential)?;
        require(current())?;
        store.commit(&state, now(), &credential.device.device_id, "activate").map_err(unavailable)?;
        Ok((store, state))
    } else {
        let store = Store::open(&config.root, &config.authority, pin).map_err(unavailable)?;
        let state: State = store.read().map_err(unavailable)?;
        require(state.activation.as_ref() == Some(&seal) && current())?;
        Ok((store, state))
    }
}

#[cfg(test)]
mod tests;
