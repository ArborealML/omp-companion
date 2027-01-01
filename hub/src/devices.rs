//! The registry stores token digests, not bearer credentials. The local admin
//! endpoint is a private Unix socket or a user-only Windows pipe, never proxied.
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    env,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    rc::Rc,
    sync::{Arc, atomic::{AtomicBool, Ordering}},
    time::Duration,
};

use ring::{
    digest,
    rand::{SecureRandom, SystemRandom},
};
use omp_core::enrollment::{Attempt, Identity, PRIVATE_TOKEN_PREFIX as TOKEN_PREFIX, PrivateDevice, Response};
use serde::{Deserialize, Serialize, Serializer};
use subtle::ConstantTimeEq;
use tokio::{sync::watch, time::timeout};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, OpenOptionsExt, PermissionsExt};
#[cfg(unix)]
use tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::{UnixListener, UnixStream}};
#[cfg(windows)]
use {omp_core::windows_host, tokio::net::windows::named_pipe::NamedPipeServer};
use uuid::Uuid;

use crate::enrollment::{self, Authority};

const TOKEN_LEN: usize = TOKEN_PREFIX.len() + 64;
const MAX_DEVICES: usize = 256;
const MAX_REQUEST: usize = 1024;
const MAX_REPLY: usize = 128 * 1024;
#[cfg(unix)]
const SOCKET: &str = "admin.sock";
const REGISTRY: &str = "devices.json";
const PRIVATE_REGISTRY: &str = "private-links.json";
const PRIVATE_DENIALS: &str = "private-link-denials.json";

#[derive(Clone, Deserialize, Serialize)]
struct Record {
    id: String,
    label: String,
    digest: [u8; 32],
    #[serde(default)]
    terminal: bool,
}

struct Device {
    record: Record,
    family: Option<PrivateFamily>,
    revoked: watch::Sender<()>,
    fenced: Arc<AtomicBool>,
}

impl From<Record> for Device {
    fn from(record: Record) -> Self {
        Self {
            record,
            family: None,
            revoked: watch::Sender::new(()),
            fenced: Arc::new(AtomicBool::new(false)),
        }
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PrivateFamily {
    pub person: String,
    pub name: String,
    pub linked: bool,
}

impl PrivateFamily {
    pub(super) fn same_person(&self, other: &Self) -> bool {
        self.linked == other.linked && self.person == other.person
    }

    pub(super) fn identity(&self, id: &str) -> Identity {
        Identity { enrollment: id.into(), person: self.person.clone(), name: self.name.clone(), temporary: false }
    }
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct PrivateRegistry {
    phones: Vec<Phone<Record, PrivateFamily>>,
    // Independent roots are recorded when their first phone is added.
    roots: BTreeSet<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Phone<R, F> {
    record: R,
    family: F,
}

type ShellGrantMap = HashMap<String, ShellGrant>;
pub(super) type ShellAccess = watch::Receiver<ShellGrantMap>;

#[derive(Clone)]
pub(super) struct ShellGrant(Arc<()>);

impl ShellGrant {
    fn new() -> Self {
        Self(Arc::new(()))
    }

    pub(super) fn is_current(&self, grants: &ShellAccess, device: &str) -> bool {
        // A watch receiver may miss the denial between two grants. Compare
        // their identities instead of accepting renewed membership.
        grants.has_changed().is_ok()
            && grants
                .borrow()
                .get(device)
                .is_some_and(|grant| Arc::ptr_eq(&self.0, &grant.0))
    }
}

pub(super) struct Devices {
    root: PathBuf,
    #[cfg(unix)]
    directory: File,
    devices: BTreeMap<String, Device>,
    private_roots: BTreeSet<String>,
    private_denials: BTreeSet<String>,
    phone_admission: bool,
    private_linking: bool,
    paired: watch::Sender<Arc<HashSet<String>>>,
    terminal: watch::Sender<ShellGrantMap>,
    enrollment: Authority,
    enrollment_gate: Rc<tokio::sync::Mutex<()>>,
}

pub(super) struct RevocationFence {
    id: String,
    fenced: Arc<AtomicBool>,
    revoked: watch::Sender<()>,
    paired: watch::Sender<Arc<HashSet<String>>>,
    terminal: watch::Sender<ShellGrantMap>,
}

impl RevocationFence {
    pub(super) fn signal(&self) -> watch::Sender<()> { self.revoked.clone() }

    pub(super) fn close(self) {
        self.fenced.store(true, Ordering::Release);
        self.revoked.send_replace(());
        self.paired.send_if_modified(|ids| {
            if !ids.contains(&self.id) { return false; }
            Arc::make_mut(ids).remove(&self.id)
        });
        self.terminal.send_if_modified(|grants| grants.remove(&self.id).is_some());
    }
}

#[derive(Deserialize, Serialize)]
pub(super) enum Command {
    Port,
    Identity,
    Pair(String),
    List,
    Revoke(String),
    Terminal { id: String, enabled: bool },
    LinkOwner(String),
    LinkAttempts,
    ApproveLink { attempt: String, phrase: String },
    AssociateDevice { enrollment: String, device: String },
}

#[derive(Deserialize, Serialize)]
enum Reply {
    Port(u16),
    Identity { port: u16, pin: String },
    Paired { id: String, token: String },
    Devices(Vec<Listing>),
    Revoked,
    Terminal { enabled: bool },
    LinkCode { code: String },
    LinkAttempts(Vec<Attempt>),
    LinkApproved,
    Associated,
    Error(String),
}

#[derive(Deserialize, Serialize)]
struct Listing {
    id: String,
    label: String,
    #[serde(default)]
    terminal: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    linked: Option<bool>,
}

pub(super) struct Control {
    #[cfg(unix)]
    listener: UnixListener,
    #[cfg(windows)]
    listener: NamedPipeServer,
    port: u16,
    // Held for the lifetime of this listener; only its owner can remove a stale socket.
    _lock: File,
    registry: Rc<RefCell<Devices>>,
}

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, reason)
}

fn device_id(id: &str) -> io::Result<String> {
    Uuid::parse_str(id)
        .map(|id| id.to_string())
        .map_err(|_| invalid("Enter the device ID shown by `omp-hub devices`."))
}

fn no_device() -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, "No device has that ID.")
}

fn device_dir() -> io::Result<PathBuf> {
    env::var_os("OMP_HUB_DEVICE_DIR")
        .map(PathBuf::from)
        .or_else(|| crate::agent_dir(env::home_dir().as_deref()).map(|dir| dir.join("companion-devices")))
        .ok_or_else(|| invalid("Set OMP_HUB_DEVICE_DIR to a private directory."))
}

#[cfg(windows)]
use windows_host::private_directory as private_dir;
#[cfg(unix)]
fn private_dir(root: &Path) -> io::Result<()> {
    let metadata = fs::symlink_metadata(root)?;
    if !metadata.is_dir() || metadata.permissions().mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "The device directory must be a private directory (mode 0700).",
        ));
    }
    Ok(())
}

fn valid_label(label: &str) -> bool {
    !label.is_empty() && label.len() <= 120 && !label.chars().any(char::is_control)
}

fn canonical_id(id: &str) -> bool { Uuid::parse_str(id).is_ok_and(|uuid| uuid.to_string() == id) }

fn invalid_registry() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "Invalid device registry.")
}

fn read_private<T: serde::de::DeserializeOwned + Default>(root: &Path, name: &str) -> io::Result<T> {
    let path = root.join(name);
    #[cfg(unix)]
    let file = fs::symlink_metadata(&path).and_then(|metadata| {
        if !metadata.is_file() || metadata.permissions().mode() & 0o077 != 0 {
            return Err(invalid_registry());
        }
        File::open(&path)
    });
    #[cfg(windows)]
    let file = windows_host::private_file(&path);
    match file {
        Ok(file) => serde_json::from_reader(file).map_err(|_| invalid_registry()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(T::default()),
        Err(error) => Err(error),
    }
}

pub(super) fn is_device_token(token: &[u8]) -> bool {
    token.len() == TOKEN_LEN && token.starts_with(TOKEN_PREFIX.as_bytes())
}

pub(super) fn token_digest(token: &[u8]) -> [u8; 32] {
    digest::digest(&digest::SHA256, token)
        .as_ref()
        .try_into()
        .expect("SHA-256 length")
}

pub(super) fn new_token() -> io::Result<String> {
    use std::fmt::Write as _;
    let mut random = [0u8; 32];
    SystemRandom::new()
        .fill(&mut random)
        .map_err(|_| io::Error::other("Cannot generate a device token."))?;
    let mut token = String::with_capacity(TOKEN_LEN);
    token.push_str(TOKEN_PREFIX);
    for byte in random {
        write!(&mut token, "{byte:02x}").expect("write to String");
    }
    Ok(token)
}

impl Devices {
    pub(super) fn has_enrollment_state(&self) -> io::Result<bool> {
        Ok(self.enrollment.has_state() || !self.private_roots.is_empty() || !self.private_denials.is_empty()
            || self.devices.values().any(|device| device.family.is_some()))
    }

    pub(super) fn set_enrollment_pin(&mut self, pin: &str) -> io::Result<()> {
        self.enrollment.set_pin(pin)
    }

    pub(super) fn authority(&self) -> &Authority { &self.enrollment }

    pub(super) fn authority_mut(&mut self) -> &mut Authority { &mut self.enrollment }

    pub(super) fn enrollment_root(&self) -> &Path { &self.root }

    pub(super) fn enrollment_gate(&self) -> Rc<tokio::sync::Mutex<()>> {
        self.enrollment_gate.clone()
    }

    pub(super) fn can_associate(&self, id: &str) -> bool {
        !self.private_roots.contains(id) && !self.private_denials.contains(id)
            && self.devices.get(id).is_some_and(|device| device.family.is_none())
    }

    pub(super) fn configure_private_links(&mut self, solo: bool, opt_in: bool) {
        self.phone_admission = solo;
        self.private_linking = solo && opt_in;
        self.publish_ids();
        self.terminal.send_replace(self.devices.iter().filter(|(id, device)| {
            device.record.terminal && self.available(id, device)
        }).map(|(id, _)| (id.clone(), ShellGrant::new())).collect());
    }

    pub(super) fn private_linking(&self) -> bool { self.private_linking }

    pub(super) fn qr_identity(&self, id: &str) -> Option<Identity> {
        let device = self.devices.get(id)?;
        self.available(id, device).then_some(())?;
        Some(device.family.as_ref()?.identity(id))
    }

    pub(super) fn family(&self, id: &str) -> Option<PrivateFamily> {
        let device = self.devices.get(id)?;
        self.available(id, device).then_some(())?;
        if let Some(family) = &device.family { return Some(family.clone()); }
        match self.enrollment.associated_person(id) {
            Some((person, name)) => Some(PrivateFamily { person: person.clone(), name: name.clone(), linked: true }),
            None if self.enrollment.private(id).is_none() =>
                Some(PrivateFamily { person: id.into(), name: device.record.label.clone(), linked: false }),
            None => None,
        }
    }

    pub(super) fn family_is(&self, id: &str, family: &PrivateFamily) -> bool {
        self.devices.get(id).is_some_and(|device| self.family_matches(id, device, family))
    }

    fn family_matches(&self, id: &str, device: &Device, family: &PrivateFamily) -> bool {
        self.available(id, device) && match &device.family {
            Some(member) => member.same_person(family),
            None => match self.enrollment.associated_person(id) {
                Some((person, _)) => family.linked && person == &family.person,
                None => self.enrollment.private(id).is_none() && !family.linked && id == family.person.as_str(),
            },
        }
    }

    pub(super) fn family_devices(&self, family: &PrivateFamily) -> Vec<PrivateDevice> {
        self.devices.iter().filter_map(|(id, device)| {
            if !self.family_matches(id, device, family) { return None; }
            Some(PrivateDevice { id: id.clone(), label: device.record.label.clone(), shell: device.record.terminal })
        }).collect()
    }

    pub(super) fn shell_grant(&self, id: &str) -> Option<ShellGrant> {
        self.terminal.borrow().get(id).cloned()
    }

    fn available(&self, id: &str, device: &Device) -> bool {
        !self.enrollment.blocked() && !device.fenced.load(Ordering::Acquire) && self.enrollment.private(id) != Some(true)
            && !self.private_denials.contains(id) && (device.family.is_none() || self.phone_admission)
    }

    fn legacy_records(&self) -> impl Iterator<Item = &Record> {
        self.devices.values().filter(|device| device.family.is_none()).map(|device| &device.record)
    }

    #[cfg(target_os = "linux")]
    pub(super) fn private_pairing_ids(&self) -> impl Iterator<Item = &str> {
        self.devices.keys().filter(|id| !self.private_denials.contains(*id)).map(String::as_str)
    }

    pub(super) fn revocation_fence(&self, id: &str) -> Option<RevocationFence> {
        let device = self.devices.get(id)?;
        Some(RevocationFence { id: id.into(), fenced: device.fenced.clone(),
            revoked: device.revoked.clone(), paired: self.paired.clone(), terminal: self.terminal.clone() })
    }

    pub(super) fn fence_protected(&self) {
        let qr_devices = self.devices.iter().filter(|(_, device)| device.family.is_some()).map(|(id, _)| id.as_str());
        for id in self.enrollment.protected_ids().chain(qr_devices) {
            if let Some(fence) = self.revocation_fence(id) { fence.close(); }
        }
    }

    pub(super) fn publish_associations(&mut self) {
        // Association makes old ordinary sockets obsolete. Rotate the signal
        // before a newly verified private connection can subscribe.
        let mut changed = false;
        for (id, device) in &mut self.devices {
            if device.fenced.load(Ordering::Acquire) && self.enrollment.private(id) == Some(false)
                && !self.private_denials.contains(id) {
                device.revoked = watch::Sender::new(());
                device.fenced.store(false, Ordering::Release);
                if device.record.terminal {
                    self.terminal.send_modify(|grants| { grants.insert(id.clone(), ShellGrant::new()); });
                }
                changed = true;
            }
        }
        if changed { self.publish_ids(); }
    }

    pub(super) async fn finish_legacy_removal(registry: &RefCell<Self>, id: &str) -> io::Result<()> {
        #[cfg(unix)]
        let directory = registry.borrow().directory.try_clone()?;
        let (root, keep) = {
            let devices = registry.borrow();
            let keep = devices.devices.contains_key(id).then(|| devices.legacy_records()
                .filter(|record| record.id != id).cloned().collect::<Vec<_>>());
            (devices.root.clone(), keep)
        };
        tokio::task::spawn_blocking(move || -> io::Result<()> {
            if let Some(records) = keep { Self::persist(&root, &records)?; }
            #[cfg(unix)]
            return directory.sync_all();
            // The Windows persist call includes a write-through move.
            #[cfg(windows)]
            Ok(())
        }).await.map_err(|_| enrollment::unavailable())??;
        registry.borrow_mut().remove_legacy(id);
        Ok(())
    }

    pub(super) fn sync_registry(&self) -> io::Result<()> {
        #[cfg(unix)]
        return self.directory.sync_all();
        // Windows publishes registry changes using a write-through move.
        #[cfg(windows)]
        Ok(())
    }

    pub(super) fn paired_ids(&self) -> watch::Receiver<Arc<HashSet<String>>> {
        self.paired.subscribe()
    }

    pub(super) fn terminal_grants(&self) -> ShellAccess {
        self.terminal.subscribe()
    }

    fn publish_ids(&self) {
        self.paired.send_replace(Arc::new(self.devices.iter().filter_map(|(id, device)| {
            self.available(id, device).then(|| id.clone())
        }).collect()));
    }

    fn publish_terminal(&self, id: String, enabled: bool) {
        self.terminal.send_modify(|grants| {
            if enabled {
                grants.insert(id, ShellGrant::new());
            } else {
                grants.remove(&id);
            }
        });
    }

    pub(super) fn assignments_path(&self) -> PathBuf {
        self.root.join("assignments.sqlite3")
    }

    fn open(root: PathBuf) -> io::Result<Self> {
        let enrollment = Authority::open(&root);
        Self::open_with_authority(root, enrollment)
    }

    fn open_with_authority(root: PathBuf, enrollment: Authority) -> io::Result<Self> {
        #[cfg(unix)]
        let directory = File::open(&root)?;
        let mut devices = BTreeMap::<String, Device>::new();
        #[cfg(unix)]
        let registry = File::open(root.join(REGISTRY));
        #[cfg(windows)]
        let registry = windows_host::private_file(&root.join(REGISTRY));
        match registry {
            Ok(file) => {
                let records: Vec<Record> = serde_json::from_reader(file.take(2 * MAX_REPLY as u64))
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidData, "Invalid device registry.")
                    })?;
                for record in records {
                    if devices.len() == MAX_DEVICES
                        || Uuid::parse_str(&record.id).is_err()
                        || !valid_label(&record.label)
                        || devices.insert(record.id.clone(), record.into()).is_some()
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Invalid device registry.",
                        ));
                    }
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(error),
        }
        let PrivateRegistry { phones, roots } = read_private(&root, PRIVATE_REGISTRY)?;
        let private_denials: BTreeSet<String> = read_private(&root, PRIVATE_DENIALS)?;
        if roots.iter().chain(&private_denials).any(|id| !canonical_id(id)) { return Err(invalid_registry()); }
        devices.retain(|id, _| !private_denials.contains(id));
        for Phone { record, family } in phones {
            if private_denials.contains(&record.id) { continue; }
            if devices.len() >= MAX_DEVICES || !canonical_id(&record.id) || !canonical_id(&family.person) || !valid_label(&record.label)
                || !valid_label(&family.name) || roots.contains(&record.id)
                || (!family.linked && !roots.contains(&family.person)) || enrollment.private(&record.id).is_some() {
                return Err(invalid_registry());
            }
            let id = record.id.clone();
            let mut device = Device::from(record);
            device.family = Some(family);
            if devices.insert(id, device).is_some() { return Err(invalid_registry()); }
        }
        let allowed = |device: &Device| device.family.is_none() && !enrollment.blocked()
            && enrollment.private(&device.record.id) != Some(true);
        let paired = watch::Sender::new(Arc::new(devices.values().filter(|device| allowed(device))
            .map(|device| device.record.id.clone()).collect()));
        let terminal = watch::Sender::new(devices.values()
            .filter(|device| device.record.terminal && allowed(device))
            .map(|device| (device.record.id.clone(), ShellGrant::new()))
            .collect());
        Ok(Self {
            root,
            #[cfg(unix)]
            directory,
            paired,
            terminal,
            devices,
            private_roots: roots,
            private_denials,
            phone_admission: false,
            private_linking: false,
            enrollment,
            enrollment_gate: Rc::new(tokio::sync::Mutex::new(())),
        })
    }

    pub(super) fn authenticate(&self, token: &[u8]) -> Option<(watch::Receiver<()>, String, String)> {
        self.authenticate_on(token, false)
    }

    pub(super) fn authenticate_verified(&self, token: &[u8]) -> Option<(watch::Receiver<()>, String, String)> {
        self.authenticate_on(token, true)
    }

    fn authenticate_on(&self, token: &[u8], verified: bool) -> Option<(watch::Receiver<()>, String, String)> {
        if !is_device_token(token) || self.enrollment.blocked() { return None; }
        let digest = token_digest(token);
        let device = self.devices.values().find(|device| bool::from(device.record.digest.ct_eq(&digest)))?;
        // Subscribe before checking the fence so a concurrent cutover cannot
        // leave a receiver that missed its only revocation signal.
        let revoked = device.revoked.subscribe();
        (self.available(&device.record.id, device)
            && (verified || (device.family.is_none() && self.enrollment.private(&device.record.id).is_none()))).then(|| {
            (revoked, device.record.id.clone(), device.record.label.clone())
        })
    }

    fn persist<'a>(root: &Path, records: impl IntoIterator<Item = &'a Record>) -> io::Result<()> {
        Self::persist_file(root, REGISTRY, |file| {
            serde_json::Serializer::new(file).collect_seq(records).map_err(io::Error::other)
        })
    }

    fn persist_families<'a>(&'a self, add: Option<Phone<&'a Record, &'a PrivateFamily>>, remove: Option<&str>) -> io::Result<()> {
        #[derive(Serialize)]
        struct Image<'a> {
            phones: Vec<Phone<&'a Record, &'a PrivateFamily>>,
            roots: &'a BTreeSet<String>,
        }
        let phones = self.devices.values().filter_map(|device| {
            if remove == Some(device.record.id.as_str()) { return None; }
            Some(Phone { record: &device.record, family: device.family.as_ref()? })
        }).chain(add).collect();
        Self::persist_file(&self.root, PRIVATE_REGISTRY, |file| {
            serde_json::to_writer(file, &Image { phones, roots: &self.private_roots }).map_err(io::Error::other)
        })
    }

    // Phone digests stay out of the legacy file. A hub that predates verified
    // phone linking cannot accidentally accept one on its ordinary listener.
    pub(super) fn add_private_phone(&mut self, issuer: &str, family: &PrivateFamily,
        label: &str, digest: [u8; 32], shell: bool,
    ) -> io::Result<(Identity, io::Result<()>)> {
        if self.devices.len() >= MAX_DEVICES { return Err(io::Error::other("Revoke a device before pairing another.")); }
        let id = Uuid::new_v4().to_string();
        let record = Record { id: id.clone(), label: label.into(), digest, terminal: shell };
        let new_root = !family.linked && family.person == issuer && self.private_roots.insert(issuer.into());
        if let Err(error) = self.persist_families(Some(Phone { record: &record, family }), None) {
            if new_root { self.private_roots.remove(issuer); }
            return Err(error);
        }
        let mut device = Device::from(record);
        device.family = Some(family.clone());
        self.devices.insert(id.clone(), device);
        self.publish_ids();
        if shell { self.publish_terminal(id.clone(), true); }
        Ok((family.identity(&id), self.sync_registry()))
    }

    // Rename is the commit point. Changes are published only after it succeeds.
    #[cfg(windows)]
    fn persist_file(root: &Path, name: &str, write: impl FnOnce(&mut File) -> io::Result<()>) -> io::Result<()> {
        windows_host::publish_private_file(root, name, true, write)
    }

    #[cfg(unix)]
    fn persist_file(root: &Path, name: &str, write: impl FnOnce(&mut File) -> io::Result<()>) -> io::Result<()> {
        let temporary = root.join(format!(".{}.tmp", Uuid::new_v4()));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)?;
        let result = (|| {
            write(&mut file)?;
            file.sync_all()?;
            fs::rename(&temporary, root.join(name))
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        result
    }

    fn pair(&mut self, label: String) -> io::Result<Reply> {
        let label = label.trim();
        if !valid_label(label) {
            return Err(invalid(
                "Use a device name of 1 to 120 bytes with no control characters.",
            ));
        }
        if self.devices.len() == MAX_DEVICES {
            return Err(io::Error::other("Revoke a device before pairing another."));
        }
        let token = new_token()?;
        let digest = token_digest(token.as_bytes());
        let id = Uuid::new_v4().to_string();
        let device = Record {
            id: id.clone(),
            label: label.into(),
            digest,
            terminal: false,
        };
        Self::persist(
            &self.root,
            self.legacy_records().chain([&device]),
        )?;
        self.devices.insert(id.clone(), device.into());
        self.publish_ids();
        self.sync_registry()?;
        Ok(Reply::Paired { id, token })
    }

    fn list(&self) -> Reply {
        Reply::Devices(
            self.devices
                .values()
                .map(|device| Listing {
                    id: device.record.id.clone(),
                    label: device.record.label.clone(),
                    terminal: device.record.terminal,
                    linked: None,
                })
                .collect(),
        )
    }

    fn set_terminal(&mut self, id: &str, enabled: bool) -> io::Result<Reply> {
        let id = device_id(id)?;
        if self.enrollment.blocked() || self.enrollment.private(&id) == Some(true) || self.private_denials.contains(&id) {
            return Err(enrollment::unavailable());
        }
        let device = self.devices.get_mut(&id).ok_or_else(no_device)?;
        let previous = device.record.terminal;
        let phone = device.family.is_some();
        if previous != enabled {
            device.record.terminal = enabled;
            let persisted = if phone { self.persist_families(None, None) }
                else { Self::persist(&self.root, self.legacy_records()) };
            if let Err(error) = persisted {
                self.devices
                    .get_mut(&id)
                    .expect("device was present")
                    .record
                    .terminal = previous;
                return Err(error);
            }
            self.publish_terminal(id, enabled && (!phone || self.phone_admission));
        }
        self.sync_registry()?;
        Ok(Reply::Terminal { enabled })
    }

    pub(super) fn revoke(&mut self, id: &str) -> io::Result<(watch::Sender<()>, io::Result<()>)> {
        let id = device_id(id)?;
        let phone = self.devices.get(&id).ok_or_else(no_device)?.family.is_some();
        if (phone || self.private_roots.contains(&id)) && self.private_denials.insert(id.clone()) {
            // Keep the denial outside both credential images. Replacing one
            // of those files with an older copy must not restore admission.
            if let Err(error) = Self::persist_file(&self.root, PRIVATE_DENIALS, |file| {
                serde_json::to_writer(file, &self.private_denials).map_err(io::Error::other)
            }) {
                self.private_denials.remove(&id);
                return Err(error);
            }
            self.revocation_fence(&id).expect("device was present").close();
            self.sync_registry()?;
        }
        if phone {
            self.persist_families(None, Some(&id))?;
        } else {
            Self::persist(&self.root, self.legacy_records().filter(|record| record.id != id))?;
        }
        let revoked = self.remove_legacy(&id).expect("device was present");
        Ok((revoked, self.sync_registry()))
    }

    fn remove_legacy(&mut self, id: &str) -> Option<watch::Sender<()>> {
        let device = self.devices.remove(id)?;
        if device.record.terminal {
            self.publish_terminal(device.record.id, false);
        }
        self.publish_ids();
        device.revoked.send_replace(());
        Some(device.revoked)
    }
}

fn lock_registry(root: &Path) -> io::Result<File> {
    let mut directory = fs::DirBuilder::new();
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    {
        directory.mode(0o700);
        options.mode(0o600);
    }
    directory.recursive(true).create(root)?;
    private_dir(root)?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(windows_host::NO_REPARSE);
    }
    let lock = options.read(true).write(true).create(true).truncate(false).open(root.join("hub.lock"))?;
    #[cfg(windows)]
    {
        windows_host::private(&lock)?;
        if windows_host::info(&lock)?.links != 1 { return Err(invalid("Invalid registry lock.")); }
    }
    match lock.try_lock() {
        Ok(()) => {
            #[cfg(windows)]
            windows_host::require_lock_contention(&root.join("hub.lock"))?;
            Ok(lock)
        }
        Err(std::fs::TryLockError::WouldBlock) => Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            "The device registry is in use. Try the command again.",
        )),
        Err(std::fs::TryLockError::Error(error)) => Err(error),
    }
}

impl Control {
    pub(super) fn open(port: u16) -> io::Result<Self> {
        let root = device_dir()?;
        let lock = lock_registry(&root)?;
        #[cfg(unix)]
        let socket = root.join(SOCKET);
        #[cfg(unix)]
        match fs::symlink_metadata(&socket) {
            Ok(metadata) if metadata.file_type().is_socket() => fs::remove_file(&socket)?,
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "The device control socket path is occupied.",
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(error),
        }
        #[cfg(windows)]
        let listener = windows_host::listen(&root, true)?;
        let registry = Rc::new(RefCell::new(Devices::open(root)?));
        #[cfg(unix)]
        let listener = UnixListener::bind(socket)?;
        Ok(Self {
            listener,
            port,
            _lock: lock,
            registry,
        })
    }

    pub(super) fn registry(&self) -> Rc<RefCell<Devices>> {
        self.registry.clone()
    }

    pub(super) async fn run(mut self) -> io::Result<()> {
        let registry = self.registry.clone();
        tokio::select! {
            result = async {
                loop {
                    match self.accept().await {
                        Ok(socket) => { tokio::task::spawn_local(handle(socket, self.registry.clone(), self.port)); }
                        Err(error) => break Err(error),
                    }
                }
            } => result,
            () = enrollment::maintain(registry) => Ok(()),
        }
    }

    #[cfg(unix)]
    async fn accept(&mut self) -> io::Result<UnixStream> {
        self.listener.accept().await.map(|(socket, _)| socket)
    }

    #[cfg(windows)]
    async fn accept(&mut self) -> io::Result<NamedPipeServer> {
        self.listener.connect().await?;
        let next = windows_host::listen(&self.registry.borrow().root, false)?;
        Ok(std::mem::replace(&mut self.listener, next))
    }
}

async fn apply(registry: &RefCell<Devices>, command: Command) -> Reply {
    let gate = registry.borrow().enrollment_gate();
    let _guard = gate.lock().await;
    apply_locked(registry, command).await.unwrap_or_else(|error| Reply::Error(error.to_string()))
}

fn protected_reply(response: Response, success: impl FnOnce(Response) -> Option<Reply>) -> io::Result<Reply> {
    match response {
        Response::Denied { reason } => Err(io::Error::other(enrollment::refusal_message(reason))),
        response => success(response).ok_or_else(|| io::Error::other("Unexpected enrollment reply.")),
    }
}

async fn apply_locked(registry: &RefCell<Devices>, command: Command) -> io::Result<Reply> {
    match command {
        Command::Port | Command::Identity => Err(invalid("A running hub is required.")),
        Command::Pair(label) => {
            if registry.borrow().authority().blocked() { return Err(enrollment::unavailable()); }
            registry.borrow_mut().pair(label)
        }
        Command::List => {
            let Reply::Devices(mut devices) = registry.borrow().list() else { unreachable!(); };
            let loaded = registry.borrow().authority().has_state();
            if loaded {
                let response = enrollment::local_devices(registry).await;
                let Reply::Devices(linked) = protected_reply(response, |value| match value {
                    Response::Devices { devices } => Some(Reply::Devices(devices.into_iter().map(|device| Listing {
                        id: device.id, label: device.label, terminal: false, linked: Some(device.temporary),
                    }).collect())),
                    _ => None,
                })? else { unreachable!(); };
                devices.extend(linked);
            }
            Ok(Reply::Devices(devices))
        }
        Command::Terminal { id, enabled } => registry.borrow_mut().set_terminal(&id, enabled),
        Command::Revoke(id) => {
            let id = device_id(&id)?;
            if let Some(response) = enrollment::revoke_local(registry, &id).await {
                return protected_reply(response, |value| matches!(value, Response::Done).then_some(Reply::Revoked));
            }
            let (revoked, synced) = registry.borrow_mut().revoke(&id)?;
            // A successful CLI reply means the old sockets have left the hub.
            revoked.closed().await;
            synced.map(|()| Reply::Revoked)
        }
        Command::LinkOwner(name) => protected_reply(enrollment::initial_offer(registry, name).await, |value| match value {
            Response::Offer { code, .. } => Some(Reply::LinkCode { code }),
            _ => None,
        }),
        Command::LinkAttempts => protected_reply(enrollment::local_attempts(registry).await, |value| match value {
            Response::Attempts { attempts } => Some(Reply::LinkAttempts(attempts)),
            _ => None,
        }),
        Command::ApproveLink { attempt, phrase } => protected_reply(enrollment::local_approve(registry, attempt, phrase).await,
            |value| matches!(value, Response::Done).then_some(Reply::LinkApproved)),
        Command::AssociateDevice { enrollment, device } => protected_reply(enrollment::associate(registry, device_id(&enrollment)?, device_id(&device)?).await,
            |value| matches!(value, Response::Done).then_some(Reply::Associated)),
    }
}

#[cfg(test)]
pub(super) fn pair_for_test(registry: &RefCell<Devices>, name: &str) -> (String, String) {
    let Reply::Paired { id, token } = registry.borrow_mut().pair(name.into()).unwrap() else {
        unreachable!();
    };
    (id, token)
}

#[cfg(test)]
pub(super) fn registry_for_test(root: PathBuf) -> Rc<RefCell<Devices>> {
    #[cfg(unix)]
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    #[cfg(windows)]
    let root = {
        let parent = windows_host::canonicalize(root.parent().unwrap()).unwrap();
        let root = parent.join(root.file_name().unwrap());
        windows_host::prepare_setup_directory(&root).unwrap();
        root
    };
    Rc::new(RefCell::new(Devices::open(root).unwrap()))
}

#[cfg(test)]
pub(super) fn set_terminal_for_test(registry: &RefCell<Devices>, id: &str, enabled: bool) {
    registry.borrow_mut().set_terminal(id, enabled).unwrap();
}

#[cfg(test)]
pub(super) async fn revoke_for_test(registry: &RefCell<Devices>, id: String) {
    assert!(matches!(
        apply(registry, Command::Revoke(id)).await,
        Reply::Revoked
    ));
}

async fn handle(
    #[cfg(unix)] mut socket: UnixStream,
    #[cfg(windows)] mut socket: NamedPipeServer,
    registry: Rc<RefCell<Devices>>,
    port: u16,
) -> io::Result<()> {
    #[cfg(windows)]
    use windows_host::receive as read;
    let request = timeout(Duration::from_secs(3), read(&mut socket, MAX_REQUEST)).await??;
    let command =
        serde_json::from_slice(&request).map_err(|_| invalid("Invalid device command."))?;
    let reply = match command {
        Command::Port => Reply::Port(port),
        Command::Identity => match registry.borrow().authority().pin() {
            Some(pin) => Reply::Identity { port, pin: pin.into() },
            None => Reply::Error("No verified hub identity is available.".into()),
        },
        other => apply(&registry, other).await,
    };
    let bytes =
        serde_json::to_vec(&reply).map_err(|_| io::Error::other("Cannot encode device reply."))?;
    #[cfg(unix)]
    timeout(Duration::from_secs(3), socket.write_all(&bytes)).await??;
    #[cfg(windows)]
    timeout(Duration::from_secs(3), windows_host::send(&mut socket, &bytes)).await??;
    Ok(())
}

#[cfg(unix)]
async fn read(socket: &mut UnixStream, limit: usize) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    socket
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .await?;
    if bytes.len() > limit {
        return Err(invalid("Device message is too large."));
    }
    Ok(bytes)
}

#[cfg(unix)]
async fn request(mut socket: UnixStream, command: &Command) -> io::Result<Reply> {
    let bytes = serde_json::to_vec(command).map_err(|_| invalid("Invalid device command."))?;
    if bytes.len() > MAX_REQUEST {
        return Err(invalid("Device command is too large."));
    }
    let reply = timeout(Duration::from_secs(10), async {
        socket.write_all(&bytes).await?;
        socket.shutdown().await?;
        read(&mut socket, MAX_REPLY).await
    })
    .await??;
    serde_json::from_slice(&reply).map_err(|_| io::Error::other("Invalid device reply."))
}

pub(super) async fn run_cli(command: Command) -> io::Result<()> {
    let root = device_dir()?;
    #[cfg(unix)]
    let connection = match private_dir(&root) {
        Ok(()) => UnixStream::connect(root.join(SOCKET)).await,
        Err(error) => Err(error),
    };
    #[cfg(windows)]
    let connection = {
        let bytes = serde_json::to_vec(&command)?;
        if bytes.len() > MAX_REQUEST { return Err(invalid("Device command is too large.")); }
        windows_host::request(&root, &bytes, MAX_REPLY).await
    };
    let reply = match connection {
        #[cfg(unix)]
        Ok(socket) => request(socket, &command).await?,
        #[cfg(windows)]
        Ok(bytes) => serde_json::from_slice(&bytes)?,
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
            ) =>
        {
            // A stopped hub has no sockets to revoke. The same lock that
            // excludes another hub also fences a concurrent offline command.
            let _lock = lock_registry(&root)?;
            apply(&RefCell::new(Devices::open(root)?), command).await
        }
        Err(error) => return Err(error),
    };
    let mut stdout = io::stdout().lock();
    match reply {
        Reply::Paired { id, token } => {
            eprintln!(
                "Paired device {id}. Copy the token directly to Arbalest. You cannot retrieve it later."
            );
            writeln!(stdout, "{token}")?;
        }
        Reply::Devices(devices) => {
            for device in devices {
                if let Some(temporary) = device.linked {
                    let kind = if temporary { "temporary enrollment" } else { "linked enrollment" };
                    writeln!(stdout, "{}\t{}\t{kind}", device.id, device.label)?;
                } else {
                    let shell = if device.terminal { "allowed" } else { "denied" };
                    writeln!(stdout, "{}\t{}\tshell: {shell}", device.id, device.label)?;
                }
            }
        }
        Reply::Port(_) => return Err(invalid("Unexpected hub reply.")),
        Reply::Identity { pin, .. } => writeln!(stdout, "{pin}")?,
        Reply::LinkCode { code } => writeln!(stdout, "{code}")?,
        Reply::LinkAttempts(attempts) => {
            for attempt in attempts {
                writeln!(stdout, "{}\t{}\t{}", attempt.id, attempt.phrase, attempt.label)?;
            }
        }
        Reply::LinkApproved => writeln!(stdout, "Link approved.")?,
        Reply::Associated => writeln!(stdout, "Private pairing associated with the enrollment.")?,
        Reply::Revoked => writeln!(stdout, "Device revoked.")?,
        Reply::Terminal { enabled: true } => writeln!(stdout, "Shell access allowed.")?,
        Reply::Terminal { enabled: false } => writeln!(stdout, "Shell access denied.")?,
        Reply::Error(error) => return Err(io::Error::other(error)),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    async fn admin(registry: &Rc<RefCell<Devices>>, command: Command) -> Reply {
        let (client, server) = UnixStream::pair().unwrap();
        let (handled, reply) = tokio::join!(
            handle(server, registry.clone(), 0),
            request(client, &command)
        );
        handled.unwrap();
        reply.unwrap()
    }

    #[cfg(windows)]
    async fn admin(registry: &Rc<RefCell<Devices>>, command: Command) -> Reply {
        let root = registry.borrow().root.clone();
        let mut server = windows_host::listen(&root, true).unwrap();
        let bytes = serde_json::to_vec(&command).unwrap();
        let (handled, reply) = tokio::join!(
            async {
                server.connect().await?;
                handle(server, registry.clone(), 0).await
            },
            windows_host::request(&root, &bytes, MAX_REPLY),
        );
        handled.unwrap();
        serde_json::from_slice(&reply.unwrap()).unwrap()
    }

    #[test]
    fn legacy_and_new_devices_have_no_shell_access() {
        let temp = tempfile::tempdir().unwrap();
        let fixture = registry_for_test(temp.path().join("devices"));
        let root = fixture.borrow().root.clone();
        let legacy_id = "00000000-0000-0000-0000-000000000001";
        fs::write(
            root.join(REGISTRY),
            serde_json::json!([{
                "id": legacy_id,
                "label": "Legacy",
                "digest": ([0u8; 32]),
            }])
            .to_string(),
        )
        .unwrap();
        let registry = RefCell::new(Devices::open(root).unwrap());
        let grants = registry.borrow().terminal_grants();
        let (new_id, _) = pair_for_test(&registry, "New");

        assert!(grants.borrow().is_empty());
        assert!(!grants.has_changed().unwrap());
        let Reply::Devices(list) = registry.borrow().list() else {
            panic!("expected device list");
        };
        for id in [legacy_id, new_id.as_str()] {
            assert!(
                list.iter()
                    .any(|device| device.id == id && !device.terminal)
            );
        }
    }

    #[test]
    fn private_qr_root_denial_survives_restoring_legacy_pairings() {
        let root = tempfile::tempdir().unwrap();
        let registry = registry_for_test(root.path().join("devices"));
        let path = registry.borrow().root.clone();
        let (issuer, issuer_key) = pair_for_test(&registry, "Laptop");
        let phone_key = new_token().unwrap();
        {
            let mut devices = registry.borrow_mut();
            devices.configure_private_links(true, true);
            let family = devices.family(&issuer).unwrap();
            let (identity, synced) = devices.add_private_phone(
                &issuer, &family, "Phone", token_digest(phone_key.as_bytes()), true,
            ).unwrap();
            synced.unwrap();
            let key = devices.authenticate_verified(phone_key.as_bytes()).unwrap();
            assert_eq!(key.1, identity.enrollment);
            assert!(devices.shell_grant(&key.1).is_some());
            assert!(devices.authenticate(phone_key.as_bytes()).is_none());
        }
        let old_pairings = fs::read(path.join(REGISTRY)).unwrap();
        assert!(matches!(registry.borrow_mut().revoke(&issuer), Ok((_, Ok(())))));
        drop(registry);
        fs::write(path.join(REGISTRY), old_pairings).unwrap();
        let mut reopened = Devices::open(path).unwrap();
        reopened.configure_private_links(true, true);
        assert!(reopened.authenticate(issuer_key.as_bytes()).is_none());
        assert!(reopened.authenticate_verified(issuer_key.as_bytes()).is_none());
        let (_, phone, _) = reopened.authenticate_verified(phone_key.as_bytes()).unwrap();
        assert_eq!(reopened.qr_identity(&phone).unwrap().person, issuer);
        assert!(reopened.shell_grant(&phone).is_some());
    }

    #[tokio::test]
    async fn admin_terminal_changes_persist_and_revocation_removes_grants() {
        let root = tempfile::tempdir().unwrap();
        let registry = registry_for_test(root.path().join("devices"));
        let path = registry.borrow().root.clone();
        let (id, token) = pair_for_test(&registry, "Tablet");
        let (other, _) = pair_for_test(&registry, "Phone");
        let mut grants = registry.borrow().terminal_grants();
        for id in [&id, &other] {
            assert!(matches!(
                admin(
                    &registry,
                    Command::Terminal {
                        id: id.clone(),
                        enabled: true,
                    },
                )
                .await,
                Reply::Terminal { enabled: true }
            ));
        }
        assert!(grants.has_changed().unwrap());
        {
            let current = grants.borrow_and_update();
            assert_eq!(current.len(), 2);
            assert!(current.contains_key(&id));
            assert!(current.contains_key(&other));
        }
        let reopened = Devices::open(path.clone()).unwrap();
        let Reply::Devices(list) = reopened.list() else {
            panic!("expected device list");
        };
        assert!(list.iter().any(|device| device.id == id && device.terminal));
        assert!(reopened.terminal_grants().borrow().contains_key(&id));

        assert!(matches!(
            admin(
                &registry,
                Command::Terminal {
                    id: id.clone(),
                    enabled: false
                }
            )
            .await,
            Reply::Terminal { enabled: false }
        ));
        assert!(grants.has_changed().unwrap());
        {
            let current = grants.borrow_and_update();
            assert_eq!(current.len(), 1);
            assert!(current.contains_key(&other));
        }
        assert!(registry.borrow().authenticate(token.as_bytes()).is_some());
        assert!(
            !Devices::open(path.clone())
                .unwrap()
                .terminal_grants()
                .borrow()
                .contains_key(&id)
        );

        assert!(matches!(
            admin(&registry, Command::Revoke(other.clone())).await,
            Reply::Revoked
        ));
        assert!(grants.has_changed().unwrap());
        assert!(grants.borrow_and_update().is_empty());
        assert!(
            Devices::open(path)
                .unwrap()
                .terminal_grants()
                .borrow()
                .is_empty()
        );
        assert!(matches!(
            admin(
                &registry,
                Command::Terminal {
                    id: other,
                    enabled: true
                }
            )
            .await,
            Reply::Error(_)
        ));
        assert!(!grants.has_changed().unwrap());
    }

    async fn verified_enrollment(
        registry: &Rc<RefCell<Devices>>,
        pin: &str,
        request: omp_core::enrollment::Request,
    ) -> Response {
        use futures_util::{SinkExt, StreamExt};
        use omp_core::enrollment::{WireRequest, WireResponse, VERSION};
        use tokio_tungstenite::{WebSocketStream, tungstenite::{Message, protocol::Role}};
        let (client, server) = tokio::io::duplex(4096);
        let server = WebSocketStream::from_raw_socket(server, Role::Server, None).await;
        let mut client = WebSocketStream::from_raw_socket(client, Role::Client, None).await;
        let (_, response) = tokio::join!(
            enrollment::serve(server, registry.clone(), pin.into()), async {
                client.send(Message::Text(serde_json::to_string(&WireRequest::new(request)).unwrap().into())).await.unwrap();
                let Some(Ok(Message::Text(text))) = client.next().await else { panic!("missing fixture response"); };
                serde_json::from_str::<WireResponse>(&text).unwrap()
            }
        );
        assert_eq!(response.version, VERSION);
        response.response
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn initial_collaboration_requires_explicit_review_of_each_private_pairing() {
        use omp_core::enrollment::{Purpose, Request};
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("devices");
        let independent = temp.path().join("authority");
        for dir in [&path, &independent] {
            fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
        }
        let registry = Rc::new(RefCell::new(Devices::open_with_authority(
            path.clone(), Authority::open_with(&path, Some(independent)),
        ).unwrap()));
        let pin = "1".repeat(64);
        registry.borrow_mut().set_enrollment_pin(&pin).unwrap();
        let Reply::LinkCode { code } = admin(&registry, Command::LinkOwner("Fixture owner".into())).await else {
            panic!("missing owner code");
        };
        let Response::Joined { attempt, proof } = verified_enrollment(&registry, &pin, Request::Join {
            code, purpose: Purpose::PersonalLink, label: "Fixture laptop".into(), temporary: false,
        }).await else { panic!("no fixture attempt"); };
        assert!(matches!(admin(&registry, Command::ApproveLink {
            attempt: attempt.id.clone(), phrase: attempt.phrase,
        }).await, Reply::LinkApproved));
        let Response::Credential { token } = verified_enrollment(&registry, &pin, Request::Claim {
            attempt: attempt.id.clone(), proof: proof.clone(),
        }).await else { panic!("no fixture credential"); };
        let Response::Active { identity } = verified_enrollment(&registry, &pin, Request::Activate {
            attempt: attempt.id, proof, token,
        }).await else { panic!("link not active"); };
        let unreviewed = |initial: bool| {
            let devices = registry.borrow();
            let review = initial.then(|| devices.private_pairing_ids());
            match devices.authority().collaboration_owner(&identity.enrollment, &pin, review).expect("owner unavailable") {
                Ok(_) => Vec::new(),
                Err(ids) => ids.into_iter().map(str::to_owned).collect(),
            }
        };

        assert!(unreviewed(true).is_empty()); // A hub need not have a private pairing.
        let (laptop, laptop_key) = pair_for_test(&registry, "Fixture laptop");
        let (other, other_key) = pair_for_test(&registry, "Fixture other");
        let mut expected = vec![laptop.clone(), other.clone()];
        expected.sort_unstable();
        assert_eq!(unreviewed(true), expected); // Matching the enrollment label is not approval.
        assert!(unreviewed(false).is_empty()); // Resuming sharing does not re-run the initial review.
        assert!(registry.borrow().authenticate(other_key.as_bytes()).is_some());

        assert!(matches!(admin(&registry, Command::AssociateDevice {
            enrollment: identity.enrollment.clone(), device: laptop,
        }).await, Reply::Associated));
        assert_eq!(unreviewed(true), [other.clone()]);
        assert!(matches!(admin(&registry, Command::Revoke(other)).await, Reply::Revoked));
        assert!(unreviewed(true).is_empty());
        assert!(registry.borrow().authenticate(other_key.as_bytes()).is_none());
        assert!(registry.borrow().authenticate_verified(laptop_key.as_bytes()).is_some());
    }

    #[derive(Clone, Copy)]
    enum Revoker { Settings, RunningHub, StoppedHub }

    #[tokio::test]
    async fn revoked_both_keys_before_legacy_removal_and_refuse_restored_state() {
        for route in [Revoker::Settings, Revoker::RunningHub, Revoker::StoppedHub] {
            interrupted_revocation(route).await;
        }
    }

    async fn interrupted_revocation(route: Revoker) {
        use omp_core::enrollment::{Purpose, Refusal, Request};
        let root = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        let parent = root.path().to_owned();
        #[cfg(windows)]
        let parent = windows_host::canonicalize(root.path()).unwrap();
        let path = parent.join("devices");
        let independent = parent.join("outside-registry");
        for dir in [&path, &independent] {
            #[cfg(unix)]
            fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
            #[cfg(windows)]
            windows_host::prepare_setup_directory(dir).unwrap();
        }
        let path_authority = || Authority::open_with(&path, Some(independent.clone()));
        let pin = "1".repeat(64);
        let registry = Rc::new(RefCell::new(Devices::open_with_authority(path.clone(), path_authority()).unwrap()));
        registry.borrow_mut().set_enrollment_pin(&pin).unwrap();
        let (private_id, private_key) = pair_for_test(&registry, "Fixture phone");
        let (_, unrelated) = pair_for_test(&registry, "Fixture solo");
        let ordinary = registry.borrow().authenticate(private_key.as_bytes()).unwrap().0;
        let Reply::LinkCode { code } = admin(&registry, Command::LinkOwner("Fixture owner".into())).await else { panic!("missing owner code"); };
        let Response::Joined { attempt, proof } = verified_enrollment(&registry, &pin, Request::Join {
            code, purpose: Purpose::PersonalLink, label: "Fixture phone".into(), temporary: false,
        }).await else { panic!("no fixture attempt"); };
        assert!(matches!(admin(&registry, Command::ApproveLink {
            attempt: attempt.id.clone(), phrase: attempt.phrase,
        }).await, Reply::LinkApproved));
        let claim = || Request::Claim { attempt: attempt.id.clone(), proof: proof.clone() };
        let (first, second) = tokio::join!(verified_enrollment(&registry, &pin, claim()), verified_enrollment(&registry, &pin, claim()));
        let link = match (first, second) {
            (Response::Credential { token }, Response::Denied { reason: Refusal::Claimed }) |
            (Response::Denied { reason: Refusal::Claimed }, Response::Credential { token }) => token,
            _ => panic!("exactly one concurrent claim must get the link key"),
        };
        let Response::Active { identity } = verified_enrollment(&registry, &pin, Request::Activate {
            attempt: attempt.id, proof, token: link.clone(),
        }).await else { panic!("link not active"); };
        assert!(registry.borrow().authenticate_verified(link.as_bytes()).is_none());
        assert!(matches!(verified_enrollment(&registry, &pin, Request::List { token: private_key.clone() }).await,
            Response::Denied { reason: Refusal::WrongPurpose }));
        assert!(matches!(admin(&registry, Command::AssociateDevice {
            enrollment: identity.enrollment.clone(), device: private_id.clone(),
        }).await, Reply::Associated));
        assert!(ordinary.has_changed().unwrap_or(true));
        assert!(registry.borrow().authenticate(private_key.as_bytes()).is_none());
        let live = registry.borrow().authenticate_verified(private_key.as_bytes()).unwrap().0;
        assert!(registry.borrow().authenticate(unrelated.as_bytes()).is_some());

        let database = path.join("enrollment.sqlite3");
        let marker = path.join("enrollment.required");
        let legacy = path.join(REGISTRY);
        let save = path.join("previous-devices");
        let old_db = fs::read(&database).unwrap();
        let old_marker = fs::read(&marker).unwrap();
        let witness = independent.join("authority.json");
        let before = fs::read(&witness).unwrap();
        let paired = fs::read(&legacy).unwrap();
        fs::rename(&legacy, &save).unwrap();
        fs::create_dir(&legacy).unwrap();
        // Denial commits before the injected legacy write failure. Restoring
        // the legacy file alone cannot make either credential usable.
        match route {
            Revoker::Settings => assert!(matches!(verified_enrollment(&registry, &pin, Request::Revoke {
                token: link.clone(), enrollment: identity.enrollment.clone(),
            }).await, Response::Denied { reason: Refusal::Unavailable })),
            Revoker::RunningHub => assert!(matches!(admin(&registry, Command::Revoke(private_id.clone())).await, Reply::Error(_))),
            Revoker::StoppedHub => assert!(matches!(apply(&registry, Command::Revoke(private_id.clone())).await, Reply::Error(_))),
        }
        assert!(live.has_changed().unwrap_or(true));
        assert!(registry.borrow().authenticate_verified(private_key.as_bytes()).is_none());
        assert!(matches!(verified_enrollment(&registry, &pin, Request::Identify { token: link.clone() }).await,
            Response::Denied { reason: Refusal::Cancelled }));
        assert!(registry.borrow().authenticate(unrelated.as_bytes()).is_some());
        fs::remove_dir(&legacy).unwrap();
        fs::rename(&save, &legacy).unwrap();
        drop(registry);
        let denied_db = fs::read(&database).unwrap();
        let denied = fs::read(&witness).unwrap();
        let offline = RefCell::new(Devices::open_with_authority(path.clone(), path_authority()).unwrap());
        assert!(offline.borrow().authenticate_verified(private_key.as_bytes()).is_none());
        assert!(offline.borrow().devices.contains_key(&private_id));
        assert!(matches!(apply(&offline, Command::Revoke(identity.enrollment.clone())).await, Reply::Revoked));
        assert!(!offline.borrow().devices.contains_key(&private_id));
        drop(offline);

        // A previous database with no staged decision is not proof of abort.
        // From the independent decision onward, never reopen either key.
        let removed = fs::read(&legacy).unwrap();
        let repaired_db = fs::read(&database).unwrap();
        let repaired = fs::read(&witness).unwrap();
        let pending = |old: &[u8], next: &[u8]| {
            let mut record: serde_json::Value = serde_json::from_slice(old).unwrap();
            record["pending"] = serde_json::from_slice::<serde_json::Value>(next).unwrap()["committed"].take();
            serde_json::to_vec(&record).unwrap()
        };
        let denying = pending(&before, &denied);
        let repairing = pending(&denied, &repaired);
        for (db, evidence, records) in [
            (&old_db, &denying, &paired),
            (&denied_db, &repairing, &removed),
        ] {
            fs::write(&database, db).unwrap();
            fs::write(&witness, evidence).unwrap();
            fs::write(&legacy, records).unwrap();
            let hub = Devices::open_with_authority(path.clone(), path_authority()).unwrap();
            assert!(hub.authority().blocked());
            assert!(hub.authenticate_verified(private_key.as_bytes()).is_none());
            assert!(fs::read(&witness).unwrap() == *evidence);
        }
        for (db, evidence, records) in [
            (&denied_db, &denying, &paired),
            (&denied_db, &denied, &paired),
            (&denied_db, &denied, &removed),
            (&repaired_db, &repairing, &removed),
            (&repaired_db, &repaired, &removed),
        ] {
            fs::write(&database, db).unwrap();
            fs::write(&witness, evidence).unwrap();
            fs::write(&legacy, records).unwrap();
            let open = || Rc::new(RefCell::new(Devices::open_with_authority(path.clone(), path_authority()).unwrap()));
            let hub = open();
            assert!(hub.borrow().authenticate(unrelated.as_bytes()).is_some());
            assert!(hub.borrow().authenticate_verified(private_key.as_bytes()).is_none());
            let reply = verified_enrollment(&hub, &pin, Request::Identify { token: link.clone() }).await;
            assert!(matches!(reply, Response::Denied { reason: Refusal::Cancelled }));
            assert!(matches!(apply(&hub, Command::Revoke(identity.enrollment.clone())).await, Reply::Revoked));
            drop(hub);
            let reopened = open();
            assert!(!reopened.borrow().devices.contains_key(&private_id));
            assert!(reopened.borrow().authenticate(unrelated.as_bytes()).is_some());
            assert!(matches!(verified_enrollment(&reopened, &pin, Request::Identify { token: link.clone() }).await,
                Response::Denied { reason: Refusal::Cancelled }));
        }

        fs::write(&database, old_db).unwrap();
        fs::write(&marker, old_marker).unwrap();
        let restored = Devices::open_with_authority(path.clone(), path_authority()).unwrap();
        assert!(restored.authority().blocked());
        assert!(restored.authenticate_verified(private_key.as_bytes()).is_none());
        assert!(restored.authenticate_verified(link.as_bytes()).is_none());
        let without_witness = Devices::open_with_authority(path.clone(), Authority::open_with(&path, None)).unwrap();
        assert!(without_witness.authority().blocked());
    }

    #[test]
    fn failed_save_leaves_terminal_access_unchanged() {
        let temp = tempfile::tempdir().unwrap();
        let registry = registry_for_test(temp.path().join("devices"));
        let (id, _) = pair_for_test(&registry, "Tablet");
        let grants = registry.borrow().terminal_grants();
        let root = registry.borrow().root.clone();
        let file = root.join(REGISTRY);
        fs::rename(&file, root.join("backup")).unwrap();
        fs::create_dir(&file).unwrap();

        assert!(registry.borrow_mut().set_terminal(&id, true).is_err());
        assert!(grants.borrow().is_empty());
        assert!(!grants.has_changed().unwrap());
        let Reply::Devices(list) = registry.borrow().list() else {
            panic!("expected device list");
        };
        assert!(
            list.iter()
                .any(|device| device.id == id && !device.terminal)
        );
    }
}
