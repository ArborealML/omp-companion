use std::{
    collections::{BTreeMap, VecDeque},
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

#[cfg(windows)]
use {omp_core::windows_host, std::os::windows::fs::OpenOptionsExt};

use omp_core::enrollment::{Refusal, Request, Response};
use rusqlite::{Connection, OpenFlags, params};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::model::{GUESS_WINDOW, Link, MAX_GUESSES, Operation, State};
#[cfg(target_os = "linux")]
use super::model::SharedOwner;

const SCHEMA: i64 = 1;
const DATABASE: &str = "enrollment.sqlite3";
const REQUIRED: &str = "enrollment.required";
const CUTOFF: &str = "paired-only.required";
const AUTHORITY: &str = "authority.json";
const LOCK: &str = "authority.lock";
const ERROR: &str = "Personal enrollment authority is unavailable. Restore the current independent authority record before starting this hub.";

pub(super) type Projection = BTreeMap<String, Link>;

pub(super) enum Open {
    Disabled,
    Configured(PathBuf),
    Ready(Box<Store>),
    Blocked,
}

#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stamp {
    revision: i64,
    security: i64,
    // Personal linking has no protected work queue.
    work: i64,
    transition: String,
}

#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Witness {
    schema: i64,
    pin: String,
    committed: Stamp,
    pending: Option<Stamp>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    paired_only: bool,
}

pub(super) struct Store {
    connection: Connection,
    state: State,
    authority: PathBuf,
    witness: Witness,
    guesses: VecDeque<Instant>,
    // Held for the life of the store, independently of the hub registry lock.
    _lock: File,
}

pub(super) struct Outcome {
    pub response: Response,
    pub projection: Option<Projection>,
}

pub(crate) fn unavailable() -> io::Error {
    io::Error::other(ERROR)
}

fn storage(_: impl std::error::Error) -> io::Error { unavailable() }

pub(super) fn now() -> io::Result<i64> {
    let seconds = SystemTime::now().duration_since(UNIX_EPOCH).map_err(storage)?.as_secs();
    i64::try_from(seconds).map_err(storage)
}

fn present(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

pub(super) fn local_cutoff(root: &Path) -> io::Result<bool> {
    present(&root.join(CUTOFF))
}

#[cfg(any(target_os = "linux", test))]
pub(super) fn record_local_cutoff(root: &Path) -> io::Result<()> {
    if !local_cutoff(root)? { sync_publish(root, CUTOFF, &[])?; }
    Ok(())
}

fn independent_dir(root: &Path, path: PathBuf) -> io::Result<PathBuf> {
    if !path.is_absolute() { return Err(unavailable()); }
    #[cfg(unix)]
    let (root, path) = {
        let metadata = fs::symlink_metadata(&path)?;
        if !metadata.is_dir() || metadata.permissions().mode() & 0o077 != 0 {
            return Err(unavailable());
        }
        (root.canonicalize()?, path.canonicalize()?)
    };
    #[cfg(windows)]
    let (root, path) = {
        windows_host::private_directory(&path)?;
        (windows_host::canonicalize(root)?, windows_host::canonicalize(path)?)
    };
    if path.starts_with(&root) || root.starts_with(&path) { return Err(unavailable()); }
    Ok(path)
}

fn local_evidence(root: &Path) -> io::Result<bool> {
    for name in [REQUIRED, DATABASE, "enrollment.sqlite3-journal", "enrollment.sqlite3-wal", "enrollment.sqlite3-shm"] {
        if present(&root.join(name))? { return Ok(true); }
    }
    Ok(false)
}

fn guarded_open(root: &Path, authority: Option<PathBuf>) -> io::Result<Open> {
    let local = local_evidence(root)?;
    let authority = authority.map(|path| independent_dir(root, path)).transpose()?;
    let Some(authority) = authority else {
        return if local { Err(unavailable()) } else { Ok(Open::Disabled) };
    };
    if !local && !present(&authority.join(AUTHORITY))? && !present(&authority.join(LOCK))? {
        return Ok(Open::Configured(authority));
    }
    Ok(Open::Ready(Box::new(Store::restore(root, authority)?)))
}

pub(super) fn open(root: &Path, authority: Option<PathBuf>) -> Open {
    guarded_open(root, authority).unwrap_or(Open::Blocked)
}

fn lock(directory: &Path) -> io::Result<File> {
    let path = directory.join(LOCK);
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        if present(&path)? { private_file(&path)?; }
        options.mode(0o600);
    }
    #[cfg(windows)]
    options.read(true).custom_flags(windows_host::NO_REPARSE);
    let lock = options.open(&path)?;
    #[cfg(windows)]
    {
        windows_host::private(&lock)?;
        let stat = windows_host::info(&lock)?;
        if stat.links != 1 || !lock.metadata()?.is_file() { return Err(unavailable()); }
    }
    lock.try_lock().map_err(|_| unavailable())?;
    #[cfg(windows)]
    windows_host::require_lock_contention(&path)?;
    Ok(lock)
}

#[cfg(unix)]
fn private_file(path: &Path) -> io::Result<File> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file() || metadata.permissions().mode() & 0o077 != 0 { return Err(unavailable()); }
    File::open(path)
}

#[cfg(windows)]
use windows_host::private_file;

fn read_small(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    private_file(path)?.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit { return Err(unavailable()); }
    Ok(bytes)
}

#[cfg(windows)]
fn sync_publish(directory: &Path, name: &str, value: &[u8]) -> io::Result<()> {
    windows_host::publish_private_file(directory, name, name == AUTHORITY, |file| file.write_all(value))
}

#[cfg(unix)]
fn sync_publish(directory: &Path, name: &str, value: &[u8]) -> io::Result<()> {
    let temporary = directory.join(format!(".{}.tmp", Uuid::new_v4()));
    let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&temporary)?;
    let result = (|| {
        file.write_all(value)?;
        file.sync_all()?;
        fs::rename(&temporary, directory.join(name))?;
        File::open(directory)?.sync_all()
    })();
    if result.is_err() { let _ = fs::remove_file(&temporary); }
    result
}

fn read_witness(authority: &Path) -> io::Result<Witness> {
    serde_json::from_slice(&read_small(&authority.join(AUTHORITY), 4096)?).map_err(storage)
}

fn write_witness(authority: &Path, witness: &Witness) -> io::Result<()> {
    sync_publish(authority, AUTHORITY, &serde_json::to_vec(witness).map_err(storage)?)
}

fn database(root: &Path) -> io::Result<Connection> {
    let path = root.join(DATABASE);
    private_file(&path)?;
    let connection = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE).map_err(storage)?;
    // In DELETE journal mode EXTRA also syncs the database directory when
    // committing removes the rollback journal.
    connection.pragma_update(None, "synchronous", "EXTRA").map_err(storage)?;
    let journal: String = connection.pragma_query_value(None, "journal_mode", |row| row.get(0)).map_err(storage)?;
    if journal != "delete" { return Err(unavailable()); }
    Ok(connection)
}

// Stage data in the private registry, not in the independent record. This
// row confers no rights. Only a matching decision in the independent record
// can publish it. Before that decision a crash leaves an inert proposal.
fn stage(connection: &mut Connection, next: &Stamp, state: &State, at: i64, action: &str, subject: &str) -> io::Result<()> {
    let tx = connection.transaction().map_err(storage)?;
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS proposal (
            id INTEGER PRIMARY KEY CHECK (id = 1), stamp TEXT NOT NULL, state TEXT NOT NULL,
            event_at INTEGER NOT NULL, action TEXT NOT NULL, subject TEXT NOT NULL
        );"
    ).map_err(storage)?;
    tx.execute(
        "INSERT OR REPLACE INTO proposal VALUES (1, ?1, ?2, ?3, ?4, ?5)",
        params![serde_json::to_string(next).map_err(storage)?, serde_json::to_string(state).map_err(storage)?, at, action, subject],
    ).map_err(storage)?;
    tx.commit().map_err(storage)
}

// Promote exactly the recorded image and audit entry, never run an operation
// again. A restored copy of the previous database has no matching proposal.
fn publish(connection: &mut Connection, previous: &Stamp, next: &Stamp) -> io::Result<()> {
    let tx = connection.transaction().map_err(storage)?;
    let rows = tx.execute(
        "UPDATE registry SET (stamp, state) = (SELECT stamp, state FROM proposal WHERE id = 1)
         WHERE id = 1 AND stamp = ?1 AND EXISTS (SELECT 1 FROM proposal WHERE id = 1 AND stamp = ?2)",
        params![serde_json::to_string(previous).map_err(storage)?, serde_json::to_string(next).map_err(storage)?],
    ).map_err(storage)?;
    if rows != 1 { return Err(unavailable()); }
    tx.execute(
        "INSERT INTO audit SELECT ?1, event_at, action, subject FROM proposal WHERE id = 1",
        [next.revision],
    ).map_err(storage)?;
    tx.execute("DELETE FROM proposal WHERE id = 1", []).map_err(storage)?;
    tx.commit().map_err(storage)
}

impl Store {
    pub(super) fn create(root: &Path, authority: PathBuf, pin: &str) -> io::Result<Self> {
        if local_evidence(root)? || present(&authority.join(AUTHORITY))? || present(&authority.join(LOCK))? { return Err(unavailable()); }
        let lock = lock(&authority)?;
        if present(&authority.join(AUTHORITY))? { return Err(unavailable()); }
        // The marker is permanent. A partial bootstrap must not look like
        // an unconfigured legacy installation on either side of a restore.
        sync_publish(root, REQUIRED, pin.as_bytes())?;
        #[cfg(unix)]
        OpenOptions::new().write(true).create_new(true).mode(0o600).open(root.join(DATABASE))?;
        // Publish the database name durably before SQLite opens it. SQLite
        // then handles the database and rollback journal.
        #[cfg(windows)]
        sync_publish(root, DATABASE, &[])?;
        let mut connection = database(root)?;
        let initial = Stamp { revision: 0, security: 0, work: 0, transition: Uuid::new_v4().to_string() };
        let state = State::default();
        let tx = connection.transaction().map_err(storage)?;
        tx.execute_batch("CREATE TABLE registry (id INTEGER PRIMARY KEY CHECK (id = 1), schema_version INTEGER NOT NULL, pin TEXT NOT NULL, stamp TEXT NOT NULL, state TEXT NOT NULL); CREATE TABLE audit (revision INTEGER PRIMARY KEY, event_at INTEGER NOT NULL, action TEXT NOT NULL, subject TEXT NOT NULL);").map_err(storage)?;
        tx.execute("INSERT INTO registry VALUES (1, ?1, ?2, ?3, ?4)", params![SCHEMA, pin, serde_json::to_string(&initial).map_err(storage)?, serde_json::to_string(&state).map_err(storage)?]).map_err(storage)?;
        tx.commit().map_err(storage)?;
        #[cfg(unix)]
        File::open(root)?.sync_all()?;
        let witness = Witness { schema: SCHEMA, pin: pin.into(), committed: initial, pending: None, paired_only: false };
        write_witness(&authority, &witness)?;
        Ok(Self { connection, state, authority, witness, guesses: VecDeque::new(), _lock: lock })
    }

    fn restore(root: &Path, authority: PathBuf) -> io::Result<Self> {
        let lock = lock(&authority)?;
        let marker = read_small(&root.join(REQUIRED), 64)?;
        let mut witness = read_witness(&authority)?;
        if witness.schema != SCHEMA || marker.as_slice() != witness.pin.as_bytes() { return Err(unavailable()); }
        let mut connection = database(root)?;
        let (schema, pin, stamp): (i64, String, String) = connection.query_row(
            "SELECT schema_version, pin, stamp FROM registry WHERE id = 1", [], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        ).map_err(storage)?;
        let stamp: Stamp = serde_json::from_str(&stamp).map_err(storage)?;
        if schema != SCHEMA || pin != witness.pin { return Err(unavailable()); }
        if let Some(pending) = witness.pending.take() {
            if pending.revision != witness.committed.revision.checked_add(1).ok_or_else(unavailable)?
                || pending.security != witness.committed.security.checked_add(1).ok_or_else(unavailable)?
                || pending.work != witness.committed.work || pending.transition == witness.committed.transition {
                return Err(unavailable());
            }
            // The old stamp alone cannot distinguish a crash from a restore
            // over a committed denial. Require the unique staged image.
            if stamp == witness.committed {
                publish(&mut connection, &stamp, &pending)?;
            } else if stamp != pending {
                return Err(unavailable());
            }
            witness.committed = pending;
            write_witness(&authority, &witness)?;
        } else if stamp != witness.committed {
            return Err(unavailable());
        }
        let state: String = connection.query_row("SELECT state FROM registry WHERE id = 1", [], |row| row.get(0)).map_err(storage)?;
        let state = serde_json::from_str(&state).map_err(storage)?;
        Ok(Self { connection, state, authority, witness, guesses: VecDeque::new(), _lock: lock })
    }

    pub(super) fn pin(&self) -> &str { &self.witness.pin }

    pub(super) fn projection(&self) -> Projection { self.state.projection() }

    pub(super) fn paired_only(&self) -> bool { self.witness.paired_only }

    pub(super) fn current_witness(&self) -> bool {
        self.witness.pending.is_none() && read_witness(&self.authority).is_ok_and(|witness| witness == self.witness)
    }

    pub(super) fn require_paired_only(&mut self) -> io::Result<()> {
        if self.witness.pending.is_some() || read_witness(&self.authority)? != self.witness {
            return Err(unavailable());
        }
        if !self.witness.paired_only {
            let cutoff = Witness { paired_only: true, ..self.witness.clone() };
            write_witness(&self.authority, &cutoff)?;
            self.witness = cutoff;
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub(super) fn private_pairing_needs_review(&self, owner: &str, legacy: &str) -> bool {
        self.state.private_pairing_needs_review(owner, legacy)
    }

    #[cfg(target_os = "linux")]
    pub(super) fn shared_owner(&self, enrollment: &str, pin: &str) -> Option<(SharedOwner<'_>, &Path)> {
        use std::os::unix::fs::MetadataExt;

        let owner = self.state.shared_owner(enrollment)?;
        if self.witness.pin != pin || self.witness.pending.is_some() { return None; }
        let directory = fs::symlink_metadata(&self.authority).ok()?;
        let lease = fs::symlink_metadata(self.authority.join(LOCK)).ok()?;
        let held = self._lock.metadata().ok()?;
        let evidence = fs::symlink_metadata(self.authority.join(AUTHORITY)).ok()?;
        if !directory.is_dir() || directory.mode() & 0o077 != 0 || self.authority.canonicalize().ok()? != self.authority
            || ![&lease, &evidence].into_iter().all(|file| file.is_file() && file.mode() & 0o077 == 0
                && file.nlink() == 1 && file.uid() == directory.uid())
            || (lease.dev(), lease.ino()) != (held.dev(), held.ino())
            || read_witness(&self.authority).ok()? != self.witness
        {
            return None;
        }
        Some((owner, &self.authority))
    }

    pub(super) fn apply(&mut self, operation: Operation, fence: impl FnOnce()) -> io::Result<Outcome> {
        if read_witness(&self.authority)? != self.witness { return Err(unavailable()); }
        let at = now()?;
        let join = matches!(operation, Operation::Network(Request::Join { .. }));
        let update_links = matches!(operation,
            Operation::Associate { .. } | Operation::RevokeLocal(_) | Operation::Sweep | Operation::Repaired(_)
            | Operation::Network(Request::Activate { .. } | Request::Disconnect { .. } | Request::Revoke { .. }));
        if join {
            let at = Instant::now();
            while self.guesses.front().is_some_and(|last| at.duration_since(*last) >= GUESS_WINDOW) { self.guesses.pop_front(); }
            if self.guesses.len() >= MAX_GUESSES {
                return Ok(Outcome { response: Response::Denied { reason: Refusal::RateLimited }, projection: None });
            }
        }
        let change = match self.state.apply(operation, at, fence) {
            Ok(change) => change,
            Err(reason) => {
                if join && matches!(reason, Refusal::Invalid | Refusal::Unauthorized) { self.guesses.push_back(Instant::now()); }
                return Ok(Outcome { response: Response::Denied { reason }, projection: None });
            }
        };
        let Some((action, subject)) = change.audit else { return Ok(Outcome { response: change.response, projection: None }); };
        let committed = &self.witness.committed;
        let next = Stamp { revision: committed.revision.checked_add(1).ok_or_else(unavailable)?, security: committed.security.checked_add(1).ok_or_else(unavailable)?, work: committed.work, transition: Uuid::new_v4().to_string() };
        stage(&mut self.connection, &next, &self.state, at, action, &subject)?;
        self.witness.pending = Some(next.clone());
        write_witness(&self.authority, &self.witness)?;
        publish(&mut self.connection, committed, &next)?;
        self.witness.pending = None;
        self.witness.committed = next;
        write_witness(&self.authority, &self.witness)?;
        let projection = update_links.then(|| self.state.projection());
        Ok(Outcome { response: change.response, projection })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::DirBuilderExt;

    fn fixture(temp: &tempfile::TempDir) -> (PathBuf, PathBuf) {
        #[cfg(unix)]
        let parent = temp.path().to_owned();
        #[cfg(windows)]
        let parent = windows_host::canonicalize(temp.path()).unwrap();
        let root = parent.join("registry");
        let independent = parent.join("witness");
        for path in [&root, &independent] {
            #[cfg(unix)]
            fs::DirBuilder::new().mode(0o700).create(path).unwrap();
            #[cfg(windows)]
            windows_host::prepare_setup_directory(path).unwrap();
        }
        (root, independent)
    }

    #[test]
    fn only_the_exact_staged_or_committed_change_can_finish_a_pending_decision() {
        let temp = tempfile::tempdir().unwrap();
        let (root, independent) = fixture(&temp);
        let pin = "a".repeat(64);
        let mut store = Store::create(&root, independent.clone(), &pin).unwrap();
        let old_database = fs::read(root.join(DATABASE)).unwrap();
        let zero = store.witness.committed.clone();
        let one = Stamp { revision: 1, security: 1, work: 0, transition: Uuid::new_v4().to_string() };
        let change = store.state.apply(Operation::OwnerOffer("Fixture owner".into()), now().unwrap(), || {}).unwrap();
        let (action, subject) = change.audit.unwrap();
        stage(&mut store.connection, &one, &store.state, now().unwrap(), action, &subject).unwrap();
        drop(store);
        // No independent decision yet: the proposal cannot confer authority.
        let mut store = Store::restore(&root, independent.clone()).unwrap();
        assert!(matches!(store.apply(Operation::AdminDevices, || {}).unwrap().response,
            Response::Denied { reason: Refusal::Unavailable }));
        assert!(store.witness.committed == zero);
        drop(store);

        let mut decision = Witness { schema: SCHEMA, pin: pin.clone(), committed: zero.clone(), pending: Some(one.clone()), paired_only: false };
        decision.pending.as_mut().unwrap().transition = Uuid::new_v4().to_string();
        write_witness(&independent, &decision).unwrap();
        assert!(matches!(open(&root, Some(independent.clone())), Open::Blocked));
        assert!(read_witness(&independent).unwrap() == decision);
        decision.pending = Some(one.clone());
        write_witness(&independent, &decision).unwrap();
        let mut store = Store::restore(&root, independent.clone()).unwrap();
        assert!(store.witness.committed == one);
        assert!(matches!(store.apply(Operation::AdminDevices, || {}).unwrap().response, Response::Devices { .. }));
        drop(store);
        // SQLite committed; the independent record was not finalized.
        write_witness(&independent, &Witness { schema: SCHEMA, pin: pin.clone(), committed: zero.clone(), pending: Some(one.clone()), paired_only: false }).unwrap();
        let mut store = Store::restore(&root, independent.clone()).unwrap();
        assert!(store.witness.pending.is_none());
        assert!(store.witness.committed == one);
        assert!(matches!(store.apply(Operation::OwnerOffer("Fixture owner".into()), || {}).unwrap().response, Response::Offer { .. }));
        let two = store.witness.committed.clone();
        drop(store);

        write_witness(&independent, &Witness { schema: SCHEMA, pin, committed: one, pending: Some(two), paired_only: false }).unwrap();
        fs::write(root.join(DATABASE), old_database).unwrap();
        assert!(matches!(open(&root, Some(independent)), Open::Blocked));
    }

    #[test]
    fn cutoff_survives_restoring_the_private_registry_without_its_marker() {
        use crate::enrollment::Authority;

        let temp = tempfile::tempdir().unwrap();
        let (root, independent) = fixture(&temp);
        let pin = "a".repeat(64);
        drop(Store::create(&root, independent.clone(), &pin).unwrap());
        let old_database = fs::read(root.join(DATABASE)).unwrap();
        let open = || Authority::open_with(&root, Some(independent.clone()));
        let authority = open();
        authority.check_paired_only(&root, false).unwrap();
        authority.check_paired_only(&root, true).unwrap();
        assert!(!local_cutoff(&root).unwrap());
        authority.check_paired_only(&root, false).unwrap();

        authority.record_paired_only(&root).unwrap();
        assert!(local_cutoff(&root).unwrap());
        assert!(authority.check_paired_only(&root, false).is_err());
        drop(authority);
        fs::remove_file(root.join(CUTOFF)).unwrap();
        fs::write(root.join(DATABASE), old_database).unwrap();
        let restored = open();
        assert!(!restored.blocked());
        restored.check_paired_only(&root, true).unwrap();
        assert!(restored.check_paired_only(&root, false).is_err());
    }

    #[test]
    fn existing_local_cutoff_is_carried_forward_to_the_independent_record() {
        use crate::enrollment::Authority;

        let temp = tempfile::tempdir().unwrap();
        let (root, independent) = fixture(&temp);
        drop(Store::create(&root, independent.clone(), &"b".repeat(64)).unwrap());
        record_local_cutoff(&root).unwrap();
        let open = || Authority::open_with(&root, Some(independent.clone()));
        let authority = open();
        assert!(authority.check_paired_only(&root, false).is_err());
        authority.check_paired_only(&root, true).unwrap();
        drop(authority);
        fs::remove_file(root.join(CUTOFF)).unwrap();
        let restored = open();
        assert!(!restored.blocked());
        assert!(restored.check_paired_only(&root, false).is_err());
    }

    #[test]
    fn wrong_code_guesses_are_bounded_without_retaining_their_values() {
        let temp = tempfile::tempdir().unwrap();
        let (root, independent) = fixture(&temp);
        let mut store = Store::create(&root, independent, &"b".repeat(64)).unwrap();
        let join = || Operation::Network(Request::Join { code: "00000-00000-00".into(),
            purpose: omp_core::enrollment::Purpose::PersonalLink, label: "Fixture phone".into(), temporary: false });
        for _ in 0..MAX_GUESSES {
            assert!(matches!(store.apply(join(), || {}).unwrap().response, Response::Denied { reason: Refusal::Unauthorized }));
        }
        assert!(matches!(store.apply(join(), || {}).unwrap().response, Response::Denied { reason: Refusal::RateLimited }));
    }
}

