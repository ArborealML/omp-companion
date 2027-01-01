use std::{
    cell::Cell,
    fs::{self, File, Metadata, OpenOptions, TryLockError},
    io::{self, Read, Seek, SeekFrom},
    path::{Component, Path, PathBuf},
    time::Duration,
};

use ring::digest::{self, Context, SHA256};
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use uuid::Uuid;

const DATABASE: &str = "collaboration.sqlite3";
const LOCK: &str = "collaboration.lock";
const ROLLBACK: &str = "collaboration.sqlite3-journal";
const WAL: &str = "collaboration.sqlite3-wal";
const SHM: &str = "collaboration.sqlite3-shm";
const VERSION: i64 = 1;
const MAX_WITNESS: u64 = 32 * 1024;
const MAX_LABEL: usize = 256;
const MAX_PIN: usize = 512;
type Hash = [u8; 32];

const SCHEMA: &str = "
CREATE TABLE main.seal (
    singleton INTEGER PRIMARY KEY CHECK(singleton = 1), body BLOB NOT NULL
) STRICT;
CREATE TABLE protected.seal (
    singleton INTEGER PRIMARY KEY CHECK(singleton = 1), body BLOB NOT NULL
) STRICT;
CREATE TABLE protected.snapshot (
    singleton INTEGER PRIMARY KEY CHECK(singleton = 1), body BLOB NOT NULL
) STRICT;
CREATE TABLE protected.audit (
    revision INTEGER PRIMARY KEY CHECK(revision > 0),
    at INTEGER NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
    binding TEXT, journal_digest BLOB,
    CHECK((binding IS NULL) = (journal_digest IS NULL))
) STRICT;
CREATE INDEX protected.audit_binding ON audit(binding, revision) WHERE binding IS NOT NULL;
CREATE TABLE protected.journal (
    revision INTEGER PRIMARY KEY REFERENCES audit(revision), body BLOB NOT NULL
) STRICT;
";

// The witness is SQLite's main database so the super-journal (the commit
// decision) lives outside the protected data restore set. An SQLite rollback
// transaction commits the seal, snapshot, audit and writer journal together.
// Restoring both databases and the independently held ownership evidence is
// not detectable locally; the operator must keep that restore disconnected.
pub(super) struct Store {
    // Drop SQLite before closing our extra descriptor for its main file. On
    // Unix closing ANY descriptor on that inode can release its POSIX locks.
    db: Connection,
    witness: File,
    _lock: Lease,
    paths: Paths,
    seal: Seal,
    disk: Disk,
    failed: Cell<bool>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Identity {
    device: u64,
    inode: u64,
    owner: u32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    identity: Identity,
    size: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Disk {
    data: FileStamp,
    witness: FileStamp,
    witness_digest: Hash,
    rollback: [Option<FileStamp>; 2],
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Seal {
    version: i64,
    instance: [u8; 16],
    pin: String,
    lock: Identity,
    revision: i64,
    snapshot: Option<Hash>,
    history: Hash,
}

struct Folder {
    path: PathBuf,
    identity: Identity,
    rollback: PathBuf,
    wal: PathBuf,
    shm: PathBuf,
}

struct Paths {
    local: Folder,
    independent: Folder,
    data: PathBuf,
    evidence: PathBuf,
    lease: PathBuf,
    data_id: Identity,
    evidence_id: Identity,
    lease_id: Identity,
}

#[derive(Clone, Copy)]
struct Audit<'a> {
    at: i64,
    actor: &'a str,
    action: &'a str,
}

#[derive(Clone, Copy)]
struct Journal<'a> {
    binding: &'a str,
    body: &'a [u8],
    digest: Hash,
}

impl<'a> Journal<'a> {
    fn new(binding: &'a str, body: &'a [u8]) -> Self {
        Self { binding, body, digest: hash(body) }
    }
}

fn unavailable() -> io::Error {
    io::Error::other("Shared chat storage is unavailable. Check the protected store and its current independent authority record.")
}

fn storage(_: impl std::error::Error) -> io::Error {
    unavailable()
}

fn ensure(condition: bool) -> io::Result<()> {
    if condition { Ok(()) } else { Err(unavailable()) }
}

#[cfg(target_os = "linux")]
fn inspect(meta: Metadata, directory: bool) -> io::Result<FileStamp> {
    use std::os::unix::fs::MetadataExt;

    ensure(meta.mode() & 0o077 == 0 && meta.ino() != 0)?;
    ensure(if directory { meta.is_dir() } else { meta.is_file() && meta.nlink() == 1 })?;
    Ok(FileStamp {
        identity: Identity { device: meta.dev(), inode: meta.ino(), owner: meta.uid() },
        size: meta.len(),
        modified: (meta.mtime(), meta.mtime_nsec()),
        changed: (meta.ctime(), meta.ctime_nsec()),
    })
}

#[cfg(not(target_os = "linux"))]
fn inspect(_: Metadata, _: bool) -> io::Result<FileStamp> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "Shared chat storage is not supported on this host."))
}

fn absent(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        _ => Err(unavailable()),
    }
}

fn private_file(path: &Path, create: bool, writable: bool) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(writable).create_new(create);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    // Inspect before opening: an unexpected FIFO or device must not block or
    // acquire a special handle. Then prove the opened file is the same inode.
    let before = if create { None } else { Some(inspect(fs::symlink_metadata(path)?, false)?) };
    let file = options.open(path)?;
    let opened = inspect(file.metadata()?, false)?;
    ensure(before.is_none_or(|stamp| stamp == opened) && inspect(fs::symlink_metadata(path)?, false)? == opened)?;
    Ok(file)
}

impl Folder {
    fn open(path: &Path) -> io::Result<Self> {
        let path = std::path::absolute(path)?;
        ensure(!path.components().any(|part| part == Component::ParentDir))?;
        let identity = inspect(fs::symlink_metadata(&path)?, true)?.identity;
        let folder = Self {
            rollback: path.join(ROLLBACK), wal: path.join(WAL), shm: path.join(SHM), path, identity,
        };
        folder.verify()?;
        Ok(folder)
    }

    fn verify(&self) -> io::Result<()> {
        ensure(inspect(fs::symlink_metadata(&self.path)?, true)?.identity == self.identity
            && self.path.canonicalize()? == self.path)
    }

    fn file(&self, path: &Path) -> io::Result<FileStamp> {
        let stamp = inspect(fs::symlink_metadata(path)?, false)?;
        ensure(stamp.identity.owner == self.identity.owner)?;
        Ok(stamp)
    }

    fn sidecars(&self) -> io::Result<Option<FileStamp>> {
        absent(&self.wal)?;
        absent(&self.shm)?;
        match self.file(&self.rollback) {
            Ok(stamp) => Ok(Some(stamp)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn inert_journal(&self, stamp: Option<FileStamp>) -> io::Result<()> {
        let Some(stamp) = stamp else { return Ok(()); };
        // SQLite may leave an empty or zero-header journal after a process
        // dies before flushing dirty pages. SQLite has already attempted
        // recovery; do not erase remaining evidence or adopt a hot journal.
        let mut file = private_file(&self.rollback, false, false)?;
        let mut marker = [0; 8];
        file.read_exact(&mut marker[..stamp.size.min(8) as usize])?;
        ensure(marker == [0; 8] && inspect(file.metadata()?, false)? == stamp)
    }
}

struct Lease(File);

impl Drop for Lease {
    fn drop(&mut self) {
        // A concurrent child launch can inherit the descriptor until exec.
        // Close alone left 43/8000 immediate reopens busy; unlock left none.
        let _ = self.0.unlock();
    }
}

impl Paths {
    fn prepare(local: Folder, independent: Folder, create: bool) -> io::Result<(Self, File, Lease)> {
        ensure(!local.path.starts_with(&independent.path) && !independent.path.starts_with(&local.path)
            && local.identity != independent.identity && local.identity.owner == independent.identity.owner)?;

        let data = local.path.join(DATABASE);
        let evidence = independent.path.join(DATABASE);
        let lease = independent.path.join(LOCK);
        let local_rollback = local.sidecars()?;
        let independent_rollback = independent.sidecars()?;
        if create {
            ensure(local_rollback.is_none() && independent_rollback.is_none())?;
            absent(&data)?;
            absent(&evidence)?;
        }
        let lock = private_file(&lease, create, true)?;
        lock.try_lock().map_err(|error| match error {
            TryLockError::WouldBlock => io::Error::new(io::ErrorKind::AddrInUse, "Shared chat storage is already in use."),
            TryLockError::Error(error) => error,
        })?;
        let lock = Lease(lock);
        let lease_id = independent.file(&lease)?.identity;
        ensure(inspect(lock.0.metadata()?, false)?.identity == lease_id)?;
        // Standard File::try_lock blocked both a second Rust process and
        // flock(1), and released after SIGKILL on the qualified Linux lane.
        // Also refuse on a filesystem where this process sees an inert lock.
        let contender = private_file(&lease, false, true)?;
        ensure(inspect(contender.metadata()?, false)?.identity == lease_id
            && matches!(contender.try_lock(), Err(TryLockError::WouldBlock)))?;
        if create {
            // Failed provisioning deliberately leaves the lease as evidence.
            lock.0.sync_all()?;
            File::open(&independent.path)?.sync_all()?;
            private_file(&data, true, true)?.sync_all()?;
        }
        let witness = private_file(&evidence, create, create)?;
        let paths = Self {
            data_id: local.file(&data)?.identity,
            evidence_id: independent.file(&evidence)?.identity,
            lease_id,
            data,
            evidence,
            lease,
            local,
            independent,
        };
        paths.identities()?;
        ensure(inspect(witness.metadata()?, false)?.identity == paths.evidence_id)?;
        Ok((paths, witness, lock))
    }

    fn identities(&self) -> io::Result<(FileStamp, FileStamp)> {
        self.local.verify()?;
        self.independent.verify()?;
        ensure(self.independent.file(&self.lease)?.identity == self.lease_id)?;
        let data = self.local.file(&self.data)?;
        let witness = self.independent.file(&self.evidence)?;
        ensure(data.identity == self.data_id && witness.identity == self.evidence_id)?;
        Ok((data, witness))
    }

    fn disk(&self, witness: &File, expected: Option<Disk>) -> io::Result<Disk> {
        let rollback = [self.local.sidecars()?, self.independent.sidecars()?];
        let (data, evidence) = self.identities()?;
        if let Some(disk) = expected {
            ensure((disk.data, disk.witness, disk.rollback) == (data, evidence, rollback))?;
        } else {
            self.local.inert_journal(rollback[0])?;
            self.independent.inert_journal(rollback[1])?;
        }
        let witness_digest = witness_digest(witness, evidence)?;
        ensure(self.identities()? == (data, evidence))?;
        Ok(Disk { data, witness: evidence, witness_digest, rollback })
    }
}

fn witness_digest(mut file: &File, expected: FileStamp) -> io::Result<Hash> {
    ensure(expected.size > 0 && expected.size <= MAX_WITNESS)?;
    ensure(inspect(file.metadata()?, false)? == expected)?;
    file.seek(SeekFrom::Start(0))?;
    let mut scratch = [0; 4096];
    let mut left = expected.size as usize;
    let mut digest = Context::new(&SHA256);
    while left != 0 {
        let len = left.min(scratch.len());
        file.read_exact(&mut scratch[..len])?;
        digest.update(&scratch[..len]);
        left -= len;
    }
    ensure(inspect(file.metadata()?, false)? == expected)?;
    Ok(finish(digest))
}

fn configure(db: &Connection, schema: &str) -> io::Result<()> {
    // Do not convert an existing database from WAL or any other mode. Every
    // participant must already be a persistent disk database in DELETE mode.
    let mode: String = db.pragma_query_value(Some(schema), "journal_mode", |row| row.get(0)).map_err(storage)?;
    ensure(mode == "delete")?;
    db.pragma_update(Some(schema), "synchronous", "EXTRA").map_err(storage)?;
    let sync: i64 = db.pragma_query_value(Some(schema), "synchronous", |row| row.get(0)).map_err(storage)?;
    ensure(sync == 3)
}

fn open_connection(paths: &Paths) -> io::Result<Connection> {
    ensure(paths.independent.file(&paths.evidence)?.size <= MAX_WITNESS)?;
    let db = Connection::open_with_flags_and_vfs(
        &paths.evidence, OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW, "unix",
    ).map_err(storage)?;
    db.busy_timeout(Duration::ZERO).map_err(storage)?;
    let durable = db.query_row("SELECT NOT (
        sqlite_compileoption_used('NO_SYNC') OR sqlite_compileoption_used('DISABLE_DIRSYNC') OR
        sqlite_compileoption_used('OMIT_DISKIO')
    )", [], |row| row.get(0)).map_err(storage)?;
    ensure(durable)?;
    db.execute("ATTACH DATABASE ?1 AS protected", [paths.data.to_str().ok_or_else(unavailable)?]).map_err(storage)?;
    configure(&db, "main")?;
    configure(&db, "protected")?;
    db.execute_batch("PRAGMA foreign_keys = ON; PRAGMA trusted_schema = OFF;").map_err(storage)?;
    paths.identities()?;
    Ok(db)
}

fn finish(ctx: Context) -> Hash {
    ctx.finish().as_ref().try_into().expect("SHA-256 digest length")
}

fn hash(value: &[u8]) -> Hash {
    digest::digest(&SHA256, value).as_ref().try_into().expect("SHA-256 digest length")
}

fn history_hash(previous: Hash, revision: i64, audit: Audit<'_>, journal: Option<(&str, Hash)>) -> Hash {
    fn part(ctx: &mut Context, bytes: &[u8]) {
        ctx.update(&(bytes.len() as u64).to_be_bytes());
        ctx.update(bytes);
    }
    let mut ctx = Context::new(&SHA256);
    ctx.update(&previous);
    ctx.update(&revision.to_be_bytes());
    ctx.update(&audit.at.to_be_bytes());
    part(&mut ctx, audit.actor.as_bytes());
    part(&mut ctx, audit.action.as_bytes());
    if let Some((binding, value)) = journal {
        ctx.update(&[1]);
        part(&mut ctx, binding.as_bytes());
        ctx.update(&value);
    } else {
        ctx.update(&[0]);
    }
    finish(ctx)
}

fn verify(db: &Connection, paths: &Paths, pin: &str) -> io::Result<Seal> {
    let encoded: Vec<u8> = db.query_row("SELECT body FROM main.seal WHERE singleton = 1", [], |row| row.get(0))
        .map_err(storage)?;
    let seal: Seal = serde_json::from_slice(&encoded).map_err(storage)?;
    let same = db.query_row("SELECT body FROM protected.seal WHERE singleton = 1", [], |row| {
        Ok(row.get_ref(0)?.as_blob()? == encoded)
    }).map_err(storage)?;
    ensure(same)?;
    ensure(seal.version == VERSION && seal.pin == pin && seal.lock == paths.lease_id && seal.revision >= 0
        && (seal.revision == 0) == seal.snapshot.is_none())?;
    for schema in ["main", "protected"] {
        let check: String = db.pragma_query_value(Some(schema), "quick_check", |row| row.get(0)).map_err(storage)?;
        ensure(check == "ok")?;
    }
    let snapshot = db.query_row("SELECT body FROM protected.snapshot WHERE singleton = 1", [], |row| {
        Ok(hash(row.get_ref(0)?.as_blob()?))
    }).optional().map_err(storage)?;
    ensure(snapshot == seal.snapshot)?;

    let mut stmt = db.prepare("SELECT a.revision, a.at, a.actor, a.action, a.binding, a.journal_digest, j.body
        FROM protected.audit AS a LEFT JOIN protected.journal AS j USING (revision) ORDER BY a.revision").map_err(storage)?;
    let mut rows = stmt.query([]).map_err(storage)?;
    let mut history = [0; 32];
    let mut revision = 0_i64;
    while let Some(row) = rows.next().map_err(storage)? {
        revision = revision.checked_add(1).ok_or_else(unavailable)?;
        ensure(row.get::<_, i64>(0).map_err(storage)? == revision && revision <= seal.revision)?;
        let journal = match row.get_ref(4).map_err(storage)?.as_str_or_null().map_err(storage)? {
            Some(binding) => {
                let body = row.get_ref(6).map_err(storage)?.as_blob().map_err(storage)?;
                let expected = row.get_ref(5).map_err(storage)?.as_blob().map_err(storage)?;
                let actual = hash(body);
                ensure(expected == actual)?;
                Some((binding, actual))
            }
            None => {
                ensure(row.get_ref(5).map_err(storage)?.as_blob_or_null().map_err(storage)?.is_none()
                    && row.get_ref(6).map_err(storage)?.as_blob_or_null().map_err(storage)?.is_none())?;
                None
            }
        };
        let audit = Audit {
            at: row.get(1).map_err(storage)?,
            actor: row.get_ref(2).map_err(storage)?.as_str().map_err(storage)?,
            action: row.get_ref(3).map_err(storage)?.as_str().map_err(storage)?,
        };
        history = history_hash(history, revision, audit, journal);
    }
    ensure(revision == seal.revision && history == seal.history)?;
    let orphan: bool = db.query_row("SELECT EXISTS (SELECT 1 FROM protected.journal AS j
        WHERE NOT EXISTS (SELECT 1 FROM protected.audit AS a WHERE a.revision = j.revision))", [], |row| row.get(0))
        .map_err(storage)?;
    ensure(!orphan)?;
    Ok(seal)
}

impl Store {
    pub(super) fn create(root: &Path, authority: &Path, pin: &str) -> io::Result<Self> {
        Self::start(root, authority, pin, true)
    }

    pub(super) fn open(root: &Path, authority: &Path, pin: &str) -> io::Result<Self> {
        Self::start(root, authority, pin, false)
    }

    fn start(root: &Path, authority: &Path, pin: &str, create: bool) -> io::Result<Self> {
        ensure(!pin.is_empty() && pin.len() <= MAX_PIN)?;
        let (paths, witness, lock) = Paths::prepare(Folder::open(root)?, Folder::open(authority)?, create)?;
        let mut db = open_connection(&paths)?;
        if create {
            let initial = Seal {
                version: VERSION, instance: *Uuid::new_v4().as_bytes(), pin: pin.to_owned(), lock: paths.lease_id,
                revision: 0, snapshot: None, history: [0; 32],
            };
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(storage)?;
            tx.execute_batch(SCHEMA).map_err(storage)?;
            let encoded = serde_json::to_vec(&initial).map_err(storage)?;
            tx.execute("INSERT INTO main.seal VALUES (1, ?1)", [&encoded]).map_err(storage)?;
            tx.execute("INSERT INTO protected.seal VALUES (1, ?1)", [&encoded]).map_err(storage)?;
            paths.identities()?;
            tx.commit().map_err(storage)?;
            File::open(&paths.local.path)?.sync_all()?;
            File::open(&paths.independent.path)?.sync_all()?;
        }
        // Force rollback recovery on both database paths before recording the
        // bytes that the schema and history checks are about to validate.
        for sql in ["SELECT count(*) FROM main.sqlite_schema", "SELECT count(*) FROM protected.sqlite_schema"] {
            db.query_row(sql, [], |_| Ok(())).map_err(storage)?;
        }
        let disk = paths.disk(&witness, None)?;
        let seal = verify(&db, &paths, pin)?;
        ensure(paths.disk(&witness, Some(disk))? == disk)?;
        Ok(Self { db, witness, _lock: lock, paths, seal, disk, failed: Cell::new(false) })
    }

    // Use at the final handoff under the caller's revocation guard. There is
    // no SQLite query, transcript read, or wait here. Only the independently
    // owned, size-capped witness is read; path and file identities also detect
    // a replacement that happens to contain the exact same bytes.
    pub(super) fn current(&self) -> bool {
        if self.failed.get() { return false; }
        let ok = self.paths.disk(&self.witness, Some(self.disk)).is_ok_and(|disk| disk == self.disk);
        if !ok { self.failed.set(true); }
        ok
    }

    pub(super) fn read<T: DeserializeOwned + Default>(&self) -> io::Result<T> {
        ensure(self.current())?;
        let value = if self.seal.snapshot.is_some() {
            self.db.query_row("SELECT body FROM protected.snapshot WHERE singleton = 1", [], |row| {
                let value = row.get_ref(0)?.as_blob()?;
                Ok(serde_json::from_slice(value).map_err(storage))
            }).map_err(storage)??
        } else {
            T::default()
        };
        ensure(self.current())?;
        Ok(value)
    }

    pub(super) fn read_journal<J: DeserializeOwned>(&self, binding: &str) -> io::Result<Vec<J>> {
        ensure(self.current())?;
        let mut stmt = self.db.prepare("SELECT a.journal_digest, j.body FROM protected.audit AS a
            LEFT JOIN protected.journal AS j USING (revision) WHERE a.binding = ?1 ORDER BY a.revision")
            .map_err(storage)?;
        let mut rows = stmt.query([binding]).map_err(storage)?;
        let mut result = Vec::new();
        while let Some(row) = rows.next().map_err(storage)? {
            let expected = row.get_ref(0).map_err(storage)?.as_blob().map_err(storage)?;
            let body = row.get_ref(1).map_err(storage)?.as_blob().map_err(storage)?;
            ensure(expected == hash(body))?;
            result.push(serde_json::from_slice(body).map_err(storage)?);
        }
        ensure(self.current())?;
        Ok(result)
    }

    // The caller supplies only an opaque actor ID and a fixed action label.
    // Never put prompts, writer context, credentials or free text in audit.
    pub(super) fn commit<T: Serialize>(&mut self, state: &T, at: i64, actor: &str, action: &str) -> io::Result<()> {
        self.commit_inner(state, Audit { at, actor, action }, None)
    }

    pub(super) fn commit_with_journal<T: Serialize, J: Serialize>(
        &mut self, state: &T, at: i64, actor: &str, action: &str, binding: &str, row: &J,
    ) -> io::Result<()> {
        ensure(!binding.is_empty() && binding.len() <= MAX_LABEL)?;
        let row = serde_json::to_vec(row).map_err(storage)?;
        self.commit_inner(state, Audit { at, actor, action }, Some(Journal::new(binding, &row)))
    }

    fn commit_inner<T: Serialize>(&mut self, state: &T, audit: Audit<'_>, journal: Option<Journal<'_>>) -> io::Result<()> {
        ensure(!audit.actor.is_empty() && audit.actor.len() <= MAX_LABEL && !audit.action.is_empty()
            && audit.action.len() <= MAX_LABEL)?;
        let body = serde_json::to_vec(state).map_err(storage)?;
        let next = self.next_seal(&body, audit, journal)?;
        ensure(self.current())?;
        let result = (|| {
            let tx = self.db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(storage)?;
            stage(&tx, &next, &body, audit, journal)?;
            // A large snapshot may spill pages. Check the independent
            // evidence before touching its pages, even inside the transaction.
            let (_, evidence) = self.paths.identities()?;
            ensure(evidence == self.disk.witness && witness_digest(&self.witness, evidence)? == self.disk.witness_digest)?;
            update_seal(&tx, &next)?;
            self.paths.identities()?;
            tx.commit().map_err(storage)?;
            self.disk = self.paths.disk(&self.witness, None)?;
            self.seal = next;
            Ok(())
        })();
        if result.is_err() { self.failed.set(true); }
        result
    }

    fn next_seal(&self, body: &[u8], audit: Audit<'_>, journal: Option<Journal<'_>>) -> io::Result<Seal> {
        let revision = self.seal.revision.checked_add(1).ok_or_else(unavailable)?;
        Ok(Seal {
            revision,
            snapshot: Some(hash(body)),
            history: history_hash(self.seal.history, revision, audit, journal.map(|row| (row.binding, row.digest))),
            ..self.seal.clone()
        })
    }
}

fn stage(db: &Connection, seal: &Seal, body: &[u8], audit: Audit<'_>, journal: Option<Journal<'_>>) -> io::Result<()> {
    db.execute("INSERT INTO protected.snapshot VALUES (1, ?1)
        ON CONFLICT(singleton) DO UPDATE SET body = excluded.body", [body]).map_err(storage)?;
    let binding = journal.map(|row| row.binding);
    let journal_digest = journal.as_ref().map(|row| row.digest.as_slice());
    db.execute("INSERT INTO protected.audit VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![seal.revision, audit.at, audit.actor, audit.action, binding, journal_digest])
        .map_err(storage)?;
    if let Some(row) = journal {
        db.execute("INSERT INTO protected.journal VALUES (?1, ?2)", params![seal.revision, row.body]).map_err(storage)?;
    }
    Ok(())
}

fn update_seal(db: &Connection, seal: &Seal) -> io::Result<()> {
    let body = serde_json::to_vec(seal).map_err(storage)?;
    for sql in [
        "UPDATE protected.seal SET body = ?1 WHERE singleton = 1",
        "UPDATE main.seal SET body = ?1 WHERE singleton = 1",
    ] {
        ensure(db.execute(sql, [&body]).map_err(storage)? == 1)?;
    }
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
mod tests;
