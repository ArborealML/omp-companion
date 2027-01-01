use super::{Error, Result, Scope};
use rusqlite::{Connection, ErrorCode, OpenFlags, params};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

const FILE: &str = "owner.sqlite";
const FRESH: i64 = 0;
const ISSUED: i64 = 1;
const EXITED: i64 = 2;

/// Store this independently of the owner directory and never infer it from a
/// path during recovery. SQLite locks the original inode, not its pathname.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::collaboration) struct OwnerIdentity {
    directory_dev: u64,
    directory_ino: u64,
    file_dev: u64,
    file_ino: u64,
}

#[derive(Clone)]
pub(in crate::collaboration) struct Owner {
    root: PathBuf,
    file: PathBuf,
    identity: OwnerIdentity,
}

impl Owner {
    /// Provision a new, dedicated session directory inside an existing trusted
    /// parent. On a partial creation error, leave it for local reconciliation;
    /// never open, adopt or replace an existing path here.
    pub(in crate::collaboration) fn create(path: &Path, scope: Scope) -> Result<Self> {
        if !path.is_absolute()
            || path.parent().is_none_or(|p| fs::canonicalize(p).as_deref().ok() != Some(p))
        {
            return Err(Error::Ownership);
        }
        create_storage(path)?;
        let file = path.join(FILE);
        let this = Self { root: path.into(), identity: identity(path, &file)?, file };
        let mut db = this.connect()?;
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        tx.execute_batch(
            "CREATE TABLE owner (
                singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
                binding TEXT NOT NULL, session TEXT NOT NULL, branch TEXT NOT NULL,
                generation INTEGER NOT NULL, policy INTEGER NOT NULL,
                phase INTEGER NOT NULL CHECK(phase BETWEEN 0 AND 2)
             ) STRICT",
        )?;
        tx.execute(
            "INSERT INTO owner VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                &*scope.binding.0.simple().encode_lower(&mut [0; 32]),
                &*scope.session.0.simple().encode_lower(&mut [0; 32]),
                &*scope.branch.0.simple().encode_lower(&mut [0; 32]),
                scope.generation.get(),
                scope.policy.get(),
                FRESH,
            ],
        )?;
        tx.commit()?;
        fs::File::open(path)?.sync_all()?;
        fs::File::open(path.parent().ok_or(Error::Ownership)?)?.sync_all()?;
        this.check()?;
        Ok(this)
    }

    pub(in crate::collaboration) fn open(path: &Path, expected: OwnerIdentity) -> Result<Self> {
        if !path.is_absolute() || fs::canonicalize(path).as_deref().ok() != Some(path) {
            return Err(Error::Ownership);
        }
        let this = Self { root: path.into(), file: path.join(FILE), identity: expected };
        this.check()?;
        Ok(this)
    }

    pub(in crate::collaboration) fn identity(&self) -> OwnerIdentity {
        self.identity
    }

    pub(super) fn file(&self) -> &Path {
        &self.file
    }

    fn check(&self) -> Result<()> {
        if identity(&self.root, &self.file)? != self.identity {
            return Err(Error::Ownership);
        }
        Ok(())
    }

    fn connect(&self) -> Result<Connection> {
        self.check()?;
        let db = Connection::open_with_flags(
            self.file(),
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        db.busy_timeout(Duration::ZERO)?;
        db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA synchronous=EXTRA;")?;
        if !db.query_row("PRAGMA journal_mode", [], |row| {
            Ok(row.get_ref(0)?.as_str().is_ok_and(|mode| mode == "delete"))
        })? {
            return Err(Error::Ownership);
        }
        self.check()?;
        Ok(db)
    }

    fn phase(db: &Connection, scope: Scope) -> Result<i64> {
        db.query_row(
            "SELECT phase FROM owner WHERE singleton=1 AND binding=?1 AND session=?2
             AND branch=?3 AND generation=?4 AND policy=?5",
            params![
                &*scope.binding.0.simple().encode_lower(&mut [0; 32]),
                &*scope.session.0.simple().encode_lower(&mut [0; 32]),
                &*scope.branch.0.simple().encode_lower(&mut [0; 32]),
                scope.generation.get(),
                scope.policy.get(),
            ],
            |row| row.get(0),
        )
        .map_err(|err| match err {
            rusqlite::Error::QueryReturnedNoRows => Error::Scope,
            err => err.into(),
        })
    }

    fn change(&self, scope: Scope, from: i64, to: i64, next: Scope) -> Result<()> {
        let mut db = self.connect()?;
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        if Self::phase(&tx, scope)? != from {
            return Err(Error::Held);
        }
        tx.execute(
            "UPDATE owner SET phase=?1, generation=?2, policy=?3 WHERE singleton=1",
            params![to, next.generation.get(), next.policy.get()],
        )?;
        self.check()?;
        tx.commit()?;
        // If the post-commit identity check fails, the caller must treat the
        // owner as held. A path with a new inode is not proof of release.
        self.check()
    }

    pub(in crate::collaboration) fn exit_recorded(&self, scope: Scope) -> Result<bool> {
        Ok(Self::phase(&self.connect()?, scope)? == EXITED)
    }

    pub(super) fn issue(&self, scope: Scope) -> Result<()> {
        self.change(scope, FRESH, ISSUED, scope)
    }

    pub(super) fn exited(&self, scope: Scope) -> Result<()> {
        self.change(scope, ISSUED, EXITED, scope)
    }

    /// The caller must first durably reconcile all work and fence the old
    /// generation. The ownership file separately requires observed exit.
    /// An issued generation without exit proof remains held across restart.
    pub(in crate::collaboration) fn advance(&self, previous: Scope, next: Scope) -> Result<()> {
        if previous.binding != next.binding
            || previous.session != next.session
            || previous.branch != next.branch
            || previous.generation.get().checked_add(1) != Some(next.generation.get())
        {
            return Err(Error::Scope);
        }
        self.change(previous, EXITED, FRESH, next)
    }

    /// The private channel verifies *who* redeemed the ticket; this separate
    /// SQLite connection verifies that the real writer acquired the lease.
    pub(super) fn require_lease(&self, scope: Scope) -> Result<()> {
        let db = self.connect()?;
        if Self::phase(&db, scope)? != ISSUED {
            return Err(Error::Held);
        }
        match db.execute_batch("BEGIN IMMEDIATE") {
            Err(err) if err.sqlite_error_code() == Some(ErrorCode::DatabaseBusy) => self.check(),
            Err(err) => Err(err.into()),
            Ok(()) => Err(Error::LeaseLost),
        }
    }
}

#[cfg(target_os = "linux")]
fn create_storage(path: &Path) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    fs::DirBuilder::new().mode(0o700).create(path)?;
    fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path.join(FILE))?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn identity(path: &Path, file: &Path) -> Result<OwnerIdentity> {
    use std::os::unix::fs::MetadataExt;
    let directory = fs::symlink_metadata(path).map_err(|_| Error::Ownership)?;
    let file = fs::symlink_metadata(file).map_err(|_| Error::Ownership)?;
    if !directory.is_dir() || directory.mode() & 0o077 != 0 || directory.ino() == 0
        || !file.is_file() || file.mode() & 0o077 != 0 || file.nlink() != 1 || file.ino() == 0
        || file.uid() != directory.uid()
    {
        return Err(Error::Ownership);
    }
    Ok(OwnerIdentity {
        directory_dev: directory.dev(), directory_ino: directory.ino(),
        file_dev: file.dev(), file_ino: file.ino(),
    })
}

#[cfg(not(target_os = "linux"))]
fn create_storage(_: &Path) -> Result<()> {
    Err(Error::Unsupported)
}

#[cfg(not(target_os = "linux"))]
fn identity(_: &Path, _: &Path) -> Result<OwnerIdentity> {
    Err(Error::Unsupported)
}
