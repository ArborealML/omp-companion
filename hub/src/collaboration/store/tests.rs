use super::*;
use std::{os::unix::fs::{DirBuilderExt, PermissionsExt, symlink}, process::Command};

const PIN: &str = "synthetic-hub-pin";
const ACTOR: &str = "actor-01";
const BINDING: &str = "binding-01";
const WORKER: &str = "OMP_TEST_SHARED_STORE_WORKER";
const ROOT: &str = "OMP_TEST_SHARED_STORE_ROOT";
const AUTHORITY: &str = "OMP_TEST_SHARED_STORE_AUTHORITY";

struct Fixture {
    _temp: tempfile::TempDir,
    local: PathBuf,
    independent: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let local = temp.path().join("collaboration");
        let independent = temp.path().join("independent");
        for dir in [&local, &independent] {
            fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
        }
        Self { _temp: temp, local, independent }
    }

    fn open(&self) -> io::Result<Store> {
        Store::open(&self.local, &self.independent, PIN)
    }

    fn create(&self) -> Store {
        Store::create(&self.local, &self.independent, PIN).unwrap()
    }

    fn child(&self, mode: &str, code: i32) {
        let test = concat!(module_path!(), "::isolated_process").split_once("::").unwrap().1;
        let result = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", test, "--nocapture"])
            .env(WORKER, mode).env(ROOT, &self.local).env(AUTHORITY, &self.independent)
            .output().unwrap();
        assert_eq!(result.status.code(), Some(code), "{}\n{}",
            String::from_utf8_lossy(&result.stdout), String::from_utf8_lossy(&result.stderr));
    }
}

#[test]
fn excludes_another_process_without_touching_personal_files() {
    let f = Fixture::new();
    let personal = f._temp.path().join("enrollment.sqlite3");
    fs::write(&personal, b"synthetic-personal-evidence").unwrap();
    let store = f.create();
    assert_eq!(f.open().err().unwrap().kind(), io::ErrorKind::AddrInUse);
    f.child("locked", 71);
    assert!(Store::create(&f.local, &f.independent, PIN).is_err());
    drop(store);
    f.child("open", 72);
    assert_eq!(fs::read(&personal).unwrap(), b"synthetic-personal-evidence");
}

#[test]
fn snapshot_and_scoped_writer_rows_survive_reopen_in_commit_order() {
    let f = Fixture::new();
    let mut store = f.create();
    assert_eq!(store.read::<u32>().unwrap(), 0);
    store.commit_with_journal(&1, 10, ACTOR, "writer-consumed", BINDING, &"prompt marker").unwrap();
    store.commit(&2, 11, ACTOR, "rights-changed").unwrap();
    store.commit_with_journal(&3, 11, ACTOR, "writer-final", "other-binding", &"foreign marker").unwrap();
    store.commit_with_journal(&4, 12, ACTOR, "writer-final", BINDING, &"answer marker").unwrap();
    drop(store);
    let store = f.open().unwrap();
    assert_eq!(store.read::<u32>().unwrap(), 4);
    assert_eq!(store.read_journal::<String>(BINDING).unwrap(), ["prompt marker", "answer marker"]);
    assert_eq!(store.read_journal::<String>("other-binding").unwrap(), ["foreign marker"]);
    let audit: (i64, String) = store.db.query_row("SELECT count(*), group_concat(action, ':')
        FROM (SELECT action FROM protected.audit ORDER BY revision)", [], |row| Ok((row.get(0)?, row.get(1)?))).unwrap();
    assert_eq!(audit, (4, "writer-consumed:rights-changed:writer-final:writer-final".into()));
}

#[test]
fn interrupted_write_rolls_back_and_lost_commit_reply_does_not_replay() {
    let f = Fixture::new();
    let mut store = f.create();
    store.commit_with_journal(&"published", 1, ACTOR, "writer-final", BINDING, &"original").unwrap();
    drop(store);

    for mode in ["staged", "aborted"] {
        f.child(mode, 73);
        assert!(f.local.join(ROLLBACK).exists());
        assert!(f.independent.join(ROLLBACK).exists());
        let store = f.open().unwrap();
        assert_eq!(store.read::<String>().unwrap(), "published");
        assert_eq!(store.read_journal::<String>(BINDING).unwrap(), ["original"]);
    }

    f.child("committed", 73);
    let store = f.open().unwrap();
    assert_eq!(store.read::<String>().unwrap(), "new snapshot");
    assert_eq!(store.read_journal::<String>(BINDING).unwrap(), ["original", "new reply"]);
}

#[test]
fn isolated_process() {
    let Ok(mode) = std::env::var(WORKER) else { return; };
    let local = PathBuf::from(std::env::var_os(ROOT).unwrap());
    let independent = PathBuf::from(std::env::var_os(AUTHORITY).unwrap());
    if mode == "locked" {
        assert_eq!(Store::open(&local, &independent, PIN).err().unwrap().kind(), io::ErrorKind::AddrInUse);
        std::process::exit(71);
    }
    let mut store = Store::open(&local, &independent, PIN).unwrap();
    if mode == "open" { std::process::exit(72); }
    let audit = Audit { at: 2, actor: ACTOR, action: "writer-final" };
    let reply = "new reply";
    match mode.as_str() {
        "staged" | "aborted" => {
            let count = if mode == "staged" { 1 } else { 1 << 15 };
            let snapshot = serde_json::to_vec(&"uncommitted".repeat(count)).unwrap();
            let row = serde_json::to_vec(reply).unwrap();
            let journal = Some(Journal::new(BINDING, &row));
            let next = store.next_seal(&snapshot, audit, journal).unwrap();
            let tx = store.db.transaction_with_behavior(TransactionBehavior::Immediate).unwrap();
            stage(&tx, &next, &snapshot, audit, journal).unwrap();
            update_seal(&tx, &next).unwrap();
            if mode == "aborted" {
                // Flush dirty pages to both databases to leave real rollback
                // journals, then exit without dropping any SQLite objects.
                tx.cache_flush().unwrap();
            }
            std::process::exit(73);
        }
        "committed" => {
            store.commit_with_journal(&"new snapshot", audit.at, audit.actor, audit.action, BINDING, &reply).unwrap();
            std::process::exit(73);
        }
        _ => panic!("unexpected test subprocess mode"),
    }
}

#[test]
fn old_protected_copy_cannot_replace_current_authority() {
    let f = Fixture::new();
    let mut store = f.create();
    store.commit(&"prior grant", 1, ACTOR, "grant-added").unwrap();
    let data = f.local.join(DATABASE);
    let old = fs::read(&data).unwrap();
    store.commit(&"revoked grant", 2, ACTOR, "grant-removed").unwrap();
    drop(store);
    fs::write(data, old).unwrap();
    assert!(f.open().is_err());
}

#[test]
fn missing_bad_or_replaced_evidence_does_not_reinitialize() {
    let f = Fixture::new();
    drop(f.create());
    let evidence = f.independent.join(DATABASE);
    let bytes = fs::read(&evidence).unwrap();
    assert!(Store::open(&f.local, &f.independent, "wrong-pin").is_err());
    fs::remove_file(&evidence).unwrap();
    assert!(f.open().is_err());
    assert!(!evidence.exists());
    assert!(Store::create(&f.local, &f.independent, PIN).is_err());
    let mut evidence_file = private_file(&evidence, true, true).unwrap();
    use std::io::Write;
    evidence_file.write_all(b"not a witness").unwrap();
    drop(evidence_file);
    assert!(f.open().is_err());
    fs::write(&evidence, &bytes).unwrap();
    let mut store = f.open().unwrap();
    let old = f.independent.join("previous.sqlite3");
    fs::rename(&evidence, &old).unwrap();
    fs::copy(&old, &evidence).unwrap();
    assert!(!store.current());
    assert!(store.commit(&"unauthorized", 1, ACTOR, "writer-final").is_err());
    fs::rename(&old, &evidence).unwrap();
    assert!(!store.current());
    drop(store);
    assert!(f.open().unwrap().read::<String>().unwrap().is_empty());
}

#[test]
fn replacing_the_lease_cannot_give_a_second_writer_access() {
    let f = Fixture::new();
    let store = f.create();
    let lease = f.independent.join(LOCK);
    let prior = f.independent.join("prior-lease");
    fs::rename(&lease, &prior).unwrap();
    private_file(&lease, true, true).unwrap();
    assert!(f.open().is_err());
    assert!(!store.current());
    drop(store);
    assert!(f.open().is_err());
    fs::rename(prior, lease).unwrap();
    assert!(f.open().unwrap().current());
}

#[test]
fn altered_and_truncated_writer_rows_cannot_return_partial_context() {
    for sql in [
        "UPDATE journal SET body = x'226368616e67656422' WHERE revision = 1",
        "DELETE FROM journal WHERE revision = 1",
        "DELETE FROM journal WHERE revision = 3",
        "DELETE FROM journal WHERE revision = 3; DELETE FROM audit WHERE revision = 3",
    ] {
        let f = Fixture::new();
        let mut store = f.create();
        store.commit_with_journal(&"first", 1, ACTOR, "writer-consumed", BINDING, &"first").unwrap();
        store.commit(&"rights", 2, ACTOR, "rights-changed").unwrap();
        store.commit_with_journal(&"last", 3, ACTOR, "writer-final", BINDING, &"last").unwrap();
        let editor = Connection::open(f.local.join(DATABASE)).unwrap();
        editor.execute_batch(sql).unwrap();
        drop(editor);
        assert!(store.read_journal::<String>(BINDING).is_err(), "{sql}");
        drop(store);
        assert!(f.open().is_err(), "{sql}");
    }
}

#[test]
fn requires_existing_disjoint_private_unlinked_directories() {
    let f = Fixture::new();
    let missing = f._temp.path().join("missing");
    assert!(Store::create(&missing, &f.independent, PIN).is_err());
    assert!(!missing.exists());
    let nested = f.local.join("nested");
    fs::DirBuilder::new().mode(0o700).create(&nested).unwrap();
    assert!(Store::create(&f.local, &nested, PIN).is_err());
    let link = f._temp.path().join("linked");
    symlink(&f.local, &link).unwrap();
    assert!(Store::create(&link.join("nested"), &f.independent, PIN).is_err());
    fs::set_permissions(&f.local, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(Store::create(&f.local, &f.independent, PIN).is_err());
    assert!(!f.local.join(DATABASE).exists());
    assert!(!f.independent.join(LOCK).exists());
}
