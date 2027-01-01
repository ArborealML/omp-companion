use std::{
    collections::{HashMap, HashSet},
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use omp_core::workbench::*;
use ring::{
    digest::{SHA256, digest},
    rand::{SecureRandom as _, SystemRandom},
};
use rusqlite::{Connection, OptionalExtension as _, TransactionBehavior, params};
use uuid::Uuid;

mod drafts;
pub(super) use drafts::{AppliedDraft, ExpiredDrafts, draft_delivery_size, draft_request_size};

pub(super) const STALE: &str = "This workbench changed. Refresh it and try again.";
pub(super) const DENIED: &str = "This connection cannot access workbenches.";
const NO_ACCESS: &str = "This device does not have access to that workbench.";
const INVALID_CODE: &str = "This link code is not valid. Ask a member for a new code.";
const LAST_MEMBER: &str = "You cannot remove the last device from a workbench.";
const DELETE_SHARED: &str = "You can only delete a workbench if you are its only member.";
const DELETE_LAST: &str = "Create or join another workbench before you delete this one.";
const STORAGE_ERROR: &str = "The hub could not access its workbench database.";
const INVALID_LAYOUT: &str = "This workbench change is not valid.";
const INVALID_GROUP: &str = "A tab group must use open sessions in the same workspace.";
const LARGE_LAYOUT: &str = "This workbench layout is too large.";
const MAX_NAME_BYTES: usize = 120;
const MAX_ID_BYTES: usize = 4096;
const MAX_LAYOUT_BYTES: usize = 1024 * 1024;
const MAX_LAYOUT_ITEMS: usize = 2048;
const MAX_CHANGE_ITEMS: usize = 8192;
const MAX_WORKBENCHES: u32 = 128;
const MAX_MEMBERS: u32 = 256;
const CODE_TTL: Duration = Duration::from_secs(5 * 60);
const CODE_BYTES: usize = 16;
const CODE_LEN: usize = (CODE_BYTES * 8).div_ceil(6);

type CodeKey = [u8; 32];

pub(super) struct Store {
    db: Connection,
    paired: Option<Arc<HashSet<String>>>,
    // Only digests live here. Codes are never written to the database.
    codes: HashMap<CodeKey, PendingCode>,
}

#[derive(Debug)]
pub(super) struct Applied {
    pub(super) snapshot: Snapshot,
    pub(super) update: Option<Update>,
}

#[derive(Debug)]
pub(super) struct Update {
    bench: String,
    fallback: Option<String>,
    removed: Option<String>,
}

struct PendingCode {
    bench: String,
    expires: Instant,
}

enum CodeChange {
    None,
    Issue(String),
    Use(CodeKey),
    Invalidate,
}

impl Store {
    pub(super) fn open(path: &Path) -> Result<Self, String> {
        let mut db = sql(Connection::open(path))?;
        sql(db.execute_batch(
            "PRAGMA foreign_keys=ON;
            PRAGMA synchronous=FULL;",
        ))?;
        let tx = sql(db.transaction_with_behavior(TransactionBehavior::Immediate))?;
        sql(tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS benches (
                id TEXT PRIMARY KEY NOT NULL, name TEXT NOT NULL,
                revision INTEGER NOT NULL, layout BLOB NOT NULL,
                tabs INTEGER NOT NULL, projects INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS devices (
                id TEXT PRIMARY KEY NOT NULL, label TEXT NOT NULL, selected TEXT NOT NULL,
                FOREIGN KEY(id, selected) REFERENCES members(device, bench)
                    DEFERRABLE INITIALLY DEFERRED
            );
            CREATE TABLE IF NOT EXISTS members (
                device TEXT NOT NULL REFERENCES devices(id),
                bench TEXT NOT NULL REFERENCES benches(id),
                drafts INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY(device, bench)
            );
            CREATE INDEX IF NOT EXISTS members_by_bench ON members(bench, device);
            -- Other windows can still retry after an acknowledgement or a relink.
            -- Only deleting the device or workbench makes that impossible.
            CREATE TABLE IF NOT EXISTS edit_receipts (
                device TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
                bench TEXT NOT NULL REFERENCES benches(id) ON DELETE CASCADE,
                batch BLOB NOT NULL,
                PRIMARY KEY(device,bench,batch)
            ) WITHOUT ROWID;",
        ))?;
        let has_drafts: bool = sql(tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('members') WHERE name='drafts')",
            [],
            |row| row.get(0),
        ))?;
        if !has_drafts {
            sql(tx.execute_batch(
                "ALTER TABLE members ADD COLUMN drafts INTEGER NOT NULL DEFAULT 0;",
            ))?;
        }
        drafts::create_draft_tables(&tx)?;
        sql(tx.commit())?;
        Ok(Self {
            db,
            paired: None,
            codes: HashMap::new(),
        })
    }

    // The registry also supports revocation while the hub is stopped. Reconcile
    // on first access and after each registry change, before counting members.
    pub(super) fn reconcile_devices(&mut self, ids: &Arc<HashSet<String>>) -> Result<(), String> {
        if self
            .paired
            .as_ref()
            .is_some_and(|old| Arc::ptr_eq(old, ids))
        {
            return Ok(());
        }
        let tx = sql(self.db.transaction())?;
        let mut removed = Vec::new();
        {
            let mut stmt = sql(tx.prepare("SELECT id FROM devices"))?;
            let mut rows = sql(stmt.query([]))?;
            while let Some(row) = sql(rows.next())? {
                let id: String = sql(row.get(0))?;
                if !ids.contains(&id) {
                    removed.push(id);
                }
            }
        }
        let mut affected = HashSet::<String>::new();
        for id in removed {
            let mut stmt = sql(tx.prepare("SELECT bench FROM members WHERE device=?1"))?;
            let mut rows = sql(stmt.query([&id]))?;
            while let Some(row) = sql(rows.next())? {
                affected.insert(sql(row.get(0))?);
            }
            sql(tx.execute("DELETE FROM members WHERE device=?1", [&id]))?;
            sql(tx.execute("DELETE FROM devices WHERE id=?1", [&id]))?;
        }
        for id in &affected {
            if member_count(&tx, id)? == 0 {
                sql(tx.execute("DELETE FROM benches WHERE id=?1", [id]))?;
            } else {
                bump(&tx, id)?;
            }
        }
        sql(tx.commit())?;
        self.codes.retain(|_, code| !affected.contains(&code.bench));
        self.paired = Some(ids.clone());
        Ok(())
    }

    pub(super) fn apply(
        &mut self,
        actor: &Device,
        selected: &str,
        revision: u64,
        action: &Action,
        groups_valid: bool,
        allowed: impl Fn() -> bool,
    ) -> Result<Applied, String> {
        if !allowed() {
            return Err(DENIED.into());
        }
        let tx = sql(self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate))?;
        let state: Option<(String, i64)> = sql(tx
            .query_row(
                "SELECT d.selected, b.revision FROM devices d JOIN benches b ON b.id=d.selected
                    WHERE d.id=?1",
                [&actor.id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional())?;
        let reading = matches!(action, Action::Read);
        // A reconnect may have lost a successful edit receipt. Return the latest
        // layout without applying that edit over newer changes from another device.
        let receipt = match action {
            Action::Edit { batch, .. } => Some(Uuid::parse_str(batch).map_err(|_| INVALID_LAYOUT)?),
            _ => None,
        };
        if let Some(id) = receipt
            && state.as_ref().is_some_and(|(id, _)| id == selected)
            && sql(tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM edit_receipts WHERE device=?1 AND bench=?2 AND batch=?3)",
                params![actor.id, selected, id.as_bytes()], |row| row.get::<_, bool>(0)
            ))?
        {
            return Ok(Applied { snapshot: snapshot(&tx, &actor.id, None)?, update: None });
        }
        let mut layout = None;
        let current = match state {
            Some((id, rev))
                if reading || (id == selected && i64::try_from(revision).ok() == Some(rev)) =>
            {
                id
            }
            None if reading => {
                let empty = Layout::default();
                let id = create(&tx, "Daily", &empty)?;
                sql(tx.execute(
                    "INSERT INTO devices(id,label,selected) VALUES(?1,?2,?3)",
                    params![actor.id, actor.label, id],
                ))?;
                add_member(&tx, &actor.id, &id)?;
                layout = Some(empty);
                id
            }
            _ => return Err(STALE.into()),
        };
        let codes = &mut self.codes;
        let now = Instant::now();
        codes.retain(|_, code| code.expires > now);
        let mut code_change = CodeChange::None;
        let mut changed = false;
        let mut fallback = None;
        let mut removed = None;
        match action {
            Action::Read => {}
            Action::Drafts { enabled } => {
                changed = sql(tx.execute(
                    "UPDATE members SET drafts=?3 WHERE device=?1 AND bench=?2 AND drafts<>?3",
                    params![actor.id, current, enabled],
                ))? != 0;
                if changed {
                    bump(&tx, &current)?;
                }
            }
            Action::IssueCode => {
                let mut random = [0; CODE_BYTES];
                SystemRandom::new()
                    .fill(&mut random)
                    .map_err(|_| "The hub could not generate a link code.".to_owned())?;
                code_change = CodeChange::Issue(URL_SAFE_NO_PAD.encode(random));
            }
            Action::Create { name, duplicate } => {
                let name = name_for(name)?;
                check_workbench_limit(&tx, &actor.id)?;
                let next = if *duplicate {
                    load_layout(&tx, &current)?
                } else {
                    Layout::default()
                };
                let id = create(&tx, name, &next)?;
                add_member(&tx, &actor.id, &id)?;
                select(&tx, &actor.id, &id)?;
                layout = Some(next);
                changed = true;
            }
            Action::Switch { id } => {
                if id != &current {
                    if !is_member(&tx, &actor.id, id)? {
                        return Err(NO_ACCESS.into());
                    }
                    select(&tx, &actor.id, id)?;
                    bump(&tx, id)?;
                    changed = true;
                }
            }
            Action::Rename { name } => {
                changed = sql(tx.execute(
                    "UPDATE benches SET name=?2, revision=revision+1 WHERE id=?1 AND name<>?2",
                    params![current, name_for(name)?],
                ))? != 0;
            }
            Action::Delete => {
                if member_count(&tx, &current)? != 1 {
                    return Err(DELETE_SHARED.into());
                }
                let next = alternative(&tx, &actor.id, &current)?.ok_or(DELETE_LAST)?;
                select(&tx, &actor.id, &next)?;
                // Like a switch, this must not make requests from a previous visit valid again.
                bump(&tx, &next)?;
                remove_member(&tx, &actor.id, &current)?;
                sql(tx.execute("DELETE FROM benches WHERE id=?1", [&current]))?;
                code_change = CodeChange::Invalidate;
                changed = true;
            }
            Action::Link { id, merge } => {
                let key = link_key(id)?;
                let target = &codes.get(&key).ok_or(INVALID_CODE)?.bench;
                if target == &current {
                    return Err("This device already uses that workbench.".into());
                }
                let joining = !is_member(&tx, &actor.id, target)?;
                if joining {
                    check_workbench_limit(&tx, &actor.id)?;
                    if member_count(&tx, target)? >= MAX_MEMBERS {
                        return Err("This workbench has too many devices.".into());
                    }
                    add_member(&tx, &actor.id, target)?;
                }
                select(&tx, &actor.id, target)?;
                if *merge {
                    let mut next = load_layout(&tx, target)?;
                    next.merge(&load_layout(&tx, &current)?);
                    // Saving the merge also advances the target revision for this switch.
                    save_layout(&tx, target, &next)?;
                    layout = Some(next);
                } else {
                    bump(&tx, target)?;
                }
                code_change = CodeChange::Use(key);
                changed = true;
            }
            Action::Unlink { device } => {
                if !is_member(&tx, device, &current)? {
                    return Err("That device is not a member of this workbench.".into());
                }
                if member_count(&tx, &current)? == 1 {
                    return Err(LAST_MEMBER.into());
                }
                let active: bool = sql(tx.query_row(
                    "SELECT selected=?2 FROM devices WHERE id=?1",
                    params![device, current],
                    |row| row.get(0),
                ))?;
                if active {
                    let next = if let Some(id) = alternative(&tx, device, &current)? {
                        bump(&tx, &id)?;
                        fallback = Some(id.clone());
                        id
                    } else {
                        let empty = Layout::default();
                        let id = create(&tx, "Daily", &empty)?;
                        add_member(&tx, device, &id)?;
                        if device == &actor.id {
                            layout = Some(empty);
                        }
                        id
                    };
                    select(&tx, device, &next)?;
                }
                remove_member(&tx, device, &current)?;
                bump(&tx, &current)?;
                code_change = CodeChange::Invalidate;
                removed = Some(device.clone());
                changed = true;
            }
            Action::Edit { changes, .. } => {
                validate_changes(changes)?;
                sql(tx.execute(
                    "INSERT INTO edit_receipts(device,bench,batch) VALUES(?1,?2,?3)",
                    params![actor.id, current, receipt.unwrap().as_bytes()],
                ))?;
                if !groups_valid {
                    return Err(INVALID_GROUP.into());
                }
                if !changes.is_empty() {
                    let mut next = load_layout(&tx, &current)?;
                    for change in changes {
                        let applied = next.apply(change);
                        if !applied
                            && let Change::Group { group } = change
                            && !next.groups.contains(group)
                        {
                            return Err(INVALID_GROUP.into());
                        }
                        changed |= applied;
                    }
                    if changed {
                        save_layout(&tx, &current, &next)?;
                    }
                    layout = Some(next);
                }
            }
        }
        let mut result = snapshot(&tx, &actor.id, layout)?;
        if let CodeChange::Use(key) = &code_change
            && codes
                .get(key)
                .is_none_or(|code| code.expires <= Instant::now())
        {
            return Err(INVALID_CODE.into());
        }
        if !allowed() {
            return Err(DENIED.into());
        }
        sql(tx.commit())?;
        match code_change {
            CodeChange::None => {}
            CodeChange::Issue(text) => {
                codes.retain(|_, code| code.bench != current);
                codes.insert(
                    code_key(&text),
                    PendingCode {
                        bench: current,
                        expires: Instant::now() + CODE_TTL,
                    },
                );
                result.code = Some(text);
                return Ok(Applied {
                    snapshot: result,
                    update: None,
                });
            }
            CodeChange::Use(key) => {
                codes.remove(&key);
            }
            CodeChange::Invalidate => codes.retain(|_, code| code.bench != current),
        }
        let update = changed.then(|| Update {
            bench: if removed.is_some() {
                current
            } else {
                result.selected.clone()
            },
            fallback,
            removed,
        });
        Ok(Applied {
            snapshot: result,
            update,
        })
    }

    pub(super) fn current(&self, device: &str) -> Result<Snapshot, String> {
        snapshot(&self.db, device, None)
    }

    pub(super) fn affected(&self, update: &Update) -> Result<Vec<String>, String> {
        let mut stmt = sql(self.db.prepare(
            "SELECT device FROM members WHERE bench=?1 OR bench=?2
             UNION SELECT ?3 WHERE ?3 IS NOT NULL",
        ))?;
        let mut rows = sql(stmt.query(params![update.bench, update.fallback, update.removed]))?;
        let mut devices = Vec::new();
        while let Some(row) = sql(rows.next())? {
            devices.push(sql(row.get(0))?);
        }
        Ok(devices)
    }
}

fn sql<T>(result: rusqlite::Result<T>) -> Result<T, String> {
    result.map_err(|_| STORAGE_ERROR.into())
}

fn code_key(code: &str) -> CodeKey {
    digest(&SHA256, code.as_bytes())
        .as_ref()
        .try_into()
        .expect("SHA-256 digest length")
}

fn link_key(code: &str) -> Result<CodeKey, String> {
    if code.len() != CODE_LEN
        || !code
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(INVALID_CODE.into());
    }
    Ok(code_key(code))
}

fn name_for(name: &str) -> Result<&str, String> {
    let name = name.trim();
    if name.is_empty() || name.len() > MAX_NAME_BYTES || name.chars().any(char::is_control) {
        return Err("Enter a workbench name of up to 120 bytes without control characters.".into());
    }
    Ok(name)
}

pub(super) fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= MAX_ID_BYTES && !id.contains('\0')
}

// Bound the memory kept by the admission queue before making a catalog or disk lookup.
pub(super) fn request_size(selected: &str, action: &Action) -> Result<(), String> {
    let (field, changes): (&str, &[Change]) = match action {
        Action::Read | Action::IssueCode | Action::Delete | Action::Drafts { .. } => ("", &[]),
        Action::Switch { id } | Action::Link { id, .. } | Action::Unlink { device: id } => {
            (id, &[])
        }
        Action::Create { name, .. } | Action::Rename { name } => (name, &[]),
        Action::Edit { changes, batch } => (batch, changes),
    };
    if selected.len() > MAX_ID_BYTES || field.len() > MAX_ID_BYTES {
        return Err(INVALID_LAYOUT.into());
    }
    let mut items = changes.len();
    if items > MAX_CHANGE_ITEMS {
        return Err(LARGE_LAYOUT.into());
    }
    let mut bytes = 0;
    for change in changes {
        bytes += match change {
            Change::Open { id }
            | Change::Close { id }
            | Change::Pin { id, .. }
            | Change::Ungroup { id } => id.len(),
            Change::RenameGroup { id, name } => id.len() + name.len(),
            Change::Assign { id, project, group } => {
                id.len() + project.len() + group.as_ref().map_or(0, String::len)
            }
            Change::Move { id, before } | Change::Project { path: id, before } => {
                id.len() + before.as_ref().map_or(0, String::len)
            }
            Change::Group { group } => {
                items += group.tabs.len();
                if items > MAX_CHANGE_ITEMS {
                    return Err(LARGE_LAYOUT.into());
                }
                group.id.len()
                    + group.project.len()
                    + group.name.len()
                    + group.tabs.iter().map(String::len).sum::<usize>()
            }
        };
        // Reordering can name each layout item twice: the item and its neighbor.
        if bytes > 2 * MAX_LAYOUT_BYTES {
            return Err(LARGE_LAYOUT.into());
        }
    }
    Ok(())
}

fn validate_changes(changes: &[Change]) -> Result<(), String> {
    for change in changes {
        let valid = match change {
            Change::Open { id }
            | Change::Close { id }
            | Change::Pin { id, .. }
            | Change::Ungroup { id } => valid_id(id),
            Change::RenameGroup { id, name } => valid_id(id) && valid_id(name),
            Change::Assign { id, project, group } => {
                valid_id(id) && valid_id(project) && group.as_deref().is_none_or(valid_id)
            }
            Change::Move { id, before } => valid_id(id) && before.as_deref().is_none_or(valid_id),
            Change::Project { path, before } => {
                valid_id(path) && before.as_deref().is_none_or(valid_id)
            }
            Change::Group { group } => {
                valid_id(&group.id)
                    && valid_id(&group.project)
                    && valid_id(&group.name)
                    && group.tabs.iter().all(|id| valid_id(id))
            }
        };
        if !valid {
            return Err(INVALID_LAYOUT.into());
        }
    }
    Ok(())
}

fn layout_bytes(layout: &Layout) -> Result<Vec<u8>, String> {
    if [
        layout.tabs.len(),
        layout.projects.len(),
        layout.pinned.len(),
        layout.pinned_sessions.len(),
        layout.groups.len(),
    ]
    .into_iter()
    .any(|n| n > MAX_LAYOUT_ITEMS)
    {
        return Err(LARGE_LAYOUT.into());
    }
    let bytes = serde_json::to_vec(layout).map_err(|_| INVALID_LAYOUT.to_owned())?;
    if bytes.len() > MAX_LAYOUT_BYTES {
        return Err(LARGE_LAYOUT.into());
    }
    Ok(bytes)
}

fn create(db: &Connection, name: &str, layout: &Layout) -> Result<String, String> {
    let id = Uuid::new_v4().to_string();
    sql(db.execute(
        "INSERT INTO benches(id,name,revision,layout,tabs,projects) VALUES(?1,?2,1,?3,?4,?5)",
        params![
            id,
            name,
            layout_bytes(layout)?,
            layout.tabs.len() as u32,
            layout.projects.len() as u32,
        ],
    ))?;
    Ok(id)
}

fn load_layout(db: &Connection, id: &str) -> Result<Layout, String> {
    sql(
        db.query_row("SELECT layout FROM benches WHERE id=?1", [id], |row| {
            let raw = row.get_ref(0)?.as_blob().map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    0,
                    rusqlite::types::Type::Blob,
                    Box::new(error),
                )
            })?;
            serde_json::from_slice(raw).map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    0,
                    rusqlite::types::Type::Blob,
                    Box::new(error),
                )
            })
        }),
    )
}

fn save_layout(db: &Connection, id: &str, layout: &Layout) -> Result<(), String> {
    sql(db.execute(
        "UPDATE benches SET layout=?2, tabs=?3, projects=?4, revision=revision+1 WHERE id=?1",
        params![
            id,
            layout_bytes(layout)?,
            layout.tabs.len() as u32,
            layout.projects.len() as u32,
        ],
    ))?;
    Ok(())
}

fn bump(db: &Connection, id: &str) -> Result<(), String> {
    sql(db.execute("UPDATE benches SET revision=revision+1 WHERE id=?1", [id]))?;
    Ok(())
}

fn is_member(db: &Connection, device: &str, id: &str) -> Result<bool, String> {
    sql(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM members WHERE device=?1 AND bench=?2)",
        [device, id],
        |row| row.get(0),
    ))
}

fn member_count(db: &Connection, id: &str) -> Result<u32, String> {
    sql(
        db.query_row("SELECT count(*) FROM members WHERE bench=?1", [id], |row| {
            row.get(0)
        }),
    )
}

fn check_workbench_limit(db: &Connection, device: &str) -> Result<(), String> {
    let count: u32 = sql(db.query_row(
        "SELECT count(*) FROM members WHERE device=?1",
        [device],
        |row| row.get(0),
    ))?;
    if count >= MAX_WORKBENCHES {
        return Err("This device has reached its workbench limit.".into());
    }
    Ok(())
}

fn add_member(db: &Connection, device: &str, id: &str) -> Result<(), String> {
    sql(db.execute(
        "INSERT INTO members(device,bench) VALUES(?1,?2)",
        [device, id],
    ))?;
    Ok(())
}

fn remove_member(db: &Connection, device: &str, id: &str) -> Result<(), String> {
    sql(db.execute(
        "DELETE FROM members WHERE device=?1 AND bench=?2",
        [device, id],
    ))?;
    Ok(())
}

fn alternative(db: &Connection, device: &str, current: &str) -> Result<Option<String>, String> {
    sql(db
        .query_row(
            "SELECT b.id FROM members m JOIN benches b ON b.id=m.bench
                WHERE m.device=?1 AND m.bench<>?2 ORDER BY b.name, b.id LIMIT 1",
            [device, current],
            |row| row.get(0),
        )
        .optional())
}

fn select(db: &Connection, device: &str, id: &str) -> Result<(), String> {
    sql(db.execute("UPDATE devices SET selected=?2 WHERE id=?1", [device, id]))?;
    Ok(())
}

fn snapshot(db: &Connection, device: &str, layout: Option<Layout>) -> Result<Snapshot, String> {
    let (selected, revision, drafts): (String, i64, bool) = sql(db.query_row(
        "SELECT d.selected,b.revision,m.drafts FROM devices d JOIN benches b ON b.id=d.selected
            JOIN members m ON m.device=d.id AND m.bench=d.selected WHERE d.id=?1",
        [device],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    ))?;
    let mut stmt = sql(db.prepare(
        "SELECT b.id,b.name,b.tabs,b.projects,d.id,d.label
            FROM members mine JOIN benches b ON b.id=mine.bench
            JOIN members m ON m.bench=b.id JOIN devices d ON d.id=m.device
            WHERE mine.device=?1 ORDER BY b.id<>?2,b.name,b.id,d.label,d.id",
    ))?;
    let mut rows = sql(stmt.query(params![device, selected]))?;
    let mut entries: Vec<Entry> = Vec::new();
    while let Some(row) = sql(rows.next())? {
        let id = sql(row.get_ref(0))?.as_str().map_err(|_| STORAGE_ERROR)?;
        let member = Device {
            id: sql(row.get(4))?,
            label: sql(row.get(5))?,
        };
        if let Some(entry) = entries.last_mut().filter(|entry| entry.id == id) {
            entry.devices.push(member);
        } else {
            entries.push(Entry {
                id: id.into(),
                name: sql(row.get(1))?,
                tabs: sql(row.get::<_, u32>(2))? as usize,
                projects: sql(row.get::<_, u32>(3))? as usize,
                devices: vec![member],
            });
        }
    }
    Ok(Snapshot {
        device: device.into(),
        entries,
        layout: match layout {
            Some(layout) => layout,
            None => load_layout(db, &selected)?,
        },
        selected,
        revision: revision.try_into().map_err(|_| STORAGE_ERROR)?,
        drafts,
        drafts_supported: true,
        code: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    struct Fixture {
        dir: tempfile::TempDir,
        store: Store,
    }

    impl Fixture {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let store = Store::open(&dir.path().join("workbenches.sqlite3")).unwrap();
            Self { dir, store }
        }

        fn read(&mut self, device: &Device) -> Snapshot {
            self.store
                .apply(device, "", 0, &Action::Read, true, || true)
                .unwrap()
                .snapshot
        }

        fn apply(
            &mut self,
            device: &Device,
            at: &Snapshot,
            action: Action,
        ) -> Result<Snapshot, String> {
            request_size(&at.selected, &action)?;
            self.store
                .apply(device, &at.selected, at.revision, &action, true, || true)
                .map(|applied| applied.snapshot)
        }

        fn issue(&mut self, device: &Device, at: &Snapshot) -> String {
            self.apply(device, at, Action::IssueCode)
                .unwrap()
                .code
                .unwrap()
        }
    }

    #[test]
    fn old_database_migrates_without_changing_members_or_enabling_drafts() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("workbenches.sqlite3");
        let actor = device("old-device");
        let bench = {
            let mut connection = Connection::open(&path).unwrap();
            let db = connection.transaction().unwrap();
            db.execute_batch(
                "CREATE TABLE benches (
                    id TEXT PRIMARY KEY NOT NULL, name TEXT NOT NULL,
                    revision INTEGER NOT NULL, layout BLOB NOT NULL,
                    tabs INTEGER NOT NULL, projects INTEGER NOT NULL
                );
                CREATE TABLE devices (
                    id TEXT PRIMARY KEY NOT NULL, label TEXT NOT NULL, selected TEXT NOT NULL,
                    FOREIGN KEY(id, selected) REFERENCES members(device, bench)
                        DEFERRABLE INITIALLY DEFERRED
                );
                CREATE TABLE members (
                    device TEXT NOT NULL REFERENCES devices(id),
                    bench TEXT NOT NULL REFERENCES benches(id),
                    PRIMARY KEY(device, bench)
                );",
            )
            .unwrap();
            let bench = create(
                &db,
                "Old bench",
                &Layout {
                    tabs: vec!["existing-tab".into()],
                    ..Layout::default()
                },
            )
            .unwrap();
            db.execute(
                "INSERT INTO devices(id,label,selected) VALUES(?1,?2,?3)",
                params![actor.id, actor.label, bench],
            )
            .unwrap();
            add_member(&db, &actor.id, &bench).unwrap();
            db.commit().unwrap();
            bench
        };
        let mut store = Store::open(&path).unwrap();
        let before = store.current(&actor.id).unwrap();
        assert_eq!(before.selected, bench);
        assert_eq!(before.layout.tabs, ["existing-tab"]);
        assert_eq!(before.entries[0].devices, [actor.clone()]);
        assert!(!before.drafts);
        let applied = store
            .apply(
                &actor,
                &bench,
                before.revision,
                &Action::Drafts { enabled: true },
                true,
                || true,
            )
            .unwrap();
        assert!(applied.snapshot.drafts);
        drop(store);
        let store = Store::open(&path).unwrap();
        assert_eq!(store.current(&actor.id).unwrap(), applied.snapshot);
    }

    fn device(id: &str) -> Device {
        Device {
            id: id.into(),
            label: id.into(),
        }
    }

    fn open(id: &str) -> Change {
        Change::Open { id: id.into() }
    }

    fn link(code: &str, merge: bool) -> Action {
        Action::Link {
            id: code.into(),
            merge,
        }
    }

    fn edit(changes: Vec<Change>) -> Action {
        Action::Edit {
            batch: Uuid::new_v4().to_string(),
            changes,
        }
    }

    fn switch(id: &str) -> Action {
        Action::Switch { id: id.into() }
    }

    fn unlink(device: &Device) -> Action {
        Action::Unlink {
            device: device.id.clone(),
        }
    }

    #[test]
    fn private_daily_persists_and_writes_require_the_current_revision() {
        let mut f = Fixture::new();
        let a = device("A");
        let b = device("B");
        let daily = f.read(&a);
        let modified = f.apply(&a, &daily, edit(vec![open("a")])).unwrap();
        assert_eq!(
            f.apply(&a, &daily, edit(vec![open("b")])).unwrap_err(),
            STALE,
        );
        let other = f.read(&b);
        assert_eq!(other.layout, Layout::default());
        assert!(other.entries.iter().all(|entry| entry.id != daily.selected));
        assert_eq!(
            f.apply(&b, &other, switch(&daily.selected)).unwrap_err(),
            NO_ACCESS,
        );
        let duplicate = f
            .apply(
                &a,
                &modified,
                Action::Create {
                    name: " Copy ".into(),
                    duplicate: true,
                },
            )
            .unwrap();
        assert_eq!(duplicate.entries[0].name, "Copy");
        let Fixture { dir, store } = f;
        drop(store);
        let mut reopened = Store::open(&dir.path().join("workbenches.sqlite3")).unwrap();
        assert_eq!(
            reopened
                .apply(&a, "", 0, &Action::Read, true, || true)
                .unwrap()
                .snapshot,
            duplicate,
        );
        assert_eq!(duplicate.layout.tabs, ["a"]);
    }

    #[test]
    fn retry_after_lost_receipt_does_not_close_a_remotely_reopened_grouped_tab() {
        retry_close(false, false);
    }

    #[test]
    fn retry_after_unlink_and_relink_preserves_the_newer_group() {
        retry_close(true, false);
    }

    #[test]
    fn retry_after_another_window_acknowledges_and_edits_preserves_the_newer_group() {
        retry_close(false, true);
    }

    fn retry_close(relink: bool, another_window: bool) {
        let mut f = Fixture::new();
        let a = device("Desktop");
        let b = device("Phone");
        let before = f.read(&a);
        let other = f.read(&b);
        let code = f.issue(&a, &before);
        let joined = f.apply(&b, &other, link(&code, false)).unwrap();
        let at = f.apply(&a, &joined, edit(vec![open("chat")])).unwrap();
        let close = edit(vec![Change::Close { id: "chat".into() }]);
        let closed = f.apply(&a, &at, close.clone()).unwrap();
        let closed = if relink {
            let remaining = f.apply(&b, &closed, unlink(&a)).unwrap();
            let code = f.issue(&b, &remaining);
            let fallback = f.read(&a);
            f.apply(&a, &fallback, link(&code, false)).unwrap()
        } else if another_window {
            let ack = f.apply(&a, &at, close.clone()).unwrap();
            f.apply(&a, &ack, edit(vec![open("second")])).unwrap()
        } else {
            closed
        };
        let updated = f
            .apply(
                &b,
                &closed,
                edit(vec![
                    open("chat"),
                    Change::Group {
                        group: Group {
                            id: "g".into(),
                            project: "/work".into(),
                            name: "Group".into(),
                            tabs: vec!["chat".into()],
                        },
                    },
                ]),
            )
            .unwrap();
        f.store = Store::open(&f.dir.path().join("workbenches.sqlite3")).unwrap();
        let result = f.apply(&a, &updated, close).unwrap();
        assert_eq!(result.layout, updated.layout);
        assert_eq!(result.revision, updated.revision);
    }

    #[test]
    fn authorized_merge_preserves_target_order_and_consumes_code_once() {
        let mut f = Fixture::new();
        let a = device("A");
        let b = device("B");
        let c = device("C");
        let daily_a = f.read(&a);
        let at_a = f
            .apply(&a, &daily_a, edit(vec![open("first"), open("shared")]))
            .unwrap();
        let code = f.issue(&a, &at_a);
        assert_eq!(f.read(&a).code, None);
        let daily_b = f.read(&b);
        let at_b = f
            .apply(
                &b,
                &daily_b,
                edit(vec![
                    open("second"),
                    open("shared"),
                    Change::Pin {
                        id: "second".into(),
                        project: false,
                        pinned: true,
                    },
                ]),
            )
            .unwrap();
        let calls = Cell::new(0);
        assert_eq!(
            f.store
                .apply(
                    &b,
                    &at_b.selected,
                    at_b.revision,
                    &link(&code, true),
                    true,
                    || {
                        calls.set(calls.get() + 1);
                        calls.get() == 1
                    }
                )
                .unwrap_err(),
            DENIED,
        );
        assert_eq!(f.read(&b), at_b);
        let joined = f.apply(&b, &at_b, link(&code, true)).unwrap();
        assert_eq!(joined.selected, at_a.selected);
        assert_eq!(joined.layout.tabs, ["first", "shared", "second"]);
        assert_eq!(joined.layout.pinned_sessions, ["second"]);
        assert_eq!(f.read(&a).layout, joined.layout);
        let at_c = f.read(&c);
        assert_eq!(
            f.apply(&c, &at_c, link(&code, false)).unwrap_err(),
            INVALID_CODE
        );
    }

    #[test]
    fn unlink_revokes_inactive_access_and_invalidates_codes() {
        let mut f = Fixture::new();
        let a = device("A");
        let b = device("B");
        let c = device("C");
        let daily_a = f.read(&a);
        let daily_b = f.read(&b);
        let code = f.issue(&a, &daily_a);
        let joined = f.apply(&b, &daily_b, link(&code, false)).unwrap();
        let code = f.issue(&b, &joined);
        let back = f.apply(&b, &joined, switch(&daily_b.selected)).unwrap();
        assert!(
            back.entries
                .iter()
                .any(|entry| entry.id == daily_a.selected)
        );
        let at_a = f.read(&a);
        f.apply(&a, &at_a, unlink(&b)).unwrap();
        let back = f.read(&b);
        assert!(
            back.entries
                .iter()
                .all(|entry| entry.id != daily_a.selected)
        );
        assert_eq!(
            f.apply(&b, &back, switch(&daily_a.selected)).unwrap_err(),
            NO_ACCESS,
        );
        let at_c = f.read(&c);
        assert_eq!(
            f.apply(&c, &at_c, link(&code, false)).unwrap_err(),
            INVALID_CODE
        );
    }

    #[test]
    fn removing_current_members_selects_a_fallback_but_keeps_the_last_member() {
        let mut f = Fixture::new();
        let a = device("A");
        let b = device("B");
        let daily_a = f.read(&a);
        let at_a = f.apply(&a, &daily_a, edit(vec![open("private")])).unwrap();
        let code = f.issue(&a, &at_a);
        let daily_b = f.read(&b);
        let home_b = f.apply(&b, &daily_b, edit(vec![open("local")])).unwrap();
        let joined = f.apply(&b, &home_b, link(&code, false)).unwrap();
        let shared = f.apply(&b, &joined, unlink(&a)).unwrap();
        let fallback = f.read(&a);
        assert_ne!(fallback.selected, daily_a.selected);
        assert_eq!(fallback.layout, Layout::default());
        assert_eq!(shared.layout.tabs, ["private"]);
        assert_eq!(f.apply(&b, &shared, unlink(&b)).unwrap_err(), LAST_MEMBER);
        let code = f.issue(&b, &shared);
        let at_a = f.apply(&a, &fallback, link(&code, false)).unwrap();
        let at_b = f.read(&b);
        f.apply(&a, &at_a, unlink(&b)).unwrap();
        let restored = f.read(&b);
        assert_ne!(restored.revision, home_b.revision);
        assert_eq!(restored.selected, home_b.selected);
        assert_eq!(restored.layout.tabs, ["local"]);
        assert_eq!(
            f.apply(&b, &at_b, edit(vec![open("late")])).unwrap_err(),
            STALE,
        );
    }

    #[test]
    fn delete_requires_another_accessible_bench_and_no_other_members() {
        let mut f = Fixture::new();
        let a = device("A");
        let b = device("B");
        let only = f.read(&a);
        let other = f.read(&b);
        let code = f.issue(&a, &only);

        assert_eq!(f.apply(&a, &only, Action::Delete).unwrap_err(), DELETE_LAST);
        assert_eq!(f.read(&a), only);
        let private = f
            .apply(
                &a,
                &only,
                Action::Create {
                    name: "Private".into(),
                    duplicate: false,
                },
            )
            .unwrap();
        assert_eq!(f.apply(&a, &only, Action::Delete).unwrap_err(), STALE);
        let at_a = f.apply(&a, &private, switch(&only.selected)).unwrap();
        let calls = Cell::new(0);
        assert_eq!(
            f.store
                .apply(
                    &a,
                    &at_a.selected,
                    at_a.revision,
                    &Action::Delete,
                    true,
                    || {
                        calls.set(calls.get() + 1);
                        calls.get() == 1
                    }
                )
                .unwrap_err(),
            DENIED,
        );
        assert_eq!(f.read(&a), at_a);

        let joined = f.apply(&b, &other, link(&code, false)).unwrap();
        let at_b = f.apply(&b, &joined, switch(&other.selected)).unwrap();
        let at_a = f.read(&a);
        assert_eq!(
            f.apply(&a, &at_a, Action::Delete).unwrap_err(),
            DELETE_SHARED
        );
        assert_eq!(f.read(&a), at_a);
        assert_eq!(f.read(&b), at_b);
    }

    #[test]
    fn delete_removes_the_bench_and_invalidates_only_its_link_code() {
        let mut f = Fixture::new();
        let a = device("A");
        let b = device("B");
        let daily = f.read(&a);
        let other = f.read(&b);
        let keep = f
            .apply(
                &a,
                &daily,
                Action::Create {
                    name: "Backup".into(),
                    duplicate: false,
                },
            )
            .unwrap();
        let keep = f.apply(&a, &keep, edit(vec![open("preserved")])).unwrap();
        let keep_code = f.issue(&a, &keep);
        let discard = f
            .apply(
                &a,
                &keep,
                Action::Create {
                    name: "Disposable".into(),
                    duplicate: false,
                },
            )
            .unwrap();
        let discard_code = f.issue(&a, &discard);

        let restored = f.apply(&a, &discard, Action::Delete).unwrap();
        assert_eq!(restored.selected, keep.selected);
        assert_eq!(restored.layout, keep.layout);
        assert_eq!(
            restored
                .entries
                .iter()
                .map(|entry| entry.id.as_str())
                .collect::<Vec<_>>(),
            [keep.selected.as_str(), daily.selected.as_str()],
        );
        assert_eq!(f.apply(&a, &keep, Action::Delete).unwrap_err(), STALE);
        assert_eq!(
            f.apply(&b, &other, link(&discard_code, false)).unwrap_err(),
            INVALID_CODE
        );
        assert_eq!(f.read(&b), other);
        let joined = f.apply(&b, &other, link(&keep_code, false)).unwrap();
        assert_eq!(joined.selected, keep.selected);
        let current = f.read(&a);

        let Fixture { dir, store } = f;
        drop(store);
        let reopened = Store::open(&dir.path().join("workbenches.sqlite3")).unwrap();
        assert_eq!(reopened.current(&a.id).unwrap(), current);
        let remaining: bool = reopened
            .db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM benches WHERE id=?1)",
                [&discard.selected],
                |row| row.get(0),
            )
            .unwrap();
        assert!(!remaining);
    }

    #[test]
    fn invalid_or_oversize_batches_do_not_advance_revision() {
        let mut f = Fixture::new();
        let a = device("A");
        let daily = f.read(&a);
        let malformed = edit(vec![open("early"), open("\0")]);
        assert_eq!(f.apply(&a, &daily, malformed).unwrap_err(), INVALID_LAYOUT);
        let changes = (0..300).map(|n| open(&format!("{n:04096}"))).collect();
        assert_eq!(
            f.apply(&a, &daily, edit(changes)).unwrap_err(),
            LARGE_LAYOUT
        );
        assert_eq!(f.read(&a), daily);
    }

    #[test]
    fn expired_replaced_and_nonpersisted_codes_cannot_link() {
        let mut f = Fixture::new();
        let a = device("A");
        let b = device("B");
        let daily_a = f.read(&a);
        let daily_b = f.read(&b);
        let old = f.issue(&a, &daily_a);
        let code = f.issue(&a, &daily_a);
        assert_eq!(
            f.apply(&b, &daily_b, link(&old, false)).unwrap_err(),
            INVALID_CODE
        );
        f.store.codes.get_mut(&code_key(&code)).unwrap().expires = Instant::now();
        assert_eq!(
            f.apply(&b, &daily_b, link(&code, false)).unwrap_err(),
            INVALID_CODE
        );
        let code = f.issue(&a, &daily_a);
        let Fixture { dir, store } = f;
        drop(store);
        let mut reopened = Store::open(&dir.path().join("workbenches.sqlite3")).unwrap();
        assert_eq!(
            reopened
                .apply(
                    &b,
                    &daily_b.selected,
                    daily_b.revision,
                    &link(&code, false),
                    true,
                    || true
                )
                .unwrap_err(),
            INVALID_CODE,
        );
    }
}
