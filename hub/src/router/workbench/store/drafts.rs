use std::{
    collections::HashSet,
    io::{self, Write},
    time::{SystemTime, UNIX_EPOCH},
};

use base64::{Engine as _, engine::general_purpose::STANDARD, write::EncoderWriter};
use omp_core::{
    drafts::{Action, Content, Event, File},
    protocol::{MAX_BYTES, UPLOAD_CHUNK},
    workbench::Device,
};
use rusqlite::{Connection, OptionalExtension as _, TransactionBehavior, params};
use serde::Serialize;
use uuid::Uuid;

use super::{DENIED, STORAGE_ERROR, Store, load_layout, sql, valid_id};

const TTL: i64 = 7 * 24 * 60 * 60;
const NO_ACCESS: &str = "Draft sync is not enabled for this session on this device.";
const NO_BLOB: &str = "This draft attachment is not available.";
const BAD_FILE: &str = "This draft attachment has an invalid name, ID, or size.";
const BAD_ID: &str = "This draft version has an invalid ID.";
const BAD_CHUNK: &str = "This draft attachment chunk does not match the upload.";
const LARGE_DRAFT: &str = "The draft response exceeds the 16 MiB transfer limit.";

pub(in crate::router::workbench) type ExpiredDrafts = HashSet<(String, String)>;

#[derive(Debug, PartialEq, Eq)]
pub(in crate::router::workbench) struct AppliedDraft {
    pub event: Event,
    pub changed: bool,
    pub expired: ExpiredDrafts,
    pub deliveries: Vec<String>,
}

pub(in crate::router::workbench) fn draft_request_size(
    selected: &str,
    session: &str,
    action: &Action,
) -> Result<(), String> {
    if !valid_id(selected) || !valid_id(session) {
        return Err(NO_ACCESS.into());
    }
    if let Action::Chunk { data, .. } = action
        && data.len() > UPLOAD_CHUNK.div_ceil(3) * 4
    {
        return Err(BAD_CHUNK.into());
    }
    Ok(())
}

pub(in crate::router::workbench) fn draft_delivery_size(
    selected: &str,
    session: &str,
    versions: &[String],
) -> Result<(), String> {
    if !valid_id(selected) || !valid_id(session) {
        return Err(NO_ACCESS.into());
    }
    // A composer has at most one acknowledged base and one in-flight successor.
    if !(1..=2).contains(&versions.len()) {
        return Err(BAD_ID.into());
    }
    for id in versions {
        version_id(id)?;
    }
    Ok(())
}

pub(super) fn create_draft_tables(db: &Connection) -> Result<(), String> {
    sql(db.execute_batch(
        "CREATE TABLE IF NOT EXISTS draft_saves (
            bench TEXT NOT NULL REFERENCES benches(id) ON DELETE CASCADE,
            session TEXT NOT NULL, id BLOB NOT NULL,
            PRIMARY KEY(bench, session, id)
        ) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS draft_heads (
            head INTEGER PRIMARY KEY, bench TEXT NOT NULL, session TEXT NOT NULL, id BLOB NOT NULL,
            saved INTEGER NOT NULL, version BLOB NOT NULL,
            UNIQUE(bench, session, id),
            FOREIGN KEY(bench, session, id) REFERENCES draft_saves(bench, session, id)
                ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS draft_heads_expiry ON draft_heads(saved);
        CREATE TABLE IF NOT EXISTS draft_blobs (
            blob INTEGER PRIMARY KEY, bench TEXT NOT NULL REFERENCES benches(id) ON DELETE CASCADE,
            session TEXT NOT NULL, id TEXT NOT NULL, owner TEXT NOT NULL, name TEXT NOT NULL,
            size INTEGER NOT NULL, image INTEGER NOT NULL, received INTEGER NOT NULL DEFAULT 0,
            shared INTEGER NOT NULL DEFAULT 0, touched INTEGER NOT NULL,
            UNIQUE(bench, session, id)
        );
        CREATE INDEX IF NOT EXISTS draft_blobs_expiry ON draft_blobs(touched);
        CREATE TABLE IF NOT EXISTS draft_chunks (
            blob INTEGER NOT NULL REFERENCES draft_blobs(blob) ON DELETE CASCADE,
            offset INTEGER NOT NULL, data BLOB NOT NULL,
            PRIMARY KEY(blob, offset)
        ) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS draft_refs (
            head INTEGER NOT NULL REFERENCES draft_heads(head) ON DELETE CASCADE,
            blob INTEGER NOT NULL REFERENCES draft_blobs(blob) ON DELETE CASCADE,
            PRIMARY KEY(head, blob)
        ) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS draft_refs_by_blob ON draft_refs(blob);
        CREATE TABLE IF NOT EXISTS draft_deliveries (
            command TEXT PRIMARY KEY NOT NULL,
            bench TEXT NOT NULL REFERENCES benches(id) ON DELETE CASCADE,
            session TEXT NOT NULL, device TEXT NOT NULL
        ) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS draft_deliveries_device
            ON draft_deliveries(bench, session, device);
        CREATE TABLE IF NOT EXISTS draft_delivery_versions (
            command TEXT NOT NULL REFERENCES draft_deliveries(command) ON DELETE CASCADE,
            id BLOB NOT NULL,
            PRIMARY KEY(command, id)
        ) WITHOUT ROWID;",
    ))
}

impl Store {
    pub(in crate::router::workbench) fn draft(
        &mut self,
        actor: &Device,
        selected: &str,
        session: &str,
        action: &Action,
        allowed: impl Fn() -> bool,
    ) -> Result<AppliedDraft, String> {
        self.draft_at(actor, selected, session, action, allowed, now()?)
    }

    fn draft_at(
        &mut self,
        actor: &Device,
        selected: &str,
        session: &str,
        action: &Action,
        allowed: impl Fn() -> bool,
        now: i64,
    ) -> Result<AppliedDraft, String> {
        if !allowed() {
            return Err(DENIED.into());
        }
        let tx = sql(self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate))?;
        allow_drafts(&tx, actor, selected, session)?;
        let deliveries = if matches!(action, Action::Read) {
            let mut query = sql(tx.prepare(
                "SELECT command FROM draft_deliveries
                 WHERE bench=?1 AND session=?2 AND device=?3 ORDER BY command",
            ))?;
            let commands =
                sql(query.query_map(params![selected, session, actor.id], |row| row.get(0)))?;
            sql(commands.collect::<rusqlite::Result<_>>())?
        } else {
            Vec::new()
        };
        let expired = expire(&tx, now)?;
        let draft = Draft {
            db: &tx,
            actor,
            bench: selected,
            session,
            now,
        };
        let (event, changed) = match action {
            Action::Read => (state(&tx, selected, session)?, false),
            Action::Begin { file } => (draft.begin(file)?, false),
            Action::Chunk { id, offset, data } => (draft.chunk(id, *offset, data)?, false),
            Action::Fetch { id, offset } => (draft.fetch(id, *offset)?, false),
            Action::Save {
                id,
                replaces,
                content,
            } => {
                let changed = draft.save(id, replaces, content)?;
                (state(&tx, selected, session)?, changed)
            }
            Action::Clear { versions } => {
                let changed = draft.remove_heads(versions, true)?;
                (state(&tx, selected, session)?, changed)
            }
        };
        if !allowed() {
            return Err(DENIED.into());
        }
        sql(tx.commit())?;
        Ok(AppliedDraft {
            event,
            changed,
            expired,
            deliveries,
        })
    }

    pub(in crate::router::workbench) fn bind_draft_delivery(
        &mut self,
        actor: &Device,
        selected: &str,
        session: &str,
        command: &str,
        versions: &[String],
        allowed: impl Fn() -> bool,
    ) -> Result<(), String> {
        if !allowed() {
            return Err(DENIED.into());
        }
        let tx = sql(self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate))?;
        allow_drafts(&tx, actor, selected, session)?;
        let inserted = sql(tx.execute(
            "INSERT INTO draft_deliveries(command,bench,session,device) VALUES(?1,?2,?3,?4)
                ON CONFLICT(command) DO NOTHING",
            params![command, selected, session, actor.id],
        ))?;
        if inserted == 0 {
            return Err("This message is already awaiting delivery confirmation.".into());
        }
        {
            let mut insert = sql(tx.prepare(
                "INSERT INTO draft_delivery_versions(command,id) VALUES(?1,?2)
                    ON CONFLICT(command,id) DO NOTHING",
            ))?;
            for id in versions {
                sql(insert.execute(params![command, version_id(id)?.as_bytes().as_slice()]))?;
            }
        }
        if !allowed() {
            return Err(DENIED.into());
        }
        sql(tx.commit())?;
        Ok(())
    }

    // Native command outcomes are authoritative even if the sender disconnected or opted out.
    pub(in crate::router::workbench) fn settle_draft_delivery(
        &mut self,
        session: &str,
        command: &str,
        succeeded: bool,
    ) -> Result<Option<String>, String> {
        let tx = sql(self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate))?;
        let Some(bench) = sql(tx
            .query_row(
                "SELECT bench FROM draft_deliveries WHERE command=?1 AND session=?2",
                params![command, session],
                |row| row.get::<_, String>(0),
            )
            .optional())?
        else {
            return Ok(None);
        };
        let changed = if succeeded {
            // Record even not-yet-saved IDs. A late save must neither recreate the delivered
            // draft nor remove a newer head listed in that save's replaces field.
            sql(tx.execute(
                "INSERT INTO draft_saves(bench,session,id)
                    SELECT ?1,?2,id FROM draft_delivery_versions WHERE command=?3
                    ON CONFLICT(bench,session,id) DO NOTHING",
                params![bench, session, command],
            ))?;
            sql(tx.execute(
                "DELETE FROM draft_heads WHERE bench=?1 AND session=?2 AND id IN
                    (SELECT id FROM draft_delivery_versions WHERE command=?3)",
                params![bench, session, command],
            ))? != 0
        } else {
            false
        };
        sql(tx.execute("DELETE FROM draft_deliveries WHERE command=?1", [command]))?;
        sql(tx.commit())?;
        Ok(changed.then_some(bench))
    }

    pub(in crate::router::workbench) fn cleanup_drafts(&mut self) -> Result<ExpiredDrafts, String> {
        let tx = sql(self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate))?;
        let expired = expire(&tx, now()?)?;
        sql(tx.commit())?;
        Ok(expired)
    }

    pub(in crate::router::workbench) fn draft_recipients(
        &self,
        bench: &str,
        session: &str,
    ) -> Result<HashSet<String>, String> {
        let mut stmt = sql(self.db.prepare(
            "SELECT d.id FROM members m JOIN devices d ON d.id=m.device
                WHERE m.bench=?1 AND m.drafts=1 AND d.selected=m.bench",
        ))?;
        let rows = sql(stmt.query_map([bench], |row| row.get(0)))?;
        let recipients = sql(rows.collect::<rusqlite::Result<HashSet<_>>>())?;
        if !recipients.is_empty()
            && !load_layout(&self.db, bench)?
                .tabs
                .iter()
                .any(|tab| tab == session)
        {
            return Ok(HashSet::new());
        }
        Ok(recipients)
    }

    pub(in crate::router::workbench) fn draft_state(
        &self,
        bench: &str,
        session: &str,
    ) -> Result<Event, String> {
        state(&self.db, bench, session)
    }
}

fn allow_drafts(db: &Connection, actor: &Device, bench: &str, session: &str) -> Result<(), String> {
    let opted_in: bool = sql(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM devices d JOIN members m
            ON m.device=d.id AND m.bench=d.selected
            WHERE d.id=?1 AND d.selected=?2 AND m.drafts=1)",
        params![actor.id, bench],
        |row| row.get(0),
    ))?;
    if !opted_in || !load_layout(db, bench)?.tabs.iter().any(|id| id == session) {
        return Err(NO_ACCESS.into());
    }
    Ok(())
}

fn record_save(db: &Connection, bench: &str, session: &str, id: Uuid) -> Result<bool, String> {
    sql(db.execute(
        "INSERT INTO draft_saves(bench,session,id) VALUES(?1,?2,?3)
            ON CONFLICT(bench,session,id) DO NOTHING",
        params![bench, session, id.as_bytes().as_slice()],
    ))
    .map(|rows| rows != 0)
}

fn now() -> Result<i64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| i64::try_from(duration.as_secs()).ok())
        .ok_or_else(|| STORAGE_ERROR.to_owned())
}

fn expire(db: &Connection, now: i64) -> Result<ExpiredDrafts, String> {
    let cutoff = now - TTL;
    let mut stmt =
        sql(db.prepare("DELETE FROM draft_heads WHERE saved<=?1 RETURNING bench,session"))?;
    let rows = sql(stmt.query_map([cutoff], |row| Ok((row.get(0)?, row.get(1)?))))?;
    let expired = sql(rows.collect::<rusqlite::Result<_>>())?;
    sql(db.execute(
        "DELETE FROM draft_blobs WHERE touched<=?1 AND NOT EXISTS(
            SELECT 1 FROM draft_refs WHERE draft_refs.blob=draft_blobs.blob)",
        [cutoff],
    ))?;
    Ok(expired)
}

struct Draft<'a> {
    db: &'a Connection,
    actor: &'a Device,
    bench: &'a str,
    session: &'a str,
    now: i64,
}

struct Blob {
    key: i64,
    owned: bool,
    shared: bool,
    size: i64,
    received: i64,
}

impl Blob {
    fn readable(&self) -> bool {
        // An edit based on a removed head can still reuse its published files until they expire.
        (self.owned || self.shared) && self.received == self.size
    }
}

#[derive(Serialize)]
struct StoredVersion<'a> {
    id: &'a str,
    author: &'a str,
    content: &'a Content,
}

impl Draft<'_> {
    fn save(&self, id: &str, replaces: &[String], content: &Content) -> Result<bool, String> {
        let id = version_id(id)?;
        // Keep only the opaque save ID after a version is gone. A retry must never recreate it,
        // even after its content and attachments expire.
        if !record_save(self.db, self.bench, self.session, id)? {
            return Ok(false);
        }
        self.remove_heads(replaces, false)?;
        let version = serde_json::to_vec(&StoredVersion {
            id: &id.to_string(),
            author: &self.actor.label,
            content,
        })
        .map_err(|_| STORAGE_ERROR.to_owned())?;
        let head: i64 = sql(self.db.query_row(
            "INSERT INTO draft_heads(bench,session,id,saved,version) VALUES(?1,?2,?3,?4,?5)
                RETURNING head",
            params![
                self.bench,
                self.session,
                id.as_bytes().as_slice(),
                self.now,
                version
            ],
            |row| row.get(0),
        ))?;
        if !content.files.is_empty() {
            let mut attach = sql(self.db.prepare(
                "INSERT INTO draft_refs(head,blob) VALUES(?1,?2)
                    ON CONFLICT(head,blob) DO NOTHING",
            ))?;
            for file in &content.files {
                let blob = self.blob(&file.id, Some(manifest(file)?))?;
                if !blob.readable() {
                    return Err(NO_BLOB.into());
                }
                sql(attach.execute(params![head, blob.key]))?;
            }
            sql(self.db.execute(
                "UPDATE draft_blobs SET shared=1,touched=max(touched,?2)
                    WHERE blob IN (SELECT blob FROM draft_refs WHERE head=?1)",
                params![head, self.now],
            ))?;
        }
        Ok(true)
    }

    fn remove_heads(&self, versions: &[String], tombstone: bool) -> Result<bool, String> {
        let mut changed = false;
        if !versions.is_empty() {
            let mut remove = sql(self
                .db
                .prepare("DELETE FROM draft_heads WHERE bench=?1 AND session=?2 AND id=?3"))?;
            for id in versions {
                let id = version_id(id)?;
                if tombstone {
                    record_save(self.db, self.bench, self.session, id)?;
                }
                changed |= sql(remove.execute(params![
                    self.bench,
                    self.session,
                    id.as_bytes().as_slice()
                ]))? != 0;
            }
        }
        Ok(changed)
    }

    fn begin(&self, file: &File) -> Result<Event, String> {
        let (name, size, image) = manifest(file)?;
        let created = sql(self.db.execute(
            "INSERT INTO draft_blobs(bench,session,id,owner,name,size,image,touched)
                VALUES(?1,?2,?3,?4,?5,?6,?7,?8)
                ON CONFLICT(bench,session,id) DO NOTHING",
            params![
                self.bench,
                self.session,
                file.id,
                self.actor.id,
                name,
                size,
                image,
                self.now
            ],
        ))?;
        if created != 0 {
            return self.offset(&file.id, 0);
        }
        let blob = self.blob(&file.id, Some((name, size, image)))?;
        if blob.owned {
            self.advance(blob.key, blob.received)?;
        } else if !blob.readable() {
            return Err(NO_BLOB.into());
        }
        self.offset(&file.id, blob.received)
    }

    fn chunk(&self, id: &str, offset: u64, data: &str) -> Result<Event, String> {
        let blob = self.blob(id, None)?;
        if !blob.owned {
            return Err(NO_BLOB.into());
        }
        let start = i64::try_from(offset).map_err(|_| BAD_CHUNK.to_owned())?;
        if start > blob.received || data.is_empty() || data.len() > UPLOAD_CHUNK.div_ceil(3) * 4 {
            return Err(BAD_CHUNK.into());
        }
        let bytes = STANDARD.decode(data).map_err(|_| BAD_CHUNK.to_owned())?;
        if bytes.is_empty() || bytes.len() > UPLOAD_CHUNK || bytes.len() as i64 > blob.size - start
        {
            return Err(BAD_CHUNK.into());
        }
        let end = start + bytes.len() as i64;
        let mut rest = bytes.as_slice();
        self.visit_bytes(blob.key, start, end.min(blob.received), |stored| {
            if !rest.starts_with(stored) {
                return Err(BAD_CHUNK.into());
            }
            rest = &rest[stored.len()..];
            Ok(())
        })?;
        if !rest.is_empty() {
            sql(self.db.execute(
                "INSERT INTO draft_chunks(blob,offset,data) VALUES(?1,?2,?3)",
                params![blob.key, blob.received, rest],
            ))?;
        }
        let received = blob.received.max(end);
        self.advance(blob.key, received)?;
        self.offset(id, received)
    }

    fn advance(&self, blob: i64, received: i64) -> Result<(), String> {
        sql(self.db.execute(
            "UPDATE draft_blobs SET received=?2,touched=max(touched,?3) WHERE blob=?1",
            params![blob, received, self.now],
        ))?;
        Ok(())
    }

    fn offset(&self, id: &str, offset: i64) -> Result<Event, String> {
        let event = Event::Offset {
            id: id.into(),
            offset: offset as u64,
        };
        frame_space(self.bench, self.session, &event)?;
        Ok(event)
    }

    fn fetch(&self, id: &str, offset: u64) -> Result<Event, String> {
        let blob = self.blob(id, None)?;
        let start = i64::try_from(offset).map_err(|_| NO_BLOB.to_owned())?;
        if !blob.readable() || start > blob.size {
            return Err(NO_BLOB.into());
        }
        let mut event = Event::Chunk {
            id: id.into(),
            offset,
            data: String::new(),
        };
        let room = frame_space(self.bench, self.session, &event)? / 4 * 3;
        let count = (blob.size - start).min(UPLOAD_CHUNK.min(room) as i64);
        if count == 0 && start != blob.size {
            return Err(LARGE_DRAFT.into());
        }
        let Event::Chunk { data, .. } = &mut event else {
            unreachable!()
        };
        if count != 0 {
            let mut encoded = Vec::with_capacity((count as usize).div_ceil(3) * 4);
            {
                let mut writer = EncoderWriter::new(&mut encoded, &STANDARD);
                self.visit_bytes(blob.key, start, start + count, |stored| {
                    writer
                        .write_all(stored)
                        .map_err(|_| STORAGE_ERROR.to_owned())
                })?;
                writer.finish().map_err(|_| STORAGE_ERROR.to_owned())?;
            }
            *data = String::from_utf8(encoded).map_err(|_| STORAGE_ERROR.to_owned())?;
        }
        Ok(event)
    }

    fn blob(&self, id: &str, manifest: Option<(&str, i64, bool)>) -> Result<Blob, String> {
        let (name, size, image) = match manifest {
            Some((name, size, image)) => (Some(name), Some(size), Some(image)),
            None => (None, None, None),
        };
        sql(self
            .db
            .query_row(
                "SELECT blob,owner=?4,shared,size,received FROM draft_blobs
                WHERE bench=?1 AND session=?2 AND id=?3
                  AND (?5 IS NULL OR (name=?5 AND size=?6 AND image=?7))",
                params![
                    self.bench,
                    self.session,
                    id,
                    self.actor.id,
                    name,
                    size,
                    image
                ],
                |row| {
                    Ok(Blob {
                        key: row.get(0)?,
                        owned: row.get(1)?,
                        shared: row.get(2)?,
                        size: row.get(3)?,
                        received: row.get(4)?,
                    })
                },
            )
            .optional())?
        .ok_or_else(|| NO_BLOB.to_owned())
    }

    fn visit_bytes(
        &self,
        blob: i64,
        start: i64,
        end: i64,
        mut visit: impl FnMut(&[u8]) -> Result<(), String>,
    ) -> Result<(), String> {
        if start == end {
            return Ok(());
        }
        // Seek to the chunk that contains start, then read only rows in the requested range.
        let mut select = sql(self.db.prepare(
            "SELECT offset,data FROM draft_chunks WHERE blob=?1 AND offset<?3 AND offset>=(
                SELECT offset FROM draft_chunks WHERE blob=?1 AND offset<=?2 ORDER BY offset DESC LIMIT 1
             ) ORDER BY offset",
        ))?;
        let mut rows = sql(select.query(params![blob, start, end]))?;
        let mut pos = start;
        while let Some(row) = sql(rows.next())? {
            let offset: i64 = sql(row.get(0))?;
            let bytes = sql(row.get_ref(1))?
                .as_blob()
                .map_err(|_| STORAGE_ERROR.to_owned())?;
            let skip = usize::try_from(pos - offset).map_err(|_| STORAGE_ERROR.to_owned())?;
            let bytes = bytes.get(skip..).ok_or_else(|| STORAGE_ERROR.to_owned())?;
            let count = bytes.len().min((end - pos) as usize);
            visit(&bytes[..count])?;
            pos += count as i64;
        }
        if pos != end {
            return Err(STORAGE_ERROR.into());
        }
        Ok(())
    }
}

fn state(db: &Connection, bench: &str, session: &str) -> Result<Event, String> {
    let mut versions = Vec::new();
    let mut remaining = frame_space(
        bench,
        session,
        &Event::State {
            versions: Vec::new(),
        },
    )?;
    let mut select = sql(
        db.prepare("SELECT version FROM draft_heads WHERE bench=?1 AND session=?2 ORDER BY id")
    )?;
    let mut rows = sql(select.query(params![bench, session]))?;
    while let Some(row) = sql(rows.next())? {
        let bytes = sql(row.get_ref(0))?
            .as_blob()
            .map_err(|_| STORAGE_ERROR.to_owned())?;
        // Count the stored JSON and separator before allocating the returned Version.
        remaining = remaining
            .checked_sub(bytes.len() + (!versions.is_empty()) as usize)
            .ok_or_else(|| LARGE_DRAFT.to_owned())?;
        versions.push(serde_json::from_slice(bytes).map_err(|_| STORAGE_ERROR.to_owned())?);
    }
    Ok(Event::State { versions })
}

fn frame_space(bench: &str, session: &str, event: &Event) -> Result<usize, String> {
    #[derive(Serialize)]
    struct Frame<'a> {
        #[serde(rename = "type")]
        kind: &'static str,
        request: &'static str,
        selected: &'a str,
        session: &'a str,
        event: &'a Event,
    }

    struct Length(usize);
    impl Write for Length {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0 += bytes.len();
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    // Reserve enough space for an escaped request on every reply. This also keeps
    // saved state readable if a later request has a longer ID than this one.
    let mut used = Length(6 * super::super::MAX_REQUEST);
    serde_json::to_writer(
        &mut used,
        &Frame {
            kind: "draft",
            request: "",
            selected: bench,
            session,
            event,
        },
    )
    .map_err(|_| STORAGE_ERROR.to_owned())?;
    MAX_BYTES
        .checked_sub(used.0)
        .ok_or_else(|| LARGE_DRAFT.to_owned())
}

fn manifest(file: &File) -> Result<(&str, i64, bool), String> {
    if file.id.is_empty()
        || file.name.trim().is_empty()
        || matches!(file.name.as_str(), "." | "..")
        || file
            .name
            .chars()
            .any(|c| matches!(c, '/' | '\\') || c.is_control())
    {
        return Err(BAD_FILE.into());
    }
    let size = i64::try_from(file.size).map_err(|_| BAD_FILE.to_owned())?;
    Ok((&file.name, size, file.image))
}

fn version_id(id: &str) -> Result<Uuid, String> {
    Uuid::parse_str(id).map_err(|_| BAD_ID.to_owned())
}

#[cfg(test)]
mod tests {
    use std::{cell::Cell, path::Path};

    use omp_core::{drafts::Version, workbench::Layout};

    use super::super::{add_member, create, select};
    use super::*;

    const START: i64 = 1_000_000;
    const SESSION: &str = "one";
    const OTHER: &str = "two";

    struct Fixture {
        store: Store,
        bench: String,
    }

    impl Fixture {
        fn new(devices: &[&Device]) -> Self {
            Self::open(Path::new(":memory:"), devices)
        }

        fn open(path: &Path, devices: &[&Device]) -> Self {
            let mut store = Store::open(path).unwrap();
            let tx = store.db.transaction().unwrap();
            let bench = create(
                &tx,
                "Shared",
                &Layout {
                    tabs: vec![SESSION.into(), OTHER.into()],
                    ..Layout::default()
                },
            )
            .unwrap();
            for device in devices {
                tx.execute(
                    "INSERT INTO devices(id,label,selected) VALUES(?1,?2,?3)",
                    params![device.id, device.label, bench],
                )
                .unwrap();
                add_member(&tx, &device.id, &bench).unwrap();
                tx.execute(
                    "UPDATE members SET drafts=1 WHERE device=?1 AND bench=?2",
                    params![device.id, bench],
                )
                .unwrap();
            }
            tx.commit().unwrap();
            Self { store, bench }
        }

        fn at(&mut self, actor: &Device, action: &Action, time: i64) -> Result<Event, String> {
            self.store
                .draft_at(actor, &self.bench, SESSION, action, || true, time)
                .map(|applied| applied.event)
        }

        fn act(&mut self, actor: &Device, action: &Action) -> Result<Event, String> {
            self.at(actor, action, START)
        }
    }

    fn device(id: &str) -> Device {
        Device {
            id: id.into(),
            label: format!("Device {id}"),
        }
    }

    fn id(n: u128) -> String {
        Uuid::from_u128(0x13f57497_532f_4eaa_8000_000000000000 | n).to_string()
    }

    fn save(n: u128, replaces: &[u128], text: &str, files: Vec<File>) -> Action {
        Action::Save {
            id: id(n),
            replaces: replaces.iter().copied().map(id).collect(),
            content: Content {
                text: text.into(),
                files,
            },
        }
    }

    fn state(event: Event) -> Vec<Version> {
        let Event::State { versions } = event else {
            panic!("expected draft state")
        };
        versions
    }

    fn file(size: u64) -> File {
        File {
            id: "attachment".into(),
            name: "notes.txt".into(),
            size,
            image: false,
        }
    }

    fn begin(file: &File) -> Action {
        Action::Begin { file: file.clone() }
    }

    fn chunk(file: &File, offset: u64, bytes: &[u8]) -> Action {
        Action::Chunk {
            id: file.id.clone(),
            offset,
            data: STANDARD.encode(bytes),
        }
    }

    fn fetch(file: &File, offset: u64) -> Action {
        Action::Fetch {
            id: file.id.clone(),
            offset,
        }
    }

    fn offset(file: &File, offset: u64) -> Event {
        Event::Offset {
            id: file.id.clone(),
            offset,
        }
    }

    #[test]
    fn concurrent_replacements_keep_both_until_the_exact_heads_are_removed() {
        let left = device("left");
        let right = device("right");
        let mut f = Fixture::new(&[&left, &right]);
        f.act(&left, &save(1, &[], "base", vec![])).unwrap();
        let left_edit = save(2, &[1], "left edit", vec![]);
        f.act(&left, &left_edit).unwrap();
        let right_edit = save(3, &[1], "right edit", vec![]);
        let heads = state(f.act(&right, &right_edit).unwrap());
        assert_eq!(
            heads
                .iter()
                .map(|head| (
                    head.id.as_str(),
                    head.author.as_str(),
                    head.content.text.as_str()
                ))
                .collect::<Vec<_>>(),
            [
                (id(2).as_str(), left.label.as_str(), "left edit"),
                (id(3).as_str(), right.label.as_str(), "right edit"),
            ]
        );

        let clear = Action::Clear {
            versions: vec![id(1), id(2)],
        };
        let remaining = f.act(&left, &clear).unwrap();
        assert_eq!(state(remaining.clone()), heads[1..]);
        assert_eq!(f.act(&left, &left_edit).unwrap(), remaining);
        assert_eq!(f.act(&right, &clear).unwrap(), remaining);
        assert_eq!(f.act(&left, &Action::Read).unwrap(), remaining);
    }

    #[test]
    fn draft_delivery_survives_restart_and_tombstones_an_interrupted_save() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("workbenches.sqlite3");
        let sender = device("sender");
        let other = device("other");
        let mut f = Fixture::open(&db, &[&sender, &other]);
        let attachment = file(3);
        f.act(&sender, &begin(&attachment)).unwrap();
        f.act(&sender, &chunk(&attachment, 0, b"old")).unwrap();
        f.act(
            &sender,
            &save(1, &[], "old caption", vec![attachment.clone()]),
        )
        .unwrap();
        let command = "journal:send";
        f.store
            .bind_draft_delivery(&sender, &f.bench, SESSION, command, &[id(1), id(2)], || {
                true
            })
            .unwrap();
        // A distinct attachment edit, and a different device's head, do not
        // inherit a command bound to the editor's exact earlier versions.
        f.act(&sender, &save(3, &[], "old caption", vec![])).unwrap();
        f.act(&other, &save(4, &[], "other device", vec![])).unwrap();
        let Fixture { store, bench } = f;
        drop(store);

        let mut f = Fixture {
            store: Store::open(&db).unwrap(),
            bench,
        };
        let original = f
            .store
            .draft_at(&sender, &f.bench, SESSION, &Action::Read, || true, START)
            .unwrap();
        assert_eq!(original.deliveries, [command]);
        assert_eq!(state(original.event).len(), 3);
        let unrelated = f
            .store
            .draft_at(&other, &f.bench, SESSION, &Action::Read, || true, START)
            .unwrap();
        assert!(unrelated.deliveries.is_empty());
        assert_eq!(
            f.store.settle_draft_delivery(OTHER, command, true).unwrap(),
            None
        );
        assert_eq!(
            f.store.settle_draft_delivery(SESSION, command, true).unwrap(),
            Some(f.bench.clone()),
        );

        let Fixture { store, bench } = f;
        drop(store);
        let mut f = Fixture {
            store: Store::open(&db).unwrap(),
            bench,
        };
        let remaining = f
            .act(
                &sender,
                &save(2, &[1, 3], "delivered before sync", vec![attachment]),
            )
            .unwrap();
        assert_eq!(
            state(remaining)
                .into_iter()
                .map(|version| version.id)
                .collect::<Vec<_>>(),
            [id(3), id(4)],
        );
        let after = f
            .store
            .draft_at(&sender, &f.bench, SESSION, &Action::Read, || true, START)
            .unwrap();
        assert!(after.deliveries.is_empty());
    }

    #[test]
    fn unsuccessful_draft_delivery_keeps_committed_and_late_versions_recoverable() {
        let sender = device("sender");
        let mut f = Fixture::new(&[&sender]);
        let attachment = file(3);
        f.act(&sender, &begin(&attachment)).unwrap();
        let command = "journal:send";
        f.store
            .bind_draft_delivery(&sender, &f.bench, SESSION, command, &[id(1), id(2)], || {
                true
            })
            .unwrap();
        f.act(&sender, &save(1, &[], "older text", vec![])).unwrap();
        f.act(&sender, &chunk(&attachment, 0, b"pdf")).unwrap();

        // Pending or unknown would leave the binding alone. A definitive
        // rejection forgets the binding, not the current or still-uploading draft.
        assert_eq!(
            f.store.settle_draft_delivery(SESSION, command, false).unwrap(),
            None
        );
        let after = f
            .store
            .draft_at(&sender, &f.bench, SESSION, &Action::Read, || true, START)
            .unwrap();
        assert!(after.deliveries.is_empty());
        assert_eq!(state(after.event)[0].id, id(1));
        let late = f
            .act(
                &sender,
                &save(2, &[1], "keep this draft", vec![attachment.clone()]),
            )
            .unwrap();
        assert_eq!(state(late)[0].content.files, std::slice::from_ref(&attachment));
        assert_eq!(
            f.act(&sender, &fetch(&attachment, 0)).unwrap(),
            Event::Chunk {
                id: attachment.id,
                offset: 0,
                data: STANDARD.encode(b"pdf"),
            },
        );
    }

    #[test]
    fn disconnected_upload_resumes_and_retries_cannot_change_committed_bytes() {
        let actor = device("owner");
        let mut f = Fixture::new(&[&actor]);
        let file = file(8);
        assert_eq!(f.act(&actor, &begin(&file)).unwrap(), offset(&file, 0));

        let allowed = Cell::new(true);
        let first_chunk = chunk(&file, 0, b"abc");
        assert_eq!(
            f.store.draft_at(
                &actor,
                &f.bench,
                SESSION,
                &first_chunk,
                || allowed.replace(false),
                START,
            ),
            Err(DENIED.into())
        );
        assert_eq!(f.act(&actor, &begin(&file)).unwrap(), offset(&file, 0));
        f.act(&actor, &first_chunk).unwrap(); // The connection loses this reply.
        assert_eq!(f.act(&actor, &begin(&file)).unwrap(), offset(&file, 3));
        assert_eq!(f.act(&actor, &first_chunk).unwrap(), offset(&file, 3));
        assert_eq!(
            f.act(&actor, &chunk(&file, 2, b"Xdef")),
            Err(BAD_CHUNK.into())
        );
        assert_eq!(
            f.act(&actor, &chunk(&file, 4, b"efgh")),
            Err(BAD_CHUNK.into())
        );
        assert_eq!(
            f.act(&actor, &chunk(&file, 2, b"cdef")).unwrap(),
            offset(&file, 6)
        );
        assert_eq!(
            f.act(&actor, &chunk(&file, 6, b"gh")).unwrap(),
            offset(&file, 8)
        );
        assert_eq!(
            f.act(&actor, &chunk(&file, 1, b"bcdef")).unwrap(),
            offset(&file, 8)
        );
        assert_eq!(
            f.act(&actor, &fetch(&file, 1)).unwrap(),
            Event::Chunk {
                id: file.id.clone(),
                offset: 1,
                data: STANDARD.encode(b"bcdefgh"),
            }
        );
        assert_eq!(
            f.act(&actor, &fetch(&file, 8)).unwrap(),
            Event::Chunk {
                id: file.id,
                offset: 8,
                data: String::new(),
            }
        );
    }

    #[test]
    fn attachments_need_opt_in_the_selected_tab_and_owner_or_publication() {
        let owner = device("owner");
        let peer = device("peer");
        let mut f = Fixture::new(&[&owner, &peer]);
        let file = file(4);
        f.act(&owner, &begin(&file)).unwrap();
        let publish = save(1, &[], "with file", vec![file.clone()]);
        assert_eq!(f.act(&owner, &publish), Err(NO_BLOB.into()));
        f.act(&owner, &chunk(&file, 0, b"data")).unwrap();
        assert_eq!(f.act(&peer, &begin(&file)), Err(NO_BLOB.into()));
        assert_eq!(f.act(&peer, &chunk(&file, 0, b"data")), Err(NO_BLOB.into()));
        assert_eq!(f.act(&peer, &fetch(&file, 0)), Err(NO_BLOB.into()));
        assert_eq!(
            f.act(&peer, &save(2, &[], "guessed file", vec![file.clone()])),
            Err(NO_BLOB.into())
        );

        let allowed = Cell::new(true);
        assert_eq!(
            f.store.draft_at(
                &owner,
                &f.bench,
                SESSION,
                &publish,
                || allowed.replace(false),
                START,
            ),
            Err(DENIED.into())
        );
        assert_eq!(f.act(&peer, &fetch(&file, 0)), Err(NO_BLOB.into()));
        assert!(state(f.act(&peer, &Action::Read).unwrap()).is_empty());
        f.act(&owner, &publish).unwrap();
        assert_eq!(
            f.act(&peer, &fetch(&file, 0)).unwrap(),
            Event::Chunk {
                id: file.id.clone(),
                offset: 0,
                data: STANDARD.encode(b"data"),
            }
        );
        assert_eq!(
            f.store
                .draft_at(&peer, &f.bench, OTHER, &fetch(&file, 0), || true, START),
            Err(NO_BLOB.into())
        );
        assert_eq!(
            f.store
                .draft_at(&peer, &f.bench, "closed", &Action::Read, || true, START),
            Err(NO_ACCESS.into())
        );

        f.act(
            &owner,
            &Action::Clear {
                versions: vec![id(1)],
            },
        )
        .unwrap();
        let wrong = File {
            image: true,
            ..file.clone()
        };
        assert_eq!(
            f.act(&peer, &save(2, &[1], "changed mode", vec![wrong])),
            Err(NO_BLOB.into())
        );
        let edited = state(
            f.act(&peer, &save(2, &[1], "stale edit", vec![file.clone()]))
                .unwrap(),
        );
        assert_eq!(edited[0].content.files, [file.clone()]);
        assert_eq!(f.act(&peer, &begin(&file)).unwrap(), offset(&file, 4));
        assert_eq!(f.act(&peer, &chunk(&file, 0, b"data")), Err(NO_BLOB.into()));

        f.store
            .db
            .execute(
                "UPDATE members SET drafts=0 WHERE device=?1 AND bench=?2",
                params![peer.id, f.bench],
            )
            .unwrap();
        assert_eq!(f.act(&peer, &fetch(&file, 0)), Err(NO_ACCESS.into()));
        let other = create(
            &f.store.db,
            "Other",
            &Layout {
                tabs: vec![SESSION.into()],
                ..Layout::default()
            },
        )
        .unwrap();
        add_member(&f.store.db, &peer.id, &other).unwrap();
        select(&f.store.db, &peer.id, &other).unwrap();
        assert_eq!(
            f.store
                .draft_at(&peer, &other, SESSION, &Action::Read, || true, START),
            Err(NO_ACCESS.into())
        );
        f.store
            .db
            .execute(
                "UPDATE members SET drafts=1 WHERE device=?1 AND bench=?2",
                params![peer.id, f.bench],
            )
            .unwrap();
        assert_eq!(f.act(&peer, &Action::Read), Err(NO_ACCESS.into()));
    }

    #[test]
    fn expiry_removes_stale_heads_and_bytes_but_preserves_save_idempotency() {
        let owner = device("owner");
        let peer = device("peer");
        let mut f = Fixture::new(&[&owner, &peer]);
        let abandoned = file(4);
        f.act(&owner, &begin(&abandoned)).unwrap();
        f.at(&owner, &chunk(&abandoned, 0, b"a"), START + 2)
            .unwrap();

        let shared = File {
            id: "empty".into(),
            ..file(0)
        };
        f.act(&owner, &begin(&shared)).unwrap();
        let publish = save(1, &[], "", vec![shared.clone()]);
        f.act(&owner, &publish).unwrap();
        assert_eq!(
            f.at(&peer, &fetch(&shared, 0), START + TTL - 1).unwrap(),
            Event::Chunk {
                id: shared.id.clone(),
                offset: 0,
                data: String::new(),
            }
        );
        f.at(
            &peer,
            &save(2, &[1], "copy", vec![shared.clone()]),
            START + TTL - 1,
        )
        .unwrap();

        assert_eq!(
            f.at(&owner, &begin(&abandoned), START + TTL + 2).unwrap(),
            offset(&abandoned, 0)
        );
        assert_eq!(
            state(f.at(&peer, &Action::Read, START + TTL + 2).unwrap())[0].id,
            id(2)
        );
        assert_eq!(
            f.at(&owner, &fetch(&shared, 0), START + 2 * TTL - 1),
            Err(NO_BLOB.into())
        );
        assert!(state(f.at(&owner, &publish, START + 2 * TTL - 1).unwrap()).is_empty());
    }

    #[test]
    fn idle_cleanup_removes_expired_content_and_bench_deletion_cascades() {
        let actor = device("owner");
        let mut f = Fixture::new(&[&actor]);
        let file = file(4);
        let expired = now().unwrap() - TTL;
        f.at(&actor, &begin(&file), expired).unwrap();
        f.at(&actor, &chunk(&file, 0, b"data"), expired).unwrap();
        f.at(&actor, &save(1, &[], "old", vec![file.clone()]), expired)
            .unwrap();

        f.store.cleanup_drafts().unwrap();
        let counts =
            |store: &Store| {
                store.db.query_row(
            "SELECT (SELECT count(*) FROM draft_saves), (SELECT count(*) FROM draft_heads),
                    (SELECT count(*) FROM draft_blobs), (SELECT count(*) FROM draft_chunks),
                    (SELECT count(*) FROM draft_refs)",
            [], |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?, row.get::<_, i64>(2)?,
                          row.get::<_, i64>(3)?, row.get::<_, i64>(4)?)),
        ).unwrap()
            };
        assert_eq!(counts(&f.store), (1, 0, 0, 0, 0));

        f.act(&actor, &begin(&file)).unwrap();
        f.act(&actor, &chunk(&file, 0, b"next")).unwrap();
        f.act(&actor, &save(2, &[], "new", vec![file])).unwrap();
        let other = create(&f.store.db, "Other", &Layout::default()).unwrap();
        add_member(&f.store.db, &actor.id, &other).unwrap();
        select(&f.store.db, &actor.id, &other).unwrap();
        f.store
            .db
            .execute("DELETE FROM members WHERE bench=?1", [&f.bench])
            .unwrap();
        f.store
            .db
            .execute("DELETE FROM benches WHERE id=?1", [&f.bench])
            .unwrap();
        assert_eq!(counts(&f.store), (0, 0, 0, 0, 0));
    }

    #[test]
    fn a_fetch_spanning_upload_chunks_stays_inside_the_raw_chunk_limit() {
        let actor = device("owner");
        let mut f = Fixture::new(&[&actor]);
        let mut bytes = vec![0xFA; UPLOAD_CHUNK + 2];
        let file = file(bytes.len() as u64);
        f.act(&actor, &begin(&file)).unwrap();
        assert_eq!(
            f.act(&actor, &chunk(&file, 0, &bytes)),
            Err(BAD_CHUNK.into())
        );
        f.act(&actor, &chunk(&file, 0, &bytes[..UPLOAD_CHUNK]))
            .unwrap();
        bytes[UPLOAD_CHUNK..].copy_from_slice(b"ab");
        f.act(&actor, &chunk(&file, UPLOAD_CHUNK as u64, b"ab"))
            .unwrap();

        let Event::Chunk { offset, data, .. } = f.act(&actor, &fetch(&file, 1)).unwrap() else {
            panic!("expected attachment bytes")
        };
        assert_eq!(offset, 1);
        assert_eq!(STANDARD.decode(data).unwrap(), &bytes[1..1 + UPLOAD_CHUNK]);
        assert_eq!(
            f.act(&actor, &fetch(&file, 1 + UPLOAD_CHUNK as u64))
                .unwrap(),
            Event::Chunk {
                id: file.id,
                offset: 1 + UPLOAD_CHUNK as u64,
                data: STANDARD.encode(b"b"),
            }
        );
    }

    #[test]
    fn a_reply_that_would_exceed_the_frame_limit_does_not_commit() {
        let actor = device("owner");
        let mut f = Fixture::new(&[&actor]);
        let text = "\n".repeat(MAX_BYTES / 4); // Each newline takes two bytes in JSON.
        f.act(&actor, &save(1, &[], &text, vec![])).unwrap();
        assert_eq!(
            f.act(&actor, &save(2, &[], &text, vec![])),
            Err(LARGE_DRAFT.into())
        );
        let heads = state(
            f.act(&actor, &save(2, &[1], "replacement", vec![]))
                .unwrap(),
        );
        assert_eq!(heads.len(), 1);
        assert_eq!(heads[0].content.text, "replacement");
    }
}
