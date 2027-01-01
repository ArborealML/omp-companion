//! This database lives under the locked private pairing registry. One registry
//! represents one person, not a device. No session or workspace can pick its path.
use super::*;
use record::{Record, STALE, Summary};
use omp_core::handoffs::Status;
use ring::digest::{SHA256, digest};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};

pub(super) const DENIED: &str = "This task is not available to this connection.";
pub(super) const NO_WAIT: &str = "This session has no matching wait.";
pub(super) const STORE_ERROR: &str = "Could not save or read My Tasks. Check the hub storage.";
const FULL: &str = "This task is too large. Remove attachments or shorten the note.";
const REUSED: &str = "That request was already used for a different change.";
pub(super) const UNKNOWN: &str =
    "Could not confirm delivery. Check the target chat before starting work again.";

pub(super) struct Store(Connection);

pub(super) struct Outcome {
    pub event: Event,
    pub changed: Option<Summary>,
    pub delegate: bool,
}
impl Outcome {
    pub fn error(message: &str) -> Self {
        Self {
            event: error(message),
            changed: None,
            delegate: false,
        }
    }
}

type Result<T, E = Box<dyn std::error::Error + Send + Sync>> = std::result::Result<T, E>;

impl Store {
    pub fn open(path: &Path) -> Result<(Self, HashMap<String, Summary>)> {
        let db = Connection::open(path)?;
        db.execute_batch(
            "PRAGMA synchronous=FULL;
            CREATE TABLE IF NOT EXISTS assignments (
                id TEXT PRIMARY KEY, summary BLOB NOT NULL, record BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS receipts (
                actor TEXT NOT NULL, request TEXT NOT NULL, hash BLOB NOT NULL,
                id TEXT NOT NULL REFERENCES assignments(id), launched TEXT, error TEXT,
                PRIMARY KEY(actor,request));",
        )?;
        let mut items = HashMap::new();
        {
            let mut stmt = db.prepare("SELECT id,summary FROM assignments")?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                let id: String = row.get(0)?;
                let mut summary: Summary = serde_json::from_slice(row.get_ref(1)?.as_blob()?)?;
                if summary.item.id != id {
                    return Err("Invalid assignment index".into());
                }
                if summary.item.brief.terminal.is_some()
                    && matches!(summary.item.status, Status::Completed | Status::Withdrawn)
                    && summary.item.history.is_empty()
                {
                    let record = read_record(&db, &id)?.ok_or("Missing terminal assignment")?;
                    if record.item.id != id
                        || record.item.version != summary.item.version
                        || record.item.revision != summary.item.revision
                        || record.item.status != summary.item.status
                    {
                        return Err("Invalid terminal assignment index".into());
                    }
                    summary.item.history = record.terminal_history();
                }
                items.insert(id, summary);
            }
        }
        Ok((Self(db), items))
    }

    pub fn claim_terminal(
        &mut self,
        claim: &Claim,
        waiter: &terminal::Waiter,
        manager: &Manager,
    ) -> Result<Result<Summary, &'static str>> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let Some(mut record) = read_record(&tx, &claim.id)? else {
            return Ok(Err(DENIED));
        };
        if !claim.matches(&record.item, record.agent, record.terminal_claimed, false)
            || !waiter.matches(&record)
            || manager.task_identity(&claim.project) != Some(waiter.workspace)
        {
            return Ok(Err(DENIED));
        }
        record.claim_terminal(now());
        let summary = record.summary();
        save_record(&tx, &record, &summary, &serde_json::to_vec(&record)?)?;
        if manager.task_identity(&claim.project) != Some(waiter.workspace) {
            return Ok(Err(DENIED));
        }
        tx.commit()?;
        Ok(Ok(summary))
    }

    pub fn finish_terminal(
        &mut self,
        id: &str,
        exit: Option<i32>,
    ) -> Result<Option<(Summary, Assignment)>> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let Some(mut record) = read_record(&tx, id)? else {
            return Ok(None);
        };
        if !record.terminal_claimed || !record.item.status.open() {
            return Ok(None);
        }
        record.finish_terminal(exit, now());
        let summary = record.summary();
        save_record(&tx, &record, &summary, &serde_json::to_vec(&record)?)?;
        tx.commit()?;
        Ok(Some((summary, record.item)))
    }

    pub fn apply(
        &mut self,
        job: &Job,
        manager: &Manager,
        allowed: impl Fn() -> bool,
    ) -> Result<Outcome> {
        let action = &job.action;
        let source = &job.source;
        let op = action.op.as_str();
        let read_only = matches!(op, "get" | "hello");
        let actor = match source {
            Source::Agent { session, .. } => format!("agent:{session}"),
            _ => "owner".into(),
        };
        let tx = self.0.transaction()?;
        let hash = digest(&SHA256, &serde_json::to_vec(&(source.run(), action))?);
        let receipt: Option<(String, Vec<u8>, Option<String>, Option<String>)> = if read_only {
            None
        } else {
            tx.query_row(
                "SELECT id,hash,launched,error FROM receipts WHERE actor=?1 AND request=?2",
                params![actor, job.request],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()?
        };
        let replay = receipt.is_some();
        let settlement = matches!(source, Source::Settlement { .. });
        if settlement
            && receipt
                .as_ref()
                .is_none_or(|r| r.3.as_deref() != Some(UNKNOWN))
        {
            return Ok(Outcome::error(STALE));
        }
        let mut event = Event::default();
        let id = if let Some((id, recorded, launched, reason)) = receipt {
            if !settlement && recorded != hash.as_ref() {
                return Ok(Outcome::error(REUSED));
            }
            event.launched = launched;
            event.error = reason;
            id
        } else {
            action.id.clone()
        };
        let now = now();
        let mut record = if op == "create" && !replay {
            let project = match source {
                Source::Agent { project, .. } => project,
                _ => &action.project,
            };
            let Some(identity) = manager.task_identity(project) else {
                return Ok(Outcome::error(DENIED));
            };
            let record = match Record::create(source, action, identity, now) {
                Ok(record) => record,
                Err(e) => return Ok(Outcome::error(e)),
            };
            if record.agent {
                let mut stmt = tx.prepare("SELECT summary FROM assignments")?;
                let mut rows = stmt.query([])?;
                while let Some(row) = rows.next()? {
                    let old: Summary = serde_json::from_slice(row.get_ref(0)?.as_blob()?)?;
                    if old.agent
                        && old.workspace == identity
                        && old.item.session == record.item.session
                        && old.item.status.open()
                        && old.item.brief.kind == record.item.brief.kind
                        && old
                            .item
                            .brief
                            .title
                            .trim()
                            .eq_ignore_ascii_case(record.item.brief.title.trim())
                    {
                        let mut out = Outcome::error(
                            "An open request already covers this. Update that request instead.",
                        );
                        out.event.items.push(old.item);
                        return Ok(out);
                    }
                }
            }
            record
        } else {
            let Some(record) = read_record(&tx, &id)? else {
                return Ok(Outcome::error(DENIED));
            };
            record
        };
        if manager.task_identity(&record.item.project) != Some(record.workspace) || !allowed() {
            return Ok(Outcome::error(DENIED));
        }
        if let Source::Agent {
            session, project, ..
        } = source
            && (!record.agent || record.item.session != *session || record.item.project != *project)
        {
            return Ok(Outcome::error(DENIED));
        }
        if op == "hello"
            && record.wait.as_ref().is_none_or(|wait| {
                wait.run != source.run()
                    || wait.revision != record.item.revision
                    || if record.item.brief.terminal.is_some() {
                        // The live branch names this bridge. The hello carries the
                        // original branch from the active journal's wait marker.
                        wait.branch != action.session
                            || !matches!(source, Source::Agent { branch, managed, .. }
                                if wait.branch == *branch || (wait.managed && *managed))
                    } else {
                        wait.run != action.session
                    }
            })
        {
            return Ok(Outcome::error(NO_WAIT));
        }
        let mut changed = None;
        let delegate = op == "delegate" && !replay;
        if !read_only && (!replay || settlement) {
            if op != "create"
                && let Err(e) = record.change(source, action, now)
            {
                let mut outcome = Outcome::error(e);
                outcome.event.detail = Some(record.view(source.agent()));
                return Ok(outcome);
            }
            let summary = record.summary();
            let data = serde_json::to_vec(&record)?;
            // Leave space for a receipt, a final note, and envelope escaping.
            if data.len()
                > MAX_BYTES
                    - if matches!(op, "draft" | "progress" | "comment" | "update" | "delegate") {
                        2 * 1024 * 1024
                    } else {
                        256 * 1024
                    }
            {
                return Ok(Outcome::error(FULL));
            }
            save_record(&tx, &record, &summary, &data)?;
            if let Source::Settlement { session, error } = source {
                event.launched = error.is_none().then(|| session.clone());
                event.error = error.clone();
                tx.execute(
                    "UPDATE receipts SET launched=?1,error=?2 WHERE actor=?3 AND request=?4",
                    params![event.launched, event.error, actor, job.request],
                )?;
            } else {
                tx.execute(
                    "INSERT INTO receipts(actor,request,hash,id,error) VALUES(?1,?2,?3,?4,?5)",
                    params![
                        actor,
                        job.request,
                        hash.as_ref(),
                        record.item.id,
                        delegate.then_some(UNKNOWN)
                    ],
                )?;
            }
            if !allowed() || manager.task_identity(&record.item.project) != Some(record.workspace) {
                return Ok(Outcome::error(DENIED));
            }
            tx.commit()?;
            changed = Some(summary);
        }
        event.detail = Some(record.view(source.agent()));
        Ok(Outcome {
            event,
            changed,
            delegate,
        })
    }
}

fn read_record(db: &Connection, id: &str) -> Result<Option<Record>> {
    let data = db
        .query_row("SELECT record FROM assignments WHERE id=?1", [id], |r| {
            r.get::<_, Vec<u8>>(0)
        })
        .optional()?;
    data.map(|raw| serde_json::from_slice(&raw).map_err(Into::into))
        .transpose()
}

fn save_record(
    tx: &Transaction<'_>,
    record: &Record,
    summary: &Summary,
    data: &[u8],
) -> Result<()> {
    tx.execute(
        "INSERT INTO assignments(id,summary,record) VALUES(?1,?2,?3)
        ON CONFLICT(id) DO UPDATE SET summary=excluded.summary,record=excluded.record",
        params![record.item.id, serde_json::to_vec(summary)?, data],
    )?;
    Ok(())
}
