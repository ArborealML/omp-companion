use super::*;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use omp_core::handoffs::{Brief, Entry, Kind, Reply, Status};
use serde::{Deserialize, Serialize};

pub(super) const STALE: &str = "This task changed. Review the latest version before sending again.";
const INVALID: &str = "This action does not apply to this task.";
const NOTE: &str = "Write a note before sending.";
const NEEDS_HUMAN: &str = "Explain why a person is needed, what you checked, what they must do, and which work depends on the answer.";

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Wait {
    pub run: String,
    pub branch: String,
    pub revision: u64,
    pub managed: bool,
    pub delivery: Option<String>,
}

#[derive(Serialize, Deserialize)]
pub(super) struct Record {
    pub item: Assignment,
    pub workspace: (u64, u64),
    pub agent: bool,
    pub changed_at: u64,
    pub wait: Option<Wait>,
    pub consumed: Vec<String>,
    pub previous: Vec<Brief>,
    #[serde(default)]
    pub terminal_claimed: bool,
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Summary {
    pub item: Assignment,
    pub workspace: (u64, u64),
    pub agent: bool,
    pub wait: Option<Wait>,
    pub guidance: Option<(String, String)>,
    #[serde(default)]
    pub terminal_claimed: bool,
}

impl Summary {
    pub fn visible(&self, manager: &Manager) -> bool {
        manager.task_identity(&self.item.project) == Some(self.workspace)
    }
}

fn valid_brief(b: &Brief, agent: bool) -> Result<(), &'static str> {
    if let Some(terminal) = &b.terminal
        && (!agent || b.kind != Kind::Work || !terminal.valid())
    {
        return Err("A terminal request must be agent-created work with a valid command.");
    }
    if b.title.trim().is_empty()
        || b.title.len() > 320
        || b.title.contains(char::is_control)
        || b.priority > 3
        || b.due < 0
        || b.task.len() > 256
        || b.revision.len() > 1024
        || b.criteria.len() > 64
        || b.resources.len() > 32
        || b.choices.len() > 16
        || b.choices
            .iter()
            .chain(&b.criteria)
            .chain(&b.resources)
            .any(|s| s.trim().is_empty() || s.len() > 4096)
        || serde_json::to_vec(b).unwrap().len() > 96 * 1024
    {
        return Err("Use a short task title, a priority from 0 to 3 and a brief under 96 KiB.");
    }
    if agent
        && [&b.why, &b.findings, &b.instructions, &b.blocked]
            .iter()
            .any(|s| s.trim().is_empty())
    {
        return Err(NEEDS_HUMAN);
    }
    if b.kind == Kind::Decision
        && (b.choices.len() < 2
            || (agent && b.recommendation.trim().is_empty())
            || b.choices
                .iter()
                .enumerate()
                .any(|(i, s)| s == "alternative" || b.choices[..i].contains(s)))
    {
        return Err("Give the owner distinct options and explain which one you recommend.");
    }
    if b.kind == Kind::Review && b.revision.trim().is_empty() {
        return Err("Identify the exact revision to review.");
    }
    Ok(())
}

fn validate_reply(reply: &Reply, brief: &Brief) -> Result<(), &'static str> {
    if reply.text.len() > 65536
        || reply.choice.len() > 4096
        || reply.scope.len() > 32
        || reply.checked.len() > brief.criteria.len()
        || reply
            .checked
            .iter()
            .enumerate()
            .any(|(i, n)| *n >= brief.criteria.len() || reply.checked[..i].contains(n))
    {
        return Err("Check the selected steps and limit notes to 64 KiB.");
    }
    let mut remaining = 4 * 1024 * 1024;
    if reply.files.len() > 4 {
        return Err("Attach at most four files.");
    }
    for upload in &reply.files {
        if upload.name.trim().is_empty()
            || upload.name.len() > 255
            || matches!(upload.name.as_str(), "." | "..")
            || upload.name.contains(['/', '\\'])
            || upload.name.contains(char::is_control)
            || upload.data.is_empty()
            || upload.data.len() > 4 * usize::div_ceil(remaining, 3)
        {
            return Err("Attach named files with up to 4 MiB in total.");
        }
        let bytes = STANDARD
            .decode(upload.data.as_bytes())
            .map_err(|_| "Cannot read the attachment.")?;
        remaining = remaining
            .checked_sub(bytes.len())
            .ok_or("Attach up to 4 MiB in total.")?;
    }
    Ok(())
}

fn completion(b: &Brief, reply: &Reply) -> Result<(), &'static str> {
    if b.evidence_required && reply.files.is_empty() {
        return Err("Attach evidence before submitting.");
    }
    match b.kind {
        Kind::Decision
            if !b.choices.contains(&reply.choice)
                && !(reply.choice == "alternative" && !reply.text.trim().is_empty()) =>
        {
            Err("Choose an option or explain an alternative.")
        }
        Kind::Review if !matches!(reply.choice.as_str(), "accept" | "changes" | "reject") => {
            Err("Choose a verdict for this revision.")
        }
        Kind::Input | Kind::Work if reply.text.trim().is_empty() => Err(NOTE),
        _ => Ok(()),
    }
}

impl Record {
    pub fn create(
        source: &Source,
        action: &Action,
        workspace: (u64, u64),
        now: i64,
    ) -> Result<Self, &'static str> {
        let brief = action.brief.as_ref().ok_or(NEEDS_HUMAN)?;
        let agent = source.agent();
        valid_brief(brief, agent)?;
        let (project, session, requester) = match source {
            Source::Agent {
                project,
                session,
                name,
                ..
            } => (
                project,
                session,
                if name.trim().is_empty() {
                    "Agent"
                } else {
                    name.as_str()
                },
            ),
            Source::Human => (&action.project, &action.session, ""),
            _ => return Err(INVALID),
        };
        let requester = requester.chars().take(160).collect::<String>();
        Ok(Self {
            item: Assignment {
                id: Uuid::new_v4().to_string(),
                version: 1,
                revision: 1,
                project: project.clone(),
                session: session.clone(),
                requester: requester.clone(),
                created: now,
                updated: now,
                brief: brief.clone(),
                draft_revision: 1,
                history: vec![Entry {
                    at: now,
                    author: if agent { requester } else { "You".into() },
                    op: "create".into(),
                    revision: 1,
                    ..Default::default()
                }],
                ..Default::default()
            },
            workspace,
            agent,
            wait: None,
            changed_at: 1,
            consumed: vec![],
            previous: vec![],
            terminal_claimed: false,
        })
    }

    pub fn terminal_history(&self) -> Vec<Entry> {
        self.item.terminal_result_entry().map_or_else(Vec::new, |entry| {
            vec![Entry {
                at: entry.at,
                author: entry.author.clone(),
                op: entry.op.clone(),
                revision: entry.revision,
                reply: Reply {
                    text: if entry.op == "terminal_exit" {
                        entry.reply.text.clone()
                    } else {
                        String::new()
                    },
                    ..Default::default()
                },
            }]
        })
    }

    pub fn summary(&self) -> Summary {
        let a = &self.item;
        let b = &a.brief;
        let item = Assignment {
            id: a.id.clone(),
            project: a.project.clone(),
            session: a.session.clone(),
            requester: a.requester.clone(),
            created: a.created,
            updated: a.updated,
            version: a.version,
            revision: a.revision,
            later: a.later,
            status: a.status,
            waiting: a.waiting.clone(),
            delivery: a.delivery.clone(),
            history: self.terminal_history(),
            brief: Brief {
                title: b.title.clone(),
                kind: b.kind,
                priority: b.priority,
                due: b.due,
                task: b.task.clone(),
                terminal: b.terminal.clone(),
                ..Default::default()
            },
            ..Default::default()
        };
        let guidance = a
            .history
            .last()
            .filter(|e| e.op == "self" && e.reply.scope != "once")
            .map(|e| {
                let note = if e.reply.text.trim().is_empty() {
                    "Make this type of decision yourself within your existing authority."
                } else {
                    &e.reply.text
                };
                (
                    e.reply.scope.clone(),
                    format!(
                        "{}: {}",
                        b.title,
                        note.chars().take(1024).collect::<String>()
                    ),
                )
            });
        Summary {
            item,
            workspace: self.workspace,
            agent: self.agent,
            wait: self.wait.clone(),
            guidance,
            terminal_claimed: self.terminal_claimed,
        }
    }

    pub fn view(&self, agent: bool) -> Assignment {
        let mut item = self.item.clone();
        if agent {
            item.draft = Reply::default();
            item.draft_revision = 0;
            item.history.retain(|entry| {
                !matches!(
                    entry.op.as_str(),
                    "delegate" | "delegated" | "delegation_failed"
                )
            });
        }
        item
    }

    fn ready(&mut self) {
        if let Some(wait) = self.wait.as_mut() {
            wait.delivery
                .get_or_insert_with(|| Uuid::new_v4().to_string());
            self.item.delivery = "Reply saved · waiting for the agent".into();
        } else if self.agent {
            self.item.delivery = "Reply saved · no agent waiting".into();
        }
        self.item.waiting.clear();
    }

    pub fn claim_terminal(&mut self, now: i64) {
        self.terminal_claimed = true;
        self.item.version += 1;
        self.item.updated = now;
        self.item.status = Status::Active;
        self.item.waiting.clear();
        self.item.delivery = "Terminal request claimed".into();
    }

    pub fn finish_terminal(&mut self, exit: Option<i32>, now: i64) {
        let a = &mut self.item;
        a.version += 1;
        a.updated = now;
        let (status, op) = if exit.is_some() {
            (Status::Completed, "terminal_exit")
        } else {
            (Status::Withdrawn, "terminal_cancelled")
        };
        a.status = status;
        a.history.push(Entry {
            at: now,
            author: "Arbalest".into(),
            op: op.into(),
            reply: Reply {
                text: exit.map_or_else(String::new, |code| code.to_string()),
                ..Default::default()
            },
            revision: a.revision,
        });
        self.ready();
    }

    pub fn change(
        &mut self,
        source: &Source,
        action: &Action,
        now: i64,
    ) -> Result<(), &'static str> {
        let op = action.op.as_str();
        let a = &mut self.item;
        let terminal = a.brief.terminal.is_some();
        if let Source::Agent {
            run,
            branch,
            managed,
            ..
        } = source
        {
            match op {
                "wait" => {
                    if run.is_empty()
                        || self.consumed.contains(run)
                        || action.version < self.changed_at
                        || action.version > a.version
                    {
                        return Err(STALE);
                    }
                    if let Some(wait) = &self.wait {
                        if wait.run != *run {
                            return Err("Another run is already waiting for this task.");
                        }
                        if terminal && wait.branch != *branch {
                            return Err(STALE);
                        }
                    }
                    self.wait.get_or_insert_with(|| Wait {
                        run: run.clone(),
                        branch: branch.clone(),
                        revision: a.revision,
                        managed: *managed,
                        delivery: None,
                    });
                    if !a.status.open() || a.status == Status::Clarifying {
                        self.ready();
                    } else if !self.terminal_claimed {
                        a.waiting = vec![a.requester.clone()];
                        a.delivery.clear();
                    }
                    return Ok(());
                }
                "unwait" | "ack" => {
                    let wait = self.wait.as_ref().filter(|w| w.run == *run).ok_or(STALE)?;
                    if op == "ack" && wait.delivery.as_ref() != Some(&action.session) {
                        return Err(STALE);
                    }
                    self.wait = None;
                    self.consumed.push(run.clone());
                    a.waiting.clear();
                    if !self.terminal_claimed || !a.status.open() {
                        a.delivery = if op == "ack" {
                            "Delivered to the agent"
                        } else {
                            "Agent stopped waiting"
                        }
                        .into();
                    }
                    return Ok(());
                }
                "update" | "comment" | "withdraw" => (),
                _ => return Err(INVALID),
            }
        }
        if let Source::Settlement { session, error, .. } = source {
            if terminal {
                return Err(INVALID);
            }
            a.version += 1;
            a.updated = now;
            a.history.push(Entry {
                at: now,
                author: "Arbalest".into(),
                op: if error.is_some() {
                    "delegation_failed"
                } else {
                    "delegated"
                }
                .into(),
                reply: Reply {
                    text: error.as_ref().unwrap_or(session).clone(),
                    ..Default::default()
                },
                revision: a.revision,
            });
            return Ok(());
        }
        if a.version != action.version || !a.status.open() {
            return Err(STALE);
        }
        let agent = source.agent();
        if terminal
            && (self.terminal_claimed
                || if agent {
                    !matches!(op, "update" | "comment" | "withdraw")
                } else {
                    op != "decline"
                        || action
                            .reply
                            .as_ref()
                            .is_some_and(|r| *r != Reply::default())
                })
        {
            return Err(INVALID);
        }
        if op != "update" && action.brief.as_ref().is_some_and(|b| b.terminal.is_some()) {
            return Err(INVALID);
        }
        let mut reply = action.reply.clone().unwrap_or_default();
        validate_reply(&reply, &a.brief)?;
        if agent
            && (!reply.files.is_empty()
                || !reply.choice.is_empty()
                || !reply.scope.is_empty()
                || !reply.checked.is_empty())
        {
            return Err(INVALID);
        }
        let mut private = false;
        let mut signal = false;
        match op {
            "update" | "comment" | "withdraw" if agent => {
                if reply.text.trim().is_empty() {
                    return Err(NOTE);
                }
                if op == "update" {
                    if self.wait.is_some() {
                        return Err("Stop waiting before revising this request.");
                    }
                    let brief = action.brief.as_ref().ok_or(INVALID)?;
                    valid_brief(brief, true)?;
                    if brief.kind != a.brief.kind
                        || brief.task != a.brief.task
                        || brief.terminal != a.brief.terminal
                    {
                        return Err(INVALID);
                    }
                    self.previous
                        .push(std::mem::replace(&mut a.brief, brief.clone()));
                    a.revision += 1;
                    self.changed_at = a.version + 1;
                    if a.draft == Reply::default() {
                        a.draft_revision = a.revision;
                    }
                }
                if op == "withdraw" {
                    a.status = Status::Withdrawn;
                    signal = true;
                } else if a.status == Status::Clarifying {
                    a.status = Status::Active;
                }
            }
            "start" | "pause" | "draft" => {
                if let Some(draft) = &action.reply {
                    a.draft = draft.clone();
                    a.draft_revision = a.revision;
                }
                if op == "start" {
                    a.status = Status::Active;
                }
                if op == "pause" {
                    a.status = Status::Paused;
                }
                private = op == "draft";
                reply = Reply::default();
            }
            "snooze" if action.until == 0 || action.until > now => {
                a.later = action.until;
                private = true;
            }
            "priority" if (0..=3).contains(&action.until) => {
                a.brief.priority = action.until as u8;
                private = true;
            }
            "progress" | "clarify" | "complete" | "decline" | "return" | "self" => {
                if !matches!(op, "complete" | "self")
                    && !(terminal && op == "decline")
                    && reply.text.trim().is_empty()
                {
                    return Err(NOTE);
                }
                if op == "complete" {
                    completion(&a.brief, &reply)?;
                }
                if op == "self"
                    && (!matches!(
                        reply.scope.as_str(),
                        "once" | "task" | "workspace" | "general"
                    ) || !self.agent
                        || reply.scope == "task" && a.brief.task.is_empty())
                {
                    return Err(INVALID);
                }
                if op == "return" && !self.agent {
                    return Err(INVALID);
                }
                if op == "clarify" && (!self.agent || a.status == Status::Clarifying) {
                    return Err(INVALID);
                }
                a.status = match op {
                    "complete" => Status::Completed,
                    "decline" => Status::Declined,
                    "return" | "self" => Status::Returned,
                    "clarify" => Status::Clarifying,
                    _ if a.status == Status::Clarifying => Status::Clarifying,
                    _ => Status::Active,
                };
                signal = op != "progress";
                if !a.status.open() {
                    a.draft = Reply::default();
                }
            }
            "delegate" => {
                if reply.text.trim().is_empty()
                    || reply.text.trim_start().starts_with('/')
                    || (action.session.is_empty() && !reply.files.is_empty())
                {
                    return Err("Use a message, not a slash command. New chats accept text only.");
                }
                if action.session == a.session && self.wait.is_some() {
                    return Err("That agent is waiting on this task. Choose another chat.");
                }
            }
            _ => return Err(INVALID),
        }
        a.version += 1;
        a.updated = now;
        if !private {
            a.history.push(Entry {
                at: now,
                author: if agent {
                    a.requester.clone()
                } else {
                    "You".into()
                },
                op: op.to_owned(),
                reply,
                revision: a.revision,
            });
        }
        if signal {
            self.ready();
        }
        Ok(())
    }
}
