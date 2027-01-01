use super::*;
use omp_core::collaboration::{ChatPage, Destination, Disposition as D, Event, Input, Operation, Question, Receipt, MAX_TEXT, PAGE};
use omp_core::collaboration::access::{AccessStamp, HistoryTip};
use omp_core::collaboration::funding::FundingPrompt;
use omp_core::restricted_writer::{Scope, Target};

#[derive(Default, Serialize, Deserialize)]
pub(super) struct Conversation {
    pub(super) events: Vec<Event>,
    pub(super) revision: u64,
    pub(super) funding_revision: u64,
    pub(super) audience: u64,
    pub(super) paused: bool,
    pub(super) queue: Vec<String>,
    pub(super) run: Option<Run>,
    pub(super) journal: u32,
    pub(super) owner: Option<(Scope, writer::OwnerIdentity)>,
    pub(super) blocked: bool,
}

#[derive(Serialize, Deserialize)]
pub(super) struct Run {
    pub(super) prompt: String,
    pub(super) target: Target,
    pub(super) call: String,
    pub(super) admitted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) continuation: Option<Continuation>,
    pub(super) question: Option<Question>,
    pub(super) answer: Option<String>,
    pub(super) steer: Option<String>,
    pub(super) interrupt: Option<String>,
    pub(super) fenced: bool,
    pub(super) accepting_steer: bool,
}

#[derive(Serialize, Deserialize)]
pub(super) enum Continuation {
    Paused,
    Reserved(String),
}

#[derive(Serialize, Deserialize)]
pub(super) struct Record {
    pub(super) person: String,
    pub(super) device: String,
    pub(super) operation: Operation,
    pub(super) digest: [u8; 32],
    pub(super) receipt: Receipt,
    // A funding hold may retry when quota or consent becomes available. A
    // changed audience always needs the author's explicit reconfirmation.
    #[serde(default)]
    pub(super) funding_hold: bool,
}

impl Record {
    pub(super) fn dispatchable(&self) -> bool {
        self.receipt.disposition == D::Waiting || self.receipt.disposition == D::Held && self.funding_hold
    }

    pub(super) fn prompt(&self, chat: &Conversation) -> Result<FundingPrompt> {
        let Input::Prompt { text, draft_revision, .. } = &self.operation.input else { return Err(Error::Invalid) };
        Ok(FundingPrompt {
            chat_id: self.operation.chat_id.clone(), operation_id: self.operation.operation_id.clone(),
            draft_revision: *draft_revision, context: chat.context(), text: text.clone(),
        })
    }
}

impl Conversation {
    pub(super) fn tip(&self) -> HistoryTip {
        HistoryTip { sequence: self.events.len() as u64, revision: self.revision }
    }

    pub(super) fn context(&self) -> FundingContext {
        FundingContext { audience_revision: self.audience, policy_revision: POLICY }
    }

    pub(super) fn append(&mut self, id: String, at: i64, author: &str, destination: Destination,
        parent: Option<String>, text: String, disposition: D) -> u64 {
        let sequence = self.events.len() as u64 + 1;
        self.events.push(Event { id, sequence, at, author_id: author.into(), destination, parent, text, disposition });
        self.revision += 1;
        sequence
    }

    pub(super) fn update(&mut self, record: &mut Record, disposition: D) {
        if record.receipt.disposition == disposition { return }
        record.receipt.disposition = disposition;
        if let Some(sequence) = record.receipt.sequence {
            self.events[sequence as usize - 1].disposition = disposition;
        }
        self.revision += 1;
    }

    pub(super) fn check_revision(&self, revision: u64) -> Result<()> {
        (self.funding_revision == revision).then_some(()).ok_or(Error::Stale)
    }

    pub(super) fn invalidate_queue(&mut self, records: &mut BTreeMap<String, Record>, funding: &mut FundingLedger,
        id: &str, device: Option<&str>, change: Option<&access::ChatInvalidation>) -> Result<()> {
        let audience = change.is_some_and(|c| c.audience_changed);
        // Iterate the bounded queue by position: cancellation removes the current item.
        let mut index = 0;
        while index < self.queue.len() {
            let op = &self.queue[index];
            let record = records.get_mut(op).ok_or(Error::Unavailable)?;
            let revoked = device == Some(record.device.as_str()) || change.is_some_and(|c|
                c.person_id == record.person && (c.lost_rights.read || c.lost_rights.prompt));
            let payer_lost = self.run.as_ref().filter(|r| r.prompt == *op)
                .and_then(|r| funding.authority(&r.call).ok()).is_some_and(|a|
                    device == Some(a.payer_device_id) || change.is_some_and(|c| c.person_id == a.payer_id && c.lost_rights.read));
            if !revoked && !payer_lost && !audience { index += 1; continue; }
            if let Some(run) = self.run.as_mut().filter(|r| r.prompt == *op) {
                if run.admitted {
                    run.fenced = true;
                    self.paused = true;
                    self.update(record, D::Stopping);
                    index += 1;
                    continue;
                }
                // The writer cannot enter the handler before the committed admission.
                // Replacing the claim here fences a late Admit or Refused response.
                self.run = None;
            }
            if revoked {
                funding.cancel(op, &record.person)?;
                self.queue.remove(index);
                self.update(record, D::Canceled);
            } else {
                record.funding_hold = false;
                self.update(record, D::Held);
                index += 1;
            }
        }
        if self.queue.first().map(String::as_str) != funding.head_id(id) { return Err(Error::Held); }
        Ok(())
    }

    pub(super) fn invalidate_claims(&mut self, records: &mut BTreeMap<String, Record>, revoked: impl Fn(&Record) -> bool) {
        let Some(run) = self.run.as_mut() else { return };
        for op in [&mut run.answer, &mut run.steer] {
            if let Some(record) = op.as_ref().and_then(|id| records.get_mut(id))
                && revoked(record)
            {
                record.receipt.disposition = D::Unused;
                *op = None;
                self.revision += 1;
            }
        }
        if let Some(question) = run.question.as_mut() { question.pending = run.answer.is_some(); }
    }
}

fn permission(input: &Input) -> Permission {
    match input {
        Input::People { .. } => Permission::Discuss,
        Input::Prompt { .. } | Input::Reconfirm { .. } => Permission::Prompt,
        Input::Answer { .. } => Permission::Answer,
        Input::Interrupt { .. } | Input::Steer { .. } | Input::Resume { .. } => Permission::Manage,
        Input::Cancel { .. } => Permission::Read,
    }
}

pub(super) fn valid_text(text: &str) -> bool {
    text.len() <= MAX_TEXT && !text.trim().is_empty() && !text.contains('\0')
}

impl State {
    pub(super) fn outcome(&self, actor: Actor<'_>, chat: &str, id: &str) -> Result<Receipt> {
        self.access.authorize(actor, chat, Permission::Read, None)?;
        let record = self.records.get(id).filter(|r| r.person == actor.person_id && r.operation.chat_id == chat).ok_or(Error::Unavailable)?;
        Ok(record.receipt.clone())
    }

    fn open_question<'a>(&self, run: Option<&'a Run>, now: i64) -> Option<&'a Question> {
        run.filter(|r| !r.fenced && r.interrupt.is_none()).and_then(|r| r.question.as_ref()
            .filter(|q| q.expires_at > now && self.funding.check_reserved(&r.call, now).is_ok()))
    }

    pub(super) fn activity(&self, summary: &omp_core::collaboration::access::ChatSummary, person: &str, now: i64)
        -> Option<omp_core::collaboration::access::ChatActivity>
    {
        use omp_core::collaboration::access::ChatActivity::*;
        let chat = self.chats.get(&summary.chat_id)?;
        let run = chat.run.as_ref();
        if summary.rights.answer && self.open_question(run, now).is_some_and(|q| !q.pending) {
            return Some(Answer);
        }
        let through = self.attention.read_through_for(&summary.chat_id, person);
        if chat.events.iter().rev().take_while(|e| e.sequence > through).any(|e| e.author_id != person) {
            return Some(Unread);
        }
        run.filter(|r| !chat.paused && !r.fenced && r.interrupt.is_none() && r.question.is_none()).map(|_| Working)
    }

    pub(super) fn page(&self, actor: Actor<'_>, id: String, stamp: AccessStamp, before: Option<HistoryTip>, now: i64) -> Result<ChatPage> {
        self.access.authorize(actor, &id, Permission::Read, Some(stamp))?;
        let chat = self.chats.get(&id).ok_or(Error::Unavailable)?;
        let tip = chat.tip();
        let end = match before {
            None => chat.events.len(),
            Some(cursor) if cursor.revision == tip.revision && cursor.sequence > 0 && cursor.sequence <= tip.sequence => cursor.sequence as usize,
            _ => return Err(Error::Stale),
        };
        let start = end.saturating_sub(PAGE);
        let run = chat.run.as_ref();
        let mut question = self.open_question(run, now).cloned();
        if let Some(question) = &mut question && self.access.authorize(actor, &id, Permission::Answer, None).is_err() {
            question.choices.clear();
        }
        let queue: Vec<_> = chat.queue.iter().map(|op| {
            let seq = self.records[op].receipt.sequence.expect("accepted prompt");
            chat.events[seq as usize - 1].clone()
        }).collect();
        Ok(ChatPage {
            people: {
                let readers = self.access.readers(actor, &id)?;
                let mut names = BTreeMap::new();
                for person in readers.iter().map(|r| &r.person_id)
                    .chain(chat.events[start..end].iter().chain(&queue).map(|e| &e.author_id))
                {
                    if !names.contains_key(person) && let Some(name) = self.identities.display_name(person) {
                        names.insert(person.clone(), name.to_owned());
                    }
                }
                names
            },
            selection: self.funding.selection(&id)?, active_payer_id: run.and_then(|r| self.funding.call(&r.call).ok()).map(|call| call.payer_id),
            chat_id: id, tip, older: (start != 0).then_some(HistoryTip { sequence: start as u64, revision: tip.revision }),
            queue, events: chat.events[start..end].to_vec(), paused: chat.paused || chat.blocked,
            run_id: run.map(|r| r.target.run.0.simple().to_string()), question, partial: None,
            funding_revision: chat.funding_revision, policy_revision: POLICY,
        })
    }

    pub(super) fn submit(&mut self, actor: Actor<'_>, op: Operation, now: i64, limits: CallLimits) -> Result<Receipt> {
        let id = &op.chat_id;
        self.access.authorize(actor, id, Permission::Read, None)?;
        let bytes = serde_json::to_vec(&op).map_err(|_| Error::Invalid)?;
        let digest: [u8; 32] = ring::digest::digest(&ring::digest::SHA256, &bytes).as_ref().try_into().unwrap();
        if let Some(record) = self.records.get(&op.operation_id) {
            if record.person != actor.person_id || record.operation.chat_id != *id { return Err(Error::Unavailable) }
            if record.device != actor.device_id || record.digest != digest { return Err(Error::Conflict) }
            return Ok(record.receipt.clone());
        }
        if op.operation_id.len() != 32 || !op.operation_id.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) {
            return Err(Error::Invalid);
        }
        self.access.authorize(actor, id, permission(&op.input), Some(op.stamp))?;
        let chat = self.chats.get_mut(id).ok_or(Error::Unavailable)?;
        let mut receipt = Receipt { operation_id: op.operation_id.clone(), sequence: None, disposition: D::Published };
        let author = actor.person_id;
        if matches!(op.input, Input::People { .. } | Input::Prompt { .. } | Input::Steer { .. } | Input::Answer { .. })
            && !self.access.accepts_contributions(actor, id) { return Err(Error::Unavailable) }
        match &op.input {
            Input::People { text } => {
                if !valid_text(text) { return Err(Error::Invalid) }
                receipt.sequence = Some(chat.append(op.operation_id.clone(), now, author, Destination::People, None, text.clone(), D::Published));
            }
            Input::Prompt { text, draft_revision, funding_revision, mode } => {
                if !valid_text(text) || *draft_revision == 0 { return Err(Error::Invalid) }
                if chat.queue.len() >= PAGE || chat.blocked { return Err(Error::Held) }
                chat.check_revision(*funding_revision)?;
                // An accepted wake selects a payer, never a grant. Roll back both if reservation fails.
                if chat.queue.is_empty() && !chat.paused {
                    let before = self.funding.selection(id)?;
                    self.funding.record_wake(id, author)?;
                    if self.funding.selection(id)? != before { chat.funding_revision += 1; }
                }
                self.funding.enqueue(author, actor.device_id, FundingPrompt {
                    chat_id: id.clone(), operation_id: op.operation_id.clone(), draft_revision: *draft_revision,
                    context: chat.context(), text: text.clone(),
                }, mode.clone(), limits, now)?;
                receipt.disposition = D::Waiting;
                receipt.sequence = Some(chat.append(op.operation_id.clone(), now, author, Destination::Agent, None, text.clone(), D::Waiting));
                chat.queue.push(op.operation_id.clone());
            }
            Input::Cancel { prompt_id } | Input::Reconfirm { prompt_id, .. } => {
                let record = self.records.get_mut(prompt_id).filter(|r| r.person == author && r.operation.chat_id == *id).ok_or(Error::Unavailable)?;
                if !matches!(record.receipt.disposition, D::Waiting | D::Held) || chat.run.as_ref().is_some_and(|r| r.prompt == *prompt_id) { return Err(Error::Conflict) }
                if let Input::Reconfirm { funding_revision, approval_id, .. } = &op.input {
                    chat.check_revision(*funding_revision)?;
                    self.funding.reconfirm(author, actor.device_id, record.prompt(chat)?, approval_id.as_deref(), now)?;
                    record.operation.stamp = op.stamp;
                    record.funding_hold = false;
                    chat.update(record, D::Waiting);
                } else {
                    self.funding.cancel(prompt_id, author)?;
                    chat.queue.retain(|op| op != prompt_id);
                    chat.update(record, D::Canceled);
                }
            }
            Input::Resume { tip } => {
                if *tip != chat.tip() || chat.blocked || !chat.paused { return Err(Error::Stale) }
                if let Some(run) = &chat.run {
                    if run.fenced || run.interrupt.is_some() || !matches!(run.continuation, Some(Continuation::Paused)) {
                        return Err(Error::Stale);
                    }
                    let call = self.reserve_next(id, now, limits)?;
                    self.chats.get_mut(id).unwrap().run.as_mut().unwrap().continuation = Some(Continuation::Reserved(call.call_id));
                }
                let chat = self.chats.get_mut(id).unwrap();
                chat.paused = false;
                chat.revision += 1;
            }
            Input::Answer { run_id, .. } | Input::Interrupt { run_id, .. } | Input::Steer { run_id, .. } => {
                let tip = chat.tip();
                let run = chat.run.as_mut().filter(|r| !r.fenced && r.interrupt.is_none() && r.target.run.0.simple().to_string() == *run_id).ok_or(Error::Stale)?;
                match &op.input {
                    Input::Answer { question_id, version, choice_id, .. } => {
                        let q = run.question.as_mut().filter(|q| q.id == *question_id && q.version == *version && q.expires_at > now).ok_or(Error::Stale)?;
                        if q.pending || !q.choices.iter().any(|c| c.id == *choice_id) { return Err(Error::Conflict) }
                        self.funding.check_reserved(&run.call, now)?;
                        q.pending = true;
                        run.answer = Some(op.operation_id.clone());
                        receipt.disposition = D::AnswerPending;
                        chat.revision += 1;
                    }
                    Input::Steer { text, .. } => {
                        if !valid_text(text) { return Err(Error::Invalid) }
                        if run.accepting_steer && run.steer.is_none() {
                            run.steer = Some(op.operation_id.clone());
                            receipt.disposition = D::Waiting;
                        } else { receipt.disposition = D::Unused; }
                        chat.revision += 1;
                    }
                    Input::Interrupt { tip: expected, .. } => {
                        if *expected != tip { return Err(Error::Stale) }
                        chat.paused = true;
                        run.interrupt = Some(op.operation_id.clone());
                        let prompt = self.records.get_mut(&run.prompt).unwrap();
                        chat.update(prompt, D::Stopping);
                        receipt.disposition = D::Stopping;
                    }
                    _ => unreachable!(),
                }
            }
        }
        self.records.insert(op.operation_id.clone(), Record { person: author.into(), device: actor.device_id.into(), operation: op, digest, receipt: receipt.clone(), funding_hold: false });
        Ok(receipt)
    }
}
