//! Claim one prompt, then use only its private writer and reserved gateway call.
//! No borrow of the host survives a socket wait. The final write polls acquire
//! the same authority that processes revocation and journal commits.
use super::*;
use broker::{Gateway, PreparedRequest, SendPhase, TextMessage, TextReply, TextRole};
use omp_core::collaboration::{Choice, Destination, Disposition as D, Input, Question,
    attention::AlertCause, funding::{FundingCallState, FundingCall, FundingError}};
use omp_core::restricted_writer::{Command, Id, Input as Delivery, Reply as Proposal, Scope, Target};
use order::{Continuation, Run};
use std::{cell::Ref, num::NonZeroU32, time::Duration};
use tokio::time::Instant;
use writer::{Owner, Writer};

#[cfg(all(test, target_os = "linux"))]
mod tests;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Entry {
    scope: Scope,
    target: Target,
    sequence: u64,
    event_id: String,
    author: String,
}

fn opaque(id: &str) -> Result<Id> { Uuid::try_parse(id).map(Id).map_err(|_| Error::Invalid) }
fn number(n: u64) -> Result<NonZeroU32> { u32::try_from(n).ok().and_then(NonZeroU32::new).ok_or(Error::Held) }
fn fresh() -> Id { Id(Uuid::new_v4()) }
fn string(id: Id) -> String { id.0.simple().to_string() }
pub(super) fn cause(q: &Question) -> AlertCause { AlertCause::Question { question_id: q.id.clone(), version: q.version.into() } }

struct Claim<'a> { chat: &'a str, scope: Scope, target: Target }

impl Host {
    pub(super) fn partial(&self, chat: &str, at: i64) -> Option<&omp_core::collaboration::PartialReply> {
        let partial = self.partials.get(chat)?;
        let conversation = self.state.chats.get(chat)?;
        let run = conversation.run.as_ref()?;
        if conversation.blocked || run.fenced || run.interrupt.is_some()
            || opaque(&partial.run_id).ok()? != run.target.run { return None }
        self.policy.gateway(self.state.run_route(chat, run, at).ok()?).ok()?;
        self.state.funding.check_publication(&run.call, at).ok()?;
        Some(partial)
    }
}

impl Claim<'_> {
    fn owned<'a>(&self, host: &'a Host) -> Result<&'a Run> {
        host.current()?;
        let chat = host.state.chats.get(self.chat).ok_or(Error::Unavailable)?;
        if chat.blocked || chat.owner.map(|(scope, _)| scope) != Some(self.scope) { return Err(Error::Held) }
        chat.run.as_ref().filter(|run| run.target == self.target && !run.fenced).ok_or(Error::Stale)
    }

    fn active<'a>(&self, host: &'a Host) -> Result<&'a Run> {
        let run = self.owned(host)?;
        if run.interrupt.is_some() { return Err(Error::Stale) }
        Ok(run)
    }

    fn publication(&self, host: &Host, interrupted: bool, at: i64) -> Result<()> {
        let run = self.owned(host)?;
        if interrupted != run.interrupt.is_some() { return Err(Error::Stale) }
        if let Some(stop) = &run.interrupt {
            let record = &host.state.records[stop];
            let actor = host.state.identities.actor(&record.device, at).filter(|a| a.person_id == record.person).ok_or(Error::Unavailable)?;
            host.state.access.authorize(actor, self.chat, Permission::Manage, Some(record.operation.stamp))?;
        }
        host.policy.gateway(host.state.run_route(self.chat, run, at)?)?;
        host.state.funding.check_publication(&run.call, at)?;
        Ok(())
    }

    fn check<'a>(&self, host: &'a Host, at: i64) -> Result<&'a Run> {
        let run = self.active(host)?;
        host.policy.gateway(host.state.run_route(self.chat, run, at)?)?;
        Ok(run)
    }

    fn check_offer(&self, host: &Host, at: i64) -> Result<()> {
        let run = self.check(host, at)?;
        let Some(Continuation::Reserved(next)) = &run.continuation else { return Err(Error::Stale) };
        host.state.funding.check_publication(&run.call, at)?;
        host.state.funding.check_reserved(next, at)?;
        Ok(())
    }

    fn pipe<'a>(&self, shared: &'a Shared, publishing: bool) -> Option<Ref<'a, Host>> {
        let host = shared.borrow();
        let at = now();
        let call = &self.check(&host, at).ok()?.call;
        if publishing { host.state.funding.check_publication(call, at).ok()?; }
        else { host.state.funding.check_reserved(call, at).ok()?; }
        Some(host)
    }

    fn entry(&self, host: &Host, sequence: u64) -> Result<Entry> {
        let s = &host.state;
        let event = &s.chats[self.chat].events[sequence as usize - 1];
        let author = if matches!(event.destination, Destination::Reply | Destination::Question) {
            s.access.agent_name(self.chat).ok_or(Error::Unavailable)?
        } else { s.identities.display_name(&event.author_id).ok_or(Error::Unavailable)? };
        Ok(Entry { scope: self.scope, target: self.target, sequence, event_id: event.id.clone(), author: author.into() })
    }

    fn journal(&self, host: &mut Host, at: i64, action: &'static str, sequence: u64) -> Result<()> {
        let entry = self.entry(host, sequence)?;
        host.persist("writer", action, at, Some((&string(self.scope.binding), &entry)))
    }

    fn prepare(&self, host: &Host) -> Result<(Gateway, PreparedRequest, FundingCall)> {
        let run = self.check(host, now())?;
        let call = host.state.funding.call(&run.call)?;
        let gateway = host.policy.gateway(&call.route)?;
        let entries: Vec<Entry> = host.store.read_journal(&string(self.scope.binding)).map_err(|_| Error::Held)?;
        let chat = &host.state.chats[self.chat];
        let mut messages = Vec::with_capacity(entries.len());
        for entry in &entries {
            if entry.scope.binding != self.scope.binding || entry.scope.branch != self.scope.branch || entry.scope.session != self.scope.session
                || entry.scope.policy != self.scope.policy || entry.scope.generation > self.scope.generation { return Err(Error::Held) }
            let event = chat.events.get(entry.sequence.saturating_sub(1) as usize).filter(|e| e.id == entry.event_id).ok_or(Error::Held)?;
            let role = match event.destination {
                Destination::Agent | Destination::Answer | Destination::Steer => TextRole::User,
                Destination::Reply | Destination::Question => TextRole::Assistant,
                Destination::People | Destination::Audience => return Err(Error::Held),
            };
            messages.push(TextMessage { role, author_id: &event.author_id, author: &entry.author, text: &event.text });
        }
        if entries.last().is_none_or(|entry| entry.target != self.target) { return Err(Error::Held) }
        let request = gateway.prepare(&call.call_id, &call.payer_id, call.limits, &messages).map_err(|_| Error::Invalid)?;
        Ok((gateway.clone(), request, call))
    }

    async fn cancellation(&self, shared: &Shared) {
        loop {
            tokio::time::sleep(Duration::from_millis(100)).await;
            if self.publication(&shared.borrow(), false, now()).is_err() { return; }
        }
    }

    async fn send(&self, shared: &Shared) -> Result<(TextReply, Option<String>)> {
        let (gateway, request, call) = self.prepare(&shared.borrow())?;
        let handoff = funding::Handoff { payer_id: &call.payer_id, route: &call.route, limits: request.limits() };
        let ticket = shared.borrow_mut().change("gateway", "arm", now(), |s, _, _| {
            Ok(s.funding.arm(request.call_id(), &request.handoff(), now())?)
        })?;
        let result = gateway.send(request, self.cancellation(shared), |attempt| {
            let mut host = shared.borrow_mut();
            let at = now();
            self.check(&host, at).map_err(|_| ())?;
            host.state.funding.check_write(&ticket, &handoff, at).map_err(|_| ())?;
            attempt.write(|| {
                host.state.funding.confirm_started(&ticket).map_err(|_| ())?;
                host.persist("gateway", "started", at, None).map_err(|_| ())
            })
        }, |delta| {
            let mut host = shared.borrow_mut();
            let at = now();
            let run = self.owned(&host).map_err(|_| ())?;
            if run.call != call.call_id { return Err(()) }
            // Validate in-flight frames but never extend the retained prefix after Stop.
            if run.interrupt.is_some() { return Ok(()) }
            self.check(&host, at).map_err(|_| ())?;
            host.state.funding.check_publication(&run.call, at).map_err(|_| ())?;
            if let Some(partial) = host.partials.get_mut(self.chat) {
                partial.text.push_str(delta);
                partial.version += 1;
            } else {
                host.partials.insert(self.chat.into(), omp_core::collaboration::PartialReply {
                    run_id: string(self.target.run), version: 1, text: delta.into(),
                });
            }
            Ok(())
        }).await;
        let mut host = shared.borrow_mut();
        let partial = host.partials.remove(self.chat);
        match result {
            Ok(reply) => {
                host.current()?;
                host.state.funding.complete(&call.call_id)?;
                host.persist("gateway", "complete", now(), None)?;
                let interrupted = matches!(reply, TextReply::Interrupted);
                self.publication(&host, interrupted, now())?;
                Ok((reply, partial.map(|p| p.text)))
            }
            Err(err) => {
                if err.phase == SendPhase::ZeroBytes {
                    host.current()?;
                    host.state.funding.prove_unused(&ticket)?;
                    host.persist("gateway", "unused", now(), None)?;
                }
                Err(Error::Held)
            }
        }
    }

    async fn request(&self, shared: &Shared, writer: &mut Writer) -> Result<Id> {
        let command = Command::Admitted { target: self.target };
        let Some(Proposal::Request { call, .. }) = writer.exchange(self.scope, command, || self.pipe(shared, false)).await.map_err(|_| Error::Held)? else { return Err(Error::Held) };
        Ok(call)
    }

    fn validate_input(&self, host: &Host, op: &str, at: i64) -> Result<()> {
        let run = self.check(host, at)?;
        let r = host.state.records.get(op).ok_or(Error::Stale)?;
        let permission = match &r.operation.input {
            Input::Answer { question_id, version, choice_id, .. } if run.answer.as_deref() == Some(op) && run.question.as_ref().is_some_and(|q|
                q.id == *question_id && q.version == *version && q.expires_at > at && q.choices.iter().any(|c| c.id == *choice_id)) => Permission::Answer,
            Input::Steer { .. } if run.steer.as_deref() == Some(op) => Permission::Manage,
            _ => return Err(Error::Stale),
        };
        let actor = host.state.identities.actor(&r.device, at).filter(|a| a.person_id == r.person).ok_or(Error::Unavailable)?;
        host.state.access.authorize(actor, self.chat, permission, Some(r.operation.stamp))?;
        host.state.funding.check_reserved(&run.call, at)?;
        Ok(())
    }

    async fn consume(&mut self, shared: &Shared, writer: &mut Writer, op: &str) -> Result<Id> {
        let (target, author, input) = {
            let host = shared.borrow();
            self.validate_input(&host, op, now())?;
            let r = &host.state.records[op];
            let target = Target { command: opaque(op)?, claim: fresh(), grant: number(r.operation.stamp.permission_generation)?,
                journal: number(u64::from(self.target.journal.get()) + 1)?, ..self.target };
            let input = match &r.operation.input {
                Input::Answer { question_id, version, choice_id, .. } => Delivery::Answer {
                    question: opaque(question_id)?, version: number((*version).into())?, choice: opaque(choice_id)?,
                },
                Input::Steer { text, .. } => Delivery::Steer { text: text.clone() },
                _ => return Err(Error::Stale),
            };
            (target, opaque(&r.person)?, input)
        };
        let reply = writer.exchange(self.scope, Command::Deliver { target, author, input }, || {
            let host = shared.borrow();
            self.validate_input(&host, op, now()).ok()?;
            Some(host)
        }).await.map_err(|_| Error::Held)?;
        let Some(Proposal::Consume { event, .. }) = reply else { return Err(Error::Held) };
        {
            let mut host = shared.borrow_mut();
            let at = now();
            self.validate_input(&host, op, at)?;
            let s = &mut host.state;
            let r = s.records.get_mut(op).unwrap();
            let chat = s.chats.get_mut(self.chat).unwrap();
            let run = chat.run.as_mut().unwrap();
            let (kind, text, parent) = match &r.operation.input {
                Input::Answer { choice_id, .. } => {
                    let question = run.question.take().unwrap();
                    s.attention.settle(self.chat, &cause(&question));
                    run.answer = None;
                    let choice = question.choices.into_iter().find(|c| c.id == *choice_id).unwrap();
                    (Destination::Answer, choice.text, question.id)
                }
                Input::Steer { text, .. } => {
                    run.steer = None;
                    (Destination::Steer, text.clone(), run.prompt.clone())
                }
                _ => unreachable!(),
            };
            run.target = target;
            self.target = target;
            chat.journal = target.journal.get();
            let seq = chat.append(string(event), at, &r.person, kind, Some(parent), text, D::Consumed);
            r.receipt.sequence = Some(seq);
            r.receipt.disposition = D::Consumed;
            self.journal(&mut host, at, "consume", seq)?;
        }
        self.request(shared, writer).await
    }

    async fn ask(&mut self, shared: &Shared, writer: &mut Writer, call: Id, text: String, choices: Vec<String>) -> Result<Id> {
        {
            let mut host = shared.borrow_mut();
            let at = now();
            self.check(&host, at)?;
            let limits = host.policy.limits;
            host.change("dispatcher", "prepare_question", at, |s, _, _| {
                s.prepare_question(self.chat, at, limits)
            })?;
        }
        // The model's question stays private on this live task. The durable
        // hold does not let a replacement writer re-create or offer it.
        let mut next_probe = Instant::now() + Duration::from_secs(1);
        loop {
            {
                let host = shared.borrow();
                let at = now();
                let run = self.check(&host, at)?;
                host.state.funding.check_publication(&run.call, at)?;
                if matches!(run.continuation, Some(Continuation::Reserved(_))) { break; }
            }
            if Instant::now() >= next_probe {
                // Only a liveness check on the original authenticated pipes.
                // Its answer is not authority to reserve or deliver anything.
                writer.exchange(self.scope, Command::Status { target: self.target }, || self.pipe(shared, true))
                    .await.map_err(|_| Error::Held)?;
                next_probe = Instant::now() + Duration::from_secs(1);
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let question = fresh();
        let choices: Vec<_> = choices.into_iter().map(|text| Choice { id: id(), text }).collect();
        let command = Command::Question { target: self.target, call, question, version: NonZeroU32::MIN,
            choices: choices.iter().map(|c| opaque(&c.id)).collect::<Result<_>>()? };
        let Some(Proposal::Waiting { .. }) = writer.exchange(self.scope, command, || {
            let host = shared.borrow();
            self.check_offer(&host, now()).ok()?;
            Some(host)
        }).await.map_err(|_| Error::Held)? else { return Err(Error::Held) };
        {
            let mut host = shared.borrow_mut();
            let at = now();
            self.check_offer(&host, at)?;
            let s = &mut host.state;
            let chat = s.chats.get_mut(self.chat).unwrap();
            let run = chat.run.as_mut().unwrap();
            let actor = s.identities.actor(&s.records[&run.prompt].device, at).ok_or(Error::Unavailable)?;
            let readers = s.access.readers(actor, self.chat)?;
            if !readers.iter().any(|r| r.rights.answer) { return Err(Error::Held) }
            let q = Question { id: string(question), run_id: string(self.target.run), version: 1, text: text.clone(), choices, pending: false, expires_at: at + 900 };
            for reader in readers.iter().filter(|r| r.rights.answer) {
                s.attention.notify(ChatScope { chat_id: self.chat, readers: &readers }, &reader.person_id, cause(&q), at, q.expires_at).map_err(|_| Error::Held)?;
            }
            let Some(Continuation::Reserved(next)) = run.continuation.take() else { unreachable!() };
            run.call = next;
            run.question = Some(q);
            let parent = run.prompt.clone();
            let agent = &s.access.binding(self.chat).unwrap().agent_id;
            let seq = chat.append(string(question), at, agent, Destination::Question, Some(parent), text, D::Published);
            self.journal(&mut host, at, "question", seq)?;
        }
        loop {
            let answer = {
                let host = shared.borrow();
                let run = self.active(&host)?;
                let at = now();
                if run.question.as_ref().is_none_or(|q| q.expires_at <= at) { return Err(Error::Held) }
                host.state.funding.check_reserved(&run.call, at)?;
                run.answer.clone()
            };
            if let Some(op) = answer { return self.consume(shared, writer, &op).await; }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    async fn turn(&mut self, shared: &Shared, writer: &mut Writer) -> Result<()> {
        let deliver = {
            let host = shared.borrow();
            let run = self.active(&host)?;
            let r = &host.state.records[&run.prompt];
            let Input::Prompt { text, .. } = &r.operation.input else { return Err(Error::Invalid) };
            Command::Deliver { target: self.target, author: opaque(&r.person)?, input: Delivery::Prompt { text: text.clone() } }
        };
        let reply = writer.exchange(self.scope, deliver, || self.pipe(shared, false)).await.map_err(|_| Error::Held)?;
        {
            let mut host = shared.borrow_mut();
            let at = now();
            self.check(&host, at)?;
            let s = &mut host.state;
            let chat = s.chats.get_mut(self.chat).unwrap();
            let run = chat.run.as_mut().unwrap();
            let record = s.records.get_mut(&run.prompt).unwrap();
            if matches!(reply, Some(Proposal::Refused { .. })) {
                s.funding.cancel(&run.prompt, &record.person)?;
                chat.queue.remove(0);
                chat.run = None;
                chat.update(record, D::Canceled);
                return host.persist("writer", "refused", at, None);
            }
            if !matches!(reply, Some(Proposal::Admit { .. })) { return Err(Error::Held) }
            s.funding.check_reserved(&run.call, at)?;
            run.admitted = true;
            run.accepting_steer = true;
            chat.update(record, D::Running);
            let sequence = record.receipt.sequence.unwrap();
            self.journal(&mut host, at, "admit", sequence)?;
        }
        let mut call = self.request(shared, writer).await?;
        let steer = {
            let mut host = shared.borrow_mut();
            self.check(&host, now())?;
            let run = host.state.chats.get_mut(self.chat).unwrap().run.as_mut().unwrap();
            run.accepting_steer = false;
            run.steer.clone()
        };
        if let Some(op) = steer { call = self.consume(shared, writer, &op).await?; }
        let (text, interrupted) = loop {
            match self.send(shared).await? {
                (TextReply::Final { text }, _) => break (text, false),
                (TextReply::Interrupted, Some(text)) if !text.trim().is_empty() => break (text, true),
                // No text to publish. Confirm the writer exit before settling the stop.
                (TextReply::Interrupted, _) => return Ok(()),
                (TextReply::Question { text, choices }, _) => { call = self.ask(shared, writer, call, text, choices).await?; }
            }
        };
        let command = Command::Complete { target: self.target, call, text };
        let Some(Proposal::Publish { event, text, .. }) = writer.exchange(self.scope, command, || {
            let host = shared.borrow();
            self.publication(&host, interrupted, now()).ok()?;
            Some(host)
        }).await.map_err(|_| Error::Held)? else { return Err(Error::Held) };
        {
            let mut host = shared.borrow_mut();
            let at = now();
            self.publication(&host, interrupted, at)?;
            let s = &mut host.state;
            let chat = s.chats.get_mut(self.chat).unwrap();
            let run = chat.run.as_ref().unwrap();
            if let Some(stop) = &run.interrupt {
                s.records.get_mut(stop).unwrap().receipt.disposition = D::Interrupted;
            }
            let record = s.records.get_mut(&run.prompt).unwrap();
            let actor = s.identities.actor(&record.device, at).ok_or(Error::Unavailable)?;
            let readers = s.access.readers(actor, self.chat)?;
            s.funding.finish(&run.prompt)?;
            let turn_id = string(self.target.run);
            let cause = if interrupted { AlertCause::TurnFailed { turn_id } } else { AlertCause::TurnCompleted { turn_id } };
            s.attention.notify(ChatScope { chat_id: self.chat, readers: &readers }, &record.person,
                cause, at, at + 86400).map_err(|_| Error::Held)?;
            chat.run = None;
            let parent = chat.queue.remove(0);
            chat.update(record, if interrupted { D::Interrupted } else { D::Completed });
            let agent = &s.access.binding(self.chat).unwrap().agent_id;
            let status = if interrupted { D::Interrupted } else { D::Published };
            let seq = chat.append(string(event), at, agent, Destination::Reply, Some(parent), text, status);
            self.journal(&mut host, at, if interrupted { "interrupt" } else { "publish" }, seq)?;
        }
        // A lost receipt never rolls back a committed turn. Only an opaque identifier crosses here.
        writer.exchange(self.scope, Command::Committed { target: self.target, event }, || {
            let host = shared.borrow();
            host.current().ok()?;
            (host.state.chats[self.chat].owner?.0 == self.scope).then_some(host)
        }).await.map_err(|_| Error::Held)?;
        Ok(())
    }
}

fn claim<'a>(host: &mut Host, id: &'a str) -> Result<(Claim<'a>, Owner)> {
    host.current()?;
    let at = now();
    let s = &mut host.state;
    let chat = s.chats.get_mut(id).ok_or(Error::Unavailable)?;
    if chat.paused || chat.blocked || chat.run.is_some() { return Err(Error::Held) }
    let prompt = chat.queue.first().ok_or(Error::Held)?;
    let record = &s.records[prompt];
    if !record.dispatchable() { return Err(Error::Held) }
    let author = s.identities.actor(&record.device, at).ok_or(Error::Unavailable)?;
    let stamp = s.access.authorize(author, id, Permission::Prompt, Some(record.operation.stamp))?;
    let binding = s.access.binding(id).ok_or(Error::Unavailable)?;
    let scope = Scope { binding: opaque(&binding.binding_id)?, session: opaque(&binding.session_id)?, branch: opaque(&binding.branch_id)?,
        policy: number(binding.profile_revision)?, generation: number(chat.owner.map_or(1, |(previous, _)| u64::from(previous.generation.get()) + 1))? };
    let target = Target { run: fresh(), command: opaque(prompt)?, claim: fresh(), audience: number(stamp.audience_revision)?,
        grant: number(stamp.permission_generation)?, journal: number(u64::from(chat.journal) + 1)? };
    let call = match s.funding.reserve(prompt, None, at) {
        Ok(call) => call,
        Err(error) => {
            let record = s.records.get_mut(prompt).ok_or(Error::Held)?;
            if record.receipt.disposition != D::Held {
                record.funding_hold = true;
                chat.update(record, D::Held);
                host.persist("dispatcher", "funding_hold", at, None)?;
            }
            return Err(error.into());
        }
    };
    let path = host.policy.root.join(&binding.session_id);
    let owner = match chat.owner {
        None => Owner::create(&path, scope),
        Some((previous, identity)) => Owner::open(&path, identity).and_then(|owner| {
            owner.advance(previous, scope)?;
            Ok(owner)
        }),
    };
    let owner = match owner {
        Ok(owner) => owner,
        Err(_) => {
            // Provisioning may fail after reserving a replacement payer.
            // Never expose a debit that did not commit.
            host.state = host.store.read().map_err(|_| { host.closed = true; Error::Held })?;
            return Err(Error::Held);
        }
    };
    s.records.get_mut(prompt).unwrap().funding_hold = false;
    chat.owner = Some((scope, owner.identity()));
    chat.journal = target.journal.get();
    chat.run = Some(Run { prompt: prompt.clone(), target, call: call.call_id, admitted: false, continuation: None, question: None, answer: None,
        steer: None, interrupt: None, fenced: false, accepting_steer: false });
    chat.revision += 1;
    host.persist("dispatcher", "claim", at, None)?;
    Ok((Claim { chat: id, scope, target }, owner))
}

impl State {
    fn run_route(&self, chat: &str, run: &Run, at: i64) -> Result<&ModelRoute> {
        let a = self.funding.authority(&run.call)?;
        let origin = &self.records[&run.prompt];
        if a.chat_id != chat || a.prompt.operation_id != run.prompt || a.author_id != origin.person
            || a.author_device_id != origin.device || self.funding.head_id(chat) != Some(run.prompt.as_str()) { return Err(Error::Held) }
        let author = self.identities.actor(a.author_device_id, at).filter(|v| v.person_id == a.author_id).ok_or(Error::Unavailable)?;
        let payer = self.identities.actor(a.payer_device_id, at).filter(|v| v.person_id == a.payer_id && v.rights.prompt).ok_or(Error::Unavailable)?;
        self.access.authorize(author, chat, Permission::Prompt, Some(origin.operation.stamp))?;
        self.access.authorize(payer, chat, Permission::Read, None)?;
        Ok(a.route)
    }

    pub(super) fn reserve_next(&mut self, id: &str, at: i64, limits: CallLimits) -> Result<FundingCall> {
        let run = self.chats[id].run.as_ref().unwrap();
        self.run_route(id, run, at)?;
        self.funding.check_publication(&run.call, at)?;
        let step = self.funding.call(&run.call)?.step + 1;
        Ok(self.funding.reserve_continuation(&run.prompt, step, limits, at)?)
    }

    fn prepare_question(&mut self, id: &str, at: i64, limits: CallLimits) -> Result<()> {
        let continuation = match self.reserve_next(id, at, limits) {
            Ok(call) => Continuation::Reserved(call.call_id),
            Err(Error::Funding(FundingError::ConsentBudget | FundingError::Quota)) => Continuation::Paused,
            Err(error) => return Err(error),
        };
        let chat = self.chats.get_mut(id).unwrap();
        if matches!(continuation, Continuation::Paused) {
            chat.paused = true;
            chat.revision += 1;
        }
        chat.run.as_mut().unwrap().continuation = Some(continuation);
        Ok(())
    }

    pub(super) fn lost(&mut self, id: &str, exited: bool) -> Result<()> {
        let chat = self.chats.get_mut(id).ok_or(Error::Unavailable)?;
        if !exited { chat.blocked = true; }
        let Some(run) = chat.run.as_ref() else { return Ok(()) };
        chat.paused = true;
        let status = self.funding.call(&run.call)?.state;
        if let Some(q) = &run.question { self.attention.settle(id, &cause(q)); }
        let origin = &self.records[&run.prompt];
        let at = now();
        if let Some(actor) = self.identities.actor(&origin.device, at)
            && let Ok(readers) = self.access.readers(actor, id)
        {
            self.attention.notify(ChatScope { chat_id: id, readers: &readers }, &origin.person,
                AlertCause::TurnFailed { turn_id: string(run.target.run) }, at, at + 86400).map_err(|_| Error::Held)?;
        }
        if !exited || status == FundingCallState::PossiblySpent {
            chat.run.as_mut().unwrap().fenced = true;
            let run = chat.run.as_ref().unwrap();
            chat.blocked = true;
            for pending in [&run.answer, &run.steer, &run.interrupt].into_iter().flatten() {
                self.records.get_mut(pending).unwrap().receipt.disposition = D::Unconfirmed;
            }
            let record = self.records.get_mut(&run.prompt).unwrap();
            chat.update(record, D::Unconfirmed);
            return Ok(());
        }
        chat.invalidate_claims(&mut self.records, |_| true);
        let run = chat.run.take().unwrap();
        let record = self.records.get_mut(&run.prompt).unwrap();
        if status == FundingCallState::Complete || self.funding.call(&run.call)?.step != 0 {
            self.funding.finish(&run.prompt)?;
        } else { self.funding.cancel(&run.prompt, &record.person)?; }
        chat.queue.remove(0);
        let outcome = if let Some(interrupt) = run.interrupt {
            self.records.get_mut(&interrupt).unwrap().receipt.disposition = D::Interrupted;
            D::Interrupted
        } else { D::Failed };
        chat.update(self.records.get_mut(&run.prompt).unwrap(), outcome);
        Ok(())
    }
}

pub(super) async fn drive(shared: &Shared, chat: &str) -> Result<()> {
    let (mut claim, owner) = claim(&mut shared.borrow_mut(), chat)?;
    let executable = shared.borrow().policy.writer.clone();
    let launched = Writer::launch(&owner, &executable, claim.scope, || claim.pipe(shared, false)).await;
    let (result, exited) = match launched {
        Ok(mut writer) => {
            let result = claim.turn(shared, &mut writer).await;
            let exited = writer.stop().await.is_ok() || writer.confirm_exit().await.is_ok();
            (result, exited)
        }
        Err(_) => (Err(Error::Held), false),
    };
    let mut host = shared.borrow_mut();
    host.current()?;
    if host.state.chats[chat].owner.map(|(scope, _)| scope) != Some(claim.scope) { return Err(Error::Held) }
    if host.state.chats[chat].run.is_some() || !exited {
        host.change("writer", "fence", now(), |s, _, _| s.lost(chat, exited))?;
    }
    if !exited { return Err(Error::Held) }
    result
}
