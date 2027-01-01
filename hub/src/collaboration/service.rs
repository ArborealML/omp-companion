use super::*;
use omp_core::collaboration::Disposition;
use std::{collections::BTreeSet, io, path::Path};
use tokio::io::{AsyncRead, AsyncWrite};

#[derive(Clone)]
pub(crate) struct Service {
    host: Shared,
    // A turn can be committed before its old writer has exited. Keep the slot
    // until the process has been reaped, not just until the queue changes.
    running: Rc<RefCell<BTreeSet<String>>>,
}

impl Service {
    pub(crate) fn open(registry: &Rc<RefCell<crate::devices::Devices>>, pin: &str, sessions: &Path,
        paired_only: bool) -> io::Result<Option<Self>> {
        let Some(path) = std::env::var_os("OMP_HUB_RESTRICTED_CONFIG") else { return Ok(None) };
        if !cfg!(feature = "restricted-chat") || !paired_only {
            return Err(io::Error::other("Shared chat requires a qualified hub and --paired-only."));
        }
        match activation::start(Path::new(&path), registry, pin, sessions) {
            Ok(host) => Ok(Some(Self { host, running: Default::default() })),
            Err(_) => {
                eprintln!("Shared chat is unavailable. Check enrollment, policy and independent recovery records.");
                Ok(None)
            }
        }
    }

    pub(crate) fn admitted(&self, token: &str) -> bool { channel::admitted(&self.host, token) }

    pub(crate) async fn serve<S: AsyncRead + AsyncWrite + Unpin>(&self, stream: channel::MemberStream<S>, gate: channel::Gate, token: String) {
        channel::serve(stream, self.host.clone(), gate, token, || self.wake()).await;
    }

    pub(crate) fn wake(&self) {
        let host = self.host.borrow();
        if host.closed { return; }
        let mut running = self.running.borrow_mut();
        for (id, chat) in &host.state.chats {
            if running.contains(id) || !ready(&host.state, chat) { continue; }
            running.insert(id.clone());
            let service = self.clone();
            let id = id.clone();
            tokio::task::spawn_local(async move {
                loop {
                    let before = {
                        let host = service.host.borrow();
                        let chat = &host.state.chats[&id];
                        if host.closed || !ready(&host.state, chat) { break; }
                        (chat.revision, chat.funding_revision)
                    };
                    if dispatch::drive(&service.host, &id).await.is_err() {
                        let host = service.host.borrow();
                        let chat = &host.state.chats[&id];
                        // A reconfirmation can arrive while the invalidated writer
                        // exits. That wake could not acquire this task's slot.
                        if before == (chat.revision, chat.funding_revision) || !chat.queue.first()
                            .and_then(|op| host.state.records.get(op)).is_some_and(|r| r.receipt.disposition == Disposition::Waiting)
                        { break; }
                    }
                }
                service.running.borrow_mut().remove(&id);
            });
        }
    }
}

fn ready(state: &State, chat: &Conversation) -> bool {
    !chat.paused && !chat.blocked && chat.run.is_none() && chat.queue.first()
        .and_then(|id| state.records.get(id)).is_some_and(Record::dispatchable)
}

impl Host {
    pub(super) fn recover(&mut self) -> Result<()> {
        self.current()?;
        let mut changed = false;
        for (id, chat) in &mut self.state.chats {
            if self.state.funding.head_id(id) != chat.queue.first().map(String::as_str) { return Err(Error::Held) }
            if let Some((scope, identity)) = chat.owner {
                let binding = self.state.access.binding(id).ok_or(Error::Held)?;
                if scope.session.0.simple().to_string() != binding.session_id
                    || scope.binding.0.simple().to_string() != binding.binding_id
                    || scope.branch.0.simple().to_string() != binding.branch_id
                    || u64::from(scope.policy.get()) != binding.profile_revision { return Err(Error::Held) }
                let owner = writer::Owner::open(&self.policy.root.join(&binding.session_id), identity).map_err(|_| Error::Held)?;
                if !owner.exit_recorded(scope).map_err(|_| Error::Held)? && !chat.blocked {
                    chat.blocked = true;
                    chat.paused = true;
                    changed = true;
                }
            }
            // A funding hold also belongs to the original live writer. Even
            // when no question was offered, restart cannot resume that turn.
            if let Some(run) = &mut chat.run {
                let record = self.state.records.get_mut(&run.prompt).ok_or(Error::Held)?;
                if !run.fenced || record.receipt.disposition != Disposition::Unconfirmed {
                    run.fenced = true;
                    chat.paused = true;
                    chat.blocked = true;
                    if let Some(q) = &run.question {
                        self.state.attention.settle(id, &dispatch::cause(q));
                    }
                    for pending in [&run.answer, &run.steer, &run.interrupt].into_iter().flatten() {
                        self.state.records.get_mut(pending).ok_or(Error::Held)?.receipt.disposition = Disposition::Unconfirmed;
                    }
                    let record = self.state.records.get_mut(&run.prompt).ok_or(Error::Held)?;
                    chat.update(record, Disposition::Unconfirmed);
                    changed = true;
                }
            }
        }
        if changed { self.persist("dispatcher", "recover", now(), None)?; }
        Ok(())
    }
}
