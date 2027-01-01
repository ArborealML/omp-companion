use super::super::RoutedInput;
use super::*;
use crate::lifecycle::StartOutcome;
use omp_core::protocol::Client;

pub(super) struct Dispatch {
    pub peer: PeerId,
    session: String,
    result: oneshot::Sender<Option<String>>,
}

impl Hub {
    pub(in crate::router) fn delegation_result(
        &mut self,
        peer: PeerId,
        request: &str,
        session: &str,
        error: Option<&str>,
    ) -> bool {
        if self
            .tasks
            .delegations
            .get(request)
            .is_none_or(|d| d.peer != peer || d.session != session)
        {
            return false;
        }
        let dispatch = self.tasks.delegations.remove(request).unwrap();
        let _ = dispatch.result.send(error.map(|_| {
            "The agent could not accept the message. Check the target conversation.".into()
        }));
        self.sync_idle_clock(peer, false);
        true
    }

    fn settle_delegate(&mut self, mut job: Job, session: String, error: Option<String>) {
        job.source = Source::Settlement { session, error };
        job.action.reply = None;
        self.enqueue_task(job);
    }

    fn submit_to_live(
        &mut self,
        task: &Assignment,
        action: &mut Action,
        key: &str,
    ) -> Option<oneshot::Receiver<Option<String>>> {
        let session = &action.session;
        let peer = *self.owners.get(session)?;
        if self
            .requests
            .values()
            .any(|p| p.owner == peer && p.kind.changes_session())
            || self.tasks.delegations.values().any(|d| d.peer == peer)
            || self.suspending(peer, session).is_some()
        {
            return None;
        }
        let bridge = self.peers.get_mut(&peer)?;
        let state = bridge.state.as_ref()?;
        let reply = action.reply.take()?;
        if state.session.project != task.project
            || state.session.busy
            || state.dialog.is_some()
            || state.decision.is_some()
            || state
                .controls
                .as_ref()
                .is_some_and(|c| c.running || c.owner_waiting || !c.queue.is_empty())
            || !reply.files.is_empty() && !state.controls.as_ref().is_some_and(|c| c.files)
        {
            return None;
        }
        let message = Client::Submit {
            id: session.clone(),
            revision: state.revision.clone(),
            request: key.into(),
            text: reply.text,
            images: vec![],
            files: reply.files,
        };
        let frame = if let Some(scope) = &state.receipts {
            serde_json::to_string(&RoutedInput {
                action: &message,
                command: format!("{scope}:{key}"),
            })
            .ok()?
        } else {
            serde_json::to_string(&message).ok()?
        };
        let (result, rx) = oneshot::channel();
        self.tasks.delegations.insert(
            key.into(),
            Dispatch {
                peer,
                session: session.clone(),
                result,
            },
        );
        bridge.clone_epoch += 1;
        bridge.send(frame.into());
        self.sync_idle_clock(peer, true);
        Some(rx)
    }

    // Commit the submission intent *before* touching either launcher. A retry
    // can recover that receipt but can never run the reviewed prompt twice.
    pub(super) fn delegate_task(&mut self, mut job: Job, task: Assignment) {
        let Some(manager) = self
            .manager
            .clone()
            .filter(|m| self.current_job(&job) && self.tasks.items[&task.id].visible(m))
        else {
            return self.settle_delegate(job, String::new(), Some(DENIED.into()));
        };
        let weak = self.weak.clone();
        if job.action.session.is_empty() {
            if self.managing {
                return self.settle_delegate(
                    job,
                    String::new(),
                    Some("Wait for the current session change to finish.".into()),
                );
            }
            let text = job.action.reply.take().unwrap().text;
            self.managing = true;
            tokio::task::spawn_local(async move {
                let (session, problem) =
                    match manager.start(&task.project, &task.session, &text, None).await {
                        StartOutcome::Started(id) => (id, None),
                        StartOutcome::Refused(reason) => (String::new(), Some(reason.to_owned())),
                        StartOutcome::Unknown => (String::new(), Some(store::UNKNOWN.to_owned())),
                    };
                if let Some(hub) = weak.upgrade() {
                    let mut hub = hub.borrow_mut();
                    hub.managing = false;
                    hub.settle_delegate(job, session, problem);
                    hub.refresh();
                    hub.start_restore();
                }
            });
        } else {
            let key = Uuid::new_v4().to_string();
            let Some(receiver) = self.submit_to_live(&task, &mut job.action, &key) else {
                return self.settle_delegate(
                    job,
                    String::new(),
                    Some(
                        "Choose an idle chat in this workspace that can accept the message.".into(),
                    ),
                );
            };
            tokio::task::spawn_local(async move {
                let problem = tokio::time::timeout(Duration::from_secs(45), receiver)
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .unwrap_or_else(|| Some(store::UNKNOWN.into()));
                if let Some(hub) = weak.upgrade() {
                    let mut hub = hub.borrow_mut();
                    hub.tasks.delegations.remove(&key);
                    let session = std::mem::take(&mut job.action.session);
                    hub.settle_delegate(job, session, problem);
                }
            });
        }
    }
}
