use omp_core::air::{Action, Event, RailStatus};

use super::*;

impl Peer {
    fn air_event(&mut self, request: String, event: Event) {
        self.send(encode(&Server::Air { request, event }));
    }

    fn air_error(&mut self, request: String, message: &str) {
        self.air_event(
            request,
            Event::Error {
                message: message.into(),
            },
        );
    }
}

impl Hub {
    pub(super) fn complete_models(
        &mut self,
        p: Pending,
        items: Vec<String>,
        mut hints: omp_core::protocol::ModelHints,
    ) {
        let Some(client) = self.peers.get_mut(&p.client) else {
            return;
        };
        let id = p.id;
        let request = p.request;
        // The session, not the host inventory, decides which IDs this chat can see.
        if p.kind == Kind::Models
            && client.paired_authorized()
            && hints.air_resident.is_some()
            && items.iter().any(|id| id.starts_with("air/"))
            && let Some(host) = self.air.clone()
            && let Ok(slot) = self.air_model_slots.clone().try_acquire_owned()
        {
            let hub = self.weak.clone();
            let selection = client.selection;
            tokio::task::spawn_local(async move {
                let reply = tokio::task::spawn_blocking(move || {
                    let _slot = slot;
                    hints
                        .air_unavailable
                        .extend(host.unavailable_models(&items));
                    if let Some(active) = &mut hints.air_resident {
                        active.retain(|id| !hints.air_unavailable.contains_key(id));
                    }
                    encode(&Server::Completions {
                        id,
                        request,
                        items,
                        hints,
                    })
                })
                .await;
                if let Ok(frame) = reply
                    && let Some(hub) = hub.upgrade()
                    && let Some(client) = hub.borrow_mut().peers.get_mut(&p.client)
                    && client.paired_authorized()
                    && client.selection == selection
                {
                    client.send(frame);
                }
            });
        } else {
            client.send(encode(&Server::Completions {
                id,
                request,
                items,
                hints,
            }));
        }
    }

    pub(super) fn tune(
        &mut self,
        peer: PeerId,
        request: String,
        model: String,
        provider: String,
        advisor: String,
        acquire: bool,
    ) {
        use crate::lifecycle::{TuningMode, TuningOutcome};
        let client = self.peers.get_mut(&peer).unwrap();
        if request.is_empty() || request.len() > 100 {
            return;
        }
        let paired = client.paired_authorized();
        let mut reject = |message: &str| {
            client.send(encode(&Server::Tuned {
                request: request.clone(),
                project: None,
                session: None,
                error: Some(message.into()),
            }))
        };
        let Some(manager) = self.manager.clone() else {
            reject("This host does not manage sessions.");
            return;
        };
        if self.air.is_none() || !paired {
            reject("Pair with a host that supports AIR.");
            return;
        }
        if self.managing {
            reject("Another session change is in progress.");
            return;
        }
        self.managing = true;
        let weak = self.weak.clone();
        let mode = if acquire {
            TuningMode::GetNewModel
        } else {
            TuningMode::Tune
        };
        tokio::task::spawn_local(async move {
            let result = manager
                .start_tuning(mode, &model, &provider, &advisor)
                .await;
            let Some(hub) = weak.upgrade() else { return };
            let mut hub = hub.borrow_mut();
            hub.managing = false;
            let (project, session, error) = match result {
                TuningOutcome::Started { project, id } => (Some(project), Some(id), None),
                TuningOutcome::Refused(reason) => (None, None, Some(reason.into())),
                TuningOutcome::Unknown => (None, None, None),
            };
            if let Some(client) = hub.peers.get_mut(&peer) {
                client.send(encode(&Server::Tuned {
                    request,
                    project,
                    session,
                    error,
                }));
            }
            hub.refresh();
            hub.start_restore();
        });
    }

    pub(super) fn manage_air(&mut self, peer: PeerId, request: String, action: Action) {
        let client = self.peers.get_mut(&peer).unwrap();
        if request.is_empty()
            || request.len() > 100
            || client.air_request.as_deref() == Some(request.as_str())
        {
            return;
        }
        if !client.paired_authorized() {
            return client.air_error(request, "Pair this device to manage AIR.");
        }
        let Some(host) = self.air.clone() else {
            return client.air_error(request, "AIR management is not configured on this host.");
        };
        if !valid_action(&action) {
            return client.air_error(request, "Invalid AIR request.");
        }
        if matches!(action, Action::Status) {
            return self.read_air_status(peer, request, host);
        }
        let Ok(slot) = self.air_slot.clone().try_acquire_owned() else {
            return client.air_error(
                request,
                "An AIR request is in progress. Try again in a moment.",
            );
        };
        let inspect = matches!(action, Action::Inspect);
        let instance = if matches!(action, Action::Ticket { .. }) {
            client.air_instance.clone()
        } else {
            None
        };
        let guard = match &action {
            Action::Inspect => {
                client.air_guard = None;
                None
            }
            Action::SetGpu { revision, .. }
            | Action::Switch { revision, .. }
            | Action::Stop { revision, .. } => {
                if client
                    .air_guard
                    .as_ref()
                    .is_none_or(|guard| guard.revision != *revision)
                {
                    return client.air_error(request, "Inspect AIR again before making a change.");
                }
                client.air_guard.take()
            }
            _ => None,
        };
        let revoked = Arc::downgrade(client.revoked.as_ref().unwrap());
        let socket = client.tx.as_ref().unwrap().downgrade();
        let pending = self.air_pending.clone();
        let hub = self.weak.clone();
        client.air_request = Some(request.clone());
        tokio::task::spawn_local(async move {
            let result = tokio::task::spawn_blocking(move || {
                host.perform(action, guard, instance.as_deref(), pending, || {
                    revoked
                        .upgrade()
                        .is_some_and(|state| matches!(state.has_changed(), Ok(false)))
                        && socket.upgrade().is_some_and(|tx| !tx.is_closed())
                })
            })
            .await;
            let Some(hub) = hub.upgrade() else { return };
            let mut hub = hub.borrow_mut();
            let (event, guard) = match result {
                Ok(reply) => {
                    // AIR can continue a change after the device disconnects. Keep tracking it.
                    hub.air_pending = reply.pending;
                    (reply.event, reply.guard)
                }
                Err(_) => (
                    Event::Error {
                        message: "The AIR request could not finish.".into(),
                    },
                    None,
                ),
            };
            drop(slot);
            if let Some(client) = hub.peers.get_mut(&peer)
                && client.air_request.take().as_deref() == Some(request.as_str())
                && client.paired_authorized()
            {
                if inspect {
                    if let Event::Snapshot { snapshot } = &event {
                        client.air_instance = Some(snapshot.instance.clone());
                    }
                    client.air_guard = guard;
                }
                client.air_event(request, event);
            }
        });
    }

    fn read_air_status(&mut self, peer: PeerId, request: String, host: Arc<crate::air::Host>) {
        // A badge refresh is independent of a reviewed change and its operation.
        let Some(slot) = host.reserve_status() else {
            self.peers.get_mut(&peer).unwrap().air_event(
                request,
                Event::Status {
                    status: RailStatus::Unknown,
                },
            );
            return;
        };
        let hub = self.weak.clone();
        tokio::task::spawn_local(async move {
            let event = tokio::task::spawn_blocking(move || {
                let _slot = slot;
                host.perform(Action::Status, None, None, None, || true).event
            })
            .await
            .unwrap_or(Event::Status {
                status: RailStatus::Unknown,
            });
            let Some(hub) = hub.upgrade() else { return };
            let mut hub = hub.borrow_mut();
            if let Some(client) = hub.peers.get_mut(&peer)
                && client.paired_authorized()
            {
                client.air_event(request, event);
            }
        });
    }
}

fn valid_action(action: &Action) -> bool {
    let name = |value: &str| {
        !value.is_empty() && value.len() <= 1024 && !value.chars().any(char::is_control)
    };
    match action {
        Action::Inspect | Action::Status => true,
        Action::SetGpu { revision, target } => {
            revision.len() == 36 && crate::air::valid_gpu_target(target)
        }
        Action::Switch {
            revision,
            engine,
            model,
            profile,
        } => {
            revision.len() == 36
                && name(engine)
                && name(model)
                && profile.as_deref().is_none_or(name)
        }
        Action::Stop {
            revision, engine, ..
        } => revision.len() == 36 && name(engine),
        Action::StopOperation { id, engine } => id.len() == 32 && name(engine),
        Action::Operation { id } | Action::Ticket { id } => id.len() <= 32 && name(id),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn unpaired_and_revoked_clients_cannot_read_air() {
        tokio::task::LocalSet::new().run_until(async {
            let root = tempfile::tempdir().unwrap();
            let hub = Hub::new(root.path().into(), None);
            let (tx, mut inbox) = tokio::sync::mpsc::channel(8);
            let mut hub = hub.borrow_mut();
            let unpaired = hub.join_socket(Role::Client, tx.clone(), None, None);
            let (revoker, revoked) = watch::channel(());
            let paired = hub.join_socket(Role::Client, tx, Some(revoked), None);
            hub.peers.get_mut(&unpaired).unwrap().send_management(None, true, None);
            assert!(inbox.try_recv().is_err());
            hub.peers.get_mut(&paired).unwrap().send_management(None, true, None);
            assert!(matches!(serde_json::from_str::<Server>(&inbox.try_recv().unwrap()),
                Ok(Server::Management { air: true, restore: false, .. })));
            revoker.send(()).unwrap();
            for peer in [unpaired, paired] {
                for action in [
                    Action::Inspect,
                    Action::Status,
                    Action::Stop {
                        revision: uuid::Uuid::new_v4().to_string(),
                        track: true,
                        engine: "engine-a".into(),
                    },
                ] {
                    let receipt = Client::Air { request: "air".into(), action };
                    assert!(hub.receive(peer, &serde_json::to_string(&receipt).unwrap()));
                    assert!(matches!(serde_json::from_str::<Server>(&inbox.try_recv().unwrap()),
                        Ok(Server::Air { event: Event::Error { message }, .. }) if message.contains("Pair this device")));
                }
            }
        }).await;
    }
}
