use super::*;

impl Hub {
    pub(crate) fn watch_shell_access(hub: &Rc<RefCell<Self>>, mut grants: ShellAccess) {
        hub.borrow_mut().terminal_grants = Some(grants.clone());
        let weak = Rc::downgrade(hub);
        tokio::task::spawn_local(async move {
            loop {
                let closed = grants.changed().await.is_err();
                let Some(hub) = weak.upgrade() else { break };
                let mut hub = hub.borrow_mut();
                if closed {
                    hub.terminal_grants = None;
                }
                hub.refresh_terminals();
                let Hub { peers, manager, air, terminal_grants, .. } = &mut *hub;
                for peer in peers.values_mut().filter(|p| p.role == Role::Client) {
                    peer.send_management(manager.as_deref(), air.is_some(), terminal_grants.as_ref());
                }
                if closed {
                    break;
                }
            }
        });
    }
}

const BUSY: &str = "A workspace or session change is in progress. Try again in a moment.";

impl Peer {
    pub(super) fn send_management(&mut self, manager: Option<&Manager>, air: bool, grants: Option<&ShellAccess>) {
        let paired = self.paired_authorized();
        let air = paired && air;
        let managed = manager.is_some();
        let can_manage = paired && managed;
        if !managed && !air {
            return;
        }
        self.send(encode(&Server::Management {
            projects: manager.map_or_else(Vec::new, Manager::projects),
            folders: manager.filter(|_| paired).map(Manager::folder_roots),
            workspace_revision: manager
                .and_then(Manager::workspace_revision)
                .filter(|_| can_manage)
                .map(str::to_owned),
            restore: managed,
            settings: u8::from(can_manage),
            idle: can_manage,
            workbench: can_manage && self.device.is_some(),
            draft_delivery: can_manage && self.device.is_some(),
            shell: can_manage && self.device.as_ref().is_some_and(|(id, _)| {
                grants.is_some_and(|current| current.has_changed().is_ok() && current.borrow().contains_key(id))
            }),
            providers: can_manage,
            usage: can_manage,
            handoffs: can_manage,
            explorer: can_manage,
            editor: self
                .device
                .as_ref()
                .filter(|_| can_manage)
                .map(|(id, _)| id.clone()),
            air,
            air_status: air,
        }));
    }

    fn workspace_result(&mut self, request: String, error: Option<&str>) {
        self.send(encode(&Server::Workspace {
            request,
            error: error.map(str::to_owned),
        }));
    }
}

impl Hub {
    pub(super) fn new_in_folder(
        &mut self,
        peer: PeerId,
        request: String,
        project: String,
        path: String,
    ) {
        let client = self.peers.get_mut(&peer).unwrap();
        let reject = |client: &mut Peer, message: &str| {
            client.send(encode(&Server::Managed {
                request: request.chars().take(100).collect(),
                session: None,
                error: Some(message.into()),
            }));
        };
        let Some(manager) = self.manager.clone().filter(|m| {
            client.paired_authorized()
                && !project.is_empty()
                && m.approved_project(&project).is_some()
        }) else {
            return reject(
                client,
                "Connect to an approved workspace on a paired device.",
            );
        };
        if request.is_empty()
            || request.len() > 100
            || !omp_core::explorer::tree::agent_directory(&path)
        {
            return reject(client, "Choose a folder in this workspace.");
        }
        if self.managing {
            return reject(client, BUSY);
        }
        let permission = Arc::downgrade(client.revoked.as_ref().unwrap());
        let socket = client.tx.as_ref().unwrap().downgrade();
        let weak = self.weak.clone();
        self.managing = true;
        tokio::task::spawn_local(async move {
            let prepared = tokio::task::spawn_blocking(move || {
                manager.prepare_folder(&project, &path, || {
                    socket.upgrade().is_some_and(|tx| !tx.is_closed())
                        && permission
                            .upgrade()
                            .is_some_and(|watch| matches!(watch.has_changed(), Ok(false)))
                })
            })
            .await;
            let Some(hub) = weak.upgrade() else { return };
            let (updated, cwd) = match flatten_management(prepared) {
                Ok(result) => result,
                Err(error) => return hub.borrow_mut().managed(peer, request, Err(error)),
            };
            let manager = {
                let mut hub = hub.borrow_mut();
                if let Some(updated) = updated {
                    hub.publish_workspaces(updated);
                }
                if !hub.peers.get(&peer).is_some_and(Peer::paired_authorized) {
                    return hub.managed(
                        peer,
                        request,
                        Err("The device disconnected before launch.".into()),
                    );
                }
                hub.manager.clone().unwrap()
            };
            let result =
                tokio::task::spawn_blocking(move || manager.execute(&cwd, None, "new", "", ""))
                    .await;
            hub.borrow_mut()
                .managed(peer, request, flatten_management(result));
        });
    }

    pub(super) fn change_workspace(
        &mut self,
        peer: PeerId,
        request: String,
        revision: String,
        path: String,
        allow: bool,
    ) {
        let client = self.peers.get_mut(&peer).unwrap();
        if request.is_empty() || request.len() > 100 || path.len() > 4096 {
            return client.workspace_result(
                request.chars().take(100).collect(),
                Some("Invalid workspace request."),
            );
        }
        let Some(manager) = self
            .manager
            .as_ref()
            .filter(|m| client.paired_authorized() && m.workspace_revision().is_some())
        else {
            return client.workspace_result(
                request,
                Some("This connection cannot change allowed workspaces."),
            );
        };
        if manager.workspace_revision() != Some(&revision) {
            client.send_management(Some(manager), self.air.is_some(), self.terminal_grants.as_ref());
            return client.workspace_result(
                request,
                Some("The workspace list changed. Review it and try again."),
            );
        }
        if self.managing {
            return client.workspace_result(request, Some(BUSY));
        }
        // A removal cannot race a save using the old directory capability.
        // Reserve the same slots as file and settings workers until publication;
        // long-running downloads check their own project grant on every chunk.
        let exclusive = if allow {
            None
        } else {
            let (Ok(files), Ok(settings)) = (
                self.explorer_slots
                    .clone()
                    .try_acquire_many_owned(MAX_FILE_JOBS as u32),
                self.settings_slots
                    .clone()
                    .try_acquire_many_owned(MAX_SETTINGS_JOBS as u32),
            ) else {
                return client.workspace_result(request, Some("Files or settings are in use. Wait for the operation to finish and try again."));
            };
            Some((files, settings))
        };
        let permission = Arc::downgrade(client.revoked.as_ref().unwrap());
        let socket = client.tx.as_ref().unwrap().downgrade();
        let manager = manager.clone();
        let weak = self.weak.clone();
        self.managing = true;
        tokio::task::spawn_local(async move {
            let result = tokio::task::spawn_blocking(move || {
                manager.change_workspace(&path, allow, || {
                    socket.upgrade().is_some_and(|tx| !tx.is_closed())
                        && permission
                            .upgrade()
                            .is_some_and(|watch| matches!(watch.has_changed(), Ok(false)))
                })
            })
            .await
            .unwrap_or(Err(
                "Could not confirm the workspace change. Check the list before retrying.",
            ));
            let Some(hub) = weak.upgrade() else { return };
            let mut hub = hub.borrow_mut();
            hub.managing = false;
            let error = match result {
                Ok(updated) => {
                    hub.publish_workspaces(updated);
                    None
                }
                Err(error) => Some(error),
            };
            drop(exclusive);
            if let Some(client) = hub.peers.get_mut(&peer) {
                client.workspace_result(request, error);
            }
            hub.start_restore();
        });
    }

    pub(super) fn publish_workspaces(&mut self, updated: Manager) {
        let previous = self.manager.replace(Arc::new(updated)).unwrap();
        self.refresh_terminals();
        let manager = self.manager.as_ref().unwrap();
        self.recovery.reauthorize(manager);
        for client in self.peers.values_mut() {
            if client.role == Role::Client {
                client.send_management(Some(manager), self.air.is_some(), self.terminal_grants.as_ref());
            } else if client.installation
                && let Some(state) = &client.state
            {
                let project = &state.session.project;
                let launch = manager.approved_project(project).is_some();
                if launch != previous.approved_project(project).is_some() {
                    // Invalidate approvals still awaiting a receipt or folder preparation.
                    client.installation_epoch.fetch_add(1, Ordering::Relaxed);
                    client.send(
                        BridgeMessage::Installation {
                            id: &state.session.id,
                            executable: manager.executable(),
                            launch,
                            handoffs: launch && self.tasks.enabled(),
                            rollout: None,
                        }
                        .encode(),
                    );
                }
            }
        }
        self.sync_idle_clocks();
        self.publish_idle_policy();
        self.publish_clone_changes();
        self.publish_list();
        self.publish_handoffs();
    }
}
