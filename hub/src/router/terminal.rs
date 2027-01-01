use std::{
    collections::HashMap,
    sync::{Arc, Mutex, PoisonError, Weak},
    time::Duration,
};

use omp_core::terminal::{Action, Event, Kind};
use ring::rand::{SecureRandom, SystemRandom};
use subtle::ConstantTimeEq;
use tokio::{sync::watch, time::Instant};

use super::{Hub, Manager, Peer, PeerId, Server, ShellAccess, encode};
use crate::devices::ShellGrant;

mod task;
mod worker;
#[cfg(target_os = "linux")]
pub(crate) use worker::isolate_sudo;
use worker::{Command, Reply, Worker};

const DENIED: &str =
    "Shell access requires an approved workspace and a paired device with shell permission.";
const TAB_NOT_FOUND: &str = "This terminal is not available in this workspace.";
const IN_USE: &str = "This terminal is open in another window. Detach it there first.";
const NOT_ATTACHED: &str = "Attach to this terminal first.";
const BUSY: &str = "The terminal is busy. Try again in a moment.";
const STOPPED: &str = "The terminal has stopped.";
const MAX_WORKERS: usize = 12;
const MAX_DEVICE_TABS: usize = 4;
const INVALID_CODE: &str = "This terminal transfer code is not available.";
const OFFER_PENDING: &str = "This terminal has an active transfer offer. Use Attach to cancel it.";
const OFFER_LIFETIME: Duration = Duration::from_secs(120);
const CODE_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
type Code = [u8; 16];
type Lease = Weak<Mutex<bool>>;

#[derive(Default)]
pub(super) struct Terminals {
    tabs: HashMap<String, Entry>,
    // A closed tab still counts until its worker has finished closing the PTY.
    workers: Vec<Weak<()>>,
    #[cfg(test)]
    administrator: Option<String>,
}

struct Entry {
    project: String,
    manager: Arc<Manager>,
    access: Arc<Access>,
    recipient: watch::Sender<Option<DeviceAccess>>,
    worker: Worker,
    controller: Option<Controller>,
    offer: Option<Offer>,
}

struct DeviceAccess {
    id: String,
    pairing: Arc<watch::Receiver<()>>,
    grant: ShellGrant,
}

impl DeviceAccess {
    fn new(id: &str, peer: &Peer, grants: &ShellAccess) -> Self {
        Self {
            id: id.to_owned(),
            pairing: peer.revoked.as_ref().unwrap().clone(),
            grant: grants.borrow()[id].clone(),
        }
    }

    fn active(&self, grants: &ShellAccess) -> bool {
        paired(&self.pairing) && self.grant.is_current(grants, &self.id)
    }
}

struct Access {
    origin: DeviceAccess,
    grants: ShellAccess,
}

impl Access {
    fn active(&self, recipient: Option<&DeviceAccess>) -> bool {
        self.origin.active(&self.grants)
            && recipient.is_none_or(|device| device.active(&self.grants))
    }
}

struct Controller {
    peer: PeerId,
    lease: Arc<Mutex<bool>>,
    ready: bool,
    // A claim does not change device ownership until its snapshot succeeds.
    recipient: Option<DeviceAccess>,
}

impl Controller {
    fn new(peer: PeerId, recipient: Option<DeviceAccess>) -> Self {
        Self {
            peer,
            lease: Arc::new(Mutex::new(true)),
            ready: false,
            recipient,
        }
    }
}

impl Drop for Controller {
    fn drop(&mut self) {
        // Serialize relinquishment with PTY writes and resizes already in flight.
        // A worker that panicked must not also prevent the hub from revoking it.
        *self.lease.lock().unwrap_or_else(PoisonError::into_inner) = false;
    }
}

struct Offer {
    code: Code,
    expires: Instant,
}

impl Offer {
    fn wire_code(&self) -> String {
        let mut code = String::with_capacity(19);
        for (index, &byte) in self.code.iter().enumerate() {
            if index > 0 && index % 4 == 0 {
                code.push('-');
            }
            code.push(char::from(byte));
        }
        code
    }
}

fn parse_code(code: &str) -> Option<Code> {
    if code.len() > 64 {
        return None;
    }
    let code = code.trim().as_bytes();
    let grouped = match code.len() {
        16 => false,
        19 if code[4] == b'-' && code[9] == b'-' && code[14] == b'-' => true,
        _ => return None,
    };
    let mut canonical = [0; 16];
    for (index, byte) in canonical.iter_mut().enumerate() {
        *byte = code[index + if grouped { index / 4 } else { 0 }].to_ascii_uppercase();
        if !CODE_ALPHABET.contains(byte) {
            return None;
        }
    }
    Some(canonical)
}

#[derive(Clone, Copy)]
enum Acquire {
    Start,
    Attach,
    Claim,
    None,
}

fn paired(pairing: &watch::Receiver<()>) -> bool {
    matches!(pairing.has_changed(), Ok(false))
}

fn may_use(manager: &Manager, project: &str) -> bool {
    // The ordinary managed workspace registry backs this check. In particular,
    // aliases, empty legacy selectors, and virtual tuning workspaces do not pass.
    !project.is_empty() && manager.same_workspace(manager, project)
}

impl Entry {
    fn active(&self, manager: &Manager) -> bool {
        self.access.active(self.recipient.borrow().as_ref())
            && self.manager.same_workspace(manager, &self.project)
    }

    fn owned_by(&self, device: &str) -> bool {
        self.recipient
            .borrow()
            .as_ref()
            .unwrap_or(&self.access.origin)
            .id
            == device
    }

    fn matches(&self, device: &str, project: &str) -> bool {
        self.project == project && self.owned_by(device)
    }

    fn allows(&self, peer: PeerId, attach: bool) -> Result<(), &'static str> {
        match &self.controller {
            Some(controller) if controller.peer == peer && controller.ready => Ok(()),
            Some(controller) if controller.peer == peer => Err(BUSY),
            Some(_) => Err(IN_USE),
            None if attach => Ok(()),
            None => Err(NOT_ATTACHED),
        }
    }
}

fn terminal_device<'a>(
    peers: &'a HashMap<PeerId, Peer>,
    grants: Option<&ShellAccess>,
    peer: PeerId,
) -> Option<&'a str> {
    let client = peers
        .get(&peer)
        .filter(|client| client.paired_authorized())?;
    let (device, _) = client.device.as_ref()?;
    let grants = grants?;
    (grants.has_changed().is_ok() && grants.borrow().contains_key(device)).then_some(device)
}

impl Hub {
    #[cfg(test)]
    pub(super) fn terminal_test_administrator(&mut self, path: String) {
        self.terminals.administrator = Some(path);
    }

    pub(super) fn leave_terminals(&mut self, peer: PeerId) {
        self.publish_lost_terminal_wait();
        for tab in self.terminals.tabs.values_mut() {
            if tab
                .controller
                .as_ref()
                .is_some_and(|owner| owner.peer == peer)
            {
                tab.controller = None;
            }
        }
        self.refresh_terminals();
    }

    pub(crate) fn refresh_terminals(&mut self) {
        let (Some(manager), Some(grants)) = (&self.manager, &self.terminal_grants) else {
            self.terminals.tabs.clear();
            return;
        };
        let now = Instant::now();
        self.terminals.tabs.retain(|_, tab| {
            if !tab.active(manager) {
                return false;
            }
            if tab.controller.as_ref().is_some_and(|controller| {
                !terminal_device(&self.peers, Some(grants), controller.peer).is_some_and(|id| {
                    match &controller.recipient {
                        Some(recipient) => recipient.id == id && recipient.active(grants),
                        None => tab.owned_by(id),
                    }
                })
            }) {
                tab.controller = None;
            }
            if tab.offer.as_ref().is_some_and(|offer| offer.expires <= now) {
                tab.offer = None;
            }
            true
        });
    }

    pub(super) fn terminal(
        &mut self,
        peer: PeerId,
        mut request: String,
        mut project: String,
        action: Action,
    ) {
        if request.is_empty() || request.len() > 100 || project.len() > 4096 {
            request.truncate(request.floor_char_boundary(100));
            project.truncate(project.floor_char_boundary(4096));
            return self.terminal_event(
                peer,
                request,
                project,
                failure("Invalid terminal request."),
            );
        }
        self.refresh_terminals();
        let grants = self.terminal_grants.as_ref();
        let Some(device) = terminal_device(&self.peers, grants, peer) else {
            return self.terminal_event(peer, request, project, failure(DENIED));
        };
        let Some(manager) = self.manager.as_ref().filter(|m| may_use(m, &project)) else {
            return self.terminal_event(peer, request, project, failure(DENIED));
        };
        if let Action::List = action {
            let mut tabs: Vec<_> = self
                .terminals
                .tabs
                .values()
                .filter(|entry| entry.matches(device, &project))
                .map(|entry| entry.worker.tab(entry.controller.is_some()))
                .collect();
            tabs.sort_unstable_by(|a, b| {
                matches!(a.kind, Kind::Service)
                    .cmp(&matches!(b.kind, Kind::Service))
                    .then_with(|| a.id.cmp(&b.id))
            });
            return self.terminal_event(peer, request, project, Event::List { tabs });
        }
        if let Action::RunTask {
            id,
            revision,
            cwd,
            command,
        } = action
        {
            let grants = grants.unwrap().clone();
            let origin = DeviceAccess::new(device, &self.peers[&peer], &grants);
            self.launch_task(
                peer,
                request,
                project,
                Arc::new(Access { origin, grants }),
                id,
                revision,
                cwd,
                command,
            );
            return;
        }
        if let Action::Start {
            path,
            kind,
            cols,
            rows,
        } = action
        {
            let result = if kind == Kind::Task {
                Err(DENIED)
            } else if !path.is_empty() && !omp_core::explorer::tree::agent_directory(&path) {
                Err(worker::BAD_DIRECTORY)
            } else if !worker::valid_grid(cols, rows) {
                Err(worker::BAD_GRID)
            } else {
                let grants = grants.unwrap().clone();
                let origin = DeviceAccess::new(device, &self.peers[&peer], &grants);
                let access = Arc::new(Access { origin, grants });
                let manager = manager.clone();
                self.start_terminal(
                    peer, &request, &project, access, manager, path, kind, cols, rows, None,
                )
            };
            match result {
                Ok((id, reply, lease)) => {
                    self.finish_terminal(peer, request, project, id, reply, lease, Acquire::Start)
                }
                Err(message) => self.terminal_event(peer, request, project, failure(message)),
            }
            return;
        }

        let (id, command, cancel_offer) = match action {
            Action::Offer { id } => {
                let result = self.terminals.offer(peer, device, &project, id);
                return self.terminal_event(peer, request, project, result.unwrap_or_else(failure));
            }
            Action::Claim { code } => {
                let result = self.terminals.claim(
                    peer,
                    device,
                    &self.peers[&peer],
                    grants.unwrap(),
                    &request,
                    &project,
                    &code,
                );
                match result {
                    Ok((id, reply, lease)) => self.finish_terminal(
                        peer,
                        request,
                        project,
                        id,
                        reply,
                        lease,
                        Acquire::Claim,
                    ),
                    Err(message) => self.terminal_event(peer, request, project, failure(message)),
                }
                return;
            }
            Action::Attach { id, cancel_offer } => (id, Some(Command::Attach), cancel_offer),
            Action::Read { id, cursor } => (id, Some(Command::Read(cursor)), false),
            Action::Write { id, data, paste } => (id, Some(Command::Write { data, paste }), false),
            Action::Resize {
                id,
                cols,
                rows,
                width,
                height,
            } => (
                id,
                Some(Command::Resize {
                    cols,
                    rows,
                    width,
                    height,
                }),
                false,
            ),
            Action::Detach { id } => (id, None, false),
            Action::Close { id } => {
                let Some(tab) = self
                    .terminals
                    .tabs
                    .get(&id)
                    .filter(|tab| tab.matches(device, &project))
                else {
                    return self.terminal_event(peer, request, project, failure(TAB_NOT_FOUND));
                };
                // The device can remove an abandoned tab without a snapshot, even
                // if its last program output was too large or incomplete to attach.
                let event = if tab
                    .controller
                    .as_ref()
                    .is_some_and(|owner| owner.peer != peer)
                {
                    failure(IN_USE)
                } else {
                    self.terminals.tabs.remove(&id);
                    Event::Done
                };
                return self.terminal_event(peer, request, project, event);
            }
            Action::List | Action::Start { .. } | Action::RunTask { .. } => unreachable!(),
        };
        let Some(tab) = self
            .terminals
            .tabs
            .get_mut(&id)
            .filter(|tab| tab.matches(device, &project))
        else {
            return self.terminal_event(peer, request, project, failure(TAB_NOT_FOUND));
        };
        let attach = matches!(command, Some(Command::Attach));
        if let Err(message) = tab.allows(peer, attach) {
            return self.terminal_event(peer, request, project, failure(message));
        }
        if attach && !cancel_offer && tab.offer.is_some() {
            return self.terminal_event(peer, request, project, failure(OFFER_PENDING));
        }
        let Some(command) = command else {
            tab.controller = None;
            return self.terminal_event(peer, request, project, Event::Done);
        };
        if let Err(message) = command.validate() {
            return self.terminal_event(peer, request, project, failure(message));
        }
        let pending = tab
            .controller
            .is_none()
            .then(|| Controller::new(peer, None));
        let lease = Arc::downgrade(&pending.as_ref().or(tab.controller.as_ref()).unwrap().lease);
        let reply =
            match tab
                .worker
                .submit(request.clone(), project.clone(), command, lease.clone())
            {
                Ok(reply) => reply,
                Err(message) => {
                    if message == STOPPED {
                        self.terminals.tabs.remove(&id);
                    }
                    return self.terminal_event(peer, request, project, failure(message));
                }
            };
        if cancel_offer {
            tab.offer = None;
        }
        let acquire = if let Some(controller) = pending {
            tab.controller = Some(controller);
            Acquire::Attach
        } else {
            Acquire::None
        };
        self.finish_terminal(peer, request, project, id, reply, lease, acquire);
    }

    #[allow(clippy::too_many_arguments)]
    fn start_terminal(
        &mut self,
        peer: PeerId,
        request: &str,
        project: &str,
        access: Arc<Access>,
        manager: Arc<Manager>,
        path: String,
        kind: Kind,
        cols: u16,
        rows: u16,
        execution: Option<task::Execution>,
    ) -> Result<(String, Reply, Lease), &'static str> {
        self.terminals
            .workers
            .retain(|worker| worker.strong_count() != 0);
        if self.terminals.workers.len() >= MAX_WORKERS
            || self
                .terminals
                .tabs
                .values()
                .filter(|entry| entry.access.origin.id == access.origin.id)
                .count()
                >= MAX_DEVICE_TABS
        {
            return Err("Too many terminals are open. Close a terminal and try again.");
        }
        let id = uuid::Uuid::new_v4().to_string();
        let (recipient, recipients) = watch::channel(None);
        let controller = Controller::new(peer, None);
        let (worker, reply, lifetime) = Worker::start(
            &id,
            request,
            project,
            path,
            kind,
            cols,
            rows,
            manager.clone(),
            access.clone(),
            recipients,
            execution,
        )?;
        self.terminals.workers.push(lifetime);
        let lease = Arc::downgrade(&controller.lease);
        self.terminals.tabs.insert(
            id.clone(),
            Entry {
                project: project.to_owned(),
                manager,
                access,
                recipient,
                worker,
                controller: Some(controller),
                offer: None,
            },
        );
        Ok((id, reply, lease))
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_terminal(
        &self,
        peer: PeerId,
        request: String,
        project: String,
        id: String,
        reply: Reply,
        lease: Lease,
        acquire: Acquire,
    ) {
        let hub = self.weak.clone();
        tokio::task::spawn_local(async move {
            let response = reply.receive().await;
            let Some(hub) = hub.upgrade() else { return };
            let mut hub = hub.borrow_mut();
            hub.refresh_terminals();
            let is_authorized =
                terminal_device(&hub.peers, hub.terminal_grants.as_ref(), peer).is_some();
            let attached = hub
                .terminals
                .tabs
                .get(&id)
                .and_then(|tab| tab.controller.as_ref())
                .is_some_and(|controller| {
                    controller.peer == peer && lease.as_ptr() == Arc::as_ptr(&controller.lease)
                });
            if matches!(acquire, Acquire::Start) && response.is_err() {
                hub.terminals.tabs.remove(&id);
            }
            if !is_authorized || !attached {
                let message = if is_authorized { NOT_ATTACHED } else { DENIED };
                return hub.terminal_event(peer, request, project, failure(message));
            }
            match response {
                Ok(frame) => {
                    if !matches!(acquire, Acquire::None) {
                        let entry = hub.terminals.tabs.get_mut(&id).unwrap();
                        let controller = entry.controller.as_mut().unwrap();
                        if let Some(recipient) = controller.recipient.take() {
                            let transferred =
                                (recipient.id != entry.access.origin.id).then_some(recipient);
                            entry
                                .recipient
                                .send_modify(|current| *current = transferred);
                        }
                        controller.ready = true;
                    }
                    if let Some(client) = hub.peers.get_mut(&peer) {
                        client.send(frame);
                    }
                }
                Err(message) => {
                    if matches!(acquire, Acquire::Attach | Acquire::Claim) {
                        hub.terminals.tabs.get_mut(&id).unwrap().controller = None;
                    }
                    hub.terminal_event(peer, request, project, failure(message));
                }
            }
        });
    }

    fn terminal_event(&mut self, peer: PeerId, request: String, project: String, event: Event) {
        if let Some(client) = self.peers.get_mut(&peer) {
            client.send(encode(&Server::Terminal {
                request,
                project,
                event,
            }));
        }
    }
}

impl Terminals {
    fn offer(
        &mut self,
        peer: PeerId,
        device: &str,
        project: &str,
        id: String,
    ) -> Result<Event, &'static str> {
        self.tabs
            .get(&id)
            .filter(|tab| tab.matches(device, project) && tab.worker.tab(true).kind != Kind::Task)
            .ok_or(TAB_NOT_FOUND)?
            .allows(peer, false)?;

        // One in-memory offer per tab, bounded by the existing worker cap.
        let mut code = [0; 16];
        SystemRandom::new().fill(&mut code).map_err(|_| BUSY)?;
        for byte in &mut code {
            *byte = CODE_ALPHABET[usize::from(*byte & 31)];
        }
        if self
            .tabs
            .values()
            .any(|tab| tab.offer.as_ref().is_some_and(|offer| offer.code == code))
        {
            return Err(BUSY);
        }
        let tab = self.tabs.get_mut(&id).unwrap();
        tab.controller = None;
        let offer = Offer {
            code,
            expires: Instant::now() + OFFER_LIFETIME,
        };
        let code = offer.wire_code();
        tab.offer = Some(offer);
        Ok(Event::Offered { id, code })
    }

    #[allow(clippy::too_many_arguments)]
    fn claim(
        &mut self,
        peer: PeerId,
        device: &str,
        client: &Peer,
        grants: &ShellAccess,
        request: &str,
        project: &str,
        code: &str,
    ) -> Result<(String, Reply, Lease), &'static str> {
        let code = parse_code(code).ok_or(INVALID_CODE)?;
        let now = Instant::now();
        let (id, tab) = self
            .tabs
            .iter_mut()
            .find(|(_, tab)| {
                tab.offer.as_ref().is_some_and(|offer| {
                    bool::from(offer.code.ct_eq(&code))
                        && offer.expires > now
                        && tab.project == project
                        && !tab.owned_by(device)
                })
            })
            .ok_or(INVALID_CODE)?;
        let id = id.clone();
        let controller = Controller::new(peer, Some(DeviceAccess::new(device, client, grants)));
        let lease = Arc::downgrade(&controller.lease);
        let reply = match tab.worker.submit(
            request.into(),
            project.into(),
            Command::Attach,
            lease.clone(),
        ) {
            Ok(reply) => reply,
            Err(message) => {
                if message == STOPPED {
                    self.tabs.remove(&id);
                }
                return Err(message);
            }
        };
        tab.offer = None;
        tab.controller = Some(controller);
        Ok((id, reply, lease))
    }
}

fn failure(message: &str) -> Event {
    Event::Error {
        message: message.into(),
    }
}

#[cfg(test)]
mod tests;
