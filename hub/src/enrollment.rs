//! Verified enrollment for personal devices and opt-in private phone pairing.
mod model;
mod private;
mod store;
#[cfg(test)]
mod tests;

use std::{cell::RefCell, env, io, path::{Path, PathBuf}, rc::Rc, sync::{Arc, Mutex}, time::Duration};

use futures_util::{SinkExt, StreamExt};
use omp_core::enrollment::{CAPABILITY, MAX_BYTES, Refusal, Request, Response, TOKEN_PREFIX, VERSION, WireRequest, WireResponse};
use tokio::{io::{AsyncRead, AsyncWrite}, task::spawn_blocking, time::{interval, timeout}};
use tokio_tungstenite::{WebSocketStream, tungstenite::Message};

use crate::devices::Devices;
use model::Operation;
use store::{Open, Outcome, Projection, Store};

type SharedStore = Arc<Mutex<Store>>;

pub(super) use store::unavailable;

pub(super) struct Authority {
    slot: Slot,
    pin: Option<String>,
    links: Projection,
    paused: bool,
    private_offers: Rc<RefCell<private::Offers>>,
    #[cfg(target_os = "linux")]
    collaboration_cutoff: Arc<()>,
}

#[cfg(target_os = "linux")]
pub(super) struct CollaborationOwner {
    pub(super) person: String,
    pub(super) name: String,
    pub(super) label: String,
    pub(super) authority_root: PathBuf,
}

enum Slot {
    Disabled,
    Configured(PathBuf),
    Ready(SharedStore),
    Blocked,
}

impl Authority {
    pub(super) fn open(root: &Path) -> Self {
        let mut authority = Self::open_with(root, env::var_os("OMP_HUB_AUTHORITY_DIR").map(PathBuf::from));
        authority.paused = env::var_os("OMP_HUB_PAUSE_LINKING").is_some();
        authority
    }

    pub(super) fn open_with(root: &Path, independent: Option<PathBuf>) -> Self {
        let (slot, pin, links) = match store::open(root, independent) {
            Open::Disabled => (Slot::Disabled, None, Projection::new()),
            Open::Configured(path) => (Slot::Configured(path), None, Projection::new()),
            Open::Ready(store) => {
                let pin = store.pin().to_owned();
                let links = store.projection();
                (Slot::Ready(Arc::new(Mutex::new(*store))), Some(pin), links)
            }
            Open::Blocked => (Slot::Blocked, None, Projection::new()),
        };
        Self {
            slot, pin, links, paused: false,
            private_offers: Rc::default(),
            #[cfg(target_os = "linux")]
            collaboration_cutoff: Arc::default(),
        }
    }

    pub(super) fn has_state(&self) -> bool { matches!(self.slot, Slot::Ready(_) | Slot::Blocked) }

    pub(super) fn blocked(&self) -> bool { matches!(self.slot, Slot::Blocked) }

    pub(super) fn pin(&self) -> Option<&str> { self.pin.as_deref() }

    pub(super) fn check_paired_only(&self, root: &Path, paired_only: bool) -> io::Result<()> {
        let local = store::local_cutoff(root)?;
        if !paired_only {
            let independent = match &self.slot {
                Slot::Ready(store) => store.lock().map_err(|_| unavailable())?.paired_only(),
                _ => false,
            };
            if local || independent {
                return Err(io::Error::other("This hub requires --paired-only after shared chat activation."));
            }
        } else if local && let Slot::Ready(store) = &self.slot {
            // Carry forward the local cutoff written by older hubs.
            let mut store = store.lock().map_err(|_| unavailable())?;
            if !store.paired_only() { store.require_paired_only()?; }
        }
        Ok(())
    }

    #[cfg(any(target_os = "linux", test))]
    pub(super) fn record_paired_only(&self, root: &Path) -> io::Result<()> {
        let Slot::Ready(store) = &self.slot else { return Err(unavailable()); };
        // The independent decision survives loss or restoration of the local
        // registry. Commit it before publishing the marker or opening sharing.
        store.lock().map_err(|_| unavailable())?.require_paired_only()?;
        store::record_local_cutoff(root)
    }

    #[cfg(target_os = "linux")]
    fn with_collaboration_owner<T>(&self, enrollment: &str, pin: &str,
        project: impl FnOnce(model::SharedOwner<'_>, &Path, &Store) -> T,
    ) -> Option<T> {
        if Arc::strong_count(&self.collaboration_cutoff) != 1 || self.pin() != Some(pin) { return None; }
        let Slot::Ready(store) = &self.slot else { return None; };
        let store = store.try_lock().ok()?;
        let (owner, root) = store.shared_owner(enrollment, pin)?;
        Some(project(owner, root, &store))
    }

    #[cfg(target_os = "linux")]
    pub(super) fn collaboration_owner<'a>(&self, enrollment: &str, pin: &str,
        pairings: Option<impl Iterator<Item = &'a str>>,
    ) -> Option<Result<CollaborationOwner, Vec<&'a str>>> {
        self.with_collaboration_owner(enrollment, pin, |owner, root, store| {
            if let Some(pairings) = pairings {
                let unreviewed: Vec<_> = pairings.filter(|id| store.private_pairing_needs_review(owner.person, id)).collect();
                if !unreviewed.is_empty() { return Err(unreviewed); }
            }
            Ok(CollaborationOwner {
                person: owner.person.to_owned(), name: owner.name.to_owned(),
                label: owner.label.to_owned(), authority_root: root.to_owned(),
            })
        })
    }

    #[cfg(target_os = "linux")]
    pub(super) fn collaboration_current(&self, enrollment: &str, pin: &str, person: &str) -> bool {
        self.with_collaboration_owner(enrollment, pin, |owner, _, _| owner.person == person) == Some(true)
    }

    pub(super) fn set_pin(&mut self, pin: &str) -> io::Result<()> {
        if self.blocked() || pin.len() != 64
            || !pin.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            || self.pin.as_deref().is_some_and(|known| known != pin) {
            return Err(unavailable());
        }
        self.pin = Some(pin.into());
        Ok(())
    }

    fn private_current(&self) -> bool {
        match &self.slot {
            Slot::Ready(store) => store.try_lock().is_ok_and(|store| store.current_witness()),
            Slot::Blocked => false,
            _ => true,
        }
    }

    pub(super) fn associated_person(&self, legacy: &str) -> Option<&(String, String)> {
        self.links.values().find(|link| !link.denied && link.legacy.as_deref() == Some(legacy))
            .and_then(|link| link.owner.as_deref())
    }

    pub(super) fn private(&self, legacy: &str) -> Option<bool> {
        self.links.values().find(|link| link.legacy.as_deref() == Some(legacy)).map(|link| link.denied)
    }

    pub(super) fn protected_ids(&self) -> impl Iterator<Item = &str> {
        self.links.values().filter_map(|link| link.legacy.as_deref())
    }

    fn legacy(&self, enrollment: &str) -> Option<&str> {
        self.links.get(enrollment)?.legacy.as_deref()
    }

    fn linked_id<'a>(&'a self, id: &'a str) -> Option<&'a str> {
        if self.links.contains_key(id) { Some(id) }
        else { self.links.iter().find_map(|(enrollment, link)| (link.legacy.as_deref() == Some(id)).then_some(enrollment.as_str())) }
    }

    fn repairs(&self) -> impl Iterator<Item = (&str, &str)> {
        self.links.iter().filter_map(|(id, link)| link.legacy.as_deref().filter(|_| link.repair).map(|legacy| (id.as_str(), legacy)))
    }
}

pub(super) fn is_token(token: &[u8]) -> bool {
    token.len() == TOKEN_PREFIX.len() + 64 && token.starts_with(TOKEN_PREFIX.as_bytes())
}

pub(super) async fn initial_offer(registry: &RefCell<Devices>, name: String) -> Response {
    if model::clean_label(&name).is_err() { return denied(Refusal::Invalid); }
    let bootstrap = {
        let device = registry.borrow();
        let authority = device.authority();
        if authority.paused { return denied(Refusal::Unavailable); }
        match &authority.slot {
            Slot::Configured(path) => {
                let Some(pin) = authority.pin() else { return denied(Refusal::Unavailable); };
                Some((device.enrollment_root().to_owned(), path.clone(), pin.to_owned()))
            }
            _ => None,
        }
    };
    if let Some((root, path, pin)) = bootstrap {
        match spawn_blocking(move || Store::create(&root, path, &pin)).await {
            Ok(Ok(store)) => registry.borrow_mut().authority_mut().slot = Slot::Ready(Arc::new(Mutex::new(store))),
            _ => { block(registry); return denied(Refusal::Unavailable); }
        }
    }
    process(registry, Operation::OwnerOffer(name)).await
}

pub(super) async fn local_attempts(registry: &RefCell<Devices>) -> Response {
    process(registry, Operation::AdminAttempts).await
}

pub(super) async fn local_devices(registry: &RefCell<Devices>) -> Response {
    process(registry, Operation::AdminDevices).await
}

pub(super) async fn local_approve(registry: &RefCell<Devices>, attempt: String, phrase: String) -> Response {
    process(registry, Operation::AdminApprove { attempt, phrase }).await
}

pub(super) async fn associate(registry: &RefCell<Devices>, enrollment: String, legacy: String) -> Response {
    if !registry.borrow().can_associate(&legacy) { return denied(Refusal::Invalid); }
    process(registry, Operation::Associate { enrollment, legacy }).await
}

// None is an ordinary legacy revocation, not a successful protected change.
pub(super) async fn revoke_local(registry: &RefCell<Devices>, id: &str) -> Option<Response> {
    let linked = {
        let devices = registry.borrow();
        if devices.authority().blocked() { return Some(denied(Refusal::Unavailable)); }
        devices.authority().linked_id(id)?.to_owned()
    };
    Some(process(registry, Operation::RevokeLocal(linked)).await)
}

fn denied(reason: Refusal) -> Response { Response::Denied { reason } }

pub(super) fn refusal_message(reason: Refusal) -> &'static str {
    match reason {
        Refusal::Unavailable => "Personal linking is unavailable. Check the independent authority directory and the hub identity.",
        Refusal::Invalid => "Check the name or device ID and try again.",
        Refusal::Unauthorized => "This device or pending link does not have permission.",
        Refusal::WrongPurpose => "This key is not for personal device linking.",
        Refusal::Expired => "This link has expired. Start a new link.",
        Refusal::Cancelled => "This link or enrollment was cancelled.",
        Refusal::Claimed => "This link has already issued a device key. Start a new link if the key was lost.",
        Refusal::Conflict => "The current owner or device state does not allow this change.",
        Refusal::RateLimited => "Too many attempts. Wait before trying again.",
    }
}

fn block(registry: &RefCell<Devices>) {
    let mut devices = registry.borrow_mut();
    devices.authority_mut().slot = Slot::Blocked;
    devices.fence_protected();
}

async fn apply_store(store: SharedStore, operation: Operation,
    fence: impl FnOnce() + Send + 'static, cutoff: Option<Arc<()>>,
) -> io::Result<Outcome> {
    spawn_blocking(move || {
        // The async caller can be cancelled while the worker is queued or
        // committing. Keep its collaboration cutoff until the worker exits.
        let _cutoff = cutoff;
        store.lock().map_err(|_| unavailable())?.apply(operation, fence)
    }).await.map_err(|_| unavailable())?
}

// The caller holds the operation gate from preflight until it hands off its
// response. A blocking worker serializes disk commits off the socket thread.
async fn process(registry: &RefCell<Devices>, operation: Operation) -> Response {
    let revoke = match &operation {
        Operation::Network(Request::Revoke { enrollment, .. }) | Operation::RevokeLocal(enrollment) => Some(enrollment.clone()),
        _ => None,
    };
    let sweep = matches!(operation, Operation::Sweep);
    let (store, fence, wait, cutoff) = {
        let devices = registry.borrow();
        let authority = devices.authority();
        if authority.paused && operation.expands_authority() { return denied(Refusal::Unavailable); }
        let Slot::Ready(store) = &authority.slot else { return denied(Refusal::Unavailable); };
        let legacy = match &operation {
            Operation::Associate { legacy, .. } => Some(legacy.as_str()),
            _ => revoke.as_deref().and_then(|id| authority.legacy(id)),
        };
        let fence = legacy.and_then(|id| devices.revocation_fence(id));
        let wait = fence.as_ref().filter(|_| revoke.is_some()).map(|fence| fence.signal());
        // Register the cutoff on the same local executor that hands off
        // collaboration work, before any worker can change owner eligibility.
        #[cfg(target_os = "linux")]
        let cutoff = (revoke.is_some() || matches!(operation, Operation::Network(Request::MakeTemporary { .. })))
            .then(|| authority.collaboration_cutoff.clone());
        #[cfg(not(target_os = "linux"))]
        let cutoff = None;
        (store.clone(), fence, wait, cutoff)
    };
    let outcome = apply_store(store.clone(), operation, move || {
        if let Some(fence) = fence { fence.close(); }
    }, cutoff.clone()).await;
    drop(cutoff);
    let outcome = match outcome {
        Ok(outcome) => outcome,
        Err(_) => { block(registry); return denied(Refusal::Unavailable); }
    };
    if let Some(projection) = outcome.projection {
        let mut devices = registry.borrow_mut();
        devices.authority_mut().links = projection;
        devices.publish_associations();
    }
    if matches!(outcome.response, Response::Denied { .. }) { return outcome.response; }
    if (sweep || revoke.is_some()) && !reap(registry, store, revoke.as_deref()).await {
        return denied(Refusal::Unavailable);
    }
    if let Some(signal) = wait { signal.closed().await; }
    outcome.response
}

async fn reap(registry: &RefCell<Devices>, store: SharedStore, target: Option<&str>) -> bool {
    let repairs: Vec<_> = registry.borrow().authority().repairs()
        .filter(|(id, _)| target.is_none_or(|target| *id == target))
        .map(|(id, legacy)| (id.to_owned(), legacy.to_owned())).collect();
    if repairs.is_empty() { return true; }
    let mut completed = Vec::with_capacity(repairs.len());
    let mut failed = false;
    for (id, legacy) in repairs {
        match Devices::finish_legacy_removal(registry, &legacy).await {
            Ok(()) => completed.push(id),
            Err(_) => failed = true,
        }
    }
    if !completed.is_empty() {
        match apply_store(store, Operation::Repaired(completed), || {}, None).await {
            Ok(Outcome { projection: Some(projection), .. }) => registry.borrow_mut().authority_mut().links = projection,
            _ => { block(registry); return false; }
        }
    }
    !failed
}

pub(super) async fn maintain(registry: Rc<RefCell<Devices>>) {
    let mut ticks = interval(Duration::from_secs(15));
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        ticks.tick().await;
        let operation = registry.borrow().enrollment_gate();
        let _guard = operation.lock().await;
        if matches!(registry.borrow().authority().slot, Slot::Ready(_)) {
            let _ = process(&registry, Operation::Sweep).await;
        }
    }
}

pub(super) async fn serve<S>(mut ws: WebSocketStream<S>, registry: Rc<RefCell<Devices>>, pin: String)
where S: AsyncRead + AsyncWrite + Unpin {
    let Ok(Some(Ok(Message::Text(text)))) = timeout(Duration::from_secs(5), ws.next()).await else { return; };
    let request = if text.len() <= MAX_BYTES { serde_json::from_str::<WireRequest>(&text).ok() } else { None };
    let operation = registry.borrow().enrollment_gate();
    let _guard = operation.lock().await;
    let response = match request {
        Some(frame) if frame.version == VERSION && matches!(frame.required.as_slice(), [capability] if capability == CAPABILITY)
            && registry.borrow().authority().pin() == Some(pin.as_str()) => {
            match frame.request {
                Request::IdentifyPrivate { token } => {
                    let legacy = registry.borrow().authenticate_verified(token.as_bytes());
                    match legacy {
                        Some((_, id, _)) => {
                            let identity = registry.borrow().qr_identity(&id);
                            match identity {
                                Some(identity) => Response::Active { identity },
                                None => process(&registry, Operation::IdentifyPrivate(id)).await,
                            }
                        }
                        None => denied(Refusal::Unauthorized),
                    }
                }
                request if private::handles(&request) => private::process(&registry, request).await,
                request => process(&registry, Operation::Network(request)).await,
            }
        }
        _ => denied(Refusal::Invalid),
    };
    let Ok(text) = serde_json::to_string(&WireResponse { version: VERSION, response }) else { return; };
    if text.len() <= MAX_BYTES { let _ = timeout(Duration::from_secs(3), ws.send(Message::Text(text.into()))).await; }
}
