use std::time::{SystemTime, UNIX_EPOCH};

use omp_core::usage::Snapshot;
use tokio::time::Instant;

use super::*;

mod history;

const CACHE_LIFETIME: Duration = Duration::from_secs(60);
const MAX_WAITERS: usize = 64;
const MAX_REQUEST_BYTES: usize = 256;

#[derive(Default)]
pub(super) struct Usage {
    cache: Option<Cache>,
    flight: Option<Flight>,
    history: history::History,
    profile: Option<Arc<Manager>>,
}

struct Cache {
    received: Instant,
    native_home_available: bool,
    snapshot: Option<Snapshot>,
}

struct Flight {
    manager: Arc<Manager>,
    waiters: HashMap<PeerId, String>,
}

impl Usage {
    pub(super) fn leave(&mut self, peer: PeerId) {
        if let Some(flight) = &mut self.flight {
            flight.waiters.remove(&peer);
        }
    }
}

// Encode each caller's nonce without cloning the snapshot's rows.
fn reply(client: &mut Peer, request: String, snapshot: &mut Option<Snapshot>) {
    if snapshot.is_some() && !client.paired_authorized() {
        return;
    }
    let response = Server::Usage { request, snapshot: snapshot.take() };
    client.send(encode(&response));
    let Server::Usage { snapshot: returned, .. } = response else { unreachable!() };
    *snapshot = returned;
}

impl Hub {
    pub(super) fn usage(&mut self, peer: PeerId, request: String) {
        if request.is_empty() || request.len() > MAX_REQUEST_BYTES {
            return;
        }
        let client = self.peers.get_mut(&peer).unwrap();
        let Some(manager) = self.manager.as_ref().filter(|_| client.paired_authorized()) else {
            return reply(client, request, &mut None);
        };
        if !manager.usage_profile_available() {
            self.usage.cache = None;
            self.usage.profile = None;
            self.usage.history = history::History::default();
            return reply(client, request, &mut None);
        }
        if self.usage.profile.as_ref().is_none_or(|profile| !manager.same_usage_profile(profile)) {
            self.usage.cache = None;
            self.usage.profile = Some(manager.clone());
            self.usage.history = history::History::default();
        }
        if let Some(flight) = &mut self.usage.flight {
            if flight.waiters.get(&peer) == Some(&request) {
                return;
            }
            if !manager.same_usage_profile(&flight.manager)
                || flight.waiters.contains_key(&peer)
                || flight.waiters.len() == MAX_WAITERS
            {
                return reply(client, request, &mut None);
            }
            flight.waiters.insert(peer, request);
            return;
        }
        let native_home_available = manager.native_usage_available();
        if !native_home_available { self.usage.history.forget_native(); }
        if let Some(cache) = &mut self.usage.cache
            && cache.received.elapsed() < CACHE_LIFETIME
            && native_home_available == cache.native_home_available
        {
            return reply(client, request, &mut cache.snapshot);
        }
        self.usage.cache = None;
        self.usage.flight = Some(Flight {
            manager: manager.clone(),
            waiters: HashMap::from([(peer, request)]),
        });
        let manager = manager.clone();
        let weak = self.weak.clone();
        tokio::task::spawn_local(async move {
            let authorized = || weak.upgrade().is_some_and(|hub| {
                let hub = hub.borrow();
                let flight = hub.usage.flight.as_ref().unwrap();
                hub.manager.as_ref().is_some_and(|current| current.same_usage_profile(&manager))
                    && flight.waiters.keys().any(|peer| hub.peers.get(peer).is_some_and(Peer::paired_authorized))
            });
            let native_home_available = authorized() && manager.native_usage_available();
            let result = manager.read_usage(authorized).await;
            let Some(hub) = weak.upgrade() else { return };
            let mut hub = hub.borrow_mut();
            let flight = hub.usage.flight.take().unwrap();
            let current = hub.manager.as_ref().is_some_and(|current| current.same_usage_profile(&manager))
                && hub.usage.profile.as_ref().is_some_and(|profile| profile.same_usage_profile(&manager))
                && manager.usage_profile_available();
            let has_waiter = flight.waiters.keys().any(|peer| hub.peers.get(peer).is_some_and(Peer::paired_authorized));
            let same_native = manager.native_usage_available() == native_home_available;
            let mut snapshot = if current && has_waiter {
                if !same_native { hub.usage.history.forget_native(); }
                if let Some((mut data, mut ids, mut native)) = result {
                    if native && !same_native {
                        data.reports.pop();
                        ids.pop();
                        native = false;
                    }
                    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64;
                    hub.usage.history.update(&mut data, &ids, native, now);
                    Some(data)
                } else {
                    hub.usage.history.missed();
                    None
                }
            } else { None };
            for (peer, request) in flight.waiters {
                if let Some(client) = hub.peers.get_mut(&peer).filter(|client| client.paired_authorized()) {
                    reply(client, request, &mut snapshot);
                }
            }
            if current && has_waiter && same_native {
                // Cache failures too so repeated clicks cannot hammer the quota endpoint.
                hub.usage.cache = Some(Cache { received: Instant::now(), native_home_available, snapshot });
            }
        });
    }
}

#[cfg(all(test, unix))]
mod tests;
