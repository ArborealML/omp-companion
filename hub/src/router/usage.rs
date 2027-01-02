use std::time::{SystemTime, UNIX_EPOCH};

use omp_core::usage::Snapshot;
use tokio::time::{Instant, MissedTickBehavior, interval_at};

use super::*;

mod history;

const POLL_PERIOD: Duration = Duration::from_secs(60);
const MAX_WAITERS: usize = 64;
const MAX_REQUEST_BYTES: usize = 256;

#[derive(Default)]
pub(super) struct Usage {
    cache: Option<Cache>,
    sampling: bool,
    waiters: HashMap<PeerId, String>,
    history: history::History,
    profile: Option<Arc<Manager>>,
}

struct Cache {
    native_home_available: bool,
    snapshot: Option<Snapshot>,
}

impl Usage {
    pub(super) fn leave(&mut self, peer: PeerId) {
        self.waiters.remove(&peer);
    }

    fn matches(&self, manager: &Manager) -> bool {
        self.profile.as_ref().is_some_and(|profile| manager.same_usage_profile(profile))
    }
}

// Encode each caller's nonce without cloning the snapshot's rows.
fn reply(client: &mut Peer, request: String, snapshot: &mut Option<Snapshot>) {
    if !client.paired_authorized() && snapshot.is_some() {
        return;
    }
    let response = Server::Usage { request, snapshot: snapshot.take() };
    client.send(encode(&response));
    let Server::Usage { snapshot: returned, .. } = response else { unreachable!() };
    *snapshot = returned;
}

impl Hub {
    pub(crate) fn start_usage_polling(&mut self) {
        if self.manager.is_none() { return; }
        self.sample_usage();
        let weak = self.weak.clone();
        let mut ticks = interval_at(Instant::now() + POLL_PERIOD, POLL_PERIOD);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
        tokio::task::spawn_local(async move {
            loop {
                ticks.tick().await;
                let Some(hub) = weak.upgrade() else { return };
                hub.borrow_mut().sample_usage();
            }
        });
    }

    pub(super) fn usage(&mut self, peer: PeerId, request: String) {
        if request.is_empty() || request.len() > MAX_REQUEST_BYTES { return; }
        let client = self.peers.get_mut(&peer).unwrap();
        let Some(manager) = self.manager.as_ref().filter(|_| client.paired_authorized()) else {
            return reply(client, request, &mut None);
        };
        if !self.usage.matches(manager) || !manager.usage_profile_available() {
            return reply(client, request, &mut None);
        }
        // A read never schedules a probe. During a refresh keep serving the last
        // completed sample; only a cold start needs to wait for the first one.
        if let Some(cache) = &mut self.usage.cache
            && cache.native_home_available == manager.native_usage_available()
        {
            return reply(client, request, &mut cache.snapshot);
        }
        let waiters = &mut self.usage.waiters;
        if waiters.get(&peer) == Some(&request) { return; }
        if !self.usage.sampling || waiters.contains_key(&peer) || waiters.len() == MAX_WAITERS {
            return reply(client, request, &mut None);
        }
        waiters.insert(peer, request);
    }

    fn sample_usage(&mut self) {
        if self.usage.sampling { return; }
        let Some(manager) = self.manager.as_ref().filter(|m| m.usage_profile_available()) else {
            self.usage = Usage::default();
            return;
        };
        if !self.usage.matches(manager) {
            self.usage = Usage { profile: Some(manager.clone()), ..Usage::default() };
        }
        let native_home_available = manager.native_usage_available();
        if !native_home_available { self.usage.history.forget_native(); }
        self.usage.sampling = true;
        let manager = manager.clone();
        let weak = self.weak.clone();
        tokio::task::spawn_local(async move {
            let current = || weak.upgrade().is_some_and(|hub| {
                hub.borrow().manager.as_ref().is_some_and(|m| m.same_usage_profile(&manager))
            });
            let result = manager.read_usage(current).await;
            let Some(hub) = weak.upgrade() else { return };
            let valid = current() && manager.usage_profile_available();
            let mut hub = hub.borrow_mut();
            let Hub { usage, peers, .. } = &mut *hub;
            usage.sampling = false;
            let same_native = manager.native_usage_available() == native_home_available;
            if !same_native { usage.history.forget_native(); }
            let mut snapshot = if !valid {
                None
            } else if let Some((mut data, mut ids, mut native)) = result {
                if native && !same_native {
                    data.reports.pop();
                    ids.pop();
                    native = false;
                }
                let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64;
                usage.history.update(&mut data, &ids, native, now);
                Some(data)
            } else {
                usage.history.missed();
                None
            };
            for (peer, request) in usage.waiters.drain() {
                if let Some(client) = peers.get_mut(&peer).filter(|client| client.paired_authorized()) {
                    reply(client, request, &mut snapshot);
                }
            }
            if valid {
                usage.cache = same_native.then_some(Cache { native_home_available, snapshot });
            } else {
                *usage = Usage::default();
            }
        });
    }
}

#[cfg(all(test, unix))]
mod tests;
