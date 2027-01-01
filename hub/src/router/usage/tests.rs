use std::{fs, os::unix::fs::{PermissionsExt, symlink}};

use omp_core::usage::{Billing, State};
use tokio::{sync::mpsc, task::LocalSet, time::timeout};

use super::*;

const CHECKS: &str = r#"
[ "$#" = 4 ]
[ "$*" = 'usage --json --redact --no-extensions' ]
[ "$PWD" = "$PI_CODING_AGENT_DIR" ]
[ "$PWD" = "$HOME" ]
[ "$OMP_PROFILE" = default ]
[ "$PI_PROFILE" = default ]
[ "${OMP_HUB_TOKEN-unset}" = unset ]
[ "${OMP_BRIDGE_TOKEN-unset}" = unset ]
if IFS= read -r line; then exit 1; fi
printf 'launch\n' >> starts
"#;
const QUOTAS: &str = r#"
printf '%s\n' '{"generatedAt":1000,"reports":[{"provider":"example","fetchedAt":900,"limits":[{"label":"Five hours","amount":{"usedFraction":0.23}}]}]}'
"#;
const NATIVE_CHECKS: &str = r#"
[ "$#" = 2 ]
[ "$*" = 'usage --json' ]
[ "$PWD" = "${HOME%/*}/profile" ]
[ "$HOME" = "${PWD%/*}/native-home" ]
[ "$USERPROFILE" = "$HOME" ]
[ "${PI_CODING_AGENT_DIR-unset}" = unset ]
[ "${OMP_HUB_TOKEN-unset}" = unset ]
[ "${OMP_BRIDGE_TOKEN-unset}" = unset ]
if IFS= read -r line; then exit 1; fi
printf 'launch\n' >> "$HOME/starts"
"#;
const NATIVE_QUOTAS: &str = r#"
printf '%s\n' '{"status":"SUCCESS","command":{"data":{"groups":[{"name":"Gemini Models","buckets":[{"window":"5h","remaining_fraction":0.2}]}]}}}'
"#;

struct Fixture {
    _temp: tempfile::TempDir,
    profile: PathBuf,
    hub: Rc<RefCell<Hub>>,
}

impl Fixture {
    fn new(script: &str) -> Self {
        let temp = tempfile::tempdir().unwrap();
        let dir = fs::canonicalize(temp.path()).unwrap();
        let root = dir.join("sessions");
        fs::create_dir_all(root.join(".companion-owners")).unwrap();
        let profile = dir.join("profile");
        fs::create_dir(&profile).unwrap();
        let omp = dir.join("omp");
        fs::write(&omp, format!("#!/bin/sh\nset -eu\n{CHECKS}\n{script}")).unwrap();
        fs::set_permissions(&omp, fs::Permissions::from_mode(0o700)).unwrap();
        let project = dir.join("project");
        fs::create_dir(&project).unwrap();
        let hub = Hub::new(root.clone(), None);
        hub.borrow_mut().manager = Some(Arc::new(Manager::for_test(&root, omp, profile.clone(), Some(project)).unwrap()));
        Self { _temp: temp, profile, hub }
    }

    fn native_home(&self) -> PathBuf {
        self.profile.with_file_name("native-home")
    }

    fn with_native(self, script: &str) -> Self {
        let home = self.native_home();
        let bin = home.join(".local/bin");
        fs::create_dir_all(&bin).unwrap();
        let agy = bin.join("agy");
        fs::write(&agy, format!("#!/bin/sh\nset -eu\n{NATIVE_CHECKS}\n{script}")).unwrap();
        fs::set_permissions(&agy, fs::Permissions::from_mode(0o700)).unwrap();
        Arc::get_mut(self.hub.borrow_mut().manager.as_mut().unwrap()).unwrap().use_test_native_usage(&home).unwrap();
        self
    }

    fn connect(&self, paired: bool) -> (PeerId, watch::Sender<()>, mpsc::Receiver<Utf8Bytes>) {
        let (revocation, revoked) = watch::channel(());
        let (tx, rx) = mpsc::channel(32);
        let peer = self.hub.borrow_mut().join_socket(Role::Client, tx, paired.then_some(revoked), None);
        (peer, revocation, rx)
    }

    fn send(&self, peer: PeerId, request: &str) {
        let frame = serde_json::to_string(&Client::Usage { request: request.into() }).unwrap();
        assert!(self.hub.borrow_mut().receive(peer, &frame));
    }

    fn starts(&self) -> std::io::Result<usize> {
        fs::read_to_string(self.profile.join("starts")).map(|lines| lines.lines().count())
    }
}

fn management(rx: &mut mpsc::Receiver<Utf8Bytes>, expected: bool) {
    let message = serde_json::from_str(&rx.try_recv().unwrap()).unwrap();
    assert!(matches!(message, Server::Management { usage, .. } if usage == expected));
}

async fn reply_of(rx: &mut mpsc::Receiver<Utf8Bytes>, expected: &str) -> Option<Snapshot> {
    timeout(Duration::from_secs(2), async {
        loop {
            let text = rx.recv().await.unwrap();
            if let Server::Usage { request, snapshot } = serde_json::from_str(&text).unwrap() {
                assert_eq!(request, expected);
                return snapshot;
            }
        }
    }).await.expect("missing usage response")
}

#[tokio::test]
async fn usage_requires_pairing_and_managed_profile_and_coalesces_across_clients() {
    LocalSet::new().run_until(async {
        let f = Fixture::new(QUOTAS);
        let (shared, _shared, mut shared_rx) = f.connect(false);
        management(&mut shared_rx, false);
        f.send(shared, "unpaired");
        assert!(reply_of(&mut shared_rx, "unpaired").await.is_none());
        assert!(!f.profile.join("starts").exists());

        let (a, _a, mut a_rx) = f.connect(true);
        let (b, _b, mut b_rx) = f.connect(true);
        management(&mut a_rx, true);
        management(&mut b_rx, true);
        f.send(a, "first");
        f.send(a, "first");
        f.send(b, "second");
        let data = reply_of(&mut a_rx, "first").await.unwrap();
        assert_eq!(data.reports[0].limits[0].percent, Some(23));
        assert_eq!(data.reports[0].billing, Billing::Unknown);
        assert_eq!(reply_of(&mut b_rx, "second").await.as_ref(), Some(&data));
        let (c, _c, mut c_rx) = f.connect(true);
        f.send(c, "late client");
        assert_eq!(reply_of(&mut c_rx, "late client").await.as_ref(), Some(&data));
        assert_eq!(f.starts().unwrap(), 1);
        f.send(shared, "unpaired cached");
        assert!(reply_of(&mut shared_rx, "unpaired cached").await.is_none());

        // Expire only the local snapshot; the next caller must start a probe.
        {
            let mut hub = f.hub.borrow_mut();
            let cache = hub.usage.cache.as_mut().unwrap();
            cache.received = cache.received.checked_sub(CACHE_LIFETIME).unwrap();
        }
        f.send(a, "refresh");
        assert_eq!(reply_of(&mut a_rx, "refresh").await.as_ref(), Some(&data));
        assert_eq!(f.starts().unwrap(), 2);

        f.hub.borrow_mut().manager = None;
        let (unmanaged, _unmanaged, mut unmanaged_rx) = f.connect(true);
        f.send(unmanaged, "unmanaged");
        assert!(reply_of(&mut unmanaged_rx, "unmanaged").await.is_none());
        assert_eq!(f.starts().unwrap(), 2);
    }).await;
}

#[tokio::test]
async fn quota_history_is_shared_and_an_unrelated_managed_profile_starts_empty() {
    LocalSet::new().run_until(async {
        let f = Fixture::new("cat observation");
        let (a, _a, mut a_rx) = f.connect(true);
        let (b, _b, mut b_rx) = f.connect(true);
        let (guest, _guest, mut guest_rx) = f.connect(false);
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64;
        let data = |at, used| serde_json::json!({"reports":[{
            "provider":"example", "fetchedAt":at, "metadata": {"credentialId": 7777777},
            "limits":[{"label":"Weekly","amount":{"usedFraction":used}}]
        }]}).to_string();
        fs::write(f.profile.join("observation"), data(now - 6 * 60_000, 0.2)).unwrap();
        f.send(a, "sample one");
        let first = reply_of(&mut a_rx, "sample one").await.unwrap();
        assert_eq!(first.history.as_ref().unwrap()[0].points[0].used, 20);
        f.send(b, "same sample");
        assert_eq!(reply_of(&mut b_rx, "same sample").await.as_ref(), Some(&first));

        fs::write(f.profile.join("observation"), data(now, 0.3)).unwrap();
        {
            let mut hub = f.hub.borrow_mut();
            let cache = hub.usage.cache.as_mut().unwrap();
            cache.received = cache.received.checked_sub(CACHE_LIFETIME).unwrap();
        }
        f.send(b, "sample two");
        let second = reply_of(&mut b_rx, "sample two").await.unwrap();
        let trace = &second.history.as_ref().unwrap()[0];
        assert_eq!(trace.points.iter().map(|point| point.used).collect::<Vec<_>>(), [20, 30]);
        assert!(!serde_json::to_string(&second).unwrap().contains("credentialId"));
        f.send(guest, "unpaired history");
        assert!(reply_of(&mut guest_rx, "unpaired history").await.is_none());

        let different = Fixture::new("cat observation");
        fs::write(different.profile.join("observation"), data(now, 0.9)).unwrap();
        f.hub.borrow_mut().manager = different.hub.borrow().manager.clone();
        f.send(a, "different profile");
        let clean = reply_of(&mut a_rx, "different profile").await.unwrap();
        let trace = &clean.history.as_ref().unwrap()[0];
        assert_eq!(trace.points.iter().map(|point| point.used).collect::<Vec<_>>(), [90]);
    }).await;
}

#[tokio::test]
async fn usage_revoked_before_spawn_does_not_touch_the_profile() {
    LocalSet::new().run_until(async {
        let f = Fixture::new(QUOTAS).with_native(NATIVE_QUOTAS);
        let (peer, revoke, mut rx) = f.connect(true);
        management(&mut rx, true);
        f.send(peer, "revoked before spawn");
        revoke.send(()).unwrap();
        // The queued worker must recheck the originating connection before spawn.
        timeout(Duration::from_secs(2), async {
            while f.hub.borrow().usage.flight.is_some() {
                tokio::task::yield_now().await;
            }
        }).await.unwrap();
        assert!(!f.profile.join("starts").exists());
        assert!(!f.native_home().join("starts").exists());
        while let Ok(frame) = rx.try_recv() {
            assert!(!matches!(serde_json::from_str::<Server>(&frame).unwrap(), Server::Usage { .. }));
        }
    }).await;
}

#[tokio::test]
async fn usage_rechecks_authorization_between_spawn_and_reply() {
    LocalSet::new().run_until(async {
        let f = Fixture::new(&format!("while [ ! -f release ]; do sleep 0.01; done\n{QUOTAS}"));
        let (a, revoke, mut a_rx) = f.connect(true);
        let (b, _b, mut b_rx) = f.connect(true);
        management(&mut a_rx, true);
        f.send(a, "revoked while reading");
        f.send(b, "still paired");
        timeout(Duration::from_secs(2), async {
            while !f.profile.join("starts").exists() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }).await.unwrap();
        revoke.send(()).unwrap();
        fs::write(f.profile.join("release"), "").unwrap();
        assert!(reply_of(&mut b_rx, "still paired").await.is_some());
        while let Ok(frame) = a_rx.try_recv() {
            assert!(!matches!(serde_json::from_str::<Server>(&frame).unwrap(), Server::Usage { .. }));
        }
        assert_eq!(f.starts().unwrap(), 1);

        fs::rename(&f.profile, f.profile.with_file_name("original-profile")).unwrap();
        fs::create_dir(&f.profile).unwrap();
        f.send(b, "replaced profile");
        assert!(reply_of(&mut b_rx, "replaced profile").await.is_none());
        assert!(!f.profile.join("starts").exists());
    }).await;
}

#[tokio::test]
async fn usage_keeps_native_and_omp_failures_independent() {
    LocalSet::new().run_until(async {
        let f = Fixture::new("printf 'private diagnostic' >&2; exit 1").with_native(NATIVE_QUOTAS);
        let (peer, _revocation, mut rx) = f.connect(true);
        f.send(peer, "native only");
        let data = reply_of(&mut rx, "native only").await.unwrap();
        assert!(data.omp_unavailable);
        assert_eq!(data.reports[0].provider, "agy");
        assert_eq!(data.reports[0].limits[0].remaining(), Some(20));

        let f = Fixture::new(QUOTAS).with_native("printf 'Login required: private@example.test' >&2; exit 1");
        let (peer, _revocation, mut rx) = f.connect(true);
        f.send(peer, "omp only");
        let data = reply_of(&mut rx, "omp only").await.unwrap();
        assert!(!data.omp_unavailable);
        assert_eq!(data.reports[0].limits[0].remaining(), Some(77));
        assert_eq!(data.reports[1].state, State::Disconnected);
        assert!(!serde_json::to_string(&data).unwrap().contains("private"));
    }).await;
}

#[tokio::test]
async fn usage_never_executes_an_agy_link_into_an_approved_project_or_a_replaced_home() {
    LocalSet::new().run_until(async {
        let f = Fixture::new(QUOTAS).with_native(NATIVE_QUOTAS);
        let home = f.native_home();
        let bin = home.join(".local/bin/agy");
        let project_bin = f.profile.with_file_name("project").join("agy");
        fs::rename(&bin, &project_bin).unwrap();
        symlink(&project_bin, &bin).unwrap();
        let (peer, _revocation, mut rx) = f.connect(true);
        f.send(peer, "untrusted project link");
        let data = reply_of(&mut rx, "untrusted project link").await.unwrap();
        assert_eq!(data.reports[1].state, State::NotInstalled);
        assert!(!home.join("starts").exists());

        // A changed native home invalidates the cache, without blocking OMP.
        fs::rename(&home, home.with_file_name("previous-native-home")).unwrap();
        fs::create_dir(&home).unwrap();
        f.send(peer, "replaced native home");
        let data = reply_of(&mut rx, "replaced native home").await.unwrap();
        assert_eq!(data.reports[1].state, State::Unavailable);
        assert!(!data.omp_unavailable);
        assert_eq!(f.starts().unwrap(), 2);
    }).await;
}

#[tokio::test]
async fn usage_stops_both_probes_when_the_last_paired_waiter_is_revoked() {
    LocalSet::new().run_until(async {
        let gated = "while [ ! -f release ]; do /bin/sleep 0.01; done";
        let f = Fixture::new(&format!("{gated}\n{QUOTAS}")).with_native(&format!("{gated}\n{NATIVE_QUOTAS}"));
        let (peer, revoke, mut rx) = f.connect(true);
        f.send(peer, "revoked while both running");
        timeout(Duration::from_secs(2), async {
            while !f.profile.join("starts").exists() || !f.native_home().join("starts").exists() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }).await.unwrap();
        revoke.send(()).unwrap();
        timeout(Duration::from_secs(2), async {
            while f.hub.borrow().usage.flight.is_some() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }).await.unwrap();
        assert!(f.hub.borrow().usage.cache.is_none());
        while let Ok(frame) = rx.try_recv() {
            assert!(!matches!(serde_json::from_str::<Server>(&frame).unwrap(), Server::Usage { .. }));
        }
    }).await;
}

#[tokio::test]
async fn usage_drops_oversized_output_and_throttles_failed_probes() {
    LocalSet::new().run_until(async {
        let f = Fixture::new(r#"
# A valid snapshot followed by too much otherwise legal JSON whitespace.
printf '%s' '{"reports":[]}'
head -c 2097152 /dev/zero | tr '\000' ' '
printf 'private diagnostic\n' >&2
"#);
        let (peer, _revocation, mut rx) = f.connect(true);
        f.send(peer, "oversized");
        assert!(reply_of(&mut rx, "oversized").await.is_none());
        f.send(peer, "cached failure");
        assert!(reply_of(&mut rx, "cached failure").await.is_none());
        assert_eq!(f.starts().unwrap(), 1);
    }).await;
}
