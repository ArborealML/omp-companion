use super::*;
use cap_fs_ext::{DirExt as _, FollowSymlinks, MetadataExt as _, OpenOptionsFollowExt as _};
use cap_std::fs::{Dir, OpenOptions};
use omp_core::idle::Policy;
use std::io::Write as _;

const FILE: &str = ".companion-idle.json";
const MAX_MINUTES: u32 = 525_600;
const MAX_OVERRIDES: usize = 256;
const MAX_PATH: usize = 4096;
// Allow JSON escaping of each byte of each workspace path.
const MAX_FILE: u64 = (8 * MAX_OVERRIDES * MAX_PATH) as u64;
const SAVE: &str = "Could not save the idle suspension settings on the host.";
const SLEEP: &str = "sleep-";
const PENDING: &str = "sleep-pending-";

// Reserve durable intent before contacting the bridge. A crash or lost reply
// must not permit automatic wake, but only an accepted sleep is shown as such.
pub(crate) struct SleepReservation(Option<PendingSleep>);

struct PendingSleep {
    dir: Dir,
    pending: String,
    confirmed: String,
    created: bool,
}

impl SleepReservation {
    pub(crate) fn finish(self, accepted: bool) -> io::Result<()> {
        let Some(sleep) = self.0 else {
            return Ok(());
        };
        if accepted {
            sleep
                .dir
                .rename(&sleep.pending, &sleep.dir, &sleep.confirmed)
        } else if sleep.created {
            sleep.dir.remove_file(&sleep.pending)
        } else {
            Ok(())
        }
    }
}

pub(crate) struct Settings {
    pub(crate) policy: Policy,
    pub(crate) revision: String,
}

impl Settings {
    fn new(policy: Policy) -> Self {
        Self {
            policy,
            revision: uuid::Uuid::new_v4().to_string(),
        }
    }
}

fn valid(policy: &Policy) -> bool {
    policy.minutes <= MAX_MINUTES
        && policy.workspaces.len() <= MAX_OVERRIDES
        && policy.workspaces.iter().all(|(root, &minutes)| {
            !root.is_empty() && root.len() <= MAX_PATH && minutes <= MAX_MINUTES
        })
}

impl Manager {
    pub(super) fn sleep_marker(&self, cwd: &str, id: &str) -> io::Result<PathBuf> {
        Ok(self
            .stop_directory(false)?
            .join(Self::marker_name(SLEEP, cwd, id)?))
    }

    pub(super) fn pending_sleep_marker(&self, cwd: &str, id: &str) -> io::Result<PathBuf> {
        Ok(self
            .stop_directory(false)?
            .join(Self::marker_name(PENDING, cwd, id)?))
    }

    fn stopped(&self, cwd: &str, id: &str) -> io::Result<bool> {
        let name = Self::marker_name("stop-", cwd, id)?;
        for marker in self.stop_markers(&name)? {
            if Self::has_stop_marker(&marker)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(crate) fn sleeping(&self, cwd: &str, id: &str) -> io::Result<bool> {
        if !Self::has_stop_marker(&self.sleep_marker(cwd, id)?)? {
            return Ok(false);
        }
        Ok(!self.stopped(cwd, id)?)
    }

    // A rollout keeps the running intent. Never write, clear, or override
    // an intentional sleep (even one whose acknowledgment was lost).
    pub(crate) fn reserve_migration(&self, cwd: &str, id: &str) -> io::Result<Option<SleepReservation>> {
        if self.ordinary_project(cwd).is_none()
            || self.stopped(cwd, id)?
            || Self::has_stop_marker(&self.pending_sleep_marker(cwd, id)?)?
            || Self::has_stop_marker(&self.sleep_marker(cwd, id)?)?
            || canonicalize(&self.launcher)? != self.omp
        {
            return Ok(None);
        }
        Ok(Some(SleepReservation(None)))
    }

    pub(crate) fn reserve_sleep(
        &self,
        cwd: &str,
        id: &str,
    ) -> io::Result<Option<SleepReservation>> {
        if self.stopped(cwd, id)? {
            return Ok(None);
        }
        if self.sleeping(cwd, id)? {
            return Ok(Some(SleepReservation(None)));
        }
        let profile = self.idle_profile()?;
        match profile.create_dir(STOP_DIR) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
        let dir = profile.open_dir_nofollow(STOP_DIR)?;
        let pending = Self::marker_name(PENDING, cwd, id)?;
        let confirmed = Self::marker_name(SLEEP, cwd, id)?;
        let created = match dir.open_with(&pending, OpenOptions::new().write(true).create_new(true))
        {
            Ok(file) => {
                if let Err(error) = file.sync_all() {
                    drop(file);
                    let _ = dir.remove_file(&pending);
                    return Err(error);
                }
                true
            }
            Err(error)
                if error.kind() == io::ErrorKind::AlreadyExists
                    && dir.symlink_metadata(&pending)?.is_file() =>
            {
                false
            }
            Err(error) => return Err(error),
        };
        Ok(Some(SleepReservation(Some(PendingSleep {
            dir,
            pending,
            confirmed,
            created,
        }))))
    }

    fn idle_profile(&self) -> io::Result<Dir> {
        let dir =
            omp_core::files::open_root(&self.profile).ok_or_else(|| io::Error::other(SAVE))?;
        let stat = dir.dir_metadata()?;
        if (stat.dev(), stat.ino()) != self.profile_identity {
            return Err(io::Error::other(SAVE));
        }
        Ok(dir)
    }

    pub(super) fn load_idle(&self) -> io::Result<Settings> {
        let dir = self.idle_profile()?;
        let stat = match dir.symlink_metadata(FILE) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Ok(Settings::new(Policy::default()));
            }
            result => result?,
        };
        if !stat.is_file() || stat.nlink() != 1 || stat.len() > MAX_FILE {
            return Err(io::Error::other("Invalid idle suspension settings file"));
        }
        let file = dir.open_with(
            FILE,
            OpenOptions::new().read(true).follow(FollowSymlinks::No),
        )?;
        let opened = file.metadata()?;
        if !opened.is_file()
            || (opened.dev(), opened.ino(), opened.nlink()) != (stat.dev(), stat.ino(), 1)
        {
            return Err(io::Error::other(
                "Idle suspension settings changed during loading",
            ));
        }
        let mut bytes = Vec::with_capacity(stat.len() as usize);
        file.take(MAX_FILE + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_FILE {
            return Err(io::Error::other(
                "Idle suspension settings file is too large",
            ));
        }
        let policy: Policy = serde_json::from_slice(&bytes)?;
        if !valid(&policy) {
            return Err(io::Error::other("Invalid idle suspension settings"));
        }
        Ok(Settings::new(policy))
    }

    pub(crate) fn idle_root(&self, project: &str) -> Option<&str> {
        if self.tuning_workspace(project).is_some() {
            return None;
        }
        let root = self
            .folders
            .get(project)
            .map_or(project, |dir| dir.root.as_str());
        let (root, approved) = self.projects.get_key_value(root)?;
        approved.as_ref().map(|_| root.as_ref())
    }

    pub(crate) fn save_idle(
        &self,
        mut policy: Policy,
        previous: &Policy,
        authorized: impl FnOnce() -> bool,
    ) -> Result<Settings, &'static str> {
        if !valid(&policy) {
            return Err("Use 0 to 525600 minutes for idle suspension.");
        }
        if policy.workspaces.keys().any(|root| {
            self.idle_root(root) != Some(root.as_str()) || self.workspace(root).is_none()
        }) {
            return Err("Set idle suspension overrides only for approved workspace roots.");
        }
        // A device cannot see unapproved roots. Omitting one of their
        // overrides therefore cannot remove it; reapproval restores it.
        for (root, &minutes) in &previous.workspaces {
            if self.idle_root(root) != Some(root.as_str()) {
                policy.workspaces.insert(root.clone(), minutes);
            }
        }
        if policy.workspaces.len() > MAX_OVERRIDES {
            return Err("Too many workspace idle suspension overrides are saved on the host.");
        }
        let dir = self.idle_profile().map_err(|_| SAVE)?;
        let temp = format!(".companion-idle-{}", uuid::Uuid::new_v4());
        let mut file = dir
            .open_with(&temp, OpenOptions::new().write(true).create_new(true))
            .map_err(|_| SAVE)?;
        let publish = || -> io::Result<()> {
            serde_json::to_writer(&mut file, &policy)?;
            file.flush()?;
            file.sync_all()?;
            drop(file);
            if !authorized() {
                return Err(io::Error::other(SAVE));
            }
            dir.rename(&temp, &dir, FILE)
        };
        if publish().is_err() {
            let _ = dir.remove_file(&temp);
            return Err(SAVE);
        }
        Ok(Settings::new(policy))
    }
}
