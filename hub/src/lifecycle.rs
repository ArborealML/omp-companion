use std::{
    collections::BTreeMap,
    env, fs,
    future::Future,
    io,
    io::{BufRead, Read},
    path::{Path, PathBuf},
    process::{Command, ExitStatus, Stdio},
    sync::{Arc, Mutex},
    time::Duration,
};

#[cfg(unix)]
use std::{fs::canonicalize, os::unix::fs::MetadataExt};
#[cfg(windows)]
use {omp_core::windows_host::{self, canonicalize}, std::os::windows::process::CommandExt};
use omp_core::{protocol::{LaunchSettings, SettingsSnapshot}, providers::Event};
use serde_json::Value;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    process::{Child, Command as AsyncCommand},
    sync::OwnedSemaphorePermit,
    time::timeout,
};

use crate::{
    providers,
    settings::{self, Error as SettingsError},
};

 mod folders;
 mod idle;
 mod tuning;
 mod usage;
 mod workspaces;
 
 pub(super) use idle::{Settings as IdleSettings, SleepReservation};
 pub(super) use tuning::{TuningMode, TuningOutcome};

const OMP: &str = "OMP_COMPANION_MANAGED_OMP";
const LAUNCHER: &str = "OMP_COMPANION_LAUNCHER";
const PROFILE: &str = "OMP_COMPANION_MANAGED_PROFILE";
const CWD: &str = "OMP_COMPANION_MANAGED_CWD";
const PROJECTS: &str = "OMP_COMPANION_MANAGED_PROJECTS";
const PROJECTS_FILE: &str = "OMP_COMPANION_MANAGED_PROJECTS_FILE";
const SESSIONS: &str = "OMP_COMPANION_MANAGED_SESSIONS";
const CONTEXT: &str = "OMP_COMPANION_MANAGED_CONTEXT";
const FORK_SOURCE: &str = "OMP_COMPANION_MANAGED_FORK_SOURCE";
const FORK_CONTEXT: &str = "OMP_COMPANION_MANAGED_FORK_CONTEXT";
const OWNER_DIR: &str = ".companion-owners";
const STOP_DIR: &str = ".companion-stops";
const HEADER_LIMIT: u64 = 1024 * 1024;
// The CLI can spend up to 15 seconds each on startup and prompt admission.
const START_TIMEOUT: Duration = Duration::from_secs(40);
const START_REAP_TIMEOUT: Duration = Duration::from_secs(1);
const START_RECEIPT_BYTES: usize = 16 * 1024;
const STOP_STATE_ERROR: &str = "Could not record or read the saved Stop preference on the host.";

#[derive(Clone)]
pub(super) struct Manager {
    omp: PathBuf,
    launcher: PathBuf,
    profile: PathBuf,
    profile_identity: (u64, u64),
    stores: Vec<Store>,
    fork_source: Option<ForkSource>,
    projects: workspaces::Projects,
     folders: folders::Folders,
     registry: Option<Arc<workspaces::Registry>>,
     pub(super) initial_idle: Option<Arc<IdleSettings>>,
     tuning: Option<Arc<tuning::Workspaces>>,
     native_usage: Option<usage::NativeHost>,
    legacy: bool,
    #[cfg(test)]
    pub(super) settings_check: Option<Arc<dyn Fn() + Send + Sync>>,
    #[cfg(test)]
    pub(super) folder_staged: Option<Arc<dyn Fn() + Send + Sync>>,
}

enum ProjectConfig {
    Static(Vec<PathBuf>, bool),
    Registry {
        file: PathBuf,
        primary: PathBuf,
        home: Option<PathBuf>,
    },
}

#[derive(Clone)]
struct Store {
    root: PathBuf,
    identity: (u64, u64),
    owner_identity: (u64, u64),
}

#[derive(Clone)]
struct ForkSource {
    root: PathBuf,
    identity: (u64, u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SavedStore {
    Managed(usize),
    ForkSource,
}

pub(super) enum ResumeOutcome {
    Stopped,
    Sleeping,
    Launched { stop_error: Option<&'static str> },
}

pub(super) enum StartOutcome {
    Started(String),
    Refused(&'static str),
    Unknown,
}

struct Project {
    // Keep the approved directory alive so a replacement cannot recycle its identity.
    _root: cap_std::fs::Dir,
    identity: (u64, u64),
    buckets: [Mutex<Option<PathBuf>>; 2],
}

impl Project {
    fn open(path: &Path) -> Option<Self> {
        use cap_fs_ext::MetadataExt;
        let dir = omp_core::files::open_root(path)?;
        let stat = dir.dir_metadata().ok()?;
        Some(Self {
            _root: dir,
            identity: (stat.dev(), stat.ino()),
            buckets: Default::default(),
        })
    }
}

#[cfg(unix)]
fn identity(stat: &fs::Metadata) -> (u64, u64) {
    (stat.dev(), stat.ino())
}

#[cfg(unix)]
type Owner = u32;
#[cfg(windows)]
#[derive(Clone, Copy)]
struct Owner;

fn owner(path: &Path) -> io::Result<Owner> {
    #[cfg(unix)]
    return fs::metadata(path).map(|meta| meta.uid());
    #[cfg(windows)]
    return windows_host::private_directory(path).map(|()| Owner);
}

fn directory_id(path: &Path) -> io::Result<(u64, u64)> {
    #[cfg(windows)]
    return windows_host::inspect(path, true, false).map(|stat| stat.id);
    #[cfg(unix)]
    {
        let stat = fs::symlink_metadata(path)?;
        if !stat.is_dir() { return Err(io::ErrorKind::NotADirectory.into()); }
        Ok(identity(&stat))
    }
}

impl Store {
    fn open(root: PathBuf) -> io::Result<Self> {
        let marker = root.join(OWNER_DIR);
        #[cfg(windows)]
        {
            windows_host::private_directory(&root)?;
            windows_host::private_directory(&marker)?;
        }
        if root.to_str().is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "The session store has not opted in to durable ownership",
            ));
        }
        Ok(Self {
            identity: directory_id(&root)?,
            owner_identity: directory_id(&marker)?,
            root,
        })
    }
}

fn absolute_env(key: &str) -> io::Result<PathBuf> {
    let path = env::var_os(key).map(PathBuf::from).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("Set {key} for managed sessions"),
        )
    })?;
    if !path.is_absolute() || path.to_str().is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{key} must be an absolute UTF-8 path"),
        ));
    }
    Ok(path)
}

fn canonical_env(key: &str) -> io::Result<PathBuf> {
    canonicalize(absolute_env(key)?)
}

pub(super) fn additional_sessions(primary: &Path) -> io::Result<Option<PathBuf>> {
    if env::var_os(SESSIONS).is_none() {
        return Ok(None);
    }
    let root = canonical_env(SESSIONS)?;
    if canonicalize(primary).is_ok_and(|primary| primary == root) {
        return Ok(None);
    }
    let profile = canonical_env(PROFILE)?;
    if root != profile.join("companion").join("sessions") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "{SESSIONS} must be the hub root or the profile's companion/sessions directory"
            ),
        ));
    }
    Ok(Some(Store::open(root)?.root))
}

fn still_available(path: &Path, expected: (u64, u64)) -> bool {
    directory_id(path).is_ok_and(|id| id == expected)
        && canonicalize(path).is_ok_and(|canonical| canonical == path)
}

async fn start_exchange(
    child: &mut Child,
    input: &[u8],
    budget: Duration,
) -> Option<(ExitStatus, bool, Vec<u8>)> {
    let mut stdin = child.stdin.take().expect("piped start stdin");
    let stdout = child.stdout.take().expect("piped start stdout");
    let exchange = async {
        let write = async move {
            // Closing stdin signals EOF. An older CLI may reject start
            // without reading the prompt, but still return a valid refusal.
            Ok::<_, io::Error>(stdin.write_all(input).await.is_ok())
        };
        let read = async move {
            let mut receipt = Vec::new();
            stdout
                .take((START_RECEIPT_BYTES + 1) as u64)
                .read_to_end(&mut receipt)
                .await?;
            if receipt.len() > START_RECEIPT_BYTES {
                return Err(io::Error::other("Start receipt exceeds its size limit"));
            }
            Ok(receipt)
        };
        let (written, receipt) = tokio::try_join!(write, read)?;
        let status = child.wait().await?;
        Ok::<_, io::Error>((status, written, receipt))
    };
    if let Ok(Ok(outcome)) = timeout(budget, exchange).await {
        return Some(outcome);
    }

    // Terminate and reap only the helper, not a detached session it may
    // have already started. Losing a receipt cannot rule out admission.
    let _ = timeout(START_REAP_TIMEOUT, child.kill()).await;
    None
}

impl Manager {
    pub(super) fn from_env(root: &Path, additional: Option<&Path>) -> io::Result<Option<Self>> {
        let cwd = env::var_os(CWD).map(PathBuf::from);
        let projects = env::var_os(PROJECTS);
        let file = env::var_os(PROJECTS_FILE);
        let home = env::home_dir();
        let config = if let Some(file) = file {
            if cwd.is_some() || projects.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("{PROJECTS_FILE} cannot be used with {PROJECTS} or {CWD}"),
                ));
            }
            ProjectConfig::Registry {
                file: file.into(),
                primary: root.to_owned(),
                home: home.clone(),
            }
        } else {
            if cwd.is_none() && projects.is_none() {
                return if [OMP, PROFILE].iter().any(|key| env::var_os(key).is_some()) {
                    Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("Set {PROJECTS_FILE}, {PROJECTS}, or {CWD} for managed sessions"),
                    ))
                } else {
                    Ok(None)
                };
            }
            let legacy = projects.is_none() && cwd.is_some();
            let mut paths: Vec<PathBuf> = match projects {
                Some(value) => serde_json::from_slice(value.as_encoded_bytes()).map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("{PROJECTS} must be a JSON array of absolute paths"),
                    )
                })?,
                None => Vec::new(),
            };
            paths.extend(cwd);
            ProjectConfig::Static(paths, legacy)
        };
        let launcher = absolute_env(OMP)?;
        let profile = canonical_env(PROFILE)?;
        let primary = canonicalize(root).ok();
        let mut manager =
            Self::configure(primary.as_deref(), additional, launcher, profile, config)?;
        if let (Some(manager), Some(home)) = (&mut manager, home)
            && let Ok(user) = owner(&manager.profile)
        {
            manager.native_usage = usage::NativeHost::open(manager, &home, user);
            manager.tuning = tuning::Workspaces::open(&home, user)
                .ok()
                .map(Arc::new);
        }
        Ok(manager)
    }

    fn configure(
        primary: Option<&Path>,
        additional: Option<&Path>,
        launcher: PathBuf,
        profile: PathBuf,
        config: ProjectConfig,
    ) -> io::Result<Option<Self>> {
        let omp = canonicalize(&launcher)?;
        #[cfg(windows)]
        windows_host::private_directory(&profile)?;
        let profile_stat = fs::metadata(&profile)?;
        if !omp.is_file()
            || !profile_stat.is_dir()
            || omp.to_str().is_none()
            || profile.to_str().is_none()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Invalid managed launch configuration",
            ));
        }
        // The normal store is preferred for new sessions once it opts in.
        // An unmarked store remains in the catalog but cannot grant writes.
        let stores: Vec<_> = primary
            .into_iter()
            .chain(additional.filter(|root| Some(*root) != primary))
            .filter_map(|root| Store::open(root.to_owned()).ok())
            .collect();
        if stores.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "No session store has opted in to durable ownership",
            ));
        }
        // The unmarked primary may only be read for a guarded fork into
        // the isolated store. Never add an ownership marker to it here.
        let fork_source = primary
            .filter(|root| {
                additional.is_some_and(|extra| stores[0].root == extra && *root != extra)
            })
            .filter(|root| {
                fs::symlink_metadata(root.join(OWNER_DIR))
                    .is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
            })
            .and_then(|root| {
                root.to_str()?;
                Some(ForkSource {
                    root: root.to_owned(),
                    identity: directory_id(root).ok()?,
                })
            });
        let (projects, registry, legacy) = match config {
            ProjectConfig::Static(paths, legacy) => {
                let configured = !paths.is_empty();
                let mut projects = BTreeMap::new();
                let mut skipped = 0;
                for path in paths {
                    let configured_project = || {
                        if !path.is_absolute() {
                            return None;
                        }
                        let cwd = canonicalize(path).ok()?;
                        let project = Project::open(&cwd)?;
                        let cwd = cwd.into_os_string().into_string().ok()?;
                        Some((cwd, project))
                    };
                    let Some((cwd, project)) = configured_project() else {
                        skipped += 1;
                        continue;
                    };
                    projects
                        .entry(cwd.into())
                        .or_insert_with(|| Some(Arc::new(project)));
                }
                if skipped != 0 {
                    eprintln!("Skipped {skipped} invalid or unavailable managed project paths.");
                }
                if configured && projects.is_empty() {
                    return Ok(None);
                }
                (projects, None, legacy)
            }
            ProjectConfig::Registry {
                file,
                primary,
                home,
            } => {
                let (registry, projects) =
                    workspaces::Registry::open(&file, &profile, &primary, additional, home)?;
                (projects, Some(Arc::new(registry)), false)
            }
        };
         let folders = folders::load(&profile, &projects);
         let mut manager = Self {
             omp,
             launcher,
             folders,
             profile_identity: directory_id(&profile)?,
             profile,
             stores,
             fork_source,
             projects,
             registry,
             initial_idle: None,
             tuning: None,
             native_usage: None,
             legacy,
             #[cfg(test)]
             settings_check: None,
             #[cfg(test)]
             folder_staged: None,
         };
         match manager.load_idle() {
             Ok(settings) => manager.initial_idle = Some(Arc::new(settings)),
             Err(error) => eprintln!("Idle suspension disabled: {error}"),
         }
         Ok(Some(manager))
    }

    #[cfg(test)]
    pub(super) fn for_test(
        root: &Path,
        omp: PathBuf,
        profile: PathBuf,
        project: impl Into<Option<PathBuf>>,
    ) -> io::Result<Self> {
        Self::for_test_stores(root, None, omp, profile, project)
    }

    #[cfg(test)]
    pub(super) fn for_test_stores(
        root: &Path,
        additional: Option<&Path>,
        omp: PathBuf,
        profile: PathBuf,
        project: impl Into<Option<PathBuf>>,
    ) -> io::Result<Self> {
        Self::configure(
            Some(root),
            additional,
            omp,
            profile,
            ProjectConfig::Static(project.into().into_iter().collect(), false),
        )?
        .ok_or_else(|| io::Error::other("Missing management"))
    }

    #[cfg(test)]
    pub(super) fn for_test_registry(
        root: &Path,
        omp: PathBuf,
        profile: PathBuf,
    ) -> io::Result<Self> {
        Self::configure(
            Some(root),
            None,
            omp,
            profile.clone(),
            ProjectConfig::Registry {
                file: profile.join("companion").join("workspaces.json"),
                primary: root.to_owned(),
                home: None,
            },
        )?
        .ok_or_else(|| io::Error::other("Missing managed workspace registry"))
    }

    fn tuning_workspace(&self, path: &str) -> Option<&tuning::Workspaces> {
        self.tuning
            .as_deref()
            .filter(|tuning| tuning.contains(path))
    }

    fn ordinary_project(&self, path: &str) -> Option<&Arc<Project>> {
        if self.tuning_workspace(path).is_some() {
            return None;
        }
        if let Some(project) = self.projects.get(path) {
            return project.as_ref();
        }
        self.folders.get(path).map(|folder| &folder.project)
    }

    fn project(&self, path: &str) -> Option<Arc<Project>> {
        match self.tuning_workspace(path) {
            Some(tuning) => tuning.project(path),
            None => self.ordinary_project(path).cloned(),
        }
    }

    // Bind intent to the approved directories, not just to matching path names
    // in a replacement profile. The journal revision is checked again at launch.
    pub(super) fn recovery_scope(&self, cwd: &str, id: &str) -> Option<String> {
        if !valid_id(id) || cwd.is_empty() {
            return None;
        }
        let project = self.project(cwd)?;
        let stores = self.stores.iter().map(|s| (s.identity, s.owner_identity));
        serde_json::to_string(&(self.profile_identity, project.identity, stores.collect::<Vec<_>>())).ok()
    }

    pub(super) fn task_identity(&self, path: &str) -> Option<(u64, u64)> {
        let project = self.ordinary_project(path)?;
        still_available(Path::new(path), project.identity).then_some(project.identity)
    }

    pub(super) fn same_workspace(&self, other: &Self, project: &str) -> bool {
        self.ordinary_project(project)
            .zip(other.ordinary_project(project))
            .is_some_and(|(current, other)| Arc::ptr_eq(current, other))
    }

    pub(super) fn workspace_revision(&self) -> Option<&str> {
        self.registry.as_deref().map(workspaces::Registry::revision)
    }

    pub(super) fn change_workspace(
        &self,
        path: &str,
        allow: bool,
        authorize: impl FnOnce() -> bool,
    ) -> Result<Self, &'static str> {
        let registry = self
            .registry
            .as_ref()
            .ok_or("This host has a read-only workspace list.")?;
        let (registry, projects) = registry.change(&self.projects, path, allow, authorize)?;
        let mut updated = self.clone();
        updated.folders.retain(|cwd, folder| {
            !projects.contains_key(cwd.as_str())
                && projects.get(folder.root.as_str()).is_some_and(Option::is_some)
        });
        updated.projects = projects;
        updated.registry = Some(Arc::new(registry));
        Ok(updated)
    }

    // Compare the opened capability itself, not a prior stat of the pathname.
    pub(super) fn workspace(&self, project: &str) -> Option<cap_std::fs::Dir> {
        use cap_fs_ext::MetadataExt;
        let expected = self.ordinary_project(project)?.identity;
        let dir = omp_core::files::open_root(Path::new(project))?;
        let meta = dir.dir_metadata().ok()?;
        ((meta.dev(), meta.ino()) == expected).then_some(dir)
    }

    /// Never suspend an old worker for a replacement that cannot acknowledge
    /// adoption. This probe has no workspace, credentials or launch request.
    pub(super) async fn supports_rollout(&self) -> bool {
        let Ok(mut child) = self.cli_command()
            .args(["--companion-lifecycle", "rollout-capability"])
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
        else { return false };
        matches!(start_exchange(&mut child, &[], START_TIMEOUT).await,
            Some((status, _, bytes)) if status.success() && bytes.trim_ascii() == b"arbalest-rollout-v1")
    }

    pub(super) fn executable(&self) -> &str {
        self.omp.to_str().expect("configured executable is UTF-8")
    }

    pub(super) fn projects(&self) -> Vec<String> {
        self.projects.keys().map(ToString::to_string).collect()
    }

    pub(super) fn approved_project<'a>(&'a self, project: &'a str) -> Option<&'a str> {
        if project.is_empty() && self.legacy {
            let (cwd, _) = self.projects.first_key_value()?;
            return self.ordinary_project(cwd).map(|_| cwd.as_ref());
        }
        if let Some(tuning) = self.tuning_workspace(project) {
            return tuning.project(project).map(|_| project);
        }
        self.ordinary_project(project).map(|_| project)
    }

    pub(super) async fn settings(
        self: Arc<Self>,
        project: Option<String>,
        input: Vec<u8>,
        edit: bool,
        authorized: impl Fn() -> bool,
        slot: OwnedSemaphorePermit,
    ) -> Result<SettingsSnapshot, SettingsError> {
        let (command, available) = self.profile_helper("settings", project)?;
        settings::run(command, input, edit, authorized, available, slot).await
    }

    pub(super) async fn providers(
        self: Arc<Self>,
        initial: providers::Initial,
        slots: providers::Slots,
        authorized: impl Fn() -> bool,
        cancelled: impl Future<Output = ()>,
        challenge: impl FnMut(Event) -> Result<providers::Answer, SettingsError>,
    ) -> Result<Event, SettingsError> {
        let (command, available) = self.profile_helper("providers", None)?;
        providers::run(
            command, initial, available, slots, authorized, cancelled, challenge,
        )
        .await
    }

    fn cli_command(&self) -> AsyncCommand {
        let mut command = AsyncCommand::new(&self.omp);
        #[cfg(windows)]
        command.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        command
    }

    fn profile_helper(
        self: Arc<Self>,
        operation: &str,
        project: Option<String>,
    ) -> Result<(AsyncCommand, settings::Availability), SettingsError> {
        let (cwd, cwd_identity) = match project.as_deref() {
            Some(cwd) => {
                let approved = self
                    .ordinary_project(cwd)
                    .ok_or(SettingsError::Unavailable)?;
                (Path::new(cwd), approved.identity)
            }
            None => (self.profile.as_path(), self.profile_identity),
        };
        let (profile_dev, profile_ino) = self.profile_identity;
        let (cwd_dev, cwd_ino) = cwd_identity;
        let mut command = self.cli_command();
        command
            .args(["--companion-lifecycle", operation])
            .current_dir(cwd)
            .env(OMP, &self.omp)
            .env(LAUNCHER, &self.launcher)
            .env(PROFILE, &self.profile)
            .env("PI_CODING_AGENT_DIR", &self.profile)
            .env(CWD, cwd)
            .env(
                CONTEXT,
                format!("{profile_dev}:{profile_ino}:{cwd_dev}:{cwd_ino}"),
            )
            .env_remove(PROJECTS)
            .env_remove(PROJECTS_FILE)
            .env_remove(SESSIONS)
            .env_remove(FORK_SOURCE)
            .env_remove(FORK_CONTEXT)
            .env_remove("ARBOREAL_ROUTER_RELOAD_TOKEN")
            .env_remove("OMP_HUB_TOKEN")
            .env_remove("OMP_BRIDGE_TOKEN");
        let available = Arc::new(move || {
            #[cfg(test)]
            if let Some(check) = &self.settings_check {
                check();
            }
            still_available(&self.profile, self.profile_identity)
                && project
                    .as_deref()
                    .is_none_or(|cwd| still_available(Path::new(cwd), cwd_identity))
        });
        Ok((command, available))
    }

    fn store_for(&self, path: &Path) -> Option<usize> {
        let root = path.parent()?.parent()?;
        self.stores.iter().position(|store| store.root == root)
    }

    pub(super) fn saved_store(&self, cwd: &str, path: &Path) -> Option<SavedStore> {
        self.project(cwd)?;
        self.store_for_path(path)
    }

    fn store_for_path(&self, path: &Path) -> Option<SavedStore> {
        if let Some(index) = self.store_for(path) {
            return Some(SavedStore::Managed(index));
        }
        let root = path.parent()?.parent()?;
        self.fork_source
            .as_ref()
            .filter(|source| source.root == root)
            .map(|_| SavedStore::ForkSource)
    }

    fn command(
        &self,
        store: &Store,
        cwd: &str,
        project: &Project,
        fork_source: Option<&ForkSource>,
        args: &[&str],
    ) -> Command {
        let (profile_dev, profile_ino) = self.profile_identity;
        let (dev, ino) = project.identity;
        let (root_dev, root_ino) = store.identity;
        let (owner_dev, owner_ino) = store.owner_identity;
        let context = format!(
            "{profile_dev}:{profile_ino}:{dev}:{ino}:{root_dev}:{root_ino}:{owner_dev}:{owner_ino}"
        );
        let mut command = Command::new(&self.omp);
        #[cfg(windows)]
        command.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        command
            .arg("--companion-lifecycle")
            .args(args)
            // Arbalest handles first-run setup before starting a managed terminal.
            .env("OMP_SKIP_SETUP", "1")
            .env(OMP, &self.omp)
            .env(LAUNCHER, &self.launcher)
            .env(PROFILE, &self.profile)
            .env(CWD, cwd)
            .env(SESSIONS, &store.root)
            .env(CONTEXT, context)
            .env_remove(PROJECTS)
            .env_remove(PROJECTS_FILE)
            .env_remove("ARBOREAL_ROUTER_RELOAD_TOKEN")
            .env_remove("OMP_HUB_TOKEN")
            .stdin(Stdio::null());
        if let Some(source) = fork_source {
            let (dev, ino) = source.identity;
            command
                .env(FORK_SOURCE, &source.root)
                .env(FORK_CONTEXT, format!("{dev}:{ino}"));
        } else {
            command.env_remove(FORK_SOURCE).env_remove(FORK_CONTEXT);
        }
        command
    }

    fn run(
        &self,
        store: &Store,
        cwd: &str,
        project: &Project,
        fork_source: Option<&ForkSource>,
        args: &[&str],
    ) -> Result<String, String> {
        let output = self
            .command(store, cwd, project, fork_source, args)
            .output()
            .map_err(|_| "Could not start the configured Arbalest CLI executable".to_owned())?;
        let response: Value = serde_json::from_slice(&output.stdout)
            .map_err(|_| "The configured Arbalest CLI did not return a lifecycle result".to_owned())?;
        if output.status.success() {
            response
                .get("result")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .ok_or_else(|| "The configured Arbalest CLI returned an invalid lifecycle result".to_owned())
        } else {
            Err(response
                .get("error")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty() && s.len() <= 1024)
                .unwrap_or("Arbalest CLI could not complete the session operation")
                .to_owned())
        }
    }

    pub(super) async fn start(
        &self,
        cwd: &str,
        source: &str,
        prompt: &str,
        settings: Option<&LaunchSettings>,
    ) -> StartOutcome {
        #[derive(serde::Serialize)]
        struct Input<'a> {
            prompt: &'a str,
            #[serde(skip_serializing_if = "Option::is_none")]
            model: Option<&'a str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            effort: Option<&'a str>,
        }

        let Some(project) = self.ordinary_project(cwd) else {
            return StartOutcome::Refused("The host has not approved this project.");
        };
        if !still_available(Path::new(cwd), project.identity) {
            return StartOutcome::Refused("The approved project is unavailable or has changed.");
        }
        let model = settings.and_then(|settings| settings.model.as_deref());
        let effort = settings.and_then(|settings| settings.effort.as_deref());
        let input =
            serde_json::to_vec(&Input { prompt, model, effort }).expect("a start request serializes to JSON");
        let command = self.command(&self.stores[0], cwd, project, None, &["start", "", ""]);
        Self::start_managed(
            command,
            &input,
            Some(source),
            "Update the configured Arbalest CLI to start proposed sessions.",
            if model.is_some() {
                "Arbalest CLI could not start with the approved model settings. Check the host configuration and CLI version."
            } else {
                "Arbalest CLI could not start the proposed session. Check the host configuration."
            },
        )
        .await
    }

    async fn start_managed(
        command: Command,
        input: &[u8],
        excluded_id: Option<&str>,
        update_message: &'static str,
        failure_message: &'static str,
    ) -> StartOutcome {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Receipt {
            result: Option<String>,
            error: Option<String>,
            #[serde(default)]
            unknown: bool,
        }

        let Ok(mut child) = AsyncCommand::from(command)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
        else {
            return StartOutcome::Refused("Could not start the configured Arbalest CLI executable.");
        };

        let Some((status, written, response)) =
            start_exchange(&mut child, input, START_TIMEOUT).await
        else {
            return StartOutcome::Unknown;
        };
        let Ok(receipt) = serde_json::from_slice::<Receipt>(&response) else {
            return StartOutcome::Unknown;
        };
        if receipt.unknown {
            return StartOutcome::Unknown;
        }
        match (status.code(), receipt.result, receipt.error) {
            (Some(0), Some(id), None)
                if written && excluded_id != Some(id.as_str()) && valid_id(&id) =>
            {
                StartOutcome::Started(id)
            }
            (Some(1), None, Some(error)) if !error.is_empty() => {
                if error == "Invalid managed session request" {
                    StartOutcome::Refused(update_message)
                } else {
                    StartOutcome::Refused(failure_message)
                }
            }
            _ => StartOutcome::Unknown,
        }
    }

    pub(super) fn execute(
        &self,
        cwd: &str,
        store: Option<SavedStore>,
        op: &str,
        id: &str,
        revision: &str,
    ) -> Result<String, String> {
        if op == "new" {
            if !id.is_empty() || !revision.is_empty() {
                return Err("A new session cannot name an existing session".to_owned());
            }
        } else if !matches!(op, "resume" | "recover" | "fork" | "clone" | "archive" | "delete")
            || !valid_id(id)
            || !(valid_revision(revision) || (op == "clone" && Snapshot::parse(revision).is_some()))
        {
            return Err("Invalid managed session request".to_owned());
        }
        let launch_op = if self.tuning_workspace(cwd).is_some() {
            match op {
                "new" => return Err("Use the inference controls to start a tuning session.".into()),
                "resume" => "resume-tuning",
                "recover" => "recover-tuning",
                "fork" => "fork-tuning",
                "clone" => "clone-tuning",
                _ => op,
            }
        } else {
            op
        };
        let Some(project) = self.project(cwd) else {
            return Err("The host has not approved this project.".into());
        };
        if let Some(folder) = self.folders.get(cwd)
            && self.workspace(&folder.root).is_none()
        {
            return Err("The parent workspace is no longer available.".into());
        }
        if !still_available(Path::new(cwd), project.identity) {
            return Err("The approved project is unavailable or has changed.".into());
        }
        let (index, source) = match store {
            None if op == "new" => (0, None),
            Some(SavedStore::Managed(index)) if op != "new" => (index, None),
            Some(SavedStore::ForkSource) if matches!(op, "fork" | "clone") => {
                let source = self
                    .fork_source
                    .as_ref()
                    .filter(|source| still_available(&source.root, source.identity))
                    .ok_or("The original session store is unavailable or has changed.")?;
                (0, Some(source))
            }
            _ => return Err("This saved session can only be continued as a copy.".into()),
        };
        let result = self.run(
            &self.stores[index],
            cwd,
            &project,
            source,
            &[launch_op, id, revision],
        )?;
        match op {
            "archive" | "delete" if result.is_empty() => Ok(result),
            "resume" | "recover" if result == id => Ok(result),
            "new" | "fork" | "clone" if result != id && valid_id(&result) => Ok(result),
            _ => Err(
                "Arbalest CLI returned an unexpected session identity. Refresh before trying again.".to_owned(),
            ),
        }
    }

    fn marker_name(prefix: &str, cwd: &str, id: &str) -> io::Result<String> {
        if !valid_id(id) {
            return Err(io::Error::other("Invalid session marker identity"));
        }
        let mut key = ring::digest::Context::new(&ring::digest::SHA256);
        key.update(cwd.as_bytes());
        key.update(&[0]);
        key.update(id.as_bytes());
        let name = key.finish();
        use std::fmt::Write;
         let mut file = String::with_capacity(prefix.len() + name.as_ref().len() * 2);
         file.push_str(prefix);
        for byte in name.as_ref() {
            write!(file, "{byte:02x}").unwrap();
        }
        Ok(file)
    }

    // A bridge can acknowledge Stop before a journal is visible to the hub.
    // The profile, unlike the preferred store, does not change when the
    // normal sessions directory opts into management.
    fn stop_directory(&self, create: bool) -> io::Result<PathBuf> {
        if !still_available(&self.profile, self.profile_identity) {
            return Err(io::Error::other("Invalid Stop marker location"));
        }
        let dir = self.profile.join(STOP_DIR);
        if create {
            match fs::create_dir(&dir) {
                Ok(()) => return Ok(dir),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
        }
        match fs::symlink_metadata(&dir) {
            Ok(stat) if stat.is_dir() => Ok(dir),
            Ok(_) => Err(io::Error::other("Invalid Stop marker location")),
            Err(error) if !create && error.kind() == io::ErrorKind::NotFound => Ok(dir),
            Err(error) => Err(error),
        }
    }

    fn stop_markers<'a>(&'a self, name: &'a str) -> io::Result<impl Iterator<Item = PathBuf> + 'a> {
        let current = self.stop_directory(false)?.join(name);
        // Older hubs wrote to their then-preferred store. Either currently
        // managed store may hold that preference after a configuration change.
        let legacy = self.stores.iter().filter_map(move |store| {
            let owners = store.root.join(OWNER_DIR);
            (still_available(&store.root, store.identity)
                && still_available(&owners, store.owner_identity))
            .then(|| owners.join(name))
        });
        Ok(std::iter::once(current).chain(legacy))
    }

    fn has_stop_marker(path: &Path) -> io::Result<bool> {
        match fs::symlink_metadata(path) {
            Ok(stat) if stat.is_file() => Ok(true),
            Ok(_) => Err(io::Error::other("Invalid Stop marker")),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error),
        }
    }

    // Reserve Stop before contacting the owner. A lost acknowledgement must
    // not turn an intentional exit into an automatic restart. A refusal can
    // roll back only the marker created for this request.
    pub(super) fn record_stop(&self, cwd: &str, id: &str) -> io::Result<Option<PathBuf>> {
        let name = Self::marker_name("stop-", cwd, id)?;
        let marker = self.stop_directory(true)?.join(name);
        match fs::File::create_new(&marker) {
            Ok(file) => {
                file.sync_all()?;
                Ok(Some(marker))
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                if Self::has_stop_marker(&marker)? {
                    Ok(None)
                } else {
                    Err(error)
                }
            }
            Err(error) => Err(error),
        }
    }

    pub(super) fn resume(
        &self,
        cwd: &str,
        store: SavedStore,
        id: &str,
        revision: &str,
        automatic: bool,
    ) -> Result<ResumeOutcome, String> {
        let name = Self::marker_name("stop-", cwd, id).map_err(|_| STOP_STATE_ERROR)?;
        let mut stopped = Vec::new();
        for marker in self.stop_markers(&name).map_err(|_| STOP_STATE_ERROR)? {
            if Self::has_stop_marker(&marker).map_err(|_| STOP_STATE_ERROR)? {
                if automatic {
                    return Ok(ResumeOutcome::Stopped);
                }
                stopped.push(marker);
            }
        }
        for sleep in [self.pending_sleep_marker(cwd, id), self.sleep_marker(cwd, id)] {
            let sleep = sleep.map_err(|_| STOP_STATE_ERROR)?;
            if Self::has_stop_marker(&sleep).map_err(|_| STOP_STATE_ERROR)? {
                if automatic {
                    return Ok(ResumeOutcome::Sleeping);
                }
                stopped.push(sleep);
            }
        }
        // Older CLIs can dispatch an overdue schedule twice. They must refuse
        // unattended recovery, not silently ignore a new option or variable.
        let op = if automatic { "recover" } else { "resume" };
        self.execute(cwd, Some(store), op, id, revision)?;
        // Only an explicit, successful launch clears Stop or sleep. An
        // independently opened terminal does not clear either preference.
        let mut stop_error = None;
        for marker in stopped {
            match fs::remove_file(marker) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(_) => stop_error = Some(STOP_STATE_ERROR),
            }
        }
        Ok(ResumeOutcome::Launched { stop_error })
    }

    pub(super) fn revision(
        &self,
        cwd: &str,
        id: &str,
        path: &Path,
    ) -> Option<(SavedStore, String)> {
        self.checked_revision(cwd, id, path, None)
    }

    pub(super) fn checked_revision(
        &self,
        cwd: &str,
        id: &str,
        path: &Path,
        snapshot: Option<Snapshot>,
    ) -> Option<(SavedStore, String)> {
        let project = self.project(cwd)?;
        let selected = self.store_for_path(path)?;
        let index = match selected {
            SavedStore::Managed(index) => index,
            SavedStore::ForkSource => {
                let source = self.fork_source.as_ref()?;
                if !still_available(&source.root, source.identity) {
                    return None;
                }
                0
            }
        };
        let store = &self.stores[index];
        if !still_available(Path::new(cwd), project.identity)
            || !still_available(&store.root, store.identity)
            || !still_available(&store.root.join(OWNER_DIR), store.owner_identity)
        {
            return None;
        }

        // Ask the configured OMP for its exact storage bucket on demand.
        // Cache successful checks.
        let mut bucket = project.buckets[index].lock().ok()?;
        if bucket.is_none() {
            let checked = PathBuf::from(self.run(store, cwd, &project, None, &["check"]).ok()?);
            if checked.parent() != Some(store.root.as_path()) {
                return None;
            }
            *bucket = Some(checked);
        }
        // The CLI derives the same project bucket name in both stores.
        // The source root was already checked by store_for_path.
        let in_bucket = match selected {
            SavedStore::Managed(_) => path.parent() == bucket.as_deref(),
            SavedStore::ForkSource => {
                path.parent().and_then(Path::file_name)
                    == bucket.as_deref().and_then(Path::file_name)
            }
        };
        drop(bucket);
        let revision = || -> io::Result<Option<String>> {
            if !in_bucket || canonicalize(path)? != path {
                return Ok(None);
            }
            let linked = journal_at(path)?;
            let file = fs::File::open(path)?;
            let stat = journal_handle(&file)?;
            if linked.id != stat.id {
                return Ok(None);
            }
            let mut reader = io::BufReader::new((&file).take(HEADER_LIMIT));
            let mut line = Vec::new();
            reader.read_until(b'\n', &mut line)?;
            let mut header: Value = serde_json::from_slice(&line)?;
            if header.get("type").and_then(Value::as_str) == Some("title") {
                line.clear();
                reader.read_until(b'\n', &mut line)?;
                header = serde_json::from_slice(&line)?;
            }
            if header.get("type").and_then(Value::as_str) != Some("session")
                || !valid_id(id)
                || header.get("id").and_then(Value::as_str) != Some(id)
                || header.get("cwd").and_then(Value::as_str) != Some(cwd)
                || header
                    .get("additionalDirectories")
                    .is_some_and(|dirs| !dirs.as_array().is_some_and(Vec::is_empty))
            {
                return Ok(None);
            }
            let current = journal_at(path)?;
            let matches = match snapshot {
                Some(pin) => pin.covers(&stat) && pin.covers(&current),
                None => stat == current,
            };
            Ok(matches.then_some(stat.revision))
        };
        revision().ok().flatten().map(|value| (selected, value))
    }
}

// Only a checkpoint reply from the owning bridge can select a prefix.
// The CLI verifies its digest before opening the copy.
#[derive(Clone, Copy)]
pub(super) struct Snapshot {
    file: (u64, u64),
    bytes: u64,
}

impl Snapshot {
    pub(super) fn parse(stamp: &str) -> Option<Self> {
        if stamp.len() > 136 {
            return None;
        }
        let mut fields = stamp.strip_prefix("snapshot:")?.split(':');
        let number = |value: &str| {
            value
                .bytes()
                .all(|c| c.is_ascii_digit())
                .then(|| value.parse::<u64>().ok())
                .flatten()
        };
        let file = (number(fields.next()?)?, number(fields.next()?)?);
        let bytes = number(fields.next()?)?;
        let hash = fields.next()?;
        (bytes > 0
            && fields.next().is_none()
            && hash.len() == 64
            && hash
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f')))
        .then_some(Self { file, bytes })
    }

    fn covers(self, stat: &Journal) -> bool {
        stat.id == self.file && stat.len >= self.bytes
    }
}

#[derive(PartialEq, Eq)]
struct Journal {
    id: (u64, u64),
    len: u64,
    revision: String,
}

#[cfg(unix)]
fn journal(stat: fs::Metadata) -> io::Result<Journal> {
    if !stat.is_file() || stat.nlink() != 1 { return Err(io::ErrorKind::PermissionDenied.into()); }
    Ok(Journal { id: identity(&stat), len: stat.len(), revision: revision_of(&stat) })
}

fn journal_at(path: &Path) -> io::Result<Journal> {
    #[cfg(unix)]
    return journal(fs::symlink_metadata(path)?);
    #[cfg(windows)]
    return Ok(journal(windows_host::inspect(path, false, false)?));
}

fn journal_handle(file: &fs::File) -> io::Result<Journal> {
    #[cfg(unix)]
    return journal(file.metadata()?);
    #[cfg(windows)]
    {
        let stat = windows_host::info(file)?;
        if stat.links != 1 || !file.metadata()?.is_file() { return Err(io::ErrorKind::PermissionDenied.into()); }
        Ok(journal(stat))
    }
}

#[cfg(windows)]
fn journal(stat: windows_host::Info) -> Journal {
    Journal { id: stat.id, len: stat.len, revision: stat.revision() }
}

// Mirror the exact stat fields in OMP. Never hash or copy a potentially large transcript.
#[cfg(unix)]
fn revision_of(stat: &fs::Metadata) -> String {
    const NS: i128 = 1_000_000_000;
    let modified = i128::from(stat.mtime()) * NS + i128::from(stat.mtime_nsec());
    let changed = i128::from(stat.ctime()) * NS + i128::from(stat.ctime_nsec());
    format!(
        "{}:{}:{}:{modified}:{changed}",
        stat.dev(),
        stat.ino(),
        stat.len()
    )
}

pub(super) fn valid_revision(revision: &str) -> bool {
    if revision.len() > 160 {
        return false;
    }
    let mut fields = revision.split(':');
    for index in 0..5 {
        let Some(mut field) = fields.next() else {
            return false;
        };
        if index >= 3 {
            field = field.strip_prefix('-').unwrap_or(field);
        }
        if field.is_empty() || !field.bytes().all(|c| c.is_ascii_digit()) {
            return false;
        }
    }
    fields.next().is_none()
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> io::Result<Self> {
            let dir = env::temp_dir().join(format!("omp-lifecycle-{}", uuid::Uuid::new_v4()));
            fs::create_dir(&dir)?;
            let fixture = Self(fs::canonicalize(dir)?);
            fs::create_dir_all(fixture.0.join("sessions").join(OWNER_DIR))?;
            Ok(fixture)
        }

        fn dir(&self, name: &str) -> io::Result<PathBuf> {
            let path = self.0.join(name);
            fs::create_dir_all(&path)?;
            Ok(path)
        }

        fn manager(&self, projects: Vec<PathBuf>, legacy: bool) -> io::Result<Manager> {
            Manager::configure(
                Some(&self.0.join("sessions")),
                None,
                env::current_exe()?,
                self.0.clone(),
                ProjectConfig::Static(projects, legacy),
            )?
            .ok_or_else(|| io::Error::other("No approved projects"))
        }

        fn save(&self, manager: &Manager, bucket: &str, cwd: &Path) -> io::Result<PathBuf> {
            let bucket = self.dir(bucket)?;
            let cwd = cwd.to_str().unwrap();
            let session = bucket.join("target.jsonl");
            let index = manager.store_for(&session).unwrap();
            *manager.project(cwd).unwrap().buckets[index].lock().unwrap() = Some(bucket);
            let header = json!({"type": "session", "id": "target", "cwd": cwd, "title": "Saved"});
            fs::write(&session, format!("{header}\n"))?;
            Ok(session)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn proposed_start_times_out_and_reaps_a_stalled_helper() -> io::Result<()> {
        // This helper never reads a prompt or writes a receipt. Use a short
        // exchange budget rather than waiting for the helper's natural exit.
        let mut child = AsyncCommand::new("sleep")
            .arg("60")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        let input = vec![b'x'; 65_536 * 6];
        let outcome = start_exchange(&mut child, &input, Duration::from_millis(100)).await;
        assert!(outcome.is_none());
        assert!(child.id().is_none(), "the timed-out helper was not reaped");
        Ok(())
    }

    #[tokio::test]
    async fn proposed_start_uses_the_pinned_executable_and_requires_a_valid_receipt()
    -> io::Result<()> {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let fixture = Fixture::new()?;
        let launcher = fixture.0.join("current");
        let executable = fixture.0.join("omp");
        let replacement = fixture.0.join("replacement");
        let project = fixture.dir("workspace")?;
        fs::write(
            &executable,
            r#"#!/bin/sh
printf '%s\n' "$@" "$OMP_COMPANION_MANAGED_OMP" "$OMP_COMPANION_LAUNCHER" > "${0%/*}/invocation"
cat > "${0%/*}/stdin"
cat "${0%/*}/receipt"
exit "$(cat "${0%/*}/status")"
"#,
        )?;
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700))?;
        fs::write(
            &replacement,
            "#!/bin/sh\nprintf '{\"result\":\"replacement\"}\\n'\n",
        )?;
        fs::set_permissions(&replacement, fs::Permissions::from_mode(0o700))?;
        symlink(&executable, &launcher)?;
        let manager = Manager::for_test(
            &fixture.0.join("sessions"),
            launcher.clone(),
            fixture.0.clone(),
            project.clone(),
        )?;
        fs::remove_file(&launcher)?;
        symlink(&replacement, &launcher)?;

        let cwd = project.to_str().unwrap();
        let receipt = fixture.0.join("receipt");
        let status = fixture.0.join("status");
        fs::write(&status, "1")?;
        fs::write(&receipt, r#"{"unknown":true}"#)?;
        let prompt = "Keep this in stdin.\n\"Second line\"";
        assert!(matches!(
            manager.start(cwd, "source", prompt, None).await,
            StartOutcome::Unknown
        ));
        assert_eq!(manager.executable(), executable.to_str().unwrap());
        assert_eq!(
            fs::read_to_string(fixture.0.join("invocation"))?
                .lines()
                .collect::<Vec<_>>(),
            [
                "--companion-lifecycle",
                "start",
                "",
                "",
                executable.to_str().unwrap(),
                launcher.to_str().unwrap(),
            ],
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&fs::read(fixture.0.join("stdin"))?)?,
            json!({ "prompt":prompt }),
        );

        fs::write(&receipt, "")?;
        assert!(matches!(
            manager.start(cwd, "source", prompt, None).await,
            StartOutcome::Unknown
        ));
        fs::write(&status, "0")?;
        fs::write(&receipt, r#"{"result":"source"}"#)?;
        assert!(matches!(
            manager.start(cwd, "source", prompt, None).await,
            StartOutcome::Unknown
        ));
        fs::write(receipt, r#"{"result":"child"}"#)?;
        assert!(matches!(
            manager.start(cwd, "source", prompt, None).await,
            StartOutcome::Started(id) if id == "child"
        ));
        Ok(())
    }

    #[test]
    fn explorer_refuses_a_recreated_workspace() -> io::Result<()> {
        let fixture = Fixture::new()?;
        let project = fixture.dir("approved")?;
        let manager = fixture.manager(vec![project.clone()], false)?;
        let path = project.to_str().unwrap();
        assert!(manager.workspace(path).is_some());
        fs::remove_dir(&project)?;
        fs::create_dir(&project)?;
        fs::write(project.join("replacement"), b"other workspace")?;
        assert!(manager.workspace(path).is_none());
        Ok(())
    }

    #[test]
    fn unavailable_entries_do_not_hide_other_projects_or_allow_path_aliases() -> io::Result<()> {
        let fixture = Fixture::new()?;
        let first = fixture.dir("first")?;
        let second = fixture.dir("second")?;
        let nested = fixture.dir("first/unapproved")?;
        let manager = fixture.manager(
            vec![
                second.clone(),
                first.join("."),
                first.clone(),
                fixture.0.join("missing"),
                PathBuf::from("relative"),
            ],
            false,
        )?;
        let (a, b) = (first.to_str().unwrap(), second.to_str().unwrap());
        assert_eq!(manager.projects(), [a, b]);
        assert_eq!(manager.approved_project(a), Some(a));
        assert_eq!(manager.approved_project(b), Some(b));
        assert_eq!(manager.approved_project(""), None);
        assert_eq!(manager.approved_project(&format!("{a}/.")), None);
        assert_eq!(manager.approved_project(nested.to_str().unwrap()), None);
        let legacy = fixture.manager(vec![first.clone()], true)?;
        assert_eq!(legacy.approved_project(""), Some(a));
        Ok(())
    }

    #[test]
    fn revisions_bind_the_store_and_unmarked_history_stays_read_only() -> io::Result<()> {
        let fixture = Fixture::new()?;
        let primary = fixture.dir("sessions")?;
        let additional = fixture.dir("companion/sessions")?;
        let project = fixture.dir("project")?;
        fs::create_dir(additional.join(OWNER_DIR))?;
        fs::remove_dir(primary.join(OWNER_DIR))?;
        let configure = || {
            Manager::configure(
                Some(&primary),
                Some(&additional),
                env::current_exe()?,
                fixture.0.clone(),
                ProjectConfig::Static(vec![project.clone()], false),
            )?
            .ok_or_else(|| io::Error::other("No approved projects"))
        };
        let manager = configure()?;
        let cwd = project.to_str().unwrap();
        let original = fixture.dir("sessions/bucket")?.join("target.jsonl");
        let isolated = fixture.save(&manager, "companion/sessions/bucket", &project)?;
        fs::copy(&isolated, &original)?;
        assert_eq!(
            manager.saved_store(cwd, &original),
            Some(SavedStore::ForkSource)
        );
        assert_eq!(
            manager.saved_store(cwd, &isolated),
            Some(SavedStore::Managed(0))
        );
        let (source, revision) = manager.revision(cwd, "target", &original).unwrap();
        assert_eq!(source, SavedStore::ForkSource);
        assert_eq!(
            manager.execute(cwd, Some(source), "resume", "target", &revision),
            Err("This saved session can only be continued as a copy.".into())
        );
        let wrong_bucket = fixture.dir("sessions/wrong")?.join("target.jsonl");
        fs::copy(&isolated, &wrong_bucket)?;
        assert!(manager.revision(cwd, "target", &wrong_bucket).is_none());

        fs::create_dir(primary.join(OWNER_DIR))?;
        let manager = configure()?;
        let original = fixture.save(&manager, "sessions/bucket", &project)?;
        let isolated = fixture.save(&manager, "companion/sessions/bucket", &project)?;
        let normal_revision = manager.revision(cwd, "target", &original).unwrap();
        let isolated_revision = manager.revision(cwd, "target", &isolated).unwrap();
        assert_eq!(
            normal_revision.0,
            SavedStore::Managed(0),
            "new sessions prefer the normal marked store"
        );
        assert_ne!(normal_revision.0, isolated_revision.0);
        Ok(())
    }

    #[tokio::test]
    async fn a_saved_revision_cannot_change_project_or_select_a_duplicate() -> io::Result<()> {
        use crate::router::{Hub, Role};
        use omp_core::protocol::Server;
        use std::time::Duration;
        use tokio::{sync::mpsc, task::LocalSet, time::timeout};

        let fixture = Fixture::new()?;
        let primary = fixture.dir("sessions")?;
        let additional = fixture.dir("companion/sessions")?;
        let first = fixture.dir("first")?;
        let second = fixture.dir("second")?;
        let (a, b) = (first.to_str().unwrap(), second.to_str().unwrap());
        fs::create_dir(additional.join(OWNER_DIR))?;
        fs::remove_dir(primary.join(OWNER_DIR))?;
        let manager = Manager::configure(
            Some(&primary),
            Some(&additional),
            env::current_exe()?,
            fixture.0.clone(),
            ProjectConfig::Static(vec![first.clone(), second.clone()], false),
        )?
        .unwrap();
        let saved = fixture.save(&manager, "companion/sessions/bucket", &first)?;
        let legacy_bucket = fixture.dir("sessions/bucket")?;
        let duplicate = legacy_bucket.join("target.jsonl");
        let legacy = json!({"type": "session", "id": "legacy", "cwd": a, "title": "Legacy"});
        fs::write(legacy_bucket.join("legacy.jsonl"), format!("{legacy}\n"))?;
        let local = LocalSet::new();
        let scenario = local.run_until(async {
            let hub = Hub::new(primary, Some(additional));
            hub.borrow_mut().manager = Some(manager.into());
            let (tx, mut client) = mpsc::channel(8);
            let peer = hub.borrow_mut().join(Role::Client, tx);
            assert!(matches!(
                serde_json::from_str(&client.recv().await.unwrap()),
                Ok(Server::Management { projects, restore: true, .. }) if projects == [a, b]
            ));
            assert!(matches!(
                serde_json::from_str(&client.recv().await.unwrap()),
                Ok(Server::List { sessions, .. }) if sessions.len() == 2
                    && sessions.iter().any(|s| s.id == "target" && s.manageable && !s.forkable)
                    && sessions.iter().any(|s| s.id == "legacy" && !s.manageable && s.forkable)
            ));
            assert!(
                hub.borrow_mut()
                    .receive(peer, r#"{"type":"open","id":"legacy"}"#)
            );
            assert!(matches!(
                serde_json::from_str(&client.recv().await.unwrap()),
                Ok(Server::State { state }) if state.session.id == "legacy"
                    && !state.session.manageable && state.session.forkable
                    && !state.revision.is_empty()
            ));
            let open = r#"{"type":"open","id":"target"}"#;
            assert!(hub.borrow_mut().receive(peer, open));
            let Server::State { state } =
                serde_json::from_str(&client.recv().await.unwrap()).unwrap()
            else {
                panic!("saved session was not opened");
            };
            assert!(!state.revision.is_empty());
            assert!(state.session.manageable && !state.session.forkable);

            let manage = |project: &str| {
                json!({"type": "manage", "id": "target", "op": "resume", "project": project,
                    "request": "resume", "revision": state.revision})
            };
            assert!(hub.borrow_mut().receive(peer, &manage(b).to_string()));
            assert!(matches!(
                serde_json::from_str(&client.try_recv().unwrap()),
                Ok(Server::Managed { request, error: Some(_), .. }) if request == "resume"
            ));

            fs::copy(&saved, &duplicate)?;
            assert!(hub.borrow_mut().receive(peer, r#"{"type":"list"}"#));
            assert!(matches!(
                serde_json::from_str(&client.recv().await.unwrap()),
                Ok(Server::List { sessions, .. }) if sessions.len() == 2
                    && sessions.iter().any(|s| s.id == "target" && !s.manageable && !s.forkable)
            ));
            assert!(hub.borrow_mut().receive(peer, &manage(a).to_string()));
            assert!(matches!(
                serde_json::from_str(&client.try_recv().unwrap()),
                Ok(Server::Managed { request, error: Some(_), .. }) if request == "resume"
            ));
            assert!(hub.borrow_mut().receive(peer, open));
            assert!(matches!(
                serde_json::from_str(&client.recv().await.unwrap()),
                Ok(Server::State { state }) if state.revision.is_empty()
                    && !state.session.manageable && !state.session.forkable
            ));
            Ok(())
        });
        timeout(Duration::from_secs(5), scenario)
            .await
            .map_err(io::Error::other)?
    }

    mod recovery {
        use super::*;
        use crate::router::{Hub, Role};
        use omp_core::protocol::Server;
        use std::{cell::RefCell, os::unix::fs::PermissionsExt, rc::Rc, time::Duration};
        use tokio::{sync::mpsc, task::LocalSet};
        use tokio_tungstenite::tungstenite::Utf8Bytes;

        const SAVED: &str = r#"{"type":"open","id":"target"}"#;

        struct Recovery {
            fixture: Fixture,
            root: PathBuf,
            cwd: PathBuf,
            omp: PathBuf,
        }

        impl Recovery {
            fn new() -> io::Result<Self> {
                let fixture = Fixture::new()?;
                let root = fixture.dir("sessions")?;
                let cwd = fixture.dir("project")?;
                let omp = fixture.0.join("omp");
                fs::write(
                    &omp,
                    r#"#!/bin/sh
case "$2" in
    check) printf '{"result":"%s/bucket"}\n' "$OMP_COMPANION_MANAGED_SESSIONS" ;;
    new)
        printf '%s\n' "$OMP_COMPANION_MANAGED_SESSIONS" >> "${0%/*}/creates"
        printf '{"result":"created"}\n' ;;
    resume|recover)
        if [ -e "${0%/*}/fail-resume" ]; then
            printf '{"error":"Launch refused"}\n'
            exit 1
        fi
        printf '%s\n' "$3" >> "${0%/*}/launches"
        printf '{"result":"%s"}\n' "$3" ;;
    *) exit 1 ;;
esac
"#,
                )?;
                fs::set_permissions(&omp, fs::Permissions::from_mode(0o700))?;
                let recovery = Self {
                    fixture,
                    root,
                    cwd,
                    omp,
                };
                recovery
                    .fixture
                    .save(&recovery.manager()?, "sessions/bucket", &recovery.cwd)?;
                Ok(recovery)
            }

            fn manager(&self) -> io::Result<Manager> {
                Manager::for_test(
                    &self.root,
                    self.omp.clone(),
                    self.fixture.0.clone(),
                    self.cwd.clone(),
                )
            }

            fn hub(&self) -> io::Result<Rc<RefCell<Hub>>> {
                let hub = Hub::new(self.root.clone(), None);
                hub.borrow_mut().manager = Some(self.manager()?.into());
                Ok(hub)
            }

            fn owner(
                &self,
                hub: &Rc<RefCell<Hub>>,
                managed: bool,
            ) -> (u64, mpsc::Receiver<Utf8Bytes>) {
                let (tx, reader) = mpsc::channel(16);
                let peer = hub.borrow_mut().join(Role::Bridge, tx);
                receive(
                    hub,
                    peer,
                    &json!({"type": "state", "state": {
                        "session": {"id": "target", "project": self.cwd, "title": "Live",
                            "live": true, "managed": managed, "busy": false},
                        "revision": "owner", "messages": [], "commands": [],
                        "controls": {"running": false, "queue": [], "agents": []}
                    }}),
                );
                (peer, reader)
            }

            fn resume(&self, manual: bool, revision: &str, request: &str) -> Value {
                if manual {
                    json!({"type": "manage", "op": "resume", "project": self.cwd,
                        "id": "target", "revision": revision, "request": request})
                } else {
                    json!({"type": "restore", "id": "target", "revision": revision,
                        "request": request})
                }
            }

            fn launches(&self) -> Vec<String> {
                match fs::read_to_string(self.fixture.0.join("launches")) {
                    Ok(log) => log.lines().map(str::to_owned).collect(),
                    Err(error) if error.kind() == io::ErrorKind::NotFound => Vec::new(),
                    Err(error) => panic!("read launcher log: {error}"),
                }
            }
        }

        fn receive(hub: &Rc<RefCell<Hub>>, peer: u64, frame: &Value) {
            assert!(hub.borrow_mut().receive(peer, &frame.to_string()));
        }

        async fn next(
            reader: &mut mpsc::Receiver<Utf8Bytes>,
            matches: impl Fn(&Server) -> bool,
        ) -> Server {
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    let frame = reader.recv().await.expect("hub closed the reader");
                    let event = serde_json::from_str(&frame).unwrap();
                    if matches(&event) {
                        return event;
                    }
                }
            })
            .await
            .expect("expected hub response")
        }

        async fn reader(hub: &Rc<RefCell<Hub>>) -> (u64, mpsc::Receiver<Utf8Bytes>) {
            let (tx, mut reader) = mpsc::channel(32);
            let peer = hub.borrow_mut().join(Role::Client, tx);
            next(&mut reader, |frame| matches!(frame, Server::List { .. })).await;
            (peer, reader)
        }

        async fn open(
            hub: &Rc<RefCell<Hub>>,
            peer: u64,
            reader: &mut mpsc::Receiver<Utf8Bytes>,
        ) -> String {
            assert!(hub.borrow_mut().receive(peer, SAVED));
            let Server::State { state } =
                next(reader, |frame| matches!(frame, Server::State { .. })).await
            else {
                unreachable!()
            };
            assert!(
                !state.revision.is_empty(),
                "open returned no usable revision"
            );
            state.revision
        }

        async fn outcome(reader: &mut mpsc::Receiver<Utf8Bytes>, key: &str) -> Server {
            next(
                reader,
                |frame| matches!(frame, Server::Managed { request, .. } if request == key),
            )
            .await
        }

        #[test]
        fn restore_stop_survives_switching_the_preferred_store() -> io::Result<()> {
            for legacy_marker in [false, true] {
                let recovery = Recovery::new()?;
                let private = recovery.fixture.dir("companion/sessions")?;
                let primary_owners = recovery.root.join(OWNER_DIR);
                let private_owners = private.join(OWNER_DIR);
                fs::remove_dir(&primary_owners)?;
                fs::create_dir(&private_owners)?;
                let configure = || {
                    Manager::configure(
                        Some(&recovery.root),
                        Some(&private),
                        recovery.omp.clone(),
                        recovery.fixture.0.clone(),
                        ProjectConfig::Static(vec![recovery.cwd.clone()], false),
                    )?
                    .ok_or_else(|| io::Error::other("Missing management"))
                };
                let cwd = recovery.cwd.to_str().unwrap();
                let manager = configure()?;
                assert_eq!(
                    manager.execute(cwd, None, "new", "", ""),
                    Ok("created".into())
                );
                fs::remove_file(recovery.root.join("bucket/target.jsonl"))?;
                if legacy_marker {
                    // Simulate a Stop written by the previous hub version.
                    let key = format!("{cwd}\0target");
                    let digest = ring::digest::digest(&ring::digest::SHA256, key.as_bytes());
                    let hex: String = digest
                        .as_ref()
                        .iter()
                        .map(|byte| format!("{byte:02x}"))
                        .collect();
                    fs::write(private_owners.join(format!("stop-{hex}")), "")?;
                } else {
                    // Stop must not depend on a journal already being visible.
                    manager.record_stop(cwd, "target")?;
                }
                let saved =
                    recovery
                        .fixture
                        .save(&manager, "companion/sessions/bucket", &recovery.cwd)?;

                fs::create_dir(&primary_owners)?;
                let manager = configure()?;
                assert_eq!(
                    manager.execute(cwd, None, "new", "", ""),
                    Ok("created".into())
                );
                let creates = fs::read_to_string(recovery.fixture.0.join("creates"))?;
                assert_eq!(
                    creates.lines().collect::<Vec<_>>(),
                    [private.to_str().unwrap(), recovery.root.to_str().unwrap()]
                );
                let (store, revision) = manager.revision(cwd, "target", &saved).unwrap();
                let restored = manager.resume(cwd, store, "target", &revision, true);
                assert!(
                    recovery.launches().is_empty(),
                    "automatic recovery ignored Stop after the preferred store changed"
                );
                assert!(matches!(restored, Ok(ResumeOutcome::Stopped)));
                assert!(matches!(
                    manager.resume(cwd, store, "target", &revision, false),
                    Ok(ResumeOutcome::Launched { stop_error: None })
                ));

                let manager = configure()?;
                assert!(matches!(
                    manager.resume(cwd, store, "target", &revision, true),
                    Ok(ResumeOutcome::Launched { stop_error: None })
                ));
                assert_eq!(recovery.launches(), ["target", "target"]);

                manager.record_stop(cwd, "target")?;
                fs::rename(&primary_owners, recovery.fixture.0.join("disabled-owners"))?;
                let manager = configure()?;
                let (store, revision) = manager.revision(cwd, "target", &saved).unwrap();
                assert!(matches!(
                    manager.resume(cwd, store, "target", &revision, true),
                    Ok(ResumeOutcome::Stopped)
                ));
                assert_eq!(recovery.launches(), ["target", "target"]);
            }
            Ok(())
        }

        #[tokio::test]
        async fn restore_stop_survives_hub_restart_for_another_reader_until_manual_resume()
        -> io::Result<()> {
            LocalSet::new().run_until(async {
                let recovery = Recovery::new()?;
                let hub = recovery.hub()?;
                let (stopper, mut view) = reader(&hub).await;
                let (owner, mut terminal) = recovery.owner(&hub, true);
                let revision = open(&hub, stopper, &mut view).await;
                receive(&hub, stopper, &json!({"type":"control", "id":"target",
                    "request":"stop", "revision":revision, "action":{"op":"shutdown"}}));
                let routed: Value = serde_json::from_str(&terminal.recv().await.unwrap()).unwrap();
                assert_eq!(routed["action"]["op"], "shutdown");
                receive(&hub, owner, &json!({"type":"result", "id":"target", "request":routed["request"]}));
                next(&mut view, |frame| matches!(frame, Server::Result {
                    request, error: None, .. } if request == "stop")).await;
                drop(hub);

                let hub = recovery.hub()?;
                let (another, mut view) = reader(&hub).await;
                let revision = open(&hub, another, &mut view).await;
                receive(&hub, another, &recovery.resume(false, &revision, "reconnect"));
                assert!(matches!(
                    outcome(&mut view, "reconnect").await,
                    Server::Managed { session: None, error: None, .. }
                ));
                assert!(recovery.launches().is_empty());

                // A separately opened terminal can attach, but does not remove
                // the saved Stop preference when that terminal goes away again.
                let (external, _terminal) = recovery.owner(&hub, false);
                next(&mut view, |frame| matches!(frame, Server::State { state } if state.session.live)).await;
                hub.borrow_mut().leave(external);
                let revision = open(&hub, another, &mut view).await;
                receive(&hub, another, &recovery.resume(false, &revision, "external"));
                assert!(matches!(
                    outcome(&mut view, "external").await,
                    Server::Managed { session: None, error: None, .. }
                ));
                assert!(recovery.launches().is_empty());

                let refusal = recovery.fixture.0.join("fail-resume");
                fs::write(&refusal, "")?;
                receive(&hub, another, &recovery.resume(true, &revision, "failed"));
                assert!(matches!(
                    outcome(&mut view, "failed").await,
                    Server::Managed { session: None, error: Some(error), .. }
                        if error == "Launch refused"
                ));
                fs::remove_file(refusal)?;
                receive(&hub, another, &recovery.resume(false, &revision, "still-stopped"));
                assert!(matches!(
                    outcome(&mut view, "still-stopped").await,
                    Server::Managed { session: None, error: None, .. }
                ));
                assert!(recovery.launches().is_empty());

                let revision = open(&hub, another, &mut view).await;
                receive(&hub, another, &recovery.resume(true, &revision, "explicit"));
                next(&mut view, |frame| matches!(frame, Server::List { .. } if recovery.launches().len() == 1)).await;
                let (_owner, _terminal) = recovery.owner(&hub, true);
                assert!(matches!(
                    outcome(&mut view, "explicit").await,
                    Server::Managed { session: Some(id), error: None, .. } if id == "target"
                ));
                assert_eq!(recovery.launches(), ["target"]);

                drop(hub);
                let hub = recovery.hub()?;
                let (another, mut view) = reader(&hub).await;
                let revision = open(&hub, another, &mut view).await;
                receive(&hub, another, &recovery.resume(false, &revision, "after-resume"));
                next(&mut view, |frame| matches!(frame, Server::List { .. })).await;
                let (_owner, _terminal) = recovery.owner(&hub, true);
                assert!(matches!(
                    outcome(&mut view, "after-resume").await,
                    Server::Managed { session: Some(id), error: None, .. } if id == "target"
                ));
                assert_eq!(recovery.launches(), ["target", "target"]);
                Ok(())
            }).await
        }

        #[tokio::test]
        async fn restore_waits_for_a_delayed_owner_and_shares_manual_and_automatic_launches()
        -> io::Result<()> {
            LocalSet::new().run_until(async {
                for manual in [false, true] {
                    let recovery = Recovery::new()?;
                    let hub = recovery.hub()?;
                    let (first, mut one) = reader(&hub).await;
                    let (second, mut two) = reader(&hub).await;
                    let a = open(&hub, first, &mut one).await;
                    let b = open(&hub, second, &mut two).await;
                    receive(&hub, first, &recovery.resume(manual, &a, "initial"));
                    // The hub refreshes the catalog when the launcher returns;
                    // do not connect the owner until it has consumed that result.
                    let list = tokio::time::timeout(Duration::from_secs(2), one.recv()).await.unwrap();
                    assert!(matches!(
                        serde_json::from_str(&list.unwrap()).unwrap(),
                        Server::List { .. }
                    ), "reported a resume before receiving live state (manual={manual})");
                    assert_eq!(recovery.launches(), ["target"]);
                    receive(&hub, second, &recovery.resume(false, &b, "join"));
                    while let Ok(frame) = two.try_recv() {
                        assert!(!matches!(serde_json::from_str(&frame).unwrap(), Server::Managed { .. }));
                    }
                    let (_owner, _terminal) = recovery.owner(&hub, true);
                    for (reader, request) in [(&mut one, "initial"), (&mut two, "join")] {
                        assert!(matches!(
                            outcome(reader, request).await,
                            Server::Managed { session: Some(id), error: None, .. } if id == "target"
                        ));
                    }
                    assert_eq!(recovery.launches(), ["target"]);
                }
                Ok(())
            }).await
        }
    }

    // The fixture verifies the external launch contract; the OMP tests
    // exercise writing and starting the independent session itself.
    #[tokio::test]
    async fn live_clone_uses_the_settled_journal_and_never_replaces_its_owner() -> io::Result<()> {
        use crate::router::{Hub, Role};
        use omp_core::protocol::Server;
        use std::{os::unix::fs::PermissionsExt, time::Duration};
        use tokio::{sync::mpsc, task::LocalSet, time::timeout};

        for ordinary in [false, true] {
            let fixture = Fixture::new()?;
            let primary = fixture.dir("sessions")?;
            let extra = fixture.dir("companion/sessions")?;
            let project = fixture.dir("project")?;
            let other_project = fixture.dir("other-project")?;
            let cwd = project.to_str().unwrap();
            fs::create_dir(extra.join(OWNER_DIR))?;
            let source = if ordinary {
                fs::remove_dir(primary.join(OWNER_DIR))?;
                &primary
            } else {
                &extra
            };
            let other_store = if ordinary { &extra } else { &primary };
            let bucket = source.join("bucket");
            fs::create_dir(&bucket)?;
            let path = bucket.join("source.jsonl");
            let header = format!(
                "{}\n",
                json!({"type": "session", "id": "source", "cwd": cwd, "title": "Original"})
            );
            fs::write(&path, &header)?;
            let log = fixture.0.join("launch");
            let omp = fixture.0.join("omp");
            fs::write(
                &omp,
                r#"#!/bin/sh
if [ "$1" != "--companion-lifecycle" ]; then exit 1; fi
if [ "$2" = "check" ]; then
    printf '{"result":"%s/bucket"}\n' "$OMP_COMPANION_MANAGED_SESSIONS"
    exit
fi
printf '%s\n' "$2" "$3" "$4" "$OMP_COMPANION_MANAGED_CWD" \
    "$OMP_COMPANION_MANAGED_SESSIONS" "$OMP_COMPANION_MANAGED_FORK_SOURCE" \
    "$OMP_COMPANION_MANAGED_FORK_CONTEXT" >> "${0%/*}/launch"
printf '{"result":"independent"}\n'
"#,
            )?;
            fs::set_permissions(&omp, fs::Permissions::from_mode(0o700))?;
            let manager = Manager::configure(
                Some(&primary),
                Some(&extra),
                omp,
                fixture.0.clone(),
                ProjectConfig::Static(vec![project.clone(), other_project.clone()], false),
            )?
            .unwrap();

            let local = LocalSet::new();
            let scenario = local.run_until(async {
                let hub = Hub::new(primary.clone(), Some(extra.clone()));
                hub.borrow_mut().manager = Some(manager.into());
                let (tx, mut reader) = mpsc::channel(64);
                let client = hub.borrow_mut().join(Role::Client, tx);
                let (tx, mut terminal) = mpsc::channel(8);
                let owner = hub.borrow_mut().join(Role::Bridge, tx);
                let receive = |peer, frame: &Value| {
                    assert!(hub.borrow_mut().receive(peer, &frame.to_string()));
                };
                let stamp = revision_of(&fs::metadata(&path)?);
                let state = json!({"type": "state", "state": {
                    "session": {"id": "source", "project": cwd, "title": "Original",
                        "live": true, "managed": !ordinary, "busy": false},
                    "revision": "live-1", "branch": "branch-1",
                    "journalRevision": stamp, "messages": [], "commands": [],
                    "controls": {"running": false, "queue": [], "agents": []}
                }});
                let open = json!({"type": "open", "id": "source"});
                let clone = |request: &str, project: &str, revision: &str| {
                    json!({"type": "manage", "op": "clone", "id": "source",
                        "project": project, "revision": revision, "request": request})
                };
                async fn next_matching(
                    reader: &mut mpsc::Receiver<tokio_tungstenite::tungstenite::Utf8Bytes>,
                    matches: impl Fn(&Server) -> bool,
                ) -> Server {
                    loop {
                        let frame = reader.recv().await.expect("hub closed the client");
                        let event = serde_json::from_str(&frame).unwrap();
                        if matches(&event) {
                            return event;
                        }
                    }
                }
                async fn result(
                    reader: &mut mpsc::Receiver<tokio_tungstenite::tungstenite::Utf8Bytes>,
                    request: &str,
                    ok: bool,
                ) {
                    let response = next_matching(reader, |event| {
                        matches!(event, Server::Managed { request: id, .. } if id == request)
                    })
                    .await;
                    assert!(
                        matches!(
                            &response,
                            Server::Managed { session: Some(id), error: None, .. }
                                if ok && id == "independent"
                        ) || matches!(
                            response,
                            Server::Managed { session: None, error: Some(_), .. } if !ok
                        ),
                        "unexpected clone result: {response:?}"
                    );
                }
                next_matching(&mut reader, |event| matches!(event, Server::List { .. })).await;
                let mut legacy = state.clone();
                legacy["state"].as_object_mut().unwrap().remove("journalRevision");
                legacy["state"]["cloneable"] = true.into();
                receive(owner, &legacy);
                receive(client, &open);
                let response = next_matching(&mut reader, |event| matches!(event, Server::State { .. })).await;
                assert!(matches!(response, Server::State { state } if !state.cloneable));
                receive(client, &clone("legacy", cwd, "live-1"));
                result(&mut reader, "legacy", false).await;

                receive(owner, &state);
                let response = next_matching(&mut reader, |event| matches!(event, Server::State { .. })).await;
                assert!(matches!(response, Server::State { state } if state.cloneable && state.journal_revision.is_none()));
                receive(client, &clone("stale", cwd, &stamp));
                result(&mut reader, "stale", false).await;
                receive(client, &clone("wrong-project", other_project.to_str().unwrap(), "live-1"));
                result(&mut reader, "wrong-project", false).await;

                let mut busy = state.clone();
                busy["state"]["session"]["busy"] = true.into();
                receive(owner, &busy);
                receive(client, &clone("busy", cwd, "live-1"));
                result(&mut reader, "busy", false).await;
                receive(owner, &state);

                receive(client, &json!({"type": "open", "id": "source", "savedChat": true}));
                receive(client, &clone("saved-chat", cwd, "live-1"));
                result(&mut reader, "saved-chat", false).await;
                receive(client, &open);

                // The hub may know an older catalog than the file store.
                let duplicate_bucket = other_store.join("bucket");
                fs::create_dir(&duplicate_bucket)?;
                let duplicate = duplicate_bucket.join("duplicate.jsonl");
                fs::write(&duplicate, &header)?;
                receive(client, &clone("duplicate", cwd, "live-1"));
                result(&mut reader, "duplicate", false).await;
                next_matching(&mut reader, |event| matches!(event, Server::List { .. })).await;
                fs::remove_file(&duplicate)?;
                receive(client, &json!({"type": "list"}));
                next_matching(&mut reader, |event| matches!(event, Server::List { .. })).await;

                receive(client, &clone("branch-race", cwd, "live-1"));
                let mut switched = state.clone();
                switched["state"]["branch"] = "branch-2".into();
                receive(owner, &switched);
                receive(owner, &state);
                result(&mut reader, "branch-race", false).await;

                let replacement = path.with_file_name("replacement.tmp");
                fs::write(&replacement, &header)?;
                fs::rename(replacement, &path)?;
                receive(client, &clone("replacement", cwd, "live-1"));
                result(&mut reader, "replacement", false).await;
                next_matching(&mut reader, |event| matches!(event, Server::List { .. })).await;

                let denied = source.join("wrong-bucket");
                fs::create_dir(&denied)?;
                let denied = denied.join("source.jsonl");
                fs::rename(&path, &denied)?;
                let mut displaced = state.clone();
                displaced["state"]["journalRevision"] = revision_of(&fs::metadata(&denied)?).into();
                receive(owner, &displaced);
                receive(client, &json!({"type": "list"}));
                next_matching(&mut reader, |event| matches!(event, Server::List { .. })).await;
                receive(client, &clone("wrong-bucket", cwd, "live-1"));
                result(&mut reader, "wrong-bucket", false).await;
                next_matching(&mut reader, |event| matches!(event, Server::List { .. })).await;
                fs::rename(denied, &path)?;
                receive(client, &json!({"type": "list"}));
                next_matching(&mut reader, |event| matches!(event, Server::List { .. })).await;

                let new_stamp = revision_of(&fs::metadata(&path)?);
                assert_ne!(stamp, new_stamp);
                let mut updated = state.clone();
                updated["state"]["journalRevision"] = new_stamp.clone().into();
                receive(owner, &updated);
                assert!(!log.exists(), "a refused clone reached the launcher");

                receive(client, &clone("success", cwd, "live-1"));
                result(&mut reader, "success", true).await;
                let contents = fs::read_to_string(&log)?;
                let lines: Vec<_> = contents.lines().collect();
                assert_eq!(&lines[..5], &["clone", "source", &new_stamp, cwd, extra.to_str().unwrap()]);
                if ordinary {
                    let (dev, ino) = identity(&fs::metadata(&primary)?);
                    assert_eq!(&lines[5..], &[primary.to_str().unwrap(), &format!("{dev}:{ino}")]);
                    assert!(!primary.join(OWNER_DIR).exists());
                } else {
                    assert_eq!(&lines[5..], &["", ""]);
                }
                assert_eq!(fs::read_to_string(&path)?, header);
                assert_eq!(revision_of(&fs::metadata(&path)?), new_stamp);

                busy["state"].as_object_mut().unwrap().remove("journalRevision");
                busy["state"]["controls"]["running"] = true.into();
                busy["state"]["cloneCheckpoint"] = true.into();
                busy["state"]["stream"] = "In progress".into();
                receive(owner, &busy);
                receive(client, &clone("changed", cwd, "live-1"));
                let probe: Value = serde_json::from_str(&terminal.try_recv().unwrap())?;
                assert_eq!(probe["type"], "checkpoint");
                assert_eq!(probe["branch"], "branch-1");
                assert_eq!(probe["revision"], "live-1");
                let checkpoint = |request: &Value| json!({"type":"checkpoint", "id":"source",
                    "request":request, "journalRevision":new_stamp});
                receive(owner, &switched);
                receive(owner, &busy);
                receive(owner, &checkpoint(&probe["request"]));
                result(&mut reader, "changed", false).await;
                assert_eq!(fs::read_to_string(&log)?, contents);

                receive(client, &clone("active", cwd, "live-1"));
                let fresh: Value = serde_json::from_str(&terminal.try_recv().unwrap())?;
                assert_ne!(fresh["request"], probe["request"]);
                receive(owner, &checkpoint(&probe["request"]));
                receive(owner, &checkpoint(&fresh["request"]));
                result(&mut reader, "active", true).await;
                assert_eq!(fs::read_to_string(&log)?, contents.repeat(2));
                let stat = fs::metadata(&path)?;
                assert_eq!(revision_of(&stat), new_stamp);
                let snapshot = format!("snapshot:{}:{}:{}:{}", stat.dev(), stat.ino(), stat.len(), "ab".repeat(32));
                let pin = |request: &Value| json!({"type":"checkpoint", "id":"source",
                    "request":request, "journalRevision":snapshot});
                receive(client, &clone("pinned-branch", cwd, "live-1"));
                let probe: Value = serde_json::from_str(&terminal.try_recv().unwrap())?;
                receive(owner, &switched);
                receive(owner, &busy);
                receive(owner, &pin(&probe["request"]));
                result(&mut reader, "pinned-branch", false).await;
                assert_eq!(fs::read_to_string(&log)?, contents.repeat(2));

                receive(client, &clone("pinned", cwd, "live-1"));
                let probe: Value = serde_json::from_str(&terminal.try_recv().unwrap())?;
                // The owner appends a result and completes the turn before the proof arrives.
                std::io::Write::write_all(&mut fs::OpenOptions::new().append(true).open(&path)?, b"{}\n")?;
                let mut completed = updated.clone();
                completed["state"]["revision"] = "live-2".into();
                completed["state"]["journalRevision"] = revision_of(&fs::metadata(&path)?).into();
                receive(owner, &completed);
                receive(owner, &pin(&probe["request"]));
                result(&mut reader, "pinned", true).await;
                assert_eq!(fs::read_to_string(&log)?, format!("{}{}", contents.repeat(2), contents.replace(&new_stamp, &snapshot)));
                receive(owner, &updated);

                receive(client, &json!({"type": "submit", "id": "source",
                    "revision": "live-1", "request": "after", "text": "Original follow-up"}));
                let forwarded: Value = serde_json::from_str(&terminal.try_recv().unwrap())?;
                assert_eq!(forwarded["text"], "Original follow-up");
                assert!(terminal.try_recv().is_err());
                Ok::<_, io::Error>(())
            });
            timeout(Duration::from_secs(5), scenario)
                .await
                .map_err(io::Error::other)??;
        }
        Ok(())
    }

    #[test]
    fn saved_revision_binds_the_exact_file_and_approved_project() -> io::Result<()> {
        let fixture = Fixture::new()?;
        let first = fixture.dir("first")?;
        let second = fixture.dir("second")?;
        let manager = fixture.manager(vec![first.clone(), second.clone()], false)?;
        let session = fixture.save(&manager, "sessions/first", &first)?;
        let other_session = fixture.save(&manager, "sessions/second", &second)?;
        let (a, b) = (first.to_str().unwrap(), second.to_str().unwrap());
        let initial = manager.revision(a, "target", &session).unwrap();
        assert!(manager.revision(b, "target", &session).is_none());
        assert!(manager.revision(a, "other", &session).is_none());

        let replacement = session.with_file_name("replacement.jsonl");
        fs::copy(&session, &replacement)?;
        fs::rename(replacement, &session)?;
        let changed = manager.revision(a, "target", &session).unwrap();
        assert_ne!(initial, changed, "replacement can have identical contents");

        let alias = session.with_file_name("alias.jsonl");
        fs::hard_link(&session, &alias)?;
        assert!(
            manager.revision(a, "target", &session).is_none(),
            "a shared inode is ambiguous"
        );
        fs::remove_file(alias)?;

        let other = json!({"type": "session", "id": "target", "cwd": b});
        fs::write(&session, format!("{other}\n"))?;
        assert!(
            manager.revision(a, "target", &session).is_none(),
            "another approved cwd cannot grant this bucket"
        );

        fs::rename(&second, second.with_file_name("old-second"))?;
        assert!(manager.revision(b, "target", &other_session).is_none());
        fs::create_dir(&second)?;
        assert_eq!(
            manager.execute(b, None, "new", "", "").unwrap_err(),
            "The approved project is unavailable or has changed."
        );
        assert!(manager.revision(b, "target", &other_session).is_none());
        Ok(())
    }
}
