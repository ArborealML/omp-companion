use std::{
    borrow::Cow,
    collections::{BTreeMap, HashSet},
    env,
    io::{self, Read, Write},
    path::{Component, Path, PathBuf},
    sync::Arc,
};

use cap_fs_ext::{FollowSymlinks, OpenOptionsFollowExt as _, OpenOptionsSyncExt as _};
use cap_std::fs::{Dir, File, OpenOptions};
#[cfg(unix)]
use {
    std::{fs, os::unix::fs::MetadataExt as _},
    cap_std::fs::{Metadata, MetadataExt as _, OpenOptionsExt as _, Permissions, PermissionsExt as _},
    super::identity,
};
#[cfg(windows)]
use {cap_fs_ext::MetadataExt as _, omp_core::windows_host};
use ring::digest::{self, Digest, SHA256};
use serde::Serializer as _;
use uuid::Uuid;

use super::{Owner, Project, canonicalize, directory_id, owner, still_available};

const FILE: &str = "workspaces.json";
const MAX_PROJECTS: usize = 256;
const MAX_PATH: usize = 4096;
// JSON can use six bytes for each byte of a path. Leave room for formatting.
const MAX_FILE: u64 = (8 * MAX_PROJECTS * MAX_PATH) as u64;
const BAD_PATH: &str = "Enter an exact absolute workspace directory path of at most 4096 bytes.";
const UNAVAILABLE: &str = "The workspace directory is unavailable.";
const ALIAS: &str = "Enter the workspace directory itself, not a link or alternate path.";
const PRIVATE: &str = "The workspace cannot include or be inside a private host directory.";
const HIDDEN: &str = "A workspace path cannot include hidden directories.";
const UNSAFE_TEXT: &str = "A workspace path cannot include control or direction marks.";
const STALE: &str = "The workspace list changed on the host. Restart the hub before trying again.";
const WRITE_FAILED: &str = "Could not save the workspace list on the host.";

// Missing or replaced roots remain visible for removal, but only a Project can
// grant access. An edit must never reopen another entry to create a capability.
pub(super) type Projects = BTreeMap<Arc<str>, Option<Arc<Project>>>;

pub(super) struct Registry {
    location: Arc<Location>,
    revision: String,
    // Keep the file open through publication so its identity cannot be reused.
    _file: File,
    snapshot: Stamp,
    content: Digest,
}

struct Location {
    profile: PathBuf,
    profile_id: (u64, u64),
    parent: PathBuf,
    parent_id: (u64, u64),
    dir: Dir,
    #[cfg(unix)]
    sync_dir: File,
    owner: Owner,
    restrictions: Restrictions,
}

struct Restrictions {
    home: Option<PathBuf>,
    home_root: Option<PathBuf>,
    private: Vec<PathBuf>,
}

impl Restrictions {
    fn new(
        profile: &Path,
        primary: &Path,
        additional: Option<&Path>,
        home: Option<PathBuf>,
    ) -> io::Result<Self> {
        let agent_dir = crate::agent_dir(home.as_deref());
        let device_dir = env::var_os("OMP_HUB_DEVICE_DIR").map(PathBuf::from);
        let alert_dir = env::var_os("OMP_COMPANION_ALERT_DIR").map(PathBuf::from);
        let mut private = Vec::new();
        for path in [
            Some(profile),
            Some(primary),
            additional,
            agent_dir.as_deref(),
            device_dir.as_deref(),
            alert_dir.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            let resolved = resolve_location(path)?;
            if !private.contains(&resolved) {
                private.push(resolved);
            }
        }
        let home_root = home.as_deref().map(resolve_location).transpose()?;
        Ok(Self {
            home,
            home_root,
            private,
        })
    }

    fn expand<'a>(&self, value: &'a str) -> Result<Cow<'a, str>, &'static str> {
        if let Some(relative) = value.strip_prefix("~/") {
            let home = self
                .home
                .as_deref()
                .and_then(Path::to_str)
                .ok_or(BAD_PATH)?;
            let base = home.strip_suffix('/').unwrap_or(home);
            if base.len() + 1 + relative.len() > MAX_PATH {
                return Err(BAD_PATH);
            }
            #[cfg(unix)]
            return Ok(Cow::Owned(format!("{base}/{relative}")));
            #[cfg(windows)]
            return Ok(Cow::Owned(format!("{base}\\{}", relative.replace('/', "\\"))));
        } else {
            Ok(Cow::Borrowed(value))
        }
    }

    fn open_project(&self, value: &str) -> Result<Project, &'static str> {
        if value == "/" {
            return Err(PRIVATE);
        }
        if !valid_path(value) {
            return Err(BAD_PATH);
        }
        if value.chars().any(|c| {
             c.is_control()
                 || matches!(
                     c,
                     '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{206f}'
                 )
         }) {
             return Err(UNSAFE_TEXT);
         }
        if value.split(std::path::MAIN_SEPARATOR).any(|part| part.starts_with('.')) {
            return Err(HIDDEN);
        }
        let path = Path::new(value);
        if self.home_root.as_deref() == Some(path)
            || self
                .private
                .iter()
                .any(|private| path.starts_with(private) || private.starts_with(path))
        {
            return Err(PRIVATE);
        }
        let canonical = canonicalize(path).map_err(|_| UNAVAILABLE)?;
        if canonical.as_os_str() != path.as_os_str() {
            return Err(ALIAS);
        }
        let project = Project::open(path).ok_or(UNAVAILABLE)?;
        if !still_available(path, project.identity) {
            return Err(UNAVAILABLE);
        }
        // Also catch alternate spellings or mounts of a private root or of an
        // ancestor containing one, where comparing pathname components is not enough.
        let project_id = project.identity;
        if self.home_root.as_deref().and_then(directory_identity) == Some(project_id)
            || self.private.iter().any(|private| {
                private
                    .ancestors()
                    .any(|parent| directory_identity(parent) == Some(project_id))
                    || directory_identity(private).is_some_and(|private_id| {
                        path.ancestors()
                            .any(|parent| directory_identity(parent) == Some(private_id))
                    })
            })
        {
            return Err(PRIVATE);
        }
        Ok(project)
    }
}

fn directory_identity(path: &Path) -> Option<(u64, u64)> {
    directory_id(path).ok()
}

// An unmarked session store may not exist yet. Resolve its existing prefix
// so approving a project cannot grant access to that future store.
fn resolve_location(path: &Path) -> io::Result<PathBuf> {
    let absolute = std::path::absolute(path)?;
    for ancestor in absolute.ancestors() {
        if let Ok(mut resolved) = canonicalize(ancestor) {
            for component in absolute
                .strip_prefix(ancestor)
                .expect("ancestor prefix")
                .components()
            {
                match component {
                    Component::Normal(name) => resolved.push(name),
                    Component::ParentDir => {
                        resolved.pop();
                    }
                    _ => (),
                }
            }
            return Ok(resolved);
        }
    }
    Err(io::Error::other(
        "Cannot locate a private directory for the workspace list.",
    ))
}

#[cfg(windows)]
fn valid_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    (4..=MAX_PATH).contains(&bytes.len()) && bytes[0].is_ascii_alphabetic()
        && &bytes[1..3] == b":\\"
        && path[3..].split('\\').all(|part| !part.is_empty() && !part.ends_with(['.', ' '])
            && !part.contains(['/', ':', '\0']))
}

#[cfg(unix)]
fn valid_path(path: &str) -> bool {
    path.len() <= MAX_PATH
        && !path.contains('\0')
        && path
            .strip_prefix('/')
            .is_some_and(|rest| rest.split('/').all(|part| !matches!(part, "" | "." | "..")))
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Stamp {
    id: (u64, u64),
    len: u64,
    mode: u32,
    modified: (i64, i64),
    changed: Option<(i64, i64)>,
}

#[cfg(windows)]
fn stamp_file(file: &File, _: Owner) -> io::Result<Stamp> {
    windows_host::private(file)?;
    let stat = windows_host::info(file)?;
    if stat.links != 1 || !file.metadata()?.is_file() || stat.len > MAX_FILE { return Err(invalid_list()); }
    Ok(Stamp { id: stat.id, len: stat.len, mode: stat.attributes,
        modified: (stat.modified, 0), changed: Some((stat.changed, 0)) })
}

#[cfg(unix)]
fn stamp_file(file: &File, owner: Owner) -> io::Result<Stamp> {
    stamp(&file.metadata()?, owner)
}

#[cfg(unix)]
fn stamp(meta: &Metadata, owner: u32) -> io::Result<Stamp> {
    if !meta.is_file() || meta.nlink() != 1 || meta.uid() != owner || meta.mode() & 0o7077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "The workspace list must be a private regular file owned by the hub account.",
        ));
    }
    if meta.len() > MAX_FILE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "The workspace list file is too large.",
        ));
    }
    Ok(Stamp {
        id: (meta.dev(), meta.ino()),
        len: meta.len(),
        mode: meta.mode(),
        modified: (meta.mtime(), meta.mtime_nsec()),
        changed: Some((meta.ctime(), meta.ctime_nsec())),
    })
}

impl Location {
    fn current(&self) -> bool {
        #[cfg(windows)]
        let matches = |path: &Path, expected| windows_host::inspect(path, true, true)
            .is_ok_and(|stat| stat.id == expected);
        #[cfg(unix)]
        let matches = |path: &Path, expected| {
            fs::symlink_metadata(path).is_ok_and(|meta| {
                meta.is_dir()
                    && identity(&meta) == expected
                    && meta.uid() == self.owner
                    && meta.mode() & 0o022 == 0
            })
        };
        matches(&self.profile, self.profile_id)
            && matches(&self.parent, self.parent_id)
            && canonicalize(&self.parent)
                .is_ok_and(|path| path.as_os_str() == self.parent.as_os_str())
    }

    fn stamp_at(&self, name: &str) -> io::Result<Stamp> {
        #[cfg(unix)]
        return stamp(&self.dir.symlink_metadata(name)?, self.owner);
        #[cfg(windows)]
        {
            let mut options = OpenOptions::new();
            options.read(true).follow(FollowSymlinks::No);
            stamp_file(&self.dir.open_with(name, &options)?, self.owner)
        }
    }

    fn read(&self, expected: Option<Stamp>) -> io::Result<(File, Stamp, Vec<u8>)> {
        let before = self.stamp_at(FILE)?;
        if expected.is_some_and(|expected| {
            // A failed ctime read after rename does not undo that commit.
            let observed = Stamp {
                changed: expected.changed.and(before.changed),
                ..before
            };
            expected != observed
        }) {
            return Err(io::Error::other(STALE));
        }
        let mut options = OpenOptions::new();
        options.read(true).follow(FollowSymlinks::No).nonblock(true);
        let mut file = self.dir.open_with(FILE, &options)?;
        if stamp_file(&file, self.owner)? != before {
            return Err(io::Error::other(STALE));
        }
        let mut bytes = Vec::with_capacity(before.len as usize + 1);
        (&mut file).take(before.len + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 != before.len || self.stamp_at(FILE)? != before {
            return Err(io::Error::other(STALE));
        }
        Ok((file, before, bytes))
    }

    fn stage(&self) -> io::Result<(Temporary<'_>, File)> {
        let name = format!(".workspaces-{}.tmp", Uuid::new_v4());
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600);
        #[cfg(windows)]
        options.read(true);
        let file = self.dir.open_with(&name, &options)?;
        let temporary = Temporary {
            dir: &self.dir,
            name,
            published: false,
        };
        // Creating a file with the current account supplies an ownership witness
        // without a platform-specific process-identity call.
        stamp_file(&file, self.owner)?;
        Ok((temporary, file))
    }
}

struct Temporary<'a> {
    dir: &'a Dir,
    name: String,
    published: bool,
}

impl Drop for Temporary<'_> {
    fn drop(&mut self) {
        if !self.published {
            let _ = self.dir.remove_file(&self.name);
        }
    }
}

impl Registry {
    pub(super) fn open(
        path: &Path,
        profile: &Path,
        primary: &Path,
        additional: Option<&Path>,
        home: Option<PathBuf>,
    ) -> io::Result<(Self, Projects)> {
        let parent = profile.join("companion");
        if path.as_os_str() != parent.join(FILE).as_os_str() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "OMP_COMPANION_MANAGED_PROJECTS_FILE must name the managed profile's companion/workspaces.json exactly.",
            ));
        }
        let dir = omp_core::files::open_root(&parent).ok_or_else(|| {
            io::Error::other("The workspace list must be in the canonical managed profile.")
        })?;
        let parent_stat = dir.dir_metadata()?;
        #[cfg(unix)]
        let sync_dir = dir.open(".")?;
        let location = Location {
            profile: profile.to_owned(),
            profile_id: directory_id(profile)?,
            parent,
            parent_id: (parent_stat.dev(), parent_stat.ino()),
            dir,
            #[cfg(unix)]
            sync_dir,
            owner: owner(profile)?,
            restrictions: Restrictions::new(profile, primary, additional, home)?,
        };
        if !location.current() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Only the hub account can own and write to the managed profile and its companion folder.",
            ));
        }
        let (file, snapshot, bytes) = location.read(None)?;
        drop(location.stage()?);

        let paths: Vec<String> = serde_json::from_slice(&bytes).map_err(|_| invalid_list())?;
        if paths.len() > MAX_PROJECTS {
            return Err(invalid_list());
        }
        let mut projects = Projects::new();
        let mut identities = HashSet::new();
        for path in paths {
            if !valid_path(&path) || projects.contains_key(path.as_str()) {
                return Err(invalid_list());
            }
            let project = location.restrictions.open_project(&path).ok();
            if project
                .as_ref()
                .is_some_and(|project| !identities.insert(project.identity))
            {
                return Err(invalid_list());
            }
            projects.insert(Arc::from(path), project.map(Arc::new));
        }
        Ok((
            Self {
                location: Arc::new(location),
                revision: Uuid::new_v4().to_string(),
                _file: file,
                snapshot,
                content: digest::digest(&SHA256, &bytes),
            },
            projects,
        ))
    }

    pub(super) fn revision(&self) -> &str {
        &self.revision
    }

    pub(super) fn change(
        &self,
        projects: &Projects,
        path: &str,
        allow: bool,
        authorize: impl FnOnce() -> bool,
    ) -> Result<(Self, Projects), &'static str> {
        let addition = if allow {
            let path = self.location.restrictions.expand(path)?;
            if projects.contains_key(path.as_ref()) {
                return Err("This workspace is already on the list.");
            }
            if projects.len() >= MAX_PROJECTS {
                return Err(
                    "Remove a workspace before adding another. The list holds up to 256 workspaces.",
                );
            }
            let project = self.location.restrictions.open_project(&path)?;
            if projects
                .values()
                .flatten()
                .any(|approved| approved.identity == project.identity)
            {
                return Err(ALIAS);
            }
            Some((Arc::from(path.as_ref()), Arc::new(project)))
        } else {
            if !projects.contains_key(path) {
                return Err("Enter the exact path of a workspace on the list.");
            }
            None
        };
        let mut next = projects.clone();
        if let Some((path, project)) = addition {
            next.insert(path, Some(project));
        } else {
            next.remove(path);
        }
        let registry = self.persist(&next, authorize)?;
        Ok((registry, next))
    }

    fn persist(
        &self,
        projects: &Projects,
        authorize: impl FnOnce() -> bool,
    ) -> Result<Self, &'static str> {
        let location = &self.location;
        if !location.current() {
            return Err(STALE);
        }
        let mut bytes = Vec::new();
        serde_json::Serializer::new(&mut bytes)
            .collect_seq(projects.keys().map(AsRef::as_ref))
            .map_err(|_| WRITE_FAILED)?;
        bytes.push(b'\n');
        let content = digest::digest(&SHA256, &bytes);
        let revision = Uuid::new_v4().to_string();

        let (mut temporary, mut file) = location.stage().map_err(|_| WRITE_FAILED)?;
        #[cfg(unix)]
        file.set_permissions(Permissions::from_mode(0o600))
            .map_err(|_| WRITE_FAILED)?;
        file.write_all(&bytes).map_err(|_| WRITE_FAILED)?;
        file.sync_all().map_err(|_| WRITE_FAILED)?;
        let mut snapshot = stamp_file(&file, location.owner).map_err(|_| WRITE_FAILED)?;

        // Rename is atomic, but it cannot conditionally replace a file. Check
        // the private directory and file just before rename; uncoordinated host
        // writers must not edit the registry concurrently with a hub change.
        let (_, current_stamp, current) = location.read(Some(self.snapshot)).map_err(|_| STALE)?;
        if digest::digest(&SHA256, &current).as_ref() != self.content.as_ref() {
            return Err(STALE);
        }
        if location
            .stamp_at(&temporary.name)
            .map_err(|_| WRITE_FAILED)?
            != snapshot
        {
            return Err(WRITE_FAILED);
        }
        if !location.current() || location.stamp_at(FILE).map_err(|_| STALE)? != current_stamp {
            return Err(STALE);
        }
        if !authorize() {
            return Err("This device can no longer change the workspace list.");
        }
        // Keep both handles pinned. On Windows cap-std uses std::fs::rename,
        // which can replace an open destination via FileRenameInfoEx. A plain
        // write-through MoveFileExW cannot. The staged contents are synced above.
        location.dir.rename(&temporary.name, &location.dir, FILE)
            .map_err(|_| WRITE_FAILED)?;
        temporary.published = true;
        // Rename changes ctime. The file and content still identify this replacement.
        snapshot.changed = stamp_file(&file, location.owner).ok().and_then(|stat| stat.changed);
        // After rename we must return the committed list even if directory sync fails.
        #[cfg(unix)]
        if let Err(error) = location.sync_dir.sync_all() {
            eprintln!("Could not sync the workspace list directory after saving: {error}");
        }
        Ok(Self {
            location: Arc::clone(location),
            revision,
            _file: file,
            snapshot,
            content,
        })
    }
}

fn invalid_list() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "Use a JSON array of up to 256 distinct absolute workspace paths. Each path can be up to 4096 bytes.",
    )
}

#[cfg(test)]
mod tests;
