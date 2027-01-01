//! A session journal names its working directory, not its workspace. Only an
//! explicit Explorer launch can establish that association. Never infer one
//! from a journal path, a prefix match, or a directory listing.
use super::*;
use cap_fs_ext::{DirExt as _, FollowSymlinks, MetadataExt as _, OpenOptionsFollowExt as _};
use cap_std::fs::{Dir, OpenOptions};
use omp_core::explorer::tree::agent_directory;
use std::io::Write as _;

const INDEX: &str = ".companion-folders.json";
const MAX_INDEX: u64 = 4 * 1024 * 1024;
const CHANGED: &str =
    "This folder or its workspace has changed. Refresh Explorer and choose the folder again.";
const SAVE: &str = "Could not save the working directory on the hub. No agent was started.";

pub(super) type Folders = BTreeMap<String, Folder>;

#[derive(Clone)]
pub(super) struct Folder {
    pub(super) root: String,
    pub(super) project: Arc<Project>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Location {
    root: String,
    path: String,
    workspace: (u64, u64),
    directory: (u64, u64),
}

pub(crate) struct StagedFolder {
    cwd: String,
    registration: Option<(Manager, FolderIndexUpdate)>,
}

impl StagedFolder {
    pub(crate) fn commit(
        self,
        authorized: impl FnOnce() -> bool,
    ) -> Result<(Option<Manager>, String), String> {
        if !authorized() {
            return Err(CHANGED.into());
        }
        let updated = self
            .registration
            .map(|(manager, index)| {
                index.commit()?;
                Ok::<_, String>(manager)
            })
            .transpose()?;
        Ok((updated, self.cwd))
    }
}

struct FolderIndexUpdate {
    dir: Dir,
    temp: Option<String>,
}

impl FolderIndexUpdate {
    fn commit(mut self) -> Result<(), String> {
        self.dir
            .rename(self.temp.as_ref().unwrap(), &self.dir, INDEX)
            .map_err(|_| SAVE)?;
        self.temp = None;
        Ok(())
    }
}

impl Drop for FolderIndexUpdate {
    fn drop(&mut self) {
        if let Some(temp) = &self.temp {
            let _ = self.dir.remove_file(temp);
        }
    }
}

struct ResolvedFolder<'a> {
    root: &'a str,
    workspace: (u64, u64),
    relative: String,
    cwd: String,
    child: Project,
    registered: bool,
}

fn open_child(root: &Project, relative: &str) -> Option<Project> {
    if !agent_directory(relative) {
        return None;
    }
    let mut parts = relative.split('/');
    let mut dir = root._root.open_dir_nofollow(parts.next()?).ok()?;
    for part in parts {
        dir = dir.open_dir_nofollow(part).ok()?;
    }
    let stat = dir.dir_metadata().ok()?;
    Some(Project {
        _root: dir,
        identity: (stat.dev(), stat.ino()),
        buckets: Default::default(),
    })
}

fn child_path(root: &str, relative: &str) -> Option<String> {
    let child = Path::new(root).join(relative.replace('/', std::path::MAIN_SEPARATOR_STR));
    child
        .into_os_string()
        .into_string()
        .ok()
        .filter(|s| s.len() <= 4096)
}

fn read_index(profile: &Dir) -> io::Result<Vec<Location>> {
    let stat = match profile.symlink_metadata(INDEX) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        result => result?,
    };
    if !stat.is_file() || stat.len() > MAX_INDEX || stat.nlink() != 1 {
        return Err(io::Error::other(SAVE));
    }
    let file = profile.open_with(
        INDEX,
        OpenOptions::new().read(true).follow(FollowSymlinks::No),
    )?;
    let mut bytes = Vec::with_capacity(stat.len() as usize);
    file.take(MAX_INDEX + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != stat.len() {
        return Err(io::Error::other(SAVE));
    }
    Ok(serde_json::from_slice(&bytes)?)
}

pub(super) fn load(profile: &Path, projects: &workspaces::Projects) -> Folders {
    let Some(dir) = omp_core::files::open_root(profile) else {
        return Folders::new();
    };
    let Ok(locations) = read_index(&dir) else {
        eprintln!(
            "Could not read the managed session folder list. Folder sessions remain read-only."
        );
        return Folders::new();
    };
    locations
        .into_iter()
        .filter_map(|location| {
            let root = projects.get(location.root.as_str())?.as_ref()?;
            if root.identity != location.workspace {
                return None;
            }
            let project = open_child(root, &location.path)?;
            let cwd = child_path(&location.root, &location.path)?;
            if projects.contains_key(cwd.as_str())
                || project.identity != location.directory
                || !still_available(Path::new(&cwd), project.identity)
            {
                return None;
            }
            Some((
                cwd,
                Folder {
                    root: location.root,
                    project: Arc::new(project),
                },
            ))
        })
        .collect()
}

impl Manager {
    pub(crate) fn terminal_workspace(&self, cwd: &str) -> Option<&str> {
        if let Some((root, Some(_))) = self.projects.get_key_value(cwd) {
            return Some(root);
        }
        self.folders.get(cwd).map(|folder| folder.root.as_str())
    }

    pub(crate) fn folder_roots(&self) -> BTreeMap<String, String> {
        self.folders
            .iter()
            .map(|(cwd, f)| (cwd.clone(), f.root.clone()))
            .collect()
    }

    fn approved_folder<'a>(&'a self, base: &'a str, path: &str) -> Option<ResolvedFolder<'a>> {
        if !agent_directory(path) {
            return None;
        }
        let root = self.folders.get(base).map_or(base, |f| f.root.as_str());
        let workspace = self.projects.get(root)?.as_ref()?;
        let parent = self.ordinary_project(base)?;
        if self.workspace(root).is_none() || !still_available(Path::new(base), parent.identity) {
            return None;
        }
        let cwd = child_path(base, path)?;
        let relative = Path::new(&cwd)
            .strip_prefix(root)
            .ok()?
            .to_str()?
            .replace(std::path::MAIN_SEPARATOR, "/");
        let child = open_child(workspace, &relative)?;
        let registered = self.projects.contains_key(cwd.as_str()) || self.folders.contains_key(&cwd);
        if !still_available(Path::new(&cwd), child.identity)
            || self.tuning_workspace(&cwd).is_some()
            || (registered
                && !self
                    .ordinary_project(&cwd)
                    .is_some_and(|p| p.identity == child.identity))
        {
            return None;
        }
        Some(ResolvedFolder {
            root,
            workspace: workspace.identity,
            relative,
            cwd,
            child,
            registered,
        })
    }

    pub(crate) fn resolve_folder(&self, base: &str, path: &str) -> Option<(String, Dir, (u64, u64))> {
        let ResolvedFolder { cwd, child, .. } = self.approved_folder(base, path)?;
        Some((cwd, child._root, child.identity))
    }

    pub(crate) fn prepare_folder(
        &self,
        base: &str,
        path: &str,
        authorized: impl Fn() -> bool,
    ) -> Result<(Option<Self>, String), String> {
        self.stage_folder(base, path, &authorized)?.commit(authorized)
    }

    pub(crate) fn stage_folder(
        &self,
        base: &str,
        path: &str,
        authorized: impl Fn() -> bool,
    ) -> Result<StagedFolder, String> {
        if !authorized() {
            return Err(CHANGED.into());
        }
        let ResolvedFolder {
            root,
            workspace,
            relative,
            cwd,
            child,
            registered,
        } = self.approved_folder(base, path).ok_or(CHANGED)?;
        if registered {
            return Ok(StagedFolder { cwd, registration: None });
        }
        let dir = omp_core::files::open_root(&self.profile).ok_or(SAVE)?;
        let stat = dir.dir_metadata().map_err(|_| SAVE)?;
        if (stat.dev(), stat.ino()) != self.profile_identity {
            return Err(SAVE.into());
        }
        let mut records = read_index(&dir).map_err(|_| SAVE)?;
        records.retain(|l| l.root != root || l.path != relative);
        records.push(Location {
            root: root.to_owned(),
            path: relative,
            workspace,
            directory: child.identity,
        });
        let bytes = serde_json::to_vec(&records).map_err(|_| SAVE)?;
        if bytes.len() as u64 > MAX_INDEX {
            return Err(SAVE.into());
        }
        let temp = format!(".companion-folders-{}", uuid::Uuid::new_v4());
        let mut file = dir
            .open_with(&temp, OpenOptions::new().write(true).create_new(true))
            .map_err(|_| SAVE)?;
        let index = FolderIndexUpdate { dir, temp: Some(temp) };
        let written = file.write_all(&bytes).and_then(|()| file.sync_all());
        drop(file);
        written.map_err(|_| SAVE)?;
        let mut updated = self.clone();
        updated.folders.insert(
            cwd.clone(),
            Folder {
                root: root.to_owned(),
                project: Arc::new(child),
            },
        );
        if !authorized() {
            return Err(CHANGED.into());
        }
        #[cfg(test)]
        if let Some(staged) = &self.folder_staged {
            staged();
        }
        Ok(StagedFolder { cwd, registration: Some((updated, index)) })
    }
}
