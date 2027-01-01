//! Read Git objects and the index without asking Git to inspect the working tree.
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;
use std::io::ErrorKind;
use std::path::Path;
use std::time::{Duration, UNIX_EPOCH};

use cap_fs_ext::{DirExt as _, MetadataExt as _};
use cap_std::fs::{Dir, Metadata};
use git2::{Index, ObjectType, Oid, Repository};
use ignore::gitignore::Gitignore;
use omp_core::explorer::{Change, Comparison, Patch, Reference, Reply, tree};
use ring::digest::{Context, SHA256};

mod rules;
use rules::{IndexedAttributes, Rules};

const MAX_RECORDS: usize = 50_000;
const MAX_META_ENTRIES: usize = 100_000;
const MAX_DEPTH: usize = 32;
const MAX_PATH: usize = 512;
const MAX_CHANGES: usize = 500;
const MAX_PATCH_BYTES: usize = 256 * 1024;
const MAX_WORK_FILE: u64 = 8 * 1024 * 1024;
const MAX_WORK_BYTES: u64 = 128 * 1024 * 1024;
const MAX_TREE_BYTES: usize = 8 * 1024 * 1024;
const MAX_TREE_READ_BYTES: usize = 32 * 1024 * 1024;
const MAX_COMMIT_BYTES: usize = 256 * 1024;
const MAX_BRANCHES: usize = 64;
const MAX_REF_SCAN: usize = 1024;
const MAX_RECENT: usize = 32;
const MAX_HISTORY: usize = 1024;
const MAX_PARENTS: usize = 32;
const FILE_KIND: u32 = 0o100000;
const LINK_KIND: u32 = 0o120000;
const GITLINK_KIND: u32 = 0o160000;
const TREE_KIND: u32 = 0o040000;

const UNAVAILABLE: &str = "Git review is unavailable for this workspace.";
const TOO_LARGE: &str = "This repository is too large to review.";
const MOVED: &str = "The repository changed during review. Try again.";
const BAD_PATH: &str = "That path is not available for review.";
const BAD_COMMIT: &str = "Choose a reachable commit from this workspace.";
type Result<T, E = &'static str> = std::result::Result<T, E>;

fn error(message: &str) -> Reply {
    Reply::Error {
        message: message.into(),
    }
}

fn allowed(path: &str) -> bool {
    path.len() <= MAX_PATH && tree::allowed(path)
}

fn directory_allowed(path: &str) -> bool {
    path.len() <= MAX_PATH && tree::directory_allowed(path)
}

fn open_root(path: &Path) -> Result<Dir> {
    omp_core::files::open_root(path).ok_or(UNAVAILABLE)
}

fn identity(meta: &Metadata) -> (u64, u64) {
    (meta.dev(), meta.ino())
}

fn kind(mode: u32) -> u32 {
    mode & 0o170000
}

fn modified(meta: &Metadata) -> Option<Duration> {
    meta.modified()
        .ok()?
        .into_std()
        .duration_since(UNIX_EPOCH)
        .ok()
}

fn optional_meta(dir: &Dir, name: &str) -> Result<Option<Metadata>> {
    match dir.symlink_metadata(name) {
        Ok(meta) => Ok(Some(meta)),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(_) => Err(UNAVAILABLE),
    }
}

#[derive(PartialEq, Eq)]
struct Anchor {
    identity: (u64, u64),
    length: u64,
    modified: Option<Duration>,
}

fn anchor(dir: &Dir, name: &str, max: u64, directory: bool) -> Result<Option<Anchor>> {
    let Some(meta) = optional_meta(dir, name)? else {
        return Ok(None);
    };
    if (directory && !meta.is_dir()) || (!directory && !meta.is_file()) {
        return Err(UNAVAILABLE);
    }
    if !directory && meta.len() > max {
        return Err(TOO_LARGE);
    }
    Ok(Some(Anchor {
        identity: identity(&meta),
        length: meta.len(),
        modified: modified(&meta),
    }))
}

// The host trusts configured Git metadata. Reject redirections before handing its
// path to libgit2, and check identities again before publishing results. libgit2
// opens these paths by name, so the checks do not make its metadata I/O atomic.
struct CheckedRepo<'a> {
    root: &'a Path,
    root_id: (u64, u64),
    git_id: (u64, u64),
    anchors: MetadataAnchors,
    repo: Repository,
}

#[derive(PartialEq, Eq)]
struct MetadataAnchors {
    index: Option<Anchor>,
    files: Vec<Option<Anchor>>,
}

fn metadata_anchors(git: &Dir) -> Result<MetadataAnchors> {
    for name in [
        "commondir",
        "gitdir",
        "objects/info/alternates",
        "objects/info/http-alternates",
    ] {
        if optional_meta(git, name)?.is_some() {
            return Err(UNAVAILABLE);
        }
    }
    let index = anchor(git, "index", 32 * 1024 * 1024, false)?;
    let files = [
        ("HEAD", 4096, false),
        ("config", 256 * 1024, false),
        ("config.worktree", 256 * 1024, false),
        ("packed-refs", 4 * 1024 * 1024, false),
        ("shallow", 4 * 1024 * 1024, false),
        ("objects", 0, true),
        ("objects/pack", 0, true),
        ("objects/info", 0, true),
        ("refs", 0, true),
        ("refs/heads", 0, true),
        ("refs/remotes", 0, true),
    ]
    .into_iter()
    .map(|(name, max, dir)| anchor(git, name, max, dir))
    .collect::<Result<_>>()?;
    Ok(MetadataAnchors { index, files })
}

fn audit_metadata(dir: &Dir, remaining: &mut usize, depth: usize) -> Result<()> {
    if depth > MAX_DEPTH {
        return Err(TOO_LARGE);
    }
    for entry in dir.entries().map_err(|_| UNAVAILABLE)? {
        *remaining = remaining.checked_sub(1).ok_or(TOO_LARGE)?;
        let entry = entry.map_err(|_| UNAVAILABLE)?;
        let ty = entry.file_type().map_err(|_| UNAVAILABLE)?;
        if ty.is_dir() {
            let child = dir
                .open_dir_nofollow(entry.file_name())
                .map_err(|_| UNAVAILABLE)?;
            audit_metadata(&child, remaining, depth + 1)?;
        } else if !ty.is_file() {
            return Err(UNAVAILABLE);
        }
    }
    Ok(())
}

impl<'a> CheckedRepo<'a> {
    fn open(root: &'a Path, dir: &Dir) -> Result<Self> {
        let root_id = identity(&dir.dir_metadata().map_err(|_| UNAVAILABLE)?);
        let git = dir.open_dir_nofollow(".git").map_err(|_| UNAVAILABLE)?;
        let git_id = identity(&git.dir_metadata().map_err(|_| UNAVAILABLE)?);
        let mut remaining = MAX_META_ENTRIES;
        for name in ["objects", "refs"] {
            if optional_meta(&git, name)?.is_some() {
                let child = git.open_dir_nofollow(name).map_err(|_| UNAVAILABLE)?;
                audit_metadata(&child, &mut remaining, 0)?;
            }
        }
        let anchors = metadata_anchors(&git)?;
        let path = root.join(".git");
        let current_root = open_root(root).map_err(|_| MOVED)?;
        let current_git = current_root.open_dir_nofollow(".git").map_err(|_| MOVED)?;
        if identity(&current_root.dir_metadata().map_err(|_| MOVED)?) != root_id
            || identity(&current_git.dir_metadata().map_err(|_| MOVED)?) != git_id
        {
            return Err(MOVED);
        }
        // An exact bare open keeps Git away from the working directory. Use the
        // index file explicitly; never invoke status, filter, or submodule APIs.
        let repo = Repository::open_bare(&path).map_err(|_| UNAVAILABLE)?;
        if repo.path() != path {
            return Err(UNAVAILABLE);
        }
        let checked = Self {
            root,
            root_id,
            git_id,
            anchors,
            repo,
        };
        checked.check()?;
        Ok(checked)
    }

    fn check(&self) -> Result<()> {
        let dir = open_root(self.root).map_err(|_| MOVED)?;
        let git = dir.open_dir_nofollow(".git").map_err(|_| MOVED)?;
        if identity(&dir.dir_metadata().map_err(|_| MOVED)?) != self.root_id
            || identity(&git.dir_metadata().map_err(|_| MOVED)?) != self.git_id
            || metadata_anchors(&git).map_err(|_| MOVED)? != self.anchors
        {
            return Err(MOVED);
        }
        Ok(())
    }

    fn head(&self) -> Result<Option<Oid>> {
        match self.repo.head() {
            Ok(head) => head.target().map(Some).ok_or(UNAVAILABLE),
            Err(err) if err.code() == git2::ErrorCode::UnbornBranch => Ok(None),
            Err(_) => Err(UNAVAILABLE),
        }
    }

    fn index(&self) -> Result<Index> {
        if self.anchors.index.is_some() {
            Index::open(&self.root.join(".git/index")).map_err(|_| UNAVAILABLE)
        } else {
            Index::new().map_err(|_| UNAVAILABLE)
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FileStamp {
    len: u64,
    modified: Option<Duration>,
}

#[derive(Clone, Copy)]
struct Item {
    mode: u32,
    oid: Option<Oid>,
    stamp: Option<FileStamp>,
    conflict: bool,
    normalize_crlf: bool,
}

type Items = BTreeMap<String, Item>;

fn commit(repo: &Repository, id: Oid) -> Result<git2::Commit<'_>> {
    let (len, ty) = repo
        .odb()
        .and_then(|odb| odb.read_header(id))
        .map_err(|_| UNAVAILABLE)?;
    if ty != ObjectType::Commit || len > MAX_COMMIT_BYTES {
        return Err(UNAVAILABLE);
    }
    repo.find_commit(id).map_err(|_| UNAVAILABLE)
}

fn tree_items(repo: &Repository, commit_id: Option<Oid>) -> Result<Items> {
    let mut items = Items::new();
    if let Some(id) = commit_id {
        let id = commit(repo, id)?.tree_id();
        let mut remaining = (MAX_RECORDS, MAX_TREE_READ_BYTES);
        read_tree(repo, id, "", 0, &mut remaining, &mut items)?;
    }
    Ok(items)
}

fn read_tree(
    repo: &Repository,
    id: Oid,
    parent: &str,
    depth: usize,
    remaining: &mut (usize, usize),
    items: &mut Items,
) -> Result<()> {
    if depth > MAX_DEPTH {
        return Err(TOO_LARGE);
    }
    let (len, ty) = repo
        .odb()
        .and_then(|odb| odb.read_header(id))
        .map_err(|_| UNAVAILABLE)?;
    if ty != ObjectType::Tree || len > MAX_TREE_BYTES {
        return Err(TOO_LARGE);
    }
    remaining.1 = remaining.1.checked_sub(len).ok_or(TOO_LARGE)?;
    for entry in repo.find_tree(id).map_err(|_| UNAVAILABLE)?.iter() {
        remaining.0 = remaining.0.checked_sub(1).ok_or(TOO_LARGE)?;
        let Ok(name) = std::str::from_utf8(entry.name_bytes()) else {
            continue;
        };
        if name.contains('/') {
            continue;
        }
        let path = child_path(parent, name);
        let mode = entry.filemode() as u32;
        if kind(mode) == TREE_KIND {
            if directory_allowed(&path) {
                read_tree(repo, entry.id(), &path, depth + 1, remaining, items)?;
            }
        } else if allowed(&path) {
            let item = Item {
                mode,
                oid: Some(entry.id()),
                stamp: None,
                conflict: false,
                normalize_crlf: false,
            };
            if items.insert(path, item).is_some() {
                return Err(UNAVAILABLE);
            }
        }
    }
    Ok(())
}

fn child_path(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        name.to_owned()
    } else {
        format!("{parent}/{name}")
    }
}

fn index_items(index: &Index) -> Result<(Items, IndexedAttributes)> {
    if index.len() > MAX_RECORDS {
        return Err(TOO_LARGE);
    }
    let mut items = Items::new();
    let mut attributes = IndexedAttributes::new();
    for entry in index.iter() {
        let Ok(path) = String::from_utf8(entry.path) else {
            continue;
        };
        let stage = (entry.flags >> 12) & 3;
        if !allowed(&path) {
            if stage == 0 && kind(entry.mode) == FILE_KIND {
                if path == ".gitattributes" {
                    attributes.insert(String::new(), entry.id);
                } else if let Some(parent) = path
                    .strip_suffix("/.gitattributes")
                    .filter(|parent| directory_allowed(parent))
                {
                    attributes.insert(parent.to_owned(), entry.id);
                }
            }
            continue;
        }
        // Stage 2 is our side of a conflict; otherwise retain the first side.
        if stage != 0 && stage != 2 && items.contains_key(&path) {
            continue;
        }
        let stamp = FileStamp {
            len: entry.file_size.into(),
            modified: u64::try_from(entry.mtime.seconds()).ok().and_then(|secs| {
                let nanos = entry.mtime.nanoseconds();
                (nanos < 1_000_000_000).then(|| Duration::new(secs, nanos))
            }),
        };
        items.insert(
            path,
            Item {
                mode: entry.mode,
                oid: Some(entry.id),
                stamp: Some(stamp),
                conflict: stage != 0,
                normalize_crlf: false,
            },
        );
    }
    Ok((items, attributes))
}

#[cfg(unix)]
fn work_file_mode(meta: &Metadata, _: Option<&Item>) -> u32 {
    use cap_std::fs::PermissionsExt as _;
    if meta.permissions().mode() & 0o100 != 0 {
        0o100755
    } else {
        0o100644
    }
}

#[cfg(not(unix))]
fn work_file_mode(_: &Metadata, indexed: Option<&Item>) -> u32 {
    indexed
        .filter(|item| kind(item.mode) == FILE_KIND)
        .map_or(0o100644, |item| item.mode)
}

struct Work<'a> {
    root: &'a Dir,
    base: &'a Items,
    index: &'a Items,
    rules: Rules<'a>,
    remaining: u64,
    entries: usize,
    truncated: bool,
    items: Items,
}

impl<'a> Work<'a> {
    fn new(
        root: &'a Dir,
        base: &'a Items,
        index: &'a Items,
        repo: &'a Repository,
        attributes: &'a IndexedAttributes,
        untracked: bool,
    ) -> Result<Self> {
        let (rules, mut ignores) = Rules::new(root, repo, attributes, untracked)?;
        let mut work = Self {
            root,
            base,
            index,
            rules,
            remaining: MAX_WORK_BYTES,
            entries: MAX_RECORDS,
            truncated: false,
            items: Items::new(),
        };
        for path in base
            .keys()
            .chain(index.keys().filter(|path| !base.contains_key(*path)))
        {
            if let Some(item) = work.tracked(path)? {
                work.items.insert(path.clone(), item);
            }
        }
        if untracked {
            work.scan(root, "", 0, &mut ignores)?;
        }
        Ok(work)
    }

    fn tracked(&mut self, path: &str) -> Result<Option<Item>> {
        let mut parts = path.split('/').peekable();
        let mut parent: Option<Dir> = None;
        let mut prefix_len = 0;
        while let Some(part) = parts.next() {
            let dir = parent.as_ref().unwrap_or(self.root);
            let meta = match optional_meta(dir, part) {
                Ok(Some(meta)) => meta,
                Ok(None) => return Ok(None),
                Err(_) => return Ok(Some(blocked())),
            };
            if parts.peek().is_none() {
                if meta.is_dir() {
                    let indexed = self.index.get(path).or_else(|| self.base.get(path));
                    return Ok(indexed
                        .filter(|item| kind(item.mode) == GITLINK_KIND)
                        .copied());
                }
                return self.file(path, &meta).map(Some);
            }
            if !meta.is_dir() {
                return Ok(Some(blocked()));
            }
            let Ok(next) = dir.open_dir_nofollow(part) else {
                return Ok(Some(blocked()));
            };
            prefix_len += part.len();
            self.rules.load_attributes(&next, &path[..prefix_len])?;
            prefix_len += 1; // slash before the next component
            parent = Some(next);
        }
        Ok(None)
    }

    fn file(&mut self, path: &str, meta: &Metadata) -> Result<Item> {
        let stamp = Some(FileStamp {
            len: meta.len(),
            modified: modified(meta),
        });
        if !meta.is_file() {
            let mode = if meta.is_symlink() { LINK_KIND } else { 0 };
            return Ok(Item {
                mode,
                stamp,
                ..blocked()
            });
        }
        let indexed = self.index.get(path);
        let mode = work_file_mode(meta, indexed);
        let mut normalize_crlf = false;
        let oid = if meta.len() > MAX_WORK_FILE || meta.nlink() != 1 {
            None
        } else if meta.len() > self.remaining {
            self.truncated = true;
            None
        } else {
            // Charge work even when a credential check or a file race rejects it.
            self.remaining -= meta.len();
            if let Some(mut bytes) = tree::bytes_limited(self.root, path, meta.len()) {
                normalize_crlf = self.rules.text_rule(path).normalize(&bytes)?;
                if normalize_crlf {
                    rules::normalize_crlf(&mut bytes);
                }
                Some(Oid::hash_object(ObjectType::Blob, &bytes).map_err(|_| UNAVAILABLE)?)
            } else {
                None
            }
        };
        Ok(Item {
            mode,
            oid,
            stamp,
            conflict: false,
            normalize_crlf,
        })
    }

    fn scan(
        &mut self,
        dir: &Dir,
        parent: &str,
        depth: usize,
        ignores: &mut Vec<Gitignore>,
    ) -> Result<()> {
        if depth > MAX_DEPTH {
            self.truncated = true;
            return Ok(());
        }
        let Ok(entries) = dir.entries() else {
            self.truncated = true;
            return Ok(());
        };
        let inherited = ignores.len();
        ignores.extend(self.rules.ignores(dir, parent, ".gitignore")?);
        for entry in entries {
            let Some(remaining) = self.entries.checked_sub(1) else {
                self.truncated = true;
                break;
            };
            self.entries = remaining;
            let Ok(entry) = entry else {
                self.truncated = true;
                continue;
            };
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            let path = child_path(parent, name);
            if !directory_allowed(&path) {
                continue;
            }
            let Ok(Some(meta)) = optional_meta(dir, name) else {
                self.truncated = true;
                continue;
            };
            if rules::ignored(ignores, &path, meta.is_dir()) {
                continue;
            }
            if meta.is_dir() {
                // Never traverse a Git link or interpret a nested checkout as files
                // belonging to this repository.
                if [self.base.get(&path), self.index.get(&path)]
                    .into_iter()
                    .flatten()
                    .any(|item| kind(item.mode) == GITLINK_KIND)
                {
                    continue;
                }
                let Ok(child) = dir.open_dir_nofollow(name) else {
                    self.truncated = true;
                    continue;
                };
                if matches!(optional_meta(&child, ".git"), Ok(None)) {
                    self.rules.load_attributes(&child, &path)?;
                    self.scan(&child, &path, depth + 1, ignores)?;
                }
            } else if (meta.is_file() || meta.is_symlink())
                && allowed(&path)
                && !self.base.contains_key(&path)
                && !self.index.contains_key(&path)
            {
                let item = self.file(&path, &meta)?;
                self.items.insert(path, item);
            }
        }
        ignores.truncate(inherited);
        Ok(())
    }
}

fn blocked() -> Item {
    Item {
        mode: 0,
        oid: None,
        stamp: None,
        conflict: false,
        normalize_crlf: false,
    }
}

fn short(id: Oid) -> String {
    id.to_string()[..12].into()
}

struct History {
    branches: Vec<(String, Oid)>,
    visited: BTreeSet<Oid>,
    recent: Vec<(i64, Oid)>,
    truncated: bool,
}

fn history(repo: &Repository, head: Option<Oid>) -> Result<History> {
    let mut branches = Vec::new();
    let mut truncated = false;
    for (n, reference) in repo.references().map_err(|_| UNAVAILABLE)?.enumerate() {
        if n >= MAX_REF_SCAN {
            truncated = true;
            break;
        }
        let reference = reference.map_err(|_| UNAVAILABLE)?;
        let Some(name) = reference.name() else {
            continue;
        };
        let Some(label) = name
            .strip_prefix("refs/heads/")
            .or_else(|| name.strip_prefix("refs/remotes/"))
        else {
            continue;
        };
        let Some(id) = reference.target().filter(|_| allowed(label)) else {
            continue;
        };
        if branches.len() >= MAX_BRANCHES {
            truncated = true;
            break;
        }
        if commit(repo, id).is_ok() {
            branches.push((label.to_owned(), id));
        }
    }
    branches.sort_unstable();
    let mut queue: VecDeque<_> = head
        .into_iter()
        .chain(branches.iter().map(|(_, id)| *id))
        .collect();
    let mut attempted = BTreeSet::new();
    let mut visited = BTreeSet::new();
    let mut recent = Vec::new();
    while let Some(id) = queue.pop_front() {
        if !attempted.insert(id) {
            continue;
        }
        if attempted.len() > MAX_HISTORY {
            truncated = true;
            break;
        }
        let Ok(commit) = commit(repo, id) else {
            truncated = true;
            continue;
        };
        visited.insert(id);
        recent.push((commit.time().seconds(), id));
        if commit.parent_count() > MAX_PARENTS {
            truncated = true;
        }
        queue.extend(commit.parent_ids().take(MAX_PARENTS));
    }
    recent.sort_unstable_by(|a, b| b.cmp(a));
    Ok(History {
        branches,
        visited,
        recent,
        truncated,
    })
}

fn chosen_commit(id: &str, history: &History) -> Result<Oid> {
    if id.len() != 40 || !id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(BAD_COMMIT);
    }
    Oid::from_str(id)
        .ok()
        .filter(|id| history.visited.contains(id))
        .ok_or(BAD_COMMIT)
}

pub(super) fn refs(root: &Path) -> Reply {
    let run = || {
        let dir = open_root(root)?;
        let checked = CheckedRepo::open(root, &dir)?;
        let head = checked.head()?;
        let History {
            branches,
            recent,
            truncated,
            visited,
        } = history(&checked.repo, head)?;
        let mut tips = BTreeSet::new();
        let mut refs = Vec::with_capacity(branches.len() + MAX_RECENT + 1);
        for (label, id) in branches {
            tips.insert(id);
            refs.push(Reference {
                label,
                commit: id.to_string(),
            });
        }
        if let Some(id) = head.filter(|id| visited.contains(id) && tips.insert(*id)) {
            refs.push(Reference {
                label: "HEAD".into(),
                commit: id.to_string(),
            });
        }
        let mut older = recent
            .into_iter()
            .map(|(_, id)| id)
            .filter(|id| !tips.contains(id));
        refs.extend(older.by_ref().take(MAX_RECENT).map(|id| Reference {
            label: format!("Commit {}", short(id)),
            commit: id.to_string(),
        }));
        let truncated = truncated || older.next().is_some();
        checked.check()?;
        if checked.head()? != head {
            return Err(MOVED);
        }
        Ok(Reply::Refs { refs, truncated })
    };
    run().unwrap_or_else(error)
}

#[derive(Clone, Copy)]
struct Delta<'a> {
    path: &'a str,
    from: Option<&'a str>,
    status: &'static str,
}

fn same(before: &Item, after: &Item, indexed: Option<&Item>) -> bool {
    if before.mode != after.mode || before.conflict || after.conflict {
        return false;
    }
    if let Some(oid) = after.oid {
        return before.oid == Some(oid);
    }
    // Opaque large/private files cannot be hashed. Git's matching index stat
    // can still establish the usual clean result without opening them.
    indexed.is_some_and(|entry| {
        entry.oid == before.oid
            && entry.mode == before.mode
            && entry
                .stamp
                .is_some_and(|stamp| stamp.modified.is_some() && Some(stamp) == after.stamp)
    })
}

fn rename_key(item: Option<&Item>) -> Option<Oid> {
    item.filter(|item| kind(item.mode) == FILE_KIND && !item.conflict)?
        .oid
}

fn changes<'a>(
    before: &'a Items,
    after: &'a Items,
    index: &Items,
    working: bool,
) -> BTreeMap<&'a str, Delta<'a>> {
    let mut rows = BTreeMap::new();
    let mut deleted = BTreeMap::new();
    let mut added = BTreeMap::new();
    for path in before
        .keys()
        .chain(after.keys().filter(|path| !before.contains_key(*path)))
    {
        let old = before.get(path);
        let new = after.get(path);
        let indexed = index.get(path);
        let status = match (old, new) {
            _ if old.is_some_and(|item| item.conflict)
                || new.is_some_and(|item| item.conflict)
                || (working && indexed.is_some_and(|item| item.conflict)) =>
            {
                "conflicted"
            }
            (Some(old), Some(new)) if same(old, new, indexed) => continue,
            (Some(old), Some(new)) if new.mode != 0 && kind(old.mode) != kind(new.mode) => {
                "typeChanged"
            }
            (Some(_), Some(_)) => "modified",
            (Some(_), None) => {
                if let Some(id) = rename_key(old) {
                    deleted
                        .entry(id)
                        .and_modify(|path| *path = None)
                        .or_insert(Some(path.as_str()));
                }
                "deleted"
            }
            (None, Some(_)) => {
                if let Some(id) = rename_key(new) {
                    added
                        .entry(id)
                        .and_modify(|path| *path = None)
                        .or_insert(Some(path.as_str()));
                }
                if working && indexed.is_none() {
                    "untracked"
                } else {
                    "added"
                }
            }
            (None, None) => continue,
        };
        rows.insert(
            path.as_str(),
            Delta {
                path,
                from: None,
                status,
            },
        );
    }
    // A unique exact-content pair is a rename. Do not guess among duplicates
    // or run an unbounded similarity search over arbitrary working files.
    for (id, from) in deleted {
        if let (Some(from), Some(Some(to))) = (from, added.get(&id)) {
            rows.remove(from);
            rows.insert(
                *to,
                Delta {
                    path: to,
                    from: Some(from),
                    status: "renamed",
                },
            );
        }
    }
    rows
}

fn safe_text(bytes: &[u8]) -> Result<String> {
    if !tree::publishable(bytes) {
        return Err("File content is private.");
    }
    if bytes.contains(&0) {
        return Err("Binary content has no text diff.");
    }
    std::str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|_| "Binary content has no text diff.")
}

fn patch_side(
    repo: &Repository,
    working: Option<&Dir>,
    path: &str,
    item: Option<&Item>,
) -> Result<Option<String>> {
    let Some(item) = item else { return Ok(None) };
    if kind(item.mode) != FILE_KIND {
        return Err("File type has no text diff.");
    }
    if let Some(dir) = working {
        if item
            .stamp
            .is_some_and(|stamp| stamp.len > MAX_PATCH_BYTES as u64)
        {
            return Err("File is too large for a text diff.");
        }
        let id = item.oid.ok_or("Working file is unavailable for review.")?;
        let limit = item.stamp.map_or(MAX_PATCH_BYTES as u64, |stamp| stamp.len);
        let mut data = tree::bytes_limited(dir, path, limit)
            .ok_or("Working file is unavailable for review.")?;
        if item.normalize_crlf {
            rules::normalize_crlf(&mut data);
        }
        if Oid::hash_object(ObjectType::Blob, &data).map_err(|_| UNAVAILABLE)? != id {
            return Err(MOVED);
        }
        safe_text(&data).map(Some)
    } else {
        let id = item.oid.ok_or(UNAVAILABLE)?;
        let (len, ty) = repo
            .odb()
            .and_then(|odb| odb.read_header(id))
            .map_err(|_| UNAVAILABLE)?;
        if ty != ObjectType::Blob {
            return Err(UNAVAILABLE);
        }
        if len > MAX_PATCH_BYTES {
            return Err("File is too large for a text diff.");
        }
        let blob = repo.find_blob(id).map_err(|_| UNAVAILABLE)?;
        if blob.content().len() > MAX_PATCH_BYTES {
            return Err("File is too large for a text diff.");
        }
        safe_text(blob.content()).map(Some)
    }
}

fn patch(
    repo: &Repository,
    working: Option<&Dir>,
    row: Delta<'_>,
    before: &Items,
    after: &Items,
) -> Patch {
    let old = row.from.unwrap_or(row.path);
    let sides = patch_side(repo, working, row.path, after.get(row.path)).and_then(|after| {
        patch_side(repo, None, old, before.get(old)).map(|before| (before, after))
    });
    let (before, after, note) = match sides {
        Ok((before, after)) => (before, after, None),
        Err(note) => (None, None, Some(note.to_owned())),
    };
    Patch {
        path: row.path.into(),
        before,
        after,
        note,
    }
}

fn hash_items(digest: &mut Context, items: &Items, index_stat: bool) {
    digest.update(&(items.len() as u64).to_le_bytes());
    for (path, item) in items {
        digest.update(&(path.len() as u64).to_le_bytes());
        digest.update(path.as_bytes());
        digest.update(&item.mode.to_le_bytes());
        digest.update(&[u8::from(item.conflict)]);
        if let Some(id) = item.oid {
            digest.update(&[1]);
            digest.update(id.as_bytes());
        } else {
            digest.update(&[0]);
        }
        // The index's stat data determines whether opaque working files are
        // considered clean; restaging can change it without changing the OID.
        let stamp = item.stamp.filter(|_| index_stat || item.oid.is_none());
        digest.update(&[u8::from(stamp.is_some())]);
        if let Some(stamp) = stamp {
            digest.update(&stamp.len.to_le_bytes());
            digest.update(&[u8::from(stamp.modified.is_some())]);
            if let Some(time) = stamp.modified {
                digest.update(&time.as_secs().to_le_bytes());
                digest.update(&time.subsec_nanos().to_le_bytes());
            }
        }
    }
}

fn revision(
    tag: u8,
    base: Option<Oid>,
    head: Option<Oid>,
    before: &Items,
    after: &Items,
    index: &Items,
    truncated: bool,
) -> String {
    let mut digest = Context::new(&SHA256);
    digest.update(&[tag, u8::from(truncated)]);
    for id in [base, head] {
        digest.update(&[u8::from(id.is_some())]);
        if let Some(id) = id {
            digest.update(id.as_bytes());
        }
    }
    hash_items(&mut digest, before, false);
    hash_items(&mut digest, after, false);
    hash_items(&mut digest, index, true);
    let mut revision = String::with_capacity(64);
    for byte in digest.finish().as_ref() {
        let _ = write!(revision, "{byte:02x}");
    }
    revision
}

pub(super) fn review(root: &Path, dir: &Dir, scope: &Comparison, path: Option<&str>) -> Reply {
    let run = || {
        if path.is_some_and(|path| !allowed(path)) {
            return Err(BAD_PATH);
        }
        let checked = CheckedRepo::open(root, dir)?;
        let repo = &checked.repo;
        let head = checked.head()?;
        let (index, attributes) = if matches!(scope, Comparison::Between { .. }) {
            (Items::new(), IndexedAttributes::new())
        } else {
            index_items(&checked.index()?)?
        };
        let head_label = || {
            head.map_or_else(
                || "empty repository".into(),
                |id| format!("HEAD ({})", short(id)),
            )
        };
        let mut truncated = false;
        let tree_before;
        let tree_after;
        let (tag, label, base_id, head_id, before, after, working) = match scope {
            Comparison::Working => {
                tree_before = tree_items(repo, head)?;
                let work = Work::new(dir, &tree_before, &index, repo, &attributes, true)?;
                truncated = work.truncated;
                tree_after = work.items;
                (
                    0,
                    format!("Working tree vs {}", head_label()),
                    head,
                    None,
                    &tree_before,
                    &tree_after,
                    true,
                )
            }
            Comparison::Staged => {
                tree_before = tree_items(repo, head)?;
                (
                    1,
                    format!("Index vs {}", head_label()),
                    head,
                    None,
                    &tree_before,
                    &index,
                    false,
                )
            }
            Comparison::Unstaged => {
                let work = Work::new(dir, &index, &index, repo, &attributes, false)?;
                truncated = work.truncated;
                tree_after = work.items;
                (
                    2,
                    "Working tree vs index".into(),
                    head,
                    None,
                    &index,
                    &tree_after,
                    true,
                )
            }
            Comparison::Between {
                base,
                head: requested,
            } => {
                let history = history(repo, head)?;
                let base = chosen_commit(base, &history)?;
                let tip = chosen_commit(requested, &history)?;
                tree_before = tree_items(repo, Some(base))?;
                tree_after = tree_items(repo, Some(tip))?;
                (
                    3,
                    format!("Commit {} vs {}", short(tip), short(base)),
                    Some(base),
                    Some(tip),
                    &tree_before,
                    &tree_after,
                    false,
                )
            }
        };
        let rows = changes(before, after, &index, working);
        let patch = path
            .and_then(|path| {
                rows.get(path)
                    .copied()
                    .or_else(|| rows.values().find(|row| row.from == Some(path)).copied())
            })
            .map(|row| patch(repo, working.then_some(dir), row, before, after));
        truncated |= rows.len() > MAX_CHANGES;
        let revision = revision(tag, base_id, head_id, before, after, &index, truncated);
        let changes = rows
            .values()
            .take(MAX_CHANGES)
            .map(|row| Change {
                path: row.path.into(),
                status: row.status.into(),
                from: row.from.map(str::to_owned),
            })
            .collect();
        checked.check()?;
        if checked.head()? != head {
            return Err(MOVED);
        }
        Ok(Reply::Git {
            label,
            revision,
            changes,
            truncated,
            patch,
        })
    };
    run().unwrap_or_else(error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    struct Fixture {
        repo: Repository,
        temp: TempDir,
    }

    impl Fixture {
        fn new() -> Self {
            let temp = tempfile::tempdir().unwrap();
            let repo = Repository::init(temp.path()).unwrap();
            Self { repo, temp }
        }

        fn root(&self) -> &Path {
            self.temp.path()
        }

        fn write(&self, path: &str, bytes: &[u8]) {
            fs::write(self.root().join(path), bytes).unwrap();
        }

        fn stage(&self, paths: &[&str]) {
            let mut index = self.repo.index().unwrap();
            for path in paths {
                index.add_path(Path::new(path)).unwrap();
            }
            index.write().unwrap();
        }

        fn commit(&self, message: &str) -> Oid {
            self.make_commit(message, Some("HEAD"))
        }

        fn make_commit(&self, message: &str, update_ref: Option<&str>) -> Oid {
            let mut index = self.repo.index().unwrap();
            let tree = self.repo.find_tree(index.write_tree().unwrap()).unwrap();
            let parent = self
                .repo
                .head()
                .ok()
                .map(|head| head.peel_to_commit().unwrap());
            let parents: Vec<_> = parent.iter().collect();
            let signature =
                git2::Signature::new("Fixture", "fixture@example.invalid", &git2::Time::new(1, 0))
                    .unwrap();
            self.repo
                .commit(update_ref, &signature, &signature, message, &tree, &parents)
                .unwrap()
        }

        fn review(&self, scope: Comparison, path: Option<&str>) -> Reply {
            let dir = open_root(self.root()).unwrap();
            review(self.root(), &dir, &scope, path)
        }
    }

    #[test]
    fn compares_working_index_and_head_with_stable_scope_revisions() {
        let f = Fixture::new();
        f.write("story.txt", b"committed\n");
        f.stage(&["story.txt"]);
        let base = f.commit("baseline");
        f.write("story.txt", b"staged\n");
        f.stage(&["story.txt"]);
        f.write("story.txt", b"working\n");
        f.write("draft.txt", b"untracked\n");

        let cases = [
            (Comparison::Working, "committed\n", "working\n", true),
            (Comparison::Staged, "committed\n", "staged\n", false),
            (Comparison::Unstaged, "staged\n", "working\n", false),
        ];
        for (scope, expected_before, expected_after, untracked) in cases {
            let Reply::Git {
                label,
                revision,
                changes,
                patch: Some(patch),
                ..
            } = f.review(scope.clone(), Some("story.txt"))
            else {
                panic!("expected a patch for {scope:?}");
            };
            assert_eq!(patch.before.as_deref(), Some(expected_before));
            assert_eq!(patch.after.as_deref(), Some(expected_after));
            assert_eq!(
                changes
                    .iter()
                    .any(|change| change.path == "draft.txt" && change.status == "untracked"),
                untracked
            );
            if scope == Comparison::Unstaged {
                assert!(label.ends_with("index"));
            } else {
                assert!(label.contains(&short(base)));
            }
            let Reply::Git {
                revision: listing_revision,
                ..
            } = f.review(scope, None)
            else {
                panic!("expected a listing")
            };
            assert_eq!(listing_revision, revision);
        }

        let Reply::Git {
            revision: before, ..
        } = f.review(Comparison::Working, None)
        else {
            panic!("expected a revision")
        };
        f.write("story.txt", b"another\n");
        let Reply::Git {
            revision: after, ..
        } = f.review(Comparison::Working, None)
        else {
            panic!("expected a revision")
        };
        assert_ne!(before, after);
        f.commit("move HEAD without changing worktree");
        let Reply::Git {
            revision: moved, ..
        } = f.review(Comparison::Working, None)
        else {
            panic!("expected a revision")
        };
        assert_ne!(after, moved);
    }

    #[test]
    fn handles_unborn_head() {
        let f = Fixture::new();
        f.write("first.txt", b"first\n");
        let Reply::Git {
            label,
            changes,
            patch: Some(patch),
            ..
        } = f.review(Comparison::Working, Some("first.txt"))
        else {
            panic!("expected working review before first commit");
        };
        assert!(label.contains("empty repository"));
        assert_eq!(changes[0].status, "untracked");
        assert_eq!(patch.before, None);
        assert_eq!(patch.after.as_deref(), Some("first\n"));
    }

    #[test]
    fn pairs_unique_renames_and_does_not_publish_unsafe_sides() {
        let f = Fixture::new();
        f.write("old.txt", b"will move\n");
        f.write("gone.txt", b"will disappear\n");
        f.write("picture.bin", b"old text\n");
        f.write("big.txt", b"small before\n");
        f.write("private.txt", b"ordinary before\n");
        f.write(".hidden", b"hidden before\n");
        f.stage(&[
            "old.txt",
            "gone.txt",
            "picture.bin",
            "big.txt",
            "private.txt",
            ".hidden",
        ]);
        f.commit("baseline");
        fs::rename(f.root().join("old.txt"), f.root().join("new.txt")).unwrap();
        fs::remove_file(f.root().join("gone.txt")).unwrap();
        f.write("picture.bin", b"not text\0");
        f.write("big.txt", &vec![b'x'; MAX_PATCH_BYTES + 1]);
        f.write("private.txt", b"-----BEGIN PRIVATE KEY-----\n");
        f.write(".hidden", b"hidden after\n");

        let Reply::Git {
            changes,
            patch: Some(renamed),
            ..
        } = f.review(Comparison::Working, Some("new.txt"))
        else {
            panic!("expected a rename");
        };
        let new = changes
            .iter()
            .find(|change| change.path == "new.txt")
            .unwrap();
        assert_eq!(
            (new.status.as_str(), new.from.as_deref()),
            ("renamed", Some("old.txt"))
        );
        assert!(
            !changes
                .iter()
                .any(|change| matches!(change.path.as_str(), "old.txt" | ".hidden"))
        );
        assert_eq!(renamed.before.as_deref(), Some("will move\n"));
        assert_eq!(renamed.after.as_deref(), Some("will move\n"));
        let Reply::Git {
            patch: Some(deleted),
            ..
        } = f.review(Comparison::Working, Some("gone.txt"))
        else {
            panic!("expected a deletion");
        };
        assert_eq!(deleted.before.as_deref(), Some("will disappear\n"));
        assert_eq!(deleted.after, None);

        for (path, expected_note) in [
            ("picture.bin", "Binary content"),
            ("big.txt", "too large"),
            ("private.txt", "unavailable"),
        ] {
            let Reply::Git {
                patch: Some(patch), ..
            } = f.review(Comparison::Working, Some(path))
            else {
                panic!("expected a note for {path}");
            };
            assert!(patch.note.as_deref().unwrap().contains(expected_note));
            assert_eq!((patch.before, patch.after), (None, None));
        }
        assert!(matches!(
            f.review(Comparison::Working, Some(".hidden")),
            Reply::Error { .. }
        ));
    }

    #[test]
    fn selects_reachable_commits_and_rejects_unknown_or_symbolic_ids() {
        let f = Fixture::new();
        f.write("story.txt", b"first\n");
        f.stage(&["story.txt"]);
        let first = f.commit("first");
        f.write("story.txt", b"second\n");
        f.stage(&["story.txt"]);
        let second = f.commit("second");
        let unreachable = f.make_commit("unreferenced commit", None);

        let Reply::Refs { refs: options, .. } = refs(f.root()) else {
            panic!("expected refs")
        };
        assert!(
            options
                .iter()
                .any(|option| option.commit == first.to_string())
        );
        assert!(
            options
                .iter()
                .any(|option| option.commit == second.to_string())
        );
        let between = |base: String| Comparison::Between {
            base,
            head: second.to_string(),
        };
        let Reply::Git {
            label,
            patch: Some(patch),
            ..
        } = f.review(between(first.to_string()), Some("story.txt"))
        else {
            panic!("expected a commit comparison");
        };
        assert!(label.contains(&short(first)) && label.contains(&short(second)));
        assert_eq!(patch.before.as_deref(), Some("first\n"));
        assert_eq!(patch.after.as_deref(), Some("second\n"));
        for invalid in ["HEAD".to_owned(), short(first), unreachable.to_string()] {
            assert!(matches!(
                f.review(between(invalid), None),
                Reply::Error { .. }
            ));
        }
    }

    #[test]
    fn review_regression_ignored_copy_does_not_turn_a_deletion_into_a_rename() {
        let f = Fixture::new();
        f.write(".gitignore", b"/output/\n");
        f.write("deleted.txt", b"same content\n");
        f.stage(&["deleted.txt"]);
        f.commit("tracked original");
        fs::create_dir(f.root().join("output")).unwrap();
        fs::rename(
            f.root().join("deleted.txt"),
            f.root().join("output/copy.txt"),
        )
        .unwrap();

        let Reply::Git { changes, .. } = f.review(Comparison::Working, None) else {
            panic!("expected working review");
        };
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].path, "deleted.txt");
        assert_eq!(changes[0].status, "deleted");
        assert_eq!(changes[0].from, None);
    }

    #[test]
    fn case_insensitive_ignore_prevents_a_false_rename() {
        let f = Fixture::new();
        f.repo
            .config()
            .unwrap()
            .set_bool("core.ignorecase", true)
            .unwrap();
        f.write(".gitignore", b"/output/\n");
        f.write("deleted.txt", b"same content\n");
        f.stage(&["deleted.txt"]);
        f.commit("tracked original");
        fs::create_dir(f.root().join("OUTPUT")).unwrap();
        fs::rename(
            f.root().join("deleted.txt"),
            f.root().join("OUTPUT/copy.txt"),
        )
        .unwrap();
        f.write(".git/config.worktree", b"[core]\nignoreCase = false\n");

        for (enabled, expected) in [
            (false, ("deleted.txt", "deleted")),
            (true, ("OUTPUT/copy.txt", "renamed")),
        ] {
            f.repo
                .config()
                .unwrap()
                .set_bool("extensions.worktreeConfig", enabled)
                .unwrap();
            let Reply::Git { changes, .. } = f.review(Comparison::Working, None) else {
                panic!("expected a working review");
            };
            assert_eq!(changes.len(), 1, "{changes:?}");
            assert_eq!(
                (changes[0].path.as_str(), changes[0].status.as_str()),
                expected,
                "worktree config enabled: {enabled}",
            );
        }
    }

    #[test]
    fn braces_in_ignore_patterns_are_literal() {
        let f = Fixture::new();
        f.write(
            ".gitignore",
            b"/out{1,2}/\n/brace[{}]/\n/lit\\{x,y\\}/\n/mixed[[:digit:]]{x,y}/\n",
        );
        f.write("deleted.txt", b"same content\n");
        f.stage(&["deleted.txt"]);
        f.commit("tracked original");
        fs::create_dir(f.root().join("out{1,2}")).unwrap();
        fs::rename(
            f.root().join("deleted.txt"),
            f.root().join("out{1,2}/copy.txt"),
        )
        .unwrap();
        for ignored in ["brace{", "lit{x,y}", "mixed2{x,y}"] {
            fs::create_dir(f.root().join(ignored)).unwrap();
            f.write(&format!("{ignored}/hidden.txt"), b"ignored\n");
        }
        fs::create_dir(f.root().join("out1")).unwrap();
        f.write("out1/visible.txt", b"visible\n");

        let Reply::Git { changes, .. } = f.review(Comparison::Working, None) else {
            panic!("expected a working review");
        };
        let rows: Vec<_> = changes
            .iter()
            .map(|change| (change.path.as_str(), change.status.as_str()))
            .collect();
        assert_eq!(
            rows,
            [
                ("deleted.txt", "deleted"),
                ("out1/visible.txt", "untracked")
            ],
        );
    }

    #[test]
    fn review_regression_allowed_output_prefixes_are_compared_in_trees() {
        let f = Fixture::new();
        fs::create_dir(f.root().join(".artifacts")).unwrap();
        fs::create_dir_all(f.root().join(".local/handoffs")).unwrap();
        fs::create_dir_all(f.root().join(".local/migration-plan")).unwrap();
        let paths = [
            ".artifacts/a.txt",
            ".local/handoffs/b.txt",
            ".local/migration-plan/c.md",
        ];
        for path in paths {
            f.write(path, b"first\n");
        }
        f.stage(&paths);
        let first = f.commit("base outputs");
        for scope in [Comparison::Working, Comparison::Staged] {
            let Reply::Git { changes, .. } = f.review(scope, None) else {
                panic!("expected clean tracked outputs");
            };
            assert!(changes.is_empty(), "{changes:?}");
        }

        for path in paths {
            f.write(path, b"second\n");
        }
        f.stage(&paths);
        let second = f.commit("updated outputs");
        for path in paths {
            let Reply::Git {
                patch: Some(patch), ..
            } = f.review(
                Comparison::Between {
                    base: first.to_string(),
                    head: second.to_string(),
                },
                Some(path),
            )
            else {
                panic!("expected a comparison for {path}");
            };
            assert_eq!(patch.before.as_deref(), Some("first\n"));
            assert_eq!(patch.after.as_deref(), Some("second\n"));
        }
    }

    #[test]
    fn review_regression_file_growth_cannot_exceed_charged_budget() {
        let f = Fixture::new();
        f.write("growing.txt", b"a");
        let dir = open_root(f.root()).unwrap();
        let observed = dir.symlink_metadata("growing.txt").unwrap();
        f.write("growing.txt", b"ab");
        let items = Items::new();
        let attributes = IndexedAttributes::new();
        let mut work = Work::new(&dir, &items, &items, &f.repo, &attributes, false).unwrap();
        work.remaining = 1;

        // Reproduce the read interleaving without a thread or timestamp race.
        let item = work.file("growing.txt", &observed).unwrap();
        assert!(item.oid.is_none(), "read bytes beyond the charged length");
    }

    #[test]
    fn review_regression_restage_of_opaque_file_changes_revision() {
        let f = Fixture::new();
        f.write("large.txt", &vec![b'a'; MAX_WORK_FILE as usize + 1]);
        f.stage(&["large.txt"]);
        f.commit("large baseline");
        fs::File::options()
            .write(true)
            .open(f.root().join("large.txt"))
            .unwrap()
            .set_times(fs::FileTimes::new().set_modified(UNIX_EPOCH + Duration::from_secs(42)))
            .unwrap();

        let Reply::Git {
            changes,
            revision: dirty,
            ..
        } = f.review(Comparison::Working, None)
        else {
            panic!("expected opaque file review");
        };
        assert_eq!(changes[0].status, "modified");
        f.stage(&["large.txt"]);
        let Reply::Git {
            changes,
            revision: clean,
            ..
        } = f.review(Comparison::Working, None)
        else {
            panic!("expected clean opaque file review");
        };
        assert!(changes.is_empty());
        assert_ne!(dirty, clean);
    }

    #[test]
    fn review_regression_clean_crlf_checkout_is_not_reported_as_dirty() {
        let f = Fixture::new();
        f.write(".gitattributes", b"*.txt text eol=crlf\n");
        f.write("story.txt", b"first\nsecond\n");
        f.stage(&[".gitattributes", "story.txt"]);
        f.commit("normalized text");
        f.write("story.txt", b"first\r\nsecond\r\n");

        for scope in [Comparison::Working, Comparison::Unstaged] {
            let Reply::Git { changes, .. } = f.review(scope, None) else {
                panic!("expected a normalized working comparison");
            };
            assert!(changes.is_empty(), "{changes:?}");
        }

        f.write("story.txt", b"first\r\nupdated\r\n");
        let Reply::Git {
            patch: Some(patch), ..
        } = f.review(Comparison::Working, Some("story.txt"))
        else {
            panic!("expected a normalized working patch");
        };
        assert_eq!(patch.after.as_deref(), Some("first\nupdated\n"));
    }

    #[test]
    fn case_insensitive_attributes_normalize_crlf() {
        let f = Fixture::new();
        f.repo
            .config()
            .unwrap()
            .set_bool("core.ignorecase", true)
            .unwrap();
        f.write(".gitattributes", b"*.txt text eol=crlf\n");
        f.write("STORY.TXT", b"line\n");
        f.stage(&[".gitattributes", "STORY.TXT"]);
        f.commit("normalized text");
        f.write("STORY.TXT", b"line\r\n");
        f.write(".git/config.worktree", b"[core]\nignoreCase = false\n");

        // With no extension set, the override is inactive.
        for scope in [Comparison::Working, Comparison::Unstaged] {
            let Reply::Git { changes, .. } = f.review(scope, None) else {
                panic!("expected a normalized working comparison");
            };
            assert!(changes.is_empty(), "{changes:?}");
        }

        f.repo
            .config()
            .unwrap()
            .set_bool("extensions.worktreeConfig", true)
            .unwrap();
        let Reply::Git { changes, .. } = f.review(Comparison::Unstaged, None) else {
            panic!("expected an unstaged comparison");
        };
        assert_eq!(changes.len(), 1, "{changes:?}");
        assert_eq!(
            (changes[0].path.as_str(), changes[0].status.as_str()),
            ("STORY.TXT", "modified"),
        );
    }

    #[test]
    fn braces_in_attribute_patterns_are_literal() {
        let f = Fixture::new();
        f.write(".gitattributes", b"file{a,b}.txt text eol=crlf\n");
        let paths = ["file{a,b}.txt", "filea.txt"];
        for path in paths {
            f.write(path, b"line\n");
        }
        f.stage(&paths);
        f.commit("normalized text");
        for path in paths {
            f.write(path, b"line\r\n");
        }

        let Reply::Git { changes, .. } = f.review(Comparison::Unstaged, None) else {
            panic!("expected an unstaged review");
        };
        assert_eq!(changes.len(), 1);
        assert_eq!(
            (changes[0].path.as_str(), changes[0].status.as_str()),
            ("filea.txt", "modified"),
        );
    }

    #[test]
    fn nested_ignore_rules_override_parents_without_hiding_tracked_changes() {
        let f = Fixture::new();
        fs::create_dir(f.root().join("src")).unwrap();
        f.write(".gitignore", b"*.tmp\n");
        f.write(".git/info/exclude", b"excluded.txt\n");
        f.write("src/tracked.tmp", b"old\n");
        f.stage(&["src/tracked.tmp"]);
        f.commit("tracked file");
        f.write("src/.gitignore", b"!visible.tmp\n");
        f.write("src/tracked.tmp", b"new\n");
        f.write("src/visible.tmp", b"untracked\n");
        f.write("src/hidden.tmp", b"ignored\n");
        f.write("src/excluded.txt", b"ignored by info/exclude\n");

        let Reply::Git { changes, .. } = f.review(Comparison::Working, None) else {
            panic!("expected working changes");
        };
        let paths: Vec<_> = changes
            .iter()
            .map(|change| (change.path.as_str(), change.status.as_str()))
            .collect();
        assert_eq!(
            paths,
            [
                ("src/tracked.tmp", "modified"),
                ("src/visible.tmp", "untracked")
            ]
        );
    }

    #[test]
    fn unsupported_working_transformations_do_not_block_staged_review() {
        let f = Fixture::new();
        f.write("story.txt", b"before\n");
        f.stage(&["story.txt"]);
        f.commit("baseline");
        f.write("story.txt", b"after\n");
        f.stage(&["story.txt"]);
        f.write(".gitattributes", b"*.txt filter=external\n");

        for scope in [Comparison::Working, Comparison::Unstaged] {
            let Reply::Error { message } = f.review(scope, None) else {
                panic!("custom filters must not run or yield raw worktree comparisons");
            };
            assert!(message.contains("attributes"));
        }
        let Reply::Git {
            patch: Some(patch), ..
        } = f.review(Comparison::Staged, Some("story.txt"))
        else {
            panic!("expected staged review despite worktree attributes");
        };
        assert_eq!(patch.after.as_deref(), Some("after\n"));
    }

    #[test]
    fn does_not_discover_parent_repos_or_external_metadata() {
        let f = Fixture::new();
        let nested = f.root().join("nested");
        fs::create_dir(&nested).unwrap();
        assert!(matches!(refs(&nested), Reply::Error { .. }));
        fs::write(
            nested.join(".git"),
            format!("gitdir: {}\n", f.repo.path().display()),
        )
        .unwrap();
        assert!(matches!(refs(&nested), Reply::Error { .. }));
        f.write(
            ".git/objects/info/alternates",
            b"/no/external/object/store\n",
        );
        assert!(matches!(refs(f.root()), Reply::Error { .. }));
    }
}
