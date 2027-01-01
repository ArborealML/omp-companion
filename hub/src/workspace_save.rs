//! Complete-file editing on an approved directory handle. Run these blocking
//! operations under the caller's worker limit.
//!
//! Hub saves do not interleave their last comparison and replacement. Rename
//! publishes a complete file, but cannot make the comparison part of that step.
//! An external writer can change or delete the file after the last comparison.
//! It can also keep writing to the old file through an open handle. If the hub
//! detects a change before replacement, it leaves the destination alone.
//!
//! Replacement preserves ordinary Unix permissions and ownership. It does not
//! preserve custom access rules (ACLs) or extended attributes. Clients resolve
//! missing acknowledgements by reading again, never by replaying a write.

use std::{
    io::{Read, Write},
    sync::Mutex,
    time::Duration,
};

use cap_fs_ext::{DirExt as _, FollowSymlinks, OpenOptionsFollowExt as _, OpenOptionsSyncExt as _};
use cap_std::fs::{Dir, DirBuilder, File, Metadata, OpenOptions};
#[cfg(unix)]
use {cap_std::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _, Permissions, PermissionsExt as _}, std::time::UNIX_EPOCH};
#[cfg(windows)]
use {cap_fs_ext::MetadataExt as _, omp_core::windows_host};
use omp_core::explorer::tree;
use ring::{
    digest::{Context, Digest, SHA256},
    rand::{SecureRandom as _, SystemRandom},
};

use omp_core::editor::MAX_SOURCE_BYTES;
const STAGED_FILE: &str = "source";
static PUBLICATION: Mutex<()> = Mutex::new(());

#[cfg(test)]
type PublishHook = (Identity, Box<dyn FnOnce() + Send>);
#[cfg(test)]
static BEFORE_PUBLISH: Mutex<Option<PublishHook>> = Mutex::new(None);

#[cfg(test)]
pub(crate) fn before_publish_for_test(root: &Dir, hook: impl FnOnce() + Send + 'static) {
    let mut next = BEFORE_PUBLISH.lock().unwrap();
    assert!(next.is_none());
    *next = Some((identity(&root.dir_metadata().unwrap()), Box::new(hook)));
}

#[cfg(test)]
fn run_before_publish_hook(root: Identity) {
    let hook = {
        let mut next = BEFORE_PUBLISH.lock().unwrap();
        if next.as_ref().is_some_and(|(expected, _)| *expected == root) {
            next.take().map(|(_, hook)| hook)
        } else {
            None
        }
    };
    if let Some(hook) = hook {
        hook();
    }
}

type Result<T, E = Error> = std::result::Result<T, E>;
type Identity = (u64, u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Error {
    Unavailable,
    UnsupportedText,
    Conflict,
    AuthorizationLost,
    WriteFailed,
    PublicationUncertain,
}

pub(crate) struct Snapshot {
    pub source: String,
    pub revision: String,
}

fn identity(meta: &Metadata) -> Identity {
    (meta.dev(), meta.ino())
}

fn allowed(path: &str) -> bool {
    // Explorer can preview generated artifacts and handoffs. The editor is
    // for ordinary files, not those explicitly visible hidden output lanes.
    !path.starts_with('.') && tree::allowed(path)
}

fn text_allowed(bytes: &[u8]) -> Result<()> {
    if bytes.len() > MAX_SOURCE_BYTES {
        return Err(Error::UnsupportedText);
    }
    if !tree::publishable(bytes) {
        return Err(Error::Unavailable);
    }
    Ok(())
}

fn plain_text(source: &str) -> Result<()> {
    if source
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\t' | '\r' | '\n'))
    {
        return Err(Error::UnsupportedText);
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Stamp {
    id: Identity,
    len: u64,
    mode: u32,
    #[cfg(unix)]
    uid: u32,
    #[cfg(unix)]
    gid: u32,
    #[cfg(windows)]
    access: [u8; 32],
    modified: (i64, i64),
    changed: (i64, i64),
    created: Option<Duration>,
}

impl Stamp {
    #[cfg(windows)]
    fn opened(file: &File) -> Result<Self> {
        let stat = windows_host::info(file).map_err(|_| Error::Unavailable)?;
        if stat.links != 1 || !file.metadata().is_ok_and(|m| m.is_file()) {
            return Err(Error::Unavailable);
        }
        if stat.len > MAX_SOURCE_BYTES as u64 { return Err(Error::UnsupportedText); }
        let access = windows_host::access_fingerprint(file).map_err(|_| Error::Unavailable)?;
        Ok(Self { id: stat.id, len: stat.len, access, mode: stat.attributes,
            modified: (stat.modified, 0), changed: (stat.changed, 0), created: None })
    }

    #[cfg(unix)]
    fn opened(file: &File) -> Result<Self> {
        Self::regular(&file.metadata().map_err(|_| Error::Unavailable)?)
    }

    #[cfg(unix)]
    fn regular(meta: &Metadata) -> Result<Self> {
        if !meta.is_file() || meta.nlink() != 1 {
            return Err(Error::Unavailable);
        }
        if meta.len() > MAX_SOURCE_BYTES as u64 {
            return Err(Error::UnsupportedText);
        }
        Ok(Self {
            id: identity(meta),
            len: meta.len(),
            mode: meta.mode() & 0o7777,
            uid: meta.uid(),
            gid: meta.gid(),
            modified: (meta.mtime(), meta.mtime_nsec()),
            changed: (meta.ctime(), meta.ctime_nsec()),
            created: meta
                .created()
                .ok()
                .and_then(|time| time.into_std().duration_since(UNIX_EPOCH).ok()),
        })
    }

    fn matches_handle(self, file: &File) -> bool {
        let Ok(observed) = Self::opened(file) else {
            return false;
        };
        // Path lookup can report birth time even when handle metadata does not.
        let (created, observed_created) = (self.created, observed.created);
        let compatible_birth =
            created.is_none() || observed_created.is_none() || created == observed_created;
        compatible_birth
            && Self {
                created: observed_created,
                ..self
            } == observed
    }

    fn digest(self, root: Identity, parent: Identity, path: &str, bytes: &[u8]) -> Digest {
        let mut hash = Context::new(&SHA256);
        hash.update(b"omp-workspace-file-v2\0");
        for (dev, ino) in [root, parent, self.id] {
            hash.update(&dev.to_le_bytes());
            hash.update(&ino.to_le_bytes());
        }
        hash.update(&self.mode.to_le_bytes());
        #[cfg(unix)]
        {
            hash.update(&self.uid.to_le_bytes());
            hash.update(&self.gid.to_le_bytes());
        }
        #[cfg(windows)]
        hash.update(&self.access);
        hash.update(&self.modified.0.to_le_bytes());
        hash.update(&self.modified.1.to_le_bytes());
        hash.update(&self.changed.0.to_le_bytes());
        hash.update(&self.changed.1.to_le_bytes());
        if let Some(created) = self.created {
            hash.update(&[1]);
            hash.update(&created.as_secs().to_le_bytes());
            hash.update(&created.subsec_nanos().to_le_bytes());
        } else {
            hash.update(&[0]);
        }
        hash.update(&(path.len() as u64).to_le_bytes());
        hash.update(path.as_bytes());
        hash.update(bytes);
        hash.finish()
    }
}

fn token(digest: Digest) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut token = String::with_capacity(64);
    for &byte in digest.as_ref() {
        token.push(char::from(HEX[usize::from(byte >> 4)]));
        token.push(char::from(HEX[usize::from(byte & 15)]));
    }
    token
}

fn stamp_at(dir: &Dir, name: &str) -> Result<Stamp> {
    #[cfg(unix)]
    return Stamp::regular(&dir.symlink_metadata(name).map_err(|_| Error::Unavailable)?);
    #[cfg(windows)]
    {
        let mut options = OpenOptions::new();
        options.read(true).follow(FollowSymlinks::No);
        Stamp::opened(&dir.open_with(name, &options).map_err(|_| Error::Unavailable)?)
    }
}

struct Location<'a> {
    parent: Option<Dir>,
    root: &'a Dir,
    name: &'a str,
    parent_id: Identity,
}

impl<'a> Location<'a> {
    // Only called with an Explorer-validated ordinary path.
    fn open(root: &'a Dir, root_id: Identity, path: &'a str) -> Result<Self> {
        let mut parent: Option<Dir> = None;
        let name = if let Some((dirs, name)) = path.rsplit_once('/') {
            for part in dirs.split('/') {
                parent = Some(
                    parent
                        .as_ref()
                        .unwrap_or(root)
                        .open_dir_nofollow(part)
                        .map_err(|_| Error::Unavailable)?,
                );
            }
            name
        } else {
            path
        };
        let parent_id = match &parent {
            Some(parent) => identity(&parent.dir_metadata().map_err(|_| Error::Unavailable)?),
            None => root_id,
        };
        Ok(Self {
            parent,
            root,
            name,
            parent_id,
        })
    }

    fn dir(&self) -> &Dir {
        self.parent.as_ref().unwrap_or(self.root)
    }

    fn stamp(&self) -> Result<Stamp> {
        stamp_at(self.dir(), self.name)
    }

    fn check(&self, stamp: Stamp) -> Result<()> {
        (self.stamp().ok() == Some(stamp))
            .then_some(())
            .ok_or(Error::Conflict)
    }

    fn sample(&self, bytes: &mut Vec<u8>) -> Result<(File, Stamp)> {
        let expected = self.stamp()?;
        let mut options = OpenOptions::new();
        // Nonblocking open prevents a substituted FIFO from pinning a worker.
        options.read(true).follow(FollowSymlinks::No).nonblock(true);
        let mut file = self
            .dir()
            .open_with(self.name, &options)
            .map_err(|_| Error::Unavailable)?;
        if !expected.matches_handle(&file) {
            return Err(Error::Conflict);
        }
        bytes.clear();
        bytes.reserve_exact(expected.len as usize + 1);
        (&mut file)
            .take(expected.len + 1)
            .read_to_end(bytes)
            .map_err(|_| Error::Unavailable)?;
        if bytes.len() as u64 != expected.len || !expected.matches_handle(&file) {
            return Err(Error::Conflict);
        }
        Ok((file, expected))
    }
}

fn relocate<'a>(
    root: &'a Dir,
    root_id: Identity,
    path: &'a str,
    parent: Identity,
) -> Result<Location<'a>> {
    let current = Location::open(root, root_id, path).map_err(|_| Error::Conflict)?;
    if current.parent_id != parent {
        return Err(Error::Conflict);
    }
    Ok(current)
}

pub(crate) fn read(root: &Dir, path: &str) -> Result<Snapshot> {
    if !allowed(path) {
        return Err(Error::Unavailable);
    }
    let root_id = identity(&root.dir_metadata().map_err(|_| Error::Unavailable)?);
    let location = Location::open(root, root_id, path)?;
    let mut bytes = Vec::new();
    let (_file, stamp) = location.sample(&mut bytes)?;
    text_allowed(&bytes)?;
    let source = String::from_utf8(bytes).map_err(|_| Error::UnsupportedText)?;
    plain_text(&source)?;
    let revision = token(stamp.digest(root_id, location.parent_id, path, source.as_bytes()));
    relocate(root, root_id, path, location.parent_id)?.check(stamp)?;
    Ok(Snapshot { source, revision })
}

struct Stage<'a> {
    parent: &'a Dir,
    name: String,
    dir: Dir,
    id: Identity,
    file_id: Option<Identity>,
}

impl<'a> Stage<'a> {
    fn open(parent: &'a Dir, #[cfg(unix)] owner: u32) -> Result<Self> {
        let mut random = [0; 16];
        SystemRandom::new()
            .fill(&mut random)
            .map_err(|_| Error::WriteFailed)?;
        let name = format!(".omp-save-{:032x}", u128::from_le_bytes(random));
        let mut builder = DirBuilder::new();
        #[cfg(windows)]
        builder.recursive(false);
        #[cfg(unix)]
        builder.mode(0o700);
        parent
            .create_dir_with(&name, &builder)
            .map_err(|_| Error::WriteFailed)?;
        let dir = parent
            .open_dir_nofollow(&name)
            .map_err(|_| Error::WriteFailed)?;
        let meta = dir.dir_metadata().map_err(|_| Error::WriteFailed)?;
        let stage = Self {
            parent,
            name,
            dir,
            id: identity(&meta),
            file_id: None,
        };
        #[cfg(windows)]
        windows_host::private(&stage.dir).map_err(|_| Error::WriteFailed)?;
        #[cfg(unix)]
        if meta.uid() != owner || meta.mode() & 0o077 != 0 {
            return Err(Error::WriteFailed);
        }
        Ok(stage)
    }

    fn write(&mut self, original: Stamp, source: &str) -> Result<Stamp> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600);
        #[cfg(windows)]
        options.read(true);
        let mut file = self
            .dir
            .open_with(STAGED_FILE, &options)
            .map_err(|_| Error::WriteFailed)?;
        let meta = file.metadata().map_err(|_| Error::WriteFailed)?;
        self.file_id = Some(identity(&meta));
        #[cfg(windows)]
        if windows_host::access_fingerprint(&file).map_err(|_| Error::WriteFailed)? != original.access {
            return Err(Error::WriteFailed);
        }
        #[cfg(unix)]
        if (meta.uid(), meta.gid()) != (original.uid, original.gid) {
            return Err(Error::WriteFailed);
        }
        file.write_all(source.as_bytes())
            .map_err(|_| Error::WriteFailed)?;
        #[cfg(unix)]
        file.set_permissions(Permissions::from_mode(original.mode))
            .map_err(|_| Error::WriteFailed)?;
        file.sync_all().map_err(|_| Error::WriteFailed)?;
        let stamp = stamp_at(&self.dir, STAGED_FILE).map_err(|_| Error::WriteFailed)?;
        if !stamp.matches_handle(&file)
            || stamp.mode != original.mode
            || stamp.len != source.len() as u64
        {
            return Err(Error::WriteFailed);
        }
        Ok(stamp)
    }

    fn publish(&mut self, target: &Location<'_>) -> Result<()> {
        self.dir
            .rename(STAGED_FILE, target.dir(), target.name)
            .map_err(|_| Error::WriteFailed)?;
        self.file_id = None;
        Ok(())
    }
}

impl Drop for Stage<'_> {
    fn drop(&mut self) {
        if let Some(id) = self.file_id
            && self
                .dir
                .symlink_metadata(STAGED_FILE)
                .is_ok_and(|meta| meta.is_file() && identity(&meta) == id)
        {
            let _ = self.dir.remove_file(STAGED_FILE);
        }
        if self
            .parent
            .symlink_metadata(&self.name)
            .is_ok_and(|meta| meta.is_dir() && identity(&meta) == self.id)
        {
            let _ = self.parent.remove_dir(&self.name);
        }
    }
}

/// `approved` verifies the workspace identity on the blocking worker.
/// `authorize` checks live caller permission without disk I/O. Its permit
/// stays alive through rename so revocation cannot finish before publication.
pub(crate) fn save<Permit>(
    root: &Dir,
    path: &str,
    baseline: &str,
    source: &str,
    approved: impl FnOnce(&Dir) -> bool,
    authorize: impl FnOnce() -> Option<Permit>,
) -> Result<String> {
    if !allowed(path) {
        return Err(Error::Unavailable);
    }
    text_allowed(source.as_bytes())?;
    plain_text(source)?;
    let root_id = identity(&root.dir_metadata().map_err(|_| Error::Unavailable)?);
    let target = Location::open(root, root_id, path).map_err(|_| Error::Conflict)?;
    let mut bytes = Vec::new();
    let (_original_file, original) = target.sample(&mut bytes).map_err(|_| Error::Conflict)?;
    let original_digest = original.digest(root_id, target.parent_id, path, &bytes);
    if token(original_digest) != baseline {
        return Err(Error::Conflict);
    }
    text_allowed(&bytes)?;
    plain_text(std::str::from_utf8(&bytes).map_err(|_| Error::UnsupportedText)?)?;
    // Never bypass a read-only owner's mode or carry privileged mode bits to
    // a new inode containing caller-supplied bytes.
    #[cfg(windows)]
    if _original_file.metadata().map_err(|_| Error::WriteFailed)?.permissions().readonly() {
        return Err(Error::WriteFailed);
    }
    #[cfg(unix)]
    if original.mode & 0o7000 != 0 || original.mode & 0o200 == 0 {
        return Err(Error::WriteFailed);
    }
    let mut stage = Stage::open(target.dir(), #[cfg(unix)] original.uid)?;
    let replacement = stage.write(original, source)?;

    let _serial = PUBLICATION.lock().map_err(|_| Error::WriteFailed)?;
    let current = relocate(root, root_id, path, target.parent_id)?;
    let (_current_file, now) = current.sample(&mut bytes).map_err(|_| Error::Conflict)?;
    if now != original
        || now
            .digest(root_id, current.parent_id, path, &bytes)
            .as_ref()
            != original_digest.as_ref()
    {
        return Err(Error::Conflict);
    }
    if !approved(root) {
        return Err(Error::AuthorizationLost);
    }
    let current = relocate(root, root_id, path, target.parent_id)?;
    if stamp_at(&stage.dir, STAGED_FILE).ok() != Some(replacement) {
        return Err(Error::WriteFailed);
    }
    current.check(now)?;
    let permit = authorize().ok_or(Error::AuthorizationLost)?;
    #[cfg(test)]
    run_before_publish_hook(root_id);
    let publication = stage.publish(&current);
    drop(permit);
    publication?;

    // Rename itself changes ctime. Observe the published inode and bytes before
    // issuing a revision that identifies this save. Do not attribute an
    // intervening change to this caller if we cannot verify the publication.
    let (_published_file, published) = current
        .sample(&mut bytes)
        .map_err(|_| Error::PublicationUncertain)?;
    if published != (Stamp { changed: published.changed, ..replacement })
        || bytes != source.as_bytes()
    {
        return Err(Error::PublicationUncertain);
    }
    relocate(root, root_id, path, target.parent_id)
        .and_then(|current| current.check(published))
        .map_err(|_| Error::PublicationUncertain)?;
    Ok(token(published.digest(root_id, target.parent_id, path, &bytes)))
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        os::unix::fs::{PermissionsExt as _, symlink},
        sync::{Barrier, mpsc},
        thread,
    };

    use cap_std::ambient_authority;
    use tempfile::{TempDir, tempdir};

    use super::*;

    fn workspace() -> (TempDir, Dir) {
        let path = tempdir().unwrap();
        let root = Dir::open_ambient_dir(path.path(), ambient_authority()).unwrap();
        (path, root)
    }

    fn save(
        root: &Dir,
        path: &str,
        baseline: &str,
        source: &str,
        approved: impl FnOnce(&Dir) -> bool,
    ) -> Result<String> {
        super::save(root, path, baseline, source, approved, || Some(()))
    }

    #[test]
    fn publishes_exact_bytes_permissions_and_a_reusable_revision() {
        let (path, root) = workspace();
        let file = path.path().join("source.txt");
        let original = "\u{feff}one\r\ntwo\nthree\r";
        let edited = "\u{feff}one\r\nnew\nthree\r";
        fs::write(&file, original).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o751)).unwrap();

        let baseline = read(&root, "source.txt").unwrap();
        assert_eq!(baseline.source, original);
        let saved = save(&root, "source.txt", &baseline.revision, edited, |_| true).unwrap();
        assert_ne!(saved, baseline.revision);
        assert_eq!(fs::read(&file).unwrap(), edited.as_bytes());
        assert_eq!(
            fs::metadata(&file).unwrap().permissions().mode() & 0o7777,
            0o751
        );
        assert_eq!(read(&root, "source.txt").unwrap().revision, saved);
        save(&root, "source.txt", &saved, "", |_| true).unwrap();
        assert_eq!(fs::read(&file).unwrap(), b"");
    }

    #[test]
    fn identical_bytes_at_a_replaced_path_are_not_the_same_revision() {
        let (path, root) = workspace();
        let file = path.path().join("source.txt");
        fs::write(&file, "same").unwrap();
        let baseline = read(&root, "source.txt").unwrap();
        fs::rename(&file, path.path().join("original.txt")).unwrap();
        fs::write(&file, "same").unwrap();
        assert_ne!(
            read(&root, "source.txt").unwrap().revision,
            baseline.revision
        );
        assert_eq!(
            save(&root, "source.txt", &baseline.revision, "draft", |_| true),
            Err(Error::Conflict)
        );
        assert_eq!(fs::read_to_string(&file).unwrap(), "same");
    }

    #[test]
    fn refuses_in_place_lost_update_and_does_not_recreate_deleted_file() {
        let (path, root) = workspace();
        let file = path.path().join("source.txt");
        fs::write(&file, "base").unwrap();
        let baseline = read(&root, "source.txt").unwrap();
        fs::write(&file, "live").unwrap();
        assert_eq!(
            save(&root, "source.txt", &baseline.revision, "draft", |_| true),
            Err(Error::Conflict)
        );
        assert_eq!(fs::read_to_string(&file).unwrap(), "live");

        fs::remove_file(&file).unwrap();
        assert_eq!(
            save(&root, "source.txt", &baseline.revision, "draft", |_| true),
            Err(Error::Conflict)
        );
        assert!(!file.exists());
    }

    #[test]
    fn concurrent_saves_with_one_baseline_publish_only_the_winner() {
        let (_path, root) = workspace();
        root.write("source.txt", "base").unwrap();
        let baseline = read(&root, "source.txt").unwrap();
        let start = Barrier::new(2);
        let [(one, a), (two, b)] = thread::scope(|scope| {
            let results = ["left draft", "right draft"].map(|draft| {
                let (root, revision, start) = (&root, baseline.revision.as_str(), &start);
                scope.spawn(move || {
                    start.wait();
                    (draft, save(root, "source.txt", revision, draft, |_| true))
                })
            });
            results.map(|writer| writer.join().unwrap())
        });
        let (source, revision) = match (a, b) {
            (Ok(revision), Err(Error::Conflict)) => (one, revision),
            (Err(Error::Conflict), Ok(revision)) => (two, revision),
            outcomes => panic!("expected one winner, got {outcomes:?}"),
        };
        let current = read(&root, "source.txt").unwrap();
        assert_eq!(current.source, source);
        assert_eq!(current.revision, revision);
    }

    #[test]
    fn lost_approval_during_save_does_not_publish() {
        let (path, root) = workspace();
        root.write("source.txt", "base").unwrap();
        let baseline = read(&root, "source.txt").unwrap();
        let (entered, staged) = mpsc::sync_channel(0);
        let (release, approved) = mpsc::sync_channel(0);
        thread::scope(|scope| {
            let root = &root;
            let worker = scope.spawn(move || {
                save(root, "source.txt", &baseline.revision, "draft", |dir| {
                    entered.send(()).unwrap();
                    assert_eq!(
                        identity(&dir.dir_metadata().unwrap()),
                        identity(&root.dir_metadata().unwrap())
                    );
                    approved.recv().unwrap()
                })
            });
            staged.recv().unwrap();
            let current = root.read_to_string("source.txt").unwrap();
            release.send(false).unwrap();
            assert_eq!(current, "base");
            assert_eq!(worker.join().unwrap(), Err(Error::AuthorizationLost));
        });
        assert_eq!(root.read_to_string("source.txt").unwrap(), "base");
        assert_eq!(fs::read_dir(path.path()).unwrap().count(), 1);
    }

    #[test]
    fn rechecks_the_destination_after_delayed_approval() {
        let (path, root) = workspace();
        fs::create_dir(path.path().join("src")).unwrap();
        root.write("src/source.txt", "base").unwrap();
        let baseline = read(&root, "src/source.txt").unwrap();
        let result = save(&root, "src/source.txt", &baseline.revision, "draft", |_| {
            fs::rename(path.path().join("src"), path.path().join("moved")).unwrap();
            fs::create_dir(path.path().join("src")).unwrap();
            root.write("src/source.txt", "new directory").unwrap();
            true
        });
        assert_eq!(result, Err(Error::Conflict));
        assert_eq!(
            root.read_to_string("src/source.txt").unwrap(),
            "new directory"
        );
        assert_eq!(root.read_to_string("moved/source.txt").unwrap(), "base");
    }

    #[test]
    fn rechecks_an_in_place_edit_after_delayed_approval() {
        let (_path, root) = workspace();
        root.write("source.txt", "base").unwrap();
        let baseline = read(&root, "source.txt").unwrap();
        let result = save(&root, "source.txt", &baseline.revision, "draft", |_| {
            root.write("source.txt", "external writer").unwrap();
            true
        });
        assert_eq!(result, Err(Error::Conflict));
        assert_eq!(
            root.read_to_string("source.txt").unwrap(),
            "external writer"
        );
    }

    #[test]
    fn rejects_links_protected_paths_and_credentials_for_editing() {
        let (path, root) = workspace();
        let outside = tempdir().unwrap();
        fs::write(outside.path().join("file.txt"), "private").unwrap();
        symlink(outside.path(), path.path().join("linked")).unwrap();
        symlink(
            outside.path().join("file.txt"),
            path.path().join("link.txt"),
        )
        .unwrap();
        root.write("source.txt", "base").unwrap();
        fs::hard_link(path.path().join("source.txt"), path.path().join("hard.txt")).unwrap();
        root.write("credentials.txt", "private").unwrap();
        root.create_dir_all(".local/handoffs").unwrap();
        root.write(".local/handoffs/visible.txt", "generated")
            .unwrap();
        let secret = "-----BEGIN PRIVATE KEY-----\n";
        root.write("notes.txt", secret).unwrap();
        for path in [
            "../file.txt",
            "linked/file.txt",
            "link.txt",
            "hard.txt",
            "credentials.txt",
            ".local/handoffs/visible.txt",
            "notes.txt",
        ] {
            assert_eq!(read(&root, path).err(), Some(Error::Unavailable), "{path}");
            assert!(
                save(&root, path, "stale", "draft", |_| true).is_err(),
                "{path}"
            );
        }
        root.write("ordinary.txt", "base").unwrap();
        let baseline = read(&root, "ordinary.txt").unwrap();
        assert_eq!(
            save(&root, "ordinary.txt", &baseline.revision, secret, |_| true),
            Err(Error::Unavailable)
        );
        assert_eq!(root.read_to_string("ordinary.txt").unwrap(), "base");
    }

    #[test]
    fn refuses_non_text_and_reads_at_most_one_mebibyte() {
        let (_path, root) = workspace();
        root.write("invalid.txt", [0xff]).unwrap();
        root.write("binary.txt", b"abc\0xyz").unwrap();
        assert_eq!(
            read(&root, "invalid.txt").err(),
            Some(Error::UnsupportedText)
        );
        assert_eq!(
            read(&root, "binary.txt").err(),
            Some(Error::UnsupportedText)
        );
        let mut limit = "a".repeat(MAX_SOURCE_BYTES);
        root.write("source.txt", &limit).unwrap();
        let baseline = read(&root, "source.txt").unwrap();
        assert_eq!(baseline.source, limit);
        limit.push('a');
        assert_eq!(
            save(&root, "source.txt", &baseline.revision, &limit, |_| true),
            Err(Error::UnsupportedText)
        );
        assert_eq!(root.read_to_string("source.txt").unwrap(), baseline.source);
        root.write("source.txt", &limit).unwrap();
        assert_eq!(
            read(&root, "source.txt").err(),
            Some(Error::UnsupportedText)
        );
    }

    #[test]
    fn does_not_replace_read_only_or_privileged_mode_files() {
        let (path, root) = workspace();
        let file = path.path().join("source.txt");
        fs::write(&file, "base").unwrap();
        for mode in [0o444, 0o4755] {
            fs::set_permissions(&file, fs::Permissions::from_mode(mode)).unwrap();
            let baseline = read(&root, "source.txt").unwrap();
            assert_eq!(
                save(&root, "source.txt", &baseline.revision, "draft", |_| true),
                Err(Error::WriteFailed)
            );
            assert_eq!(fs::read_to_string(&file).unwrap(), "base");
        }
    }
}
