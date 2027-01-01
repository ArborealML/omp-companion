use std::{collections::VecDeque, io};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use cap_fs_ext::{DirExt, MetadataExt};
use cap_std::fs::Dir;

use super::{Entry, Reply};
use crate::{files, sessions};

const PAGE_SIZE: usize = 128;
const MAX_DIRECTORY_ENTRIES: usize = 8_192;
const MAX_SEARCH_ENTRIES: usize = 32_768;
const MAX_SEARCH_DEPTH: usize = 24;
const MAX_QUERY_BYTES: usize = 1024;

pub fn allowed(path: &str) -> bool {
    files::safe_relative_path(path, files::Access::Explorer)
}

pub fn publishable(bytes: &[u8]) -> bool {
    bytes.len() <= files::MAX_FILE_BYTES && !files::contains_credentials(bytes)
}

pub fn bytes(root: &Dir, path: &str) -> Option<Vec<u8>> {
    // The shared reader applies the same size and credential policy as publishable.
    files::preview_bytes(root, path, files::Access::Explorer).ok()
}

pub fn bytes_limited(root: &Dir, path: &str, limit: u64) -> Option<Vec<u8>> {
    if !allowed(path) {
        return None;
    }
    let (parent, name) = sessions::project_parent(root, path)?;
    let bytes = files::bounded_file(parent.as_ref().unwrap_or(root), name, limit)?;
    publishable(&bytes).then_some(bytes)
}

/// Internal Git rules only. Never forward these bytes in a workspace reply.
pub fn git_control(dir: &Dir, name: &str, limit: u64) -> Option<Vec<u8>> {
    match name {
        ".gitignore" | ".gitattributes" | "exclude" | "attributes" | "config"
        | "config.worktree" => files::bounded_file(dir, name, limit),
        _ => None,
    }
}

pub fn open(root: &Dir, path: &str) -> Reply {
    let bytes = match files::preview_bytes(root, path, files::Access::Explorer) {
        Ok(bytes) => bytes,
        Err(files::PreviewError::TooLarge) => {
            return Reply::Error {
                message: files::LARGE_PREVIEW.into(),
            };
        }
        Err(files::PreviewError::Unavailable) => return unavailable(),
    };
    Reply::File {
        path: path.to_owned(),
        mime: files::file_mime(&bytes).to_owned(),
        revision: sessions::image_blob_id(&bytes),
        data: STANDARD.encode(bytes),
    }
}

pub fn list(root: &Dir, dir: &str, offset: usize) -> Reply {
    let opened;
    let handle = if dir.is_empty() {
        root
    } else if directory_allowed(dir)
        && let Some(handle) = open_directory(root, dir)
    {
        opened = handle;
        &opened
    } else {
        return unavailable();
    };
    let mut remaining = MAX_DIRECTORY_ENTRIES;
    let Ok(mut scan) = scan_children(handle, dir, None, &mut remaining) else {
        return unavailable();
    };
    sort_children(&mut scan.entries);
    page(scan.entries, offset, scan.truncated)
}

pub fn find(root: &Dir, query: &str, offset: usize) -> Reply {
    if query.len() > MAX_QUERY_BYTES {
        return Reply::Error {
            message: "The search is too long.".into(),
        };
    }
    let query = query.trim();
    if query.is_empty() {
        return page(Vec::new(), offset, false);
    }
    let query = query.to_lowercase();
    let mut pending = VecDeque::from([(String::new(), 0)]);
    let mut remaining = MAX_SEARCH_ENTRIES;
    let mut matches = Vec::new();
    let mut truncated = false;
    // Visit shallow directories first. Open only one directory at a time rather
    // than holding a file descriptor for every directory waiting to be searched.
    while let Some((path, depth)) = pending.pop_front() {
        if remaining == 0 {
            truncated = true;
            break;
        }
        let opened;
        let dir = if path.is_empty() {
            root
        } else if let Some(dir) = open_directory(root, &path) {
            opened = dir;
            &opened
        } else {
            truncated = true;
            continue;
        };
        let Ok(mut scan) = scan_children(dir, &path, Some(&query), &mut remaining) else {
            truncated = true;
            continue;
        };
        truncated |= scan.truncated;
        matches.extend(scan.entries.extract_if(.., |entry| !entry.directory));
        if depth < MAX_SEARCH_DEPTH {
            scan.entries.sort_unstable_by(|a, b| a.path.cmp(&b.path));
            pending.extend(
                scan.entries
                    .into_iter()
                    .map(|entry| (entry.path, depth + 1)),
            );
        } else if !scan.entries.is_empty() {
            truncated = true;
        }
    }
    matches.sort_unstable_by(|a, b| a.path.cmp(&b.path));
    page(matches, offset, truncated)
}

fn unavailable() -> Reply {
    Reply::Error {
        message: "This workspace item is unavailable.".into(),
    }
}

/// Generated-output lanes are for file access, not working directories.
pub fn agent_directory(path: &str) -> bool {
    !path.starts_with('.') && allowed(path)
}

pub fn directory_allowed(path: &str) -> bool {
    allowed(path) || lane_directory(path)
}

fn lane_directory(path: &str) -> bool {
    matches!(path, ".artifacts" | ".local")
        || path
            .strip_prefix(".local/")
            .is_some_and(|folder| !folder.contains('/') && files::local_folder(folder))
}

fn open_directory(root: &Dir, path: &str) -> Option<Dir> {
    let (parent, name) = sessions::project_parent(root, path)?;
    parent.as_ref().unwrap_or(root).open_dir_nofollow(name).ok()
}

fn sort_children(entries: &mut [Entry]) {
    entries.sort_unstable_by(|a, b| {
        b.directory
            .cmp(&a.directory)
            .then_with(|| a.path.cmp(&b.path))
    });
}

fn page(entries: Vec<Entry>, offset: usize, truncated: bool) -> Reply {
    let more = entries.len().saturating_sub(offset) > PAGE_SIZE;
    Reply::Entries {
        entries: entries.into_iter().skip(offset).take(PAGE_SIZE).collect(),
        more,
        truncated,
    }
}

#[derive(Default)]
struct Scan {
    entries: Vec<Entry>,
    truncated: bool,
}

fn scan_children(
    dir: &Dir,
    base: &str,
    query: Option<&str>,
    remaining: &mut usize,
) -> io::Result<Scan> {
    let mut scan = Scan::default();

    let mut path = base.to_owned();
    if !base.is_empty() {
        path.push('/');
    }
    let prefix_len = path.len();
    for (index, next) in dir.entries()?.enumerate() {
        if *remaining == 0 || index == MAX_DIRECTORY_ENTRIES {
            // Directory iteration has no defined order. A partial directory would
            // make offsets depend on the filesystem's enumeration order.
            return Ok(Scan {
                truncated: true,
                ..Default::default()
            });
        }
        *remaining -= 1;
        let Ok(entry) = next else {
            scan.truncated = true;
            continue;
        };
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        path.truncate(prefix_len);
        path.push_str(name);
        let file_allowed = allowed(&path);
        if !file_allowed && !lane_directory(&path) {
            continue;
        }
        let Ok(kind) = entry.file_type() else {
            scan.truncated = true;
            continue;
        };
        let directory = kind.is_dir();
        if !directory {
            if !kind.is_file() || !file_allowed || query.is_some_and(|q| !matches_path(&path, q)) {
                continue;
            }
            match dir.symlink_metadata(name) {
                Ok(meta) if meta.is_file() && meta.nlink() == 1 => {}
                Ok(_) => continue,
                Err(_) => {
                    scan.truncated = true;
                    continue;
                }
            }
        }
        scan.entries.push(Entry {
            path: path.clone(),
            directory,
        });
    }
    Ok(scan)
}

fn matches_path(path: &str, query: &str) -> bool {
    path.contains(query)
        || (path.chars().any(char::is_uppercase) && path.to_lowercase().contains(query))
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        path::PathBuf,
        sync::atomic::{AtomicUsize, Ordering},
    };

    use super::*;

    struct Scratch(PathBuf);

    impl Scratch {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let path = fs::canonicalize(std::env::temp_dir())
                .unwrap()
                .join(format!(
                    "omp-explorer-{}-{}",
                    std::process::id(),
                    NEXT.fetch_add(1, Ordering::Relaxed)
                ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }

        fn file(&self, path: &str, content: &[u8]) {
            let path = self.0.join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, content).unwrap();
        }

        fn open(&self) -> Dir {
            files::open_root(&self.0).unwrap()
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn entries(reply: Reply) -> (Vec<String>, bool, bool) {
        let Reply::Entries {
            entries,
            more,
            truncated,
        } = reply
        else {
            panic!("expected workspace entries, got {reply:?}");
        };
        (
            entries.into_iter().map(|entry| entry.path).collect(),
            more,
            truncated,
        )
    }

    #[test]
    fn explorer_git_controls_are_single_names_and_respect_read_budgets() {
        let scratch = Scratch::new();
        scratch.file(".gitignore", b"out/\n");
        scratch.file("a.txt", b"draft");
        let dir = scratch.open();
        assert_eq!(git_control(&dir, ".gitignore", 5).unwrap(), b"out/\n");
        assert!(git_control(&dir, ".gitignore", 4).is_none());
        assert!(git_control(&dir, "./.gitignore", 5).is_none());
        assert!(git_control(&dir, "a.txt", 5).is_none());
        assert!(bytes_limited(&dir, "a.txt", 4).is_none());
        assert_eq!(bytes_limited(&dir, "a.txt", 5).unwrap(), b"draft");
    }

    #[test]
    fn explorer_policy_lists_only_approved_paths_and_opens_literal_names() {
        let scratch = Scratch::new();
        for path in [
            "src/hash#%2F.txt",
            "src/credentials.json",
            "ignored.md",
            ".gitignore",
            ".artifacts/report.png",
            ".artifacts/.hidden.md",
            ".local/artifacts/plot.png",
            ".local/handoffs/draft.md",
            ".local/docs/draft.md",
            ".local/private/leak.md",
            ".local/Share/draft.md",
            ".local/direct.txt",
            ".local/.hidden/draft.md",
        ] {
            scratch.file(
                path,
                if path == ".gitignore" {
                    b"ignored.md"
                } else {
                    b"abc"
                },
            );
        }
        scratch.file("src/multi.txt", b"abc");
        fs::hard_link(
            scratch.0.join("src/multi.txt"),
            scratch.0.join("src/hard.txt"),
        )
        .unwrap();
        scratch.file("src/private.txt", b"-----BEGIN PRIVATE KEY-----\nexample");
        fs::File::create(scratch.0.join("oversized.bin"))
            .unwrap()
            .set_len(files::MAX_FILE_BYTES as u64 + 1)
            .unwrap();
        let root = scratch.open();
        assert_eq!(
            entries(list(&root, "", 0)).0,
            [".artifacts", ".local", "src", "ignored.md", "oversized.bin"]
        );
        assert_eq!(
            entries(list(&root, ".local", 0)).0,
            [".local/artifacts", ".local/docs", ".local/handoffs"]
        );
        assert_eq!(
            entries(list(&root, "src", 0)).0,
            ["src/hash#%2F.txt", "src/private.txt"]
        );
        assert_eq!(
            entries(find(&root, "DRAFT.MD", 0)).0,
            [".local/docs/draft.md", ".local/handoffs/draft.md"]
        );
        assert_eq!(entries(find(&root, "src/HASH", 0)).0, ["src/hash#%2F.txt"]);
        for path in [
            "../outside",
            "src//file",
            "src/credentials.json",
            "src/.git/config",
            ".local/Share/draft.md",
            ".local/direct.txt",
            ".local/.hidden/draft.md",
            ".local/private/leak.md",
            ".artifacts/.hidden.md",
        ] {
            assert!(!allowed(path), "{path}");
            assert!(bytes(&root, path).is_none(), "{path}");
            assert!(matches!(open(&root, path), Reply::Error { .. }), "{path}");
        }
        for path in ["src/private.txt", "src/hard.txt", "oversized.bin"] {
            assert!(bytes(&root, path).is_none(), "{path}");
        }
        assert!(matches!(
            list(&root, ".local/private", 0),
            Reply::Error { .. }
        ));
        assert!(!publishable(b"-----BEGIN PRIVATE KEY-----\nexample"));
        assert_eq!(
            open(&root, "src/hash#%2F.txt"),
            Reply::File {
                path: "src/hash#%2F.txt".into(),
                mime: "text/plain".into(),
                data: "YWJj".into(),
                revision: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad".into(),
            }
        );
    }

    #[test]
    fn project_notes_alone_make_local_browsable_and_searchable() {
        let scratch = Scratch::new();
        let path = ".local/migration-plan/working/06/art-pipeline.md";
        scratch.file(path, b"art");
        let root = scratch.open();
        assert_eq!(entries(list(&root, "", 0)).0, [".local"]);
        assert_eq!(
            entries(list(&root, ".local", 0)).0,
            [".local/migration-plan"]
        );
        assert_eq!(
            entries(list(&root, ".local/migration-plan", 0)).0,
            [".local/migration-plan/working"]
        );
        assert_eq!(entries(find(&root, "art-pipeline", 0)).0, [path]);
        assert!(matches!(open(&root, path), Reply::File { data, .. } if data == "YXJ0"));
    }

    #[cfg(unix)]
    #[test]
    fn explorer_does_not_follow_links() {
        use std::os::unix::fs::symlink;

        let scratch = Scratch::new();
        scratch.file("real/notes.txt", b"notes");
        symlink("real", scratch.0.join("alias")).unwrap();
        symlink("real", scratch.0.join(".artifacts")).unwrap();
        symlink("real/notes.txt", scratch.0.join("shortcut.txt")).unwrap();
        let root = scratch.open();
        assert_eq!(entries(list(&root, "", 0)).0, ["real"]);
        assert_eq!(entries(find(&root, "txt", 0)).0, ["real/notes.txt"]);
        assert!(matches!(list(&root, "alias", 0), Reply::Error { .. }));
        for path in ["alias/notes.txt", ".artifacts/notes.txt", "shortcut.txt"] {
            assert!(bytes(&root, path).is_none(), "{path}");
        }
    }

    #[test]
    fn explorer_pages_are_sorted_without_overlapping_or_claiming_truncation() {
        let scratch = Scratch::new();
        let paths: Vec<_> = (0..=PAGE_SIZE)
            .map(|i| format!("item-{i:03}.txt"))
            .collect();
        for path in paths.iter().rev() {
            scratch.file(path, b"");
        }
        let root = scratch.open();
        for reply in [list(&root, "", 0), find(&root, "item-", 0)] {
            let (first, more, truncated) = entries(reply);
            assert_eq!(first, paths[..PAGE_SIZE]);
            assert!(more && !truncated);
        }
        for reply in [list(&root, "", PAGE_SIZE), find(&root, "item-", PAGE_SIZE)] {
            let (last, more, truncated) = entries(reply);
            assert_eq!(last, paths[PAGE_SIZE..]);
            assert!(!more && !truncated);
        }
        for reply in [
            list(&root, "", usize::MAX),
            find(&root, "item-", usize::MAX),
        ] {
            assert_eq!(entries(reply), (vec![], false, false));
        }
    }

    #[test]
    fn explorer_reports_limits_without_returning_unordered_partial_directories() {
        let scratch = Scratch::new();
        scratch.file("a.txt", b"");
        scratch.file("b.txt", b"");
        let root = scratch.open();
        let capped = scan_children(&root, "", None, &mut 1).unwrap();
        assert!(capped.truncated && capped.entries.is_empty());
        let complete = scan_children(&root, "", None, &mut 2).unwrap();
        assert!(!complete.truncated && complete.entries.len() == 2);

        let deep = format!("{}a.txt", "deep/".repeat(MAX_SEARCH_DEPTH + 1));
        scratch.file(&deep, b"");
        assert_eq!(
            entries(find(&root, "a.txt", 0)),
            (vec!["a.txt".into()], false, true)
        );
    }
}
