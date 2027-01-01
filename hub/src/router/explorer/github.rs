use super::{Manager, Path, Reply, error, tree};
use cap_fs_ext::DirExt as _;
use cap_std::fs::Dir;
use std::io::ErrorKind;

pub(super) fn lookup(manager: &Manager, project: &str) -> Reply {
    match repository(manager, project) {
        Some(repo) => Reply::Github { repository: repo },
        None => error("No GitHub remote was found for this workspace."),
    }
}

// Search only inside the registered workspace, including nested repositories.
// Never follow a gitdir redirect, config include or symlink from the checkout.
fn repository(manager: &Manager, project: &str) -> Option<String> {
    let root = manager.terminal_workspace(project)?;
    let mut dir = manager.workspace(root)?;
    let mut git = git_dir(&dir)?;
    for part in Path::new(project).strip_prefix(root).ok()?.components() {
        let std::path::Component::Normal(name) = part else {
            return None;
        };
        dir = dir.open_dir_nofollow(name).ok()?;
        if let Some(nested) = git_dir(&dir)? {
            git = Some(nested);
        }
    }
    let bytes = tree::git_control(&git?, "config", 256 * 1024)?;
    configured_remote(std::str::from_utf8(&bytes).ok()?).map(str::to_owned)
}

fn git_dir(dir: &Dir) -> Option<Option<Dir>> {
    match dir.open_dir_nofollow(".git") {
        Ok(git) => Some(Some(git)),
        Err(e) if e.kind() == ErrorKind::NotFound => Some(None),
        Err(_) => None,
    }
}

fn configured_remote(config: &str) -> Option<&str> {
    let mut remote = None;
    let mut fallback = None;
    let mut ambiguous = false;
    for line in config.trim_start_matches('\u{feff}').lines() {
        let line = line.trim();
        if line.starts_with('[') {
            remote = line.split_once(']').and_then(|(section, _)| {
                let (kind, name) = section[1..].trim().split_once(char::is_whitespace)?;
                kind.eq_ignore_ascii_case("remote")
                    .then(|| name.trim().trim_matches('"'))
            });
        } else if let Some(name) = remote
            && let Some((key, value)) = line.split_once('=')
            && key.trim().eq_ignore_ascii_case("url")
            && let Some(repo) = github_path(value.trim().trim_matches('"'))
        {
            if name == "origin" {
                return Some(repo);
            }
            ambiguous |= fallback.is_some_and(|other| other != repo);
            fallback = Some(repo);
        }
    }
    fallback.filter(|_| !ambiguous)
}

fn github_path(remote: &str) -> Option<&str> {
    let path = [
        "https://github.com/",
        "git@github.com:",
        "ssh://git@github.com/",
        "git://github.com/",
        "ssh://git@ssh.github.com:443/",
    ]
    .iter()
    .find_map(|prefix| {
        remote
            .get(..prefix.len())?
            .eq_ignore_ascii_case(prefix)
            .then(|| &remote[prefix.len()..])
    })?
    .trim_end_matches('/');
    let repo = path.strip_suffix(".git").unwrap_or(path);
    omp_core::explorer::github_repository(repo).then_some(repo)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn github_prefers_origin_and_never_returns_credentials_or_arbitrary_hosts() {
        let other = "[remote \"upstream\"]\n url = ssh://git@github.com/Org/other.git\n";
        assert_eq!(configured_remote(other), Some("Org/other"));
        for remote in [
            "https://github.com/Org/My.Repo/",
            "git@github.com:Org/My.Repo.git",
            "ssh://git@github.com/Org/My.Repo.git",
        ] {
            let config = format!("{other}[remote \"origin\"]\n url = {remote}\n");
            assert_eq!(configured_remote(&config), Some("Org/My.Repo"));
        }
        for remote in [
            "https://github.com.example.org/a/b",
            "https://user:secret@github.com/a/b",
            "https://github.com/a/..",
            "git@github.com:Org/a/b",
            "https://github.com/a/b?token=redacted",
            "git@gitlab.com:Org/repo.git",
        ] {
            assert_eq!(github_path(remote), None);
        }
        assert_eq!(
            configured_remote(&format!(
                "{other}[remote \"fork\"]\nurl=git@github.com:a/b.git"
            )),
            None
        );
    }
}
