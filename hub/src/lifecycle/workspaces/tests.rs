use std::os::unix::fs::{PermissionsExt, symlink};

use super::*;
use crate::lifecycle::{Manager, OWNER_DIR, ProjectConfig};

struct Fixture {
    _temp: tempfile::TempDir,
    root: PathBuf,
    profile: PathBuf,
    primary: PathBuf,
    home: PathBuf,
    file: PathBuf,
    launcher: PathBuf,
}

impl Fixture {
    fn new() -> io::Result<Self> {
        let temp = tempfile::Builder::new()
            .prefix("omp-workspaces-")
            .tempdir()?;
        let root = fs::canonicalize(temp.path())?;
        let profile = root.join("private/profile");
        let primary = root.join("private/catalog/sessions");
        let home = root.join("home");
        fs::create_dir_all(profile.join("companion"))?;
        fs::set_permissions(&profile, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(profile.join("companion"), fs::Permissions::from_mode(0o700))?;
        fs::create_dir_all(primary.join(OWNER_DIR))?;
        fs::create_dir(&home)?;
        let file = profile.join("companion").join(FILE);
        write_private(&file, b"[]\n")?;
        let launcher = root.join("omp");
        fs::write(
            &launcher,
            "#!/bin/sh\nprintf '{\"result\":\"started\"}\\n'\n",
        )?;
        fs::set_permissions(&launcher, fs::Permissions::from_mode(0o700))?;
        Ok(Self {
            _temp: temp,
            root,
            profile,
            primary,
            home,
            file,
            launcher,
        })
    }

    fn manager_at(&self, file: PathBuf) -> io::Result<Manager> {
        Manager::configure(
            Some(&self.primary),
            None,
            self.launcher.clone(),
            self.profile.clone(),
            ProjectConfig::Registry {
                file,
                primary: self.primary.clone(),
                home: Some(self.home.clone()),
            },
        )?
        .ok_or_else(|| io::Error::other("Registry management was disabled"))
    }

    fn manager(&self) -> io::Result<Manager> {
        self.manager_at(self.file.clone())
    }

    fn dir(&self, relative: &str) -> io::Result<PathBuf> {
        let path = self.root.join(relative);
        fs::create_dir_all(&path)?;
        Ok(path)
    }
}

fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?
        .write_all(bytes)
}

fn add(manager: &Manager, project: &Path) -> Manager {
    manager
        .change_workspace(project.to_str().unwrap(), true, || true)
        .unwrap()
}

#[test]
fn explorer_launch_preserves_the_root_and_rechecks_both_directories() -> io::Result<()> {
    let f = Fixture::new()?;
    let root = f.dir("home/project")?;
    let child = f.dir("home/project/components/chat ui")?;
    let root = root.to_str().unwrap();
    let cwd = child.to_str().unwrap();
    let manager = add(&f.manager()?, Path::new(root));
    let prepare = |path| manager.prepare_folder(root, path, || true);
    symlink(&child, Path::new(root).join("alias"))?;
    fs::write(Path::new(root).join("file"), "test")?;
    for path in ["", ".", "..", "../project", "/tmp", "components/..", ".local/x/y", "alias", "file"] {
        assert!(prepare(path).is_err(), "{path}");
    }
    assert!(manager.prepare_folder(root, "components", || false).is_err());
    let first_check = std::cell::Cell::new(true);
    assert!(
        manager.stage_folder(root, "components", || first_check.replace(false)).is_err()
    );
    let staged = manager.stage_folder(root, "components", || true).unwrap();
    assert!(staged.commit(|| false).is_err());
    assert!(f.manager()?.folder_roots().is_empty());
    let (updated, actual) = prepare("components/chat ui").unwrap();
    let updated = updated.unwrap();
    assert_eq!(actual, cwd);
    assert_eq!(updated.projects(), [root]);
    assert_eq!(updated.folder_roots()[cwd], root);
    let reloaded = f.manager()?;
    assert!(reloaded.workspace(cwd).is_some());
    assert!(reloaded.approved_project(child.parent().unwrap().to_str().unwrap()).is_none());
    let revoked = reloaded.change_workspace(root, false, || true).unwrap();
    assert!(revoked.workspace(cwd).is_none());
    assert!(f.manager()?.approved_project(cwd).is_none());
    let reapproved = add(&revoked, Path::new(root));
    fs::rename(&child, child.with_file_name("old"))?;
    fs::create_dir(&child)?;
    assert!(updated.workspace(cwd).is_none());
    assert!(f.manager()?.approved_project(cwd).is_none());
    assert!(reapproved.projects().contains(&root.to_owned()));
    Ok(())
}

#[test]
fn persists_exact_paths_and_keeps_an_empty_registry_enabled() -> io::Result<()> {
    let fixture = Fixture::new()?;
    let project = fixture.dir("home/my project")?;
    let path = project.to_str().unwrap();
    let first = fixture.manager()?;
    let initial_revision = first.workspace_revision().unwrap();
    assert!(first.projects().is_empty());

    let added = first
        .change_workspace("~/my project", true, || true)
        .unwrap();
    assert_eq!(added.projects(), [path]);
    assert_ne!(added.workspace_revision(), Some(initial_revision));
    assert!(added.workspace(path).is_some());
    assert!(first.workspace(path).is_none());
    assert_eq!(fs::metadata(&fixture.file)?.mode() & 0o777, 0o600);
    assert_eq!(fixture.manager()?.projects(), [path]);

    fs::write(project.join("keep"), "still here")?;
    let removed = added.change_workspace(path, false, || true).unwrap();
    assert!(removed.workspace(path).is_none());
    assert_eq!(fs::read_to_string(project.join("keep"))?, "still here");
    assert_eq!(fs::read(&fixture.file)?, b"[]\n");
    let reopened = fixture.manager()?;
    assert!(reopened.projects().is_empty());
    assert!(reopened.workspace_revision().is_some());
    Ok(())
}

#[test]
fn rejects_aliases_unsafe_paths_and_duplicates() -> io::Result<()> {
    let fixture = Fixture::new()?;
    let dir = fixture.dir("home/project")?;
    let alias = fixture.home.join("link");
    symlink(&dir, &alias)?;
    let also_private = fixture.dir("private/profile/hidden")?;
    let session_child = fixture.dir("private/catalog/sessions/other")?;
    let manager = fixture.manager()?;
    let path = dir.to_str().unwrap();
    for rejected in [
        "/",
        "relative",
        "~/",
        "~//project",
        "~/project/../project",
        "~/missing",
        alias.to_str().unwrap(),
        fixture.home.to_str().unwrap(),
        fixture.profile.to_str().unwrap(),
        fixture.root.to_str().unwrap(),
        also_private.to_str().unwrap(),
        session_child.to_str().unwrap(),
        &format!("{path}/"),
        &format!("{path}/."),
        &format!("/{path}"),
    ] {
        assert!(
            manager.change_workspace(rejected, true, || true).is_err(),
            "accepted {rejected}"
        );
    }
    let added = add(&manager, &dir);
    assert!(added.change_workspace("~/project", true, || true).is_err());
    assert!(
        added
            .change_workspace(&format!("{path}/."), false, || true)
            .is_err()
    );
    assert_eq!(fixture.manager()?.projects(), [path]);
    Ok(())
}

#[test]
fn unsafe_path_spelling_grants_no_access_but_does_not_prevent_removal() -> io::Result<()> {
    let fixture = Fixture::new()?;
    let hidden = fixture.dir("home/project/.git/objects")?;
    let control = fixture.dir("home/project\nother")?;
    let bidi = fixture.dir("home/project\u{202e}other")?;
    let paths = [&hidden, &control, &bidi].map(|path| path.to_str().unwrap());
    let empty = fixture.manager()?;
    for (path, error) in paths.into_iter().zip([HIDDEN, UNSAFE_TEXT, UNSAFE_TEXT]) {
        assert_eq!(
            empty.change_workspace(path, true, || true).err(),
            Some(error)
        );
    }

    fs::write(&fixture.file, serde_json::to_vec(&paths)?)?;
    let mut loaded = fixture.manager()?;
    for path in paths {
        assert!(
            loaded
                .projects()
                .iter()
                .any(|listed| listed.as_str() == path)
        );
        assert!(loaded.workspace(path).is_none());
        loaded = loaded.change_workspace(path, false, || true).unwrap();
    }
    assert_eq!(fs::read(&fixture.file)?, b"[]\n");
    Ok(())
}

#[test]
fn startup_missing_and_replaced_roots_do_not_gain_access_during_an_edit() -> io::Result<()> {
    let fixture = Fixture::new()?;
    let missing = fixture.home.join("missing");
    let replaced = fixture.dir("home/replaced")?;
    let unchanged = fixture.dir("home/unchanged")?;
    let other = fixture.dir("home/other")?;
    let missing_path = missing.to_str().unwrap();
    let replaced_path = replaced.to_str().unwrap();
    let unchanged_path = unchanged.to_str().unwrap();
    fs::write(
        &fixture.file,
        serde_json::to_vec(&[missing_path, replaced_path, unchanged_path])?,
    )?;
    let before = fixture.manager()?;
    assert_eq!(
        before.projects(),
        [missing_path, replaced_path, unchanged_path]
    );
    assert!(before.approved_project(missing_path).is_none());
    assert!(before.workspace(replaced_path).is_some());

    fs::create_dir(&missing)?;
    fs::remove_dir(&replaced)?;
    fs::create_dir(&replaced)?;
    let after = add(&before, &other);
    assert!(before.same_workspace(&after, unchanged_path));
    assert!(after.workspace(missing_path).is_none());
    assert!(after.workspace(replaced_path).is_none());
    assert!(after.execute(missing_path, None, "new", "", "").is_err());
    assert!(after.execute(replaced_path, None, "new", "", "").is_err());

    fs::remove_dir(&missing)?;
    let without_missing = after
        .change_workspace(missing_path, false, || true)
        .unwrap();
    let without_replaced = without_missing
        .change_workspace(replaced_path, false, || true)
        .unwrap();
    assert!(!without_replaced.same_workspace(&before, replaced_path));
    assert!(without_replaced.same_workspace(&before, unchanged_path));
    let readmitted = add(&without_replaced, &replaced);
    assert!(readmitted.workspace(replaced_path).is_some());
    assert!(!readmitted.same_workspace(&before, replaced_path));
    Ok(())
}

#[test]
fn preserves_external_edits_and_checks_authority_at_publication() -> io::Result<()> {
    let fixture = Fixture::new()?;
    let project = fixture.dir("home/project")?;
    let path = project.to_str().unwrap();
    let manager = fixture.manager()?;
    assert!(manager.change_workspace(path, true, || false).is_err());
    assert_eq!(fs::read(&fixture.file)?, b"[]\n");

    fs::write(&fixture.file, b"[ ]")?;
    assert_eq!(
        manager.change_workspace(path, true, || true).err(),
        Some(STALE)
    );
    assert_eq!(fs::read(&fixture.file)?, b"[ ]");
    let manager = fixture.manager()?;

    let external = fixture.file.with_file_name("external.json");
    write_private(&external, b"[ ]")?;
    fs::rename(external, &fixture.file)?;
    assert_eq!(
        manager.change_workspace(path, true, || true).err(),
        Some(STALE)
    );
    assert_eq!(fs::read(&fixture.file)?, b"[ ]");
    assert_eq!(fs::read_dir(fixture.file.parent().unwrap())?.count(), 1);
    Ok(())
}

#[test]
fn rejects_a_non_exact_or_unprotected_registry() -> io::Result<()> {
    let fixture = Fixture::new()?;
    let aliased_path = fixture.file.parent().unwrap().join("./workspaces.json");
    assert!(fixture.manager_at(aliased_path).is_err());
    fs::set_permissions(&fixture.file, fs::Permissions::from_mode(0o644))?;
    assert!(fixture.manager().is_err());
    fs::set_permissions(&fixture.file, fs::Permissions::from_mode(0o600))?;
    let other = fixture.root.join("outside.json");
    fs::rename(&fixture.file, &other)?;
    symlink(&other, &fixture.file)?;
    assert!(fixture.manager().is_err());
    fs::remove_file(&fixture.file)?;
    fs::hard_link(&other, &fixture.file)?;
    assert!(fixture.manager().is_err());
    fs::remove_file(&fixture.file)?;
    assert!(fixture.manager().is_err());
    Ok(())
}

#[test]
fn replacing_the_registry_directory_does_not_move_the_hubs_approval() -> io::Result<()> {
    let fixture = Fixture::new()?;
    let project = fixture.dir("home/project")?;
    let manager = fixture.manager()?;
    let companion = fixture.file.parent().unwrap();
    let moved = fixture.root.join("moved");
    fs::rename(companion, &moved)?;
    fs::create_dir(companion)?;
    fs::set_permissions(companion, fs::Permissions::from_mode(0o700))?;
    write_private(&fixture.file, b"[ ]")?;
    assert_eq!(
        manager
            .change_workspace(project.to_str().unwrap(), true, || true)
            .err(),
        Some(STALE),
    );
    assert_eq!(fs::read(&fixture.file)?, b"[ ]");
    assert_eq!(fs::read(moved.join(FILE))?, b"[]\n");
    Ok(())
}

#[test]
fn enforces_project_count_and_path_byte_limits() -> io::Result<()> {
    let fixture = Fixture::new()?;
    let manager = fixture.manager()?;
    let long_path = format!("/{}", "é".repeat(MAX_PATH / 2));
    assert_eq!(
        manager.change_workspace(&long_path, true, || true).err(),
        Some(BAD_PATH)
    );
    let paths: Vec<_> = (0..MAX_PROJECTS)
        .map(|i| fixture.home.join(format!("missing{i}")))
        .collect();
    fs::write(&fixture.file, serde_json::to_vec(&paths)?)?;
    let manager = fixture.manager()?;
    let project = fixture.dir("home/another")?;
    assert!(
        manager
            .change_workspace(project.to_str().unwrap(), true, || true)
            .is_err()
    );
    assert_eq!(manager.projects().len(), MAX_PROJECTS);
    Ok(())
}
