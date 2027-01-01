use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _, symlink};

use serde_json::Value;

use super::*;
use crate::lifecycle::{OWNER_DIR, SavedStore};

struct Fixture {
    _temp: tempfile::TempDir,
    home: PathBuf,
    manager: Manager,
}

impl Fixture {
    fn new() -> io::Result<Self> {
        let temp = tempfile::tempdir()?;
        let home = fs::canonicalize(temp.path())?;
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700))?;
        let sessions = home.join("sessions");
        fs::create_dir_all(sessions.join(OWNER_DIR))?;
        let profile = home.join("profile");
        fs::create_dir(&profile)?;
        let launcher = home.join("omp");
        fs::write(
            &launcher,
            r#"#!/bin/sh
printf '%s\n' "$@" "$OMP_COMPANION_MANAGED_CWD" > "${0%/*}/args"
case "$2" in
  start-tuning)
    cat > "${0%/*}/input"
    if test -f "${0%/*}/receipt"; then
      cat "${0%/*}/receipt"
      exit 1
    fi
    printf '{"result":"tuning-session"}\n' ;;
  resume-tuning|recover-tuning) printf '{"result":"%s"}\n' "$3" ;;
  fork-tuning|clone-tuning) printf '{"result":"tuning-copy"}\n' ;;
  *) exit 1 ;;
esac
"#,
        )?;
        fs::set_permissions(&launcher, fs::Permissions::from_mode(0o700))?;
        let mut manager = Manager::for_test(&sessions, launcher, profile, None)?;
        manager.tuning = Some(Arc::new(Workspaces::open(
            &home,
            fs::metadata(&home)?.uid(),
        )?));
        Ok(Self {
            _temp: temp,
            home,
            manager,
        })
    }

    fn workspaces(&self) -> &Workspaces {
        self.manager.tuning.as_deref().unwrap()
    }

    fn input(&self) -> io::Result<Value> {
        Ok(serde_json::from_slice(&fs::read(self.home.join("input"))?)?)
    }
}

#[tokio::test]
async fn tuning_starts_the_explicit_advisor_in_the_private_model_workspace() -> io::Result<()> {
    let fixture = Fixture::new()?;
    let manager = &fixture.manager;
    let TuningOutcome::Started { project, id } = manager
        .start_tuning(TuningMode::Tune, "qwen-coder", "anthropic", "claude-test")
        .await
    else {
        panic!("the exact tuning session was not admitted");
    };
    assert_eq!(id, "tuning-session");
    assert_eq!(
        Path::new(&project),
        fixture.home.join(".arbalest/tuning/qwen-coder")
    );
    assert_eq!(fs::metadata(&project)?.mode() & 0o777, 0o700);
    assert_eq!(
        fs::metadata(&fixture.workspaces().root)?.mode() & 0o777,
        0o700
    );
    assert_eq!(manager.approved_project(&project), Some(project.as_str()));
    assert!(manager.projects().is_empty());
    assert!(manager.workspace(&project).is_none());

    assert_eq!(
        fs::read_to_string(fixture.home.join("args"))?,
        format!("--companion-lifecycle\nstart-tuning\n\n\n{project}\n"),
    );
    let input = fixture.input()?;
    assert_eq!(input["provider"], "anthropic");
    assert_eq!(input["model"], "claude-test");
    assert_eq!(input["mode"], "tune");
    let prompt = input["prompt"].as_str().unwrap();
    assert!(prompt.contains("\"qwen-coder\""));
    assert!(prompt.contains("Do not fetch a new model"));

    let TuningOutcome::Started { project, .. } = manager
        .start_tuning(
            TuningMode::GetNewModel,
            "Publisher/Weights-v1",
            "openai",
            "gpt-test",
        )
        .await
    else {
        panic!("the model acquisition session was not admitted");
    };
    assert_eq!(
        Path::new(&project).parent(),
        Some(fixture.workspaces().root.as_path())
    );
    let input = fixture.input()?;
    assert_eq!(input["mode"], "get_new_model");
    let prompt = input["prompt"].as_str().unwrap();
    assert!(prompt.contains("\"Publisher/Weights-v1\""));
    assert!(prompt.contains("confirm before acquiring anything"));
    assert!(prompt.contains("does not authorize changing AIR configuration"));
    Ok(())
}

#[tokio::test]
async fn invalid_model_or_air_advisor_does_not_grant_or_launch() -> io::Result<()> {
    let fixture = Fixture::new()?;
    for (model, provider, advisor) in [
        ("target", "AIR", "model"),
        ("target", "", "model"),
        ("target", "provider", ""),
        ("target", "provider", "$(model)"),
        ("name/../outside", "provider", "model"),
        ("model; run shell", "provider", "model"),
    ] {
        assert!(matches!(
            fixture
                .manager
                .start_tuning(TuningMode::Tune, model, provider, advisor)
                .await,
            TuningOutcome::Refused(_),
        ));
    }
    assert!(!fixture.workspaces().root.exists());
    assert!(!fixture.home.join("args").exists());
    Ok(())
}

#[test]
fn tuning_grants_survive_restart_but_cannot_follow_replacement_workspaces() -> io::Result<()> {
    let fixture = Fixture::new()?;
    let tuning = fixture.workspaces();
    let (cwd, _) = tuning.grant("target")?;
    let (namespaced, _) = tuning.grant("owner/target")?;
    let (similar, _) = tuning.grant("owner-target")?;
    assert_ne!(namespaced, similar);
    let reopened = Workspaces::open(&fixture.home, tuning.owner)?;
    assert!(reopened.project(&cwd).is_some());
    assert!(reopened.project(&format!("{cwd}/.")).is_none());

    let previous = tuning.root.join("moved");
    fs::rename(&cwd, &previous)?;
    fs::DirBuilder::new().mode(0o700).create(&cwd)?;
    fs::copy(previous.join(GRANT), Path::new(&cwd).join(GRANT))?;
    assert!(tuning.project(&cwd).is_none());
    assert!(tuning.grant("target").is_err());
    let reopened = Workspaces::open(&fixture.home, tuning.owner)?;
    assert!(reopened.project(&cwd).is_none());
    assert!(reopened.grant("target").is_err());
    Ok(())
}

#[test]
fn tuning_never_opens_links_or_adopts_ungranted_private_data() -> io::Result<()> {
    let fixture = Fixture::new()?;
    let tuning = fixture.workspaces();
    let outside = fixture.home.join("outside");
    fs::create_dir(&outside)?;
    fs::write(outside.join("untouched"), b"private")?;
    let parent = fixture.home.join(".arbalest");
    symlink(&outside, &parent)?;
    assert!(tuning.grant("target").is_err());
    assert!(!outside.join("tuning").exists());
    fs::remove_file(&parent)?;

    tuning.grant("existing")?;
    let alias = tuning.root.join("alias");
    symlink(&outside, &alias)?;
    assert!(tuning.grant("alias").is_err());
    assert!(tuning.project(alias.to_str().unwrap()).is_none());
    let unrelated = tuning.root.join("unrelated");
    fs::DirBuilder::new().mode(0o700).create(&unrelated)?;
    fs::write(unrelated.join("data"), b"private")?;
    assert!(tuning.grant("unrelated").is_err());
    assert!(!unrelated.join(GRANT).exists());
    assert_eq!(fs::read(outside.join("untouched"))?.as_slice(), b"private");
    Ok(())
}

#[tokio::test]
async fn tuning_saved_launches_never_use_the_unrestricted_cli_operations() -> io::Result<()> {
    let fixture = Fixture::new()?;
    let manager = &fixture.manager;
    let (cwd, _) = fixture.workspaces().grant("target")?;
    assert!(manager.execute(&cwd, None, "new", "", "").is_err());
    assert!(matches!(
        manager.start(&cwd, "existing", "other task", None).await,
        StartOutcome::Refused(_)
    ));
    assert!(!fixture.home.join("args").exists());

    let store = Some(SavedStore::Managed(0));
    let revision = "1:2:3:4:5";
    for (operation, id) in [
        ("resume", "existing"),
        ("recover", "existing"),
        ("fork", "tuning-copy"),
        ("clone", "tuning-copy"),
    ] {
        let actual = manager
            .execute(&cwd, store, operation, "existing", revision)
            .unwrap();
        assert_eq!(actual, id);
        assert_eq!(
            fs::read_to_string(fixture.home.join("args"))?,
            format!("--companion-lifecycle\n{operation}-tuning\nexisting\n{revision}\n{cwd}\n"),
        );
    }
    Ok(())
}

#[tokio::test]
async fn tuning_distinguishes_old_cli_refusal_from_uncertain_admission() -> io::Result<()> {
    let fixture = Fixture::new()?;
    let receipt = fixture.home.join("receipt");
    fs::write(&receipt, br#"{"error":"Invalid managed session request"}"#)?;
    assert!(matches!(
        fixture.manager.start_tuning(TuningMode::Tune, "target", "provider", "advisor").await,
        TuningOutcome::Refused(reason) if reason.contains("Update"),
    ));
    fs::write(&receipt, br#"{"uncertain":true}"#)?;
    assert!(matches!(
        fixture
            .manager
            .start_tuning(TuningMode::Tune, "target", "provider", "advisor")
            .await,
        TuningOutcome::Unknown,
    ));
    Ok(())
}
