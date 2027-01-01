use super::*;

fn approved_workspace() -> (tempfile::TempDir, Manager, std::path::PathBuf) {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let sessions = root.join("sessions");
    std::fs::create_dir_all(sessions.join(".companion-owners")).unwrap();
    let workspace = root.join("workspace");
    std::fs::create_dir_all(workspace.join("src/nested/deeper")).unwrap();
    let manager = Manager::for_test(
        &sessions,
        std::env::current_exe().unwrap(),
        root,
        workspace.clone(),
    )
    .unwrap();
    (temp, manager, workspace)
}

#[test]
fn terminal_folders_allow_nested_paths_without_registering_a_session_folder() {
    let (_temp, manager, workspace) = approved_workspace();
    let project = workspace.to_str().unwrap();
    let (cwd, _opened, identity) = manager.resolve_folder(project, "src/nested").unwrap();
    assert_eq!(Path::new(&cwd), workspace.join("src/nested"));
    let profile = workspace.parent().unwrap();
    let reloaded = Manager::for_test(
        &profile.join("sessions"),
        std::env::current_exe().unwrap(),
        profile.to_owned(),
        workspace.clone(),
    )
    .unwrap();
    assert!(reloaded.workspace(&cwd).is_none());
    assert!(reloaded.resolve_folder(&cwd, "deeper").is_none());
    assert!(
        manager
            .resolve_folder(project, "../workspace/src")
            .is_none()
    );

    // Even another directory at the original path is not the one already opened.
    let old = workspace.join("src/original");
    std::fs::rename(&cwd, old).unwrap();
    std::fs::create_dir(&cwd).unwrap();
    let (_, _, replacement) = manager.resolve_folder(project, "src/nested").unwrap();
    assert_ne!(replacement, identity);
}

#[cfg(unix)]
fn test_access(
    registry: &std::rc::Rc<std::cell::RefCell<crate::devices::Devices>>,
    pairing: watch::Receiver<()>,
) -> Arc<Access> {
    use crate::devices::{pair_for_test, set_terminal_for_test};

    let (device, _) = pair_for_test(registry, "owner");
    set_terminal_for_test(registry, &device, true);
    let grants = registry.borrow().terminal_grants();
    let grant = grants.borrow()[&device].clone();
    let origin = DeviceAccess {
        id: device,
        pairing: Arc::new(pairing),
        grant,
    };
    Arc::new(Access { origin, grants })
}

#[cfg(unix)]
fn task_fixture(
    manager: Manager,
    workspace: &Path,
    access: Arc<Access>,
    program: &Path,
) -> (Worker, Reply, oneshot::Receiver<i32>) {
    let (exit, outcome) = oneshot::channel();
    let (worker, reply, _) = Worker::start(
        "task",
        "request",
        workspace.to_str().unwrap(),
        String::new(),
        Kind::Task,
        80,
        24,
        Arc::new(manager),
        access,
        watch::channel(None).1,
        Some(super::super::task::Execution {
            cwd: workspace.to_str().unwrap().into(),
            command: omp_core::terminal::Invocation {
                argv: vec![program.to_str().unwrap().into()],
                elevated: false,
            },
            administrator: None,
            approval: Approval::Fixture,
            exit,
        }),
    )
    .unwrap();
    (worker, reply, outcome)
}

#[cfg(unix)]
fn executable(path: &Path, contents: &str) {
    use std::os::unix::fs::PermissionsExt as _;

    std::fs::write(path, contents).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn task_launch_refuses_executable_text_without_an_interpreter() {
    let (temp, manager, workspace) = approved_workspace();
    let registry = crate::devices::registry_for_test(temp.path().join("devices"));
    let (_pair, pairing) = watch::channel(());
    let program = workspace.join("unreviewed-script");
    executable(&program, "echo interpreted > marker\n");

    let (_worker, reply, outcome) = task_fixture(
        manager,
        &workspace,
        test_access(&registry, pairing),
        &program,
    );

    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), reply.receive())
            .await
            .expect("launch response")
            .err(),
        Some(TASK_START_FAILED),
    );
    assert!(
        tokio::time::timeout(Duration::from_secs(3), outcome)
            .await
            .expect("task settlement")
            .is_err()
    );
    assert!(!workspace.join("marker").exists());
}

#[cfg(unix)]
#[test]
fn ordinary_pty_spawn_still_interprets_executable_text_without_an_interpreter() {
    let temp = tempfile::tempdir().unwrap();
    let program = temp.path().join("script");
    executable(&program, "echo interpreted > marker\n");
    let mut terminal = Terminal::spawn_command(
        program.to_str().unwrap(),
        &[],
        temp.path(),
        80,
        24,
        Wake::Noop,
    )
    .unwrap();

    let until = Instant::now() + Duration::from_secs(3);
    while terminal.exit_status().is_none() && Instant::now() < until {
        terminal.pump();
        thread::park_timeout(Duration::from_millis(10));
    }
    assert_eq!(terminal.exit_status(), Some(0));
    assert_eq!(
        std::fs::read_to_string(temp.path().join("marker")).unwrap(),
        "interpreted\n",
    );
}

#[cfg(unix)]
#[tokio::test]
async fn task_settlement_confirms_normal_exits_but_not_signal_termination() {
    for (body, expected) in [
        ("#!/bin/sh\nexit 0\n", Some(0)),
        ("#!/bin/sh\nexit 1\n", Some(1)),
        ("#!/bin/sh\nkill -KILL \"$$\"\n", None),
    ] {
        let (temp, manager, workspace) = approved_workspace();
        let registry = crate::devices::registry_for_test(temp.path().join("devices"));
        let (_pair, pairing) = watch::channel(());
        let program = workspace.join("task");
        executable(&program, body);

        let (worker, reply, outcome) = task_fixture(
            manager,
            &workspace,
            test_access(&registry, pairing),
            &program,
        );

        tokio::time::timeout(Duration::from_secs(3), reply.receive())
            .await
            .expect("launch response")
            .expect("fixture launched");
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(3), outcome)
                .await
                .expect("task settlement")
                .ok(),
            expected,
            "{body}",
        );
        let tab = serde_json::to_value(worker.tab(false)).unwrap();
        assert_eq!(
            tab["exit"],
            match expected {
                Some(code) => serde_json::json!(code),
                None => serde_json::json!("interrupted"),
            }
        );
    }
}

#[cfg(unix)]
#[test]
fn terminal_launch_denies_symlink_components_including_links_within_the_workspace() {
    use std::os::unix::fs::symlink;

    let (temp, manager, workspace) = approved_workspace();
    std::fs::create_dir(temp.path().join("outside")).unwrap();
    symlink(temp.path().join("outside"), workspace.join("escape")).unwrap();
    symlink("src", workspace.join("alias")).unwrap();
    symlink("nested", workspace.join("src/leaf")).unwrap();

    let (_pair, pairing) = watch::channel(());
    let registry = crate::devices::registry_for_test(temp.path().join("devices"));
    let permission = Permission {
        cancelled: Arc::new(AtomicBool::new(false)),
        access: test_access(&registry, pairing),
        recipient: watch::channel(None).1,
    };
    for folder in ["escape", "alias/nested", "src/leaf"] {
        assert!(matches!(
            launch_terminal(
                &manager,
                workspace.to_str().unwrap(),
                folder,
                None,
                80,
                24,
                &permission,
                Wake::new(|| {}),
            ),
            Err(BAD_DIRECTORY)
        ));
    }
}

#[cfg(unix)]
#[test]
fn shell_starts_in_the_opened_directory_even_during_a_swap() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("workspace");
    let moved = temp.path().join("moved");
    std::fs::create_dir(&root).unwrap();
    std::fs::write(root.join("approved"), b"").unwrap();
    let opened = omp_core::files::open_root(&root).unwrap();
    std::fs::rename(&root, &moved).unwrap();
    std::fs::create_dir(&root).unwrap();
    let options = SpawnOptions::new("/bin/sh", &["-c", "test -f approved"], &root, 80, 24);
    let mut terminal = spawn_shell(options, Wake::Noop, opened, || true).unwrap();
    std::fs::remove_dir(&root).unwrap();
    std::fs::rename(moved, root).unwrap();
    let until = Instant::now() + Duration::from_secs(3);
    while terminal.exit_status().is_none() && Instant::now() < until {
        terminal.pump();
        thread::park_timeout(Duration::from_millis(10));
    }
    assert_eq!(terminal.exit_status(), Some(0));
}

#[cfg(windows)]
#[test]
fn windows_terminal_refuses_directory_replacement_during_launch() {
    use omp_core::{files::open_root, windows_host};
    use std::fs;

    let temp = tempfile::tempdir().unwrap();
    let root = windows_host::canonicalize(temp.path()).unwrap();
    let parent = root.join("approved parent");
    let approved = parent.join("workspace");
    let moved = parent.join("moved");
    let moved_parent = root.join("moved parent");
    fs::create_dir_all(&approved).unwrap();
    let opened = open_root(&approved).unwrap().into_std_file();

    let guard = windows_host::guard_directory(&approved, &opened).unwrap();
    assert!(
        fs::rename(&approved, &moved).is_err(),
        "renamed the guarded workspace"
    );
    assert!(
        fs::rename(&parent, &moved_parent).is_err(),
        "renamed its guarded parent"
    );
    guard.check().unwrap();

    drop(guard);
    drop(opened);
    fs::rename(&approved, &moved).unwrap();
    fs::rename(&parent, &moved_parent).unwrap();
}

#[cfg(windows)]
#[test]
fn windows_terminal_child_uses_the_approved_directory() {
    use omp_core::{files::open_root, windows_host};
    use std::fs;

    let temp = tempfile::tempdir().unwrap();
    let root = windows_host::canonicalize(temp.path()).unwrap();
    let approved = root.join("approved workspace");
    let replacement = root.join("other workspace");
    fs::create_dir(&approved).unwrap();
    fs::create_dir(&replacement).unwrap();
    fs::write(approved.join("approved-cwd-marker"), b"").unwrap();
    let program = std::env::var("COMSPEC").unwrap();
    assert!(Path::new(&program).is_absolute());
    let args = ["/D", "/C", "if not exist approved-cwd-marker exit /b 41"];
    let mut options = SpawnOptions::new(&program, &args, &approved, 80, 24);
    options.shell_integration = ShellIntegration::Disabled;

    let wrong = open_root(&replacement).unwrap();
    assert!(matches!(
        spawn_shell(options.clone(), Wake::Noop, wrong, || true),
        Err(UNAVAILABLE)
    ));

    let opened = open_root(&approved).unwrap();
    let mut terminal = spawn_shell(options, Wake::Noop, opened, || true).unwrap();
    let until = Instant::now() + Duration::from_secs(3);
    while terminal.exit_status().is_none() && Instant::now() < until {
        terminal.pump();
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(terminal.exit_status(), Some(0));
}

#[cfg(unix)]
#[test]
fn nonreading_program_rejects_input_instead_of_growing_the_backlog() {
    let temp = tempfile::tempdir().unwrap();
    let options = SpawnOptions::new(
        "/bin/sh",
        &["-c", "stty raw -echo; echo ready; exec sleep 10"],
        temp.path(),
        80,
        24,
    );
    let mut terminal = spawn_shell(
        options,
        Wake::Noop,
        omp_core::files::open_root(temp.path()).unwrap(),
        || true,
    )
    .unwrap();
    let mut tee = Tee {
        raw: Some(Vec::new()),
        ..Tee::default()
    };
    let until = Instant::now() + Duration::from_secs(3);
    while tee.raw.as_ref().unwrap().is_empty() && Instant::now() < until {
        terminal.pump_tee(&mut tee);
        thread::park_timeout(Duration::from_millis(10));
    }
    assert!(tee.raw.unwrap().starts_with(b"ready"));
    let info = Info {
        id: "slow".into(),
        kind: Kind::Personal,
        exit: AtomicI64::new(NO_EXIT),
    };
    let mut output = Output::new();
    let data = STANDARD.encode(vec![b'x'; MAX_INPUT]);
    for _ in 0..16 {
        let command = Command::Write {
            data: data.clone(),
            paste: false,
        };
        // Reset the rate allowance to simulate spaced-out writes.
        if let Err(message) = perform(
            &mut terminal,
            &mut output,
            &info,
            &mut InputLimit(Instant::now()),
            command,
        ) {
            assert!(message.contains("input buffer"));
            return;
        }
    }
    panic!("every write was accepted while the child was not reading");
}

#[test]
fn cursor_pages_exact_bytes_and_rejects_replay() {
    let mut output = Output::new();
    let start = output.checkpoint();
    let first = vec![0xff; MAX_OUTPUT];
    let last = b"\x1b[31m\0\xf0\x9f\x92\xa1";
    output.append(&first);
    output.append(last);

    let (next, data, more) = output.read(start).unwrap();
    assert!(more);
    assert_eq!(STANDARD.decode(data).unwrap(), first);
    assert!(output.read(start).is_none());
    assert!(output.read(next + 1).is_none());

    let (end, data, more) = output.read(next).unwrap();
    assert!(!more);
    assert_eq!(STANDARD.decode(data).unwrap(), last);
    assert_eq!(output.read(end), Some((end, String::new(), false)));
}

#[test]
fn falling_behind_the_ring_requires_a_new_checkpoint() {
    let mut output = Output::new();
    let old = output.checkpoint();
    output.append(&vec![b'x'; OUTPUT_CAPACITY + 1]);
    assert!(output.read(old).is_none());

    let resumed = output.checkpoint();
    output.append(b"fresh");
    assert!(output.read(old).is_none());
    let (_, data, more) = output.read(resumed).unwrap();
    assert!(!more);
    assert_eq!(STANDARD.decode(data).unwrap(), b"fresh");
}

#[test]
fn cursor_page_can_straddle_the_ring_wrap_without_a_gap() {
    let mut output = Output::new();
    output.bytes.reserve_exact(OUTPUT_CAPACITY);
    let capacity = output.bytes.capacity();
    output.append(&vec![b'x'; capacity - 4]);
    let cursor = output.checkpoint();
    output.append(b"abcdefgh");

    let (_, data, more) = output.read(cursor).unwrap();
    assert!(!more);
    assert_eq!(STANDARD.decode(data).unwrap(), b"abcdefgh");
}
