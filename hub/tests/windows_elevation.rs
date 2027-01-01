//! Exercise the Windows launcher without showing a UAC prompt in CI.
#![cfg(windows)]

// Include the launcher's argument and ShellExecute tests without building
// the hub's Unix-only unit-test fixtures.
#[path = "../src/elevation.rs"]
mod elevation;

use omp_core::{files, windows_host};
use std::time::{Duration, Instant};
use stencil_term::{ShellIntegration, SpawnOptions, Terminal};
use stencil_thread::Wake;
use windows_sys::Win32::Foundation::ERROR_INVALID_PARAMETER;

#[test]
fn pinned_conpty_reaches_the_helper_and_refuses_a_missing_target() {
    let temp = tempfile::tempdir().unwrap();
    let cwd = windows_host::canonicalize(temp.path()).unwrap();
    let opened = files::open_root(&cwd).unwrap().into_std_file();
    let guard = windows_host::guard_directory(&cwd, &opened).unwrap();
    let missing = cwd.join("missing program.exe");
    let args = [elevation::FLAG, missing.to_str().unwrap()];
    let mut options = SpawnOptions::new(env!("CARGO_BIN_EXE_omp-hub"), &args, &cwd, 120, 24);
    options.shell_integration = ShellIntegration::Disabled;
    let receipt = elevation::Receipt::new().unwrap();
    let env = receipt.environment();
    options.env = &env;
    let mut terminal = Terminal::spawn_in(options, Wake::Noop, &opened).unwrap();
    guard.check().unwrap();
    drop(guard);
    let until = Instant::now() + Duration::from_secs(5);
    while terminal.exit_status().is_none() && Instant::now() < until {
        terminal.pump();
        std::thread::sleep(Duration::from_millis(5));
    }
    let status = terminal.confirmed_exit_status();
    assert_eq!(status, Some(ERROR_INVALID_PARAMETER as i32));
    assert_eq!(receipt.confirmed_exit(status), None);
}
