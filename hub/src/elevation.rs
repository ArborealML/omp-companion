//! An unelevated ConPTY child for one approved Windows administrator task.
//! Windows starts the requested executable on the host desktop, not in ConPTY.
use omp_core::{files, terminal::Invocation, windows_host};
use std::{
    env,
    ffi::{OsStr, OsString},
    io,
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::Path,
    ptr,
};
use windows_sys::Win32::{
    Foundation::{ERROR_ALREADY_EXISTS, ERROR_CANCELLED, ERROR_INVALID_PARAMETER, WAIT_OBJECT_0},
    System::{
        Com::{COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx, CoUninitialize},
        Threading::{
            CreateEventW, EVENT_MODIFY_STATE, GetExitCodeProcess, INFINITE, OpenEventW, SetEvent,
            WaitForSingleObject,
        },
    },
    UI::{
        Shell::{
            SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
            ShellExecuteExW,
        },
        WindowsAndMessaging::SW_SHOWNORMAL,
    },
};

pub const FLAG: &str = "--companion-elevate";
const RECEIPT: &str = "OMP_ELEVATION_RECEIPT";

// No exit code is reserved: a real program can itself return ERROR_CANCELLED.
// ConPTY cannot pass arbitrary handles through to the helper. Use a per-launch
// event to confirm that the helper actually observed a process exit.
pub struct Receipt {
    id: String,
    event: OwnedHandle,
}

fn event_name(id: uuid::Uuid) -> Vec<u16> {
    wide(OsStr::new(&format!(r"Local\Arbalest-exit-{id}")))
}

impl Receipt {
    pub fn new() -> io::Result<Self> {
        let id = uuid::Uuid::new_v4();
        let name = event_name(id);
        // SAFETY: default security, no inheritance, NUL-terminated local name.
        let event = unsafe {
            let handle = CreateEventW(ptr::null(), 1, 0, name.as_ptr());
            let error = io::Error::last_os_error();
            if handle.is_null() {
                return Err(error);
            }
            let event = OwnedHandle::from_raw_handle(handle);
            if error.raw_os_error() == Some(ERROR_ALREADY_EXISTS as i32) {
                return Err(error);
            }
            event
        };
        Ok(Self {
            id: id.to_string(),
            event,
        })
    }

    pub fn environment(&self) -> [(String, String); 1] {
        [(RECEIPT.into(), self.id.clone())]
    }

    pub fn confirmed_exit(self, code: Option<i32>) -> Option<i32> {
        // SAFETY: the event stays open throughout this nonblocking query.
        code.filter(|_| unsafe {
            WaitForSingleObject(self.event.as_raw_handle(), 0) == WAIT_OBJECT_0
        })
    }
}

fn open_receipt(id: &str) -> io::Result<OwnedHandle> {
    let name = event_name(id.parse().map_err(|_| io::ErrorKind::InvalidInput)?);
    // SAFETY: the name is NUL-terminated and a successful open transfers ownership.
    unsafe {
        let handle = OpenEventW(EVENT_MODIFY_STATE, 0, name.as_ptr());
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(OwnedHandle::from_raw_handle(handle))
    }
}

// Never let ShellExecute resolve a document association, script, or PATH name.
pub fn executable(file: &str) -> bool {
    matches!(file.as_bytes(), [drive, b':', b'/' | b'\\', ..] if drive.is_ascii_alphabetic())
        && !file[2..].contains(':')
        && Path::new(file)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
        && Path::new(file).is_file()
}

pub fn run(args: impl Iterator<Item = OsString>) -> io::Result<i32> {
    let command = Invocation {
        argv: args
            .map(|s| s.into_string().map_err(|_| io::ErrorKind::InvalidInput))
            .collect::<Result<_, _>>()?,
        elevated: true,
    };
    if !command.valid() || !executable(&command.argv[0]) {
        eprintln!(
            "Administrator tasks require an existing Windows executable and valid arguments."
        );
        return Ok(ERROR_INVALID_PARAMETER as i32);
    }
    let receipt = open_receipt(&env::var(RECEIPT).map_err(|_| io::ErrorKind::InvalidInput)?)?;
    eprintln!(
        "Check the Windows UAC prompt on the host. Use the new window for input or to stop the program."
    );
    report(&receipt, launch(&command, &env::current_dir()?, "runas"))
}

fn report(receipt: &OwnedHandle, outcome: io::Result<i32>) -> io::Result<i32> {
    match outcome {
        Ok(code) => {
            // SAFETY: the helper holds EVENT_MODIFY_STATE until it exits.
            if unsafe { SetEvent(receipt.as_raw_handle()) } == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(code)
        }
        Err(error) if error.raw_os_error() == Some(ERROR_CANCELLED as i32) => {
            eprintln!("Windows elevation cancelled. The command did not start.");
            Ok(ERROR_CANCELLED as i32)
        }
        Err(error) => Err(error),
    }
}

// ShellExecuteExW takes one parameter string, without argv[0]. Like ConPTY,
// leave simple arguments bare: some Windows programs reject quoted switches.
// Double backslashes before a quote (including the closing one).
fn parameters(args: &[String]) -> Vec<u16> {
    const QUOTE: u16 = b'"' as u16;
    const SLASH: u16 = b'\\' as u16;
    let mut line = Vec::new();
    for arg in args {
        if !line.is_empty() {
            line.push(b' ' as u16);
        }
        if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
            line.extend(arg.encode_utf16());
            continue;
        }
        line.push(QUOTE);
        let mut slashes = 0;
        for unit in arg.encode_utf16() {
            if unit == QUOTE {
                line.extend(std::iter::repeat_n(SLASH, slashes + 1));
            }
            slashes = if unit == SLASH { slashes + 1 } else { 0 };
            line.push(unit);
        }
        line.extend(std::iter::repeat_n(SLASH, slashes));
        line.push(QUOTE);
    }
    line.push(0);
    line
}

fn wide(text: &OsStr) -> Vec<u16> {
    text.encode_wide().chain([0]).collect()
}

fn launch(command: &Invocation, cwd: &Path, verb: &str) -> io::Result<i32> {
    let verb = wide(OsStr::new(verb));
    let file = wide(OsStr::new(&command.argv[0]));
    let args = parameters(&command.argv[1..]);
    let directory = wide(cwd.as_os_str());
    let mut info = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI,
        lpVerb: verb.as_ptr(),
        lpFile: file.as_ptr(),
        lpParameters: args.as_ptr(),
        lpDirectory: directory.as_ptr(),
        nShow: SW_SHOWNORMAL,
        ..Default::default()
    };
    // The worker pinned the directory for ConPTY. Protect the second launch
    // too, including the time spent waiting for the user to answer UAC.
    let opened = files::open_root(cwd)
        .ok_or(io::ErrorKind::PermissionDenied)?
        .into_std_file();
    let guard = windows_host::guard_directory(cwd, &opened)?;
    // SAFETY: initialize COM on this helper thread for synchronous shell
    // dispatch. All four NUL-terminated strings outlive ShellExecuteExW.
    let child = unsafe {
        let hr = CoInitializeEx(
            ptr::null(),
            (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32,
        );
        if hr < 0 {
            return Err(io::Error::other(format!(
                "Could not initialize COM: {hr:#x}"
            )));
        }
        let result = ShellExecuteExW(&mut info);
        let error = (result == 0).then(io::Error::last_os_error);
        CoUninitialize();
        if let Some(error) = error {
            return Err(error);
        }
        if info.hProcess.is_null() {
            return Err(io::Error::other("Windows did not return a process handle."));
        }
        // SEE_MASK_NOCLOSEPROCESS transfers this handle to the caller.
        OwnedHandle::from_raw_handle(info.hProcess)
    };
    drop(guard);
    drop(opened);
    let mut code = 0;
    // SAFETY: the owned process handle stays live for both calls. Only a
    // signalled process has a final exit code, even when that code is 259.
    unsafe {
        if WaitForSingleObject(child.as_raw_handle(), INFINITE) != WAIT_OBJECT_0
            || GetExitCodeProcess(child.as_raw_handle(), &mut code) == 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(code as i32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::{Foundation::LocalFree, UI::Shell::CommandLineToArgvW};

    #[test]
    fn windows_arguments_round_trip_without_interpolation() {
        let args = ["", "a b", "雪 & %PATH%", "a\"b", "a\\\"b", "end \\", "\\\\"].map(String::from);
        let mut line: Vec<_> = "test.exe ".encode_utf16().collect();
        line.extend(parameters(&args));
        let mut count = 0;
        // SAFETY: the input is NUL-terminated. The returned array and strings
        // share one allocation, released with LocalFree after comparison.
        unsafe {
            let parsed = CommandLineToArgvW(line.as_ptr(), &mut count);
            assert!(!parsed.is_null());
            assert_eq!(count as usize, args.len() + 1);
            for (i, expected) in args.iter().enumerate() {
                let arg = *parsed.add(i + 1);
                for (offset, unit) in expected.encode_utf16().chain([0]).enumerate() {
                    assert_eq!(*arg.add(offset), unit);
                }
            }
            LocalFree(parsed.cast());
        }
    }

    #[test]
    fn refuses_non_executable_targets_before_uac() {
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("task.cmd");
        std::fs::write(&script, b"exit 0").unwrap();
        for file in [
            "/usr/bin/sudo",
            "program.exe",
            r"C:program.exe",
            r"\\host\share\app.exe",
            script.to_str().unwrap(),
            dir.path().join("missing.exe").to_str().unwrap(),
        ] {
            assert_eq!(
                run(std::iter::once(OsString::from(file))).unwrap(),
                ERROR_INVALID_PARAMETER as i32
            );
        }
    }

    #[test]
    fn uac_denial_is_not_a_program_exiting_with_1223() {
        let code = ERROR_CANCELLED as i32;
        for (result, ran) in [
            (Err(io::Error::from_raw_os_error(code)), false),
            (Ok(code), true),
        ] {
            let receipt = Receipt::new().unwrap();
            let [(_, id)] = receipt.environment();
            let helper = open_receipt(&id).unwrap();
            let status = report(&helper, result).unwrap();
            drop(helper);
            assert_eq!(receipt.confirmed_exit(Some(status)), ran.then_some(code));
        }
    }

    #[test]
    fn native_launch_preserves_working_directory_and_exit_status() {
        // Use the same shell API without requesting elevation during tests.
        let dir = tempfile::tempdir().unwrap();
        let cwd = windows_host::canonicalize(dir.path()).unwrap();
        let fc = Path::new(&env::var_os("SystemRoot").unwrap()).join(r"System32\fc.exe");
        let command = Invocation {
            argv: vec![
                fc.into_os_string().into_string().unwrap(),
                "/b".into(),
                "left file".into(),
                "right file".into(),
            ],
            elevated: true,
        };
        std::fs::write(cwd.join("left file"), b"a").unwrap();
        for (contents, status) in [(b"a", 0), (b"b", 1)] {
            std::fs::write(cwd.join("right file"), contents).unwrap();
            assert_eq!(launch(&command, &cwd, "open").unwrap(), status);
        }
    }
}
