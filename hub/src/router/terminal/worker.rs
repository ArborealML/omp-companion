use std::{
    collections::VecDeque,
    path::Path,
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, AtomicI64, Ordering::Relaxed},
        mpsc::{Receiver, SyncSender, TryRecvError, TrySendError, sync_channel},
    },
    thread::{self, Thread},
    time::{Duration, Instant},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use omp_core::terminal::{Event, Exit, Kind, MAX_INPUT, MAX_OUTPUT, Tab};
use stencil_term::{
    CellSize, ClipboardPolicy, Config, ShellIntegration, SpawnOptions, Tee, Terminal,
};
use stencil_thread::Wake;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot, watch};
use tokio_tungstenite::tungstenite::Utf8Bytes;

use super::{
    Access, BUSY, DENIED, DeviceAccess, Lease, Manager, NOT_ATTACHED, STOPPED, Server, encode,
};
use super::task::{Approval, Execution};

const COMMANDS: usize = 4;
const OUTPUT_CAPACITY: usize = 4 * MAX_OUTPUT;
// Base64 expands these caps by 4/3, still leaving ample room within the wire limit.
const MAX_SCREEN_BYTES: usize = 2 * 1024 * 1024;
const MAX_HISTORY_BYTES: usize = 1024 * 1024;
const INPUT_RATE: usize = 32 * 1024; // bytes per second
const POLICY_INTERVAL: Duration = Duration::from_secs(1);
pub(super) const BAD_GRID: &str = "Choose a terminal size from 1 to 400 columns and 1 to 200 rows.";
pub(super) const BAD_DIRECTORY: &str = "Choose an available folder in the approved workspace.";
const START_FAILED: &str = "Could not start a shell in the approved workspace.";
const TASK_START_FAILED: &str = "Could not start the requested command in the approved folder.";
const UNAVAILABLE: &str = "The approved workspace is no longer available.";
const NO_EXIT: i64 = i64::MAX;

pub(super) fn valid_grid(cols: u16, rows: u16) -> bool {
    (1..=400).contains(&cols) && (1..=200).contains(&rows)
}

pub(super) struct Worker {
    tx: SyncSender<Job>,
    thread: Thread,
    cancelled: Arc<AtomicBool>,
    info: Arc<Info>,
    slots: Arc<Semaphore>,
}

pub(super) struct Reply {
    rx: oneshot::Receiver<Result<Utf8Bytes, &'static str>>,
    // Count work until the router receives its reply, not just while queued.
    _slot: Option<OwnedSemaphorePermit>,
}

impl Reply {
    pub(super) async fn receive(self) -> Result<Utf8Bytes, &'static str> {
        self.rx.await.unwrap_or(Err(STOPPED))
    }
}

struct Info {
    id: String,
    kind: Kind,
    exit: AtomicI64,
}

impl Info {
    fn exit(&self) -> Option<Exit> {
        let value = self.exit.load(Relaxed);
        (value != NO_EXIT).then(|| i32::try_from(value).map_or(Exit::Interrupted, Exit::Code))
    }

    fn tab(&self, controlled: bool) -> Tab {
        Tab {
            id: self.id.clone(),
            kind: self.kind,
            title: match self.kind {
                Kind::Personal => "Shell",
                Kind::Service => "Service",
                Kind::Task => "Private task",
            }
            .into(),
            exit: self.exit(),
            controlled,
        }
    }
}

pub(super) enum Command {
    Attach,
    Read(u64),
    Write {
        data: String,
        paste: bool,
    },
    Resize {
        cols: u16,
        rows: u16,
        width: u16,
        height: u16,
    },
}

impl Command {
    pub(super) fn validate(&self) -> Result<(), &'static str> {
        match self {
            Self::Write { data, .. } if data.len() > MAX_INPUT.div_ceil(3) * 4 => {
                Err("Terminal input is too large. Send a smaller piece.")
            }
            Self::Resize { cols, rows, .. } if !valid_grid(*cols, *rows) => Err(BAD_GRID),
            Self::Resize {
                cols,
                rows,
                width,
                height,
            } if cols.checked_mul((*width).max(1)).is_none()
                || rows.checked_mul((*height).max(1)).is_none() =>
            {
                Err("Terminal pixel dimensions are too large.")
            }
            _ => Ok(()),
        }
    }
}

struct Response {
    request: String,
    project: String,
    tx: oneshot::Sender<Result<Utf8Bytes, &'static str>>,
}

impl Response {
    fn new(
        request: String,
        project: String,
    ) -> (Self, oneshot::Receiver<Result<Utf8Bytes, &'static str>>) {
        let (tx, rx) = oneshot::channel();
        (
            Self {
                request,
                project,
                tx,
            },
            rx,
        )
    }

    fn send(self, result: Result<Event, &'static str>) {
        let Self {
            request,
            project,
            tx,
        } = self;
        let _ = tx.send(result.map(|event| {
            encode(&Server::Terminal {
                request,
                project,
                event,
            })
        }));
    }
}

struct Job {
    response: Response,
    command: Command,
    lease: Lease,
}

struct Permission {
    cancelled: Arc<AtomicBool>,
    access: Arc<Access>,
    recipient: watch::Receiver<Option<DeviceAccess>>,
}

impl Permission {
    fn active(&self) -> bool {
        !self.cancelled.load(Relaxed) && self.access.active(self.recipient.borrow().as_ref())
    }
}

// NoNewPrivileges is inherited across both std::thread and process launches.
// With the unit-wide flag, `sudo -kn -- /usr/bin/true` reported "no new
// privileges" even with a cleared environment, instead of requiring interactive
// authentication. Reserve one unprivileged launcher before restricting the
// server. Its only input is a confirmed task; the worker still checks access,
// pins the directory and constructs the literal sudo argv immediately before exec.
#[cfg(target_os = "linux")]
type SudoStart = (Start, SyncSender<std::io::Result<Thread>>);

#[cfg(target_os = "linux")]
static SUDO: std::sync::OnceLock<SyncSender<SudoStart>> = std::sync::OnceLock::new();

#[cfg(target_os = "linux")]
pub(crate) fn isolate_sudo() -> std::io::Result<()> {
    use rustix::thread::{no_new_privs, set_no_new_privs};
    if no_new_privs()? {
        eprintln!("Private sudo tasks disabled: the host already enforces no-new-privileges.");
        return Ok(());
    }
    let (tx, rx) = sync_channel::<SudoStart>(1);
    thread::Builder::new()
        .name("sudo-launch".into())
        .spawn(move || {
            for (start, reply) in rx {
                let _ = reply.send(start.spawn());
            }
        })?;
    set_no_new_privs(true)?;
    if !no_new_privs()? {
        return Err(std::io::Error::other(
            "Could not restrict hub child processes",
        ));
    }
    SUDO.set(tx)
        .map_err(|_| std::io::Error::other("Duplicate sudo launcher"))
}

#[cfg(target_os = "linux")]
pub(super) fn sudo_available() -> bool {
    SUDO.get().is_some() || matches!(rustix::thread::no_new_privs(), Ok(false))
}

struct Start {
    lifetime: Arc<()>,
    manager: Arc<Manager>,
    info: Arc<Info>,
    initial: Response,
    path: String,
    cols: u16,
    rows: u16,
    permission: Permission,
    inbox: Receiver<Job>,
    execution: Option<Execution>,
}

impl Start {
    fn dispatch(self) -> Result<Thread, &'static str> {
        #[cfg(target_os = "linux")]
        if self.execution.as_ref().and_then(|e| e.administrator.as_deref()) == Some(super::task::SUDO)
            && let Some(launcher) = SUDO.get()
        {
            let (tx, rx) = sync_channel(1);
            launcher.send((self, tx)).map_err(|_| START_FAILED)?;
            return rx
                .recv()
                .map_err(|_| START_FAILED)?
                .map_err(|_| START_FAILED);
        }
        self.spawn().map_err(|_| START_FAILED)
    }

    fn spawn(self) -> std::io::Result<Thread> {
        #[cfg(windows)]
        let receipt = self
            .execution
            .as_ref()
            .filter(|e| e.administrator.is_some())
            .map(|_| crate::elevation::Receipt::new())
            .transpose()?;
        let handle = thread::Builder::new()
            .name("omp-shell".into())
            .spawn(move || {
                let current = thread::current();
                let (cwd, task, exit) = self.execution.map_or((None, None, None), |e| {
                    (
                        Some(e.cwd),
                        Some((e.command, e.administrator, e.approval)),
                        Some(e.exit),
                    )
                });
                let terminal = launch_terminal(
                    &self.manager,
                    cwd.as_deref().unwrap_or(&self.initial.project),
                    &self.path,
                    task,
                    self.cols,
                    self.rows,
                    &self.permission,
                    Wake::new(move || current.unpark()),
                    #[cfg(windows)]
                    receipt.as_ref(),
                );
                match terminal {
                    Ok(terminal) => run(
                        terminal,
                        &self.info,
                        self.inbox,
                        &self.permission,
                        self.initial,
                        exit,
                        #[cfg(windows)]
                        receipt,
                    ),
                    Err(error) => self.initial.send(Err(error)),
                }
                drop(self.lifetime);
            })?;
        Ok(handle.thread().clone())
    }
}

impl Worker {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn start(
        id: &str,
        request: &str,
        project: &str,
        path: String,
        kind: Kind,
        cols: u16,
        rows: u16,
        manager: Arc<Manager>,
        access: Arc<Access>,
        recipient: watch::Receiver<Option<DeviceAccess>>,
        execution: Option<Execution>,
    ) -> Result<(Self, Reply, Weak<()>), &'static str> {
        let (tx, inbox) = sync_channel(COMMANDS);
        let (initial, rx) = Response::new(request.into(), project.into());
        let cancelled = Arc::new(AtomicBool::new(false));
        let permission = Permission {
            cancelled: cancelled.clone(),
            access,
            recipient,
        };
        let info = Arc::new(Info {
            id: id.into(),
            kind,
            exit: AtomicI64::new(NO_EXIT),
        });
        let lifetime = Arc::new(());
        let running = Arc::downgrade(&lifetime);
        let thread = Start {
            lifetime,
            manager,
            info: info.clone(),
            initial,
            path,
            cols,
            rows,
            permission,
            inbox,
            execution,
        }
        .dispatch()?;
        Ok((
            Self {
                tx,
                thread,
                cancelled,
                info,
                slots: Arc::new(Semaphore::new(COMMANDS)),
            },
            Reply { rx, _slot: None },
            running,
        ))
    }

    pub(super) fn submit(
        &self,
        request: String,
        project: String,
        command: Command,
        lease: Lease,
    ) -> Result<Reply, &'static str> {
        let slot = self.slots.clone().try_acquire_owned().map_err(|_| BUSY)?;
        let (response, rx) = Response::new(request, project);
        self.tx
            .try_send(Job {
                response,
                command,
                lease,
            })
            .map_err(|error| match error {
                TrySendError::Full(_) => BUSY,
                TrySendError::Disconnected(_) => STOPPED,
            })?;
        self.thread.unpark();
        Ok(Reply {
            rx,
            _slot: Some(slot),
        })
    }

    pub(super) fn tab(&self, controlled: bool) -> Tab {
        self.info.tab(controlled)
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.cancelled.store(true, Relaxed);
        self.thread.unpark();
    }
}

fn launch_terminal(
    manager: &Manager,
    project: &str,
    path: &str,
    task: Option<(omp_core::terminal::Invocation, Option<String>, Approval)>,
    cols: u16,
    rows: u16,
    permission: &Permission,
    wake: Wake,
    #[cfg(windows)] receipt: Option<&crate::elevation::Receipt>,
) -> Result<Terminal, &'static str> {
    if !permission.active() {
        return Err(DENIED);
    }
    let env = shell_environment();
    let resolved;
    let (cwd, opened, identity) = if path.is_empty() {
        (
            project,
            manager.workspace(project).ok_or(UNAVAILABLE)?,
            None,
        )
    } else {
        let (cwd, child, identity) = manager.resolve_folder(project, path).ok_or(BAD_DIRECTORY)?;
        resolved = cwd;
        (resolved.as_str(), child, Some(identity))
    };
    let (invocation, administrator, approval) = task.map_or((None, None, None), |(i, a, p)| {
        (Some(i), a, Some(p))
    });
    let task_program = invocation
        .as_ref()
        .map(|command| super::task::program(command, administrator.as_deref()));
    let (program, args) = match &task_program {
        Some((exe, args)) => (*exe, args.as_slice()),
        None => default_shell(&env)?,
    };
    let mut options = SpawnOptions::new(program, args, Path::new(cwd), cols, rows);
    options.base_env = Some(&env);
    // sudo may discard TERMINFO, including the generated kitty terminfo path.
    // An administrator command must not depend on that private terminfo entry.
    #[cfg(unix)]
    let administrator_env = administrator
        .is_some()
        .then(|| [("TERM".into(), "xterm-256color".into())]);
    #[cfg(windows)]
    let administrator_env = receipt.map(crate::elevation::Receipt::environment);
    if let Some(env) = &administrator_env {
        options.env = env;
    }
    options.shell_integration = ShellIntegration::Disabled;
    options.config = Config {
        scrollback_lines: 1_000,
        clipboard: ClipboardPolicy::from_option_string(""),
        detect_urls: false,
        surfaces: false,
        ..Config::default()
    };
    if approval.is_some_and(|approval| !approval.authorized()) {
        return Err("The original chat is no longer waiting for this command.");
    }
    if !permission.active() {
        return Err(DENIED);
    }
    let terminal = spawn_shell(options, wake, opened, || permission.active()).map_err(|error| {
        if invocation.is_some() && error == START_FAILED {
            TASK_START_FAILED
        } else {
            error
        }
    })?;
    if !permission.active() {
        return Err(DENIED);
    }
    if let Some(identity) = identity {
        if !manager
            .resolve_folder(project, path)
            .is_some_and(|(_, _, current)| current == identity)
        {
            return Err(BAD_DIRECTORY);
        }
    } else {
        manager.workspace(project).ok_or(UNAVAILABLE)?;
    }
    Ok(terminal)
}

fn spawn_shell(
    options: SpawnOptions<'_>,
    wake: Wake,
    opened: cap_std::fs::Dir,
    authorized: impl FnOnce() -> bool,
) -> Result<Terminal, &'static str> {
    let opened = opened.into_std_file();
    #[cfg(windows)]
    let directory =
        omp_core::windows_host::guard_directory(options.cwd, &opened).map_err(|_| UNAVAILABLE)?;
    if !authorized() {
        return Err(DENIED);
    }
    let mut terminal = Terminal::spawn_in(options, wake, &opened).map_err(|_| START_FAILED)?;
    #[cfg(windows)]
    directory.check().map_err(|_| UNAVAILABLE)?;
    terminal.set_input_limit(2 * MAX_INPUT);
    Ok(terminal)
}

fn default_shell(env: &[(String, String)]) -> Result<(&str, &[&'static str]), &'static str> {
    #[cfg(unix)]
    let names = ["SHELL", "COMSPEC"];
    #[cfg(windows)]
    let names = ["COMSPEC"];
    let program = names.into_iter().find_map(|name| {
        env.iter()
            .find(|(key, value)| {
                key == name && Path::new(value).is_absolute() && Path::new(value).is_file()
            })
            .map(|(_, value)| value.as_str())
    });
    #[cfg(unix)]
    return Ok((program.unwrap_or("/bin/sh"), &[]));
    #[cfg(windows)]
    return Ok((program.ok_or(START_FAILED)?, &["/D"]));
}

fn shell_environment() -> Vec<(String, String)> {
    const ALLOW: &[&str] = &[
        "COMSPEC",
        "HOME",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "LC_MESSAGES",
        "LOGNAME",
        "PATH",
        "PATHEXT",
        "SHELL",
        "SYSTEMDRIVE",
        "SYSTEMROOT",
        "TEMP",
        "TMP",
        "TMPDIR",
        "TZ",
        "USER",
        "USERNAME",
        "USERPROFILE",
    ];
    ALLOW
        .iter()
        .filter_map(|&key| std::env::var(key).ok().map(|value| (key.into(), value)))
        .collect()
}

fn run(
    mut terminal: Terminal,
    info: &Info,
    inbox: Receiver<Job>,
    permission: &Permission,
    initial: Response,
    mut completion: Option<oneshot::Sender<i32>>,
    #[cfg(windows)] mut receipt: Option<crate::elevation::Receipt>,
) {
    let mut output = Output::new();
    let mut limit = InputLimit(Instant::now());
    // No PTY bytes have been pumped: even if the reader has already received
    // output, the initial blank screen and cursor describe a clean checkpoint.
    initial.send(output.snapshot(&terminal, info));
    let mut tee = Tee {
        raw: Some(Vec::new()),
        ..Tee::default()
    };
    loop {
        if !permission.active() {
            return;
        }
        terminal.pump_tee(&mut tee);
        // Automatic terminal replies compete for the same bounded PTY buffer.
        // Do not attribute a rejected automatic reply to the next user write.
        let _ = terminal.take_input_overflow();
        let raw = tee.raw.as_mut().unwrap();
        output.append(raw);
        raw.clear();
        drop(terminal.screen_mut().take_events());
        if info.exit().is_none() && terminal.exit_status().is_some() {
            let code = terminal.confirmed_exit_status();
            #[cfg(windows)]
            let code = receipt.take().map_or(code, |r| r.confirmed_exit(code));
            info.exit.store(code.map_or(i64::MIN, i64::from), Relaxed);
            if let Some(sender) = completion.take()
                && let Some(code) = code
            {
                let _ = sender.send(code);
            }
        }
        match inbox.try_recv() {
            Ok(Job {
                response,
                command,
                lease,
            }) => {
                let result = (|| {
                    let lease = lease.upgrade().ok_or(NOT_ATTACHED)?;
                    let active = lease.lock().unwrap();
                    if !*active {
                        return Err(NOT_ATTACHED);
                    }
                    if !permission.active() {
                        return Err(DENIED);
                    }
                    // A revoked lease can finish encoding output. The router
                    // checks the same lease before forwarding that output.
                    if matches!(&command, Command::Attach | Command::Read(_)) {
                        drop(active);
                    }
                    perform(&mut terminal, &mut output, info, &mut limit, command)
                })();
                response.send(result);
            }
            Err(TryRecvError::Disconnected) => return,
            Err(TryRecvError::Empty) => {
                let wait = terminal
                    .sync_deadline()
                    .map_or(POLICY_INTERVAL, |deadline| {
                        deadline
                            .saturating_duration_since(Instant::now())
                            .min(POLICY_INTERVAL)
                    });
                thread::park_timeout(wait);
            }
        }
    }
}

fn perform(
    terminal: &mut Terminal,
    output: &mut Output,
    info: &Info,
    limit: &mut InputLimit,
    command: Command,
) -> Result<Event, &'static str> {
    match command {
        Command::Attach => output.attach(terminal, info),
        Command::Read(cursor) => {
            if let Some((cursor, data, more)) = output.read(cursor) {
                Ok(Event::Output {
                    id: info.id.clone(),
                    cursor,
                    data,
                    more,
                    exit: if more { None } else { info.exit() },
                    password: info.exit().is_none() && terminal.password_input(),
                })
            } else {
                output.attach(terminal, info)
            }
        }
        Command::Write { data, paste } => {
            if info.exit().is_some() {
                return Err(STOPPED);
            }
            let bytes = STANDARD
                .decode(data)
                .map_err(|_| "Terminal input is not valid base64.")?;
            if bytes.len() > MAX_INPUT {
                return Err("Terminal input is too large. Send a smaller piece.");
            }
            let text = if paste {
                Some(std::str::from_utf8(&bytes).map_err(|_| "Pasted text must be UTF-8.")?)
            } else {
                None
            };
            if !limit.take(bytes.len()) {
                return Err("Terminal input is arriving too quickly. Wait and try again.");
            }
            if let Some(text) = text {
                terminal.paste(text, Vec::new());
            } else {
                terminal.write(&bytes);
            }
            if terminal.take_input_overflow() {
                return Err(
                    "The terminal input buffer is full. Wait for the program to read input.",
                );
            }
            Ok(Event::Done)
        }
        Command::Resize {
            cols,
            rows,
            width,
            height,
        } => {
            terminal.resize_pixels(cols, rows, CellSize::new(width.into(), height.into()));
            Ok(Event::Done)
        }
    }
}

struct InputLimit(Instant);

impl InputLimit {
    fn take(&mut self, bytes: usize) -> bool {
        let now = Instant::now();
        let next = self.0.max(now) + Duration::from_secs_f64(bytes as f64 / INPUT_RATE as f64);
        if next.duration_since(now) > Duration::from_secs_f64(MAX_INPUT as f64 / INPUT_RATE as f64)
        {
            return false;
        }
        self.0 = next;
        true
    }
}

struct Output {
    bytes: VecDeque<u8>,
    end: u64,
    // Only accept the last cursor sent to the current attachment. Any stale,
    // lagged, or out-of-range cursor gets a new checkpoint, not old raw bytes.
    delivered: u64,
}

impl Output {
    fn new() -> Self {
        // Per-terminal start offset; keep ample room within exact JSON integers.
        let prefix = uuid::Uuid::new_v4().as_u128() as u64 & ((1 << 40) - 1);
        Self {
            bytes: VecDeque::new(),
            end: prefix,
            delivered: prefix,
        }
    }

    fn append(&mut self, bytes: &[u8]) {
        self.end += bytes.len() as u64;
        let stored = &bytes[bytes.len().saturating_sub(OUTPUT_CAPACITY)..];
        let excess = (self.bytes.len() + stored.len()).saturating_sub(OUTPUT_CAPACITY);
        self.bytes.drain(..excess);
        self.bytes.extend(stored);
    }

    fn read(&mut self, cursor: u64) -> Option<(u64, String, bool)> {
        if cursor != self.delivered {
            return None;
        }
        let remaining = usize::try_from(self.end.checked_sub(cursor)?).ok()?;
        let start = self.bytes.len().checked_sub(remaining)?;
        let len = remaining.min(MAX_OUTPUT);
        let (front, back) = self.bytes.as_slices();
        let data = if start >= front.len() {
            let start = start - front.len();
            STANDARD.encode(&back[start..start + len])
        } else if start + len <= front.len() {
            STANDARD.encode(&front[start..start + len])
        } else {
            let prefix = &front[start..];
            let mut page = Vec::with_capacity(len);
            page.extend_from_slice(prefix);
            page.extend_from_slice(&back[..len - prefix.len()]);
            STANDARD.encode(page)
        };
        self.delivered += len as u64;
        Some((self.delivered, data, len < remaining))
    }

    fn attach(&mut self, terminal: &Terminal, info: &Info) -> Result<Event, &'static str> {
        // The live snapshot intentionally omits unfinished ESC/APC state for
        // the library's imageless mirror stream. Raw tee needs a clean boundary.
        if info.exit().is_none() && terminal.output_pending() {
            return Err("Terminal output is still arriving. Try attaching again shortly.");
        }
        self.snapshot(terminal, info)
    }

    fn snapshot(&mut self, terminal: &Terminal, info: &Info) -> Result<Event, &'static str> {
        let screen = terminal.screen();
        if !screen.can_save_live() {
            return Err(
                "The terminal is receiving a graphics upload. Try attaching again shortly.",
            );
        }
        let live = screen.save_live();
        if live.len() > MAX_SCREEN_BYTES {
            return Err(
                "The terminal screen is too large to attach. Clear it in the open window and try again.",
            );
        }
        let history = if screen.history_len() == 0 {
            String::new()
        } else {
            let bytes = screen.save_history_within(MAX_HISTORY_BYTES);
            if bytes.len() <= MAX_HISTORY_BYTES {
                STANDARD.encode(bytes)
            } else {
                String::new()
            }
        };
        Ok(Event::Attached {
            tab: info.tab(true),
            screen: STANDARD.encode(live),
            history,
            cursor: self.checkpoint(),
        })
    }

    fn checkpoint(&mut self) -> u64 {
        self.delivered = self.end;
        self.delivered
    }
}

#[cfg(test)]
mod tests;
