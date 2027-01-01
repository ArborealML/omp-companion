//! One verified local text writer, not the personal CLI or an inference client.
//! The host owns authorization, journal effects and the decision to replace a
//! writer. This module owns only the private channel and the dedicated lease.

use omp_core::restricted_writer::{Command, Id, Input, MAX_BYTES, Reply, Scope, Target};
use std::fs::{self, File};
use std::future::poll_fn;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;
use std::task::Poll;
use std::time::Duration;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command as Process};
use tokio::time::{Instant, timeout_at};
use uuid::Uuid;

mod owner;
pub(super) use owner::{Owner, OwnerIdentity};

#[cfg(all(test, target_os = "linux"))]
mod tests;

const DEADLINE: Duration = Duration::from_secs(3);
const MAX_EXECUTABLE: u64 = 256 * 1024 * 1024;

type Result<T, E = Error> = std::result::Result<T, E>;

// Deliberately opaque: OS and SQLite diagnostics can contain private paths;
// neither wire records nor launch secrets belong in diagnostics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Error {
    Unsupported,
    Executable,
    Ownership,
    Scope,
    Held,
    LeaseLost,
    Authority,
    State,
    InvalidCommand,
    Io,
    Protocol,
    Deadline,
    ExitUnconfirmed,
}

impl From<std::io::Error> for Error {
    fn from(_: std::io::Error) -> Self {
        Self::Io
    }
}

impl From<rusqlite::Error> for Error {
    fn from(err: rusqlite::Error) -> Self {
        match err.sqlite_error_code() {
            Some(rusqlite::ErrorCode::DatabaseBusy) => Self::Held,
            _ => Self::Ownership,
        }
    }
}

pub(super) struct Executable {
    _directory: tempfile::TempDir,
    path: PathBuf,
}

impl Executable {
    /// Pin the exact compiled writer bytes from a trusted launch manifest. The
    /// digest is independent of the install path. Never run the input path:
    /// read, verify and stage a private executable under a fresh directory.
    pub(super) fn verify(path: &Path, sha256: &[u8; 32]) -> Result<Self> {
        if !cfg!(target_os = "linux") {
            return Err(Error::Unsupported);
        }
        Self::stage(path, sha256).map_err(|_| Error::Executable)
    }

    fn stage(path: &Path, expected: &[u8; 32]) -> Result<Self> {
        let source = fs::symlink_metadata(path)?;
        if !path.is_absolute() || !source.is_file() || source.len() > MAX_EXECUTABLE {
            return Err(Error::Executable);
        }
        let dir = tempfile::Builder::new().prefix("omp-writer-").tempdir()?;
        let stage = fs::canonicalize(dir.path())?.join("writer");
        let mut bytes = File::open(path)?.take(MAX_EXECUTABLE + 1);
        if !bytes.get_ref().metadata()?.is_file() {
            return Err(Error::Executable);
        }
        let mut file = File::create_new(&stage)?;
        let mut hash = ring::digest::Context::new(&ring::digest::SHA256);
        let mut buffer = [0; 64 * 1024];
        loop {
            let len = bytes.read(&mut buffer)?;
            if len == 0 {
                break;
            }
            hash.update(&buffer[..len]);
            file.write_all(&buffer[..len])?;
        }
        if bytes.limit() == 0 || hash.finish().as_ref() != expected {
            return Err(Error::Executable);
        }
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o500))?;
        }
        Ok(Self { _directory: dir, path: stage })
    }

    #[cfg(target_os = "linux")]
    fn command(&self, owner: &Owner) -> Result<Process> {
        use std::os::unix::fs::MetadataExt;
        const BWRAP: &str = "/usr/bin/bwrap";
        let stat = fs::symlink_metadata(BWRAP).map_err(|_| Error::Unsupported)?;
        if !stat.is_file() || stat.uid() != 0 || stat.mode() & 0o6022 != 0 {
            return Err(Error::Unsupported);
        }
        // Standard process controls clear env, cwd and stdio; the clean Bun
        // pilot still had host file, process and network access. The measured
        // Linux namespace boundary is additive and mandatory. Mount only the
        // runtime libraries, verified binary and dedicated SQLite lease, not
        // even the lease's parent directory. These flags must all succeed.
        let mut cmd = Process::new(BWRAP);
        cmd.args([
            "--unshare-user", "--disable-userns", "--assert-userns-disabled",
            "--unshare-net", "--unshare-pid", "--unshare-ipc", "--unshare-uts",
            "--die-with-parent", "--new-session", "--clearenv",
            "--ro-bind", "/usr/lib", "/usr/lib",
            "--ro-bind-try", "/usr/lib64", "/usr/lib64",
            "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64",
            "--dev", "/dev", "--proc", "/proc",
            "--size", "16777216", "--tmpfs", "/tmp",
            "--dir", "/work", "--bind",
        ])
        .arg(owner.file())
        .args(["/work/owner.sqlite", "--ro-bind"])
        .arg(&self.path)
        .args(["/restricted-writer", "--chdir", "/work", "--remount-ro", "/", "--", "/restricted-writer"])
        .current_dir("/")
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
        Ok(cmd)
    }

    #[cfg(not(target_os = "linux"))]
    fn command(&self, _: &Owner) -> Result<Process> {
        Err(Error::Unsupported)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Active,
    Suspended,
    Uncertain,
    Exited,
}

struct Channel {
    input: ChildStdin,
    output: BufReader<ChildStdout>,
}

impl Channel {
    async fn send<G>(
        &mut self,
        frame: &[u8],
        authorize: &mut impl FnMut() -> Option<G>,
        began: &mut bool,
    ) -> Result<()> {
        let mut remaining = frame;
        while !remaining.is_empty() {
            let len = poll_fn(|cx| {
                // Hold a current authority guard across this non-blocking write
                // attempt, never while waiting for the pipe to become writable.
                let Some(_authority) = authorize() else {
                    return Poll::Ready(Err(Error::Authority));
                };
                Pin::new(&mut self.input).poll_write(cx, remaining).map_err(Error::from)
            })
            .await?;
            if len == 0 {
                return Err(Error::Io);
            }
            *began = true;
            remaining = &remaining[len..];
        }
        Ok(())
    }
}

async fn receive(
    output: &mut (impl AsyncBufRead + Unpin),
    scope: Scope,
    target: Option<&Target>,
) -> Result<Reply> {
    let mut fragment = Vec::new();
    loop {
        let data = output.fill_buf().await?;
        if data.is_empty() {
            return Err(Error::Io);
        }
        let lf = data.iter().position(|&byte| byte == b'\n');
        let len = lf.unwrap_or(data.len());
        if fragment.len() + len > MAX_BYTES {
            return Err(Error::Protocol);
        }
        if lf.is_some() {
            let reply = if fragment.is_empty() {
                scope.decode(&data[..len], target)
            } else {
                fragment.extend_from_slice(&data[..len]);
                scope.decode(&fragment, target)
            };
            output.consume(len + 1);
            return reply.ok_or(Error::Protocol);
        }
        fragment.extend_from_slice(data);
        output.consume(len);
    }
}

pub(super) struct Writer {
    channel: Option<Channel>,
    child: Child,
    owner: Owner,
    scope: Scope,
    phase: Phase,
}

impl Writer {
    /// The caller serializes launch and passes a live authority check for the
    /// exact scope. Once issued, a generation cannot launch again, even if the
    /// caller is canceled, the hub dies, or there was no valid handshake.
    pub(super) async fn launch<G>(
        owner: &Owner,
        executable: &Executable,
        scope: Scope,
        mut authorize: impl FnMut() -> Option<G>,
    ) -> Result<Self> {
        let mut process = executable.command(owner)?;
        {
            let _authority = authorize().ok_or(Error::Authority)?;
            owner.issue(scope)?;
        }
        let mut child = process.spawn()?;
        let channel = Channel {
            input: child.stdin.take().ok_or(Error::Io)?,
            output: BufReader::new(child.stdout.take().ok_or(Error::Io)?),
        };
        let mut writer = Self {
            channel: Some(channel), child, owner: owner.clone(), scope, phase: Phase::Uncertain,
        };
        let deadline = Instant::now() + DEADLINE;
        let ticket = Id(Uuid::new_v4());
        let challenge = Id(Uuid::new_v4());
        // The ticket is scoped to, sent only on and redeemed only on these
        // parent-held pipes. No registry lookup, external redemption or reuse.
        timeout_at(deadline, async {
            let mut began = false;
            let response = writer.message(&Command::Bind { ticket }, &mut authorize, &mut began).await?;
            if !matches!(response, Some(Reply::Redeem { ticket: echoed }) if echoed == ticket) {
                return Err(Error::Protocol);
            }
            writer.owner.require_lease(scope)?;
            if Instant::now() >= deadline {
                return Err(Error::Deadline);
            }
            let response = writer.message(&Command::Activate { challenge }, &mut authorize, &mut began).await?;
            if !matches!(response, Some(Reply::Ready { challenge: echoed }) if echoed == challenge) {
                return Err(Error::Protocol);
            }
            writer.owner.require_lease(scope)?;
            if Instant::now() >= deadline {
                return Err(Error::Deadline);
            }
            let _authority = authorize().ok_or(Error::Authority)?;
            Ok(())
        })
        .await
        .map_err(|_| Error::Deadline)??;
        writer.phase = Phase::Active;
        Ok(writer)
    }

    /// Dispatch one data exchange under the current grant. The authority
    /// closure must check the caller's exact command target and current policy;
    /// equality with the launch scope alone does not grant access. Use a guard
    /// from the host's authority gate, or `()` when serialized by the caller.
    /// A `Committed` write has no wire reply; `None` is not an acknowledgment.
    pub(super) async fn exchange<G>(
        &mut self,
        scope: Scope,
        command: Command,
        authorize: impl FnMut() -> Option<G>,
    ) -> Result<Option<Reply>> {
        self.check_phase(scope, Phase::Active)?;
        let (target, expects_reply) = match &command {
            Command::Deliver { target, .. }
            | Command::Admitted { target }
            | Command::Question { target, .. }
            | Command::Complete { target, .. }
            | Command::Status { target } => (target, true),
            Command::Committed { target, .. } => (target, false),
            _ => return Err(Error::InvalidCommand),
        };
        self.transact(
            &command,
            Some(target),
            expects_reply,
            authorize,
            |reply| match (&command, reply) {
                (Command::Deliver { input: Input::Prompt { .. }, .. }, Some(Reply::Admit { .. }))
                | (Command::Deliver { input: Input::Steer { .. } | Input::Answer { .. }, .. }, Some(Reply::Consume { .. }))
                | (Command::Deliver { .. }, Some(Reply::Refused { .. }))
                | (Command::Admitted { .. }, Some(Reply::Request { .. }))
                | (Command::Status { .. }, Some(Reply::Disposition { .. }))
                | (Command::Committed { .. }, None) => true,
                (Command::Question { question, .. }, Some(Reply::Waiting { question: echoed, .. })) => question == echoed,
                (Command::Complete { text, .. }, Some(Reply::Publish { text: returned, .. })) => text == returned,
                _ => false,
            },
        ).await
    }

    pub(super) async fn suspend(&mut self, scope: Scope) -> Result<()> {
        self.check_phase(scope, Phase::Active)?;
        let challenge = Id(Uuid::new_v4());
        self.transact(&Command::Suspend { challenge }, None, true, || Some(()), |reply| {
            matches!(reply, Some(Reply::Suspended { challenge: echoed }) if *echoed == challenge)
        }).await?;
        self.phase = Phase::Suspended;
        Ok(())
    }

    /// Resume on the original authenticated pipes, never through a new launch.
    pub(super) async fn resume<G>(
        &mut self,
        scope: Scope,
        authorize: impl FnMut() -> Option<G>,
    ) -> Result<()> {
        self.check_phase(scope, Phase::Suspended)?;
        let challenge = Id(Uuid::new_v4());
        self.transact(&Command::Resume { challenge }, None, true, authorize, |reply| {
            matches!(reply, Some(Reply::Resumed { challenge: echoed }) if *echoed == challenge)
        }).await?;
        self.phase = Phase::Active;
        Ok(())
    }

    pub(super) async fn stop(&mut self) -> Result<()> {
        if matches!(self.phase, Phase::Active | Phase::Suspended) {
            self.transact(&Command::Stop {}, None, true, || Some(()), |reply| {
                matches!(reply, Some(Reply::Stopped {}))
            }).await?;
        }
        self.confirm_exit().await
    }

    /// Close both pipes and wait for the tracked launcher to report exit, then
    /// obtain the original SQLite lease before releasing this generation.
    /// A signaled launcher cannot speak for the child inside its PID namespace.
    /// Exit proof never reconciles an admitted turn or permits its replay.
    pub(super) async fn confirm_exit(&mut self) -> Result<()> {
        if self.phase == Phase::Exited {
            return Ok(());
        }
        self.fence();
        let status = timeout_at(Instant::now() + DEADLINE, self.child.wait())
            .await
            .map_err(|_| Error::Deadline)?
            .map_err(|_| Error::ExitUnconfirmed)?;
        if status.code().is_none() {
            return Err(Error::ExitUnconfirmed);
        }
        self.owner.exited(self.scope)?;
        self.phase = Phase::Exited;
        Ok(())
    }

    fn check_phase(&self, scope: Scope, phase: Phase) -> Result<()> {
        if scope != self.scope {
            return Err(Error::Scope);
        }
        if self.phase != phase {
            return Err(Error::State);
        }
        Ok(())
    }

    fn fence(&mut self) {
        self.phase = Phase::Uncertain;
        self.channel = None;
    }

    async fn transact<G>(
        &mut self,
        command: &Command,
        target: Option<&Target>,
        expects_reply: bool,
        mut authorize: impl FnMut() -> Option<G>,
        accepts: impl FnOnce(&Option<Reply>) -> bool,
    ) -> Result<Option<Reply>> {
        // Preflight invalid input without touching the live channel.
        let frame = frame(self.scope, command)?;
        if let Err(err) = self.owner.require_lease(self.scope) {
            self.fence();
            return Err(err);
        }
        // Cancellation during write/read leaves Uncertain, never permits a
        // second command to reuse this channel or silently replay the first.
        let previous = std::mem::replace(&mut self.phase, Phase::Uncertain);
        let mut began = false;
        let deadline = Instant::now() + DEADLINE;
        let result = timeout_at(deadline, self.transfer(&frame, target, expects_reply, &mut authorize, &mut began))
            .await
            .map_err(|_| Error::Deadline)
            .and_then(|result| result)
            .and_then(|reply| {
                if !accepts(&reply) {
                    return Err(Error::Protocol);
                }
                // A Stop reply can arrive after the writer has released the
                // lease; confirm_exit separately checks release and reaps it.
                if !matches!(command, Command::Stop {}) {
                    self.owner.require_lease(self.scope)?;
                }
                let _authority = authorize().ok_or(Error::Authority)?;
                Ok(reply)
            });
        match result {
            Ok(_) => self.phase = previous,
            Err(Error::Authority) if !began => self.phase = previous,
            Err(_) => self.fence(),
        }
        result
    }

    async fn message<G>(
        &mut self,
        command: &Command,
        authorize: &mut impl FnMut() -> Option<G>,
        began: &mut bool,
    ) -> Result<Option<Reply>> {
        let frame = frame(self.scope, command)?;
        self.transfer(&frame, None, true, authorize, began).await
    }

    async fn transfer<G>(
        &mut self,
        frame: &[u8],
        target: Option<&Target>,
        expects_reply: bool,
        authorize: &mut impl FnMut() -> Option<G>,
        began: &mut bool,
    ) -> Result<Option<Reply>> {
        let channel = self.channel.as_mut().ok_or(Error::State)?;
        channel.send(frame, authorize, began).await?;
        if !expects_reply {
            return Ok(None);
        }
        receive(&mut channel.output, self.scope, target).await.map(Some)
    }
}

fn frame(scope: Scope, command: &Command) -> Result<Vec<u8>> {
    let mut frame = scope.encode(command).ok_or(Error::InvalidCommand)?;
    frame.push(b'\n');
    Ok(frame)
}
