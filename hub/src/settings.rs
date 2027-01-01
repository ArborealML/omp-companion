use std::{
    future::poll_fn,
    io::{self, Write},
    pin::Pin,
    process::Stdio,
    sync::Arc,
    task::Poll,
    time::Duration,
};

use omp_core::protocol::{SettingEdit, SettingsSnapshot};
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncReadExt, AsyncWrite},
    process::{Child, ChildStdin, ChildStdout, Command},
    sync::OwnedSemaphorePermit,
    task::spawn_blocking,
    time::{Instant, timeout, timeout_at},
};

const HELLO: &[u8; 15] = b"OMP-SETTINGS/1\n";
const MAX_INPUT: usize = 16 * 1024;
pub(super) const MAX_OUTPUT: usize = 2 * 1024 * 1024;
// A cold Windows launch of the packaged CLI took 5.57 s on the native runner.
// Only allow extra time before the greeting, not for an authorized operation.
pub(super) const HELLO_TIMEOUT: Duration = Duration::from_secs(if cfg!(windows) { 12 } else { 2 });
pub(super) const RESPONSE_TIMEOUT: Duration = Duration::from_secs(8);

pub(super) type Availability = Arc<dyn Fn() -> bool + Send + Sync>;

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(super) enum Error {
    Invalid,
    Stale,
    Unavailable,
    Readonly,
    Failed,
    #[serde(skip)]
    Busy,
    #[serde(skip)]
    Uncertain,
    #[serde(skip)]
    Unsupported,
}

impl Error {
    pub(super) fn code(self) -> &'static str {
        match self {
            Self::Invalid => "invalid",
            Self::Stale => "stale",
            Self::Unavailable => "unavailable",
            Self::Readonly => "readonly",
            Self::Failed => "failed",
            Self::Busy => "busy",
            Self::Uncertain => "uncertain",
            Self::Unsupported => "unsupported",
        }
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Reply {
    Error { error: Error },
    Snapshot(SettingsSnapshot),
}

#[derive(Serialize)]
struct Input<'a> {
    workspace: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    edit: Option<&'a SettingEdit>,
}

struct Line {
    bytes: Vec<u8>,
    limit: usize,
}

impl Write for Line {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > self.limit - self.bytes.len() {
            return Err(io::Error::other("helper input exceeds limit"));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(super) fn input(workspace: bool, edit: Option<&SettingEdit>) -> Result<Vec<u8>, Error> {
    if edit.is_some_and(|edit| {
        use serde_json::Value::{Bool, Number, String};
        edit.revision.is_empty()
            || edit.id.is_empty()
            || !matches!(edit.value, None | Some(Bool(_) | Number(_) | String(_)))
    }) {
        return Err(Error::Invalid);
    }
    encode_line(&Input { workspace, edit }, MAX_INPUT)
}

pub(super) fn encode_line(value: &impl Serialize, limit: usize) -> Result<Vec<u8>, Error> {
    let mut line = Line {
        bytes: Vec::new(),
        limit,
    };
    serde_json::to_writer(&mut line, value).map_err(|_| Error::Invalid)?;
    line.write_all(b"\n").map_err(|_| Error::Invalid)?;
    Ok(line.bytes)
}

pub(super) async fn blocking<T: Send + 'static>(
    slot: &Arc<impl Send + Sync + 'static>,
    deadline: Instant,
    job: impl FnOnce() -> Result<T, Error> + Send + 'static,
) -> Result<T, Error> {
    let slot = slot.clone();
    let mut worker = spawn_blocking(move || {
        let result = if Instant::now() >= deadline {
            Err(Error::Unavailable)
        } else {
            job()
        };
        // A running blocking task cannot be aborted. If it outlives the
        // deadline, drop its result (possibly a child) before releasing capacity.
        (result, slot)
    });
    match timeout_at(deadline, &mut worker).await {
        Ok(result) => result.map_err(|_| Error::Failed)?.0,
        Err(_) => {
            worker.abort();
            Err(Error::Unavailable)
        }
    }
}

pub(super) async fn spawn(
    mut command: Command,
    slot: &Arc<impl Send + Sync + 'static>,
    available: Availability,
    deadline: Instant,
) -> Result<Child, Error> {
    blocking(slot, deadline, move || {
        if !available() || Instant::now() >= deadline {
            return Err(Error::Unavailable);
        }
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|_| Error::Unsupported)
    })
    .await
}

pub(super) async fn hello<const N: usize>(
    stdout: &mut ChildStdout,
    expected: &[u8; N],
    deadline: Instant,
) -> Result<(), Error> {
    let mut hello = [0; N];
    match timeout_at(deadline, stdout.read_exact(&mut hello)).await {
        Ok(Ok(_)) if &hello == expected => Ok(()),
        _ => Err(Error::Unsupported),
    }
}

pub(super) async fn write_authorized(
    stdin: &mut ChildStdin,
    input: &[u8],
    sent: &mut usize,
    deadline: Instant,
    authorized: impl Fn() -> bool,
) -> Result<(), Error> {
    while *sent < input.len() {
        // Recheck after a full pipe becomes writable, before sending more.
        let count = poll_fn(|cx| {
            if !authorized() {
                return Poll::Ready(Err(Error::Stale));
            }
            if Instant::now() >= deadline {
                return Poll::Ready(Err(Error::Failed));
            }
            Pin::new(&mut *stdin)
                .poll_write(cx, &input[*sent..])
                .map_err(|_| Error::Failed)
        })
        .await?;
        if count == 0 {
            return Err(Error::Failed);
        }
        *sent += count;
    }
    Ok(())
}

pub(super) async fn kill(child: &mut Child) {
    let _ = timeout(Duration::from_secs(1), child.kill()).await;
}

pub(super) async fn run(
    command: Command,
    input: Vec<u8>,
    edit: bool,
    authorized: impl Fn() -> bool,
    available: Availability,
    slot: OwnedSemaphorePermit,
) -> Result<SettingsSnapshot, Error> {
    if !authorized() {
        return Err(Error::Stale);
    }
    let slot = Arc::new(slot);
    let hello_deadline = Instant::now() + HELLO_TIMEOUT;
    let mut child = spawn(command, &slot, available.clone(), hello_deadline).await?;
    let mut stdin = child.stdin.take().expect("piped settings stdin");
    let mut stdout = child.stdout.take().expect("piped settings stdout");
    let result = async {
        hello(&mut stdout, HELLO, hello_deadline).await?;
        let response_deadline = Instant::now() + RESPONSE_TIMEOUT;
        blocking(&slot, response_deadline, move || {
            available().then_some(()).ok_or(Error::Unavailable)
        })
        .await?;
        let mut sent = 0;
        let response = timeout_at(response_deadline, async {
            write_authorized(&mut stdin, &input, &mut sent, response_deadline, authorized).await?;
            drop(stdin);
            let mut output = Vec::new();
            stdout
                .take((MAX_OUTPUT + 1) as u64)
                .read_to_end(&mut output)
                .await
                .map_err(|_| Error::Failed)?;
            if output.len() > MAX_OUTPUT {
                return Err(Error::Failed);
            }
            let line = output.strip_suffix(b"\n").ok_or(Error::Failed)?;
            if line.contains(&b'\n') {
                return Err(Error::Failed);
            }
            let reply = serde_json::from_slice(line).map_err(|_| Error::Failed)?;
            let status = child.wait().await.map_err(|_| Error::Failed)?;
            match reply {
                Reply::Snapshot(snapshot) if status.success() => Ok(snapshot),
                Reply::Snapshot(_) => Err(Error::Failed),
                Reply::Error { error } => Err(error),
            }
        })
        .await;
        response.unwrap_or_else(|_| {
            Err(if edit && sent == input.len() {
                Error::Uncertain
            } else {
                Error::Failed
            })
        })
    }
    .await;
    if result.is_err() {
        // On failed exchange (including a missing handshake), close and reap
        // the dedicated child. Its stderr never reaches the hub or client.
        kill(&mut child).await;
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::{Semaphore, oneshot};

    #[tokio::test]
    async fn settings_timeout_retains_capacity_until_blocking_worker_exits() {
        let capacity = Arc::new(Semaphore::new(1));
        let slot = Arc::new(capacity.clone().try_acquire_owned().unwrap());
        let (entered, checking) = oneshot::channel();
        let (release, held) = std::sync::mpsc::channel();

        let result = {
            let worker = blocking(
                &slot,
                Instant::now() + Duration::from_millis(300),
                move || {
                    entered.send(()).unwrap();
                    held.recv().unwrap();
                    Ok(())
                },
            );
            tokio::pin!(worker);
            tokio::select! {
                entered = checking => entered.unwrap(),
                _ = &mut worker => panic!("worker deadline elapsed before it was held"),
            }
            worker.await
        };
        assert_eq!(result, Err(Error::Unavailable));
        drop(slot);
        assert!(
            capacity.try_acquire().is_err(),
            "timed-out worker freed its slot early"
        );
        release.send(()).unwrap();
        let _slot = timeout(Duration::from_secs(1), capacity.acquire())
            .await
            .expect("blocking worker never released its slot")
            .unwrap();
    }
}
