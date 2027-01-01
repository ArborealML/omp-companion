use std::{future::Future, sync::Arc, time::Duration};

use omp_core::providers::{Action, Event};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, BufReader},
    process::{ChildStdin, Command},
    sync::{OwnedSemaphorePermit, oneshot},
    time::{Instant, timeout_at},
};
use tokio_tungstenite::tungstenite::http::Uri;

use crate::settings::{self, Availability, Error, HELLO_TIMEOUT, MAX_OUTPUT, RESPONSE_TIMEOUT};

const HELLO: &[u8; 21] = b"ARBALEST-PROVIDERS/1\n";
const MAX_INPUT: usize = 64 * 1024;
const OPERATION_TIMEOUT: Duration = Duration::from_secs(30);
const LOGIN_TIMEOUT: Duration = Duration::from_secs(10 * 60);

pub(super) type Slots = (OwnedSemaphorePermit, OwnedSemaphorePermit);
pub(super) type Answer = Option<oneshot::Receiver<Vec<u8>>>;

#[derive(PartialEq, Eq)]
enum Exchange {
    List,
    Login,
    Change,
}

pub(super) struct Initial {
    line: Vec<u8>,
    exchange: Exchange,
}

impl Initial {
    pub(super) fn encode(action: &Action) -> Result<Self, Error> {
        let exchange = match action {
            Action::List | Action::Refresh => Exchange::List,
            Action::Login { .. } => Exchange::Login,
            Action::Key { .. }
            | Action::Custom { .. }
            | Action::Test { .. }
            | Action::Select { .. }
            | Action::Logout { .. } => Exchange::Change,
            Action::Answer { .. } | Action::Cancel => return Err(Error::Invalid),
        };
        Ok(Self {
            line: encode(action)?,
            exchange,
        })
    }
}

pub(super) fn encode(action: &Action) -> Result<Vec<u8>, Error> {
    if matches!(action, Action::Refresh) {
        return settings::encode_line(&serde_json::json!({"op":"list", "refresh":true}), MAX_INPUT);
    }
    settings::encode_line(action, MAX_INPUT)
}

// The managed CLI checks the origin against its official provider catalog.
// Also reject malformed, non-HTTPS, or ambiguous URLs at the protocol boundary.
fn secure_url(url: &str) -> bool {
    !url.contains('\\')
        && url.parse::<Uri>().is_ok_and(|uri| {
            uri.scheme_str() == Some("https")
                && uri.authority().is_some_and(|authority| {
                    !authority.host().is_empty() && !authority.as_str().contains(['@', '%'])
                })
        })
}

async fn send(
    stdin: &mut ChildStdin,
    line: &[u8],
    slots: &Arc<Slots>,
    available: Availability,
    authorized: impl Fn() -> bool,
    deadline: Instant,
) -> Result<(), Error> {
    let deadline = deadline.min(Instant::now() + RESPONSE_TIMEOUT);
    settings::blocking(slots, deadline, move || {
        available().then_some(()).ok_or(Error::Unavailable)
    })
    .await?;
    let mut sent = 0;
    timeout_at(
        deadline,
        settings::write_authorized(stdin, line, &mut sent, deadline, authorized),
    )
    .await
    .map_err(|_| Error::Failed)?
}

pub(super) async fn run(
    command: Command,
    initial: Initial,
    available: Availability,
    slots: Slots,
    authorized: impl Fn() -> bool,
    cancelled: impl Future<Output = ()>,
    mut challenge: impl FnMut(Event) -> Result<Answer, Error>,
) -> Result<Event, Error> {
    if !authorized() {
        return Err(Error::Stale);
    }
    let slots = Arc::new(slots);
    let hello_deadline = Instant::now() + HELLO_TIMEOUT;
    tokio::pin!(cancelled);
    let mut child = tokio::select! {
        biased;
        _ = &mut cancelled => return Err(Error::Stale),
        child = settings::spawn(command, &slots, available.clone(), hello_deadline) => child?,
    };
    let mut stdin = child.stdin.take().expect("piped providers stdin");
    let mut stdout = child.stdout.take().expect("piped providers stdout");
    let result = tokio::select! {
        biased;
        _ = &mut cancelled => Err(Error::Stale),
        result = async {
            settings::hello(&mut stdout, HELLO, hello_deadline).await?;
            let Initial { line, exchange } = initial;
            let deadline = Instant::now() + if exchange == Exchange::Login { LOGIN_TIMEOUT } else { OPERATION_TIMEOUT };
            timeout_at(deadline, async {
                send(&mut stdin, &line, &slots, available.clone(), &authorized, deadline).await?;
                drop(line);
                let mut stdout = BufReader::new(stdout);
                let mut line = Vec::new();
                let mut remaining = MAX_OUTPUT;
                let mut answer: Answer = None;
                let terminal = loop {
                    line.clear();
                    let count = {
                        let mut limited = (&mut stdout).take((remaining + 1) as u64);
                        let next = limited.read_until(b'\n', &mut line);
                        tokio::pin!(next);
                        if let Some(response) = answer.as_mut() {
                            tokio::select! {
                                biased;
                                count = &mut next => count,
                                line = response => {
                                    answer = None;
                                    send(&mut stdin, &line.map_err(|_| Error::Stale)?, &slots, available.clone(), &authorized, deadline).await?;
                                    next.await
                                }
                            }
                        } else {
                            next.await
                        }
                    }.map_err(|_| Error::Failed)?;
                    remaining = remaining.checked_sub(count).ok_or(Error::Failed)?;
                    let event = serde_json::from_slice::<Event>(line.strip_suffix(b"\n").ok_or(Error::Failed)?)
                        .map_err(|_| Error::Failed)?;
                    match &event {
                        Event::Catalog { .. } if exchange == Exchange::List => break event,
                        // The browser can complete login while an optional
                        // paste prompt is still on the client.
                        Event::Done
                            if exchange == Exchange::Login
                                || (exchange == Exchange::Change && answer.is_none()) =>
                        {
                            break event;
                        }
                        Event::Error { .. } => break event,
                        Event::Challenge { url, input, secret, .. }
                            if exchange == Exchange::Login
                                && answer.is_none()
                                && (!*secret || *input)
                                && url.as_deref().is_none_or(secure_url) =>
                        {
                            answer = challenge(event)?;
                        }
                        _ => return Err(Error::Failed),
                    }
                };
                // A terminal receipt closes the exchange. Wait for the dedicated
                // child to exit before another provider operation can start.
                drop(answer);
                drop(stdin);
                if !stdout.fill_buf().await.map_err(|_| Error::Failed)?.is_empty() {
                    return Err(Error::Failed);
                }
                let status = child.wait().await.map_err(|_| Error::Failed)?;
                if status.success() || matches!(terminal, Event::Error { .. }) {
                    Ok(terminal)
                } else {
                    Err(Error::Failed)
                }
            }).await.map_err(|_| Error::Failed)?
        } => result,
    };
    if result.is_err() {
        settings::kill(&mut child).await;
    }
    result
}

pub(super) fn error(error: Error) -> Event {
    let message = match error {
        Error::Invalid => "Invalid provider request.",
        Error::Stale => "The provider request is no longer active. Try again.",
        Error::Unavailable => "The managed Arbalest CLI profile is unavailable on this host.",
        Error::Busy => "Another host operation is in progress. Try again when it finishes.",
        Error::Unsupported => "Update Arbalest CLI on the host to manage providers here.",
        _ => "Could not confirm the provider operation. Refresh providers before trying again.",
    };
    Event::Error {
        message: message.into(),
    }
}
