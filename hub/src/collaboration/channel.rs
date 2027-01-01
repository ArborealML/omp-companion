//! Check authority at the last write, below both WebSockets and TLS buffers.
use std::{
    cell::RefCell,
    io::{self, IoSlice},
    pin::Pin,
    rc::{Rc, Weak},
    task::{Context, Poll},
    time::Duration,
};

use futures_util::{SinkExt, StreamExt};
use omp_core::{
    collaboration::{
        Action, CAPABILITY, MAX_BYTES, Reply, Request, Response, VERSION,
        access::{AccessAction, AccessResponse},
        identity::{self, IdentityAction, IdentityResponse},
    },
    verified_transport::Tunnel,
};
use tokio::{io::{AsyncRead, AsyncWrite, ReadBuf}, time::timeout};
use tokio_rustls::server::TlsStream;
use tokio_tungstenite::{WebSocketStream, tungstenite::Message};

use super::{Host, Shared, Socket, id, now};

const IDLE: Duration = Duration::from_secs(35);
const WRITE: Duration = Duration::from_secs(10);
const MAX_REQUEST_ID: usize = 128;

#[derive(Clone)]
pub(crate) struct Gate(Rc<RefCell<Phase>>);

pub(crate) struct Gated<S> {
    stream: S,
    gate: Gate,
}

pub(super) type MemberStream<S> = WebSocketStream<TlsStream<Tunnel<Gated<S>>>>;

// Personal traffic and handshakes use the unchanged transport. Only the
// member reply's send-and-flush window installs a permit on this socket.
enum Phase {
    Dormant,
    Armed(Fence),
    Closed,
}

struct Fence {
    host: Weak<RefCell<Host>>,
    epoch: u64,
    until: Option<i64>,
    proof: Proof,
    partial_chat: Option<String>,
}

impl Fence {
    fn current(&self, host: &Host) -> bool {
        if host.epoch != self.epoch || host.current().is_err() {
            return false;
        }
        let at = now();
        self.until.is_none_or(|until| at < until) && self.proof.current(host, at)
            && self.partial_chat.as_deref().is_none_or(|chat| host.partial(chat, at).is_some())
    }
}

enum Proof {
    Bootstrap,
    Member(Rc<str>),
    Provisional(Rc<str>),
    Issued(String),
}

impl Proof {
    fn current(&self, host: &Host, at: i64) -> bool {
        let identities = &host.state.identities;
        match self {
            Self::Bootstrap => true,
            Self::Member(token) => identities.authenticate(token, at).is_some(),
            Self::Provisional(token) => identities.authenticate_join(token, at).is_some(),
            Self::Issued(token) => identities.authenticate(token, at).is_some(),
        }
    }
}

pub(crate) fn wrap<S>(stream: S) -> (Gated<S>, Gate) {
    let gate = Gate(Rc::new(RefCell::new(Phase::Dormant)));
    (Gated { stream, gate: gate.clone() }, gate)
}

impl Gate {
    fn arm(&self, fence: Fence) -> Option<Armed<'_>> {
        let mut phase = self.0.borrow_mut();
        if !matches!(*phase, Phase::Dormant) {
            return None;
        }
        *phase = Phase::Armed(fence);
        Some(Armed(self))
    }

    fn write<T>(&self, poll: impl FnOnce() -> Poll<io::Result<T>>) -> Poll<io::Result<T>> {
        let phase = self.0.borrow();
        match &*phase {
            Phase::Dormant => return poll(),
            Phase::Closed => (),
            Phase::Armed(fence) => {
                if let Some(host) = fence.host.upgrade()
                    && let Ok(host) = host.try_borrow()
                    && fence.current(&host)
                {
                    // Keep the authority borrowed through the immediate underlying
                    // write poll, never through Pending into its next wake.
                    return poll();
                }
            }
        }
        drop(phase);
        *self.0.borrow_mut() = Phase::Closed;
        Poll::Ready(Err(io::Error::new(io::ErrorKind::ConnectionAborted, "Shared reply authorization ended.")))
    }
}

struct Armed<'a>(&'a Gate);

impl Armed<'_> {
    fn flushed(self) -> bool {
        let mut phase = self.0.0.borrow_mut();
        if matches!(*phase, Phase::Armed(_)) {
            *phase = Phase::Dormant;
            true
        } else {
            false
        }
    }
}

impl Drop for Armed<'_> {
    fn drop(&mut self) {
        let mut phase = self.0.0.borrow_mut();
        if matches!(*phase, Phase::Armed(_)) {
            // A timeout or cancelled flush may have left protected bytes in
            // TLS or WebSocket buffers. Never return such a stream to dormant.
            *phase = Phase::Closed;
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Gated<S> {
    fn poll_read(
        self: Pin<&mut Self>, cx: &mut Context<'_>, data: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_read(cx, data)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Gated<S> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let Self { stream, gate } = self.get_mut();
        gate.write(|| Pin::new(stream).poll_write(cx, data))
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let Self { stream, gate } = self.get_mut();
        gate.write(|| Pin::new(stream).poll_write_vectored(cx, data))
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Self { stream, gate } = self.get_mut();
        gate.write(|| Pin::new(stream).poll_flush(cx))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Self { stream, gate } = self.get_mut();
        gate.write(|| Pin::new(stream).poll_shutdown(cx))
    }
}

pub(super) fn admitted(host: &Shared, token: &str) -> bool {
    let Ok(host) = host.try_borrow() else { return false };
    let at = now();
    let identities = &host.state.identities;
    host.current().is_ok() && (token.is_empty() || identities.authenticate(token, at).is_some()
        || identities.authenticate_join(token, at).is_some())
}

// An empty bearer never becomes an authenticated socket. A provisional bearer
// can only complete its own invitation, not act as an ordinary member.
enum Admission {
    Bootstrap,
    Provisional(Rc<str>),
    Member(Rc<str>),
}

impl Admission {
    fn new(token: &str) -> Option<Self> {
        if token.is_empty() {
            Some(Self::Bootstrap)
        } else if identity::valid_token(token) {
            Some(Self::Member(token.into()))
        } else if identity::valid_join_proof(token) {
            Some(Self::Provisional(token.into()))
        } else {
            None
        }
    }

    fn proof(&self, action: &Action) -> Option<Proof> {
        match (self, action) {
            (Self::Bootstrap, Action::Identity {
                action: IdentityAction::BeginJoin { .. } | IdentityAction::BeginLink { .. } | IdentityAction::ClaimLink { .. },
            }) => Some(Proof::Bootstrap),
            (Self::Provisional(token), Action::Access {
                action: AccessAction::BindInvite { .. } | AccessAction::ReadInvite { .. } |
                    AccessAction::ClaimInvite { .. } | AccessAction::DeclineInvite { .. },
            }) => Some(Proof::Provisional(token.clone())),
            (Self::Member(token), _) => Some(Proof::Member(token.clone())),
            _ => None,
        }
    }
}

struct Session {
    host: Weak<RefCell<Host>>,
    socket: Socket,
}

impl Drop for Session {
    fn drop(&mut self) {
        let Some(host) = self.host.upgrade() else { return };
        let Ok(mut host) = host.try_borrow_mut() else { return };
        let Host { state, presence, .. } = &mut *host;
        if let Some(actor) = state.identities.authenticate(&self.socket.token, now()) {
            presence.disconnect(actor, &self.socket.id);
        }
    }
}

struct Prepared {
    response: Response,
    fence: Fence,
    claim_until: Option<i64>,
    committed: bool,
}

impl Session {
    fn prepare(&mut self, admission: &Admission, request: Request) -> Option<Prepared> {
        if request.version != VERSION || request.required[0] != CAPABILITY
            || request.request_id.is_empty() || request.request_id.len() > MAX_REQUEST_ID
        {
            return None;
        }
        let proof = admission.proof(&request.action)?;
        let host = self.host.upgrade()?;
        let mut host = host.try_borrow_mut().ok()?;
        let at = now();
        // Both claim operations consume the authorizing proof. Save its clock
        // boundary before the mutation, and use the issued device for delivery.
        let identities = &host.state.identities;
        let claim_until = match (&proof, &request.action) {
            (Proof::Provisional(token), Action::Access { action: AccessAction::ClaimInvite { invite_id } }) => {
                let actor = identities.authenticate_join(token, at)?;
                identities.join_expires_at(actor.device_id).zip(host.state.access.invite_expires_at(invite_id))
                    .map(|(proof, offer)| proof.min(offer))
            }
            (Proof::Bootstrap, Action::Identity { action: IdentityAction::ClaimLink { challenge_id, .. } }) => {
                identities.link_expires_at(challenge_id)
            }
            _ if proof.current(&host, at) => None,
            _ => return None,
        };
        let prior = host.epoch;
        let result = host.request(&mut self.socket, request.action, at);
        Some(Prepared {
            response: Response { version: VERSION, request_id: request.request_id, result },
            fence: Fence { host: self.host.clone(), epoch: host.epoch, until: None, proof, partial_chat: None },
            claim_until,
            committed: prior != host.epoch,
        })
    }
}

impl Prepared {
    async fn handoff<S: AsyncRead + AsyncWrite + Unpin>(
        self, socket: &mut MemberStream<S>, gate: &Gate,
    ) -> bool {
        let Self { response, mut fence, claim_until, .. } = self;
        let Ok(text) = serde_json::to_string(&response) else { return false };
        if text.len() > MAX_BYTES {
            return false;
        }
        fence.until = match response.result {
            Ok(Reply::Page { page }) if page.partial.is_some() => {
                fence.partial_chat = Some(page.chat_id);
                None
            }
            Ok(Reply::Identity { response: IdentityResponse::JoinChallenge { challenge } }) => Some(challenge.expires_at),
            Ok(Reply::Identity { response: IdentityResponse::LinkChallenge { challenge } }) => Some(challenge.expires_at),
            Ok(Reply::Access { response: AccessResponse::Invite { invite } }) => Some(invite.expires_at),
            Ok(Reply::Access { response: AccessResponse::ShareOffer { expires_at, .. } }) => Some(expires_at),
            Ok(Reply::Joined { credential } | Reply::Identity { response: IdentityResponse::MemberCredential { credential } }) => {
                let Some(until) = claim_until else { return false };
                fence.proof = Proof::Issued(credential.token);
                Some(until)
            }
            _ => None,
        };
        let credentials_issued = matches!(fence.proof, Proof::Issued(_));
        let Some(armed) = gate.arm(fence) else { return false };
        // send includes flush: no response bytes may remain in a higher layer
        // when the guard is cleared. Failed writes drop the connection instead.
        if !matches!(timeout(WRITE, socket.send(Message::Text(text.into()))).await, Ok(Ok(()))) {
            return false;
        }
        armed.flushed() && !credentials_issued
    }
}

struct NotifyCommit<'a, F: FnMut()>(&'a mut F);

impl<F: FnMut()> Drop for NotifyCommit<'_, F> {
    fn drop(&mut self) {
        (self.0)();
    }
}

pub(super) async fn serve<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: MemberStream<S>, host: Shared, gate: Gate, token: String, mut on_commit: impl FnMut(),
) {
    let Some(admission) = Admission::new(&token) else { return };
    let mut session = Session {
        host: Rc::downgrade(&host),
        socket: Socket { id: id(), token, foreground: true, pages: Default::default() },
    };
    drop(host);
    while let Ok(Some(Ok(frame))) = timeout(IDLE, stream.next()).await {
        match frame {
            Message::Text(data) if data.len() <= MAX_BYTES => {
                let Ok(request) = serde_json::from_str(&data) else { break };
                let Some(prepared) = session.prepare(&admission, request) else { break };
                let _notify = prepared.committed.then(|| NotifyCommit(&mut on_commit));
                if !prepared.handoff(&mut stream, &gate).await {
                    break;
                }
            }
            Message::Ping(_) => {
                if !matches!(timeout(WRITE, stream.flush()).await, Ok(Ok(()))) {
                    break;
                }
            }
            Message::Pong(_) => (),
            _ => break,
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests;
