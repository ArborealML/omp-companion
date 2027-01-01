//! One call to a trusted host-local text gateway. The hub has no provider credentials.
//! Each sealed route pins its gateway and has a dedicated TLS client identity.
//! The service's provider and cost enforcement still require separate qualification.

use std::{
    io::{self, Write},
    net::SocketAddr,
    sync::Arc,
    time::Duration,
};

use omp_core::collaboration::funding::{CallLimits, ModelRoute};
use rustls::{ClientConfig, RootCertStore, pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName}};
use tokio_rustls::TlsConnector;
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::{Instant, timeout_at},
};
use uuid::Uuid;

use super::funding::Handoff;

const GATEWAY_NAME: &str = "arbalest-gateway.invalid";
const VERSION: u16 = 2;
const GATEWAY_PROTOCOL: &[u8] = b"arbalest-text-v2";
const MAX_INPUT: u32 = 64 * 1024;
const MAX_OUTPUT: u32 = 8192;
const MAX_CHOICE: usize = 128;
const MAX_WRITE: usize = 4096;
const MAX_ROUTE_PART: usize = 128;
const MAX_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_RESPONSE_FRAMES: usize = 64;
const FRAME_HEADROOM: usize = 1024;

/// Supplied only by the host after qualifying the exact service and policy route.
/// The caller must also check current workspace/provider policy at each handoff.
pub(super) struct GatewayPolicy {
    pub(super) address: SocketAddr,
    pub(super) transport: Transport,
    pub(super) route: ModelRoute,
    pub(super) limits: CallLimits,
    pub(super) timeout: Duration,
}

/// Independent of the hub's personal identity and all provider credentials.
/// No plaintext transport is available to the opt-in configuration.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct GatewayIdentity {
    pub(super) server_der: Vec<u8>,
    pub(super) client_der: Vec<u8>,
    pub(super) client_pkcs8: Vec<u8>,
}

pub(super) enum Transport {
    Pinned { connector: TlsConnector, leaf: CertificateDer<'static> },
    #[cfg(test)]
    ProtocolFixture,
}

impl GatewayIdentity {
    pub(super) fn transport(&self) -> Result<Transport, PrepareError> {
        if self.client_der == self.server_der { return Err(PrepareError::Policy); }
        let leaf = CertificateDer::from(self.server_der.clone());
        let mut roots = RootCertStore::empty();
        roots.add(leaf.clone()).map_err(|_| PrepareError::Policy)?;
        let mut config = ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13]).map_err(|_| PrepareError::Policy)?
            .with_root_certificates(roots)
            .with_client_auth_cert(vec![CertificateDer::from(self.client_der.clone())],
                PrivatePkcs8KeyDer::from(self.client_pkcs8.clone()).into()).map_err(|_| PrepareError::Policy)?;
        config.resumption = rustls::client::Resumption::disabled();
        config.alpn_protocols.push(GATEWAY_PROTOCOL.to_vec());
        Ok(Transport::Pinned { connector: TlsConnector::from(Arc::new(config)), leaf })
    }
}

#[derive(Clone)]
pub(super) struct Gateway(Arc<GatewayPolicy>);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PrepareError {
    Policy,
    Identity,
    Limits,
    Context,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SendPhase {
    /// A live transport observed no positive writes. A lost task is not proof.
    ZeroBytes,
    PossiblySpent,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SendError {
    Policy,
    Authority,
    Timeout,
    Transport,
    Reply,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct SendFailure {
    pub(super) phase: SendPhase,
    pub(super) error: SendError,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum TextRole {
    User,
    Assistant,
}

/// Host-projected context from the restricted journal, never a caller's raw payload.
#[derive(Serialize)]
pub(super) struct TextMessage<'a> {
    pub(super) role: TextRole,
    pub(super) author_id: &'a str,
    pub(super) author: &'a str,
    pub(super) text: &'a str,
}

#[derive(PartialEq, Eq)]
pub(super) enum TextReply {
    Interrupted,
    Final { text: String },
    Question { text: String, choices: Vec<String> },
}

/// Each frame is one big-endian u32 length followed by one strict JSON object.
/// One request gets optional text deltas, one terminal reply, then EOF. There
/// is no HTTP client, redirect, alternate destination, retry or provider adapter.
#[derive(Serialize)]
struct RequestMeta<'a> {
    version: u16,
    call_id: &'a str,
    payer_id: &'a str,
    route: &'a ModelRoute,
    limits: CallLimits,
    // The gateway must count the fully formatted input before inference
    // and bound generation, including tokens that produce no display text.
    token_limits: CallLimits,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Response {
    version: u16,
    call_id: String,
    route: ModelRoute,
    // Cumulative counts for this call, not an increment per fragment.
    tokens: CallLimits,
    reply: ResponseReply,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum ResponseReply {
    Interrupted {},
    Delta { text: String },
    Final { text: String },
    Question { text: String, choices: Vec<String> },
}

/// This owns the exact framed bytes and cannot be cloned or amended by a sender.
#[must_use]
pub(super) struct PreparedRequest {
    policy: Arc<GatewayPolicy>,
    call_id: String,
    payer_id: String,
    limits: CallLimits,
    frame: Vec<u8>,
}

impl PreparedRequest {
    pub(super) fn call_id(&self) -> &str {
        &self.call_id
    }

    pub(super) fn limits(&self) -> CallLimits {
        self.limits
    }

    pub(super) fn handoff(&self) -> Handoff<'_> {
        Handoff {
            payer_id: &self.payer_id,
            route: &self.policy.route,
            limits: self.limits,
        }
    }
}

struct BoundedFrame<'a> {
    frame: &'a mut Vec<u8>,
    remaining: usize,
}

impl Write for BoundedFrame<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.remaining = self.remaining.checked_sub(bytes.len()).ok_or(io::ErrorKind::FileTooLarge)?;
        self.frame.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Gateway {
    pub(super) fn new(policy: GatewayPolicy) -> Result<Self, PrepareError> {
        let literal_loopback = match policy.address {
            SocketAddr::V4(addr) => addr.ip().is_loopback(),
            SocketAddr::V6(addr) => addr.ip().is_loopback() && addr.flowinfo() == 0 && addr.scope_id() == 0,
        };
        if !literal_loopback
            || policy.address.port() == 0
            || policy.timeout.is_zero()
            || policy.timeout > MAX_TIMEOUT
            || ![&policy.route.provider, &policy.route.model, &policy.route.route].into_iter().all(|part| route_part(part))
        {
            return Err(PrepareError::Policy);
        }
        if !fits(policy.limits, CallLimits { input: MAX_INPUT, output: MAX_OUTPUT }) {
            return Err(PrepareError::Limits);
        }
        Ok(Self(Arc::new(policy)))
    }

    pub(super) fn prepare(
        &self,
        call_id: &str,
        payer_id: &str,
        limits: CallLimits,
        context: &[TextMessage<'_>],
    ) -> Result<PreparedRequest, PrepareError> {
        if call_id.len() != 32
            || !call_id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || !matches!(payer_id.len(), 32 | 36)
            || Uuid::parse_str(payer_id).is_err()
        {
            return Err(PrepareError::Identity);
        }
        if !fits(limits, self.0.limits) {
            return Err(PrepareError::Limits);
        }
        if context.is_empty() {
            return Err(PrepareError::Context);
        }
        let mut remaining = limits.input as usize;
        for message in context {
            for field in [message.author_id, message.author, message.text] {
                if field.is_empty() {
                    return Err(PrepareError::Context);
                }
                remaining = remaining.checked_sub(field.len()).ok_or(PrepareError::Limits)?;
            }
        }

        // The gateway receives this exact model context. Measure the serialized
        // bytes, including author attribution and escaping, not just message text.
        let mut frame = b"\0\0\0\0{\"messages\":".to_vec();
        let start = frame.len();
        serde_json::to_writer(
            BoundedFrame { frame: &mut frame, remaining: limits.input as usize },
            context,
        )
        .map_err(|_| PrepareError::Limits)?;
        let input_bytes = (frame.len() - start) as u32;
        frame.extend_from_slice(b",\"meta\":");
        serde_json::to_writer(&mut frame, &RequestMeta {
            version: VERSION,
            call_id,
            payer_id,
            route: &self.0.route,
            limits: CallLimits { input: input_bytes, output: limits.output },
            token_limits: limits,
        }).map_err(|_| PrepareError::Context)?;
        frame.push(b'}');
        let length = (frame.len() - 4) as u32;
        frame[..4].copy_from_slice(&length.to_be_bytes());
        Ok(PreparedRequest {
            policy: Arc::clone(&self.0),
            call_id: call_id.into(),
            payer_id: payer_id.into(),
            limits,
            frame,
        })
    }

    /// The guard must recheck authority and hold its exclusion boundary across
    /// `attempt.write`. It must durably arm the call before the first attempt.
    /// No guard, including its first-byte callback, can survive a socket wait.
    /// Progress is transient: a verified delta does not validate the later reply.
    /// Refusing a delta closes the connection and leaves the call possibly spent.
    pub(super) async fn send(
        &self,
        request: PreparedRequest,
        cancel: impl Future<Output = ()>,
        mut guard: impl FnMut(WriteAttempt<'_>) -> Result<(), ()>,
        progress: impl FnMut(&str) -> Result<(), ()>,
    ) -> Result<TextReply, SendFailure> {
        let mut written = 0;
        let deadline = Instant::now() + self.0.timeout;
        let result = if Arc::ptr_eq(&request.policy, &self.0) {
            timeout_at(deadline, async {
                let stream = TcpStream::connect(self.0.address).await.map_err(|_| SendError::Transport)?;
                match &self.0.transport {
                    Transport::Pinned { connector, leaf } => {
                        let name = ServerName::try_from(GATEWAY_NAME).expect("fixed DNS name");
                        let mut tls = connector.connect(name, stream).await.map_err(|_| SendError::Transport)?;
                        let (socket, session) = tls.get_mut();
                        if session.alpn_protocol() != Some(GATEWAY_PROTOCOL)
                            || session.peer_certificates().and_then(|chain| chain.first()) != Some(leaf)
                        {
                            return Err(SendError::Policy);
                        }
                        // Drain ciphertext ourselves. Letting the async TLS stream buffer
                        // a prompt would move the last socket write outside the grant check.
                        let mut records = Vec::with_capacity(MAX_WRITE + 256);
                        for chunk in request.frame.chunks(MAX_WRITE) {
                            session.writer().write_all(chunk).map_err(|_| SendError::Transport)?;
                            records.clear();
                            while session.wants_write() {
                                session.write_tls(&mut records).map_err(|_| SendError::Transport)?;
                            }
                            if records.is_empty() { return Err(SendError::Transport); }
                            send_frame(socket, &records, deadline, &mut written, &mut guard).await?;
                        }
                        read_reply(tls, &request, cancel, progress).await
                    }
                    #[cfg(test)]
                    Transport::ProtocolFixture => {
                        send_frame(&stream, &request.frame, deadline, &mut written, guard).await?;
                        read_reply(stream, &request, cancel, progress).await
                    }
                }
            }).await.unwrap_or(Err(SendError::Timeout))
        } else {
            Err(SendError::Policy)
        };
        result.map_err(|error| SendFailure {
            phase: if written == 0 { SendPhase::ZeroBytes } else { SendPhase::PossiblySpent },
            error,
        })
    }
}

async fn read_reply(
    stream: impl AsyncRead + tokio::io::AsyncWrite + Unpin,
    request: &PreparedRequest,
    cancel: impl Future<Output = ()>,
    mut progress: impl FnMut(&str) -> Result<(), ()>,
) -> Result<TextReply, SendError> {
    // A half-close after a complete request asks the gateway to cancel.
    // Keep the same reader across the signal, including mid-frame.
    // EOF alone never confirms that the call stopped.
    let (mut reader, mut writer) = tokio::io::split(stream);
    let reply = receive(&mut reader, request, &mut progress);
    tokio::pin!(reply);
    tokio::select! {
        biased;
        result = &mut reply => match result {
            Ok(TextReply::Interrupted) => Err(SendError::Reply),
            other => other,
        },
        () = cancel => {
            writer.shutdown().await.map_err(|_| SendError::Transport)?;
            reply.await
        }
    }
}

fn route_part(part: &str) -> bool {
    part.len() <= MAX_ROUTE_PART
        && part.split('/').all(|segment| {
            segment.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
                && segment.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        })
}

fn fits(actual: CallLimits, cap: CallLimits) -> bool {
    actual.input > 0 && actual.input <= cap.input && actual.output > 0 && actual.output <= cap.output
}

/// A capability for one immediate, nonblocking write. There is no method to
/// inspect or retain the socket or to schedule the write after the guard exits.
pub(super) struct WriteAttempt<'a> {
    stream: &'a TcpStream,
    bytes: &'a [u8],
    deadline: Instant,
    written: &'a mut usize,
    outcome: &'a mut Option<Result<(), SendError>>,
}

impl WriteAttempt<'_> {
    pub(super) fn write(self, first_bytes: impl FnOnce() -> Result<(), ()>) -> Result<(), ()> {
        if Instant::now() >= self.deadline {
            *self.outcome = Some(Err(SendError::Timeout));
        } else {
            *self.outcome = match self.stream.try_write(self.bytes) {
                Ok(0) => Some(Err(SendError::Transport)),
                Ok(count) => {
                    let first = *self.written == 0;
                    *self.written += count;
                    if first && first_bytes().is_err() {
                        *self.outcome = Some(Err(SendError::Authority));
                        return Err(());
                    }
                    Some(Ok(()))
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => None,
                Err(_) => Some(Err(SendError::Transport)),
            };
        }
        Ok(())
    }
}

async fn send_frame(
    stream: &TcpStream,
    bytes: &[u8],
    deadline: Instant,
    written: &mut usize,
    mut guard: impl FnMut(WriteAttempt<'_>) -> Result<(), ()>,
) -> Result<(), SendError> {
    let base = *written;
    while *written - base < bytes.len() {
        // Readiness can be stale. If try_write returns WouldBlock, await new
        // readiness outside the authority boundary and acquire it again.
        stream.writable().await.map_err(|_| SendError::Transport)?;
        let start = *written - base;
        let mut outcome = Some(Err(SendError::Authority));
        guard(WriteAttempt {
            stream,
            bytes: &bytes[start..(start + MAX_WRITE).min(bytes.len())],
            deadline,
            written,
            outcome: &mut outcome,
        }).map_err(|()| SendError::Authority)?;
        if let Some(result) = outcome {
            result?;
        }
    }
    Ok(())
}

async fn receive(
    stream: &mut (impl AsyncRead + Unpin),
    request: &PreparedRequest,
    progress: &mut impl FnMut(&str) -> Result<(), ()>,
) -> Result<TextReply, SendError> {
    let cap = request.limits.output as usize;
    // A JSON string can use six wire bytes per decoded byte. Allow the
    // streamed prefix and the full terminal text, with metadata for each frame.
    let text_wire_cap = cap * 6;
    let frame_cap = text_wire_cap + FRAME_HEADROOM;
    let mut wire_remaining = text_wire_cap * 2 + MAX_RESPONSE_FRAMES * (FRAME_HEADROOM + 4);
    let mut delta_slots = MAX_RESPONSE_FRAMES - 1;
    let mut usage: Option<CallLimits> = None;
    let mut partial = String::new();
    let mut body = Vec::new();
    loop {
        let length = stream.read_u32().await.map_err(|_| SendError::Transport)? as usize;
        if length == 0 || length > frame_cap {
            return Err(SendError::Reply);
        }
        wire_remaining = wire_remaining.checked_sub(length + 4).ok_or(SendError::Reply)?;
        body.resize(length, 0);
        stream.read_exact(&mut body).await.map_err(|_| SendError::Transport)?;
        let response: Response = serde_json::from_slice(&body).map_err(|_| SendError::Reply)?;
        let tokens = response.tokens;
        if response.version != VERSION || response.call_id != request.call_id || response.route != request.policy.route
            || tokens.input == 0 || tokens.input > request.limits.input || tokens.output > request.limits.output
            || (tokens.output == 0 && !matches!(response.reply, ResponseReply::Interrupted {}))
            || usage.is_some_and(|prev| tokens.input != prev.input || tokens.output < prev.output)
        {
            return Err(SendError::Reply);
        }

        let reply = match response.reply {
            ResponseReply::Interrupted {} => TextReply::Interrupted,
            ResponseReply::Delta { text } => {
                usage = Some(tokens);
                delta_slots = delta_slots.checked_sub(1).ok_or(SendError::Reply)?;
                if text.is_empty() || text.len() > cap - partial.len() || !plain_text(&text) {
                    return Err(SendError::Reply);
                }
                progress(&text).map_err(|()| SendError::Authority)?;
                if partial.is_empty() {
                    partial = text;
                } else {
                    partial.push_str(&text);
                }
                continue;
            }
            ResponseReply::Final { text }
                if text.len() <= cap && !text.trim().is_empty() && plain_text(&text) && text.starts_with(partial.as_str()) =>
            {
                TextReply::Final { text }
            }
            ResponseReply::Question { text, choices }
                if partial.is_empty() && valid_question(&text, &choices, cap) =>
            {
                TextReply::Question { text, choices }
            }
            _ => return Err(SendError::Reply),
        };
        return match stream.read(&mut [0]).await {
            Ok(0) => Ok(reply),
            Ok(_) => Err(SendError::Reply),
            Err(_) => Err(SendError::Transport),
        };
    }
}

fn plain_text(text: &str) -> bool {
    !text.chars().any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
}

fn valid_question(text: &str, choices: &[String], cap: usize) -> bool {
    !text.trim().is_empty()
        && (2..=6).contains(&choices.len())
        && text.len() + choices.iter().map(String::len).sum::<usize>() <= cap
        && plain_text(text)
        && choices.iter().enumerate().all(|(i, choice)| {
            !choice.is_empty() && choice.len() <= MAX_CHOICE && choice.trim() == choice
                && !choice.chars().any(char::is_control) && !choices[..i].contains(choice)
        })
}

#[cfg(test)]
mod tests;
