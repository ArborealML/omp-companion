//! Wire transport for the hub's inner TLS connection. Each binary WebSocket
//! message carries the next bytes of the stream, not a TLS record boundary.
use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};

use futures_util::{Sink, Stream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{Bytes, Error, Message, protocol::WebSocketConfig},
};

pub const PATH: &str = "/v3/verified";
pub const SUBPROTOCOL: &str = "omp-verified-v3";
// The outer host is a proxy, not a hub identity. The pin identifies a
// certificate with this fixed service name regardless of the proxy address.
pub const SERVER_NAME: &str = "arbalest-hub.invalid";
const CHUNK: usize = 16 * 1024;

pub fn fingerprint(der: &[u8]) -> String {
    use std::fmt::Write as _;
    use ring::digest::{SHA256, digest};

    let mut hex = String::with_capacity(64);
    for byte in digest(&SHA256, der).as_ref() {
        write!(&mut hex, "{byte:02x}").expect("write to String");
    }
    hex
}

pub fn limits() -> WebSocketConfig {
    WebSocketConfig::default()
        .read_buffer_size(CHUNK)
        .write_buffer_size(0)
        .max_message_size(Some(CHUNK))
        .max_frame_size(Some(CHUNK))
}

pub struct Tunnel<S> {
    ws: WebSocketStream<S>,
    input: Bytes,
}

impl<S> Tunnel<S> {
    pub fn new(ws: WebSocketStream<S>) -> Self {
        Self {
            ws,
            input: Bytes::new(),
        }
    }
}

fn socket_error(error: Error) -> io::Error {
    match error {
        Error::Io(error) => error,
        _ => io::Error::new(io::ErrorKind::ConnectionAborted, "Verified tunnel closed."),
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for Tunnel<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        // Ignore control frames and empty chunks, but yield under continuous
        // traffic so a busy peer cannot prevent the handshake deadline firing.
        for _ in 0..16 {
            if !this.input.is_empty() {
                let size = this.input.len().min(out.remaining());
                out.put_slice(&this.input.split_to(size));
                return Poll::Ready(Ok(()));
            }
            this.input = match ready!(Pin::new(&mut this.ws).poll_next(cx)) {
                Some(Ok(Message::Binary(bytes))) if bytes.len() <= CHUNK => bytes,
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
                Some(Ok(Message::Close(_))) | None => return Poll::Ready(Ok(())),
                Some(Ok(_)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Verified tunnel expected a small binary message.",
                    )));
                }
                Some(Err(error)) => return Poll::Ready(Err(socket_error(error))),
            };
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for Tunnel<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let size = input.len().min(CHUNK);
        if size == 0 {
            return Poll::Ready(Ok(0));
        }
        let mut ws = Pin::new(&mut self.get_mut().ws);
        ready!(ws.as_mut().poll_ready(cx)).map_err(socket_error)?;
        ws.start_send(Message::Binary(Bytes::copy_from_slice(&input[..size])))
            .map_err(socket_error)?;
        Poll::Ready(Ok(size))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().ws)
            .poll_flush(cx)
            .map_err(socket_error)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().ws)
            .poll_close(cx)
            .map_err(socket_error)
    }
}
