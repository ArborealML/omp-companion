use super::*;
use serde_json::{Value, json};
use std::{cell::Cell, future::{Future, poll_fn}, pin::pin, task::Poll};
use tokio::{io::AsyncWriteExt, net::TcpListener, sync::mpsc, time::timeout};

const CALL: &str = "c02bb4310ec04eb480be30f255088398";
const PAYER: &str = "b200b1c6-0865-4344-92a4-87776ac0d932";
const CONTEXT: &str = r#"[{"role":"user","author_id":"member-1","author":"Mi\"ra","text":"hi\né"},{"role":"assistant","author_id":"agent-1","author":"Rowan","text":"prior"}]"#;

fn route() -> ModelRoute {
    ModelRoute { provider: "recording".into(), model: "text/v1".into(), route: "restricted".into() }
}

fn policy(address: SocketAddr) -> GatewayPolicy {
    GatewayPolicy {
        address,
        transport: Transport::ProtocolFixture,
        route: route(),
        limits: CallLimits { input: MAX_INPUT, output: MAX_OUTPUT },
        timeout: Duration::from_secs(3),
    }
}

fn messages() -> [TextMessage<'static>; 2] {
    [
        TextMessage { role: TextRole::User, author_id: "member-1", author: "Mi\"ra", text: "hi\né" },
        TextMessage { role: TextRole::Assistant, author_id: "agent-1", author: "Rowan", text: "prior" },
    ]
}

async fn listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").await.unwrap()
}

fn prepared(gateway: &Gateway, output: u32) -> PreparedRequest {
    gateway.prepare(CALL, PAYER, CallLimits { input: CONTEXT.len() as u32, output }, &messages()).unwrap()
}

fn response(reply: Value) -> Value {
    json!({"version":2,"call_id":CALL,"route":route(),"tokens":{"input":12,"output":1},"reply":reply})
}

fn reply_body(reply: Value) -> Vec<u8> {
    serde_json::to_vec(&response(reply)).unwrap()
}

fn delta_body(text: &str) -> Vec<u8> {
    reply_body(json!({"type":"delta","text":text}))
}

async fn read_request(stream: &mut TcpStream) -> Vec<u8> {
    let size = stream.read_u32().await.unwrap() as usize;
    assert!(size <= MAX_INPUT as usize + 1024);
    let mut body = vec![0; size];
    stream.read_exact(&mut body).await.unwrap();
    body
}

async fn send_response(stream: &mut TcpStream, body: &[u8]) {
    stream.write_u32(body.len() as u32).await.unwrap();
    stream.write_all(body).await.unwrap();
}

fn identities(protocol: Option<&[u8]>) -> (GatewayIdentity, tokio_rustls::TlsAcceptor) {
    let service = rcgen::generate_simple_self_signed(vec![GATEWAY_NAME.into()]).unwrap();
    let client = rcgen::generate_simple_self_signed(vec!["test-hub.invalid".into()]).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(client.cert.der().clone()).unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build().unwrap();
    let mut server = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13]).unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![service.cert.der().clone()], PrivatePkcs8KeyDer::from(service.signing_key.serialize_der()).into())
        .unwrap();
    if let Some(protocol) = protocol { server.alpn_protocols.push(protocol.to_vec()); }
    let identity = GatewayIdentity {
        server_der: service.cert.der().to_vec(), client_der: client.cert.der().to_vec(),
        client_pkcs8: client.signing_key.serialize_der(),
    };
    (identity, tokio_rustls::TlsAcceptor::from(Arc::new(server)))
}

#[tokio::test]
async fn replacement_service_at_the_same_address_gets_no_protected_bytes() {
    let listener = listener().await;
    let (identity, _) = identities(Some(GATEWAY_PROTOCOL));
    let (_, other) = identities(Some(GATEWAY_PROTOCOL));
    let mut p = policy(listener.local_addr().unwrap());
    p.transport = identity.transport().unwrap();
    let gateway = Gateway::new(p).unwrap();
    let peer = async {
        let (stream, _) = listener.accept().await.unwrap();
        assert!(other.accept(stream).await.is_err());
    };
    let send = gateway.send(prepared(&gateway, 8), std::future::pending(),
        |_| panic!("a different gateway reached the write guard"), |_| panic!("unexpected progress"));
    let (result, ()) = tokio::join!(send, peer);
    assert!(matches!(result, Err(SendFailure { phase: SendPhase::ZeroBytes, .. })));
}

#[tokio::test]
async fn even_a_pinned_byte_only_gateway_gets_no_prompt_or_charge() {
    let listener = listener().await;
    let (identity, acceptor) = identities(None);
    let mut p = policy(listener.local_addr().unwrap());
    p.transport = identity.transport().unwrap();
    let gateway = Gateway::new(p).unwrap();
    let peer = async {
        let (socket, _) = listener.accept().await.unwrap();
        let mut tls = acceptor.accept(socket).await.unwrap();
        let mut raw = Vec::new();
        let _ = tls.read_to_end(&mut raw).await;
        assert!(raw.is_empty());
    };
    let send = gateway.send(prepared(&gateway, 8), std::future::pending(),
        |_| panic!("unqualified model service reached funding"), |_| panic!("unexpected progress"));
    let (result, ()) = tokio::join!(send, peer);
    assert!(matches!(result, Err(SendFailure { phase: SendPhase::ZeroBytes, error: SendError::Policy })));
}

#[tokio::test]
async fn pinned_transport_checks_each_ciphertext_write_and_preserves_interrupt_confirmation() {
    for revoked in [true, false] {
        let listener = listener().await;
        let (identity, acceptor) = identities(Some(GATEWAY_PROTOCOL));
        let mut p = policy(listener.local_addr().unwrap());
        p.transport = identity.transport().unwrap();
        let gateway = Gateway::new(p).unwrap();
        let text = "a".repeat(MAX_WRITE * 3);
        let request = gateway.prepare(CALL, PAYER, CallLimits { input: MAX_INPUT, output: 8 },
            &[TextMessage { text: &text, ..messages()[0] }]).unwrap();
        let peer = async {
            let (stream, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(stream).await.unwrap();
            assert_eq!(tls.get_ref().1.peer_certificates().unwrap()[0].as_ref(), identity.client_der);
            let mut raw = Vec::new();
            let eof = tls.read_to_end(&mut raw).await;
            if revoked {
                assert!(eof.is_err() && raw.len() < MAX_WRITE);
            } else {
                eof.unwrap();
                assert_eq!(raw.len() - 4, u32::from_be_bytes(raw[..4].try_into().unwrap()) as usize);
                let body: Value = serde_json::from_slice(&raw[4..]).unwrap();
                assert_eq!(body["messages"][0]["text"], text);
                let reply = reply_body(json!({"type":"interrupted"}));
                tls.write_u32(reply.len() as u32).await.unwrap();
                tls.write_all(&reply).await.unwrap();
                tls.shutdown().await.unwrap();
            }
        };
        let mut charges = 0;
        let send = gateway.send(request, std::future::ready(()), |attempt| {
            if revoked && charges > 0 { return Err(()); }
            attempt.write(|| { charges += 1; Ok(()) })
        }, |_| panic!("unexpected progress"));
        let (result, ()) = tokio::join!(send, peer);
        assert_eq!(charges, 1);
        if revoked {
            assert!(matches!(result, Err(SendFailure { phase: SendPhase::PossiblySpent, error: SendError::Authority })));
        } else {
            assert!(matches!(result, Ok(TextReply::Interrupted)));
        }
    }
}

#[test]
fn rejects_unqualified_addresses_routes_and_limits() {
    for addr in ["0.0.0.0:1", "192.0.2.1:1", "127.0.0.1:0", "[::ffff:127.0.0.1]:1"] {
        assert!(matches!(Gateway::new(policy(addr.parse().unwrap())), Err(PrepareError::Policy)));
    }
    let mut invalid = policy("127.0.0.1:1".parse().unwrap());
    invalid.route.route = "https://somewhere.invalid".into();
    assert!(matches!(Gateway::new(invalid), Err(PrepareError::Policy)));
    let mut invalid = policy("[::1]:1".parse().unwrap());
    invalid.limits.output = MAX_OUTPUT + 1;
    assert!(matches!(Gateway::new(invalid), Err(PrepareError::Limits)));
}

#[tokio::test]
async fn sends_exact_authored_payload_and_matches_the_response() {
    let listener = listener().await;
    let gateway = Gateway::new(policy(listener.local_addr().unwrap())).unwrap();
    let limits = CallLimits { input: CONTEXT.len() as u32, output: 3 };
    let short = CallLimits { input: limits.input - 1, ..limits };
    assert!(matches!(gateway.prepare(CALL, PAYER, short, &messages()), Err(PrepareError::Limits)));
    assert!(matches!(gateway.prepare("not-a-call", PAYER, limits, &messages()), Err(PrepareError::Identity)));
    let request = prepared(&gateway, 3);
    assert_eq!(request.call_id(), CALL);
    assert_eq!(request.limits(), limits);

    let peer = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let raw = read_request(&mut stream).await;
        let expected = format!(concat!(
            "{{\"messages\":{},\"meta\":{{\"version\":2,\"call_id\":\"{}\",\"payer_id\":\"{}\",",
            "\"route\":{{\"provider\":\"recording\",\"route\":\"restricted\",\"model\":\"text/v1\"}},",
            "\"limits\":{{\"input\":{},\"output\":3}},\"token_limits\":{{\"input\":{},\"output\":3}}}}}}"
        ), CONTEXT, CALL, PAYER, CONTEXT.len(), CONTEXT.len());
        assert_eq!(raw, expected.as_bytes());
        let reply = response(json!({"type":"final","text":"é!"}));
        send_response(&mut stream, &serde_json::to_vec(&reply).unwrap()).await;
    });
    let notices = Cell::new(0);
    let result = gateway.send(request, std::future::pending(), |attempt| {
        attempt.write(|| {
            notices.set(notices.get() + 1);
            Ok(())
        })
    }, |_| panic!("terminal text reached the progress callback")).await.unwrap();
    assert!(matches!(result, TextReply::Final { text } if text == "é!"));
    assert_eq!(notices.get(), 1);
    peer.await.unwrap();
}

#[tokio::test]
async fn refuses_a_prepared_frame_at_any_other_gateway() {
    let listener = listener().await;
    let address = listener.local_addr().unwrap();
    let earlier = Gateway::new(policy(address)).unwrap();
    let replacement = Gateway::new(policy(address)).unwrap();
    let result = replacement.send(
        prepared(&earlier, 3),
        std::future::pending(),
        |_| panic!("foreign request reached the guard"),
        |_| panic!("foreign request reported progress"),
    ).await;
    assert!(matches!(result, Err(SendFailure { phase: SendPhase::ZeroBytes, error: SendError::Policy })));
    assert!(timeout(Duration::from_millis(25), listener.accept()).await.is_err());
}

async fn exchange(body: Vec<u8>, trailing: bool, output: u32) -> Result<TextReply, SendFailure> {
    exchange_frames([body], if trailing { b"x" } else { b"" }, output, |_| {
        panic!("terminal text reached the progress callback")
    }).await
}

async fn exchange_frames(
    bodies: impl IntoIterator<Item = Vec<u8>>,
    trailing: &[u8],
    output: u32,
    progress: impl FnMut(&str) -> Result<(), ()>,
) -> Result<TextReply, SendFailure> {
    let mut wire = Vec::new();
    for body in bodies {
        wire.extend_from_slice(&(body.len() as u32).to_be_bytes());
        wire.extend_from_slice(&body);
    }
    wire.extend_from_slice(trailing);
    let listener = listener().await;
    let gateway = Gateway::new(policy(listener.local_addr().unwrap())).unwrap();
    let peer = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        read_request(&mut stream).await;
        stream.write_all(&wire).await.unwrap();
    });
    let result = gateway.send(prepared(&gateway, output), std::future::pending(), |attempt| attempt.write(|| Ok(())), progress).await;
    peer.await.unwrap();
    result
}

#[tokio::test]
async fn enforces_plain_text_reply_shape_route_identity_and_output_cap() {
    let valid = response(json!({"type":"question","text":"é?","choices":["α","No"]}));
    let encoded = serde_json::to_vec(&valid).unwrap();
    let result = exchange(encoded.clone(), false, 7).await;
    assert!(matches!(result, Ok(TextReply::Question { text, choices }) if text == "é?" && choices == ["α", "No"]));
    let invalid = [
        (encoded.clone(), true, 7),
        (reply_body(json!({"type":"interrupted"})), false, 7),
        (encoded, false, 6),
        (b"{\"version\":".to_vec(), false, 7),
        (serde_json::to_vec(&response(json!({"type":"final","text":"éé"}))).unwrap(), false, 3),
        (reply_body(json!({"type":"final","text":"ok\0"})), false, 7),
        (reply_body(json!({"type":"question","text":"?\0","choices":["a","b"]})), false, 7),
        (serde_json::to_vec(&response(json!({"type":"question","text":"?","choices":["a","a"]}))).unwrap(), false, 7),
        (serde_json::to_vec(&response(json!({"type":"question","text":"?","choices":["a"]}))).unwrap(), false, 7),
        (serde_json::to_vec(&response(json!({"type":"question","text":"?","choices":["a","b\nc"]}))).unwrap(), false, 7),
        (serde_json::to_vec(&response(json!({"type":"final","text":"ok","tools":[]}))).unwrap(), false, 7),
        (serde_json::to_vec(&response(json!({"type":"tool_call","text":"ok"}))).unwrap(), false, 7),
    ];
    for (raw, trailing, cap) in invalid {
        assert!(matches!(exchange(raw, trailing, cap).await,
            Err(SendFailure { phase: SendPhase::PossiblySpent, error: SendError::Reply })));
    }
    for (key, value) in [
        ("version", json!(1)),
        ("call_id", json!("8124052915f44684a4e0aad8083ead0a")),
        ("route", json!({"provider":"recording","route":"fallback","model":"text/v1"})),
        ("fallback", json!(false)),
        ("retries", json!(1)),
        ("redirect", json!("http://127.0.0.1:1")),
    ] {
        let mut reply = response(json!({"type":"final","text":"ok"}));
        reply[key] = value;
        assert!(matches!(exchange(serde_json::to_vec(&reply).unwrap(), false, 7).await,
            Err(SendFailure { phase: SendPhase::PossiblySpent, error: SendError::Reply })));
    }
}

#[tokio::test]
async fn refuses_missing_excessive_or_inconsistent_usage_before_forwarding_progress() {
    for tokens in [Value::Null, json!({"input":0,"output":3}), json!({"input":CONTEXT.len()+1,"output":3}),
        json!({"input":12,"output":5}), json!({"input":13,"output":3}), json!({"input":12,"output":1})]
    {
        let mut first = response(json!({"type":"delta","text":"a"}));
        first["tokens"]["output"] = json!(2);
        let mut second = response(json!({"type":"delta","text":"b"}));
        if tokens.is_null() { second.as_object_mut().unwrap().remove("tokens"); }
        else { second["tokens"] = tokens; }
        let mut progress = String::new();
        let result = exchange_frames([first, second].map(|frame| serde_json::to_vec(&frame).unwrap()), b"", 4,
            |text| { progress.push_str(text); Ok(()) }).await;
        assert_eq!(progress, "a");
        assert!(matches!(result, Err(SendFailure { phase: SendPhase::PossiblySpent, error: SendError::Reply })));
    }
    let mut reply = response(json!({"type":"final","text":"x"}));
    reply["tokens"]["output"] = json!(5);
    assert!(matches!(exchange(serde_json::to_vec(&reply).unwrap(), false, 4).await,
        Err(SendFailure { phase: SendPhase::PossiblySpent, error: SendError::Reply })));
}

#[tokio::test]
async fn streams_verified_deltas_in_order_before_receiving_the_full_final() {
    let listener = listener().await;
    let gateway = Gateway::new(policy(listener.local_addr().unwrap())).unwrap();
    let (updates, mut seen) = mpsc::unbounded_channel();
    let peer = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        read_request(&mut stream).await;
        for text in [" ", "é", "\n", "世界"] {
            send_response(&mut stream, &delta_body(text)).await;
            assert_eq!(seen.recv().await.as_deref(), Some(text));
        }
        send_response(&mut stream, &reply_body(json!({"type":"final","text":" é\n世界!"}))).await;
        seen
    });
    let result = gateway.send(
        prepared(&gateway, 11),
        std::future::pending(),
        |attempt| attempt.write(|| Ok(())),
        |text| updates.send(text.to_owned()).map_err(|_| ()),
    ).await;
    assert!(matches!(result, Ok(TextReply::Final { text }) if text == " é\n世界!"));
    assert!(matches!(peer.await.unwrap().try_recv(), Err(mpsc::error::TryRecvError::Empty)));
}

#[tokio::test]
async fn does_not_publish_invalid_deltas() {
    let mut invalid = vec![
        delta_body(""),
        delta_body("ok\0"),
        delta_body("ok\u{7f}"),
        delta_body("éé"),
        reply_body(json!({"type":"delta","text":"bad","choices":[]})),
    ];
    let mut invalid_utf8 = delta_body("~");
    *invalid_utf8.iter_mut().find(|byte| **byte == b'~').unwrap() = 0xff;
    invalid.push(invalid_utf8);
    for (key, value) in [
        ("version", json!(1)),
        ("call_id", json!("8124052915f44684a4e0aad8083ead0a")),
        ("route", json!({"provider":"recording","route":"fallback","model":"text/v1"})),
    ] {
        let mut frame = response(json!({"type":"delta","text":"ok"}));
        frame[key] = value;
        invalid.push(serde_json::to_vec(&frame).unwrap());
    }
    for bad in invalid {
        let mut progress = String::new();
        let result = exchange_frames([delta_body("a"), bad], b"", 4, |text| {
            progress.push_str(text);
            Ok(())
        }).await;
        assert_eq!(progress, "a");
        assert!(matches!(result, Err(SendFailure { phase: SendPhase::PossiblySpent, error: SendError::Reply })));
    }
}

#[tokio::test]
async fn requires_a_matching_final_and_eof_after_deltas() {
    let mut trailing_frame = Vec::new();
    let late = delta_body("late");
    trailing_frame.extend_from_slice(&(late.len() as u32).to_be_bytes());
    trailing_frame.extend_from_slice(&late);
    for (second, trailing, cap) in [
        (reply_body(json!({"type":"final","text":"é?"})), &b""[..], 8),
        (reply_body(json!({"type":"final","text":"é ok"})), &b""[..], 4),
        (reply_body(json!({"type":"question","text":"?","choices":["a","b"]})), &b""[..], 8),
        (reply_body(json!({"type":"final","text":"é !"})), trailing_frame.as_slice(), 8),
    ] {
        let mut progress = String::new();
        let result = exchange_frames([delta_body("é"), delta_body(" "), second], trailing, cap, |text| {
            progress.push_str(text);
            Ok(())
        }).await;
        assert_eq!(progress, "é ");
        assert!(matches!(result, Err(SendFailure { phase: SendPhase::PossiblySpent, error: SendError::Reply })));
    }
}

#[tokio::test]
async fn refusing_progress_closes_the_call_without_waiting_for_the_final() {
    let listener = listener().await;
    let gateway = Gateway::new(policy(listener.local_addr().unwrap())).unwrap();
    let peer = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        read_request(&mut stream).await;
        send_response(&mut stream, &delta_body("stop")).await;
        assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
    });
    let result = gateway.send(prepared(&gateway, 8), std::future::pending(), |attempt| attempt.write(|| Ok(())), |text| {
        assert_eq!(text, "stop");
        Err(())
    }).await;
    assert!(matches!(result, Err(SendFailure { phase: SendPhase::PossiblySpent, error: SendError::Authority })));
    peer.await.unwrap();
}

#[tokio::test]
async fn reserves_the_last_response_slot_for_the_terminal_frame() {
    for extra_delta in [false, true] {
        let mut frames = vec![delta_body("x"); MAX_RESPONSE_FRAMES - 1];
        frames.push(if extra_delta {
            delta_body("x")
        } else {
            reply_body(json!({"type":"final","text":"x".repeat(MAX_RESPONSE_FRAMES - 1)}))
        });
        let mut updates = 0;
        let result = exchange_frames(frames, b"", 128, |text| {
            assert_eq!(text, "x");
            updates += 1;
            Ok(())
        }).await;
        assert_eq!(updates, MAX_RESPONSE_FRAMES - 1);
        if extra_delta {
            assert!(matches!(result, Err(SendFailure { phase: SendPhase::PossiblySpent, error: SendError::Reply })));
        } else {
            assert!(matches!(result, Ok(TextReply::Final { text }) if text == "x".repeat(MAX_RESPONSE_FRAMES - 1)));
        }
    }
}

#[tokio::test]
async fn rejects_a_frame_from_its_length_when_aggregate_wire_bytes_are_exhausted() {
    let listener = listener().await;
    let gateway = Gateway::new(policy(listener.local_addr().unwrap())).unwrap();
    let peer = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        read_request(&mut stream).await;
        let mut padded = delta_body("x");
        padded.resize(MAX_OUTPUT as usize * 6 + FRAME_HEADROOM, b' ');
        for _ in 0..3 {
            send_response(&mut stream, &padded).await;
        }
        stream.write_u32(padded.len() as u32).await.unwrap();
        assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
    });
    let mut updates = 0;
    let result = gateway.send(prepared(&gateway, MAX_OUTPUT), std::future::pending(), |attempt| attempt.write(|| Ok(())), |text| {
        assert_eq!(text, "x");
        updates += 1;
        Ok(())
    }).await;
    assert_eq!(updates, 3);
    assert!(matches!(result, Err(SendFailure { phase: SendPhase::PossiblySpent, error: SendError::Reply })));
    peer.await.unwrap();
}

#[tokio::test]
async fn revocation_or_failed_first_byte_record_stops_the_remaining_frame() {
    for record_failed in [false, true] {
        let listener = listener().await;
        let gateway = Gateway::new(policy(listener.local_addr().unwrap())).unwrap();
        let text = "p".repeat(MAX_WRITE * 3);
        let [first, _] = messages();
        let context = [TextMessage { text: &text, ..first }];
        let request = gateway.prepare(CALL, PAYER, CallLimits { input: MAX_INPUT, output: 8 }, &context).unwrap();
        let prefix = request.frame[..MAX_WRITE].to_vec();
        let peer = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut raw = Vec::new();
            stream.read_to_end(&mut raw).await.unwrap();
            assert!(!raw.is_empty());
            assert!(prefix.starts_with(&raw));
        });
        let mut current = true;
        let mut notices = 0;
        let mut checks_after_notice = 0;
        let result = gateway.send(request, std::future::pending(), |attempt| {
            checks_after_notice += notices;
            if !current {
                return Err(());
            }
            attempt.write(|| {
                notices += 1;
                if record_failed {
                    return Err(());
                }
                current = false;
                Ok(())
            })
        }, |_| panic!("revoked call reported progress")).await;
        assert_eq!(notices, 1);
        assert_eq!(checks_after_notice, if record_failed { 0 } else { 1 });
        assert!(matches!(result, Err(SendFailure { phase: SendPhase::PossiblySpent, error: SendError::Authority })));
        peer.await.unwrap();
    }
}

#[tokio::test]
async fn revocation_while_socket_is_full_leaves_no_request_bytes() {
    let listener = listener().await;
    let stream = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
    let (mut peer, _) = listener.accept().await.unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    timeout_at(deadline, async {
        let mut filler_bytes = 0;
        let filler = [0u8; 64 * 1024];
        loop {
            stream.writable().await.unwrap();
            loop {
                match stream.try_write(&filler) {
                    Ok(count) => {
                        assert!(count > 0);
                        filler_bytes += count;
                        assert!(filler_bytes <= 32 * 1024 * 1024);
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                    Err(err) => panic!("socket fill failed: {err}"),
                }
            }
            let permitted = Cell::new(true);
            let pending = Cell::new(false);
            let checks = Cell::new(0);
            let mut written = 0;
            let mut send = pin!(send_frame(&stream, b"protected request", deadline, &mut written, |attempt| {
                if !pending.get() {
                    // A TCP acknowledgment may have reopened the window just
                    // as we tried to park the sender. Fill it again in that case.
                    return Err(());
                }
                checks.set(checks.get() + 1);
                if !permitted.get() {
                    return Err(());
                }
                attempt.write(|| panic!("request bytes escaped after revocation"))
            }));
            match poll_fn(|cx| Poll::Ready(send.as_mut().poll(cx))).await {
                Poll::Pending => (),
                Poll::Ready(Err(SendError::Authority)) => continue,
                Poll::Ready(_) => panic!("expected the full socket to delay the send"),
            }
            pending.set(true);
            permitted.set(false);
            let drain = async {
                let mut remaining = filler_bytes;
                let mut buf = [0; 64 * 1024];
                while remaining != 0 {
                    let size = remaining.min(buf.len());
                    peer.read_exact(&mut buf[..size]).await.unwrap();
                    assert!(buf[..size].iter().all(|byte| *byte == 0));
                    remaining -= size;
                }
            };
            let (result, ()) = tokio::join!(send, drain);
            assert_eq!(result, Err(SendError::Authority));
            assert_eq!(checks.get(), 1);
            break;
        }
    }).await.unwrap();
    drop(stream);
    assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
}

#[tokio::test]
async fn rejects_oversize_response_from_the_length_alone() {
    let listener = listener().await;
    let gateway = Gateway::new(policy(listener.local_addr().unwrap())).unwrap();
    let peer = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        read_request(&mut stream).await;
        stream.write_u32(u32::MAX).await.unwrap();
        assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
    });
    let result = gateway.send(prepared(&gateway, 8), std::future::pending(), |attempt| attempt.write(|| Ok(())), |_| {
        panic!("oversize response reported progress")
    }).await;
    assert!(matches!(result, Err(SendFailure { phase: SendPhase::PossiblySpent, error: SendError::Reply })));
    peer.await.unwrap();
}

#[tokio::test]
async fn dropped_response_remains_possibly_spent_without_retry() {
    let listener = listener().await;
    let gateway = Gateway::new(policy(listener.local_addr().unwrap())).unwrap();
    let peer = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let raw = read_request(&mut stream).await;
        let request: Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(request["meta"]["call_id"], CALL);
        send_response(&mut stream, &delta_body("partial")).await;
        drop(stream);
        assert!(timeout(Duration::from_millis(40), listener.accept()).await.is_err());
    });
    let mut progress = String::new();
    let result = gateway.send(prepared(&gateway, 8), std::future::pending(), |attempt| attempt.write(|| Ok(())), |text| {
        progress.push_str(text);
        Ok(())
    }).await;
    assert_eq!(progress, "partial");
    assert!(matches!(result, Err(SendFailure { phase: SendPhase::PossiblySpent, error: SendError::Transport })));
    peer.await.unwrap();
}

fn model_file_sha256(path: &std::path::Path) -> String {
    use std::{fmt::Write as _, io::Read as _};

    let mut file = std::fs::File::open(path).expect("open synthetic GGUF model");
    let mut hash = ring::digest::Context::new(&ring::digest::SHA256);
    let mut chunk = [0; 16 * 1024];
    loop {
        let n = file.read(&mut chunk).expect("read synthetic GGUF model");
        if n == 0 {
            break;
        }
        hash.update(&chunk[..n]);
    }
    let digest = hash.finish();
    let mut hex = String::with_capacity(digest.as_ref().len() * 2);
    for byte in digest.as_ref() {
        write!(hex, "{byte:02x}").unwrap();
    }
    hex
}

async fn start_model_service(
    python: &std::path::Path,
    driver: &std::path::Path,
    identity: &std::path::Path,
    model: &std::path::Path,
    sha256: &str,
) -> (tokio::process::Child, SocketAddr) {
    use std::process::Stdio;
    use tokio::io::{AsyncBufReadExt as _, BufReader};

    let mut child = tokio::process::Command::new(python)
        .env_clear()
        .current_dir(identity)
        .arg("-I")
        .arg(driver)
        .arg("--identity")
        .arg(identity)
        .arg("--model")
        .arg(model)
        .arg("--sha256")
        .arg(sha256)
        .args(["--port", "0", "--context", "2048"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("start local model gateway");
    let mut stdout = BufReader::new(child.stdout.take().unwrap().take(8));
    let mut line = String::new();
    timeout(Duration::from_secs(15), stdout.read_line(&mut line))
        .await.expect("local model gateway startup timed out")
        .expect("read local model gateway port");
    let port = line.strip_suffix('\n').expect("expected a newline-terminated gateway port");
    let port = port.strip_suffix('\r').unwrap_or(port);
    assert!(port.bytes().all(|byte| byte.is_ascii_digit()), "invalid gateway port line: {line:?}");
    let port: u16 = port.parse().expect("expected a decimal gateway port");
    assert_ne!(port, 0);
    (child, SocketAddr::from(([127, 0, 0, 1], port)))
}

async fn stop_model_service(mut child: tokio::process::Child) {
    timeout(Duration::from_secs(5), child.kill())
        .await.expect("local model gateway shutdown timed out")
        .expect("stop and reap local model gateway");
}

async fn send_model_call(
    gateway: &Gateway,
    call_id: &str,
    output: u32,
    progress: impl FnMut(&str) -> Result<(), ()>,
) -> Result<TextReply, SendFailure> {
    let request = gateway.prepare(call_id, PAYER, CallLimits { input: 512, output }, &messages()).unwrap();
    gateway.send(request, std::future::pending(), |attempt| attempt.write(|| Ok(())), progress).await
}

async fn expect_model_output(gateway: &Gateway, call_id: &str, expected: &str) {
    match send_model_call(gateway, call_id, u32::try_from(expected.len()).unwrap(), |_| Ok(())).await {
        Ok(TextReply::Final { text }) => assert_eq!(text, expected),
        Ok(_) => panic!("local model gateway did not return final text"),
        Err(error) => panic!("local model call failed: {error:?}"),
    }
}

#[tokio::test]
#[ignore = "requires OMP_TEST_MODEL_PYTHON and OMP_TEST_MODEL_GGUF for synthetic local inference"]
async fn real_model_over_mtls_rejects_replay_after_restart_and_changed_route() {
    use std::{fs, path};

    let python = path::absolute(std::env::var_os("OMP_TEST_MODEL_PYTHON").expect("set OMP_TEST_MODEL_PYTHON")).unwrap();
    let model = path::absolute(std::env::var_os("OMP_TEST_MODEL_GGUF").expect("set OMP_TEST_MODEL_GGUF")).unwrap();
    let driver = path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../service/gateway.py");
    let sha256 = model_file_sha256(&model);
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let service = rcgen::generate_simple_self_signed(vec![GATEWAY_NAME.into()]).unwrap();
    let client = rcgen::generate_simple_self_signed(vec!["test-hub.invalid".into()]).unwrap();
    let identity = GatewayIdentity {
        server_der: service.cert.der().to_vec(),
        client_der: client.cert.der().to_vec(),
        client_pkcs8: client.signing_key.serialize_der(),
    };
    fs::write(dir.path().join("server.der"), &identity.server_der).unwrap();
    fs::write(dir.path().join("server.pk8"), service.signing_key.serialize_der()).unwrap();
    fs::write(dir.path().join("client.der"), &identity.client_der).unwrap();

    let gateway_for = |address, route: &str| Gateway::new(GatewayPolicy {
        address,
        transport: identity.transport().unwrap(),
        route: ModelRoute { provider: "local".into(), model: sha256.clone(), route: route.into() },
        limits: CallLimits { input: 512, output: 8 },
        timeout: Duration::from_secs(10),
    }).unwrap();

    let (first, address) = start_model_service(&python, &driver, dir.path(), &model, &sha256).await;
    expect_model_output(&gateway_for(address, "cpu"), CALL, "xxxxxxxx").await;
    stop_model_service(first).await;

    let (second, address) = start_model_service(&python, &driver, dir.path(), &model, &sha256).await;
    let gateway = gateway_for(address, "cpu");
    let changed = gateway_for(address, "fallback");
    for (gateway, call_id, reason) in [
        (&gateway, CALL, "duplicate after restart"),
        (&changed, "8124052915f44684a4e0aad8083ead0a", "changed route"),
    ] {
        match send_model_call(gateway, call_id, 8, |_| panic!("{reason} published model output")).await {
            Err(SendFailure { phase: SendPhase::PossiblySpent, error: SendError::Reply | SendError::Transport }) => {}
            Err(error) => panic!("{reason} failed without a service refusal: {error:?}"),
            Ok(_) => panic!("{reason} was accepted"),
        }
    }
    expect_model_output(&gateway, "ac941fec340847a2a9bdb47ecd11f7af", "xxx").await;
    stop_model_service(second).await;
}
