//! The hub is a loopback-only broker. Legacy clients and the OMP process use
//! separate credentials. Verified clients use a second TLS channel through the
//! owner's proxy, all the way to the hub.
mod air;
mod alerts;
#[cfg(target_os = "linux")]
mod collaboration;
mod devices;
#[cfg(windows)]
mod elevation;
mod enrollment;
mod git_review;
mod lifecycle;
mod providers;
mod router;
mod settings;
mod verified;
mod workspace_save;

use std::{
    cell::RefCell,
    env,
    ffi::OsString,
    fs::{File, OpenOptions, TryLockError},
    future::pending,
    io,
    net::Ipv4Addr,
    path::{Path, PathBuf},
    rc::Rc,
    time::Duration,
};

use futures_util::{SinkExt, StreamExt};
use omp_core::{
    enrollment as enrollment_protocol,
    protocol::{
        ALERTS_PATH, BRIDGE_PATH, CLIENT_PATH, MAX_BYTES, Server, TASK_ALERTS_HEADER, valid_token,
    },
    verified_transport as transport,
};
use router::{Hub, Role};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{TcpListener, TcpStream},
    sync::{mpsc, watch},
    task::LocalSet,
    time::{Instant, interval, timeout},
};
use tokio_tungstenite::{
    WebSocketStream, accept_hdr_async_with_config,
    tungstenite::{
        Message,
        handshake::server::{ErrorResponse, Request, Response},
        http::{HeaderValue, StatusCode, header},
        protocol::WebSocketConfig,
    },
};

fn agent_dir(home: Option<&Path>) -> Option<PathBuf> {
    env::var_os("PI_CODING_AGENT_DIR")
        .map(PathBuf::from)
        .or_else(|| home.map(|dir| dir.join(".omp").join("agent")))
}

struct Credentials {
    shared: Option<String>,
    bridge: String,
}

struct Admission {
    role: Role,
    device: Option<(String, String)>,
    revoked: Option<watch::Receiver<()>>,
}

impl Admission {
    fn is_revoked(&self) -> bool {
        self.revoked
            .as_ref()
            .is_some_and(|revoked| revoked.has_changed().unwrap_or(true))
    }

    async fn revocation(&mut self) {
        match &mut self.revoked {
            Some(revoked) => {
                let _ = revoked.changed().await;
            }
            None => pending().await,
        }
    }
}

impl Credentials {
    fn load(paired_only: bool) -> io::Result<Self> {
        fn token(name: &str) -> io::Result<Option<String>> {
            match env::var(name) {
                Err(env::VarError::NotPresent) => Ok(None),
                Ok(token)
                    if valid_token(&token)
                        && !devices::is_device_token(token.as_bytes())
                        && !enrollment::is_token(token.as_bytes()) =>
                {
                    Ok(Some(token))
                }
                _ => Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "Set {name} to a separate random token of 32 to 256 ASCII letters and digits."
                    ),
                )),
            }
        }
        let shared = if paired_only {
            None
        } else {
            token("OMP_HUB_TOKEN")?
        };
        let bridge = token("OMP_BRIDGE_TOKEN")?.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "Set OMP_BRIDGE_TOKEN to a separate random token.",
            )
        })?;
        if shared.as_ref() == Some(&bridge) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Use different tokens for Arbalest and Arbalest CLI.",
            ));
        }
        Ok(Self { shared, bridge })
    }

    fn authenticate(
        &self,
        req: &Request,
        devices: &devices::Devices,
        verified: bool,
    ) -> Option<Admission> {
        if req.headers().contains_key(header::ORIGIN) || req.uri().query().is_some() {
            return None;
        }
        let mut values = req.headers().get_all(header::AUTHORIZATION).iter();
        let actual = values.next()?.as_bytes().strip_prefix(b"Bearer ")?;
        if values.next().is_some() {
            return None;
        }
        let role = match req.uri().path() {
            CLIENT_PATH => Role::Client,
            ALERTS_PATH => Role::Alerts,
            BRIDGE_PATH if !verified => {
                return bool::from(actual.ct_eq(self.bridge.as_bytes())).then_some(Admission {
                    role: Role::Bridge,
                    revoked: None,
                    device: None,
                });
            }
            _ => return None,
        };
        if self
            .shared
            .as_ref()
            .is_some_and(|token| bool::from(actual.ct_eq(token.as_bytes())))
        {
            return Some(Admission {
                role,
                revoked: None,
                device: None,
            });
        }
        let (revoked, id, label) = if verified {
            devices.authenticate_verified(actual)
        } else {
            devices.authenticate(actual)
        }?;
        Some(Admission {
            role,
            device: Some((id, label)),
            revoked: Some(revoked),
        })
    }
}

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

enum Upgrade {
    Tunnel,
    Enrollment,
    #[cfg(target_os = "linux")]
    Member(String),
    #[cfg(windows)]
    Terminal(String),
    Personal {
        admission: Admission,
        quiet: bool,
        task_alerts: bool,
    },
}

async fn accept<S: AsyncRead + AsyncWrite + Unpin>(
    socket: S,
    auth: &Credentials,
    devices: &RefCell<devices::Devices>,
    verified: bool,
    #[cfg(target_os = "linux")] member: Option<&collaboration::Service>,
) -> Option<(WebSocketStream<S>, Upgrade)> {
    fn refuse(status: StatusCode) -> ErrorResponse {
        let mut response = ErrorResponse::new(None);
        *response.status_mut() = status;
        response
    }

    let mut upgrade = None;
    let handshake = |req: &Request, mut response: Response| {
        let path = req.uri().path();
        if (!verified && path == transport::PATH) || (verified && path == enrollment_protocol::PATH) {
            // Neither the outer upgrade nor the inner enrollment upgrade
            // accepts a bearer. Enrollment authenticates typed messages.
            let headers = req.headers();
            if req.uri().query().is_some()
                || headers.contains_key(header::ORIGIN)
                || headers.contains_key(header::AUTHORIZATION)
                || headers.contains_key(header::PROXY_AUTHORIZATION)
                || headers.contains_key(header::COOKIE)
            {
                return Err(refuse(StatusCode::BAD_REQUEST));
            }
            upgrade = Some(if verified {
                Upgrade::Enrollment
            } else {
                let mut protocols = headers.get_all(header::SEC_WEBSOCKET_PROTOCOL).iter();
                if !protocols.next().is_some_and(|value| value == transport::SUBPROTOCOL)
                    || protocols.next().is_some()
                {
                    return Err(refuse(StatusCode::UPGRADE_REQUIRED));
                }
                response.headers_mut().insert(
                    header::SEC_WEBSOCKET_PROTOCOL,
                    HeaderValue::from_static(transport::SUBPROTOCOL),
                );
                Upgrade::Tunnel
            });
            return Ok(response);
        }
        #[cfg(target_os = "linux")]
        if verified && path == omp_core::collaboration::PATH {
            let headers = req.headers();
            let mut values = headers.get_all(header::AUTHORIZATION).iter();
            let token = match values.next() {
                None => "",
                Some(value) => value.to_str().ok().and_then(|v| v.strip_prefix("Bearer "))
                    .filter(|token| !token.is_empty()).ok_or_else(|| refuse(StatusCode::UNAUTHORIZED))?,
            };
            if values.next().is_some() || req.uri().query().is_some()
                || headers.contains_key(header::ORIGIN) || headers.contains_key(header::COOKIE)
                || headers.contains_key(header::PROXY_AUTHORIZATION)
                || !member.is_some_and(|service| service.admitted(token))
            {
                return Err(refuse(StatusCode::UNAUTHORIZED));
            }
            upgrade = Some(Upgrade::Member(token.into()));
            return Ok(response);
        }
        // The Windows CLI can leave a detached bridge running after the hub.
        // That bridge proves it still has the bridge key before seeing any data.
        #[cfg(windows)]
        if !verified && path == BRIDGE_PATH && req.uri().query().is_none()
            && !req.headers().contains_key(header::ORIGIN)
            && !req.headers().contains_key(header::AUTHORIZATION)
            && let Some(nonce) = req.headers().get("x-arbalest-terminal").and_then(|v| v.to_str().ok())
            && nonce.len() == 32 && nonce.bytes().all(|b| b.is_ascii_hexdigit())
        {
            upgrade = Some(Upgrade::Terminal(nonce.into()));
            return Ok(response);
        }
        let admission = auth
            .authenticate(req, &devices.borrow(), verified)
            .ok_or_else(|| refuse(StatusCode::UNAUTHORIZED))?;
        let quiet = admission.role == Role::Alerts
            && req.headers().get("x-omp-alerts").is_some_and(|h| h == "quiet");
        let task_alerts = admission.role != Role::Bridge
            && admission.device.is_some()
            && req.headers().get(TASK_ALERTS_HEADER).is_some_and(|h| h == "1");
        upgrade = Some(Upgrade::Personal { admission, quiet, task_alerts });
        Ok(response)
    };
    let limits = WebSocketConfig::default()
        .max_message_size(Some(MAX_BYTES))
        .max_frame_size(Some(MAX_BYTES));
    let ws = timeout(
        HANDSHAKE_TIMEOUT,
        accept_hdr_async_with_config(socket, handshake, Some(limits)),
    )
    .await
    .ok()?
    .ok()?;
    let route = upgrade.expect("accepted WebSocket route");
    #[cfg(target_os = "linux")]
    let ws = if matches!(route, Upgrade::Member(_)) {
        // Server handshakes reject trailing bytes. No frame has been read yet.
        let cap = omp_core::collaboration::MAX_BYTES;
        let config = WebSocketConfig::default().max_message_size(Some(cap)).max_frame_size(Some(cap));
        WebSocketStream::from_raw_socket(ws.into_inner(),
            tokio_tungstenite::tungstenite::protocol::Role::Server, Some(config)).await
    } else { ws };
    Some((ws, route))
}

#[cfg(any(windows, test))]
async fn admit_terminal(
    ws: &mut WebSocketStream<TcpStream>,
    client: &str,
    key: &str,
) -> Option<Admission> {
    use ring::hmac;
    let server = uuid::Uuid::new_v4().simple().to_string();
    let key = hmac::Key::new(hmac::HMAC_SHA256, key.as_bytes());
    let proof = hmac::sign(&key, format!("arbalest-hub-v1:{client}:{server}").as_bytes());
    let mut bytes = Vec::with_capacity(64);
    bytes.extend_from_slice(server.as_bytes());
    bytes.extend_from_slice(proof.as_ref());
    ws.send(Message::Binary(bytes.into())).await.ok()?;
    let Message::Binary(reply) = ws.next().await?.ok()? else { return None; };
    hmac::verify(&key, format!("arbalest-cli-v1:{client}:{server}").as_bytes(), &reply).ok()?;
    Some(Admission { role: Role::Bridge, device: None, revoked: None })
}

#[tokio::test]
async fn rejoining_terminal_requires_its_own_fresh_proof() -> io::Result<()> {
    use ring::hmac;
    use tokio_tungstenite::tungstenite::protocol::Role as SocketRole;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let nonce = uuid::Uuid::new_v4().simple().to_string();
    let secret = uuid::Uuid::new_v4().simple().to_string();
    for reflect in [true, false] {
        let peer = TcpStream::connect(listener.local_addr()?).await?;
        let (stream, _) = listener.accept().await?;
        let mut server = WebSocketStream::from_raw_socket(stream, SocketRole::Server, None).await;
        let mut client = WebSocketStream::from_raw_socket(peer, SocketRole::Client, None).await;
        let respond = async {
            let Message::Binary(bytes) = client.next().await.unwrap().unwrap() else {
                panic!("the hub did not send its proof");
            };
            let (challenge, signature) = bytes.split_at(32);
            let challenge = std::str::from_utf8(challenge).unwrap();
            let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
            hmac::verify(&key, format!("arbalest-hub-v1:{nonce}:{challenge}").as_bytes(), signature).unwrap();
            let answer = hmac::sign(&key, format!("arbalest-cli-v1:{nonce}:{challenge}").as_bytes());
            let bytes = if reflect { signature } else { answer.as_ref() };
            client.send(Message::Binary(bytes.to_vec().into())).await.unwrap();
        };
        let (admission, ()) = tokio::join!(admit_terminal(&mut server, &nonce, &secret), respond);
        assert_eq!(admission.is_some_and(|a| a.role == Role::Bridge), !reflect);
    }
    Ok(())
}

async fn serve(
    socket: TcpStream,
    hub: Rc<RefCell<Hub>>,
    auth: Rc<Credentials>,
    devices: Rc<RefCell<devices::Devices>>,
    identity: Rc<verified::Identity>,
    #[cfg(target_os = "linux")] member: Option<collaboration::Service>,
) {
    #[cfg(target_os = "linux")]
    let (socket, gate) = collaboration::channel::wrap(socket);
    let Some((ws, upgrade)) = accept(socket, &auth, &devices, false, #[cfg(target_os = "linux")] None).await else {
        return;
    };
    match upgrade {
        Upgrade::Tunnel => {
            let Ok(Ok(tls)) = timeout(
                HANDSHAKE_TIMEOUT,
                identity.tls.accept(transport::Tunnel::new(ws)),
            )
            .await else {
                return;
            };
            let Some((inner, inner_upgrade)) = accept(tls, &auth, &devices, true,
                #[cfg(target_os = "linux")] member.as_ref()).await else {
                return;
            };
            match inner_upgrade {
                Upgrade::Enrollment => enrollment::serve(inner, devices, identity.pin.clone()).await,
                #[cfg(target_os = "linux")]
                Upgrade::Member(token) => {
                    if let Some(service) = member { service.serve(inner, gate, token).await; }
                }
                Upgrade::Personal { admission, quiet, task_alerts } => {
                    serve_personal(inner, hub, admission, quiet, task_alerts).await;
                }
                Upgrade::Tunnel => unreachable!("no nested upgrade inside the verified channel"),
                #[cfg(windows)]
                Upgrade::Terminal(_) => unreachable!("terminal proof is only on the bridge channel"),
            }
        }
        Upgrade::Personal { admission, quiet, task_alerts } => {
            serve_personal(ws, hub, admission, quiet, task_alerts).await;
        }
        #[cfg(windows)]
        Upgrade::Terminal(nonce) => {
            let mut ws = ws;
            if let Ok(Some(admission)) = timeout(
                HANDSHAKE_TIMEOUT, admit_terminal(&mut ws, &nonce, &auth.bridge)
            ).await {
                serve_personal(ws, hub, admission, false, false).await;
            }
        }
        #[cfg(target_os = "linux")]
        Upgrade::Member(_) => unreachable!("member access requires proof of the hub identity"),
        Upgrade::Enrollment => unreachable!("enrollment requires proof of the hub identity"),
    }
}

async fn serve_personal<S: AsyncRead + AsyncWrite + Unpin>(
    mut ws: WebSocketStream<S>,
    hub: Rc<RefCell<Hub>>,
    mut admission: Admission,
    quiet: bool,
    task_alerts: bool,
) {
    if admission.is_revoked() {
        return;
    }
    let (tx, mut rx) = mpsc::channel(32);
    let role = admission.role;
    // Without the legacy spool, only paired clients that requested task
    // alerts should see an offer or start a background connection.
    if role == Role::Client
        && task_alerts
        && hub
            .borrow()
            .alerts
            .as_ref()
            .is_some_and(|feed| !feed.legacy())
    {
        let _ = tx.try_send(
            serde_json::to_string(&Server::AlertsEnabled)
                .unwrap()
                .into(),
        );
    }
    let mut feed = if role == Role::Alerts {
        let Some(sub) = hub
            .borrow()
            .alerts
            .as_ref()
            .filter(|feed| task_alerts || feed.legacy())
            .map(|feed| feed.subscribe(task_alerts))
        else {
            return;
        };
        Some(sub)
    } else {
        None
    };
    let peer =
        hub.borrow_mut()
            .join_socket(role, tx, admission.revoked.clone(), admission.device.take());
    if let Some(sub) = &mut feed {
        sub.mark_changed();
    }
    // Only notification-only clients can opt into the longer idle deadline.
    let period = Duration::from_secs(if quiet { 120 } else { 10 });
    let mut heartbeat = interval(period);
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut last_seen = Instant::now();
    loop {
        let frame = tokio::select! {
            _ = admission.revocation() => break,
            outgoing = rx.recv() => match outgoing {
                Some(text) if !rx.is_closed() => Message::Text(text),
                _ => break,
            },
            _ = heartbeat.tick() => {
                if last_seen.elapsed() > period * 3 { break; }
                Message::Ping(Default::default())
            }
            changed = async { feed.as_mut().unwrap().changed().await }, if feed.is_some() => {
                if changed.is_err() { break; }
                let text = feed.as_mut().unwrap().borrow_and_update().clone();
                if text.is_empty() { continue; }
                Message::Text(text)
            }
            incoming = ws.next() => {
                if admission.is_revoked() { break; }
                last_seen = Instant::now();
                match incoming {
                    Some(Ok(Message::Text(data))) => {
                        if quiet {
                            // The service can dismiss one published alert. It cannot select
                            // a session, send a prompt, clear the inbox or answer a question.
                            let Ok(omp_core::protocol::Client::Dismiss { alert }) =
                                serde_json::from_str(&data) else { break };
                            if let Some(feed) = &hub.borrow().alerts {
                                feed.dismiss_many(&[alert]);
                            }
                        } else if !hub.borrow_mut().receive(peer, &data) { break; }
                        continue;
                    }
                    Some(Ok(Message::Pong(_) | Message::Ping(_))) => continue,
                    _ => break,
                }
            }
        };
        let sent = tokio::select! {
            biased;
            _ = admission.revocation() => break,
            sent = timeout(Duration::from_secs(10), ws.send(frame)) => sent,
        };
        if !matches!(sent, Ok(Ok(()))) {
            break;
        }
    }
    drop(ws);
    hub.borrow_mut().leave(peer);
    drop(admission);
}

enum Invocation {
    Serve {
        root: Option<PathBuf>,
        paired_only: bool,
        client_lock: Option<PathBuf>,
    },
    Admin(devices::Command),
}

fn invocation() -> io::Result<Invocation> {
    fn usage() -> io::Error {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Use `omp-hub [--paired-only [--private-sudo]] [sessions]`, `omp-hub fingerprint`, `omp-hub pair <name>`, `omp-hub devices`, `omp-hub terminal <id> allow|deny`, `omp-hub revoke <id>`, `omp-hub link-owner <name>`, `omp-hub link-attempts`, `omp-hub approve-link <attempt-id> <phrase>`, or `omp-hub associate-device <enrollment-id> <legacy-id>`.",
        )
    }
    fn text(arg: Option<OsString>) -> io::Result<String> {
        arg.and_then(|arg| arg.into_string().ok()).ok_or_else(usage)
    }
    let mut args = env::args_os().skip(1);
    let first = args.next();
    let command = match first.as_ref().and_then(|arg| arg.to_str()) {
        Some("fingerprint") => Some(devices::Command::Identity),
        Some("link-owner") => Some(devices::Command::LinkOwner(text(args.next())?)),
        Some("link-attempts") => Some(devices::Command::LinkAttempts),
        Some("approve-link") => Some(devices::Command::ApproveLink {
            attempt: text(args.next())?,
            phrase: text(args.next())?,
        }),
        Some("associate-device") => Some(devices::Command::AssociateDevice {
            enrollment: text(args.next())?,
            device: text(args.next())?,
        }),
        Some("pair") => Some(devices::Command::Pair(text(args.next())?)),
        Some("devices") => Some(devices::Command::List),
        Some("terminal") => Some(devices::Command::Terminal {
            id: text(args.next())?,
            enabled: match text(args.next())?.as_str() {
                "allow" => true,
                "deny" => false,
                _ => return Err(usage()),
            },
        }),
        Some("revoke") => Some(devices::Command::Revoke(text(args.next())?)),
        _ => None,
    };
    if let Some(command) = command {
        return if args.next().is_none() {
            Ok(Invocation::Admin(command))
        } else {
            Err(usage())
        };
    }
    let mut paired_only = false;
    let mut literal = false;
    let mut root = None;
    let mut client_lock = None;
    let mut args = first.into_iter().chain(args);
    while let Some(arg) = args.next() {
        if !literal && arg == "--" {
            literal = true;
        } else if !literal && arg == "--paired-only" && !paired_only {
            paired_only = true;
        } else if !literal && arg == "--private-sudo" && paired_only {
            #[cfg(target_os = "linux")]
            router::isolate_sudo()?;
            #[cfg(not(target_os = "linux"))]
            return Err(usage());
        } else if !literal && arg == "--local-client-lock" && client_lock.is_none() {
            client_lock = Some(PathBuf::from(args.next().ok_or_else(usage)?));
        } else if root.is_none() && (literal || !arg.as_encoded_bytes().starts_with(b"-")) {
            root = Some(PathBuf::from(arg));
        } else {
            return Err(usage());
        }
    }
    Ok(Invocation::Serve {
        root,
        paired_only,
        client_lock,
    })
}

async fn last_local_client(lock: Option<&File>) -> io::Result<()> {
    let Some(lock) = lock else {
        return pending().await;
    };
    let mut poll = interval(Duration::from_millis(100));
    loop {
        poll.tick().await;
        match lock.try_lock() {
            Ok(()) => return Ok(()),
            Err(TryLockError::WouldBlock) => (),
            Err(TryLockError::Error(error)) => return Err(error),
        }
    }
}

// The Windows CLI uses the packaged hub for file identity and ACL checks.
#[cfg(windows)]
fn inspect(args: &[OsString]) -> io::Result<()> {
    use omp_core::windows_host;
    let [kind, path] = args else { return Err(io::ErrorKind::InvalidInput.into()); };
    let path = Path::new(path);
    let result = match kind.to_str() {
        Some("private-dir") => windows_host::inspect(path, true, true)?,
        Some("dir") => windows_host::inspect(path, true, false)?,
        Some("private-file") => windows_host::inspect(path, false, true)?,
        Some("journal") => windows_host::inspect(path, false, false)?,
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    };
    println!("{}", result.revision());
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()> {
    #[cfg(windows)]
    match env::args_os().nth(1).as_deref().and_then(|arg| arg.to_str()) {
        Some("--companion-inspect") => return inspect(&env::args_os().skip(2).collect::<Vec<_>>()),
        Some(elevation::FLAG) => std::process::exit(elevation::run(env::args_os().skip(2))?),
        _ => (),
    }
    let (root, paired_only, client_lock) = match invocation()? {
        Invocation::Admin(command) => return devices::run_cli(command).await,
        Invocation::Serve {
            root,
            paired_only,
            client_lock,
        } => (root, paired_only, client_lock),
    };
    // Retain the exclusive lock through listener and admin socket teardown.
    let client_lock = client_lock
        .map(|path| OpenOptions::new().read(true).write(true).open(path))
        .transpose()?;
    let shutdown = last_local_client(client_lock.as_ref());
    let auth = Rc::new(Credentials::load(paired_only)?);
    let port: u16 = env::var("OMP_HUB_PORT")
        .unwrap_or_else(|_| "47821".into())
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "Invalid OMP_HUB_PORT"))?;
    let root = root
        .or_else(|| agent_dir(env::home_dir().as_deref()).map(|dir| dir.join("sessions")))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "Specify the Arbalest CLI sessions directory.",
            )
        })?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await?;
    let control = devices::Control::open(listener.local_addr()?.port())?;
    let registry = control.registry();
    let identity = {
        let devices = registry.borrow();
        Rc::new(verified::Identity::load(
            devices.enrollment_root(),
            devices.has_enrollment_state()?,
        )?)
    };
    registry.borrow_mut().set_enrollment_pin(&identity.pin)?;
    {
        let devices = registry.borrow();
        devices.authority().check_paired_only(devices.enrollment_root(), paired_only)?;
    }
    #[cfg(target_os = "linux")]
    let member = collaboration::Service::open(&registry, &identity.pin, &root, paired_only)?;
    let solo = paired_only;
    #[cfg(target_os = "linux")]
    let solo = solo && member.is_none();
    registry.borrow_mut().configure_private_links(solo,
        env::var_os("OMP_HUB_PRIVATE_LINKING").is_some_and(|value| value == "1"));
    let additional = match lifecycle::additional_sessions(&root) {
        Ok(additional) => additional,
        Err(error) => {
            eprintln!("Additional managed session store disabled: {error}");
            None
        }
    };
    let manager = match lifecycle::Manager::from_env(&root, additional.as_deref()) {
        Ok(manager) => manager.map(Into::into),
        Err(error) => {
            eprintln!("Managed sessions disabled: {error}");
            None
        }
    };
    let air = match air::Host::from_env() {
        Ok(host) => host.map(std::sync::Arc::new),
        Err(error) => {
            eprintln!("AIR management disabled: {error}");
            None
        }
    };
    eprintln!("Listening on {}", listener.local_addr()?);
    LocalSet::new()
        .run_until(async move {
            let hub = Hub::new(root, additional);
            #[cfg(target_os = "linux")]
            if let Some(service) = &member { service.wake(); }
            if let Some(index) = env::var_os("OMP_COMPANION_IMAGE_ARCHIVE")
                && let Err(error) = hub.borrow_mut().load_image_archive(&PathBuf::from(index))
            {
                eprintln!("Image archive disabled: {error}");
            }
            hub.borrow_mut().manager = manager;
            hub.borrow_mut().air = air;
            hub.borrow_mut().start_session_recovery(
                &registry.borrow().assignments_path().with_file_name("recovery.sqlite3"),
            )?;
            Hub::watch_shell_access(&hub, registry.borrow().terminal_grants());
            hub.borrow_mut().start_handoffs(&registry.borrow().assignments_path())?;
            hub.borrow_mut().start_workbenches(
                &registry.borrow().assignments_path().with_file_name("workbenches.sqlite3"),
                registry.borrow().paired_ids(),
            );
            alerts::Feed::start(&hub, env::var_os("OMP_COMPANION_ALERT_DIR").map(PathBuf::from))?;
            hub.borrow_mut().start_usage_polling();
            tokio::select! {
                result = shutdown => result,
                result = control.run() => result,
                result = async {
                    loop {
                        let (socket, _) = listener.accept().await?;
                        tokio::task::spawn_local(serve(socket, hub.clone(), auth.clone(), registry.clone(), identity.clone(),
                            #[cfg(target_os = "linux")] member.clone()));
                    }
                } => result,
            }
        })
        .await
}

#[cfg(test)]
mod transport_tests {
    use super::*;
    use tokio_tungstenite::{
        client_async,
        tungstenite::{Error, client::IntoClientRequest},
    };

    async fn try_upgrade(
        path: &str,
        verified: bool,
        bearer: Option<&str>,
    ) -> (Option<Upgrade>, StatusCode) {
        let root = tempfile::tempdir().unwrap();
        let devices = devices::registry_for_test(root.path().join("registry"));
        let auth = Credentials {
            shared: Some("syntheticPersonalCredentialOnly".into()),
            bridge: "distinctSyntheticBridgeCredential".into(),
        };
        let mut request = format!("ws://127.0.0.1{path}").into_client_request().unwrap();
        if let Some(bearer) = bearer {
            request.headers_mut().insert(header::AUTHORIZATION, HeaderValue::from_str(bearer).unwrap());
        }
        if path == transport::PATH {
            request.headers_mut().insert(header::SEC_WEBSOCKET_PROTOCOL, HeaderValue::from_static(transport::SUBPROTOCOL));
        }
        if path == ALERTS_PATH {
            request.headers_mut().insert("x-omp-alerts", HeaderValue::from_static("quiet"));
        }
        let (incoming, outgoing) = tokio::io::duplex(8192);
        let (server, client) = tokio::join!(
            accept(incoming, &auth, &devices, verified, #[cfg(target_os = "linux")] None),
            client_async(request, outgoing),
        );
        let status = match client {
            Ok((_, response)) => response.status(),
            Err(Error::Http(response)) => response.status(),
            _ => panic!("fixture did not receive an HTTP status"),
        };
        (server.map(|(_, route)| route), status)
    }

    #[tokio::test]
    async fn outer_upgrade_refuses_a_bearer_and_keeps_ordinary_personal_alerts_compatible() {
        let token = Some("Bearer syntheticPersonalCredentialOnly");
        let (route, status) = try_upgrade(transport::PATH, false, None).await;
        assert_eq!(status, StatusCode::SWITCHING_PROTOCOLS);
        assert!(matches!(route, Some(Upgrade::Tunnel)));

        let (route, status) = try_upgrade(transport::PATH, false, token).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(route.is_none());

        for verified in [false, true] {
            let (route, status) = try_upgrade(ALERTS_PATH, verified, token).await;
            assert_eq!(status, StatusCode::SWITCHING_PROTOCOLS);
            assert!(matches!(route, Some(Upgrade::Personal {
                admission: Admission { role: Role::Alerts, .. },
                quiet: true,
                task_alerts: false,
            })));
        }
    }

    #[tokio::test]
    async fn enrollment_requires_the_inner_channel_and_bridge_stays_outside_it() {
        let (route, status) = try_upgrade(enrollment_protocol::PATH, false, None).await;
        assert!(route.is_none());
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let (route, status) = try_upgrade(enrollment_protocol::PATH, true, None).await;
        assert!(matches!(route, Some(Upgrade::Enrollment)));
        assert_eq!(status, StatusCode::SWITCHING_PROTOCOLS);

        let bridge = Some("Bearer distinctSyntheticBridgeCredential");
        let (route, status) = try_upgrade(BRIDGE_PATH, true, bridge).await;
        assert!(route.is_none());
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let (route, status) = try_upgrade(BRIDGE_PATH, false, bridge).await;
        assert!(matches!(route, Some(Upgrade::Personal {
            admission: Admission { role: Role::Bridge, .. }, ..
        })));
        assert_eq!(status, StatusCode::SWITCHING_PROTOCOLS);
    }
}
