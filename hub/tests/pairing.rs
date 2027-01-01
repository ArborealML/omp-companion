use std::{
    fs::{self, DirBuilder},
    io::{BufRead, BufReader},
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::Duration,
};

use futures_util::{SinkExt, StreamExt};
use omp_core::protocol::{ALERTS_PATH, BRIDGE_PATH, CLIENT_PATH, Inbox, valid_token};
use serde_json::{Value, json};
use tokio::{net::TcpStream, time::timeout};
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream, connect_async,
    tungstenite::{Error, Message, client::IntoClientRequest},
};
use uuid::Uuid;

const SHARED: &str = "unitTestShared0000000000000000000000";
const BRIDGE: &str = "unitTestBridge0000000000000000000000";
type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        // Short enough for sockaddr_un even when the caller's TMPDIR is long.
        let path = Path::new("/tmp").join(format!("omp-pairing-{}", Uuid::new_v4()));
        DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }

    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_omp-hub"));
        command
            .env("HOME", &self.0)
            .env("OMP_HUB_DEVICE_DIR", self.0.join("devices"));
        command
    }

    fn hub(&self, paired_only: bool) -> Hub {
        self.start(paired_only, &self.0, |_| {})
    }

    fn managed_hub(&self, script: &str) -> Hub {
        let profile = self.0.join("profile");
        let project = self.0.join("workspace");
        let sessions = self.0.join("sessions");
        fs::create_dir(&profile).unwrap();
        fs::create_dir(&project).unwrap();
        fs::create_dir_all(sessions.join(".companion-owners")).unwrap();
        let omp = self.0.join("omp");
        fs::write(&omp, format!("#!/bin/sh\nset -eu\n{script}\n")).unwrap();
        fs::set_permissions(&omp, fs::Permissions::from_mode(0o700)).unwrap();
        self.start(false, &sessions, |command| {
            command
                .env("OMP_COMPANION_MANAGED_OMP", omp)
                .env("OMP_COMPANION_MANAGED_PROFILE", profile)
                .env("OMP_COMPANION_MANAGED_CWD", project);
        })
    }

    fn start(&self, paired_only: bool, sessions: &Path, setup: impl FnOnce(&mut Command)) -> Hub {
        let mut command = self.command();
        if paired_only {
            command.arg("--paired-only");
        }
        command
            .arg(sessions)
            .env("OMP_HUB_PORT", "0")
            .env("OMP_HUB_TOKEN", SHARED)
            .env("OMP_BRIDGE_TOKEN", BRIDGE)
            .env("OMP_COMPANION_ALERT_DIR", self.0.join("alerts"))
            .env_remove("OMP_COMPANION_MANAGED_OMP")
            .env_remove("OMP_COMPANION_MANAGED_PROFILE")
            .env_remove("OMP_COMPANION_MANAGED_CWD")
            .env_remove("OMP_COMPANION_MANAGED_PROJECTS")
            .env_remove("OMP_COMPANION_MANAGED_PROJECTS_FILE")
            .env_remove("OMP_COMPANION_MANAGED_SESSIONS")
            .env_remove("OMP_COMPANION_PROJECT_ROOT")
            .stderr(Stdio::piped());
        setup(&mut command);
        let mut child = command.spawn().unwrap();
        let mut stderr = BufReader::new(child.stderr.take().unwrap());
        let mut hub = Hub {
            child,
            addr: String::new(),
        };
        let mut line = String::new();
        stderr.read_line(&mut line).unwrap();
        hub.addr = line
            .trim_end()
            .strip_prefix("Listening on ")
            .expect(&line)
            .into();
        hub
    }

    fn cli(&self, args: &[&str]) -> String {
        let result = self.command().args(args).output().unwrap();
        assert!(
            result.status.success(),
            "local admin command failed: {:?}",
            result.stderr
        );
        String::from_utf8(result.stdout).unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Hub {
    child: Child,
    addr: String,
}

impl Drop for Hub {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Hub {
    async fn connect(&self, path: &str, token: &str) -> Result<Socket, Error> {
        let mut request = format!("ws://{}{path}", self.addr).into_client_request()?;
        let mut auth = format!("Bearer {token}")
            .parse::<tokio_tungstenite::tungstenite::http::HeaderValue>()
            .unwrap();
        auth.set_sensitive(true);
        request.headers_mut().insert("authorization", auth);
        Ok(timeout(Duration::from_secs(2), connect_async(request))
            .await
            .unwrap()?
            .0)
    }

    async fn denied(&self, path: &str, token: &str) {
        assert!(
            matches!(self.connect(path, token).await, Err(Error::Http(response)) if response.status() == 401)
        );
    }
}

async fn frame(ws: &mut Socket, kind: &str, request: Option<&str>) -> Value {
    timeout(Duration::from_secs(4), async {
        while let Some(Ok(message)) = ws.next().await {
            let Message::Text(text) = message else {
                continue;
            };
            let frame: Value = serde_json::from_str(&text).unwrap();
            if frame["type"] == kind && request.is_none_or(|request| frame["request"] == request) {
                return frame;
            }
        }
        panic!("client disconnected before receiving {kind}");
    })
    .await
    .expect("hub did not respond")
}

async fn settings(
    ws: &mut Socket,
    request: &str,
    project: Option<&Path>,
    edit: Option<Value>,
) -> Value {
    let mut message = json!({"type": "settings", "request": request});
    if let Some(project) = project {
        message["project"] = json!(project);
    }
    if let Some(edit) = edit {
        message["edit"] = edit;
    }
    ws.send(Message::Text(message.to_string().into()))
        .await
        .unwrap();
    frame(ws, "settings", Some(request)).await
}

async fn change_workspace(ws: &mut Socket, revision: &Value, path: &Path, allow: bool) -> Value {
    let request = Uuid::new_v4().to_string();
    let message = json!({
        "type": "workspace", "request": request, "revision": revision, "path": path, "allow": allow
    });
    ws.send(Message::Text(message.to_string().into()))
        .await
        .unwrap();
    frame(ws, "workspace", Some(&request)).await
}

#[tokio::test]
async fn workspace_edits_update_other_devices_and_persist_without_restarting_sessions() {
    let fixture = Fixture::new();
    let profile = fixture.0.join("profile");
    let registry = profile.join("companion/workspaces.json");
    let sessions = fixture.0.join("sessions");
    let folder = fixture.0.join("new workspace");
    fs::create_dir_all(registry.parent().unwrap()).unwrap();
    for dir in [&profile, registry.parent().unwrap()] {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    fs::create_dir_all(sessions.join(".companion-owners")).unwrap();
    fs::create_dir(&folder).unwrap();
    fs::write(folder.join("notes.txt"), "keep this").unwrap();
    fs::write(&registry, "[]").unwrap();
    fs::set_permissions(&registry, fs::Permissions::from_mode(0o600)).unwrap();
    let start = || {
        fixture.start(false, &sessions, |cmd| {
            cmd.env(
                "OMP_COMPANION_MANAGED_OMP",
                std::env::current_exe().unwrap(),
            )
            .env("OMP_COMPANION_MANAGED_PROFILE", &profile)
            .env("OMP_COMPANION_MANAGED_PROJECTS_FILE", &registry);
        })
    };
    let phone = fixture.cli(&["pair", "Phone"]);
    let laptop = fixture.cli(&["pair", "Laptop"]);
    let hub = start();
    let mut a = hub.connect(CLIENT_PATH, phone.trim()).await.unwrap();
    let mut b = hub.connect(CLIENT_PATH, laptop.trim()).await.unwrap();
    let mut shared = hub.connect(CLIENT_PATH, SHARED).await.unwrap();
    let mut bridge = hub.connect(BRIDGE_PATH, BRIDGE).await.unwrap();
    let state = json!({"type":"state","state":{
        "revision":"live","installation":true,
        "session":{"id":"a","title":"Source","project":folder,"live":true,"busy":true},
        "messages":[],"commands":[]
    }});
    bridge
        .send(Message::Text(state.to_string().into()))
        .await
        .unwrap();
    assert_eq!(
        frame(&mut bridge, "installation", None).await["launch"],
        false
    );
    let empty = frame(&mut a, "management", None).await;
    assert_eq!(empty["projects"], json!([]));
    let rev = &empty["workspaceRevision"];
    assert!(rev.is_string());
    assert_eq!(
        frame(&mut b, "management", None).await["workspaceRevision"],
        *rev
    );
    assert!(frame(&mut shared, "management", None).await["workspaceRevision"].is_null());
    assert!(change_workspace(&mut shared, rev, &folder, true).await["error"].is_string());
    assert!(
        change_workspace(&mut a, rev, Path::new("~/new workspace"), true).await["error"].is_null()
    );
    assert_eq!(
        frame(&mut bridge, "installation", None).await["launch"],
        true
    );
    let added = frame(&mut b, "management", None).await;
    assert_eq!(added["projects"], json!([folder]));
    assert_ne!(added["workspaceRevision"], *rev);
    assert!(change_workspace(&mut b, rev, &folder, false).await["error"].is_string());
    let list = json!({"type":"explorer","project":folder,"request":"files","id":"","branch":"",
        "query":{"op":"list","dir":"","offset":0}});
    b.send(Message::Text(list.to_string().into()))
        .await
        .unwrap();
    assert_eq!(
        frame(&mut b, "explorer", Some("files")).await["reply"]["entries"][0]["path"],
        "notes.txt"
    );
    drop(hub);

    let restarted = start();
    let mut a = restarted.connect(CLIENT_PATH, phone.trim()).await.unwrap();
    let mut b = restarted.connect(CLIENT_PATH, laptop.trim()).await.unwrap();
    let mut bridge = restarted.connect(BRIDGE_PATH, BRIDGE).await.unwrap();
    bridge
        .send(Message::Text(state.to_string().into()))
        .await
        .unwrap();
    assert_eq!(
        frame(&mut bridge, "installation", None).await["launch"],
        true
    );
    let current = frame(&mut a, "management", None).await;
    assert_eq!(current["projects"], json!([folder]));
    assert_eq!(
        frame(&mut b, "management", None).await["projects"],
        current["projects"]
    );

    // Another folder's approval must not interrupt a transfer. Removing
    // this folder must invalidate it before another chunk can be read.
    let chunk = omp_core::protocol::DOWNLOAD_CHUNK;
    fs::File::create(folder.join("build.bin"))
        .unwrap()
        .set_len((2 * chunk + 1) as u64)
        .unwrap();
    let download = json!({"type":"explorer","project":folder,"request":"build","id":"","branch":"",
        "download":true,"query":{"op":"open","path":"build.bin"}});
    b.send(Message::Text(download.to_string().into()))
        .await
        .unwrap();
    assert_eq!(frame(&mut b, "download", Some("build")).await["offset"], 0);
    let other = fixture.0.join("other");
    fs::create_dir(&other).unwrap();
    let mut revision = current["workspaceRevision"].clone();
    for allow in [true, false] {
        assert!(change_workspace(&mut a, &revision, &other, allow).await["error"].is_null());
        revision = frame(&mut b, "management", None).await["workspaceRevision"].clone();
    }
    let next = |offset: usize| {
        Message::Text(
            json!({
                "type":"downloadnext","request":"build","offset":offset
            })
            .to_string()
            .into(),
        )
    };
    b.send(next(chunk)).await.unwrap();
    assert_eq!(
        frame(&mut b, "download", Some("build")).await["offset"],
        chunk
    );
    assert!(change_workspace(&mut a, &revision, &folder, false).await["error"].is_null());
    assert_eq!(
        frame(&mut bridge, "installation", None).await["launch"],
        false
    );
    let removed = frame(&mut b, "management", None).await;
    assert_eq!(removed["projects"], json!([]));
    assert!(removed["workspaceRevision"].is_string());
    b.send(next(2 * chunk)).await.unwrap();
    assert!(frame(&mut b, "downloaderror", Some("build")).await["error"].is_string());
    b.send(Message::Text(list.to_string().into()))
        .await
        .unwrap();
    assert_eq!(
        frame(&mut b, "explorer", Some("files")).await["reply"]["kind"],
        "error"
    );
    assert_eq!(
        fs::read_to_string(folder.join("notes.txt")).unwrap(),
        "keep this"
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&fs::read(registry).unwrap()).unwrap(),
        json!([])
    );
}

#[tokio::test]
async fn settings_require_pairing_and_an_unchanged_approved_workspace() {
    let fixture = Fixture::new();
    let device = fixture.cli(&["pair", "Phone"]);
    let hub = fixture.managed_hub(
        r#"
test "$*" = "--companion-lifecycle settings"
test -z "${OMP_HUB_TOKEN+x}${OMP_BRIDGE_TOKEN+x}"
test "$PI_CODING_AGENT_DIR" = "$OMP_COMPANION_MANAGED_PROFILE"
test "$PWD" = "$OMP_COMPANION_MANAGED_CWD"
case "$OMP_COMPANION_MANAGED_CONTEXT" in
    *:*:*:*) ;;
    *) exit 1 ;;
esac
: > "$PI_CODING_AGENT_DIR/started"
printf 'OMP-SETTINGS/1\n'
IFS= read -r line
case "$PWD:$line" in
    "$PI_CODING_AGENT_DIR"':{"workspace":false}') scope=global ;;
    */workspace':{"workspace":true}') scope=workspace ;;
    *) exit 1 ;;
esac
printf '{"revision":"%s","entries":[]}\n' "$scope"
"#,
    );
    let mut shared = hub.connect(CLIENT_PATH, SHARED).await.unwrap();
    assert_eq!(frame(&mut shared, "management", None).await["settings"], 0);
    let rejected = settings(&mut shared, "shared", None, None).await;
    assert_eq!(rejected["error"], "unsupported");
    assert!(!fixture.0.join("profile/started").exists());

    let mut paired = hub.connect(CLIENT_PATH, device.trim()).await.unwrap();
    let management = frame(&mut paired, "management", None).await;
    assert_eq!(management["settings"], 1);
    let workspace = PathBuf::from(management["projects"][0].as_str().unwrap());
    assert!(management["workspaceRevision"].is_null());
    assert!(
        change_workspace(&mut paired, &json!(""), &workspace, false).await["error"].is_string()
    );
    assert_eq!(
        settings(&mut paired, "global", None, None).await["snapshot"]["revision"],
        "global"
    );
    assert_eq!(
        settings(&mut paired, "workspace", Some(&workspace), None).await["snapshot"]["revision"],
        "workspace"
    );
    let unapproved = fixture.0.join("profile");
    assert_eq!(
        settings(&mut paired, "unapproved", Some(&unapproved), None).await["error"],
        "unavailable"
    );
    fs::remove_file(fixture.0.join("profile/started")).unwrap();
    fs::rename(&workspace, fixture.0.join("retired")).unwrap();
    fs::create_dir(&workspace).unwrap();
    assert_eq!(
        settings(&mut paired, "replaced", Some(&workspace), None).await["error"],
        "unavailable"
    );
    assert!(!fixture.0.join("profile/started").exists());
    assert_eq!(fs::read_dir(fixture.0.join("sessions")).unwrap().count(), 1);
}

#[tokio::test]
async fn settings_reject_an_unsupported_cli_without_sending_edits() {
    let fixture = Fixture::new();
    let device = fixture.cli(&["pair", "Phone"]);
    let hub = fixture.managed_hub(
        r#"
cd "$PI_CODING_AGENT_DIR"
if [ -f wait-for-input ]; then
    IFS= read -r payload
    printf '%s\n' "$payload" > received
fi
printf 'OMP-SETTINGS/0\n'
"#,
    );
    let mut ws = hub.connect(CLIENT_PATH, device.trim()).await.unwrap();
    for (request, silent) in [("wrong-version", false), ("no-handshake", true)] {
        if silent {
            fs::write(fixture.0.join("profile/wait-for-input"), "").unwrap();
        }
        let result = settings(
            &mut ws,
            request,
            None,
            Some(json!({"revision": "rev", "id": "theme", "value": "dark"})),
        )
        .await;
        assert_eq!(result["error"], "unsupported");
        assert!(result["snapshot"].is_null());
        assert!(!fixture.0.join("profile/received").exists());
    }
}

#[tokio::test]
async fn settings_bound_the_cli_input_and_output() {
    let fixture = Fixture::new();
    let device = fixture.cli(&["pair", "Phone"]);
    let hub = fixture.managed_hub(
        r#"
: > "$PI_CODING_AGENT_DIR/started"
printf 'OMP-SETTINGS/1\n'
IFS= read -r line
printf '{"revision":"'
dd if=/dev/zero bs=1048576 count=3 2>/dev/null | tr '\000' a
printf '","entries":[]}\n'
"#,
    );
    let mut ws = hub.connect(CLIENT_PATH, device.trim()).await.unwrap();
    // Newlines double in JSON encoding; cap the bytes actually sent to the CLI.
    let edit = json!({"revision": "rev", "id": "theme", "value": "\n".repeat(9 * 1024)});
    assert_eq!(
        settings(&mut ws, "large-input", None, Some(edit)).await["error"],
        "invalid"
    );
    let started = fixture.0.join("profile/started");
    assert!(!started.exists());
    let result = settings(&mut ws, "large-output", None, None).await;
    assert_eq!(result["error"], "failed");
    assert!(result["snapshot"].is_null());
    assert!(started.exists());
}

async fn list(ws: &mut Socket) {
    ws.send(Message::Text(r#"{"type":"list"}"#.into()))
        .await
        .unwrap();
    timeout(Duration::from_secs(2), async {
        while let Some(Ok(frame)) = ws.next().await {
            if let Message::Text(text) = frame
                && serde_json::from_str::<serde_json::Value>(&text).unwrap()["type"] == "list"
            {
                return;
            }
        }
        panic!("client never received its list");
    })
    .await
    .unwrap();
}

async fn inbox(ws: &mut Socket) {
    timeout(Duration::from_secs(2), async {
        while let Some(Ok(frame)) = ws.next().await {
            if let Message::Text(text) = frame {
                serde_json::from_str::<Inbox>(&text).unwrap();
                return;
            }
        }
        panic!("alert socket never delivered its inbox");
    })
    .await
    .unwrap();
}

async fn disconnected(ws: &mut Socket) {
    timeout(Duration::from_secs(2), async {
        while let Some(Ok(frame)) = ws.next().await {
            if matches!(frame, Message::Close(_)) {
                return;
            }
        }
    })
    .await
    .expect("revocation left an open device socket");
}

async fn alive(ws: &mut Socket) {
    let marker: &'static [u8] = b"after device revocation";
    ws.send(Message::Ping(marker.into())).await.unwrap();
    timeout(Duration::from_secs(2), async {
        while let Some(Ok(frame)) = ws.next().await {
            if matches!(&frame, Message::Pong(bytes) if bytes.as_ref() == marker) {
                return;
            }
        }
        panic!("revoking another device disconnected this socket");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn revoking_one_device_disconnects_both_streams_and_survives_restart() {
    let fixture = Fixture::new();
    let a = fixture.cli(&["pair", "Phone"]);
    let hub = fixture.hub(true);
    let b = fixture.cli(&["pair", "Laptop"]);
    let (a, b) = (a.trim(), b.trim());
    assert!(valid_token(a) && valid_token(b) && a != b);
    let devices = fixture.cli(&["devices"]);
    let id = devices
        .lines()
        .find_map(|line| line.strip_suffix("\tPhone"))
        .unwrap();
    assert!(devices.lines().any(|line| line.ends_with("\tLaptop")));
    assert!(!devices.contains(a) && !devices.contains(b));
    let registry = fixture.0.join("devices/devices.json");
    let contents = fs::read_to_string(&registry).unwrap();
    assert!(!contents.contains(a) && !contents.contains(b));
    assert_eq!(
        fs::metadata(registry).unwrap().permissions().mode() & 0o077,
        0
    );

    hub.denied(CLIENT_PATH, SHARED).await;
    hub.denied(ALERTS_PATH, SHARED).await;
    hub.denied(BRIDGE_PATH, a).await;
    let mut bridge = hub.connect(BRIDGE_PATH, BRIDGE).await.unwrap();
    let mut client = hub.connect(CLIENT_PATH, a).await.unwrap();
    let mut alerts = hub.connect(ALERTS_PATH, a).await.unwrap();
    let mut survivor = hub.connect(CLIENT_PATH, b).await.unwrap();
    list(&mut client).await;
    inbox(&mut alerts).await;
    list(&mut survivor).await;

    fixture.cli(&["revoke", id]);
    tokio::join!(disconnected(&mut client), disconnected(&mut alerts));
    hub.denied(CLIENT_PATH, a).await;
    hub.denied(ALERTS_PATH, a).await;
    tokio::join!(alive(&mut survivor), alive(&mut bridge));
    drop(hub);

    let restarted = fixture.hub(false);
    restarted.denied(CLIENT_PATH, a).await;
    restarted.denied(ALERTS_PATH, a).await;
    list(&mut restarted.connect(CLIENT_PATH, b).await.unwrap()).await;
    list(&mut restarted.connect(CLIENT_PATH, SHARED).await.unwrap()).await;
    inbox(&mut restarted.connect(ALERTS_PATH, SHARED).await.unwrap()).await;
}
