//! Exercise the real TCP upgrade and message boundaries. Interactive OMP itself
//! runs in tests/interactive, not in these transport race tests.
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use std::{
    io::{BufRead, BufReader},
    process::{Child, Command, Stdio},
    time::Duration,
};
use tokio::{net::TcpStream, time::timeout};
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream, connect_async,
    tungstenite::{Error, Message, client::IntoClientRequest},
};
use uuid::Uuid;

type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;
const CLIENT: &str = "unitTestClient000000000000000000000";
const OWNER: &str = "unitTestOwner0000000000000000000000";

struct Hub {
    child: Child,
    addr: String,
    root: std::path::PathBuf,
}
impl Drop for Hub {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.root);
    }
}
impl Hub {
    fn start() -> Self {
        let root = std::env::temp_dir().join(Uuid::new_v4().to_string());
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("saved.jsonl"),concat!(
            "{\"type\":\"session\",\"id\":\"a\",\"title\":\"Saved name\",\"cwd\":\"/work\"}\n",
            "{\"type\":\"message\",\"message\":{\"role\":\"user\",\"content\":\"saved prompt\"}}\n"
        )).unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_omp-hub"))
            .arg(&root)
            .env("OMP_HUB_PORT", "0")
            .env("OMP_HUB_DEVICE_DIR", root.join("devices"))
            .env("OMP_HUB_TOKEN", CLIENT)
            .env("OMP_BRIDGE_TOKEN", OWNER)
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let ready = BufReader::new(child.stderr.take().unwrap())
            .lines()
            .next()
            .unwrap()
            .unwrap();
        let addr = ready.strip_prefix("Listening on ").unwrap().to_owned();
        Self { child, addr, root }
    }
    async fn connect(&self, endpoint: &str, token: &str, origin: bool) -> Result<Socket, Error> {
        let mut req = format!("ws://{}/v2/{endpoint}", self.addr).into_client_request()?;
        req.headers_mut()
            .insert("authorization", format!("Bearer {token}").parse().unwrap());
        if origin {
            req.headers_mut()
                .insert("origin", "https://example.org".parse().unwrap());
        }
        Ok(connect_async(req).await?.0)
    }
}
async fn send(ws: &mut Socket, data: Value) {
    ws.send(Message::Text(data.to_string().into()))
        .await
        .unwrap();
}
async fn read(ws: &mut Socket, kind: &str) -> Value {
    timeout(Duration::from_secs(4), async {
        while let Some(Ok(message)) = ws.next().await {
            if let Message::Text(text) = message {
                let v: Value = serde_json::from_str(&text).unwrap();
                if v["type"] == kind {
                    return v;
                }
                assert_eq!(v["type"], "list", "unexpected frame: {v}");
            }
        }
        panic!("socket closed waiting for {kind}")
    })
    .await
    .unwrap()
}
fn snapshot(id: &str) -> Value {
    json!({"type":"state","state":{"revision":"owner:1","session":{"id":id,"title":"Live name","project":"/work","live":true,"busy":false},"messages":[],"commands":["example"],"decision":{"id":"d1","title":"Choose","options":["A","B"]}}})
}

#[tokio::test]
async fn refuses_cross_role_tokens_and_web_origins_before_upgrade() {
    let hub = Hub::start();
    for (path, token, origin) in [
        ("bridge", CLIENT, false),
        ("client", OWNER, false),
        ("client", CLIENT, true),
        ("client?token=a", CLIENT, false),
    ] {
        assert!(
            matches!(hub.connect(path,token,origin).await, Err(Error::Http(r)) if r.status()==401)
        );
    }
}

#[tokio::test]
async fn saved_session_becomes_live_once_and_lost_owner_revokes_input() {
    let hub = Hub::start();
    let mut client = hub.connect("client", CLIENT, false).await.unwrap();
    assert_eq!(
        read(&mut client, "list").await["sessions"][0]["live"],
        false
    );
    send(&mut client, json!({"type":"open","id":"a"})).await;
    assert_eq!(
        read(&mut client, "state").await["state"]["messages"][0]["text"],
        "saved prompt"
    );
    let mut bridge = hub.connect("bridge", OWNER, false).await.unwrap();
    send(&mut bridge, snapshot("a")).await;
    let list = read(&mut client, "list").await;
    assert_eq!(list["sessions"].as_array().unwrap().len(), 1);
    assert_eq!(list["sessions"][0]["title"], "Live name");
    read(&mut client, "state").await;
    let mut duplicate = hub.connect("bridge", OWNER, false).await.unwrap();
    send(&mut duplicate, snapshot("a")).await;
    timeout(Duration::from_secs(4), async {
        while let Some(Ok(Message::Ping(_))) = duplicate.next().await {}
    })
    .await
    .unwrap();
    let answer = json!({"type":"answer","id":"a","request":"phone","decision":"d1","choice":0});
    send(&mut client, answer.clone()).await;
    let routed = read(&mut bridge, "answer").await;
    assert_eq!(routed["choice"], 0);
    assert_ne!(routed["request"], "phone");
    send(&mut client, answer.clone()).await;
    let other = read(&mut client, "result").await;
    assert!(other["error"].as_str().unwrap().contains("already"));
    drop(bridge);
    let result = read(&mut client, "result").await;
    assert_eq!(result["request"], "phone");
    assert!(result["error"].as_str().unwrap().contains("disconnected"));
    send(&mut client, answer).await;
    assert!(
        read(&mut client, "result").await["error"]
            .as_str()
            .unwrap()
            .contains("not live")
    );
}

#[tokio::test]
async fn switching_the_owner_discovers_the_just_saved_session() {
    let hub = Hub::start();
    let mut client = hub.connect("client", CLIENT, false).await.unwrap();
    read(&mut client, "list").await;
    let mut bridge = hub.connect("bridge", OWNER, false).await.unwrap();
    send(&mut bridge, snapshot("previous")).await;
    read(&mut client, "list").await;
    std::fs::write(
        hub.root.join("previous.jsonl"),
        "{\"type\":\"session\",\"id\":\"previous\",\"title\":\"Final title\"}\n",
    )
    .unwrap();
    send(&mut bridge, snapshot("next")).await;
    loop {
        let list = read(&mut client, "list").await;
        let rows = list["sessions"].as_array().unwrap();
        if rows
            .iter()
            .any(|row| row["id"] == "previous" && row["live"] == false)
        {
            assert!(
                rows.iter()
                    .any(|row| row["id"] == "next" && row["live"] == true)
            );
            break;
        }
    }
    send(&mut client, json!({"type":"open","id":"previous"})).await;
    assert_eq!(
        read(&mut client, "state").await["state"]["session"]["title"],
        "Final title"
    );
}

#[tokio::test]
async fn newly_attached_client_sees_current_stream_but_cannot_answer_another_session() {
    let hub = Hub::start();
    let mut bridge = hub.connect("bridge", OWNER, false).await.unwrap();
    let mut client = hub.connect("client", CLIENT, false).await.unwrap();
    read(&mut client, "list").await;
    send(&mut bridge, snapshot("b")).await;
    read(&mut client, "list").await;
    send(&mut client, json!({"type":"open","id":"b"})).await;
    read(&mut client, "state").await;
    send(
        &mut bridge,
        json!({"type":"stream","id":"b","stream":"in progress"}),
    )
    .await;
    read(&mut client, "stream").await;
    let mut laptop = hub.connect("client", CLIENT, false).await.unwrap();
    read(&mut laptop, "list").await;
    send(&mut laptop, json!({"type":"open","id":"a"})).await;
    read(&mut laptop, "state").await;
    send(
        &mut laptop,
        json!({"type":"answer","id":"b","request":"1","decision":"d1","choice":0}),
    )
    .await;
    assert!(read(&mut laptop, "result").await["error"].is_string());
    send(&mut laptop, json!({"type":"open","id":"b"})).await;
    assert_eq!(
        read(&mut laptop, "state").await["state"]["stream"],
        "in progress"
    );
    send(
        &mut laptop,
        json!({"type":"answer","id":"b","request":"2","decision":"old","choice":0}),
    )
    .await;
    assert!(read(&mut laptop, "result").await["error"].is_string());
}
