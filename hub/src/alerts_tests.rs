use super::*;

#[tokio::test]
async fn task_alerts_do_not_reach_shared_credentials_or_old_paired_clients() {
    use futures_util::{SinkExt, StreamExt};
    use omp_core::protocol::{ALERTS_PATH, TASK_ALERTS_HEADER};
    use tokio::{net::TcpListener, task::LocalSet, time::timeout};
    use tokio_tungstenite::{
        connect_async,
        tungstenite::{Message, client::IntoClientRequest},
    };

    LocalSet::new().run_until(async {
        let root = tempfile::tempdir().unwrap();
        let devices = crate::devices::registry_for_test(root.path().join("devices"));
        let identity = Rc::new(crate::verified::Identity::load(&root.path().join("devices"), false).unwrap());
        let (device_id, paired_token) = crate::devices::pair_for_test(&devices, "Test phone");
        let shared = "fixture-shared";
        let auth = Rc::new(crate::Credentials {
            shared: Some(shared.into()),
            bridge: "fixture-bridge".into(),
        });
        let hub = Hub::new(root.path().to_owned(), None);
        hub.borrow_mut().alerts = Some(Feed::new(Some(root.path().join("alerts"))));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::task::spawn_local({
            let hub = hub.clone();
            let devices = devices.clone();
            async move {
                while let Ok((socket, _)) = listener.accept().await {
                    tokio::task::spawn_local(crate::serve(
                        socket,
                        hub.clone(),
                        auth.clone(),
                        devices.clone(),
                        identity.clone(),
                        #[cfg(target_os = "linux")]
                        None,
                    ));
                }
            }
        });
        let connect = |token: &str, opt_in| {
            let mut request = format!("ws://{address}{ALERTS_PATH}")
                .into_client_request()
                .unwrap();
            request.headers_mut().insert(
                "authorization",
                format!("Bearer {token}").parse().unwrap(),
            );
            if opt_in {
                request.headers_mut().insert(TASK_ALERTS_HEADER, "1".parse().unwrap());
                request.headers_mut().insert("x-omp-alerts", "quiet".parse().unwrap());
            }
            async move {
                let (mut socket, _) = connect_async(request).await.unwrap();
                // Ensure the server subscribed before publishing the synthetic snapshot.
                const READY: &[u8] = b"ready";
                socket
                    .send(Message::Ping(READY.into()))
                    .await
                    .unwrap();
                while let Some(Ok(frame)) = socket.next().await {
                    if matches!(&frame, Message::Pong(value) if value.as_ref() == READY) {
                        return socket;
                    }
                }
                panic!("test alert socket closed")
            }
        };
        let (mut shared, mut old, mut paired) = timeout(Duration::from_secs(2), async {
            tokio::join!(
                connect(shared, true),
                connect(&paired_token, false),
                connect(&paired_token, true)
            )
        })
        .await
        .unwrap();

        let task = TaskAlert {
            id: Uuid::new_v4().to_string(),
            project: "/fixture/private".into(),
            session: "source-session".into(),
            at: 100,
        };
        let alert = Alert {
            id: Uuid::new_v4().to_string(),
            session: "ordinary-session".into(),
            kind: AlertKind::Wait,
            at: 1,
        };
        hub.borrow_mut().alerts.as_mut().unwrap().publish(
            Inbox {
                alerts: vec![alert.clone()],
                ..Inbox::default()
            },
            vec![task.clone()],
        );
        for (socket, task_alerts_visible) in [
            (&mut shared, false),
            (&mut old, false),
            (&mut paired, true),
        ] {
            let inbox = timeout(Duration::from_secs(2), async {
                while let Some(Ok(frame)) = socket.next().await {
                    if let Message::Text(text) = frame {
                        return serde_json::from_str::<Inbox>(&text).unwrap();
                    }
                }
                panic!("no alert snapshot received")
            })
            .await
            .unwrap();
            assert_eq!(inbox.alerts, [alert.clone()]);
            if task_alerts_visible {
                assert_eq!(inbox.task_alerts, [task.clone()]);
            } else {
                assert!(inbox.task_alerts.is_empty());
            }
        }
        crate::devices::revoke_for_test(&devices, device_id).await;
        hub.borrow_mut().alerts.as_mut().unwrap().publish(
            Inbox::default(),
            vec![TaskAlert { at: 200, ..task }],
        );
        timeout(Duration::from_secs(2), async {
            while let Some(Ok(frame)) = paired.next().await {
                assert!(
                    !matches!(frame, Message::Text(_)),
                    "revoked device received an update"
                );
                if matches!(frame, Message::Close(_)) {
                    break;
                }
            }
        }).await.unwrap();
        server.abort();
    }).await;
}

fn record(root: &Path, kind: AlertKind, at: u64, suffix: &str) -> Alert {
    let alert = Alert {
        id: Uuid::new_v4().to_string(),
        session: "session".into(),
        kind,
        at,
    };
    fs::write(
        root.join(format!("{}.{suffix}", alert.id)),
        serde_json::to_vec(&alert).unwrap(),
    )
    .unwrap();
    alert
}

#[test]
fn shared_dismissal_survives_rescan_without_hiding_the_question() {
    let root = std::env::temp_dir().join(Uuid::new_v4().to_string());
    fs::create_dir(&root).unwrap();
    let wait = record(&root, AlertKind::Wait, 1, "json");
    let quiet = record(&root, AlertKind::Wait, 2, "quiet");
    let done = record(&root, AlertKind::Done, 3, "json");
    let closed = record(&root, AlertKind::Wait, 4, "json");
    let is_waiting = |a: &Alert| a.id != closed.id;

    let (cached, gap) = scan(&root, HashMap::new());
    let initial = snapshot(&cached, gap, is_waiting);
    assert_eq!(initial.alerts, [done.clone(), wait.clone()]);
    assert_eq!(initial.pending, [quiet.clone(), wait.clone()]);

    dismiss(&root, &wait.id).unwrap();
    dismiss(&root, &wait.id).unwrap();
    dismiss(&root, &done.id).unwrap();
    for cache in [cached, HashMap::new()] {
        let (items, gap) = scan(&root, cache);
        let inbox = snapshot(&items, gap, is_waiting);
        assert!(!inbox.gap && inbox.alerts.is_empty());
        assert_eq!(inbox.pending, [quiet.clone(), wait.clone()]);
        assert!(snapshot(&items, gap, |_| false).pending.is_empty());
    }
    fs::remove_file(root.join(format!("{}.dismissed", wait.id))).unwrap();
    let (items, gap) = scan(&root, HashMap::new());
    assert_eq!(snapshot(&items, gap, is_waiting).pending, [quiet]);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn corrupt_history_reports_a_gap_but_recovers_other_outcomes() {
    let root = std::env::temp_dir().join(Uuid::new_v4().to_string());
    fs::create_dir(&root).unwrap();
    let recovered = record(&root, AlertKind::Error, 1, "json");
    fs::write(root.join(format!("{}.json", Uuid::new_v4())), "broken").unwrap();
    let (items, gap) = scan(&root, HashMap::new());
    let inbox = snapshot(&items, gap, |_| false);
    assert!(inbox.gap);
    assert_eq!(inbox.alerts, [recovered]);
    fs::remove_dir_all(root).unwrap();
}
