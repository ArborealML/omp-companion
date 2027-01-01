use super::*;

fn request_attach(shell: &OpenShell, peer: PeerId, request: &str, cancel_offer: Option<bool>) {
    let mut frame = serde_json::json!({
        "type": "terminal",
        "request": request,
        "project": shell.project,
        "action": { "op": "attach", "id": shell.id }
    });
    if let Some(cancel_offer) = cancel_offer {
        frame["action"]["cancel_offer"] = serde_json::json!(cancel_offer);
    }
    assert!(shell.hub.borrow_mut().receive(peer, &frame.to_string()));
}

#[tokio::test]
async fn reconnecting_owner_window_leaves_transfer_code_claimable() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let mut shell = OpenShell::start().await;
            let (other_window, mut other_rx) = shell.connect(&shell.token);
            let (device, token) = pair_for_test(&shell.registry, "Recipient");
            set_terminal_for_test(&shell.registry, &device, true);
            let (recipient, mut recipient_rx) = shell.connect(&token);

            shell.request(
                "hide",
                Action::Detach {
                    id: shell.id.clone(),
                },
            );
            assert_eq!(event(&mut shell.rx, "hide"), Event::Done);
            shell.request("list-before-offer", Action::List);
            let Event::List { tabs } = event(&mut shell.rx, "list-before-offer") else {
                panic!("could not list terminals before the offer");
            };
            assert!(matches!(tabs.as_slice(), [tab] if tab.id == shell.id && !tab.controlled));

            // The first window schedules an attach based on the free tab, but the
            // second window offers it before that request reaches the hub.
            request_attach(&shell, other_window, "attach", Some(true));
            assert!(matches!(
                terminal_reply(&mut other_rx, "attach").await,
                Event::Attached { tab, .. } if tab.id == shell.id
            ));
            shell.request_from(
                other_window,
                "offer",
                Action::Offer {
                    id: shell.id.clone(),
                },
            );
            let code = offered(&mut other_rx, &shell.id);

            request_attach(&shell, shell.owner, "resume", Some(false));
            assert!(matches!(
                terminal_reply(&mut shell.rx, "resume").await,
                Event::Error { .. }
            ));

            // A request with no explicit permission to cancel also leaves the offer alone.
            request_attach(&shell, shell.owner, "legacy-attach", None);
            assert!(matches!(
                terminal_reply(&mut shell.rx, "legacy-attach").await,
                Event::Error { .. }
            ));

            shell.request_from(recipient, "claim", Action::Claim { code });
            assert!(matches!(
                terminal_reply(&mut recipient_rx, "claim").await,
                Event::Attached { tab, .. } if tab.id == shell.id
            ));
        })
        .await;
}
