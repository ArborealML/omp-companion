use super::*;
use crate::workspace_save::{self, Error};
use omp_core::editor::{Operation, Result};

const UNAVAILABLE: &str = "This file is not available for editing in the approved workspace.";
const UNCERTAIN: &str = "Save status unknown. Compare with the current file before saving again.";

fn error(message: &str) -> Result {
    Result::Error {
        message: message.into(),
    }
}

fn failure(err: Error) -> Result {
    match err {
        Error::Unavailable | Error::AuthorizationLost => error(UNAVAILABLE),
        Error::Conflict => Result::Conflict,
        Error::PublicationUncertain => error(UNCERTAIN),
        Error::UnsupportedText => error(
            "Edit a UTF-8 text file up to 1 MiB. Binary files and control characters are not supported.",
        ),
        Error::WriteFailed => error(
            "Could not save this file. Check its permissions and available disk space, then compare before trying again.",
        ),
    }
}

impl Hub {
    pub(super) fn edit_document(
        &mut self,
        peer: PeerId,
        request: String,
        project: String,
        path: String,
        operation: Operation,
    ) {
        let client = self.peers.get_mut(&peer).unwrap();
        let reject = |client: &mut Peer, message: &str| {
            client.send(encode(&Server::Editor {
                request: request.chars().take(100).collect(),
                reply: error(message),
            }))
        };
        let Some(manager) = self.manager.clone().filter(|m| {
            client.paired_authorized()
                && !project.is_empty()
                && m.approved_project(&project).is_some()
        }) else {
            reject(client, UNAVAILABLE);
            return;
        };
        let Some((id, label)) = client.device.as_ref() else {
            reject(client, UNAVAILABLE);
            return;
        };
        if request.is_empty()
            || request.len() > 100
            || !omp_core::explorer::tree::allowed(&path)
            || matches!(&operation, Operation::Save { baseline, source } if baseline.len() != 64 || source.len() > omp_core::editor::MAX_SOURCE_BYTES)
        {
            reject(client, "Choose an editable workspace file up to 1 MiB.");
            return;
        }
        let Some(slot) = (!client.editing
            && client
                .tx
                .as_ref()
                .is_some_and(|tx| tx.max_capacity() - tx.capacity() < 3))
        .then(|| self.explorer_slots.clone().try_acquire_owned().ok())
        .flatten() else {
            reject(
                client,
                "The workspace is busy. Try again after the current operation finishes.",
            );
            return;
        };
        let actor = format!("{label} · {}", id.chars().take(8).collect::<String>());
        client.editing = true;
        // Keep only a weak reference while staging and checking the file.
        let permission = Arc::downgrade(client.revoked.as_ref().unwrap());
        let socket = client.tx.as_ref().unwrap().downgrade();
        let weak = self.weak.clone();
        tokio::task::spawn_local(async move {
            // A save never retries, even on lost acknowledgement. Reopening the
            // file reports its actual bytes and only a known revision's actor.
            let result = tokio::task::spawn_blocking(move || {
                let _slot = slot;
                let approved = || manager.workspace(&project).is_some();
                let authorize = || {
                    if !socket.upgrade().is_some_and(|tx| !tx.is_closed()) {
                        return None;
                    }
                    // Revocation signals immediately, then waits asynchronously
                    // for receivers to leave. Holding this Arc does not lock
                    // the watch value or block other work on the hub.
                    let permit = permission.upgrade()?;
                    matches!(permit.has_changed(), Ok(false)).then_some(permit)
                };
                let Some(root) = manager.workspace(&project) else {
                    return error(UNAVAILABLE);
                };
                match operation {
                    Operation::Read => match workspace_save::read(&root, &path) {
                        Ok(doc) if approved() && authorize().is_some() => Result::Document {
                            source: doc.source,
                            revision: doc.revision,
                            actor: None,
                        },
                        Ok(_) => error(UNAVAILABLE),
                        Err(e) => failure(e),
                    },
                    Operation::Save { baseline, source } => {
                        match workspace_save::save(
                            &root, &path, &baseline, &source, |_| approved(), authorize,
                        ) {
                            Ok(revision) => Result::Saved { revision, actor },
                            Err(e) => failure(e),
                        }
                    }
                }
            })
            .await;
            let Some(hub) = weak.upgrade() else { return };
            let mut hub = hub.borrow_mut();
            let mut reply = result.unwrap_or_else(|_| error(UNCERTAIN));
            match &mut reply {
                Result::Saved { revision, actor } => {
                    if hub.saved_by.len() >= 512 {
                        hub.saved_by.pop_front();
                    }
                    hub.saved_by.push_back((revision.clone(), actor.clone()));
                }
                Result::Document {
                    revision, actor, ..
                } => {
                    *actor = hub
                        .saved_by
                        .iter()
                        .rev()
                        .find(|(r, _)| r == revision)
                        .map(|(_, label)| label.clone());
                }
                _ => {}
            }
            if let Some(client) = hub.peers.get_mut(&peer) {
                client.editing = false;
                if client.paired_authorized() {
                    client.send(encode(&Server::Editor { request, reply }));
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use std::{
        fs::{self, File, FileTimes},
        os::unix::fs::MetadataExt as _,
        pin::pin,
        sync::mpsc as blocking_channel,
    };

    use tempfile::{TempDir, tempdir};
    use tokio::{
        sync::{mpsc, oneshot},
        task::LocalSet,
        time::{sleep, timeout},
    };

    use super::*;
    use crate::devices::{pair_for_test, registry_for_test, revoke_for_test};

    const LIMIT: Duration = Duration::from_secs(2);
    const PATH: &str = "source.txt";

    struct Fixture {
        dir: TempDir,
        hub: Rc<RefCell<Hub>>,
        project: String,
    }

    impl Fixture {
        fn new() -> Self {
            let dir = tempdir().unwrap();
            let sessions = dir.path().join("sessions");
            let project = dir.path().join("project");
            fs::create_dir_all(sessions.join(".companion-owners")).unwrap();
            fs::create_dir(&project).unwrap();
            fs::write(project.join(PATH), "base").unwrap();
            let manager = Manager::for_test(
                &sessions,
                std::env::current_exe().unwrap(),
                dir.path().to_owned(),
                project.clone(),
            )
            .unwrap();
            let hub = Hub::new(sessions, None);
            hub.borrow_mut().manager = Some(Arc::new(manager));
            Self {
                dir,
                hub,
                project: project.to_str().unwrap().to_owned(),
            }
        }

        fn edit(&self, peer: PeerId, operation: Operation) {
            self.hub.borrow_mut().edit_document(
                peer,
                "editor-test".into(),
                self.project.clone(),
                PATH.into(),
                operation,
            );
        }

        fn file(&self) -> PathBuf {
            Path::new(&self.project).join(PATH)
        }
    }

    async fn response(rx: &mut mpsc::Receiver<Utf8Bytes>) -> Result {
        timeout(LIMIT, async {
            loop {
                let frame = rx.recv().await.unwrap();
                if let Server::Editor { reply, .. } = serde_json::from_str(&frame).unwrap() {
                    break reply;
                }
            }
        })
        .await
        .expect("editor operation did not reply")
    }

    #[tokio::test]
    async fn pairing_revocation_waits_for_a_save_at_publication() {
        LocalSet::new()
            .run_until(async {
                let fixture = Fixture::new();
                let registry = registry_for_test(fixture.dir.path().join("devices"));
                let (id, token) = pair_for_test(&registry, "phone");
                let (revoked, device, label) =
                    registry.borrow().authenticate(token.as_bytes()).unwrap();
                let (tx, mut rx) = mpsc::channel(16);
                let peer = fixture.hub.borrow_mut().join_socket(
                    Role::Client,
                    tx,
                    Some(revoked),
                    Some((device, label)),
                );
                fixture.edit(peer, Operation::Read);
                let Result::Document { revision, .. } = response(&mut rx).await else {
                    panic!("expected editable document");
                };

                let root = fixture
                    .hub
                    .borrow()
                    .manager
                    .as_ref()
                    .unwrap()
                    .workspace(&fixture.project)
                    .unwrap();
                let (entered, at_rename) = oneshot::channel();
                let (resume, paused) = blocking_channel::channel();
                workspace_save::before_publish_for_test(&root, move || {
                    entered.send(()).unwrap();
                    paused.recv().unwrap();
                });
                fixture.edit(
                    peer,
                    Operation::Save {
                        baseline: revision,
                        source: "paired edit".into(),
                    },
                );
                timeout(LIMIT, at_rename).await.unwrap().unwrap();

                let mut revoke = pin!(revoke_for_test(&registry, id));
                assert!(futures_util::poll!(&mut revoke).is_pending(), "paired socket is still live");
                fixture.hub.borrow_mut().leave(peer);
                let waiting_for_rename = futures_util::poll!(&mut revoke).is_pending();
                let before = fs::read_to_string(fixture.file()).unwrap();
                resume.send(()).unwrap();
                if waiting_for_rename {
                    timeout(LIMIT, revoke).await.expect("revocation waited past rename");
                }
                timeout(LIMIT, async {
                    while fixture.hub.borrow().explorer_slots.available_permits() != MAX_FILE_JOBS {
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .expect("save worker did not finish");

                assert_eq!(before, "base");
                assert_eq!(fs::read_to_string(fixture.file()).unwrap(), "paired edit");
                assert!(waiting_for_rename, "revocation completed before the file was replaced");
            })
            .await;
    }

    #[tokio::test]
    async fn workspace_save_external_restoration_has_no_paired_actor() {
        LocalSet::new()
            .run_until(async {
                let fixture = Fixture::new();
                let (_revoke, revoked) = watch::channel(());
                let (tx, mut rx) = mpsc::channel(16);
                let peer = fixture.hub.borrow_mut().join_socket(
                    Role::Client,
                    tx,
                    Some(revoked),
                    Some(("paired-device".into(), "phone".into())),
                );
                fixture.edit(peer, Operation::Read);
                let Result::Document { revision, .. } = response(&mut rx).await else {
                    panic!("expected editable document");
                };
                let text = "paired edit";
                fixture.edit(
                    peer,
                    Operation::Save {
                        baseline: revision,
                        source: text.into(),
                    },
                );
                let Result::Saved { actor, revision } = response(&mut rx).await else {
                    panic!("expected confirmed save");
                };
                fixture.edit(peer, Operation::Read);
                assert!(matches!(response(&mut rx).await,
                    Result::Document { actor: Some(known), revision: fresh, .. }
                        if known == actor && fresh == revision));

                let file = fixture.file();
                let published = fs::metadata(&file).unwrap();
                let mtime = published.modified().unwrap();
                timeout(LIMIT, async {
                    loop {
                        fs::write(&file, "external").unwrap();
                        fs::write(&file, text).unwrap();
                        let handle = File::options().write(true).open(&file).unwrap();
                        handle.set_times(FileTimes::new().set_modified(mtime)).unwrap();
                        let restored = handle.metadata().unwrap();
                        assert_eq!(restored.ino(), published.ino());
                        assert_eq!(restored.modified().unwrap(), mtime);
                        if (restored.ctime(), restored.ctime_nsec())
                            != (published.ctime(), published.ctime_nsec())
                        {
                            break;
                        }
                        sleep(Duration::from_millis(10)).await;
                    }
                }).await.expect("filesystem did not report a change time");

                fixture.edit(peer, Operation::Read);
                assert!(matches!(response(&mut rx).await,
                    Result::Document { actor: None, source, revision: fresh }
                        if source == text && fresh != revision));
            })
            .await;
    }
}
