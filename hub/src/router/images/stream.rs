use super::*;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use omp_core::protocol::DOWNLOAD_CHUNK;

#[derive(Default)]
pub(in crate::router) struct Stream {
    pub(in crate::router) saved: HashMap<String, Arc<sessions::Snapshot>>,
    active: Option<(String, sessions::Raster)>,
    pending: Option<Rc<Fetch>>,
    bridge: Option<oneshot::Sender<Utf8Bytes>>,
}

struct Fetch {
    ticket: String,
    offset: u64,
    scope: Option<FileScope>,
}

impl Fetch {
    fn failed(&self) -> Utf8Bytes {
        encode(&Server::ImageChunk {
            ticket: self.ticket.clone(),
            offset: self.offset,
            size: 0,
            mime: String::new(),
            data: String::new(),
        })
    }
}

enum Source {
    Project(PathBuf, String, Option<sessions::Raster>),
    Saved(Arc<sessions::Snapshot>),
    Live(oneshot::Receiver<Utf8Bytes>),
}

impl Hub {
    fn attachment_scope(&self, client: PeerId, ticket: &str) -> Option<FileScope> {
        let peer = self.peers.get(&client)?;
        let scope = self.file_scope(peer.selected.as_deref()?)?;
        let owner = self.peers.get(&scope.owner)?;
        let state = owner.state.as_ref()?;
        let pages = &peer.image_pages;
        ((owner.file_snapshot_visible
            && (state.images.get(ticket).is_some_and(|v| v.as_ref() == ticket)
                || state.messages.iter().any(|row| row.role == "image" && row.text == ticket)))
            || (pages.scope == Some(scope)
                && pages.pages.iter().any(|p| p.source(ticket).is_some())))
        .then_some(scope)
    }

    pub(in crate::router) fn attachment_chunk(&mut self, owner: PeerId, frame: Server) {
        let Server::ImageChunk {
            ticket,
            offset,
            data,
            ..
        } = &frame
        else {
            return;
        };
        if data.len() > DOWNLOAD_CHUNK.div_ceil(3) * 4
            || sessions::attachment_hash(ticket).is_none()
        {
            return;
        }
        let mut encoded = None;
        for peer in self.peers.values_mut() {
            let stream = &mut peer.image_stream;
            if stream.pending.as_ref().is_some_and(|f| {
                f.ticket == *ticket
                    && f.offset == *offset
                    && f.scope.is_some_and(|s| s.owner == owner)
            }) && let Some(tx) = stream.bridge.take()
            {
                let _ = tx.send(encoded.get_or_insert_with(|| encode(&frame)).clone());
            }
        }
    }

    pub(in crate::router) fn image_chunk(&mut self, client: PeerId, ticket: String, offset: u64) {
        if ticket.len() > 96 {
            return;
        }
        let peer = &self.peers[&client];
        let scope = peer.selected.as_deref().and_then(|id| self.file_scope(id));
        let fetch = Rc::new(Fetch {
            ticket,
            offset,
            scope,
        });
        let deny = |hub: &mut Self| hub.peers.get_mut(&client).unwrap().send(fetch.failed());
        if !offset.is_multiple_of(DOWNLOAD_CHUNK as u64)
            || peer
                .image_stream
                .pending
                .as_ref()
                .is_some_and(|f| f.scope == scope)
        {
            return deny(self);
        }
        let ticket = &fetch.ticket;
        let source = if let Some(saved) = peer
            .image_stream
            .saved
            .get(ticket)
            .filter(|_| scope.is_none())
        {
            Source::Saved(saved.clone())
        } else if ticket.starts_with(sessions::IMAGE_STREAM) {
            let Some((root, path)) = self.offered_image(client, ticket) else {
                return deny(self);
            };
            let (root, path) = (root.to_owned(), path.into_owned());
            let active = self
                .peers
                .get_mut(&client)
                .unwrap()
                .image_stream
                .active
                .take();
            let held = if offset == 0 {
                None
            } else {
                let Some((_, file)) =
                    active.filter(|(id, file)| id == ticket && file.offset == offset)
                else {
                    return deny(self);
                };
                Some(file)
            };
            Source::Project(root, path, held)
        } else if sessions::attachment_hash(ticket).is_some()
            && let Some(auth) = self.attachment_scope(client, ticket)
        {
            let owner = self.peers.get_mut(&auth.owner).unwrap();
            if let Some(file) = owner.read_images.album.as_ref().and_then(|a| a.originals.get(ticket)) {
                Source::Saved(file.clone())
            } else {
                let state = owner.state.as_ref().unwrap();
                let msg = serde_json::json!({"type":"imagechunk", "id":state.session.id,"branch":state.branch,"ticket":ticket,"offset":offset});
                owner.send(msg.to_string().into());
                let (tx, rx) = oneshot::channel();
                self.peers.get_mut(&client).unwrap().image_stream.bridge = Some(tx);
                Source::Live(rx)
            }
        } else {
            return deny(self);
        };
        self.peers.get_mut(&client).unwrap().image_stream.pending = Some(fetch.clone());
        let weak = self.weak.clone();
        let slots = self.image_slots.clone();
        tokio::task::spawn_local(async move {
            let project = matches!(source, Source::Project(..));
            let result = if let Source::Live(rx) = source {
                tokio::time::timeout(Duration::from_secs(30), rx)
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .map(|frame| (frame, None))
            } else {
                let Ok(_permit) = slots.acquire().await else {
                    return;
                };
                let ticket = fetch.ticket.clone();
                tokio::task::spawn_blocking(move || {
                    let (mime, size, data, next) = match source {
                        Source::Project(root, path, held) => {
                            let mut file = held.or_else(|| sessions::Raster::open(&root, &path))?;
                            let mut bytes =
                                vec![0; DOWNLOAD_CHUNK.min(file.size - offset as usize)];
                            let n = file.read(&mut bytes)?;
                            let next = file.offset < file.size as u64;
                            (
                                file.mime,
                                file.size,
                                STANDARD.encode(&bytes[..n]),
                                next.then_some(file),
                            )
                        }
                        Source::Saved(file) => (file.mime, file.size, file.chunk(offset)?, None),
                        Source::Live(_) => unreachable!(),
                    };
                    Some((
                        encode(&Server::ImageChunk {
                            ticket,
                            offset,
                            size: size as u64,
                            mime: mime.into(),
                            data,
                        }),
                        next,
                    ))
                })
                .await
                .ok()
                .flatten()
            };
            let Some(hub) = weak.upgrade() else { return };
            let mut hub = hub.borrow_mut();
            let Some(peer) = hub.peers.get(&client) else {
                return;
            };
            if !peer
                .image_stream
                .pending
                .as_ref()
                .is_some_and(|p| Rc::ptr_eq(p, &fetch))
            {
                return;
            }
            let current = peer.selected.as_deref().and_then(|id| hub.file_scope(id)) == scope
                && if project {
                    hub.offered_image(client, &fetch.ticket).is_some()
                } else if scope.is_some() {
                    hub.attachment_scope(client, &fetch.ticket) == scope
                } else {
                    peer.image_stream.saved.contains_key(&fetch.ticket)
                };
            let peer = hub.peers.get_mut(&client).unwrap();
            peer.image_stream.pending = None;
            peer.image_stream.bridge = None;
            if let Some((frame, file)) = result.filter(|_| current) {
                peer.image_stream.active = file.map(|file| (fetch.ticket.clone(), file));
                peer.send(frame);
            } else {
                peer.send(fetch.failed());
            }
        });
    }
}
