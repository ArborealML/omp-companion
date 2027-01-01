use super::{FileScope, Hub, Kind, PeerId, encode};
use omp_core::protocol::{
    Attachment, Client, Server, UPLOAD_CHUNK, Upload, UploadAttachment, UploadMode,
};
use serde::Serialize;
use std::{collections::HashMap, time::Duration};
use tokio::{task::AbortHandle, time::Instant};
use uuid::Uuid;

const CHANGED: &str = "The open chat changed. Review the draft before trying again.";
const INVALID: &str = "The attachment upload is incomplete or out of order.";
const RECALL_CHANGED: &str = "The queued attachments changed. Nothing was recalled.";
const IDLE: Duration = Duration::from_secs(60);
const EXPIRED: &str = "The attachment transfer timed out. Try again.";

#[derive(Default)]
pub(super) struct Transfers {
    uploads: HashMap<PeerId, Batch>,
    previews: HashMap<PeerId, Preview>,
}

impl Transfers {
    pub(super) fn blocks_idle(&self, owner: PeerId) -> bool {
        self.uploads.values().any(|p| p.context.scope.owner == owner)
    }
}

struct Context {
    key: String,
    request: String,
    session: String,
    revision: String,
    scope: FileScope,
    selection: u64,
    lease: Option<Lease>,
}

struct Lease {
    deadline: Instant,
    task: AbortHandle,
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub(super) struct Batch {
    context: Context,
    cursor: Cursor,
    images: bool,
    files: bool,
}

struct Preview {
    context: Context,
    targets: Vec<String>,
    sizes: Vec<u64>,
    index: usize,
    offset: u64,
    waiting: bool,
}

struct Cursor {
    index: usize,
    offset: u64,
    size: u64,
    ack: Option<u64>,
}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "lowercase")]
enum Owner<'a> {
    UploadStart {
        id: &'a str,
        revision: &'a str,
        branch: &'a str,
        request: &'a str,
        index: usize,
        attachment: &'a UploadAttachment,
    },
    UploadChunk {
        id: &'a str,
        request: &'a str,
        index: usize,
        offset: u64,
        data: &'a str,
    },
    UploadCancel {
        id: &'a str,
        request: &'a str,
    },
    QueuePreviewNext {
        id: &'a str,
        request: &'a str,
        index: usize,
        offset: u64,
    },
}

pub(super) fn key(client: PeerId) -> String {
    format!("{client}:{}", Uuid::new_v4())
}

fn recipient(key: &str) -> Option<PeerId> {
    key.split_once(':')?.0.parse().ok()
}

impl Context {
    fn current(&self, hub: &Hub, client: PeerId) -> bool {
        hub.peers.get(&client).is_some_and(|p| {
            p.tx.is_some()
                && !p.loading_chat
                && p.selected.as_ref() == Some(&self.session)
                && p.selection == self.selection
        }) && hub.file_scope(&self.session) == Some(self.scope)
            && hub.peers[&self.scope.owner].tx.is_some()
            && hub.peers[&self.scope.owner]
                .state
                .as_ref()
                .is_some_and(|s| s.revision == self.revision)
    }

    fn touch(&mut self) {
        if let Some(lease) = &mut self.lease {
            lease.deadline = Instant::now() + IDLE;
        }
    }

    fn cancel(&self, hub: &mut Hub) {
        hub.send_transfer(
            self.scope.owner,
            Owner::UploadCancel {
                id: &self.session,
                request: &self.key,
            },
        );
    }
}

impl Batch {
    pub(super) fn key(&self) -> &str {
        &self.context.key
    }
    pub(super) fn accepts(&self, controls: &omp_core::protocol::Controls) -> bool {
        controls.upload_chunks
            && (!self.images || controls.images)
            && (!self.files || controls.files)
    }
}

impl Preview {
    fn advance(&mut self, offset: u64) {
        self.offset = offset;
        while self.sizes.get(self.index) == Some(&self.offset) {
            self.index += 1;
            self.offset = 0;
        }
    }
}

fn chunk_end(offset: u64, size: u64, data: &str) -> Option<u64> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes = size.checked_sub(offset)?.min(UPLOAD_CHUNK as u64) as usize;
    let padding = (3 - bytes % 3) % 3;
    if bytes == 0 || data.len() != bytes.div_ceil(3) * 4 {
        return None;
    }
    let (encoded, suffix) = data.as_bytes().split_at(data.len() - padding);
    if !suffix.iter().all(|b| *b == b'=')
        || !encoded
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'+' | b'/'))
    {
        return None;
    }
    if padding != 0
        && ALPHABET.iter().position(|b| Some(b) == encoded.last())? & ((1 << (2 * padding)) - 1)
            != 0
    {
        return None;
    }
    Some(offset + bytes as u64)
}

fn valid_attachment(a: &UploadAttachment) -> bool {
    let size = a.size();
    size <= (1u64 << 53) - 1
        && match a {
            UploadAttachment::Image { mime, .. } => {
                size != 0
                    && matches!(
                        mime.as_str(),
                        "image/png" | "image/jpeg" | "image/gif" | "image/webp"
                    )
            }
            UploadAttachment::File { name, .. } => !name.trim().is_empty() && name.len() <= 1024,
        }
}

impl Hub {
    fn transfer_lease(&self, client: PeerId, key: &str, preview: bool) -> Lease {
        let key = key.to_owned();
        let weak = self.weak.clone();
        let deadline = Instant::now() + IDLE;
        let task = tokio::task::spawn_local(async move {
            let mut wake = deadline;
            loop {
                tokio::time::sleep_until(wake).await;
                let Some(hub) = weak.upgrade() else {
                    return;
                };
                let mut hub = hub.borrow_mut();
                let (context, index, offset) = if preview {
                    let Some(p) = hub.transfers.previews.get(&client) else {
                        return;
                    };
                    (&p.context, p.index, p.offset)
                } else {
                    let Some(p) = hub.transfers.uploads.get(&client) else {
                        return;
                    };
                    (&p.context, p.cursor.index, p.cursor.offset)
                };
                let Some(lease) = context.lease.as_ref().filter(|_| context.key == key) else {
                    return;
                };
                wake = lease.deadline;
                if wake > Instant::now() {
                    continue;
                }
                let request = context.request.clone();
                hub.cancel_transfer(client, &request);
                if preview {
                    hub.preview_error(client, request, index, offset, EXPIRED);
                } else {
                    hub.upload_error(client, request, index, offset, EXPIRED);
                }
                return;
            }
        })
        .abort_handle();
        Lease { deadline, task }
    }

    fn send_transfer(&mut self, peer: PeerId, message: Owner<'_>) {
        if let Some(peer) = self.peers.get_mut(&peer) {
            peer.send(serde_json::to_string(&message).unwrap().into());
        }
    }

    fn transfer_response(&mut self, peer: PeerId, response: Server) {
        if let Some(peer) = self.peers.get_mut(&peer) {
            peer.send(encode(&response));
        }
    }

    fn upload_error(
        &mut self,
        peer: PeerId,
        request: String,
        index: usize,
        offset: u64,
        error: &str,
    ) {
        self.transfer_response(
            peer,
            Server::UploadAck {
                request,
                index,
                offset,
                error: Some(error.into()),
            },
        );
    }

    fn preview_error(
        &mut self,
        peer: PeerId,
        request: String,
        index: usize,
        offset: u64,
        error: &str,
    ) {
        self.transfer_response(
            peer,
            Server::QueuePreviewChunk {
                request,
                index,
                offset,
                data: String::new(),
                error: Some(error.into()),
            },
        );
    }

    pub(super) fn upload_start(
        &mut self,
        client: PeerId,
        id: String,
        revision: String,
        request: String,
        index: usize,
        attachment: UploadAttachment,
    ) {
        let reject =
            |hub: &mut Self, message| hub.upload_error(client, request.clone(), index, 0, message);
        if request.is_empty()
            || request.len() > 100
            || self.peers[&client].loading_chat
            || self.peers[&client].selected.as_ref() != Some(&id)
        {
            return reject(self, "Open this session before sending attachments.");
        }
        let Some(scope) = self.file_scope(&id) else {
            return reject(self, "This session is not live.");
        };
        if let Some(error) = self.suspending(scope.owner, &id) {
            return reject(self, error);
        }
        let Some(state) = self.peers[&scope.owner].state.as_ref() else {
            return reject(self, CHANGED);
        };
        if state.revision != revision
            || state.branch.is_empty()
            || state.decision.is_some()
            || state.dialog.is_some()
        {
            return reject(self, CHANGED);
        }
        let image = matches!(&attachment, UploadAttachment::Image { .. });
        let Some(controls) = state.controls.as_ref().filter(|c| c.upload_chunks) else {
            return reject(self, "Update Arbalest CLI to send large attachments.");
        };
        if (image && !controls.images) || (!image && !controls.files) {
            return reject(self, "This session cannot receive these attachments.");
        }
        if !valid_attachment(&attachment) {
            return reject(
                self,
                "Use a valid PNG, JPEG, GIF, WebP, or a file with a valid name.",
            );
        }
        let branch = state.branch.clone();
        let previous = self.transfers.uploads.get(&client);
        let cursor = Cursor {
            index,
            offset: 0,
            size: attachment.size(),
            ack: Some(0),
        };
        if index == 0 {
            if previous.is_some_and(|p| p.context.request == request) {
                return reject(self, INVALID);
            }
            if let Some(old) = self.transfers.uploads.remove(&client) {
                old.context.cancel(self);
            }
            let key = key(client);
            let lease = Some(self.transfer_lease(client, &key, false));
            self.transfers.uploads.insert(
                client,
                Batch {
                    context: Context {
                        key,
                        request,
                        session: id,
                        revision,
                        scope,
                        selection: self.peers[&client].selection,
                        lease,
                    },
                    cursor,
                    images: image,
                    files: !image,
                },
            );
        } else {
            if !previous.is_some_and(|p| {
                p.context.request == request
                    && p.context.session == id
                    && p.context.revision == revision
                    && p.context.current(self, client)
                    && p.cursor.index.checked_add(1) == Some(index)
                    && p.cursor.ack.is_none()
                    && p.cursor.offset == p.cursor.size
                    && !(image && p.files)
            }) {
                return reject(self, INVALID);
            }
            let batch = self.transfers.uploads.get_mut(&client).unwrap();
            batch.cursor = cursor;
            batch.context.touch();
            batch.images |= image;
            batch.files |= !image;
        }
        let c = &self.transfers.uploads[&client].context;
        let (id, revision, request) = (c.session.clone(), c.revision.clone(), c.key.clone());
        self.send_transfer(
            scope.owner,
            Owner::UploadStart {
                id: &id,
                revision: &revision,
                branch: &branch,
                request: &request,
                index,
                attachment: &attachment,
            },
        );
        self.sync_idle_clock(scope.owner, true);
    }

    pub(super) fn upload_chunk(
        &mut self,
        client: PeerId,
        request: String,
        index: usize,
        offset: u64,
        data: String,
    ) {
        let next = self
            .transfers
            .uploads
            .get(&client)
            .filter(|p| {
                p.context.request == request
                    && p.context.current(self, client)
                    && p.cursor.index == index
                    && p.cursor.ack.is_none()
                    && p.cursor.offset == offset
            })
            .and_then(|p| chunk_end(offset, p.cursor.size, &data));
        let Some(next) = next else {
            self.cancel_transfer(client, &request);
            return self.upload_error(client, request, index, offset, INVALID);
        };
        let p = self.transfers.uploads.get_mut(&client).unwrap();
        p.cursor.ack = Some(next);
        p.context.touch();
        let (owner, id, key) = (
            p.context.scope.owner,
            p.context.session.clone(),
            p.context.key.clone(),
        );
        self.send_transfer(
            owner,
            Owner::UploadChunk {
                id: &id,
                request: &key,
                index,
                offset,
                data: &data,
            },
        );
    }

    pub(super) fn upload_ack(
        &mut self,
        owner: PeerId,
        key: &str,
        index: usize,
        offset: u64,
        error: Option<String>,
    ) {
        let Some(client) = recipient(key) else {
            return;
        };
        let Some(p) = self.transfers.uploads.get(&client).filter(|p| {
            p.context.scope.owner == owner
                && p.context.key == key
                && p.cursor.index == index
                && p.cursor.ack.is_some()
                && p.context.current(self, client)
        }) else {
            return;
        };
        let request = p.context.request.clone();
        if let Some(error) =
            error.or_else(|| (p.cursor.ack != Some(offset)).then(|| INVALID.into()))
        {
            self.cancel_transfer(client, &request);
            return self.upload_error(client, request, index, offset, &error);
        }
        let p = self.transfers.uploads.get_mut(&client).unwrap();
        p.cursor.offset = offset;
        p.cursor.ack = None;
        p.context.touch();
        self.transfer_response(
            client,
            Server::UploadAck {
                request,
                index,
                offset,
                error: None,
            },
        );
    }

    pub(super) fn upload_submit(
        &mut self,
        client: PeerId,
        id: String,
        revision: String,
        request: String,
        text: String,
        mode: UploadMode,
    ) {
        let batch = self.transfers.uploads.get(&client).filter(|p| {
            p.context.request == request
                && p.context.session == id
                && p.context.revision == revision
                && p.context.current(self, client)
                && p.cursor.ack.is_none()
                && p.cursor.offset == p.cursor.size
        });
        if batch.is_none() {
            self.cancel_transfer(client, &request);
            return self.transfer_response(
                client,
                Server::Result {
                    id,
                    request,
                    error: Some(INVALID.into()),
                },
            );
        }
        let batch = self.transfers.uploads.remove(&client).unwrap();
        self.route_input(
            client,
            Client::UploadSubmit {
                id,
                revision,
                request,
                text,
                mode,
            },
            Some(&batch),
        );
        if !self.requests.contains_key(batch.key()) {
            batch.context.cancel(self);
            self.sync_idle_clock(batch.context.scope.owner, false);
        }
    }

    pub(super) fn preview_inline(
        &mut self,
        owner: PeerId,
        id: String,
        key: String,
        images: Vec<Attachment>,
        files: Vec<Upload>,
    ) {
        if let Some((client, request)) = self.take_preview(owner, &id, key, Some(Vec::new())) {
            self.transfer_response(
                client,
                Server::QueuePreview {
                    id,
                    request,
                    images,
                    files,
                },
            );
        }
    }

    pub(super) fn preview_stream(
        &mut self,
        owner: PeerId,
        id: String,
        key: String,
        attachments: Vec<UploadAttachment>,
    ) {
        let sizes = (!attachments.is_empty() && attachments.iter().all(valid_attachment))
            .then(|| attachments.iter().map(UploadAttachment::size).collect());
        if let Some((client, request)) = self.take_preview(owner, &id, key, sizes) {
            self.transfer_response(
                client,
                Server::QueuePreviewStream {
                    id,
                    request,
                    attachments,
                },
            );
        }
    }

    fn take_preview(
        &mut self,
        owner: PeerId,
        id: &str,
        key: String,
        sizes: Option<Vec<u64>>,
    ) -> Option<(PeerId, String)> {
        let Some(p) = self.requests.get(&key) else {
            if recipient(&key).is_some() {
                self.send_transfer(owner, Owner::UploadCancel { id, request: &key });
            }
            return None;
        };
        if p.owner != owner || p.id != id || !matches!(&p.kind, Kind::QueuePreview { .. }) {
            return None;
        }
        let p = self.requests.remove(&key).unwrap();
        let Kind::QueuePreview {
            selection,
            revision,
            targets,
            stream,
        } = p.kind
        else {
            unreachable!()
        };
        let mut c = Context {
            key,
            request: p.request,
            session: p.id,
            revision,
            scope: p.scope,
            selection,
            lease: None,
        };
        let current = c.current(self, p.client);
        let valid = sizes
            .as_ref()
            .is_some_and(|sizes| sizes.is_empty() || stream);
        if !current || !valid {
            if stream {
                c.cancel(self);
            }
            self.transfer_response(
                p.client,
                Server::Result {
                    id: c.session,
                    request: c.request,
                    error: Some(RECALL_CHANGED.into()),
                },
            );
            return None;
        }
        let request = c.request.clone();
        if stream {
            c.lease = Some(self.transfer_lease(p.client, &c.key, true));
            let mut preview = Preview {
                context: c,
                targets,
                sizes: sizes.unwrap(),
                index: 0,
                offset: 0,
                waiting: false,
            };
            preview.advance(0);
            if let Some(old) = self.transfers.previews.insert(p.client, preview) {
                old.context.cancel(self);
            }
        }
        Some((p.client, request))
    }

    pub(super) fn preview_next(
        &mut self,
        client: PeerId,
        request: String,
        index: usize,
        offset: u64,
    ) {
        let valid = self.transfers.previews.get(&client).is_some_and(|p| {
            p.context.request == request
                && p.context.current(self, client)
                && !p.waiting
                && p.index == index
                && p.offset == offset
                && p.index < p.sizes.len()
        });
        if !valid {
            self.cancel_transfer(client, &request);
            return self.preview_error(client, request, index, offset, RECALL_CHANGED);
        }
        let p = self.transfers.previews.get_mut(&client).unwrap();
        p.waiting = true;
        p.context.touch();
        let (owner, id, key) = (
            p.context.scope.owner,
            p.context.session.clone(),
            p.context.key.clone(),
        );
        self.send_transfer(
            owner,
            Owner::QueuePreviewNext {
                id: &id,
                request: &key,
                index,
                offset,
            },
        );
    }

    pub(super) fn preview_chunk(
        &mut self,
        owner: PeerId,
        key: &str,
        index: usize,
        offset: u64,
        data: String,
        error: Option<String>,
    ) {
        let Some(client) = recipient(key) else {
            return;
        };
        let Some(p) = self.transfers.previews.get(&client).filter(|p| {
            p.context.scope.owner == owner
                && p.context.key == key
                && p.waiting
                && p.index == index
                && p.offset == offset
                && p.context.current(self, client)
        }) else {
            return;
        };
        let request = p.context.request.clone();
        let end = chunk_end(offset, p.sizes[index], &data);
        if error.is_some() || end.is_none() {
            self.cancel_transfer(client, &request);
            return self.preview_error(
                client,
                request,
                index,
                offset,
                error.as_deref().unwrap_or(RECALL_CHANGED),
            );
        }
        let p = self.transfers.previews.get_mut(&client).unwrap();
        p.waiting = false;
        p.advance(end.unwrap());
        p.context.touch();
        self.transfer_response(
            client,
            Server::QueuePreviewChunk {
                request,
                index,
                offset,
                data,
                error: None,
            },
        );
    }

    pub(super) fn recall_key(
        &self,
        client: PeerId,
        targets: &[String],
    ) -> Result<Option<&str>, &'static str> {
        let Some(p) = self.transfers.previews.get(&client) else {
            return Ok(None);
        };
        if !p.context.current(self, client)
            || p.targets.as_slice() != targets
            || p.index != p.sizes.len()
            || p.waiting
        {
            return Err(RECALL_CHANGED);
        }
        Ok(Some(&p.context.key))
    }

    pub(super) fn consume_preview(&mut self, client: PeerId) {
        self.transfers.previews.remove(&client);
    }

    pub(super) fn cancel_transfer(&mut self, client: PeerId, request: &str) {
        let pending = self
            .requests
            .extract_if(|_, p| {
                p.client == client
                    && p.request == request
                    && matches!(p.kind, Kind::QueuePreview { stream: true, .. })
            })
            .next();
        if let Some((key, p)) = pending {
            self.send_transfer(
                p.owner,
                Owner::UploadCancel {
                    id: &p.id,
                    request: &key,
                },
            );
        }
        if self
            .transfers
            .uploads
            .get(&client)
            .is_some_and(|p| p.context.request == request)
        {
            let upload = self.transfers.uploads.remove(&client).unwrap();
            upload.context.cancel(self);
            self.sync_idle_clock(upload.context.scope.owner, false);
        }
        if self
            .transfers
            .previews
            .get(&client)
            .is_some_and(|p| p.context.request == request)
        {
            self.transfers
                .previews
                .remove(&client)
                .unwrap()
                .context
                .cancel(self);
        }
    }

    pub(super) fn prune_transfers(&mut self) {
        let stale: Vec<_> = self
            .requests
            .iter()
            .filter_map(|(key, p)| {
                let Kind::QueuePreview {
                    selection,
                    revision,
                    stream: true,
                    ..
                } = &p.kind
                else {
                    return None;
                };
                let selected = self.peers.get(&p.client).is_some_and(|c| {
                    c.tx.is_some()
                        && c.selection == *selection
                        && c.selected.as_ref() == Some(&p.id)
                });
                let current = self.file_scope(&p.id) == Some(p.scope)
                    && self.peers[&p.owner]
                        .state
                        .as_ref()
                        .is_some_and(|state| &state.revision == revision);
                (!selected || !current).then(|| key.clone())
            })
            .collect();
        for key in stale {
            let p = self.requests.remove(&key).unwrap();
            self.send_transfer(
                p.owner,
                Owner::UploadCancel {
                    id: &p.id,
                    request: &key,
                },
            );
            self.transfer_response(
                p.client,
                Server::Result {
                    id: p.id,
                    request: p.request,
                    error: Some(RECALL_CHANGED.into()),
                },
            );
        }
        let mut transfers = std::mem::take(&mut self.transfers);
        let upload_count = transfers.uploads.len();
        transfers.uploads.retain(|client, p| {
            if p.context.current(self, *client) {
                return true;
            }
            p.context.cancel(self);
            self.upload_error(
                *client,
                std::mem::take(&mut p.context.request),
                p.cursor.index,
                p.cursor.offset,
                CHANGED,
            );
            false
        });
        transfers.previews.retain(|client, p| {
            if p.context.current(self, *client) {
                return true;
            }
            p.context.cancel(self);
            self.preview_error(
                *client,
                std::mem::take(&mut p.context.request),
                p.index,
                p.offset,
                RECALL_CHANGED,
            );
            false
        });
        self.transfers = transfers;
        if upload_count != self.transfers.uploads.len() {
            self.sync_idle_clocks();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::chunk_end;

    #[test]
    fn rejects_noncanonical_and_out_of_order_chunk_shapes() {
        assert_eq!(chunk_end(0, 1, "eA=="), Some(1));
        assert_eq!(chunk_end(0, 1, "eB=="), None);
        assert_eq!(chunk_end(0, 1, "eA"), None);
        assert_eq!(chunk_end(0, 2, "eA=="), None);
        assert_eq!(chunk_end(2, 1, "eA=="), None);
        assert_eq!(chunk_end(0, 768 * 1024 + 1, "eA=="), None);
    }
}
