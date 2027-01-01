//! Requests in Markdown are inert. Only a paired reader on the same live branch
//! can turn one into read access, and only to files actually linked in chat.
use super::*;
use sessions::{MarkdownImages, Media, Message};

const STALE: &str = "Open the live chat and select the folder request again.";
const UNAVAILABLE: &str = "Cannot share this folder. Check the path and avoid symbolic links.";

#[derive(Default)]
pub(super) struct Page {
    folders: Vec<String>,
    pictures: MarkdownImages,
}

impl Page {
    pub(super) fn collect(rows: &[Message]) -> Self {
        let mut page = Self::default();
        let mut left = FILE_PAGE_BYTES;
        for text in files::bounded_texts(provider_texts(rows)) {
            files::any_folder(text, |folder| {
                if folder.len() <= left {
                    left -= folder.len();
                    page.folders.push(folder.into_owned());
                }
                left == 0
            });
            if !text.contains("![") && !text.contains('<') {
                continue;
            }
            sessions::visit_gallery(text, true, |item| match item {
                Media::Raster(src, _)
                    if src.len() + 64 <= left && sessions::output_image_source(src) =>
                {
                    left -= src.len() + 64;
                    page.pictures.entry(src.to_owned()).or_insert_with(ticket);
                }
                _ => {}
            });
        }
        page
    }

    pub(super) fn empty(&self) -> bool {
        self.folders.is_empty() && self.pictures.is_empty()
    }

    pub(super) fn requested(&self, folder: &str) -> bool {
        self.folders.iter().any(|f| f == folder)
    }

    pub(super) fn source(&self, ticket: &str) -> Option<&str> {
        self.pictures
            .iter()
            .find(|(_, t)| t.as_ref() == ticket)
            .map(|(s, _)| s.as_str())
    }

    pub(super) fn offer(&self, folders: &[String], images: &mut MarkdownImages) {
        if folders.is_empty() {
            return;
        }
        for (src, key) in &self.pictures {
            if !images.contains_key(src) && resolve(folders, src).is_some() {
                images.insert(src.clone(), key.clone());
            }
        }
    }
}

fn ticket() -> Arc<str> {
    format!("{}{}", sessions::IMAGE_STREAM, Uuid::new_v4()).into()
}

pub(super) fn resolve<'a>(
    folders: &'a [String],
    raw: &str,
) -> Option<(&'a Path, files::RelativePath)> {
    folders.iter().find_map(|s| {
        let root = Path::new(s);
        Some((root, files::shared_target(root, raw)?))
    })
}

// Preserve existing tickets while the same image stays in the published reply.
// Shared originals always travel as chunks, never as inline snapshot bytes.
pub(super) fn refresh(state: &mut State, previous: Option<&State>) -> bool {
    let mut pictures = MarkdownImages::new();
    if !state.shared_folders.is_empty() {
        let mut left = FILE_PAGE_BYTES;
        for text in files::bounded_texts(
            state
                .stream
                .as_deref()
                .into_iter()
                .chain(provider_texts(&state.messages)),
        ) {
            if !text.contains("![") && !text.contains('<') {
                continue;
            }
            sessions::visit_gallery(text, true, |item| {
                if let Media::Raster(src, _) = item
                    && src.len() + 64 <= left
                    && sessions::output_image_source(src)
                    && !pictures.contains_key(src)
                    && resolve(&state.shared_folders, src).is_some()
                {
                    left -= src.len() + 64;
                    let old = previous.unwrap_or(state).images.get(src);
                    pictures.insert(src.to_owned(), old.cloned().unwrap_or_else(ticket));
                }
            });
        }
    }
    let mut changed = false;
    let images = Arc::make_mut(&mut state.images);
    images.retain(|src, _| {
        let remove = sessions::output_image_source(src) && !pictures.contains_key(src);
        changed |= remove;
        !remove
    });
    for (src, key) in pictures {
        if let std::collections::btree_map::Entry::Vacant(entry) = images.entry(src) {
            entry.insert(key);
            changed = true;
        }
    }
    changed
}

impl Hub {
    fn output_scope(
        &self,
        client: PeerId,
        id: &str,
        branch: &str,
        folder: &str,
        allow: bool,
    ) -> Option<FileScope> {
        let reader = self.peers.get(&client)?;
        if !reader.paired_authorized()
            || reader.loading_chat
            || reader.selected.as_deref() != Some(id)
            || branch.is_empty()
            || !Path::new(folder).is_absolute()
            || folder.len() > files::MAX_TARGET_BYTES
        {
            return None;
        }
        let scope = self.file_scope(id)?;
        let owner = self.peers.get(&scope.owner)?;
        let state = owner.state.as_ref()?;
        project_root(state.image_root.as_ref())?;
        if state.branch != branch || state.shared_folders.iter().any(|s| s == folder) == allow {
            return None;
        }
        if allow
            && !(owner.file_snapshot_visible
                && files::bounded_texts(provider_texts(&state.messages))
                    .any(|s| files::mentions_folder(s, folder))
                || owner.file_stream_visible
                    && state
                        .stream
                        .as_deref()
                        .is_some_and(|s| files::mentions_folder(s, folder))
                || reader.image_pages.requested(scope, folder))
        {
            return None;
        }
        Some(scope)
    }

    pub(super) fn share_folder(
        &mut self,
        client: PeerId,
        id: String,
        request: String,
        branch: String,
        folder: String,
        allow: bool,
    ) {
        let reply = move |hub: &mut Hub, id: String, error: Option<&str>| {
            if let Some(reader) = hub.peers.get_mut(&client) {
                reader.send(encode(&Server::Result {
                    id,
                    request,
                    error: error.map(str::to_owned),
                }));
            }
        };
        let Some(scope) = self.output_scope(client, &id, &branch, &folder, allow) else {
            return reply(self, id, Some(STALE));
        };
        if !allow {
            self.set_output_folder(scope, &id, folder, false);
            return reply(self, id, None);
        }
        let Ok(slot) = self.image_slots.clone().try_acquire_owned() else {
            return reply(
                self,
                id,
                Some("Wait for an image transfer to finish, then try again."),
            );
        };
        let selection = self.peers[&client].selection;
        let weak = self.weak.clone();
        tokio::task::spawn_local(async move {
            let opened = tokio::task::spawn_blocking(move || {
                let _slot = slot;
                files::open_root(Path::new(&folder)).map(|_| folder)
            })
            .await;
            let Some(hub) = weak.upgrade() else { return };
            let mut hub = hub.borrow_mut();
            let Ok(Some(folder)) = opened else {
                return reply(&mut hub, id, Some(UNAVAILABLE));
            };
            if hub.output_scope(client, &id, &branch, &folder, true) != Some(scope)
                || hub.peers[&client].selection != selection
            {
                return reply(&mut hub, id, Some(STALE));
            }
            hub.set_output_folder(scope, &id, folder, true);
            reply(&mut hub, id, None);
        });
    }

    fn set_output_folder(&mut self, scope: FileScope, id: &str, folder: String, allow: bool) {
        let owner = self.peers.get_mut(&scope.owner).unwrap();
        let state = owner.state.as_mut().unwrap();
        if allow {
            state.shared_folders.push(folder);
        } else {
            state.shared_folders.retain(|s| s != &folder);
        }
        refresh(state, None);
        let frame = state_frame(state);
        // A request can be on an older page. Supply that reader's matching
        // offers immediately, without rewinding its viewport or the bridge.
        let mut extra = Vec::new();
        if allow {
            let state = self.peers[&scope.owner].state.as_ref().unwrap();
            for (&key, peer) in &self.peers {
                if peer.selected.as_deref() == Some(id) {
                    let mut images = MarkdownImages::new();
                    peer.image_pages
                        .offer_outputs(scope, &state.shared_folders, &mut images);
                    if !images.is_empty() {
                        let mut snapshot = state.clone();
                        let assets = Arc::make_mut(&mut snapshot.images);
                        for (src, ticket) in images {
                            assets.entry(src).or_insert(ticket);
                        }
                        if let Some(frame) = try_state_frame(&snapshot) {
                            extra.push((key, frame));
                        }
                    }
                }
            }
        }
        self.prune_downloads();
        for (&key, peer) in &mut self.peers {
            if peer.role == Role::Client && peer.selected.as_deref() == Some(id) {
                let frame = extra
                    .iter()
                    .find(|(k, _)| *k == key)
                    .map_or(&frame, |(_, f)| f);
                peer.send(frame.clone());
            }
        }
    }
}
