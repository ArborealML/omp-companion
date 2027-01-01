use super::*;

// Only retain small offers, never another copy of a history page's rasters.
#[derive(Default)]
pub(super) struct Offers {
    assets: Vec<(Arc<str>, String)>,
    pub(super) outputs: outputs::Page,
}

impl Offers {
    pub(super) fn from_images(images: &sessions::MarkdownImages) -> Self {
        Self {
            assets: images
                .iter()
                .filter(|(_, data)| sessions::image_offer(data))
                .map(|(source, ticket)| (ticket.clone(), source.clone()))
                .collect(),
            outputs: Default::default(),
        }
    }

    pub(super) fn attachments(&mut self, messages: &[sessions::Message]) {
        self.assets.extend(
            messages
                .iter()
                .filter(|m| m.role == "image" && sessions::attachment_hash(&m.text).is_some())
                .map(|m| (Arc::from(m.text.as_str()), String::new())),
        );
    }

    fn source(&self, ticket: &str) -> Option<&str> {
        self.assets
            .iter()
            .find(|(t, _)| t.as_ref() == ticket)
            .map(|(_, src)| src.as_str())
            .or_else(|| self.outputs.source(ticket))
    }
}

#[derive(Default)]
pub(super) struct Pages {
    scope: Option<FileScope>,
    pages: VecDeque<Offers>,
}

impl Pages {
    pub(super) fn requested(&self, scope: FileScope, folder: &str) -> bool {
        self.scope == Some(scope) && self.pages.iter().any(|p| p.outputs.requested(folder))
    }

    pub(super) fn offer_outputs(
        &self,
        scope: FileScope,
        folders: &[String],
        images: &mut sessions::MarkdownImages,
    ) {
        if self.scope == Some(scope) {
            for page in &self.pages {
                page.outputs.offer(folders, images);
            }
        }
    }

    pub(super) fn remember(&mut self, scope: FileScope, offers: Offers) {
        if self.scope != Some(scope) {
            self.scope = Some(scope);
            self.pages.clear();
        }
        if !offers.assets.is_empty() || !offers.outputs.empty() {
            if self.pages.len() == MAX_FILE_PAGES {
                self.pages.pop_back();
            }
            self.pages.push_front(offers);
        }
    }
}

mod archive;
mod reads;
mod stream;
pub(super) use archive::{Album, Archive};
pub(super) use reads::Reads;
pub(super) use stream::Stream;

impl Hub {
    fn offered_image(
        &self,
        client: PeerId,
        ticket: &str,
    ) -> Option<(&Path, std::borrow::Cow<'_, str>)> {
        let peer = self.peers.get(&client)?;
        let id = peer.selected.as_deref()?;
        if let Some(saved) = self.saved_file_view(peer, id) {
            return Some((&saved.root, saved.images.source(ticket)?.into()));
        }
        let scope = self.file_scope(id)?;
        let owner = self.peers.get(&scope.owner)?;
        let state = owner.state.as_ref()?;
        let source = state
            .images
            .iter()
            .find(|(_, t)| t.as_ref() == ticket)
            .map(|(s, _)| s.as_str())
            .or_else(|| {
                let pages = &peer.image_pages;
                (pages.scope == Some(scope)).then_some(())?;
                pages.pages.iter().find_map(|page| page.source(ticket))
            })?;
        if sessions::output_image_source(source) {
            let (root, relative) = outputs::resolve(&state.shared_folders, source)?;
            // Raster::open parses a URI path. Keep a literal hash in the file name.
            return Some((root, relative.as_str().replace('#', "%23").into()));
        }
        Some((project_root(state.image_root.as_ref())?, source.into()))
    }

    pub(super) fn image(&mut self, client: PeerId, ticket: String) {
        let peer = &self.peers[&client];
        let selection = peer.selection;
        let request = (
            selection,
            peer.selected.as_deref().and_then(|id| self.file_scope(id)),
        );
        if !ticket.starts_with(sessions::IMAGE_OFFER) || ticket.len() > 64 {
            return;
        }
        let Some((root, source)) = self
            .offered_image(client, &ticket)
            .filter(|_| peer.image_request != Some(request))
        else {
            self.peers
                .get_mut(&client)
                .unwrap()
                .send(encode(&Server::Image { ticket, data: None }));
            return;
        };
        let root = root.to_owned();
        let source = source.into_owned();
        self.peers.get_mut(&client).unwrap().image_request = Some(request);
        let weak = self.weak.clone();
        let slots = self.image_slots.clone();
        tokio::task::spawn_local(async move {
            let Ok(_permit) = slots.acquire().await else {
                return;
            };
            let Some(hub) = weak.upgrade() else { return };
            let current = hub
                .borrow()
                .peers
                .get(&client)
                .is_some_and(|p| p.selection == selection && p.image_request == Some(request));
            if !current {
                return;
            }
            let key = ticket.clone();
            let result = tokio::task::spawn_blocking(move || {
                let data =
                    sessions::project_image_sources(&root, &[source], sessions::MAX_OFFER_BYTES)
                        .pop_first()
                        .map(|(_, url)| url);
                encode(&Server::Image { ticket: key, data })
            })
            .await;
            let mut hub = hub.borrow_mut();
            let eligible = hub.offered_image(client, &ticket).is_some();
            if let Some(peer) = hub.peers.get_mut(&client)
                && peer.selection == selection
            {
                if peer.image_request == Some(request) {
                    peer.image_request = None;
                }
                peer.send(match result {
                    Ok(frame) if eligible => frame,
                    _ => encode(&Server::Image { ticket, data: None }),
                });
            }
        });
    }
}
