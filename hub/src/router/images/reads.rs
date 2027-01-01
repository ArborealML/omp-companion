//! Reuse an image already delivered by `read`. A path is only a lookup key:
//! never open it, resolve symlinks, or use it to issue a new file grant.
use super::*;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use omp_core::{
    protocol::History,
    sessions::{MarkdownImages, Media, Message},
};
use std::path::Component;

#[derive(Default)]
pub(in crate::router) struct Reads {
    previews: HashMap<PathBuf, usize>,
    pub(in crate::router) album: Option<Arc<Album>>,
    stream_only: Vec<String>,
}

impl Reads {
    // Build in display order, so a later read of the same file cannot change
    // an earlier answer. Indices are valid only for this one snapshot/page.
    pub(in crate::router) fn project(
        root: &Path,
        rows: &mut [Message],
        history: Option<&History>,
        assets: &mut MarkdownImages,
        album: Option<Arc<Album>>,
        folders: &[String],
    ) -> Self {
        let mut reads = Self {
            album,
            ..Default::default()
        };
        let mut calls = HashMap::new();
        for i in 0..rows.len() {
            let (prior, rest) = rows.split_at_mut(i);
            let (row, next) = rest.split_first_mut().unwrap();
            if row.role == "assistant" {
                reads.link(root, &mut row.text, prior, assets, folders);
                continue;
            }
            let Some(tool) = row
                .tool
                .as_ref()
                .filter(|t| t.name == "read" && !t.id.is_empty())
            else {
                continue;
            };
            if row.role == "toolCall" {
                if let Some(path) = path_key(root, &tool.target) {
                    calls.insert(tool.id.clone(), path);
                }
            } else if row.role == "toolResult"
                && let Some(path) = calls.remove(&tool.id)
            {
                reads.previews.remove(&path);
                if !tool.failed && owns_image(history, next, &tool.id) {
                    reads.previews.insert(path, i + 1);
                }
            }
        }
        reads.stream_only.clear();
        reads
    }

    pub(in crate::router) fn stream(
        &mut self,
        root: &Path,
        text: &mut String,
        rows: &mut [Message],
        assets: &mut MarkdownImages,
        folders: &[String],
    ) -> bool {
        let previous_count = assets.len();
        let previous = std::mem::take(&mut self.stream_only);
        for key in &previous {
            assets.remove(key);
        }
        self.link(root, text, rows, assets, folders);
        previous_count != assets.len() || previous != self.stream_only
    }

    fn link(
        &mut self,
        root: &Path,
        text: &mut String,
        rows: &mut [Message],
        assets: &mut MarkdownImages,
        folders: &[String],
    ) {
        if (self.previews.is_empty() && self.album.is_none())
            || (!text.contains("![") && !text.contains('<'))
        {
            return;
        }
        let mut edits = Vec::new();
        sessions::visit_gallery(text, true, |media| {
            if let Media::Raster(src, _) = media
                && let Some(range) = text.substr_range(src)
                && let Some(path) = files::link_path(src).and_then(|p| path_key(root, &p))
            {
                if let Some(ticket) = self.album.as_ref().and_then(|a| a.links.get(&path)) {
                    if !assets.contains_key(ticket) {
                        assets.insert(ticket.clone(), ticket.as_str().into());
                        self.stream_only.push(ticket.clone());
                    }
                    edits.push((range, ticket.clone()));
                } else if let Some(&index) = self.previews.get(&path)
                    // Leave requested and approved destinations intact so the
                    // reader can fetch the original rather than a tool thumbnail.
                    && !(sessions::output_image_source(src)
                        && (outputs::resolve(folders, src).is_some()
                            || files::any_folder(text, |f| files::shared_target(Path::new(&*f), src).is_some())))
                    && promote(&mut rows[index].text, assets)
                {
                    edits.push((range, rows[index].text.clone()));
                }
            }
        });
        if edits.is_empty() {
            return;
        }
        // Edit only literal, parsed destinations. The same spelling in prose,
        // alt text, ordinary links and code samples must stay intact.
        edits.sort_unstable_by_key(|(range, _)| range.start);
        let size = edits.iter().fold(text.len(), |size, (range, ticket)| {
            size + ticket.len().saturating_sub(range.end - range.start)
        });
        let mut linked = String::with_capacity(size);
        let mut end = 0;
        for (range, ticket) in edits {
            if range.start < end {
                continue;
            }
            linked.push_str(&text[end..range.start]);
            linked.push_str(&ticket);
            end = range.end;
        }
        linked.push_str(&text[end..]);
        *text = linked;
    }
}

fn owns_image(history: Option<&History>, next: &[Message], id: &str) -> bool {
    let Some(image) = next.first().filter(|m| m.role == "image") else {
        return false;
    };
    if let Some(history) = history {
        // Positions count backwards within each message. Index from the end
        // because the bridge may prepend a legacy omission notice.
        let Some(i) = history.positions.len().checked_sub(next.len() + 1) else {
            return false;
        };
        matches!(&history.positions[i..i + 2], [[a, 1], [b, 0]] if a == b)
    } else {
        // Saved journals attach the originating call id to each tool image.
        let same = |m: &Message| m.role == "image" && m.tool.as_ref().is_some_and(|t| t.id == id);
        same(image) && !next.get(1).is_some_and(same)
    }
}

pub(super) fn path_key(root: &Path, path: &str) -> Option<PathBuf> {
    let path = Path::new(path);
    // Ordinary workspace illustrations still use the confined original.
    if !path.is_absolute() && !path.components().any(|c| c == Component::ParentDir) {
        return None;
    }
    let mut key = PathBuf::new();
    let base = if path.is_absolute() {
        Path::new("")
    } else {
        root
    };
    for part in base.components().chain(path.components()) {
        match part {
            Component::ParentDir => {
                key.pop();
            }
            Component::CurDir => (),
            _ => key.push(part),
        }
    }
    key.is_absolute().then_some(key)
}

// Both rows use one attachment key. Move inline bytes into the existing
// asset table, not into Markdown or a second copy of the wire payload.
fn promote(text: &mut String, assets: &mut MarkdownImages) -> bool {
    if sessions::attachment_hash(text).is_some() {
        return true;
    }
    let Some((mime, data)) = text
        .strip_prefix("data:")
        .and_then(|s| s.split_once(";base64,"))
    else {
        return false;
    };
    if text.len() > sessions::MAX_TRANSCRIPT_IMAGE_BYTES
        || sessions::raster_image_mime(mime).is_none()
    {
        return false;
    }
    let Ok(bytes) = STANDARD.decode(data) else {
        return false;
    };
    if !sessions::image_bytes_match(mime, &bytes) {
        return false;
    }
    let ticket = format!(
        "{}{}",
        sessions::ATTACHMENT,
        sessions::image_blob_id(&bytes)
    );
    let url = std::mem::replace(text, ticket.clone());
    assets.insert(ticket, url.into());
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use omp_core::sessions::Tool;

    fn read_rows(id: &str, image: &str, reply: &str) -> Vec<Message> {
        let tool = Tool {
            id: id.into(),
            name: "read".into(),
            ..Default::default()
        };
        let row = |role: &str, text: &str, tool| Message {
            entry_id: None,
            role: role.into(),
            text: text.into(),
            tool,
            timestamp: None,
        };
        vec![
            row(
                "toolCall",
                "",
                Some(Tool {
                    target: "../render/chart.png".into(),
                    ..tool.clone()
                }),
            ),
            row("toolResult", "Image", Some(tool.clone())),
            row(
                "image",
                image,
                Some(Tool {
                    id: tool.id,
                    ..Default::default()
                }),
            ),
            row("assistant", reply, None),
        ]
    }

    #[test]
    fn saved_rereads_keep_their_own_previews_and_expire_on_failure() {
        let root = std::env::temp_dir().join("workspace");
        let first = format!("{}{}", sessions::ATTACHMENT, "1".repeat(64));
        let second = format!("{}{}", sessions::ATTACHMENT, "2".repeat(64));
        let answer = "![Chart](../render/chart.png)";
        let mut rows = read_rows("old", &first, answer);
        rows.extend(read_rows("new", &second, answer));
        rows.extend(read_rows("failed", &first, answer));
        rows[9].tool.as_mut().unwrap().failed = true;
        Reads::project(
            &root,
            &mut rows,
            None,
            &mut MarkdownImages::new(),
            None,
            &[],
        );
        assert_eq!(rows[3].text, format!("![Chart]({first})"));
        assert_eq!(rows[7].text, format!("![Chart]({second})"));
        assert_eq!(rows[11].text, answer);
    }

    #[test]
    fn unrelated_images_and_ambiguous_results_are_not_previews() {
        let root = std::env::temp_dir().join("workspace");
        let image = "data:image/png;base64,iVBORw0KGgpsYXN0";
        let answer = "![Chart](../render/chart.png)";
        for (result, picture) in [([3, 1], [4, 0]), ([3, 2], [3, 1])] {
            let mut rows = read_rows("call", image, answer);
            let history = History {
                positions: vec![[2, 0], result, picture, [5, 0]],
                ..Default::default()
            };
            let mut assets = MarkdownImages::new();
            Reads::project(&root, &mut rows, Some(&history), &mut assets, None, &[]);
            assert_eq!(rows[3].text, answer);
            assert!(assets.is_empty());
        }
        let mut rows = read_rows("call", image, answer);
        rows[2].tool.as_mut().unwrap().id = "other".into();
        Reads::project(
            &root,
            &mut rows,
            None,
            &mut MarkdownImages::new(),
            None,
            &[],
        );
        assert_eq!(rows[3].text, answer);
    }
}
