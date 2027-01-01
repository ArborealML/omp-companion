//! Explicitly imported originals, independent of the page containing a tool
//! preview. Only the host supplies the index and files. Chat paths are keys.
use super::*;
use std::io;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Import {
    project: PathBuf,
    session: String,
    source: String,
    file: String,
    sha256: String,
}

#[derive(Default)]
pub(in crate::router) struct Archive(HashMap<String, Arc<Album>>);

#[derive(Default)]
pub(in crate::router) struct Album {
    project: PathBuf,
    pub(super) links: HashMap<PathBuf, String>,
    pub(in crate::router) originals: HashMap<String, Arc<sessions::Snapshot>>,
}

impl Archive {
    pub(in crate::router) fn load(index: &Path) -> io::Result<Self> {
        let invalid = || io::Error::new(io::ErrorKind::InvalidData, "Invalid image archive entry");
        let root = index
            .parent()
            .filter(|p| p.is_absolute())
            .ok_or_else(invalid)?;
        let imports: Vec<Import> = serde_json::from_reader(std::fs::File::open(index)?)?;
        let mut archive = Self::default();
        let mut files = HashMap::new();
        for entry in imports {
            let path = reads::path_key(&entry.project, &entry.source).ok_or_else(invalid)?;
            if entry.session.is_empty()
                || !entry.project.is_absolute()
                || path.starts_with(&entry.project)
            {
                return Err(invalid());
            }
            let album = archive.0.entry(entry.session).or_insert_with(|| {
                Arc::new(Album {
                    project: entry.project.clone(),
                    ..Default::default()
                })
            });
            let album = Arc::get_mut(album).unwrap();
            let ticket = format!("{}{}", sessions::ATTACHMENT, entry.sha256);
            if entry.project != album.project
                || sessions::attachment_hash(&ticket).is_none()
                || album.links.insert(path, ticket.clone()).is_some()
            {
                return Err(invalid());
            }
            let snapshot = match files.entry(ticket.clone()) {
                std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
                std::collections::hash_map::Entry::Vacant(e) => {
                    let file = sessions::Snapshot::import(root, &entry.file, &entry.sha256)
                        .ok_or_else(invalid)?;
                    e.insert(Arc::new(file))
                }
            };
            album.originals.insert(ticket, snapshot.clone());
        }
        Ok(archive)
    }

    pub(in crate::router) fn album(&self, id: &str, project: &Path) -> Option<Arc<Album>> {
        self.0.get(id).filter(|a| a.project == project).cloned()
    }
}
