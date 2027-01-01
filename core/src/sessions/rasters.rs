use super::*;
use crate::protocol::DOWNLOAD_CHUNK;
use std::{io::Write, sync::Mutex};

pub const ATTACHMENT: &str = "omp-attachment:";
pub const IMAGE_STREAM: &str = "omp-stream:";

pub fn attachment_hash(ticket: &str) -> Option<&str> {
    let hash = ticket.strip_prefix(ATTACHMENT)?;
    (hash.len() == 64
        && hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
    .then_some(hash)
}

pub fn image_offer(value: &str) -> bool {
    value.starts_with(IMAGE_OFFER)
        || value.starts_with(IMAGE_STREAM)
        || attachment_hash(value).is_some()
}

// A journal can contain an inline image or a pointer into a shared blob store.
// Keep only verified, immutable bytes. No read uses a client-supplied blob name.
pub struct Snapshot {
    file: Mutex<File>,
    pub mime: &'static str,
    pub size: usize,
    pub(super) hash: String,
}

impl Snapshot {
    /// Freeze a host-published raster under the same confinement and format
    /// rules as a workspace image. Never serve bytes that differ from the index.
    pub fn import(root: &Path, source: &str, hash: &str) -> Option<Self> {
        let raster = Raster::open(root, source)?;
        Self::copy(raster.file, raster.mime, Some((hash, raster.size)))
    }

    pub(super) fn copy(
        mut input: impl Read,
        mime: &'static str,
        expected: Option<(&str, usize)>,
    ) -> Option<Self> {
        let mut file = tempfile::tempfile().ok()?;
        let mut digest = ring::digest::Context::new(&ring::digest::SHA256);
        let mut buffer = vec![0; 64 * 1024];
        let mut size = 0usize;
        loop {
            let n = input.read(&mut buffer).ok()?;
            if n == 0 {
                break;
            }
            size = size.checked_add(n)?;
            digest.update(&buffer[..n]);
            file.write_all(&buffer[..n]).ok()?;
        }
        let hash =
            digest
                .finish()
                .as_ref()
                .iter()
                .fold(String::with_capacity(64), |mut hex, byte| {
                    use std::fmt::Write as _;
                    write!(hex, "{byte:02x}").unwrap();
                    hex
                });
        if expected.is_some_and(|e| e != (hash.as_str(), size)) {
            return None;
        }
        file.rewind().ok()?;
        let head = &mut buffer[..size.min(12)];
        file.read_exact(head).ok()?;
        if !image_bytes_match(mime, head) {
            return None;
        }
        Some(Self {
            file: Mutex::new(file),
            mime,
            size,
            hash,
        })
    }

    pub fn into_file(self) -> Option<File> {
        self.file.into_inner().ok()
    }

    pub fn chunk(&self, offset: u64) -> Option<String> {
        let mut file = self.file.lock().ok()?;
        let len = (self.size as u64)
            .checked_sub(offset)?
            .min(DOWNLOAD_CHUNK as u64);
        if len == 0 || !offset.is_multiple_of(DOWNLOAD_CHUNK as u64) {
            return None;
        }
        file.seek(SeekFrom::Start(offset)).ok()?;
        let mut bytes = vec![0; len as usize];
        file.read_exact(&mut bytes).ok()?;
        Some(STANDARD.encode(bytes))
    }
}

// Keep the same confined file across chunks. Never splice different versions
// of an asset together, even if the replacement has the same path and length.
pub struct Raster {
    file: cap_std::fs::File,
    modified: cap_std::time::SystemTime,
    pub mime: &'static str,
    pub size: usize,
    pub offset: u64,
}

impl Raster {
    pub fn open(root: &Path, source: &str) -> Option<Self> {
        let root = crate::files::open_root(root)?;
        let (path, mime) = project_path(source)?;
        let (dir, name) = project_parent(&root, path.strip_prefix("./").unwrap_or(&path))?;
        let dir = dir.as_ref().unwrap_or(&root);
        let size = regular_file_size(dir, name)?;
        let mut file = open_regular_file(dir, name, size)?;
        let modified = file.metadata().ok()?.modified().ok()?;
        let mut header = [0; 12];
        let head = &mut header[..size.min(12)];
        file.read_exact(head).ok()?;
        if !image_bytes_match(mime, head) {
            return None;
        }
        file.rewind().ok()?;
        Some(Self {
            file,
            mime,
            size,
            modified,
            offset: 0,
        })
    }

    pub fn read(&mut self, buffer: &mut [u8]) -> Option<usize> {
        let n = buffer
            .len()
            .min(self.size.checked_sub(self.offset as usize)?);
        self.file.read_exact(&mut buffer[..n]).ok()?;
        let meta = self.file.metadata().ok()?;
        if meta.len() != self.size as u64
            || meta.modified().ok()? != self.modified
            || meta.nlink() != 1
        {
            return None;
        }
        self.offset += n as u64;
        Some(n)
    }
}
