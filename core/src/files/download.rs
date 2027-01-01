use std::io::{Read, Seek, SeekFrom};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use cap_fs_ext::MetadataExt;
use cap_std::{
    fs::{Dir, File, Metadata},
    time::SystemTime,
};
use ring::digest::{Context, SHA256, SHA256_OUTPUT_LEN, digest};

use super::{CredentialScanner, PreviewError, confined_file, file_name, sessions};
use crate::protocol::{DOWNLOAD_CHUNK, MAX_DOWNLOAD_BYTES};

#[derive(Debug)]
pub enum DownloadError {
    Unavailable,
    TooLarge,
    Changed,
    Cancelled,
}

#[derive(PartialEq, Eq)]
struct Stamp {
    identity: (u64, u64),
    size: u64,
    modified: SystemTime,
}

fn stamp(meta: &Metadata) -> Option<Stamp> {
    if !meta.is_file() || meta.nlink() != 1 {
        return None;
    }
    Some(Stamp {
        identity: (meta.dev(), meta.ino()),
        size: meta.len(),
        modified: meta.modified().ok()?,
    })
}

pub struct Download {
    file: File,
    root_identity: (u64, u64),
    stamp: Stamp,
    name: String,
    sha256: String,
    chunks: Vec<[u8; SHA256_OUTPUT_LEN]>,
    buffer: Vec<u8>,
}

impl Download {
    /// The caller supplies the authorized workspace capability and relative path.
    pub fn prepare(
        root: &Dir,
        path: &str,
        mut cancelled: impl FnMut() -> bool,
    ) -> Result<Self, DownloadError> {
        use DownloadError::*;
        if cancelled() {
            return Err(Cancelled);
        }
        let root_meta = root.dir_metadata().map_err(|_| Unavailable)?;
        let (mut file, size) = confined_file(root, path, MAX_DOWNLOAD_BYTES, super::Access::Link)
            .map_err(|error| match error {
            PreviewError::Unavailable => Unavailable,
            PreviewError::TooLarge => TooLarge,
        })?;
        let stamp = stamp(&file.metadata().map_err(|_| Unavailable)?).ok_or(Changed)?;
        if stamp.size != size as u64 {
            return Err(Changed);
        }
        let mut chunks = Vec::with_capacity(size.div_ceil(DOWNLOAD_CHUNK));
        let mut sha256 = Context::new(&SHA256);
        let scanner = CredentialScanner::new();
        let keep = scanner.overlap().min(size);
        let mut buffer = vec![0; size.min(DOWNLOAD_CHUNK) + keep];
        let mut tail = 0;
        for offset in (0..size).step_by(DOWNLOAD_CHUNK) {
            if cancelled() {
                return Err(Cancelled);
            }
            let len = (size - offset).min(DOWNLOAD_CHUNK);
            let end = tail + len;
            file.read_exact(&mut buffer[tail..end])
                .map_err(|_| Changed)?;
            if scanner.contains(&buffer[..end]) {
                return Err(Unavailable);
            }
            let bytes = &buffer[tail..end];
            sha256.update(bytes);
            chunks.push(digest(&SHA256, bytes).as_ref().try_into().unwrap());
            // A credential may start in one chunk and finish in the next.
            tail = keep.min(end);
            buffer.copy_within(end - tail..end, 0);
        }
        if !at_end(&mut file) {
            return Err(Changed);
        }
        let mut hex = String::with_capacity(2 * SHA256_OUTPUT_LEN);
        for &byte in sha256.finish().as_ref() {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            hex.push(char::from(HEX[usize::from(byte >> 4)]));
            hex.push(char::from(HEX[usize::from(byte & 15)]));
        }
        buffer.truncate(size.min(DOWNLOAD_CHUNK));
        let download = Self {
            file,
            root_identity: (root_meta.dev(), root_meta.ino()),
            stamp,
            name: file_name(path).to_owned(),
            sha256: hex,
            chunks,
            buffer,
        };
        if cancelled() {
            return Err(Cancelled);
        }
        download.unchanged(root, path).ok_or(Changed)?;
        Ok(download)
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn sha256(&self) -> &str {
        &self.sha256
    }

    pub fn size(&self) -> u64 {
        self.stamp.size
    }

    /// Read from the held file, never an unscanned replacement. Check the bytes
    /// before encoding even on filesystems with coarse or reset timestamps.
    pub fn chunk(&mut self, root: &Dir, path: &str, offset: u64) -> Result<String, DownloadError> {
        use DownloadError::*;
        if (offset >= self.size() && !(offset == 0 && self.size() == 0))
            || offset % DOWNLOAD_CHUNK as u64 != 0
        {
            return Err(Changed);
        }
        let len = (self.size() - offset).min(DOWNLOAD_CHUNK as u64) as usize;
        let bytes = &mut self.buffer[..len];
        self.file
            .seek(SeekFrom::Start(offset))
            .map_err(|_| Changed)?;
        self.file.read_exact(bytes).map_err(|_| Changed)?;
        if len != 0
            && digest(&SHA256, bytes).as_ref()
                != self.chunks[(offset / DOWNLOAD_CHUNK as u64) as usize].as_slice()
        {
            return Err(Changed);
        }
        if (offset + len as u64 == self.stamp.size && !at_end(&mut self.file))
            || self.unchanged(root, path).is_none()
        {
            return Err(Changed);
        }
        Ok(STANDARD.encode(&self.buffer[..len]))
    }

    fn unchanged(&self, root: &Dir, path: &str) -> Option<()> {
        if !super::safe_relative_path(path, super::Access::Link) {
            return None;
        }
        let root_meta = root.dir_metadata().ok()?;
        if (root_meta.dev(), root_meta.ino()) != self.root_identity {
            return None;
        }
        if stamp(&self.file.metadata().ok()?)? != self.stamp {
            return None;
        }
        let (parent, name) = sessions::project_parent(root, path)?;
        let current = parent
            .as_ref()
            .unwrap_or(root)
            .symlink_metadata(name)
            .ok()?;
        (stamp(&current)? == self.stamp).then_some(())
    }
}

fn at_end(file: &mut File) -> bool {
    file.read_exact(&mut [0])
        .is_err_and(|error| error.kind() == std::io::ErrorKind::UnexpectedEof)
}
