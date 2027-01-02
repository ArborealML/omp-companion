use std::{
    borrow::Cow,
    collections::HashSet,
    io::Read,
    path::{Component, Path},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use cap_fs_ext::DirExt;
use cap_std::{ambient_authority, fs::Dir};
use memchr::memmem;
use stencil_markdown::Inline;

mod download;
pub use download::{Download, DownloadError};

use crate::sessions::{self, Message};

pub const MAX_FILE_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_TARGET_BYTES: usize = 4096;
pub const LARGE_PREVIEW: &str = "This file is too large to preview. Choose Download instead.";
const MAX_SOURCE_BYTES: usize = 2 * 1024 * 1024;
const MAX_SOURCE_ROWS: usize = 1024;
const MAX_PATH_BYTES: usize = 1024;
const MAX_REFERENCES: usize = 256;

#[derive(Default)]
pub struct References(HashSet<String>);

impl References {
    pub fn contains(&self, path: &RelativePath) -> bool {
        self.0.contains(&path.0)
    }
}

pub struct RelativePath(String);

impl RelativePath {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Only CLI attachment batches, never arbitrary `local://` paths. This checks
/// syntax, not authority: readers still need an exact published user message.
pub fn uploaded_file(raw: &str) -> Option<&str> {
    let relative = raw.strip_prefix("local://")?;
    let (folder, file) = relative.split_once('/')?;
    let nonce = folder.strip_prefix("upload-")?;
    let (index, name) = file.split_once('-')?;
    (nonce.len() == 6
        && nonce.bytes().all(|b| b.is_ascii_alphanumeric())
        && matches!(index, "1" | "2" | "3" | "4")
        && !name.is_empty()
        && name.len() <= 64
        && !name.starts_with(['.', '_', '-'])
        && name.chars().all(|ch| {
            matches!(ch, '_' | '-' | '.')
                || unicode_general_category::get_general_category(ch)
                    .abbreviation().starts_with(['L', 'M', 'N'])
        })
        && safe_relative_path(relative, Access::Link))
    .then_some(relative)
}

pub fn upload_path(raw: &str) -> Option<RelativePath> {
    uploaded_file(raw).map(|path| RelativePath(path.to_owned()))
}

pub fn upload_name(raw: &str) -> Option<&str> {
    let file = file_name(uploaded_file(raw)?);
    Some(file.split_once('-')?.1)
}

/// Split only a complete CLI-generated suffix. Removing queued files can
/// leave gaps in the numbering, but not change the batch or file order.
pub fn sent_attachments(text: &str) -> Option<(&str, &str)> {
    let (body, files) = text.rsplit_once("\n\nAttached files:\n")
        .or_else(|| text.strip_prefix("Attached files:\n").map(|files| ("", files)))?;
    let mut folder = None;
    let mut previous = "";
    for line in files.lines() {
        let (batch, file) = uploaded_file(line)?.split_once('/')?;
        let (index, _) = file.split_once('-')?;
        if folder.is_some_and(|f| f != batch) || index <= previous {
            return None;
        }
        folder = Some(batch);
        previous = index;
    }
    folder.map(|_| (body, files))
}

pub fn target(root: &Path, raw: &str) -> Option<RelativePath> {
    normalize(root, raw, true).map(|path| RelativePath(path.into_owned()))
}

/// Syntax only. The hub must separately authorize the exact URI and originating journal.
pub fn task_document(raw: &str) -> Option<Cow<'_, str>> {
    let relative = raw.strip_prefix("local://")?;
    if relative.starts_with('/') || relative.contains(['?', '\\']) {
        return None;
    }
    let path = path_from_target(relative, true)?;
    (path.len() <= MAX_PATH_BYTES && path.split('/').all(safe_part)).then_some(path)
}

/// Decode an explicit share marker to a portable absolute folder, without
/// resolving it on the viewing device or opening it on the host.
pub fn share_folder(raw: &str) -> Option<String> {
    share_path(raw).map(Cow::into_owned)
}

fn share_path(raw: &str) -> Option<Cow<'_, str>> {
    if raw.len() > MAX_TARGET_BYTES {
        return None;
    }
    let folder = absolute_link(raw.strip_suffix("/#share")?)?;
    let windows = drive_path(&folder);
    let body = if windows { &folder[3..] } else { &folder[1..] };
    if folder.len() > MAX_PATH_BYTES || !body.contains('/') {
        return None;
    }
    let mut parts = body.split('/').peekable();
    while let Some(part) = parts.next() {
        match part {
            ".artifacts" if parts.peek().is_some() => {}
            ".candidate" if parts.next() == Some("output") => {}
            _ if safe_shared_part(part, windows) => {}
            _ => return None,
        }
    }
    Some(folder)
}

/// Resolve an absolute link strictly below the granted folder. This is a
/// lexical check only; the caller must open the folder and file safely.
pub fn shared_target(root: &Path, raw: &str) -> Option<RelativePath> {
    shared_path(&shared_root(root)?, raw).map(|path| RelativePath(path.into_owned()))
}

pub fn mentions_shared<'a>(
    root: &Path,
    target: &RelativePath,
    texts: impl IntoIterator<Item = &'a str>,
) -> bool {
    let Some(root) = shared_root(root) else {
        return false;
    };
    bounded_texts(texts).any(|text| {
        any_link(text, |href, _| {
            shared_path(&root, href).is_some_and(|path| path == target.0.as_str())
        })
    })
}

pub fn mentions_folder(text: &str, folder: &str) -> bool {
    any_folder(text, |path| path == folder)
}

pub fn any_folder(text: &str, mut found: impl FnMut(Cow<'_, str>) -> bool) -> bool {
    text.len() <= MAX_SOURCE_BYTES
        && text.contains("/#share")
        && any_link(text, |href, label| {
            explicit_link(text, href, label) && share_path(href).is_some_and(&mut found)
        })
}

fn shared_root(root: &Path) -> Option<Cow<'_, str>> {
    let root = root.to_str()?;
    if root.is_empty() {
        return None;
    }
    if cfg!(windows) && root.contains('\\') {
        Some(Cow::Owned(root.replace('\\', "/")))
    } else {
        Some(Cow::Borrowed(root))
    }
}

fn shared_path<'a>(root: &str, raw: &'a str) -> Option<Cow<'a, str>> {
    let path = absolute_link(raw)?;
    let relative = path.strip_prefix(root)?.strip_prefix('/')?;
    let windows = drive_path(root);
    if relative.len() > MAX_PATH_BYTES
        || !relative
            .split('/')
            .all(|part| safe_shared_part(part, windows))
    {
        return None;
    }
    let prefix = path.len() - relative.len();
    Some(path_suffix(path, prefix))
}

fn absolute_link(raw: &str) -> Option<Cow<'_, str>> {
    if raw.len() > MAX_TARGET_BYTES
        || raw
            .chars()
            .any(|c| c.is_whitespace() || unsafe_char(c) || matches!(c, '?' | '#'))
    {
        return None;
    }
    let file_uri = raw
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("file://"));
    let value = if file_uri { &raw[7..] } else { raw };
    let rest = value.strip_prefix('/')?;
    if rest.starts_with('/') || (!file_uri && drive_path(rest)) {
        return None;
    }
    let path = decode(if file_uri && drive_path(rest) { rest } else { value })?;
    // A second round of percent decoding must never change an approved path.
    (!path.contains('%')).then_some(path)
}

fn drive_path(value: &str) -> bool {
    matches!(value.as_bytes(), [drive, b':', b'/', ..] if drive.is_ascii_alphabetic())
}

fn safe_shared_part(part: &str, windows: bool) -> bool {
    // Windows short names can disguise a hidden or sensitive component.
    (!windows || !part.contains('~')) && safe_part(part)
}

pub fn texts<'a>(stream: Option<&'a str>, rows: &'a [Message]) -> impl Iterator<Item = &'a str> {
    stream.into_iter().chain(
        rows.iter()
            .rev()
            .filter(|row| !row.is_reasoning())
            .take(MAX_SOURCE_ROWS)
            .filter(|row| !row.text.is_empty() && row.can_reference_files())
            .map(|row| row.text.as_str()),
    )
}

pub fn bounded_texts<'a>(
    texts: impl IntoIterator<Item = &'a str>,
) -> impl Iterator<Item = &'a str> {
    let mut remaining = MAX_SOURCE_BYTES;
    texts
        .into_iter()
        .take(MAX_SOURCE_ROWS)
        .filter(move |text| charge(&mut remaining, text.len()))
}

fn charge(remaining: &mut usize, bytes: usize) -> bool {
    let Some(left) = remaining.checked_sub(bytes) else {
        return false;
    };
    *remaining = left;
    true
}

/// Charge both limits to original replies. Parse each visible fragment
/// separately so two fragments cannot combine to authorize a new link.
pub fn saved_references(
    root: &Path,
    rows: &[Message],
    layout: &sessions::SavedLayout,
) -> References {
    let mut remaining = MAX_SOURCE_BYTES;
    let sources = layout
        .dialogue(rows)
        .take(MAX_SOURCE_ROWS)
        .filter_map(move |reply| {
            let texts = reply
                .iter()
                .rev()
                .filter(|row| !row.text.is_empty() && row.can_reference_files())
                .map(|row| row.text.as_str());
            let bytes = texts.clone().map(str::len).sum();
            charge(&mut remaining, bytes).then_some(texts)
        });
    references(root, sources.flatten())
}

fn references<'a>(root: &Path, texts: impl IntoIterator<Item = &'a str>) -> References {
    let mut result = References::default();
    scan(root, texts, |path| {
        if !result.0.contains(path) {
            result.0.insert(path.to_owned());
        }
        result.0.len() == MAX_REFERENCES
    });
    result
}

pub fn mentions<'a>(
    root: &Path,
    target: &RelativePath,
    texts: impl IntoIterator<Item = &'a str>,
) -> bool {
    scan(root, bounded_texts(texts), |path| path == target.0.as_str())
}

fn scan<'a>(
    root: &Path,
    texts: impl IntoIterator<Item = &'a str>,
    mut found: impl FnMut(&str) -> bool,
) -> bool {
    texts.into_iter().any(|text| {
        // Recognize exactly the same local study links the transcript displays.
        let rendered = crate::embeds::markdown(text);
        scan_inline(&rendered, |node, linked| {
            let candidate = |value: &str, uri, found: &mut dyn FnMut(&str) -> bool| {
                normalize(root, value, uri).is_some_and(|path| found(path.as_ref()))
            };
            match node {
                Inline::Link { href, .. } => candidate(href.as_ref(), true, &mut found),
                Inline::Code { text, path, .. } if !linked => {
                    // Code chips treat percent and hash as file name characters.
                    (*path || !text.contains(char::is_whitespace) && looks_like_path(text))
                        && candidate(text.strip_prefix('@').unwrap_or(text), false, &mut found)
                }
                Inline::Text(text) if !linked && text.contains('.') => text
                    .split(|c: char| {
                        c.is_whitespace()
                            || matches!(
                                c,
                                '"' | '\''
                                    | '`'
                                    | '('
                                    | ')'
                                    | '{'
                                    | '}'
                                    | '<'
                                    | '>'
                                    | '|'
                                    | ','
                                    | ';'
                                    | '='
                            )
                    })
                    .map(|word| {
                        word.trim_matches(['[', ']'])
                            .trim_end_matches(['.', '!', '?'])
                    })
                    .map(|word| word.strip_prefix('@').unwrap_or(word))
                    .any(|word| looks_like_path(word) && candidate(word, false, &mut found)),
                _ => false,
            }
        })
    })
}

fn any_link(text: &str, mut found: impl FnMut(&str, &[Inline<'_>]) -> bool) -> bool {
    scan_inline(text, |node, linked| {
        matches!(node, Inline::Link { href, content, internal: false, .. }
            if !linked && found(href, content))
    })
}

fn explicit_link(text: &str, href: &str, label: &[Inline<'_>]) -> bool {
    // The parser uses the same source slice for the label and destination
    // of automatic links. A bare file URI is not an explicit share marker.
    let [Inline::Text(label)] = label else {
        return true;
    };
    if !std::ptr::eq(href, label.as_ref()) {
        return true;
    }
    href.as_ptr()
        .addr()
        .checked_sub(text.as_ptr().addr())
        .and_then(|at| text.split_at_checked(at))
        .is_some_and(|(before, tail)| {
            before.ends_with('<') && tail.as_bytes().get(href.len()) == Some(&b'>')
        })
}

fn scan_inline(text: &str, mut found: impl FnMut(&Inline<'_>, bool) -> bool) -> bool {
    let markdown = stencil_markdown::parse(text, &Default::default());
    let mut stop = false;
    sessions::visit_blocks(&markdown.blocks, &mut |node, linked| {
        if !stop {
            stop = found(node, linked);
        }
    });
    stop
}

fn looks_like_path(value: &str) -> bool {
    let name = value.rsplit('/').next().unwrap_or(value);
    let file = without_line_suffix(without_position_fragment(name));
    (value.contains('/') || name.len() != file.len())
        && file.rsplit_once('.').is_some_and(|(stem, ext)| {
            !stem.is_empty()
                && (1..=12).contains(&ext.len())
                && ext.bytes().all(|byte| byte.is_ascii_alphanumeric())
                && ext.bytes().any(|byte| byte.is_ascii_alphabetic())
        })
}

/// Decodes a file link for display or copying, without checking access or
/// resolving it against a filesystem.
pub fn link_path(raw: &str) -> Option<Cow<'_, str>> {
    let path = path_from_target(raw, true)?;
    (!path.is_empty() && !path.chars().any(unsafe_char)).then_some(path)
}

fn path_from_target(raw: &str, uri: bool) -> Option<Cow<'_, str>> {
    if raw.len() > MAX_TARGET_BYTES || raw.trim() != raw || raw.chars().any(unsafe_char) {
        return None;
    }
    let file_uri = raw
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("file://"));
    let mut value = raw;
    if file_uri {
        value = &raw[7..];
        if !value.starts_with('/') {
            let (authority, _) = value.split_once('/')?;
            if !authority.eq_ignore_ascii_case("localhost") {
                return None;
            }
            value = &value[authority.len()..];
        }
    }
    let value = if uri || file_uri {
        value.split(['#', '?']).next()?
    } else {
        without_position_fragment(value)
    };
    let without_suffix = without_line_suffix(value);
    if !file_uri
        && let Some((scheme, _)) = value.split_once(':')
        && scheme.starts_with(|c: char| c.is_ascii_alphabetic())
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        && (without_suffix == value || !scheme.contains('.'))
    {
        return None;
    }
    let path = if uri || file_uri {
        decode(without_suffix)?
    } else {
        Cow::Borrowed(without_suffix)
    };

    // File URLs name paths on the hub, even on a Windows client.
    (!path.starts_with("//") && (!file_uri || path.starts_with('/'))).then_some(path)
}

fn normalize<'a>(root: &Path, raw: &'a str, uri: bool) -> Option<Cow<'a, str>> {
    let path = path_from_target(raw, uri)?;
    let mut relative = path.as_ref();
    if Path::new(relative).is_absolute() {
        relative = relative
            .strip_prefix(root.to_str()?.trim_end_matches('/'))?
            .strip_prefix('/')?;
    } else if let Some(stripped) = relative.strip_prefix("./") {
        relative = stripped;
    }
    if !safe_relative_path(relative, Access::Link) {
        return None;
    }
    let prefix = path.len() - relative.len();
    Some(path_suffix(path, prefix))
}

fn path_suffix(path: Cow<'_, str>, prefix: usize) -> Cow<'_, str> {
    match path {
        Cow::Borrowed(value) => Cow::Borrowed(&value[prefix..]),
        Cow::Owned(mut path) => {
            if prefix != 0 {
                path.drain(..prefix);
            }
            Cow::Owned(path)
        }
    }
}

fn without_position_fragment(value: &str) -> &str {
    if let Some((path, fragment)) = value.rsplit_once('#')
        && fragment
            .strip_prefix('L')
            .is_some_and(|tail| tail.starts_with(|c: char| c.is_ascii_digit()))
    {
        path
    } else {
        value
    }
}

fn without_line_suffix(value: &str) -> &str {
    let valid = |n: &str| {
        !n.is_empty()
            && n.len() <= 9
            && n.bytes().all(|b| b.is_ascii_digit())
            && n.bytes().any(|b| b != b'0')
    };
    let Some((prefix, last)) = value.rsplit_once(':') else {
        return value;
    };
    if valid(last) {
        if let Some((path, line)) = prefix.rsplit_once(':')
            && valid(line)
        {
            return path;
        }
        return prefix;
    }
    if last
        .split_once('-')
        .is_some_and(|(first, end)| valid(first) && valid(end))
    {
        return prefix;
    }
    value
}

fn decode(value: &str) -> Option<Cow<'_, str>> {
    if !value.contains('%') {
        return Some(Cow::Borrowed(value));
    }
    let mut input = value.bytes();
    let mut output = Vec::with_capacity(value.len());
    while let Some(byte) = input.next() {
        if byte == b'%' {
            let hi = char::from(input.next()?).to_digit(16)?;
            let lo = char::from(input.next()?).to_digit(16)?;
            let byte = (16 * hi + lo) as u8;
            if matches!(byte, b'/' | b'\\') {
                return None;
            }
            output.push(byte);
        } else {
            output.push(byte);
        }
    }
    String::from_utf8(output).ok().map(Cow::Owned)
}

fn unsafe_char(c: char) -> bool {
    c.is_control()
        || matches!(c, '\\' | '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

pub(crate) enum Access {
    Link,
    Explorer,
    InlineImage,
}

// Only directories under the workspace's .local are project lanes. Never
// expose the standard user installation, its state, or private material.
pub(crate) fn local_folder(folder: &str) -> bool {
    safe_part(folder)
        && ![
            "bin", "etc", "include", "lib", "lib64", "opt", "private", "sbin", "share", "state",
            "var",
        ]
        .iter()
        .any(|name| folder.eq_ignore_ascii_case(name))
}

pub(crate) fn safe_relative_path(relative: &str, access: Access) -> bool {
    if relative.len() > MAX_PATH_BYTES {
        return false;
    }
    // A generated candidate can contain private inputs alongside its output.
    // Accept only the output subtree, and only inside the artifact tree.
    if let Some(path) = relative.strip_prefix(".artifacts/") {
        let mut parts = path.split('/').peekable();
        while let Some(part) = parts.next() {
            if part == ".candidate" && parts.peek() == Some(&"output") {
                parts.next();
                if parts.peek().is_none() {
                    return false;
                }
            } else if !safe_part(part) {
                return false;
            }
        }
        return true;
    }
    if let Some(path) = relative.strip_prefix(".local/") {
        return !matches!(access, Access::InlineImage)
            && path.split_once('/').is_some_and(|(folder, rest)| {
                local_folder(folder) && rest.split('/').all(safe_part)
            });
    }
    relative.split('/').all(safe_part)
}

fn safe_part(part: &str) -> bool {
    if part.is_empty()
        || part.len() > 255
        || part.starts_with(['.', '~'])
        || part.ends_with('.')
        || part.trim() != part
        || part
            .chars()
            .any(|c| unsafe_char(c) || matches!(c, ':' | '<' | '>' | '"' | '|' | '?' | '*' | '$'))
    {
        return false;
    }
    let lower = if part.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(part.to_ascii_lowercase())
    } else {
        Cow::Borrowed(part)
    };
    let stem = lower.split('.').next().unwrap_or(&lower);
    let ext = lower.rsplit_once('.').map(|(_, ext)| ext);
    !matches!(
        stem,
        "credentials"
            | "secrets"
            | "passwords"
            | "shadow"
            | "id_dsa"
            | "id_ecdsa"
            | "id_ed25519"
            | "id_rsa"
            | "service-account"
            | "con"
            | "prn"
            | "aux"
            | "nul"
    ) && !stem
        .strip_prefix("com")
        .or_else(|| stem.strip_prefix("lpt"))
        .is_some_and(|n| {
            matches!(
                n,
                "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
            )
        })
        && !matches!(
            ext,
            Some("env" | "key" | "pem" | "ppk" | "p12" | "pfx" | "jks" | "keystore" | "kdbx")
        )
}

pub fn open_root(path: &Path) -> Option<Dir> {
    if !path.is_absolute() || path.parent().is_none() {
        return None;
    }
    // Open from the volume root so a replaced workspace or ancestor symlink
    // cannot redirect an approved root. Do not resolve a path supplied by a link.
    let volume = path.ancestors().last()?;
    let mut dir = Dir::open_ambient_dir(volume, ambient_authority()).ok()?;
    for part in path.strip_prefix(volume).ok()?.components() {
        let Component::Normal(part) = part else {
            return None;
        };
        dir = dir.open_dir_nofollow(part).ok()?;
    }
    Some(dir)
}

pub struct File {
    pub name: String,
    pub mime: &'static str,
    pub data: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum PreviewError {
    Unavailable,
    TooLarge,
}

/// The caller must verify that this path is referenced in the selected transcript.
pub fn read(root: &Path, relative: &RelativePath) -> Option<File> {
    preview(root, relative).ok()
}

/// The caller must verify that this path is referenced in the selected transcript.
pub fn preview(root: &Path, relative: &RelativePath) -> Result<File, PreviewError> {
    let root = open_root(root).ok_or(PreviewError::Unavailable)?;
    let bytes = preview_bytes(&root, relative.as_str(), Access::Link)?;
    Ok(File {
        name: file_name(relative.as_str()).to_owned(),
        mime: file_mime(&bytes),
        data: STANDARD.encode(bytes),
    })
}

pub(crate) fn preview_bytes(
    root: &Dir,
    relative: &str,
    access: Access,
) -> Result<Vec<u8>, PreviewError> {
    let (file, size) = confined_file(root, relative, MAX_FILE_BYTES as u64, access)?;
    let bytes = read_bounded(file, size).ok_or(PreviewError::Unavailable)?;
    if contains_credentials(&bytes) {
        return Err(PreviewError::Unavailable);
    }
    Ok(bytes)
}

fn file_name(relative: &str) -> &str {
    relative.rsplit('/').next().unwrap()
}

fn confined_file(
    root: &Dir,
    relative: &str,
    limit: u64,
    access: Access,
) -> Result<(cap_std::fs::File, usize), PreviewError> {
    if !safe_relative_path(relative, access) {
        return Err(PreviewError::Unavailable);
    }
    let (parent, name) =
        sessions::project_parent(root, relative).ok_or(PreviewError::Unavailable)?;
    let parent = parent.as_ref().unwrap_or(root);
    let size = sessions::regular_file_size(parent, name).ok_or(PreviewError::Unavailable)?;
    if size as u64 > limit {
        return Err(PreviewError::TooLarge);
    }
    let file = sessions::open_regular_file(parent, name, size).ok_or(PreviewError::Unavailable)?;
    Ok((file, size))
}

// Caller supplies a validated single component. Git rules are inputs, not preview data.
pub(crate) fn bounded_file(parent: &Dir, name: &str, limit: u64) -> Option<Vec<u8>> {
    let size = sessions::regular_file_size(parent, name)?;
    if size > MAX_FILE_BYTES || size as u64 > limit {
        return None;
    }
    read_bounded(sessions::open_regular_file(parent, name, size)?, size)
}

fn read_bounded(file: cap_std::fs::File, size: usize) -> Option<Vec<u8>> {
    let mut bytes = Vec::with_capacity(size + 1);
    file.take((size + 1) as u64).read_to_end(&mut bytes).ok()?;
    (bytes.len() == size).then_some(bytes)
}

pub(crate) fn file_mime(bytes: &[u8]) -> &'static str {
    ["image/png", "image/jpeg", "image/gif", "image/webp"]
        .into_iter()
        .find(|mime| sessions::image_bytes_match(mime, bytes))
        .unwrap_or_else(|| {
            if !bytes.contains(&0) && std::str::from_utf8(bytes).is_ok() {
                "text/plain"
            } else {
                "application/octet-stream"
            }
        })
}

const PRIVATE_KEY: &[u8] = b" PRIVATE KEY-----";
const DEVICE_PREFIX: &[u8] = b"ompdevice";
const DEVICE_HEX: usize = 64;

struct CredentialScanner {
    tokens: [Option<memmem::Finder<'static>>; 2],
}

impl CredentialScanner {
    fn new() -> Self {
        Self {
            tokens: ["OMP_BRIDGE_TOKEN", "OMP_HUB_TOKEN"].map(|name| {
                let token = std::env::var(name).ok()?;
                (!token.is_empty()).then(|| memmem::Finder::new(token.as_bytes()).into_owned())
            }),
        }
    }

    fn overlap(&self) -> usize {
        self.tokens
            .iter()
            .flatten()
            .map(|finder| finder.needle().len())
            .chain([PRIVATE_KEY.len(), DEVICE_PREFIX.len() + DEVICE_HEX])
            .max()
            .unwrap()
            - 1
    }

    fn contains(&self, bytes: &[u8]) -> bool {
        memmem::find(bytes, PRIVATE_KEY).is_some()
            || self
                .tokens
                .iter()
                .flatten()
                .any(|f| f.find(bytes).is_some())
            || memmem::find_iter(bytes, DEVICE_PREFIX).any(|i| {
                let start = i + DEVICE_PREFIX.len();
                bytes
                    .get(start..start + DEVICE_HEX)
                    .is_some_and(|suffix| suffix.iter().all(u8::is_ascii_hexdigit))
            })
    }
}

pub(crate) fn contains_credentials(bytes: &[u8]) -> bool {
    CredentialScanner::new().contains(bytes)
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        path::PathBuf,
        sync::atomic::{AtomicUsize, Ordering},
    };

    use super::*;

    #[test]
    fn sent_files_require_a_complete_single_batch_and_keep_queue_numbering() {
        let first = "local://upload-a12BCD/1-résumé_試.md";
        let last = "local://upload-a12BCD/4-sword.GLB";
        let files = format!("{first}\n{last}");
        let body = "Attached files:\nexample";
        let prompt = format!("{body}\n\nAttached files:\n{files}");
        assert_eq!(sent_attachments(&prompt), Some((body, files.as_str())));
        assert_eq!(upload_name(first), Some("résumé_試.md"));
        assert_eq!(upload_path(last).unwrap().as_str(), "upload-a12BCD/4-sword.GLB");
        for invalid in [
            "", "local://notes.glb", "local://upload-abcdef/1-../x.glb",
            "local://upload-abcdef/1-a%2fb.glb", "local://upload-abcdef/5-a.glb",
            "local://upload-abcdef/1-a.glb?x", "local://upload-abcdef/1-key.pem",
            "local://upload-a12BCD/1-other.csv", "local://upload-abcdef/2-other.csv",
            "```",
        ] {
            let prompt = format!("Attached files:\n{first}\n{invalid}\n");
            assert!(sent_attachments(&prompt).is_none(), "{invalid}");
        }
    }

    #[test]
    fn task_documents_decode_once_and_stay_below_the_session_root() {
        for (uri, expected) in [
            ("local://Plan.md", "Plan.md"),
            ("local://v2/Review%20notes.md:4-8", "v2/Review notes.md"),
            ("local://notes%2520old.md#L4", "notes%20old.md"),
        ] {
            assert_eq!(task_document(uri).as_deref(), Some(expected));
        }
        for uri in [
            "local://", "local:///etc/file", "local://../other", "local://x/%2e%2e/y",
            "local://%2fetc/file", "local://x%5cy", "local://bad%zz", "local://.env",
            "local://.local/team/private", "local://a/secret.key", "local://C:/file",
            "file:///etc/file", "local://a.md?query", "local://a%00.md",
        ] {
            assert_eq!(task_document(uri), None, "{uri}");
        }
    }

    #[test]
    fn file_locations_resolve_only_lexical_workspace_paths() {
        let root = Path::new("/workspace");
        for raw in [
            "src/lib.rs",
            "./src/lib.rs:2",
            "src/lib.rs:2:5",
            "src/lib.rs:2-5",
            "/workspace/src/lib.rs#L2C5",
            "file:///workspace/src/lib.rs#L2-L5",
            "file://LOCALHOST/workspace/src/lib.rs",
            "src/lib.rs?ref=main#L2",
        ] {
            assert_eq!(target(root, raw).unwrap().0, "src/lib.rs", "{raw}");
        }
        for raw in [
            "../other",
            "src/../lib.rs",
            "/elsewhere/src/lib.rs",
            "/workspace2/src/lib.rs",
            "/workspace/./src/lib.rs",
            "/workspace/src//lib.rs",
            "./src/.git/config",
            ".artifacts",
            ".artifacts/",
            ".artifacts//report.md",
            ".artifacts-other/chart.png",
            "sub/.artifacts/chart.png",
            ".artifacts/.git/config",
            ".artifacts/run/.candidate/input/map.png",
            ".artifacts/run/.candidate/output/.env",
            ".artifacts/run/.candidate/output/../map.png",
            ".artifacts/run/.candidate/output",
            "run/.candidate/output/map.png",
            ".artifacts/%2e%2e/outside.txt",
            ".artifacts/nested/%2Eenv",
            ".artifacts/nested/credentials.json",
            ".artifacts/nested/key.pem",
            ".local/handoffs",
            ".local/handoffs/",
            ".local/private/report.md",
            ".local/State/app/config.json",
            ".local/bin/command",
            ".local/docs/.env",
            ".local/docs/%2e%2e/share/file",
            ".local/docs/credentials.json",
            ".local/handoffs//report.md",
            ".local/handoffs/.artifacts/report.md",
            ".local/handoffs/%2e%2e/share/private.txt",
            ".local/handoffs/sub/%2eenv",
            ".local/artifacts/credentials.json",
            ".local/artifacts/sub/key.pem",
            ".local/share/report.md",
            "sub/.local/handoffs/report.md",
            "src/%2Eenv",
            "src%2flib.rs",
            "src/lib%00.rs",
            "src/%FF.rs",
            "file://remote/workspace/src/lib.rs",
            "file:src/lib.rs",
            "https://web.test/src/lib.rs",
            "http:2",
            "src/credentials.json",
            "secret.PEM",
            "AUX.txt",
            "src/forged\u{202e}txt",
            "#L2",
        ] {
            assert!(target(root, raw).is_none(), "{raw}");
        }
        assert_eq!(
            target(root, "report%20%23%25.txt").unwrap().0,
            "report #%.txt"
        );
    }

    #[test]
    fn share_markers_name_only_safe_absolute_output_folders() {
        for (raw, folder) in [
            ("/var/tmp/Render%20Set/#share", "/var/tmp/Render Set"),
            ("FILE:///var/tmp/r%C3%A9sum%C3%A9/#share", "/var/tmp/résumé"),
            ("file:///D:/renders/output/#share", "D:/renders/output"),
            (
                "/work/run/.artifacts/exports/#share",
                "/work/run/.artifacts/exports",
            ),
            (
                "/work/.artifacts/run/.candidate/output/#share",
                "/work/.artifacts/run/.candidate/output",
            ),
            (
                "/tmp/run/.candidate/output/maps/#share",
                "/tmp/run/.candidate/output/maps",
            ),
        ] {
            assert_eq!(share_folder(raw).as_deref(), Some(folder), "{raw}");
        }
        for raw in [
            "#share",
            "/#share",
            "/tmp/#share",
            "tmp/renders/#share",
            "./tmp/renders/#share",
            "/tmp/renders#share",
            "/tmp/renders/#SHARE",
            "/tmp/renders/#share?ref=main",
            "/tmp/renders/?ref=main/#share",
            "/tmp/render set/#share",
            "/tmp/renders//#share",
            "/tmp/./renders/#share",
            "/tmp/%2e%2e/renders/#share",
            "/tmp/%252e%252e/renders/#share",
            "/tmp/ren%2Fders/#share",
            "/tmp/ren%5Cders/#share",
            "/tmp/ren\\ders/#share",
            "/tmp/%FF/#share",
            "/tmp/%00/#share",
            "/tmp/render%20/#share",
            "/tmp/re%0Anders/#share",
            "/tmp/forged\u{202e}txt/#share",
            "/tmp/.local/output/#share",
            "/tmp/.git/output/#share",
            "/tmp/secrets/output/#share",
            "/tmp/key.pem/output/#share",
            "/tmp/.artifacts/#share",
            "/tmp/.artifacts/.candidate/#share",
            "/tmp/.artifacts/.candidate/input/#share",
            "/tmp/.artifacts/.candidate/private/output/#share",
            "/tmp/.candidate/output/.private/#share",
            "//server/renders/#share",
            "file:/tmp/renders/#share",
            "file://localhost/tmp/renders/#share",
            "file:////server/renders/#share",
            "https://example.com/tmp/renders/#share",
            "file:///D:/#share",
            "file:///D:/renders/#share",
            "file:///D:/renders/aux.txt/#share",
            "file:///D:/RENDER~1/output/#share",
            "file:///D:/renders/output:stream/#share",
            "file:///D%3A/renders/output/#share",
            "/D:/renders/output/#share",
        ] {
            assert!(share_folder(raw).is_none(), "{raw}");
        }
    }

    #[test]
    fn shared_files_must_be_strict_descendants_with_safe_names() {
        let root = Path::new("/srv/Render Set");
        for raw in [
            "/srv/Render%20Set/nested/export.png",
            "file:///srv/Render%20Set/nested/export.png",
        ] {
            assert_eq!(
                shared_target(root, raw).unwrap().as_str(),
                "nested/export.png",
                "{raw}"
            );
        }
        for raw in [
            "nested/export.png",
            "./nested/export.png",
            "/srv/Render%20Set",
            "/srv/Render%20Set/",
            "/srv/Render%20Set//export.png",
            "/srv/Render%20Sets/export.png",
            "/srv/render%20set/export.png",
            "/srv/Render%20Set/nested/./export.png",
            "/srv/Render%20Set/nested/%2e%2e/export.png",
            "/srv/Render%20Set/../private/export.png",
            "/srv/Render%20Set/nested%2fexport.png",
            "/srv/Render%20Set/nested%5cexport.png",
            "/srv/Render%20Set/nested%255cexport.png",
            "/srv/Render%20Set/nested/.env",
            "/srv/Render%20Set/nested/credentials.json",
            "/srv/Render%20Set/nested/certificate.PEM",
            "/srv/Render%20Set/nested/.private/export.png",
            "/srv/Render%20Set/.artifacts/sibling/export.png",
            "/srv/Render%20Set/export.png#L2",
            "/srv/Render%20Set/export.png?raw=1",
            "/srv/Render%20Set/export.png:2",
            "file://localhost/srv/Render%20Set/export.png",
        ] {
            assert!(shared_target(root, raw).is_none(), "{raw}");
        }
        assert!(shared_target(Path::new(""), "/tmp/export.png").is_none());
        let root = Path::new("D:/render/output");
        assert_eq!(
            shared_target(root, "file:///D:/render/output/frame%201.png")
                .unwrap()
                .as_str(),
            "frame 1.png"
        );
        for raw in [
            "file:///C:/render/output/frame.png",
            "file:///D:/render/output/.hidden/frame.png",
            "file:///D:/render/output/SECRET~1.png",
            "file:///D:/render/output/frame.png%3Astream",
        ] {
            assert!(shared_target(root, raw).is_none(), "{raw}");
        }
    }

    #[test]
    fn only_a_published_absolute_link_names_a_shared_file() {
        let root = Path::new("/tmp/shared");
        let path = shared_target(root, "/tmp/shared/nested/a%20b.png").unwrap();
        assert!(mentions_shared(
            root,
            &path,
            [
                "[Other](/tmp/shared/nested/other.png)",
                "> [Photo][frame]\n\n[frame]: file:///tmp/shared/nested/a%20b.png",
            ]
        ));
        for text in [
            "[Relative](nested/a%20b.png)",
            "[Same name elsewhere](/tmp/other/nested/a%20b.png)",
            "[Longer destination](/tmp/shared/nested/a%20b.png.old)",
            "[Visible label /tmp/shared/nested/a%20b.png](/tmp/other/file.png)",
            "/tmp/shared/nested/a%20b.png",
            "`[Photo](/tmp/shared/nested/a%20b.png)`",
            "![Photo](/tmp/shared/nested/a%20b.png)",
            "```\n[Photo](/tmp/shared/nested/a%20b.png)\n```",
        ] {
            assert!(!mentions_shared(root, &path, [text]), "{text}");
        }
    }

    #[test]
    fn sharing_requires_a_rendered_markdown_link_to_the_exact_folder() {
        let folder = "/tmp/Render Set";
        for text in [
            "[Share renders](/tmp/Render%20Set/#share)",
            "[Share renders][offer]\n\n[offer]: file:///tmp/Render%20Set/#share",
            "<file:///tmp/Render%20Set/#share>",
            "[file:///tmp/Render%20Set/#share](file:///tmp/Render%20Set/#share)",
        ] {
            assert!(mentions_folder(text, folder), "{text}");
        }
        for text in [
            "[Share elsewhere](/tmp/Render%20Sets/#share)",
            "[Share a child](/tmp/Render%20Set/nested/#share)",
            "[Share elsewhere](/tmp/Render%20Set/../Render%20Set/#share)",
            "[Share](/tmp/Render%20Set/#L1)",
            "/tmp/Render%20Set/#share",
            "file:///tmp/Render%20Set/#share",
            "[Other](https://example.com) and file:///tmp/Render%20Set/#share",
            "![Share renders](/tmp/Render%20Set/#share)",
            "`[Share renders](/tmp/Render%20Set/#share)`",
            "```md\n[Share renders](/tmp/Render%20Set/#share)\n```",
            "<!-- [Share renders](/tmp/Render%20Set/#share) -->",
            "[unused]: /tmp/Render%20Set/#share",
        ] {
            assert!(!mentions_folder(text, folder), "{text}");
        }
        assert!(mentions_folder(
            "[Share](file:///D:/renders/output/#share)",
            "D:/renders/output"
        ));
    }

    #[test]
    fn interactive_study_grants_only_the_displayed_file() {
        let root = Path::new("/workspace");
        let source = r#"<iframe src=".artifacts/arm/first-lift.html" title="Crane Yard"></iframe>"#;
        let path = target(root, ".artifacts/arm/first-lift.html#omp-interactive").unwrap();
        assert!(mentions(root, &path, [source]));
        assert!(references(root, [source]).contains(&path));
        assert!(!mentions(
            root,
            &path,
            [&*format!("```html\n{source}\n```")]
        ));
        assert!(!mentions(
            root,
            &target(root, ".artifacts/arm/second.html").unwrap(),
            [source]
        ));
    }

    #[test]
    fn artifact_source_chips_and_image_links_match_the_exact_workspace_file() {
        let dir = Scratch::new();
        let root = &dir.0;
        let path = ".artifacts/reconstruction/move-extensions/assets.import/processing.cppm";
        let image = ".artifacts/reviewer-captures-7qymgC/captures.png";
        fs::create_dir_all(root.join(path).parent().unwrap()).unwrap();
        fs::write(root.join(path), "export module processing;").unwrap();
        let markdown = format!("- `{path}:258`\n\n[Capture](./{image})");
        let refs = references(root, [markdown.as_str()]);
        for raw in [
            format!("{path}:258"),
            format!("{}/{path}#L258", root.display()),
            format!("file://{}/{path}:258", root.display()),
        ] {
            let location = target(root, &raw).unwrap();
            assert!(refs.contains(&location));
            assert!(mentions(root, &location, [markdown.as_str()]));
            let file = read(root, &location).unwrap();
            assert_eq!(file.name, "processing.cppm");
            assert_eq!(
                STANDARD.decode(file.data).unwrap(),
                b"export module processing;"
            );
        }
        assert!(refs.contains(&target(root, image).unwrap()));
        assert!(!refs.contains(&target(root, ".artifacts/unlinked.png").unwrap()));
    }

    #[test]
    fn local_outputs_require_the_exact_link_and_never_auto_load() {
        let dir = Scratch::new();
        let root = &dir.0;
        let handoff = ".local/handoffs/game-api/platform/candidate.md";
        let image = ".local/artifacts/chart.png";
        let study = ".local/migration-plan/working/06/art-pipeline.md";
        let text = format!("[Draft]({handoff}) and `{image}` and [Study]({study})");
        let refs = references(root, [text.as_str()]);
        for path in [handoff, image, study] {
            let file = root.join(path);
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(file, "draft").unwrap();
            let link = target(root, &format!("./{path}#L1")).unwrap();
            assert!(refs.contains(&link));
            assert!(mentions(root, &link, [text.as_str()]));
            assert_eq!(
                STANDARD.decode(read(root, &link).unwrap().data).unwrap(),
                b"draft"
            );
        }
        assert!(!refs.contains(&target(root, "game-api/platform/candidate.md").unwrap()));
        assert!(!refs.contains(&target(root, ".local/handoffs/chart.png").unwrap()));
        assert!(!refs.contains(&target(root, ".local/migration-plan/other.md").unwrap()));
        assert!(!sessions::is_saved_image_source(".local/docs/chart.png"));
        let dir = open_root(root).unwrap();
        let mut download = Download::prepare(&dir, study, || false).unwrap();
        assert_eq!(
            download.chunk(&dir, study, 0).unwrap(),
            STANDARD.encode(b"draft")
        );
        assert!(!sessions::is_saved_image_source(image));
        assert!(!sessions::is_saved_image_source(
            "./.local/handoffs/chart.png"
        ));
    }

    #[test]
    fn only_rendered_links_and_file_references_authorize_reads() {
        let root = Path::new("/workspace");
        let markdown = r#"
- [Design][doc]
- [Exact](file:///workspace/notes/a%20b.txt)
- Look at `source/stuff.rs` and src/lib.rs:12:5.
- `docs/report#%.md` is useful.
- [source/visible-label.rs](https://example.com/source/remote.rs)
- ![Not a file link](source/image.png)
- `[Not a link](source/code.rs)`
- source/lib.rs.backup
- [Another](../other.rs)

[doc]: /workspace/doc/design.md#L10

<!-- [Private](source/comment.rs) -->

~~~markdown
[Not shown](source/fenced.rs)
~~~
"#;
        let set = references(root, [markdown]);
        for raw in [
            "doc/design.md",
            "notes/a%20b.txt",
            "source/stuff.rs#L3",
            "src/lib.rs",
            "docs/report%23%25.md",
        ] {
            let path = target(root, raw).unwrap();
            assert!(set.contains(&path), "{raw}");
            assert!(mentions(root, &path, [markdown]), "{raw}");
        }
        for raw in [
            "source/remote.rs",
            "source/visible-label.rs",
            "source/image.png",
            "source/code.rs",
            "source/lib.rs",
            "other.rs",
            "source/comment.rs",
            "source/fenced.rs",
        ] {
            assert!(
                !mentions(root, &target(root, raw).unwrap(), [markdown]),
                "{raw}"
            );
        }
    }

    struct Scratch(PathBuf);

    impl Scratch {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let path = fs::canonicalize(std::env::temp_dir())
                .unwrap()
                .join(format!(
                    "omp-files-{}-{}",
                    std::process::id(),
                    NEXT.fetch_add(1, Ordering::Relaxed)
                ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn bounded_file_read_denies_aliases_and_credentials_and_labels_data_safely() {
        let dir = Scratch::new();
        let root = dir.0.join("workspace");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("read me.txt"), "Text").unwrap();
        fs::write(
            root.join("page.html"),
            "<script>console.log('unsafe')</script>",
        )
        .unwrap();
        fs::write(
            root.join("secret.txt"),
            "-----BEGIN OPENSSH PRIVATE KEY-----\\ncontents",
        )
        .unwrap();
        fs::write(root.join("archive.dat"), [0x00, 0xff]).unwrap();
        fs::write(root.join("empty.txt"), b"").unwrap();
        fs::File::create(root.join("large.bin"))
            .unwrap()
            .set_len(MAX_FILE_BYTES as u64 + 1)
            .unwrap();
        fs::write(dir.0.join("outside.txt"), "Outside").unwrap();
        fs::hard_link(dir.0.join("outside.txt"), root.join("hard.txt")).unwrap();

        let read = |raw| read(&root, &target(&root, raw).unwrap());
        let normal = read("read%20me.txt").unwrap();
        assert_eq!(
            (normal.name.as_str(), normal.mime, normal.data.as_str()),
            ("read me.txt", "text/plain", "VGV4dA==")
        );
        assert_eq!(read("empty.txt").unwrap().data, "");
        assert_eq!(read("page.html").unwrap().mime, "text/plain");
        assert_eq!(
            read("archive.dat").unwrap().mime,
            "application/octet-stream"
        );
        for name in ["secret.txt", "large.bin", "hard.txt", "absent.txt"] {
            assert!(read(name).is_none(), "{name}");
        }
        assert!(matches!(
            preview(&root, &target(&root, "large.bin").unwrap()),
            Err(PreviewError::TooLarge)
        ));
        assert!(matches!(
            preview(&root, &target(&root, "secret.txt").unwrap()),
            Err(PreviewError::Unavailable)
        ));
        let workspace = open_root(&root).unwrap();
        assert!(matches!(
            Download::prepare(&workspace, "hard.txt", || false),
            Err(DownloadError::Unavailable)
        ));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            symlink(dir.0.join("outside.txt"), root.join("sym.txt")).unwrap();
            symlink(&dir.0, root.join("dir-link")).unwrap();
            let alias = dir.0.join("workspace-link");
            symlink(&root, &alias).unwrap();
            assert!(read("sym.txt").is_none());
            assert!(read("dir-link/outside.txt").is_none());
            for path in ["sym.txt", "dir-link/outside.txt"] {
                assert!(matches!(
                    Download::prepare(&workspace, path, || false),
                    Err(DownloadError::Unavailable)
                ));
            }
            assert!(super::read(&alias, &target(&alias, "read%20me.txt").unwrap()).is_none());
            assert!(
                super::read(
                    &alias.join("dir-link"),
                    &target(&alias.join("dir-link"), "outside.txt").unwrap()
                )
                .is_none()
            );
        }
    }
}
