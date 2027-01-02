use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom};
use std::iter::Peekable;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

// Use the same canonical representation as managed store authorization and
// revision checks. Never normalize an untrusted spelling before comparing it.
#[cfg(windows)]
use crate::windows_host::canonicalize;
#[cfg(not(windows))]
use std::fs::canonicalize;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use cap_fs_ext::{DirExt, FollowSymlinks, MetadataExt, OpenOptionsFollowExt};
use cap_std::{
    ambient_authority,
    fs::{Dir, OpenOptions},
};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use stencil_markdown::{
    Block, Cell, Inline,
    markup::{self, Element},
};

pub const MAX_TRANSCRIPT_IMAGE_BYTES: usize = 6 * 1024 * 1024;
pub const IMAGE_SIZE_LIMIT: &str =
    "Image not shown: the conversation image size limit was reached.";

// A separate image frame has room for just the raster and its ticket. Keep
// the smaller snapshot allowance for chat, history and inline attachments.
pub const MAX_OFFER_BYTES: usize = crate::protocol::MAX_BYTES - 1024;
const OFFER_METADATA_BYTES: usize = 512 * 1024;
const MAX_IMAGE_SOURCE_BYTES: usize = 1024;
const MAX_MARKDOWN_SCAN_BYTES: usize = 8 * 1024 * 1024;
const BLOB_SCHEME: &str = "blob:sha256:";

const MAX_SAVED_REASONING_BYTES: usize = 512 * 1024;
const MAX_SAVED_REASONING_ROWS: usize = 64;
const OVERSIZED_REASONING: &str =
    "This block exceeds the saved preview. Resume the session to read it in history.";

const MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;
const COMPACTED: &str = "Compacted";
const ASSISTANT_ERROR: &str = "assistantError";
const COMPANION_TURN_FAILURE: &str = "companion-turn-failure";
// Keep these fixed strings in sync with the CLI's Companion failure categories.
const FAILURE_TEXTS: &[(&str, &str)] = &[
    (
        "accountPolicy",
        "The provider restricted access to this model or account.",
    ),
    ("authentication", "The provider denied access."),
    ("blocked", "The provider blocked the request."),
    (
        "cyber",
        "The provider flagged a possible cybersecurity risk. Review the request.",
    ),
    (
        "safety",
        "The provider declined the request under its content policy.",
    ),
    ("connection", "The connection to the provider failed."),
    (
        "contextLength",
        "The conversation exceeded the model's context limit.",
    ),
    ("empty", "The provider returned an empty response."),
    (
        "outputLimit",
        "The assistant reached the model's output limit.",
    ),
    ("payload", "The request exceeded the provider's size limit."),
    ("rateLimit", "The provider rate limit was reached."),
    (
        "rateLimitExhausted",
        "The provider still limits requests after three retries. Try again later.",
    ),
    (
        "stopped",
        "The assistant stopped before finishing the reply.",
    ),
    ("timeout", "The provider request timed out."),
    ("unavailable", "The provider was unavailable."),
    ("usageLimit", "The provider usage limit was reached."),
];
const FAILED_REPLY: &str = "The assistant could not finish the reply.";

const MAX_TODO_LINKS: usize = 16;
const MAX_TODO_LINK_BYTES: usize = 64 * 1024;
const MAX_TOOL_ID_BYTES: usize = 256;
const MAX_TODO_LABEL_BYTES: usize = 1024;
const MAX_TODO_LABEL_SOURCE_BYTES: usize = 128 * 1024;

/// Sources map to raster data URLs or opaque offers for a separate image frame.
/// Share the encoded bytes across reader snapshots and the decode queue.
pub type MarkdownImages = BTreeMap<String, Arc<str>>;
pub const IMAGE_OFFER: &str = "omp-image:";
mod rasters;
pub use rasters::{ATTACHMENT, IMAGE_STREAM, Raster, Snapshot, attachment_hash, image_offer};

#[derive(Clone, Debug)]
pub struct Session {
    pub title: String,
    pub project: String,
    pub path: PathBuf,
    pub id: String,
    created: String,
    modified: SystemTime,
    blobs: Option<Arc<Path>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Tool {
    pub id: String,
    pub name: String,
    pub failed: bool,
    pub target: String,
    pub intent: String,
    /// Counterpart recorded at IRC delivery. Never infer a session from a process ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chat: Option<String>,
    #[serde(rename = "todoOp", skip_serializing_if = "Option::is_none")]
    pub todo_op: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub handoff: Option<HandoffActivity>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approval: Option<ApprovalReceipt>,
}

/// The outcome of an automatic review. Display only; it grants no authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalReceipt {
    pub reviewer: String,
    pub justification: String,
    pub instructions: Vec<String>,
    pub approved: bool,
}

/// Compact transcript metadata, separate from the full task and its replies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct HandoffActivity {
    pub action: String,
    pub requests: Vec<HandoffRequest>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct HandoffRequest {
    pub id: String,
    pub title: String,
    pub kind: String,
    pub status: String,
    pub waiting: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(from = "WireMessage<String, Tool>")]
pub struct Message {
    /// Source journal entry, shared by the visible parts of one message.
    pub entry_id: Option<String>,
    pub role: String,
    pub text: String,
    pub tool: Option<Tool>,
    /// Unix milliseconds. For replies, the completion time or a legacy source timestamp.
    pub timestamp: Option<i64>,
}

// Old hubs scan all message text for file links, and old readers render unknown
// roles as Markdown. Keep display-only text in a field both will ignore.
#[derive(Serialize, Deserialize)]
struct WireMessage<S, T> {
    #[serde(rename = "entryId", skip_serializing_if = "Option::is_none")]
    entry_id: Option<S>,
    role: S,
    text: S,
    #[serde(rename = "reasoningText", skip_serializing_if = "Option::is_none")]
    reasoning_text: Option<S>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tool: Option<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    timestamp: Option<i64>,
}

impl Serialize for Message {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let reasoning = self.is_display_only();
        WireMessage {
            entry_id: self.entry_id.as_deref(),
            role: self.role.as_str(),
            text: if reasoning { "" } else { &self.text },
            reasoning_text: reasoning.then_some(self.text.as_str()),
            tool: self.tool.as_ref(),
            timestamp: self.timestamp,
        }
        .serialize(serializer)
    }
}

impl From<WireMessage<String, Tool>> for Message {
    fn from(row: WireMessage<String, Tool>) -> Self {
        let mut message = Self {
            entry_id: row.entry_id.filter(|id| valid_entry_id(id)),
            role: row.role,
            text: row.text,
            tool: row.tool,
            timestamp: row.timestamp.filter(|n| (1..=MAX_SAFE_INTEGER).contains(n)),
        };
        // Older terminals delivered summaries in the ordinary text field.
        if message.role == "compactionSummary" {
            message.text = COMPACTED.into();
        } else if message.role == "custom" && legacy_shake_marker(&message.text) {
            message.role = "compaction".into();
        } else if message.role == ASSISTANT_ERROR
            && message.text != FAILED_REPLY
            && !FAILURE_TEXTS.iter().any(|&(_, text)| text == message.text)
        {
            message.text = FAILED_REPLY.into();
        } else if message.role == "toolResult"
            && message.tool.as_ref().is_some_and(|tool| {
                tool.id.is_empty()
                    && !tool.failed
                    && tool.name == "steer"
                    && tool.intent == "Steered"
            })
        {
            // Existing bridges encode display-only provider activity as id-less tools.
            message.role = "providerSteer".into();
            message.tool = None;
        } else if message.is_display_only()
            && let Some(body) = row.reasoning_text
        {
            message.text = body;
        }
        message
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TodoPhase {
    pub name: String,
    pub tasks: Vec<Todo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Todo {
    pub content: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub links: Option<TodoLinks>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct TodoLinks {
    #[serde(rename = "elapsedMs", skip_serializing_if = "Option::is_none")]
    pub elapsed_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registered: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub starts: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub completed: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub agents: Vec<String>,
}

#[derive(Default)]
pub struct Conversation {
    pub messages: Vec<Message>,
    pub saved_replies: Vec<[usize; 2]>,
    /// Inclusive raw row spans for typed image attachments from one user send.
    pub saved_albums: Vec<[usize; 2]>,
    pub todos: Vec<TodoPhase>,
    pub images: MarkdownImages,
    pub snapshots: HashMap<String, Arc<Snapshot>>,
    pub project_root: Option<PathBuf>,
    pub layout: SavedLayout,
}

/// Pairs of (first fragment, continuation) for replies split around retained
/// reasoning. Never infer these boundaries from adjacent assistant roles.
#[derive(Default)]
pub struct SavedLayout {
    splits: Vec<(usize, usize)>,
}

impl SavedLayout {
    fn record(&mut self, rows: &[Message], start: usize) {
        if rows.len() - start < 3 {
            return;
        }
        let mut parts = (start..rows.len()).filter(|&i| !rows[i].is_reasoning());
        if let Some(first) = parts.next() {
            self.splits.extend(parts.map(|i| (first, i)));
        }
    }

    /// Newest first. A split reply includes its intervening reasoning rows;
    /// callers must select only the fragments they can display as Markdown.
    pub(crate) fn dialogue<'a>(
        &'a self,
        rows: &'a [Message],
    ) -> impl Iterator<Item = &'a [Message]> {
        let mut parts = self.splits.iter().rev().peekable();
        let mut end = rows.len();
        std::iter::from_fn(move || {
            while end > 0 && rows[end - 1].is_reasoning() {
                end -= 1;
            }
            let last = end.checked_sub(1)?;
            let mut first = last;
            while let Some(&(start, _)) = parts.next_if(|&&(_, part)| part >= first) {
                first = start;
            }
            end = first;
            Some(&rows[first..=last])
        })
    }

    /// Restore the original dialogue in place if the richer snapshot did not fit.
    pub fn remove_reasoning(
        &mut self,
        rows: &mut Vec<Message>,
        replies: &mut Vec<[usize; 2]>,
        albums: &mut [[usize; 2]],
    ) {
        for &(first, part) in &self.splits {
            let (prefix, rest) = rows.split_at_mut(part);
            prefix[first].text.push_str(&rest[0].text);
        }
        let mut parts = self.splits.drain(..).peekable();
        let mut reply_ranges = replies.iter_mut().peekable();
        let mut album_ranges = albums.iter_mut().peekable();
        let (mut index, mut kept) = (0, 0usize);
        rows.retain(|row| {
            let continuation = parts.next_if(|&(_, part)| part == index).is_some();
            let keep = !continuation && !row.is_reasoning();
            // A merged continuation belongs to the preceding retained text row.
            let new_index = kept - usize::from(continuation);
            remap_saved_range(&mut reply_ranges, index, new_index);
            remap_saved_range(&mut album_ranges, index, new_index);
            kept += usize::from(keep);
            index += 1;
            keep
        });
        replies.retain(|&[first, last]| first < last || rows[first].role == "image");
    }
}

fn remap_saved_range<'a>(
    ranges: &mut Peekable<impl Iterator<Item = &'a mut [usize; 2]>>,
    index: usize,
    new_index: usize,
) {
    if let Some(range) = ranges.peek_mut() {
        if range[0] == index {
            range[0] = new_index;
        }
        if range[1] == index {
            range[1] = new_index;
            ranges.next();
        }
    }
}

fn valid_entry_id(id: &str) -> bool {
    (1..=128).contains(&id.len())
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
}

fn source_id(record: &Value) -> Option<&str> {
    record["id"].as_str().filter(|id| valid_entry_id(id))
}

impl Message {
    pub fn is_tool(&self) -> bool {
        matches!(self.role.as_str(), "toolCall" | "toolResult")
    }

    pub fn is_reasoning(&self) -> bool {
        matches!(self.role.as_str(), "reasoning" | "reasoningSummary")
    }

    fn is_display_only(&self) -> bool {
        self.is_reasoning() || matches!(self.role.as_str(), "providerApproval" | "providerSteer")
    }

    // Only chat Markdown can cause image loads or authorize a file preview.
    pub fn can_reference_files(&self) -> bool {
        !self.is_tool()
            && !matches!(
                self.role.as_str(),
                "image" | "compaction" | "compactionSummary" | ASSISTANT_ERROR
            )
            && !self.is_display_only()
    }

    pub fn label(&self) -> &str {
        match self.role.as_str() {
            "user" | "providerSteer" => "You",
            "assistant" => "Arbalest",
            ASSISTANT_ERROR => "Assistant error",
            "developer" => "Developer",
            "toolCall" | "toolResult" => "",
            "compaction" => "Compaction",
            "compactionSummary" => "Session summary",
            "branchSummary" => "Branch summary",
            "bashExecution" => "Shell",
            "pythonExecution" => "Python",
            "custom" | "providerApproval" => "Extension",
            _ => &self.role,
        }
    }
}

/// Accept either the sessions root (one level of project buckets) or a single bucket.
pub fn list(root: &Path) -> io::Result<Vec<Session>> {
    let mut sessions = Vec::new();
    scan_root(root, &mut sessions)?;
    sort_by_recency(&mut sessions);
    Ok(sessions)
}

/// Include an explicitly authorized `<agent>/companion/sessions` catalog.
/// Its transcripts use the agent's existing blob library.
pub fn list_with_companion(root: &Path, companion: &Path) -> io::Result<Vec<Session>> {
    let mut sessions = Vec::new();
    match scan_root(root, &mut sessions) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        result => result?,
    }
    match canonicalize(companion) {
        Ok(root) if root.as_os_str() == companion.as_os_str() => {
            let agent_dir = companion
                .parent()
                .and_then(Path::parent)
                .ok_or(io::ErrorKind::InvalidInput)?;
            let blobs = Arc::from(agent_dir.join("blobs"));
            match scan_dir(companion, true, Some(&blobs), &mut sessions) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                result => result?,
            }
        }
        Ok(_) => {} // The authorized store was replaced by an alias.
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    sort_by_recency(&mut sessions);
    Ok(sessions)
}

fn scan_root(root: &Path, sessions: &mut Vec<Session>) -> io::Result<()> {
    let root = canonicalize(root)?;
    let sessions_dir = if root.file_name() == Some(OsStr::new("sessions")) {
        Some(root.as_path())
    } else {
        root.parent()
            .filter(|dir| dir.file_name() == Some(OsStr::new("sessions")))
    };
    let blobs = sessions_dir
        .and_then(Path::parent)
        .map(|agent| Arc::from(agent.join("blobs")));
    scan_dir(&root, true, blobs.as_ref(), sessions)
}

fn sort_by_recency(sessions: &mut [Session]) {
    sessions.sort_unstable_by(|a, b| {
        b.modified
            .cmp(&a.modified)
            .then_with(|| b.created.cmp(&a.created))
            .then_with(|| b.path.cmp(&a.path))
    });
}

fn scan_dir(
    dir: &Path,
    root: bool,
    blobs: Option<&Arc<Path>>,
    sessions: &mut Vec<Session>,
) -> io::Result<()> {
    for child in fs::read_dir(dir)? {
        let child = child?;
        let kind = match child.file_type() {
            Ok(kind) => kind,
            Err(err) if unavailable(&err) => continue,
            Err(err) => return Err(err),
        };
        if root && kind.is_dir() && child.file_name() != OsStr::new(".companion-owners") {
            match scan_dir(&child.path(), false, blobs, sessions) {
                Ok(()) => {}
                Err(err) if unavailable(&err) => {}
                Err(err) => return Err(err),
            }
        } else if kind.is_file() {
            let path = child.path();
            if path.extension() != Some(OsStr::new("jsonl")) {
                continue;
            }
            let project = dir
                .file_name()
                .and_then(OsStr::to_str)
                .unwrap_or("Unknown project");
            match read_listing(path, project, blobs.cloned()) {
                Ok(session) => sessions.push(session),
                Err(err) if unavailable(&err) || err.kind() == io::ErrorKind::InvalidData => {}
                Err(err) => return Err(err),
            }
        }
    }
    Ok(())
}

fn unavailable(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory | io::ErrorKind::PermissionDenied
    )
}

#[derive(Deserialize)]
struct HeaderLine {
    #[serde(rename = "type")]
    kind: String,
    id: Option<String>,
    cwd: Option<String>,
    timestamp: Option<String>,
    title: Option<String>,
    version: Option<u64>,
    #[serde(rename = "forkTrigger")]
    fork_trigger: Option<String>,
}

fn next_line(reader: &mut impl BufRead, line: &mut Vec<u8>) -> io::Result<usize> {
    line.clear();
    reader.read_until(b'\n', line)
}

fn read_header(reader: &mut impl BufRead, line: &mut Vec<u8>) -> io::Result<HeaderLine> {
    // An empty title slot explicitly clears the legacy title in the header.
    let mut saw_slot = false;
    let mut slot_title = None;
    while next_line(reader, line)? != 0 {
        let Ok(mut entry) = serde_json::from_slice::<HeaderLine>(line) else {
            continue;
        };
        match entry.kind.as_str() {
            "title" if !saw_slot => {
                saw_slot = true;
                slot_title = entry.title;
            }
            "session" if entry.id.as_ref().is_some_and(|id| !id.is_empty()) => {
                if saw_slot {
                    entry.title = slot_title;
                }
                return Ok(entry);
            }
            _ => break,
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "Missing Arbalest CLI session header",
    ))
}

fn read_listing(path: PathBuf, project: &str, blobs: Option<Arc<Path>>) -> io::Result<Session> {
    let file = File::open(&path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Not a regular session file",
        ));
    }
    let modified = metadata.modified()?;
    let mut reader = BufReader::new(file);
    let mut line = Vec::new();
    let header = read_header(&mut reader, &mut line)?;
    // A single project bucket can also contain the roots' artifact directories.
    // A user's explicit fork is a top-level session, a task transcript is not.
    if header.fork_trigger.as_deref() == Some("task") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Task transcript",
        ));
    }
    let created = header.timestamp.unwrap_or_default();
    let title = match header.title.as_deref().and_then(display_title) {
        Some(title) => title,
        None => first_prompt(&mut reader, &mut line)?.unwrap_or_else(|| {
            let date = created.get(..16).unwrap_or(&created).replace('T', " ");
            display_title(&date).map_or_else(
                || "Untitled".to_owned(),
                |date| format!("Untitled · {date}"),
            )
        }),
    };
    Ok(Session {
        title,
        project: header
            .cwd
            .filter(|cwd| !cwd.is_empty())
            .unwrap_or_else(|| project.to_owned()),
        path,
        id: header.id.unwrap(),
        created,
        modified,
        blobs,
    })
}

fn display_title(text: &str) -> Option<String> {
    let line = text.trim().lines().next()?;
    let mut chars = line
        .chars()
        .filter(|ch| !ch.is_control())
        .skip_while(|ch| ch.is_whitespace());
    let mut title: String = chars.by_ref().take(100).collect();
    let truncated = chars.next().is_some();
    title.truncate(title.trim_end().len());
    if truncated {
        title.push('…');
    }
    (!title.is_empty()).then_some(title)
}

fn first_prompt(reader: &mut impl BufRead, line: &mut Vec<u8>) -> io::Result<Option<String>> {
    while next_line(reader, line)? != 0 {
        let Ok(entry) = serde_json::from_slice::<Entry>(line) else {
            continue;
        };
        if !matches!(entry.kind, Kind::Message | Kind::CustomMessage) {
            continue;
        }
        let Ok(record) = serde_json::from_slice::<Value>(line) else {
            continue;
        };
        let message = match entry.kind {
            Kind::Message => &record["message"],
            _ => &record,
        };
        let title = if message["role"] == "user" && visible_user(message) {
            if let Some(text) = message["content"].as_str() {
                display_title(text)
            } else {
                blocks(&message["content"])
                    .filter(|block| block["type"].as_str() == Some("text"))
                    .find_map(|block| display_title(block["text"].as_str()?))
            }
        } else {
            skill_prompt(message).as_deref().and_then(display_title)
        };
        if title.is_some() {
            return Ok(title);
        }
    }
    Ok(None)
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    Message,
    CustomMessage,
    Custom,
    BranchSummary,
    Compaction,
    Session,
    #[serde(other)]
    Metadata,
}

impl Kind {
    fn displays(self) -> bool {
        matches!(
            self,
            Self::Message
                | Self::CustomMessage
                | Self::Custom
                | Self::BranchSummary
                | Self::Compaction
        )
    }
}

// Missing means this entry selects itself; an explicit null means there is no active leaf.
#[derive(Default)]
enum Leaf {
    #[default]
    Here,
    Clear,
    At(String),
}

fn read_leaf<'de, D: Deserializer<'de>>(decoder: D) -> Result<Leaf, D::Error> {
    Ok(Option::<String>::deserialize(decoder)?.map_or(Leaf::Clear, Leaf::At))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Entry {
    #[serde(rename = "type")]
    kind: Kind,
    id: Option<String>,
    parent_id: Option<String>,
    #[serde(default, deserialize_with = "read_leaf")]
    active_leaf_id: Leaf,
}

impl Entry {
    fn id(&self) -> Option<&str> {
        self.id.as_deref().filter(|id| !id.is_empty())
    }

    fn selected_id(&self) -> Option<&str> {
        match &self.active_leaf_id {
            Leaf::Here => self.id(),
            Leaf::Clear => None,
            Leaf::At(id) => Some(id),
        }
    }
}

struct Located {
    entry: Entry,
    offset: u64,
}

fn transcript_path(entries: &[Located], version: u64) -> Vec<usize> {
    // OMP's v1/unindexed migration chains records in file order.
    let mut indexed = entries
        .iter()
        .enumerate()
        .filter_map(|(i, item)| Some((item.entry.id()?, i)));
    let Some((last_id, last_index)) = indexed.next_back().filter(|_| version >= 2) else {
        return entries
            .iter()
            .enumerate()
            .filter_map(|(i, item)| item.entry.kind.displays().then_some(i))
            .collect();
    };
    let Some(selected) = entries[last_index].entry.selected_id() else {
        return Vec::new();
    };
    let mut ids: HashMap<_, _> = indexed.collect();
    ids.insert(last_id, last_index);
    let mut next = ids.get(selected).copied().or_else(|| {
        entries.iter().rposition(|item| {
            item.entry
                .id()
                .is_some_and(|id| item.entry.selected_id() == Some(id))
        })
    });
    let mut path = Vec::new();
    let mut seen = HashSet::new();
    while let Some(i) = next {
        if !seen.insert(i) {
            break;
        }
        let entry = &entries[i].entry;
        if entry.kind.displays() {
            path.push(i);
        }
        next = entry
            .parent_id
            .as_deref()
            .and_then(|parent| ids.get(parent))
            .copied();
    }
    path.reverse();
    path
}

/// Read the active branch, preserving prior turns and markers for compactions.
pub fn load(session: &Session) -> io::Result<Conversation> {
    let root = std::env::var_os("OMP_COMPANION_PROJECT_ROOT");
    read_session(session, Projection::Full(root.as_deref().map(Path::new)))
}

/// Allow project image files for this session only if its saved cwd matches the trusted root.
pub fn load_with_project_root(session: &Session, root: &Path) -> io::Result<Conversation> {
    read_session(session, Projection::Full(Some(root)))
}

/// A separate, read-only view for terminals without branch cursors. Never splice
/// saved rows into live state: older terminals provide no stable row identities.
pub fn load_chat(session: &Session) -> io::Result<Conversation> {
    read_session(session, Projection::Chat(&session.project))
}

enum Projection<'a> {
    Full(Option<&'a Path>),
    Chat(&'a str),
}

fn read_session(session: &Session, projection: Projection<'_>) -> io::Result<Conversation> {
    if !fs::symlink_metadata(&session.path)?.is_file()
        || canonicalize(&session.path)?.as_os_str() != session.path.as_os_str()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Not a regular session file in the chosen directory",
        ));
    }
    let mut reader = BufReader::with_capacity(64 * 1024, File::open(&session.path)?);
    load_transcript(
        &mut reader,
        &session.id,
        session.blobs.as_deref(),
        projection,
    )
}

fn load_transcript(
    reader: &mut (impl BufRead + Seek),
    id: &str,
    blobs: Option<&Path>,
    projection: Projection<'_>,
) -> io::Result<Conversation> {
    let mut line = Vec::new();
    let header = read_header(reader, &mut line)?;
    if header.id.as_deref() != Some(id)
        || matches!(projection, Projection::Chat(project) if header.cwd.as_deref() != Some(project) || header.fork_trigger.as_deref() == Some("task"))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "The session file has changed",
        ));
    }

    // Index only tree links and byte offsets. Inactive branches, thinking, and opaque provider
    // state can be large; don't retain them or deserialize their payloads in the indexing pass.
    let mut offset = reader.stream_position()?;
    let mut entries = Vec::new();
    loop {
        let bytes = next_line(reader, &mut line)?;
        if bytes == 0 {
            break;
        }
        let start = offset;
        offset += bytes as u64;
        let Ok(entry) = serde_json::from_slice::<Entry>(&line) else {
            continue;
        };
        if !matches!(entry.kind, Kind::Session) {
            entries.push(Located {
                entry,
                offset: start,
            });
        }
    }

    let path = transcript_path(&entries, header.version.unwrap_or(1));
    let mut conversation = Conversation::default();
    let project_root = match projection {
        Projection::Full(root) => root,
        Projection::Chat(_) => {
            // Start at the active leaf. Arguments, tool output and attachments
            // do not belong in this view. Reasoning has its own budget.
            let mut remaining = 2 * 1024 * 1024usize;
            let mut reasoning_bytes = MAX_SAVED_REASONING_BYTES;
            let mut reasoning_rows = MAX_SAVED_REASONING_ROWS;
            let mut split_ranges = Vec::new();
            for i in path.into_iter().rev() {
                let located = &entries[i];
                if !matches!(located.entry.kind, Kind::Message | Kind::Custom) {
                    continue;
                }
                reader.seek(SeekFrom::Start(located.offset))?;
                next_line(reader, &mut line)?;
                let Ok(record) = serde_json::from_slice::<Value>(&line) else {
                    continue;
                };
                if matches!(located.entry.kind, Kind::Custom) {
                    if let Some(text) = saved_failure_entry(&record) {
                        let Some(left) = remaining.checked_sub(text.len() + 64) else {
                            push(
                                &mut conversation.messages,
                                "custom",
                                "Earlier saved messages omitted.".into(),
                            );
                            break;
                        };
                        remaining = left;
                        push_failure(&mut conversation.messages, text);
                    }
                    continue;
                }
                let message = &record["message"];
                let role = string(message, "role");
                if role != "assistant" && !(role == "user" && visible_user(message)) {
                    continue;
                }
                if role == "assistant"
                    && let Some(text) = saved_assistant_failure(message)
                {
                    let Some(left) = remaining.checked_sub(text.len() + 64) else {
                        push(
                            &mut conversation.messages,
                            "custom",
                            "Earlier saved messages omitted.".into(),
                        );
                        break;
                    };
                    remaining = left;
                    // This loop visits the newest row first. Keep the failure
                    // outside any split-reply range even when the page is full.
                    push_failure(&mut conversation.messages, text);
                }
                let content = &message["content"];
                let mut selected = Vec::new();
                if role == "assistant"
                    && let Some(blocks) = content.as_array()
                {
                    for (index, block) in blocks.iter().enumerate().rev() {
                        if reasoning_bytes == 0 || reasoning_rows == 0 {
                            break;
                        }
                        if let Some(reason) = SavedReason::read(block) {
                            let Some(left) = reasoning_bytes.checked_sub(reason.text.len()) else {
                                reasoning_bytes = 0;
                                break;
                            };
                            reasoning_bytes = left;
                            reasoning_rows -= 1;
                            selected.push((index, reason));
                        }
                    }
                }

                let mut text = content.as_str().unwrap_or_default().to_owned();
                let mut placed = Vec::with_capacity(selected.len());
                for (index, block) in blocks(content).enumerate() {
                    if selected.last().is_some_and(|&(at, _)| at == index) {
                        let (_, reason) = selected.pop().expect("selected block");
                        placed.push((text.len(), reason));
                    } else {
                        append_content(&mut text, block);
                    }
                }
                let oversized = text.len() > 128 * 1024;
                let dialogue = if text.trim().is_empty() {
                    None
                } else {
                    if oversized {
                        text = "Message too large to display.".into();
                    }
                    let Some(left) = remaining.checked_sub(text.len() + 64) else {
                        push(
                            &mut conversation.messages,
                            "custom",
                            "Earlier saved messages omitted.".into(),
                        );
                        break;
                    };
                    remaining = left;
                    Some(Message {
                        entry_id: source_id(&record).map(str::to_owned),
                        role: role.into(),
                        text,
                        tool: None,
                        timestamp: if role == "assistant" {
                            saved_reply_timestamp(message)
                        } else {
                            saved_message_timestamp(message, "timestamp")
                        },
                    })
                };
                let out = &mut conversation.messages;
                let start = out.len();
                let preserve_offsets = !oversized && dialogue.is_some();
                insert_reasons(
                    out,
                    dialogue,
                    placed.into_iter().map(|(offset, reason)| {
                        (if preserve_offsets { offset } else { 0 }, reason.message())
                    }),
                );
                if out.len() - start >= 3 {
                    split_ranges.push(start..out.len());
                }
                out[start..].reverse();
            }
            conversation.messages.reverse();
            // Only now do these newest-first ranges have final row numbers.
            let end = conversation.messages.len();
            for range in split_ranges.into_iter().rev() {
                let first = end - range.end;
                let end = end - range.start;
                conversation
                    .layout
                    .record(&conversation.messages[..end], first);
                conversation
                    .saved_replies
                    .extend(saved_reply(&conversation.messages[first..end], first));
            }
            return Ok(conversation);
        }
    };
    let mut images = SavedImages::new(blobs, MAX_TRANSCRIPT_IMAGE_BYTES);
    let mut reasoning = SavedReasons::default();
    let mut todos = SavedTodos::default();
    let mut approvals = SavedApprovals::default();
    let mut previous_snapcompact = None;
    let mut legacy_reply = None;
    let mut provider_plan = None;
    for i in path {
        let previous = previous_snapcompact.take();
        let located = &entries[i];
        if located.offset != offset {
            if let Ok(delta) = i64::try_from(i128::from(located.offset) - i128::from(offset)) {
                reader.seek_relative(delta)?;
            } else {
                reader.seek(SeekFrom::Start(located.offset))?;
            }
        }
        offset = located.offset + next_line(reader, &mut line)? as u64;
        if let Ok(mut record) = serde_json::from_slice::<Value>(&line) {
            let kind = located.entry.kind;
            // Old Antigravity terminals flushed display-only receipts after the
            // assistant. Delay just that reply until the adjacent batch ends.
            if legacy_reply.is_some() {
                if matches!(kind, Kind::CustomMessage) && record["display"] == true {
                    if record["customType"] == "dev.arboreal.omp-antigravity.tool-log" {
                        push(
                            &mut conversation.messages,
                            "providerApproval",
                            content_text(&record["content"]),
                        );
                        continue;
                    }
                    if legacy_activity(&record, &mut conversation.messages) {
                        render(
                            Kind::Message,
                            &legacy_reply.take().unwrap(),
                            &mut conversation,
                            &mut images,
                            &mut reasoning,
                            None,
                        );
                        continue;
                    }
                }
                render(
                    Kind::Message,
                    &legacy_reply.take().unwrap(),
                    &mut conversation,
                    &mut images,
                    &mut reasoning,
                    None,
                );
            }
            if matches!(kind, Kind::Message) {
                let message = &record["message"];
                if message["role"] == "user" && visible_user(message) {
                    provider_plan = None;
                } else if message["role"] == "assistant" {
                    if message["provider"] == "agy" && message["providerActivity"].is_null() {
                        legacy_reply = Some(record);
                        continue;
                    }
                    if let Some(tasks) = blocks(&message["providerActivity"])
                        .filter_map(|item| item["tasks"].as_array())
                        .last()
                    {
                        let tasks: Vec<_> = tasks
                            .iter()
                            .take(128)
                            .filter_map(|task| {
                                let status = string(task, "status");
                                let content = string(task, "content").trim();
                                (!content.is_empty()
                                    && matches!(
                                        status,
                                        "pending" | "in_progress" | "completed" | "abandoned"
                                    ))
                                .then(|| Todo {
                                    content: saved_todo_label(content),
                                    status: status.into(),
                                    links: None,
                                })
                            })
                            .collect();
                        provider_plan = (!tasks.is_empty()).then(|| TodoPhase {
                            name: "Provider plan".into(),
                            tasks,
                        });
                    }
                }
            }
            if matches!(kind, Kind::Compaction)
                && record["method"] == "snapcompact"
                && let Some(tokens_before) = record["tokensBefore"].as_f64()
                && let Some(Value::String(first_kept)) =
                    record.get_mut("firstKeptEntryId").map(Value::take)
            {
                // A frame rescue replaces its direct parent's marker, not a
                // separate compaction that happens to have the same counts.
                if let Some((id, kept, before)) = previous
                    && located.entry.parent_id.as_deref() == Some(id)
                    && kept == first_kept
                    && before == tokens_before
                {
                    conversation.messages.pop();
                }
                previous_snapcompact = located.entry.id().map(|id| (id, first_kept, tokens_before));
            }
            if matches!(kind, Kind::Custom) {
                approvals.record(&record, conversation.messages.len());
            }
            let timeline = todos.record(kind, &record, conversation.messages.len());
            render(
                kind,
                &record,
                &mut conversation,
                &mut images,
                &mut reasoning,
                timeline,
            );
        }
    }
    if let Some(reply) = legacy_reply {
        render(
            Kind::Message,
            &reply,
            &mut conversation,
            &mut images,
            &mut reasoning,
            None,
        );
    }
    approvals.attach(&mut conversation.messages);
    conversation.todos = todos.finish(&conversation.messages);
    conversation.todos.extend(provider_plan);
    // The header can select an already authorized project, never authorize one.
    let root = project_root
        .filter(|root| root.is_absolute())
        .and_then(|root| {
            let approved = canonicalize(root).ok()?;
            let cwd = Path::new(header.cwd.as_deref()?);
            // Resolve only the authorized root, not a path named by session content.
            (cwd == root || cwd == approved).then_some(approved)
        });
    // Resolve attachments and Markdown against the original replies. Splitting
    // one for display must not alter which images fit or trigger another read.
    let sources = if root.is_some() || images.blobs.is_some() {
        markdown_image_sources(
            conversation
                .messages
                .iter()
                .rev()
                .filter(|row| row.can_reference_files())
                .map(|row| row.text.as_str()),
        )
    } else {
        Vec::new()
    };
    let remaining = images.finish(
        &mut conversation.messages,
        &sources,
        &mut conversation.images,
        &mut conversation.snapshots,
    );
    if let Some(root) = &root {
        conversation
            .images
            .extend(project_image_page(root, &sources, remaining));
    }
    reasoning.insert(&mut conversation);
    conversation.project_root = root;
    Ok(conversation)
}

/// The ID Tern uses for raster image blobs.
pub fn image_blob_id(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = ring::digest::digest(&ring::digest::SHA256, bytes);
    let mut id = String::with_capacity(64);
    for &byte in digest.as_ref() {
        id.push(char::from(HEX[(byte >> 4) as usize]));
        id.push(char::from(HEX[(byte & 15) as usize]));
    }
    id
}

pub fn raster_image_mime(mime: &str) -> Option<&'static str> {
    match mime {
        "image/png" => Some("image/png"),
        "image/jpeg" => Some("image/jpeg"),
        "image/gif" => Some("image/gif"),
        "image/webp" => Some("image/webp"),
        _ => None,
    }
}

pub fn image_bytes_match(mime: &str, bytes: &[u8]) -> bool {
    match mime {
        "image/png" => bytes.starts_with(b"\x89PNG\r\n\x1a\n"),
        "image/jpeg" => bytes.starts_with(b"\xff\xd8\xff"),
        "image/gif" => bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a"),
        "image/webp" => bytes.starts_with(b"RIFF") && bytes.get(8..12) == Some(b"WEBP"),
        _ => false,
    }
}

fn image_url(mime: &str, encoded_len: usize) -> String {
    let mut url = String::with_capacity(image_url_len(mime, encoded_len));
    url.push_str("data:");
    url.push_str(mime);
    url.push_str(";base64,");
    url
}

fn image_url_len(mime: &str, encoded_len: usize) -> usize {
    encoded_len.saturating_add("data:;base64,".len() + mime.len())
}

fn blob_hash(source: &str) -> Option<&str> {
    let hash = source.strip_prefix(BLOB_SCHEME)?;
    (hash.len() == 64
        && hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
    .then_some(hash)
}

fn project_path(source: &str) -> Option<(Cow<'_, str>, &'static str)> {
    if source.len() > MAX_IMAGE_SOURCE_BYTES {
        return None;
    }
    let original = source.split(['?', '#']).next()?;
    let path = if original.contains('%') {
        let mut input = original.bytes();
        let mut output = Vec::with_capacity(original.len());
        while let Some(byte) = input.next() {
            if byte == b'%' {
                let hi = char::from(input.next()?).to_digit(16)?;
                let lo = char::from(input.next()?).to_digit(16)?;
                let decoded = (hi * 16 + lo) as u8;
                if matches!(decoded, b'/' | b'\\' | b'?' | b'#' | b'%') {
                    return None;
                }
                output.push(decoded);
            } else {
                output.push(byte);
            }
        }
        Cow::Owned(String::from_utf8(output).ok()?)
    } else {
        Cow::Borrowed(original)
    };
    let relative = path.strip_prefix("./").unwrap_or(&path);
    if !crate::files::safe_relative_path(relative, crate::files::Access::InlineImage) {
        return None;
    }
    let ext = Path::new(relative).extension()?.to_str()?;
    let mime = if ext.eq_ignore_ascii_case("png") {
        "image/png"
    } else if ext.eq_ignore_ascii_case("jpg") || ext.eq_ignore_ascii_case("jpeg") {
        "image/jpeg"
    } else if ext.eq_ignore_ascii_case("gif") {
        "image/gif"
    } else if ext.eq_ignore_ascii_case("webp") {
        "image/webp"
    } else {
        return None;
    };
    Some((path, mime))
}

/// Recognize a possible output link, not a grant. Only the hub can pair this
/// source with a streamed original under an approved directory.
pub fn output_image_source(src: &str) -> bool {
    (src.starts_with('/')
        || src
            .get(..7)
            .is_some_and(|s| s.eq_ignore_ascii_case("file://")))
        && src.len() <= crate::files::MAX_TARGET_BYTES
        && src.rsplit_once('.').is_some_and(|(_, ext)| {
            ["png", "jpg", "jpeg", "webp", "gif"]
                .iter()
                .any(|s| ext.eq_ignore_ascii_case(s))
        })
}

/// Whether the source could have a separately supplied raster, without reading any files.
pub fn is_saved_image_source(source: &str) -> bool {
    attachment_hash(source).is_some()
        || blob_hash(source).is_some()
        || project_path(source).is_some()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FigureKind {
    Svg,
    Mermaid,
}

pub enum Media<'a> {
    Raster(&'a str, &'a str),
    Figure(FigureKind, &'a str),
}

pub enum Artifact<'a> {
    Media(Media<'a>),
    Link(&'a str),
}

enum MarkdownNode<'a> {
    Inline(&'a Inline<'a>, bool),
    Figure(FigureKind, &'a str),
}

/// Visit pictures in display order. A fenced drawing is never a path or a link.
pub fn visit_gallery(text: &str, include_linked: bool, mut visit: impl FnMut(Media<'_>)) {
    if text.len() > MAX_MARKDOWN_SCAN_BYTES {
        return;
    }
    let markdown = stencil_markdown::parse(text, &Default::default());
    walk_blocks(&markdown.blocks, &mut |node| match node {
        MarkdownNode::Inline(Inline::Image { src, alt, .. }, linked)
            if include_linked || !linked =>
        {
            visit(Media::Raster(src, alt));
        }
        MarkdownNode::Figure(kind, source) => visit(Media::Figure(kind, source)),
        _ => {}
    });
}

/// Visit explicit links, pictures, and finished drawings in display order.
/// Callers still decide whether each target can be opened.
pub fn visit_artifacts(text: &str, mut visit: impl FnMut(Artifact<'_>)) {
    if text.len() > MAX_MARKDOWN_SCAN_BYTES || !text.contains(['[', '<', '`', '~']) {
        return;
    }
    let options = stencil_markdown::Options {
        schemes: stencil_markdown::Schemes::new(["local"]),
        ..Default::default()
    };
    let markdown = stencil_markdown::parse(text, &options);
    walk_blocks(&markdown.blocks, &mut |node| match node {
        MarkdownNode::Inline(Inline::Link { href, .. }, _) => visit(Artifact::Link(href)),
        MarkdownNode::Inline(Inline::Image { src, alt, .. }, _) => {
            visit(Artifact::Media(Media::Raster(src, alt)));
        }
        MarkdownNode::Figure(kind, source) => visit(Artifact::Media(Media::Figure(kind, source))),
        _ => {}
    });
}

/// Pull asset references from Markdown images, not plain links, code, or comments.
pub fn markdown_image_sources<'a>(texts: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    let mut references = Vec::new();
    let mut seen = HashSet::new();
    let mut metadata = OFFER_METADATA_BYTES;
    let mut remaining = MAX_MARKDOWN_SCAN_BYTES;
    for text in texts {
        let Some(next) = remaining.checked_sub(text.len()) else {
            break;
        };
        remaining = next;
        if !text.contains("![") && !text.contains('<') {
            continue;
        }
        let markdown = stencil_markdown::parse(text, &Default::default());
        visit_blocks(&markdown.blocks, &mut |node, _| {
            if let Inline::Image { src: source, .. } = node
                && source.len() + 64 <= metadata
                && is_saved_image_source(source)
                && seen.insert(source.as_ref().to_owned())
            {
                metadata -= source.len() + 64;
                references.push(source.as_ref().to_owned());
            }
        });
        if metadata < 64 {
            break;
        }
    }
    references
}

fn visit_inline(nodes: &[Inline<'_>], visit: &mut impl FnMut(MarkdownNode<'_>), linked: bool) {
    for node in nodes {
        visit(MarkdownNode::Inline(node, linked));
        match node {
            Inline::Strong(content) | Inline::Em(content) | Inline::Del(content) => {
                visit_inline(content, visit, linked);
            }
            Inline::Link { content, .. } => visit_inline(content, visit, true),
            _ => {}
        }
    }
}

pub(crate) fn visit_blocks(blocks: &[Block<'_>], visit: &mut impl FnMut(&Inline<'_>, bool)) {
    walk_blocks(blocks, &mut |node| {
        if let MarkdownNode::Inline(inline, linked) = node {
            visit(inline, linked);
        }
    });
}

fn walk_blocks(blocks: &[Block<'_>], visit: &mut impl FnMut(MarkdownNode<'_>)) {
    for block in blocks {
        match block {
            Block::Svg {
                source,
                closed: true,
            } => visit(MarkdownNode::Figure(FigureKind::Svg, source)),
            Block::Mermaid {
                source,
                closed: true,
                ..
            } => visit(MarkdownNode::Figure(FigureKind::Mermaid, source)),
            Block::Heading { content, .. }
            | Block::Paragraph(content)
            | Block::Callout { title: content, .. }
            | Block::Details {
                summary: content, ..
            } => visit_inline(content, visit, false),
            Block::Tabs(panes) => {
                for pane in panes {
                    visit_inline(&pane.title, visit, false);
                }
            }
            Block::Columns(panes) | Block::Cards(panes) => {
                for pane in panes {
                    visit_inline(&pane.title, visit, false);
                    walk_blocks(&pane.blocks, visit);
                }
                continue;
            }
            Block::Table { head, rows, .. } => {
                for cell in head {
                    visit_inline(cell, visit, false);
                }
                for cell in rows.iter().flatten() {
                    if let Cell::Inline(content) = cell {
                        visit_inline(content, visit, false);
                    }
                }
            }
            Block::Html(raw) => {
                if let Some(markup) = markup::html_block(raw) {
                    visit_html(&markup.elements, visit);
                }
            }
            _ => {}
        }
        block.for_each_nested(&mut |blocks| walk_blocks(blocks, visit));
    }
}

fn visit_html(elements: &[Element<'_>], visit: &mut impl FnMut(MarkdownNode<'_>)) {
    for element in elements {
        match element {
            Element::Block(block) => walk_blocks(std::slice::from_ref(block), visit),
            Element::Div { children, .. } => visit_html(children, visit),
            Element::Details {
                summary, children, ..
            } => {
                visit_inline(summary, visit, false);
                visit_html(children, visit);
            }
        }
    }
}

/// Get raster bytes on the host, using a project root authorized by the caller.
/// Pass message texts newest first; the budget includes encoded data and reference names.
pub fn project_images<'a>(
    root: &Path,
    texts: impl IntoIterator<Item = &'a str>,
    budget: usize,
) -> MarkdownImages {
    project_image_sources(root, &markdown_image_sources(texts), budget)
}

/// Resolve sources already extracted from Markdown, newest first.
pub fn project_image_sources(root: &Path, sources: &[String], budget: usize) -> MarkdownImages {
    read_project_images(root, sources, budget, false)
}

/// Keep the snapshot small. A reader may fetch overflow one raster at a time.
/// Each read still has to satisfy the path and file type checks.
pub fn project_image_page(root: &Path, sources: &[String], budget: usize) -> MarkdownImages {
    read_project_images(root, sources, budget, true)
}

fn read_project_images(
    root: &Path,
    sources: &[String],
    budget: usize,
    offer: bool,
) -> MarkdownImages {
    let mut images = MarkdownImages::new();
    let mut remaining = budget.min(if offer {
        MAX_TRANSCRIPT_IMAGE_BYTES
    } else {
        MAX_OFFER_BYTES
    });
    if (!offer && remaining == 0) || sources.is_empty() {
        return images;
    }
    let Some(root) = crate::files::open_root(root) else {
        return images;
    };
    for source in sources {
        if images.contains_key(source) {
            continue;
        }
        let Some((relative, mime)) = project_path(source) else {
            continue;
        };
        let relative = relative.strip_prefix("./").unwrap_or(&relative);
        let Some((parent, name)) = project_parent(&root, relative) else {
            continue;
        };
        let parent = parent.as_ref().unwrap_or(&root);
        let Some(size) = regular_file_size(parent, name).filter(|&size| size != 0) else {
            continue;
        };
        let encoded_len = size.div_ceil(3).saturating_mul(4);
        let cost = image_url_len(mime, encoded_len).saturating_add(source.len());
        if cost <= remaining {
            // Charge the attempted read as well as successful assets.
            remaining -= cost;
            if let Some(bytes) = read_raster(parent, name, size, mime) {
                let mut url = image_url(mime, encoded_len);
                STANDARD.encode_string(bytes, &mut url);
                images.insert(source.clone(), url.into());
            }
        } else if offer {
            let prefix = if cost > MAX_TRANSCRIPT_IMAGE_BYTES {
                IMAGE_STREAM
            } else {
                IMAGE_OFFER
            };
            images.insert(
                source.clone(),
                format!("{prefix}{}", uuid::Uuid::new_v4()).into(),
            );
        }
    }
    images
}

pub(crate) fn project_parent<'a>(root: &Dir, relative: &'a str) -> Option<(Option<Dir>, &'a str)> {
    let Some((dirs, name)) = relative.rsplit_once('/') else {
        return Some((None, relative));
    };
    let mut parent = None;
    for part in dirs.split('/') {
        parent = Some(
            parent
                .as_ref()
                .unwrap_or(root)
                .open_dir_nofollow(part)
                .ok()?,
        );
    }
    Some((parent, name))
}

pub(crate) fn regular_file_size(dir: &Dir, name: &str) -> Option<usize> {
    let metadata = dir.symlink_metadata(name).ok()?;
    (metadata.is_file() && metadata.nlink() == 1)
        .then(|| usize::try_from(metadata.len()).ok())
        .flatten()
}

pub(crate) fn open_regular_file(dir: &Dir, name: &str, size: usize) -> Option<cap_std::fs::File> {
    let mut options = OpenOptions::new();
    options.read(true).follow(FollowSymlinks::No);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt as _;
        // A named pipe can replace a regular file after the metadata check.
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = dir.open_with(name, &options).ok()?;
    let meta = file.metadata().ok()?;
    (meta.is_file() && meta.nlink() == 1 && meta.len() == size as u64).then_some(file)
}

fn read_raster(dir: &Dir, name: &str, size: usize, mime: &str) -> Option<Vec<u8>> {
    let mut file = open_regular_file(dir, name, size)?;
    let mut header = [0; 12];
    let header = &mut header[..size.min(12)];
    file.read_exact(header).ok()?;
    if !image_bytes_match(mime, header) {
        return None;
    }
    let mut bytes = Vec::with_capacity(size + 1);
    bytes.extend_from_slice(header);
    file.take((size + 1 - header.len()) as u64)
        .read_to_end(&mut bytes)
        .ok()?;
    (bytes.len() == size).then_some(bytes)
}

struct PendingImage {
    row: usize,
    cost: usize,
    file: Option<(String, usize, &'static str, usize)>,
}

struct SavedImages {
    blobs: Option<Dir>,
    images: VecDeque<PendingImage>,
    overflow: HashMap<String, Arc<Snapshot>>,
    remaining: usize,
    limit: usize,
}

impl SavedImages {
    fn new(blobs: Option<&Path>, limit: usize) -> Self {
        Self {
            blobs: blobs.and_then(|dir| {
                let parent = Dir::open_ambient_dir(dir.parent()?, ambient_authority()).ok()?;
                parent.open_dir_nofollow(dir.file_name()?).ok()
            }),
            images: VecDeque::new(),
            overflow: HashMap::new(),
            remaining: limit,
            limit,
        }
    }

    fn append(&mut self, out: &mut Vec<Message>, content: &Value) {
        for block in blocks(content).filter(|block| block["type"] == "image") {
            self.push(out, block, None);
        }
    }

    fn push(&mut self, out: &mut Vec<Message>, block: &Value, timestamp: Option<i64>) {
        let row = out.len();
        out.push(Message {
            entry_id: None,
            role: "image".into(),
            text: String::new(),
            tool: None,
            timestamp,
        });
        let Some(mime) = raster_image_mime(string(block, "mimeType")) else {
            return;
        };
        let data = string(block, "data");
        let (file, encoded_len) = if data.starts_with(BLOB_SCHEME) {
            let Some(hash) = blob_hash(data) else {
                return;
            };
            let Some(size) = self
                .blobs
                .as_ref()
                .and_then(|dir| regular_file_size(dir, hash))
                .filter(|&size| size != 0)
            else {
                return;
            };
            let encoded_len = size.div_ceil(3).saturating_mul(4);
            (
                Some((hash.to_owned(), size, mime, encoded_len)),
                encoded_len,
            )
        } else {
            (None, data.len())
        };
        let cost = image_url_len(mime, encoded_len);
        if file.is_none() && !inline_image(mime, data.as_bytes()) {
            return;
        }
        if cost > self.limit {
            self.spill(&mut out[row], file, mime, data);
            return;
        }
        while cost > self.remaining {
            let old = self
                .images
                .pop_front()
                .expect("budget spent on pending images");
            let url = std::mem::take(&mut out[old.row].text);
            let (old_mime, encoded) = url
                .strip_prefix("data:")
                .and_then(|url| url.split_once(";base64,"))
                .unwrap_or_default();
            self.spill(&mut out[old.row], old.file, old_mime, encoded);
            self.remaining += old.cost;
        }
        self.remaining -= cost;
        if file.is_none() {
            let mut url = image_url(mime, encoded_len);
            url.push_str(data);
            out[row].text = url;
        }
        self.images.push_back(PendingImage { row, cost, file });
    }

    fn spill(
        &mut self,
        row: &mut Message,
        file: Option<(String, usize, &'static str, usize)>,
        mime: &str,
        data: &str,
    ) {
        let snapshot = match file {
            Some((hash, size, mime, _)) => self.blobs.as_ref().and_then(|dir| {
                let file = open_regular_file(dir, &hash, size)?;
                Snapshot::copy(file.take(size as u64 + 1), mime, Some((&hash, size)))
            }),
            None => raster_image_mime(mime).and_then(|mime| {
                Snapshot::copy(
                    base64::read::DecoderReader::new(data.as_bytes(), &STANDARD),
                    mime,
                    None,
                )
            }),
        };
        if let Some(snapshot) = snapshot {
            let ticket = format!("{ATTACHMENT}{}", snapshot.hash);
            self.overflow
                .entry(ticket.clone())
                .or_insert_with(|| Arc::new(snapshot));
            row.text = ticket;
        }
    }

    fn finish(
        self,
        out: &mut [Message],
        sources: &[String],
        assets: &mut MarkdownImages,
        snapshots: &mut HashMap<String, Arc<Snapshot>>,
    ) -> usize {
        for (ticket, snapshot) in self.overflow {
            assets.insert(ticket.clone(), ticket.as_str().into());
            if let Some(source) = sources
                .iter()
                .find(|s| blob_hash(s) == Some(snapshot.hash.as_str()))
            {
                assets.insert(source.clone(), ticket.as_str().into());
            }
            snapshots.insert(ticket, snapshot);
        }
        // A Markdown blob name alone cannot authorize access to the shared store.
        // Only a verified typed attachment on this branch can supply its bytes.
        let mut remaining = self.remaining;
        let Some(dir) = self.blobs else {
            return remaining;
        };
        for image in self.images.into_iter().rev() {
            let Some((hash, size, mime, encoded_len)) = image.file else {
                continue;
            };
            let Some(bytes) =
                read_raster(&dir, &hash, size, mime).filter(|bytes| image_blob_id(bytes) == hash)
            else {
                remaining += image.cost;
                continue;
            };
            let mut url = image_url(mime, encoded_len);
            STANDARD.encode_string(bytes, &mut url);
            if let Some(source) = sources
                .iter()
                .find(|source| blob_hash(source) == Some(hash.as_str()))
            {
                let cost = url.len() + source.len();
                if cost <= remaining && !assets.contains_key(source) {
                    assets.insert(source.clone(), Arc::from(url.as_str()));
                    remaining -= cost;
                }
            }
            out[image.row].text = url;
        }
        remaining
    }
}

fn inline_image(mime: &str, data: &[u8]) -> bool {
    if data.is_empty() || data.len() % 4 != 0 {
        return false;
    }
    let (body, tail) = data.split_at(data.len() - 4);
    if !body
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
        || STANDARD.decode_slice(tail, &mut [0; 3]).is_err()
    {
        return false;
    }
    let mut signature = [0; 12];
    STANDARD
        .decode_slice(&data[..data.len().min(16)], &mut signature)
        .is_ok_and(|n| image_bytes_match(mime, &signature[..n]))
}

fn visible_user(message: &Value) -> bool {
    message["synthetic"] != true && message["attribution"] != "agent"
}

fn visible_tool_result(message: &Value) -> bool {
    message["details"]["__synthetic"] != true
}

fn owner_kind(name: &str) -> Option<&'static str> {
    Some(match name {
        "assign_to_owner" | "request_owner_terminal" => "work",
        "request_owner_decision" => "decision",
        "request_owner_review" => "review",
        "request_owner_input" => "input",
        _ => return None,
    })
}

fn handoff_label(value: &str) -> String {
    value
        .trim()
        .lines()
        .next()
        .unwrap_or_default()
        .chars()
        .take(180)
        .collect()
}

fn handoff_id(value: &str) -> &str {
    if !value.is_empty()
        && value.len() <= MAX_TOOL_ID_BYTES
        && !value.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        value
    } else {
        ""
    }
}

fn handoff_call(name: &str, args: &Value) -> Option<HandoffActivity> {
    let (action, request) = if let Some(kind) = owner_kind(name) {
        (
            "create",
            HandoffRequest {
                title: handoff_label(string(args, "title")),
                kind: kind.into(),
                ..HandoffRequest::default()
            },
        )
    } else {
        let (action, id) = match name {
            "wait" => ("wait", string(args, "owner")),
            "list_owner_requests" if string(args, "id").is_empty() => {
                return Some(HandoffActivity {
                    action: "list".into(),
                    requests: vec![],
                });
            }
            "list_owner_requests" => ("get", string(args, "id")),
            "update_owner_request" => (
                match string(args, "action") {
                    "comment" => "comment",
                    "withdraw" => "withdraw",
                    _ => "update",
                },
                string(args, "id"),
            ),
            _ => return None,
        };
        let id = handoff_id(id);
        if id.is_empty() {
            return None;
        }
        (
            action,
            HandoffRequest {
                id: id.into(),
                ..HandoffRequest::default()
            },
        )
    };
    Some(HandoffActivity {
        action: action.into(),
        requests: vec![request],
    })
}

fn handoff_request(value: &Value) -> Option<HandoffRequest> {
    let id = handoff_id(string(value, "id"));
    if id.is_empty() {
        return None;
    }
    Some(HandoffRequest {
        id: id.into(),
        title: handoff_label(string(value, "title")),
        kind: handoff_label(string(value, "kind")),
        status: handoff_label(string(value, "status")),
        waiting: value["waiting"] == true,
    })
}

fn handoff_result(name: &str, details: &Value) -> Option<HandoffActivity> {
    let one = |action: &str, request| {
        Some(HandoffActivity {
            action: action.into(),
            requests: vec![request],
        })
    };
    if name == "wait" {
        if let Some(request) = handoff_request(&details["owner"]) {
            return one("received", request);
        }
        let mut request = handoff_request(&details["waitingOwner"])?;
        request.waiting = true;
        return one("wait", request);
    }
    let action = string(details, "action");
    let valid = if owner_kind(name).is_some() {
        action == "create"
    } else {
        match name {
            "list_owner_requests" => matches!(action, "list" | "get"),
            "update_owner_request" => matches!(action, "update" | "withdraw" | "comment"),
            _ => false,
        }
    };
    if !valid {
        return None;
    }
    let requests: Vec<_> = blocks(&details["requests"])
        .filter_map(handoff_request)
        .take(12)
        .collect();
    if requests.is_empty() && (action != "list" || !details["requests"].is_array()) {
        return None;
    }
    Some(HandoffActivity {
        action: action.into(),
        requests,
    })
}

// Journal snapshots carry state, not trusted jump destinations. Keep row indices
// until the complete branch can disambiguate tool IDs, before reasoning splits rows.
#[derive(Deserialize)]
struct SavedTodoPhase {
    name: String,
    tasks: Vec<SavedTodo>,
}

#[derive(Deserialize)]
struct SavedTodo {
    content: String,
    status: String,
    #[serde(skip)]
    events: SavedTodoEvents,
}

#[derive(Default)]
struct SavedTodoEvents {
    started_at: Option<u64>,
    completed_at: Option<u64>,
    registered: Option<usize>,
    starts: VecDeque<usize>,
    completed: Option<usize>,
}

impl SavedTodoEvents {
    fn rows(&self) -> impl Iterator<Item = usize> + '_ {
        self.registered
            .into_iter()
            .chain(self.starts.iter().copied())
            .chain(self.completed)
    }
}

type SavedTodoKey<'a> = (&'a str, &'a str);
type SavedTodoIndex<'a> = HashMap<SavedTodoKey<'a>, Option<(&'a str, &'a mut SavedTodoEvents)>>;

fn index_saved_todos(
    phases: &mut [SavedTodoPhase],
    find_start: bool,
) -> (SavedTodoIndex<'_>, Option<SavedTodoKey<'_>>) {
    let mut index = HashMap::new();
    let mut started = None;
    let mut multiple_starts = false;
    for phase in phases {
        for task in &mut phase.tasks {
            let key = (phase.name.as_str(), task.content.as_str());
            let status = task.status.as_str();
            if find_start && status == "in_progress" {
                multiple_starts |= started.replace(key).is_some();
            }
            index
                .entry(key)
                .and_modify(|slot| *slot = None)
                .or_insert(Some((status, &mut task.events)));
        }
    }
    (index, started.filter(|_| !multiple_starts))
}

struct SavedTodoTimeline {
    op: String,
    started: Option<String>,
}

#[derive(Default)]
struct SavedTodos {
    phases: Vec<SavedTodoPhase>,
    legacy: Option<Vec<SavedTodoPhase>>,
}

impl SavedTodos {
    fn record(&mut self, kind: Kind, record: &Value, row: usize) -> Option<SavedTodoTimeline> {
        let (data, op) = match kind {
            Kind::Custom if record["customType"] == "user_todo_edit" => (&record["data"], None),
            Kind::Message => {
                let message = &record["message"];
                if message["role"] != "toolResult"
                    || !visible_tool_result(message)
                    || message["toolName"] != "todo"
                    || message["isError"] == true
                {
                    return None;
                }
                let data = &message["details"];
                let details = data.as_object()?;
                let op = details.get("op").and_then(Value::as_str);
                if op == Some("view") || details.contains_key("uncommitted") {
                    return None;
                }
                (data, op)
            }
            _ => return None,
        };
        let mut phases = Vec::<SavedTodoPhase>::deserialize(&data["phases"]).ok()?;
        if phases.iter().flat_map(|phase| &phase.tasks).any(|task| {
            !matches!(
                task.status.as_str(),
                "pending" | "in_progress" | "completed" | "abandoned"
            )
        }) {
            // Older snapshots had other statuses. Keep displaying them, but
            // the CLI does not use them as evidence for activity landmarks.
            self.legacy = Some(phases);
            return None;
        }
        self.legacy = None;
        let mut previous = if op == Some("init") {
            HashMap::new()
        } else {
            index_saved_todos(&mut self.phases, false).0
        };
        let (mut next, start) = index_saved_todos(&mut phases, op == Some("start"));
        let registered = matches!(op, Some("init" | "append")).then_some(row);
        let time = record["message"]["timestamp"]
            .as_u64()
            .filter(|&t| t > 0 && t <= MAX_SAFE_INTEGER as u64);
        for (key, task) in &mut next {
            if let Some((status, events)) = task {
                match previous.remove(key) {
                    Some(Some((_, old))) => **events = std::mem::take(old),
                    // A formerly ambiguous identity doesn't become a new task.
                    Some(None) => {}
                    None => events.registered = registered,
                }
                if *status != "completed" {
                    events.completed = None;
                }
            }
        }
        let timeline = match op {
            Some("start") => {
                let started = start.map(|key| {
                    if let Some(Some((_, events))) = next.get_mut(&key) {
                        if events.starts.len() == MAX_TODO_LINKS {
                            events.starts.pop_front();
                        }
                        events.starts.push_back(row);
                        events.started_at = time;
                    }
                    saved_todo_label(key.1)
                });
                Some(SavedTodoTimeline {
                    op: "start".into(),
                    started,
                })
            }
            Some(op @ ("init" | "append" | "done")) => {
                if op == "done" {
                    for transition in blocks(&data["completedTasks"]) {
                        if let (Some(phase), Some(content)) =
                            (transition["phase"].as_str(), transition["content"].as_str())
                            && let Some(Some(("completed", events))) =
                                next.get_mut(&(phase, content))
                        {
                            events.completed = Some(row);
                            events.completed_at = time;
                        }
                    }
                }
                Some(SavedTodoTimeline {
                    op: op.into(),
                    started: None,
                })
            }
            _ => None,
        };
        self.phases = phases;
        timeline
    }

    fn finish(self, messages: &[Message]) -> Vec<TodoPhase> {
        let phases = self.legacy.unwrap_or(self.phases);
        let tool_id = |row: usize| messages[row].tool.as_ref().map(|tool| tool.id.as_str());
        let mut counts = HashMap::new();
        for row in phases
            .iter()
            .flat_map(|phase| &phase.tasks)
            .flat_map(|task| task.events.rows())
        {
            if let Some(id) = tool_id(row)
                && id.len() <= MAX_TOOL_ID_BYTES
                && !id.trim().is_empty()
                && id.chars().all(|ch| !todo_label_control(ch))
            {
                counts.insert(id, 0u8);
            }
        }
        if !counts.is_empty() {
            for message in messages {
                if message.role == "toolResult"
                    && let Some(tool) = &message.tool
                    && let Some(count) = counts.get_mut(tool.id.as_str())
                {
                    *count = (*count + 1).min(2);
                }
            }
        }
        let resolve = |row| tool_id(row).filter(|id| counts.get(id) == Some(&1));
        let mut remaining = MAX_TODO_LINK_BYTES;
        phases
            .into_iter()
            .map(|phase| TodoPhase {
                name: phase.name,
                tasks: phase
                    .tasks
                    .into_iter()
                    .map(|task| {
                        let links = if remaining == 0 {
                            None
                        } else {
                            let registered = task.events.registered.and_then(resolve);
                            let completed = task.events.completed.and_then(resolve);
                            let starts = task.events.starts.iter().copied().filter_map(resolve);
                            let bytes = registered
                                .into_iter()
                                .chain(completed)
                                .chain(starts.clone())
                                .map(str::len)
                                .sum();
                            match remaining.checked_sub(bytes) {
                                Some(left) if bytes != 0 => {
                                    remaining = left;
                                    Some(TodoLinks {
                                        registered: registered.map(str::to_owned),
                                        completed: completed.map(str::to_owned),
                                        elapsed_ms: if completed.is_some()
                                            && task.events.starts.len() == 1
                                            && starts.clone().next().is_some()
                                        {
                                            task.events
                                                .completed_at
                                                .zip(task.events.started_at)
                                                .and_then(|(end, start)| end.checked_sub(start))
                                                .filter(|&ms| ms > 0)
                                        } else {
                                            None
                                        },
                                        starts: starts.map(str::to_owned).collect(),
                                        ..TodoLinks::default()
                                    })
                                }
                                Some(_) => None,
                                None => {
                                    remaining = 0;
                                    None
                                }
                            }
                        };
                        Todo {
                            content: task.content,
                            status: task.status,
                            links,
                        }
                    })
                    .collect(),
            })
            .collect()
    }
}

fn todo_label_control(ch: char) -> bool {
    ch.is_control() && !matches!(ch, '\t' | '\n')
}

fn saved_todo_label(value: &str) -> String {
    if value.len() > MAX_TODO_LABEL_SOURCE_BYTES {
        return "…".into();
    }
    let mut label = String::new();
    for ch in value.chars().filter(|&ch| !todo_label_control(ch)) {
        if label.len() + ch.len_utf8() > MAX_TODO_LABEL_BYTES {
            label.truncate(label.floor_char_boundary(MAX_TODO_LABEL_BYTES - '…'.len_utf8()));
            label.push('…');
            break;
        }
        label.push(ch);
    }
    label
}

struct SavedReason<'a> {
    role: &'static str,
    text: &'a str,
}

impl<'a> SavedReason<'a> {
    fn read(block: &'a Value) -> Option<Self> {
        if block["type"] != "thinking" || block["narration"] == true {
            return None;
        }
        let role = if block["summary"].as_bool()? {
            "reasoningSummary"
        } else {
            "reasoning"
        };
        let text = string(block, "thinking").trim();
        if text == "reasoning unavailable"
            || text
                .chars()
                .all(|c| c.is_whitespace() || matches!(c, '.' | '…'))
        {
            return None;
        }
        // Never split a token before the hub masks it. The live bridge can
        // page a single block, but the saved preview is one bounded frame.
        let text = if text.len() > MAX_SAVED_REASONING_BYTES {
            OVERSIZED_REASONING
        } else {
            text
        };
        Some(Self { role, text })
    }

    fn message(self) -> Message {
        Message {
            entry_id: None,
            role: self.role.into(),
            text: self.text.to_owned(),
            tool: None,
            timestamp: None,
        }
    }
}

// Hold only the newest reasoning, separate from dialogue and image accounting.
// Split dialogue only at retained reasoning positions.
#[derive(Default)]
struct SavedReasons {
    rows: VecDeque<(usize, usize, Message)>,
    bytes: usize,
}

impl SavedReasons {
    fn push(&mut self, row: usize, offset: usize, reason: SavedReason<'_>) {
        let bytes = reason.text.len();
        while self.rows.len() == MAX_SAVED_REASONING_ROWS
            || self.bytes + bytes > MAX_SAVED_REASONING_BYTES
        {
            let (_, _, old) = self.rows.pop_front().expect("reasoning budget spent");
            self.bytes -= old.text.len();
        }
        self.rows.push_back((row, offset, reason.message()));
        self.bytes += bytes;
    }

    fn push_dialogue(&mut self, out: &mut Vec<Message>, text: String, timestamp: Option<i64>) {
        if text.trim().is_empty() {
            // With no dialogue row, these reasoning rows precede the next row.
            for (row, offset, _) in self.rows.iter_mut().rev() {
                if *row != out.len() || *offset == 0 {
                    break;
                }
                *offset = 0;
            }
        } else {
            out.push(Message {
                entry_id: None,
                role: "assistant".into(),
                text,
                tool: None,
                timestamp,
            });
        }
    }

    fn insert(self, conversation: &mut Conversation) {
        let Conversation {
            messages,
            saved_replies,
            saved_albums,
            layout,
            ..
        } = conversation;
        let Some(&(first, _, _)) = self.rows.front() else {
            saved_replies.retain_mut(|range| {
                let [first, last] = *range;
                let Some(reply) = saved_reply(&messages[first..=last], first) else {
                    return false;
                };
                *range = reply;
                true
            });
            return;
        };
        let mut rows = self.rows.into_iter().peekable();
        let mut replies = std::mem::take(saved_replies).into_iter().peekable();
        let mut merged = Vec::with_capacity(messages.len() + 2 * rows.len());
        let mut originals = std::mem::take(messages).into_iter().enumerate();
        let unchanged = replies.peek().map_or(first, |&[start, _]| first.min(start));
        merged.extend(originals.by_ref().take(unchanged).map(|(_, row)| row));
        let mut albums = saved_albums
            .iter_mut()
            .skip_while(|range| range[1] < unchanged)
            .peekable();
        let mut originals = originals.peekable();
        while let Some((index, message)) = originals.peek() {
            let index = *index;
            let assistant = message.role == "assistant";
            let reply = replies.next_if(|&[start, _]| start == index);
            let last = reply.map_or(index, |[_, last]| last);
            let start = merged.len();
            for (index, message) in originals.by_ref().take(last - index + 1) {
                let row = merged.len();
                insert_reasons(
                    &mut merged,
                    Some(message),
                    std::iter::from_fn(|| {
                        rows.next_if(|(row, _, _)| *row == index)
                            .map(|(_, offset, reason)| (offset, reason))
                    }),
                );
                layout.record(&merged, row);
                // An album endpoint is an image. Reasoning can precede it,
                // but cannot split the image into more rows.
                remap_saved_range(&mut albums, index, merged.len() - 1);
            }
            // Reasoning may split an assistant row, but preceding an
            // attachment from another sender does not make it a reply.
            if reply.is_some() || (assistant && merged.len() - start > 1) {
                saved_replies.extend(saved_reply(&merged[start..], start));
            }
        }
        merged.extend(rows.map(|(_, _, reason)| reason));
        *messages = merged;
    }
}

fn saved_reply(rows: &[Message], start: usize) -> Option<[usize; 2]> {
    let mut parts = rows.iter().enumerate().filter(|(_, row)| {
        matches!(row.role.as_str(), "assistant" | "image") && !row.text.trim().is_empty()
    });
    let (first, row) = parts.next()?;
    let last = match parts.next_back() {
        Some((last, _)) => last,
        None if row.role == "image" => first,
        None => return None,
    };
    Some([start + first, start + last])
}

fn insert_reasons(
    out: &mut Vec<Message>,
    message: Option<Message>,
    reasons: impl Iterator<Item = (usize, Message)>,
) {
    let mut start = 0;
    for (offset, reason) in reasons {
        if offset != start
            && let Some(message) = &message
        {
            let part = &message.text[start..offset];
            out.push(Message {
                entry_id: message.entry_id.clone(),
                role: "assistant".into(),
                text: part.to_owned(),
                tool: None,
                timestamp: message.timestamp,
            });
        }
        out.push(reason);
        start = offset;
    }
    if let Some(mut message) = message {
        if start == 0 {
            out.push(message);
        } else {
            message.text.drain(..start);
            if !message.text.is_empty() {
                out.push(message);
            }
        }
    }
}

fn safe_nonnegative_integer(value: &Value) -> Option<i64> {
    value
        .as_f64()
        .filter(|n| (0.0..=MAX_SAFE_INTEGER as f64).contains(n) && n.fract() == 0.0)
        .map(|n| n as i64)
}

fn saved_message_timestamp(message: &Value, field: &str) -> Option<i64> {
    safe_nonnegative_integer(&message[field]).filter(|&n| n > 0)
}

fn saved_reply_timestamp(message: &Value) -> Option<i64> {
    saved_message_timestamp(message, "completedAt")
        .or_else(|| saved_message_timestamp(message, "timestamp"))
}

fn failure_text(category: &str) -> &'static str {
    FAILURE_TEXTS
        .iter()
        .find_map(|&(key, text)| (key == category).then_some(text))
        .unwrap_or(FAILED_REPLY)
}

fn saved_failure_entry(record: &Value) -> Option<&'static str> {
    (record["customType"] == COMPANION_TURN_FAILURE).then(|| failure_text(string(record, "data")))
}

fn push_failure(out: &mut Vec<Message>, text: &'static str) {
    push(out, ASSISTANT_ERROR, text.into());
}

fn saved_assistant_failure(message: &Value) -> Option<&'static str> {
    // The CLI's AIError flags are persisted as a signed 32-bit bit mask.
    let flags = message["errorId"].as_i64().unwrap_or_default();
    let has_flag = |flag| flags & flag != 0;
    let error = string(message, "errorMessage");
    if matches!(
        string(&message["retryRecovery"], "status"),
        "recovered" | "superseded"
    ) || has_flag(0x0200_0000 | 0x0400_0000) // SilentAbort or UserInterrupt
        || matches!(
            error,
            "__omp.silent_abort__" | "Interrupted by user" | "Stopped by parent agent"
        )
    {
        return None;
    }
    let stop = string(message, "stopReason");
    if !matches!(stop, "error" | "aborted") && error.trim().is_empty() {
        return None;
    }
    let status = message["errorStatus"]
        .as_i64()
        .or_else(|| (100..=599).contains(&flags).then_some(flags));
    let diagnostic = message["errorClassificationMessage"]
        .as_str()
        .unwrap_or(error);
    let diagnostic = diagnostic.to_ascii_lowercase();
    let has = |phrases: &[&str]| phrases.iter().any(|phrase| diagnostic.contains(phrase));
    // Legacy journals may lack structured status and flags. Only select fixed
    // display text; never include the original diagnostic in a transcript.
    let details = &message["stopDetails"];
    let refusal = matches!(string(details, "type"), "refusal" | "sensitive");
    let detail = diagnostic
        .rsplit_once("antigravity quota or rate limit reached: ")
        .map_or(diagnostic.as_str(), |(_, body)| body);
    let category = if (refusal && matches!(string(details, "category"), "cyber" | "cybersecurity"))
        || has(&[
            "cyber_policy",
            "flagged for possible cybersecurity risk",
            "trusted access for cyber",
        ]) {
        "cyber"
    } else if refusal
        || has(&[
            "content_filter",
            "content filter",
            "classifier refusal",
            "content policy",
            "safety policy",
            "blocked by policy",
            "your prompt was flagged as potentially violating our usage policy",
        ])
    {
        "safety"
    } else if has_flag(0x0000_4000) || has(&["access restricted or policy refusal"]) {
        "accountPolicy"
    } else if has_flag(0x0000_8000) {
        "blocked"
    } else if has_flag(0x0080_0000)
        || has(&[
            "context_length_exceeded",
            "maximum context length",
            "context overflow",
            "exceeds the context window",
            "prompt is too long",
        ])
    {
        "contextLength"
    } else if has_flag(0x0100_0000 | 0x4000_0000)
        || matches!(status, Some(401 | 403))
        || has(&[
            "unauthorized",
            "invalid api key",
            "authentication failed",
            "invalid_api_key",
            "http 401",
            "http 403",
        ])
    {
        "authentication"
    } else if has_flag(0x0008_0000)
        || status == Some(402)
        || has(&[
            "quota_exceeded",
            "insufficient_quota",
            "usage limit",
            "quota exhausted",
            "quota_exhausted",
        ])
        || (has(&["quota exceeded"]) && !has(&["concurrent requests quota exceeded"]))
    {
        "usageLimit"
    } else if status == Some(429)
        || detail
            .strip_prefix("429")
            .is_some_and(|tail| !tail.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_'))
        || diagnostic.starts_with("retry budget exhausted after 3 retries: 429 ")
        || [
            "rate limit",
            "rate_limit",
            "rate-limit",
            "too many requests",
            "http 429",
        ]
        .iter()
        .any(|term| detail.contains(term))
    {
        if error.starts_with("Retry budget exhausted after 3 retries: ") {
            "rateLimitExhausted"
        } else {
            "rateLimit"
        }
    } else if detail != diagnostic {
        "usageLimit"
    } else if has_flag(0x8000_0000)
        || status == Some(413)
        || has(&["payload too large", "request entity too large"])
    {
        "payload"
    } else if has_flag(0x0004_0000)
        || matches!(status, Some(408 | 504))
        || has(&["timed out", "etimedout", "timeout"])
    {
        "timeout"
    } else if has_flag(0x0000_2000) || has(&["empty response", "empty output"]) {
        "empty"
    } else if matches!(status, Some(502 | 503 | 529))
        || has(&["service unavailable", "overloaded", "http 503"])
    {
        "unavailable"
    } else if has(&[
        "connection error",
        "connection failed",
        "connection lost",
        "connection reset",
        "network error",
        "econnreset",
        "econnrefused",
        "stream cut",
        "stream disconnected",
        "failed to fetch",
    ]) {
        "connection"
    } else if diagnostic.starts_with("length-stop recovery gave up") {
        "outputLimit"
    } else if stop == "aborted" {
        "stopped"
    } else {
        return Some(FAILED_REPLY);
    };
    Some(failure_text(category))
}

// Older live bridges dropped the marker type. Only recognize a complete
// counter line, never a quoted example, arbitrary extension prose or a link.
fn legacy_shake_marker(text: &str) -> bool {
    let Some((label, counts)) = text
        .strip_prefix("Shaken")
        .and_then(|tail| tail.rsplit_once(" · "))
    else {
        return false;
    };
    if !matches!(
        label,
        "" | " [cold]" | " · while idle" | " · on model switch"
    ) {
        return false;
    }
    let count = |value: &str| {
        let n = value.strip_suffix(['K', 'M', 'B']).unwrap_or(value);
        let integer =
            |s: &str| !s.is_empty() && s.len() <= 16 && s.bytes().all(|c| c.is_ascii_digit());
        n.split_once('.').map_or_else(
            || integer(n),
            |(a, b)| integer(a) && b.len() == 1 && integer(b),
        )
    };
    if let Some(n) = counts.strip_suffix(" tokens freed") {
        return count(n);
    }
    counts.strip_suffix(" tokens").is_some_and(|n| {
        n.split_once(" → ")
            .map_or_else(|| count(n), |(a, b)| count(a) && count(b))
    })
}

fn idle_marker(marker: &Value) -> Option<String> {
    let action = match string(marker, "method") {
        "shake" => "Shaken",
        "remote" => "Server compacted",
        "snapcompact" => "Snapcompacted",
        "handoff" => "Handed off",
        "soft" => "Soft compacted",
        "spotlight" => "Spotlit",
        "smolscan" => "Smolscanned",
        _ => return None,
    };
    let reason = match string(marker, "trigger") {
        "cold-resume" => " [cold]",
        "idle-timer" => " · while idle",
        "model-switch" => " · on model switch",
        "shake" => "",
        _ => return None,
    };
    let before = safe_nonnegative_integer(&marker["tokensBefore"])?;
    let after = safe_nonnegative_integer(&marker["tokensAfter"]);
    let freed = safe_nonnegative_integer(&marker["tokensFreed"]);
    Some(match (after, freed) {
        (Some(n), _) if before > 0 => format!("{action}{reason} · {before} → {n} tokens"),
        (_, Some(n)) if n > 0 => format!("{action}{reason} · {n} tokens freed"),
        _ => format!("{action}{reason} · {before} tokens"),
    })
}

fn compaction_label(record: &Value) -> String {
    // Use the same nonnegative safe-integer counts as the live bridge.
    let Some(before) = safe_nonnegative_integer(&record["tokensBefore"]).filter(|&n| n > 0) else {
        return COMPACTED.into();
    };
    match safe_nonnegative_integer(&record["tokensAfter"]) {
        Some(after) => format!("Compacted · {before} → ~{after} tokens"),
        None => format!("Compacted · {before} tokens before"),
    }
}

fn render(
    kind: Kind,
    record: &Value,
    conversation: &mut Conversation,
    images: &mut SavedImages,
    reasoning: &mut SavedReasons,
    timeline: Option<SavedTodoTimeline>,
) {
    let out = &mut conversation.messages;
    match kind {
        Kind::Compaction => push(out, "compaction", compaction_label(record)),
        Kind::BranchSummary => push(out, "branchSummary", string(record, "summary").to_owned()),
        Kind::CustomMessage => render_custom(record, out, images),
        Kind::Message => {
            let message = &record["message"];
            let role = string(message, "role");
            let content = &message["content"];
            let start = out.len();
            match role {
                "user" if visible_user(message) => {
                    let text = content_text(content);
                    if !text.trim().is_empty() {
                        out.push(Message {
                            entry_id: None,
                            role: role.into(),
                            text,
                            tool: None,
                            timestamp: saved_message_timestamp(message, "timestamp"),
                        });
                    }
                    let first = out.len();
                    images.append(out, content);
                    if out.len() - first >= 2 {
                        conversation.saved_albums.push([first, out.len() - 1]);
                    }
                }
                "developer" => push(out, role, content_text(content)),
                "assistant" => {
                    let first = out.len();
                    render_assistant(message, out, images, reasoning);
                    // Keep the journal boundary until images and reasoning have settled.
                    if out.len() - first > 1
                        || out.get(first).is_some_and(|row| row.role == "image")
                    {
                        conversation.saved_replies.push([first, out.len() - 1]);
                    }
                    if let Some(text) = saved_assistant_failure(message) {
                        push_failure(out, text);
                    }
                }
                "toolResult" if visible_tool_result(message) => {
                    let (todo_op, started) = timeline
                        .map(|timeline| (Some(timeline.op), timeline.started))
                        .unwrap_or_default();
                    out.push(Message {
                        entry_id: None,
                        role: role.into(),
                        text: content_text(content),
                        timestamp: saved_message_timestamp(message, "timestamp"),
                        tool: Some(Tool {
                            id: string(message, "toolCallId").into(),
                            name: string(message, "toolName").into(),
                            failed: message["isError"] == true,
                            chat: (message["toolName"] == "write" && message["isError"] != true)
                                .then(|| irc_chat(message)).flatten(),
                            todo_op,
                            started,
                            handoff: handoff_result(
                                string(message, "toolName"),
                                &message["details"],
                            ),
                            ..Tool::default()
                        }),
                    });
                    // Saved transcripts have no live source cursors. Preserve
                    // ownership without copying tool output or task events.
                    let first = out.len();
                    images.append(out, content);
                    let id = string(message, "toolCallId");
                    for image in &mut out[first..] {
                        image.tool = Some(Tool {
                            id: if id.len() <= MAX_TOOL_ID_BYTES {
                                id.into()
                            } else {
                                String::new()
                            },
                            ..Tool::default()
                        });
                    }
                }
                "bashExecution" | "pythonExecution" => {
                    let (field, language) = if role == "bashExecution" {
                        ("command", "bash")
                    } else {
                        ("code", "python")
                    };
                    let mut text = String::new();
                    append_code(&mut text, language, string(message, field));
                    append_code(&mut text, "", string(message, "output"));
                    if message["cancelled"] == true {
                        append_block(&mut text, "Cancelled");
                    } else if let Some(code) =
                        message["exitCode"].as_i64().filter(|code| *code != 0)
                    {
                        append_block(&mut text, &format!("Exit code: {code}"));
                    }
                    push(out, role, text);
                    images.append(out, &message["images"]);
                }
                "custom" | "hookMessage" => render_custom(message, out, images),
                _ => {}
            }
            if matches!(role, "user" | "assistant")
                && let Some(id) = source_id(record)
            {
                for part in &mut out[start..] {
                    if matches!(part.role.as_str(), "user" | "assistant" | "image") {
                        part.entry_id = Some(id.to_owned());
                    }
                }
            }
        }
        Kind::Custom => {
            if let Some(text) = saved_failure_entry(record) {
                push_failure(out, text);
            } else if record["customType"] == "shake-delta-v1"
                && let Some(label) = idle_marker(&record["data"]["marker"])
            {
                push(out, "compaction", label);
            }
        }
        Kind::Metadata | Kind::Session => {}
    }
}

fn approval_tool_id(item: &Value) -> Option<&str> {
    let id = string(item, "toolCallId");
    (!id.is_empty() && id.len() <= MAX_TOOL_ID_BYTES).then_some(id)
}

fn read_approval(value: &Value) -> Option<ApprovalReceipt> {
    let reviewer = value["reviewer"].as_str()?;
    let justification = value["justification"].as_str()?;
    let instructions = value["instructions"].as_array()?;
    if reviewer.trim().is_empty()
        || reviewer.len() > 4096
        || justification.len() > 16 * 1024
        || instructions.len() > 128
        || instructions
            .iter()
            .any(|text| text.as_str().is_none_or(|text| text.len() > 16 * 1024))
    {
        return None;
    }
    ApprovalReceipt::deserialize(value).ok()
}

struct SavedApproval {
    receipt: Option<ApprovalReceipt>,
    before: usize,
    call: Option<usize>,
    ambiguous: bool,
}

#[derive(Default)]
struct SavedApprovals(HashMap<String, SavedApproval>);

impl SavedApprovals {
    fn record(&mut self, record: &Value, before: usize) {
        let data = &record["data"];
        if record["customType"] == "companion-approval-receipt"
            && let Some(id) = approval_tool_id(data)
        {
            if let Some(existing) = self.0.get_mut(id) {
                existing.ambiguous = true;
            } else {
                self.0.insert(
                    id.into(),
                    SavedApproval {
                        receipt: read_approval(&data["approval"]),
                        before,
                        call: None,
                        ambiguous: false,
                    },
                );
            }
        }
    }

    fn attach(mut self, rows: &mut [Message]) {
        if self.0.is_empty() {
            return;
        }
        for (i, row) in rows
            .iter()
            .enumerate()
            .filter(|(_, row)| row.role == "toolCall")
        {
            let Some(saved) = row.tool.as_ref().and_then(|tool| self.0.get_mut(&tool.id)) else {
                continue;
            };
            saved.ambiguous |= saved.call.replace(i).is_some();
        }
        for saved in self.0.into_values().filter(|saved| !saved.ambiguous) {
            if let Some(i) = saved.call.filter(|&i| i < saved.before) {
                rows[i].tool.as_mut().unwrap().approval = saved.receipt;
            }
        }
    }
}

fn provider_row(
    out: &mut Vec<Message>,
    name: &str,
    title: &str,
    status: &str,
    detail: &str,
    approval: Option<ApprovalReceipt>,
) {
    let text = detail[..detail.floor_char_boundary(16 * 1024)].to_owned();
    if name == "approval" {
        push(out, "providerApproval", text);
        return;
    }
    if name == "steer" && title == "Steered" && status == "completed" {
        push(out, "providerSteer", text);
        return;
    }
    out.push(Message {
        entry_id: None,
        role: if matches!(status, "pending" | "in_progress") {
            "toolCall"
        } else {
            "toolResult"
        }
        .into(),
        text,
        timestamp: None,
        tool: Some(Tool {
            name: name.chars().take(128).collect(),
            intent: title.chars().take(256).collect(),
            failed: matches!(status, "failed" | "cancelled"),
            approval,
            ..Tool::default()
        }),
    });
}

fn legacy_activity(record: &Value, out: &mut Vec<Message>) -> bool {
    let details = &record["details"];
    if record["customType"] != "external-agent-activity"
        || details["schemaVersion"] != 1
        || details["provider"] != "agy"
    {
        return false;
    }
    let start = out.len();
    for item in blocks(&details["items"]).take(512) {
        match string(item, "kind") {
            "tool" => {
                let name = match string(item, "toolKind") {
                    "" | "approval" => "tool",
                    name => name,
                };
                let mut detail = String::new();
                for diff in blocks(&item["diffs"]).take(12) {
                    let Some(path) = diff["path"].as_str() else {
                        continue;
                    };
                    let added = diff["addedLines"].as_u64().unwrap_or_default();
                    let removed = diff["removedLines"].as_u64().unwrap_or_default();
                    append_block(
                        &mut detail,
                        &format!("{} (+{added}/-{removed})", saved_todo_label(path)),
                    );
                }
                provider_row(
                    out,
                    name,
                    string(item, "title"),
                    string(item, "status"),
                    &detail,
                    None,
                );
            }
            "plan" => {
                let entries = blocks(&item["entries"])
                    .take(128)
                    .map(|task| saved_todo_label(string(task, "content")))
                    .collect::<Vec<_>>();
                provider_row(
                    out,
                    "todo",
                    "Provider plan",
                    "completed",
                    &entries.join("\n"),
                    None,
                );
            }
            "steer" => provider_row(
                out,
                "steer",
                "Steered",
                "completed",
                string(item, "text"),
                None,
            ),
            "compaction" => provider_row(
                out,
                "compaction",
                "Context compacted",
                "completed",
                "",
                None,
            ),
            _ => {}
        }
    }
    out.len() != start
}

// Provider call IDs are only meaningful inside their turn. Never put one
// in Tool.id: that field also identifies native results and terminals.
#[derive(Default)]
struct ProviderApproval {
    report: Option<usize>,
    target: Option<usize>,
    ambiguous: bool,
    receipt: Option<ApprovalReceipt>,
}

fn provider_items(message: &Value) -> impl Iterator<Item = (usize, &Value)> {
    let end = message["content"].as_array().map_or(0, Vec::len) as u64;
    blocks(&message["providerActivity"])
        .enumerate()
        .filter(|(_, item)| item["before"].as_u64().is_some())
        .scan(0, move |previous, entry| {
            let before = entry.1["before"].as_u64()?;
            if before < *previous || before > end {
                return None;
            }
            *previous = before;
            Some(entry)
        })
}

fn provider_approvals(message: &Value) -> HashMap<&str, ProviderApproval> {
    let mut approvals = HashMap::<_, ProviderApproval>::new();
    for (index, item) in provider_items(message) {
        if item["name"] == "approval"
            && let Some(id) = approval_tool_id(item)
        {
            let approval = approvals.entry(id).or_default();
            if approval.report.replace(index).is_some() {
                approval.ambiguous = true;
            } else {
                approval.receipt = read_approval(&item["approval"]);
            }
        }
    }
    if !approvals.is_empty() {
        for (index, item) in provider_items(message).filter(|(_, item)| item["name"] != "approval")
        {
            if let Some(approval) = approval_tool_id(item).and_then(|id| approvals.get_mut(id)) {
                approval.ambiguous |= approval.target.replace(index).is_some();
            }
        }
        approvals.retain(|_, approval| {
            !approval.ambiguous && approval.target.is_some() && approval.receipt.is_some()
        });
    }
    approvals
}

fn render_assistant(
    message: &Value,
    out: &mut Vec<Message>,
    images: &mut SavedImages,
    reasoning: &mut SavedReasons,
) {
    let content = &message["content"];
    let timestamp = saved_reply_timestamp(message);
    let mut text = content.as_str().unwrap_or_default().to_owned();
    let mut approvals = provider_approvals(message);
    let mut activity = provider_items(message).peekable();
    for (index, block) in blocks(content).map(Some).chain([None]).enumerate() {
        while let Some((slot, item)) =
            activity.next_if(|(_, item)| item["before"].as_u64() == Some(index as u64))
        {
            let name = string(item, "name");
            let approval = approval_tool_id(item).and_then(|id| approvals.get_mut(id));
            if approval
                .as_ref()
                .is_some_and(|approval| approval.report == Some(slot))
            {
                continue;
            }
            let approval = approval
                .filter(|approval| approval.target == Some(slot))
                .and_then(|approval| approval.receipt.take());
            reasoning.push_dialogue(out, std::mem::take(&mut text), timestamp);
            provider_row(
                out,
                name,
                string(item, "title"),
                string(item, "status"),
                string(item, "detail"),
                approval,
            );
        }
        let Some(block) = block else { break };
        if block["type"].as_str() == Some("toolCall") {
            reasoning.push_dialogue(out, std::mem::take(&mut text), timestamp);
            let args = &block["arguments"];
            let target = ["path", "command", "pattern", "query", "url", "op"]
                .into_iter()
                .find_map(|key| args[key].as_str())
                .unwrap_or_default();
            out.push(Message {
                entry_id: None,
                role: "toolCall".into(),
                text: if args.is_null() {
                    String::new()
                } else {
                    format!("{args:#}")
                },
                timestamp: None,
                tool: Some(Tool {
                    id: string(block, "id").into(),
                    name: string(block, "name").into(),
                    target: target
                        .lines()
                        .next()
                        .unwrap_or_default()
                        .chars()
                        .take(256)
                        .collect(),
                    intent: string(args, "i").into(),
                    handoff: handoff_call(string(block, "name"), args),
                    ..Tool::default()
                }),
            });
        } else if block["type"] == "image" {
            reasoning.push_dialogue(out, std::mem::take(&mut text), timestamp);
            images.push(out, block, timestamp);
        } else if let Some(reason) = SavedReason::read(block) {
            reasoning.push(out.len(), text.len(), reason);
        } else {
            append_content(&mut text, block);
        }
    }
    reasoning.push_dialogue(out, text, timestamp);
}

fn irc_chat(message: &Value) -> Option<String> {
    message["details"]["chat"].as_str().filter(|id| valid_entry_id(id)).map(str::to_owned)
}

fn render_custom(message: &Value, out: &mut Vec<Message>, images: &mut SavedImages) {
    if message["customType"] == "companion-owner-result"
        && let Some(request) = handoff_request(&message["details"])
    {
        out.push(Message {
            entry_id: None,
            role: "toolResult".into(),
            text: String::new(),
            tool: Some(Tool {
                name: "owner_reply".into(),
                handoff: Some(HandoffActivity {
                    action: "received".into(),
                    requests: vec![request],
                }),
                ..Tool::default()
            }),
            timestamp: saved_message_timestamp(message, "timestamp"),
        });
    } else if message["customType"] == "idle-compaction-marker" && message["display"] == true {
        push(
            out,
            "compaction",
            idle_marker(&message["details"]).unwrap_or_else(|| COMPACTED.into()),
        );
    } else if let Some(prompt) = skill_prompt(message) {
        push(out, "user", prompt);
    } else if message["display"] == true {
        let content = &message["content"];
        let index = out.len();
        push(out, "custom", content_text(content));
        if message["customType"] == "irc:incoming"
            && let Some(chat) = irc_chat(message)
            && let Some(row) = out.get_mut(index)
        {
            row.tool = Some(Tool { name: "irc".into(), chat: Some(chat), ..Tool::default() });
        }
        images.append(out, content);
    }
}

fn skill_prompt(message: &Value) -> Option<String> {
    if message["customType"].as_str() != Some("skill-prompt")
        || message["attribution"].as_str() != Some("user")
    {
        return None;
    }
    let details = &message["details"];
    for field in ["__queueChipText", "prompt"] {
        let prompt = string(details, field).trim();
        if !prompt.is_empty() {
            return Some(prompt.to_owned());
        }
    }
    let name = string(details, "name").trim();
    let args = string(details, "args").trim();
    match (name.is_empty(), args.is_empty()) {
        (true, true) => None,
        (true, false) => Some(args.to_owned()),
        (false, true) => Some(format!("/skill:{name}")),
        (false, false) => Some(format!("/skill:{name} {args}")),
    }
}

fn string<'a>(record: &'a Value, key: &str) -> &'a str {
    record[key].as_str().unwrap_or_default()
}

fn blocks(content: &Value) -> impl Iterator<Item = &Value> {
    content.as_array().into_iter().flatten()
}

fn content_text(content: &Value) -> String {
    if let Some(text) = content.as_str() {
        return text.to_owned();
    }
    let mut text = String::new();
    for block in blocks(content) {
        append_content(&mut text, block);
    }
    text
}

fn append_content(text: &mut String, block: &Value) {
    let attachment = match string(block, "type") {
        "text" => {
            text.push_str(string(block, "text"));
            return;
        }
        "audio" => "[Audio attachment]",
        "video" => "[Video attachment]",
        _ => return, // Includes both plain and redacted thinking, and provider-only content.
    };
    append_block(text, attachment);
    text.push_str("\n\n");
}

fn append_block(text: &mut String, block: &str) {
    if !text.is_empty() && !text.ends_with("\n\n") {
        if !text.ends_with('\n') {
            text.push('\n');
        }
        text.push('\n');
    }
    text.push_str(block);
}

fn append_code(text: &mut String, language: &str, code: &str) {
    if code.is_empty() {
        return;
    }
    // A command or tool result may itself contain Markdown fences.
    let width = code
        .as_bytes()
        .split(|&byte| byte != b'`')
        .map(<[u8]>::len)
        .max()
        .unwrap_or(0);
    let fence = "`".repeat((width + 1).max(3));
    append_block(text, &fence);
    text.push_str(language);
    text.push('\n');
    text.push_str(code);
    if !code.ends_with('\n') {
        text.push('\n');
    }
    text.push_str(&fence);
}

fn push(out: &mut Vec<Message>, role: &str, text: String) {
    if !text.trim().is_empty() {
        out.push(Message {
            entry_id: None,
            role: role.to_owned(),
            text,
            tool: None,
            timestamp: None,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::io::Cursor;

    const HEADER: &str = r#"{"type":"session","version":3,"id":"test","cwd":"/example"}"#;

    fn transcript(body: &str) -> Vec<Message> {
        load_transcript(
            &mut Cursor::new(format!("{HEADER}\n{body}")),
            "test",
            None,
            Projection::Full(None),
        )
        .unwrap()
        .messages
    }

    #[test]
    fn reply_ids_follow_visible_saved_parts_but_not_reasoning_or_unsafe_references() {
        let rows = transcript(concat!(
            r#"{"type":"message","id":"input_1","parentId":null,"message":{"role":"user","content":"Check"}}"#,
            "\n",
            r#"{"type":"message","id":"Reply-2","parentId":"input_1","message":{"role":"assistant","content":[{"type":"text","text":"First"},{"type":"thinking","summary":false,"thinking":"hidden"},{"type":"text","text":"second"}]}}"#
        ));
        let wire = serde_json::to_value(&rows).unwrap();
        assert_eq!(wire[0]["entryId"], "input_1");
        assert_eq!(wire[1]["entryId"], "Reply-2");
        assert!(wire[2].get("entryId").is_none());
        assert_eq!(wire[3]["entryId"], "Reply-2");
        assert_eq!(serde_json::from_value::<Vec<Message>>(wire).unwrap(), rows);
        for bad in ["", "../other", "a?turns=2", "name\ntext", &"a".repeat(129)] {
            let row: Message =
                serde_json::from_value(json!({"role":"user","entryId":bad,"text":"Check"}))
                    .unwrap();
            assert_eq!(row.entry_id, None);
        }
    }

    #[test]
    fn merged_catalog_orders_both_stores_without_collapsing_conflicting_ids() -> io::Result<()> {
        let fixture = ImageTestDir::new();
        let agent = canonicalize(&fixture.0)?;
        let primary = agent.join("sessions");
        let companion = agent.join("companion").join("sessions");
        let blobs = agent.join("blobs");
        let bytes = STANDARD.decode(PNG).unwrap();
        let hash = image_blob_id(&bytes);
        fs::create_dir(&blobs)?;
        fs::write(blobs.join(&hash), bytes)?;
        let image = json!({
            "type": "message", "id": "image", "message": {"role": "user", "content": [
                {"type": "image", "mimeType": "image/png", "data": format!("blob:sha256:{hash}")}
            ]}
        });
        for (root, title, modified) in [(&primary, "Normal", 1), (&companion, "Managed", 2)] {
            let bucket = root.join("bucket");
            fs::create_dir_all(&bucket)?;
            let path = bucket.join("test.jsonl");
            let header =
                json!({"type": "session", "id": "test", "cwd": "/example", "title": title});
            fs::write(&path, format!("{header}\n{image}\n"))?;
            fs::OpenOptions::new().write(true).open(path)?.set_times(
                fs::FileTimes::new().set_modified(
                    SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(modified),
                ),
            )?;
        }
        let sessions = list_with_companion(&primary, &companion)?;
        assert_eq!(sessions.len(), 2);
        assert_eq!((&*sessions[0].id, &*sessions[0].title), ("test", "Managed"));
        assert_eq!((&*sessions[1].id, &*sessions[1].title), ("test", "Normal"));
        assert_eq!(
            sessions[0].path.as_os_str(),
            companion.join("bucket").join("test.jsonl").as_os_str()
        );
        assert_eq!(
            sessions[1].path.as_os_str(),
            primary.join("bucket").join("test.jsonl").as_os_str()
        );
        let alias = agent
            .join("companion")
            .join("..")
            .join("companion")
            .join("sessions");
        let rejected = list_with_companion(&primary, &alias)?;
        assert_eq!(rejected.len(), 1);
        assert_eq!(rejected[0].title, "Normal");
        let expected = format!("data:image/png;base64,{PNG}");
        assert!(
            load(&sessions[0])?
                .messages
                .iter()
                .any(|message| message.role == "image" && message.text == expected)
        );
        fs::remove_dir_all(&companion)?;
        assert_eq!(
            list_with_companion(&primary, &companion)?[0].title,
            "Normal"
        );
        Ok(())
    }

    #[test]
    fn explicit_null_title_slot_clears_the_header_title() {
        let mut file = Cursor::new(b"{\"type\":\"title\",\"title\":null}\n{\"type\":\"session\",\"id\":\"a\",\"title\":\"stale\"}\n");
        assert_eq!(read_header(&mut file, &mut Vec::new()).unwrap().title, None);
    }

    #[test]
    fn a_late_side_branch_record_does_not_steal_the_active_leaf() {
        let messages = transcript(
            r#"
{"type":"message","id":"root","parentId":null,"message":{"role":"user","content":"Start"}}
{"type":"message","id":"left","parentId":"root","message":{"role":"assistant","content":[{"type":"text","text":"Old reply"}]}}
{"type":"message","id":"right","parentId":"root","message":{"role":"assistant","content":[{"type":"text","text":"Active reply"}]}}
{"type":"model_usage","id":"usage","parentId":"left","activeLeafId":"right"}
{"type":"message","id":"partial""#,
        );
        assert_eq!(
            messages.iter().map(|m| m.text.as_str()).collect::<Vec<_>>(),
            ["Start", "Active reply"]
        );
    }

    #[test]
    fn native_steer_stays_in_order_without_becoming_a_tool_or_granting_file_access() {
        let row = json!({"role":"toolResult","text":"Look at [a](private.txt)",
            "tool":{"id":"","name":"steer","intent":"Steered"}});
        let steer: Message = serde_json::from_value(row.clone()).unwrap();
        assert_eq!(steer.label(), "You");
        assert!(!steer.is_tool() && !steer.can_reference_files());
        let encoded = serde_json::to_value(&steer).unwrap();
        assert_eq!(encoded["text"], "");
        assert_eq!(serde_json::from_value::<Message>(encoded).unwrap(), steer);
        let mut tool = row;
        tool["tool"]["id"] = json!("real-call");
        assert!(serde_json::from_value::<Message>(tool).unwrap().is_tool());

        let body = r#"{"type":"message","id":"a","message":{"role":"assistant","provider":"agy","content":[{"type":"text","text":"Before"},{"type":"text","text":"After"}],"providerActivity":[{"before":1,"name":"steer","title":"Steered","detail":"Look at [a](private.txt)","status":"completed"}]}}"#;
        let saved = load_transcript(
            &mut Cursor::new(format!("{HEADER}\n{body}")),
            "test",
            None,
            Projection::Full(None),
        )
        .unwrap();
        assert_eq!(saved.messages[0].text, "Before");
        assert_eq!(saved.messages[1], steer);
        assert_eq!(saved.messages[2].text, "After");
    }

    #[test]
    fn saved_provider_work_keeps_boundaries_and_has_no_file_authority() {
        let body = r#"
{"type":"message","id":"a","message":{"role":"assistant","provider":"agy","content":[{"type":"thinking","summary":true,"thinking":"Checking"},{"type":"text","text":"First"},{"type":"text","text":"Answer"}],"providerActivity":[{"before":1,"name":"approval","detail":"[receipt](secret)"},{"before":1,"name":"read","title":"Lookup","detail":"[private](secret)","status":"completed"},{"before":2,"name":"todo","title":"Plan","detail":"1/1","status":"completed","tasks":[{"content":"Lookup","status":"completed","links":{"registered":"fake"}}]},{"before":3,"name":"edit","title":"Update","detail":"Cancelled","status":"cancelled"}]}}"#;
        let result = load_transcript(
            &mut Cursor::new(format!("{HEADER}\n{body}")),
            "test",
            None,
            Projection::Full(None),
        )
        .unwrap();
        let rows = &result.messages;
        assert_eq!(
            rows.iter().map(|row| row.text.as_str()).collect::<Vec<_>>(),
            [
                "Checking",
                "[receipt](secret)",
                "[private](secret)",
                "First",
                "1/1",
                "Answer",
                "Cancelled"
            ]
        );
        assert!(rows[6].tool.as_ref().unwrap().failed);
        assert!(rows[..3].iter().all(|row| !row.can_reference_files()));
        let wire = serde_json::to_value(&rows[1]).unwrap();
        assert_eq!(wire["text"], "");
        assert_eq!(serde_json::from_value::<Message>(wire).unwrap(), rows[1]);
        assert_eq!(result.todos[0].tasks[0].content, "Lookup");
        assert!(result.todos[0].tasks[0].links.is_none());
    }

    #[test]
    fn saved_receipts_stay_on_their_branch_and_require_unambiguous_calls() {
        let rows = transcript(
            r#"
{"type":"message","id":"u","message":{"role":"user","content":"Review these inputs"}}
{"type":"custom","id":"early","parentId":"u","customType":"companion-approval-receipt","data":{"toolCallId":"future","approval":{"reviewer":"reviewer","justification":"No preceding call","instructions":[],"approved":true}}}
{"type":"message","id":"a","parentId":"early","message":{"role":"assistant","content":[{"type":"toolCall","id":"safe","name":"read"},{"type":"toolCall","id":"reused","name":"read"},{"type":"toolCall","id":"reused","name":"read"},{"type":"toolCall","id":"other","name":"read"},{"type":"toolCall","id":"future","name":"read"}]}}
{"type":"custom","id":"r","parentId":"a","customType":"companion-approval-receipt","data":{"toolCallId":"safe","approval":{"reviewer":"reviewer","justification":"Matches [read scope](private.txt)","instructions":["Read only"],"approved":true}}}
{"type":"custom","id":"duplicate","parentId":"r","customType":"companion-approval-receipt","data":{"toolCallId":"reused","approval":{"reviewer":"reviewer","justification":"Ambiguous","instructions":[],"approved":true}}}
{"type":"message","id":"s","parentId":"duplicate","message":{"role":"toolResult","toolCallId":"safe","toolName":"read","content":"Read completed"}}
{"type":"custom","id":"inactive","parentId":"a","activeLeafId":"s","customType":"companion-approval-receipt","data":{"toolCallId":"other","approval":{"reviewer":"reviewer","justification":"Only on another branch","instructions":[],"approved":true}}}"#,
        );
        let [(row, receipt)] = rows
            .iter()
            .filter_map(|row| Some((row, row.tool.as_ref()?.approval.as_ref()?)))
            .collect::<Vec<_>>()
            .try_into()
            .expect("one receipt on the active branch");
        assert_eq!(row.role, "toolCall");
        assert_eq!(row.tool.as_ref().unwrap().id, "safe");
        assert_eq!(receipt.instructions, ["Read only"]);
        assert!(!row.can_reference_files());
        let wire = serde_json::to_value(row).unwrap();
        assert_eq!(
            wire["tool"]["approval"]["justification"],
            "Matches [read scope](private.txt)"
        );
        assert_eq!(&serde_json::from_value::<Message>(wire).unwrap(), row);
    }

    #[test]
    fn saved_provider_receipts_require_an_exact_match_in_the_same_turn() {
        let rows = transcript(
            r#"
{"type":"message","id":"a","message":{"role":"assistant","provider":"agy","content":[],"providerActivity":[{"before":0,"name":"read","title":"Read files","status":"completed","detail":"first.txt","toolCallId":"unreviewed"},{"before":0,"name":"approval","detail":"Auto-approved read","toolCallId":"reviewed","approval":{"reviewer":"checker","justification":"Read-only","instructions":["Read inputs"],"approved":true}},{"before":0,"name":"read","title":"Read files","status":"completed","detail":"second.txt","toolCallId":"reviewed"},{"before":0,"name":"approval","detail":"No matching call","toolCallId":"other-turn","approval":{"reviewer":"checker","justification":"Unknown call","instructions":[],"approved":false}}]}}
{"type":"message","id":"b","parentId":"a","message":{"role":"assistant","provider":"agy","content":[],"providerActivity":[{"before":0,"name":"read","title":"Read files","status":"completed","detail":"third.txt","toolCallId":"other-turn"}]}}"#,
        );
        assert_eq!(
            rows.iter().map(|row| row.text.as_str()).collect::<Vec<_>>(),
            ["first.txt", "second.txt", "No matching call", "third.txt"]
        );
        assert_eq!(rows[2].role, "providerApproval");
        let tool = |i: usize| rows[i].tool.as_ref().unwrap();
        assert!(tool(0).approval.is_none() && tool(3).approval.is_none());
        assert_eq!(
            tool(1).approval.as_ref().unwrap().justification,
            "Read-only"
        );
        assert!(
            tool(1).id.is_empty(),
            "provider IDs are not native terminal IDs"
        );
    }

    #[test]
    fn old_approval_batches_and_activity_precede_only_their_own_answer() {
        let rows = transcript(
            r#"
{"type":"message","id":"a","message":{"role":"assistant","provider":"agy","content":[{"type":"text","text":"Answer"}]}}
{"type":"custom_message","id":"b","parentId":"a","customType":"dev.arboreal.omp-antigravity.tool-log","display":true,"content":"Receipt one"}
{"type":"custom_message","id":"c","parentId":"b","customType":"dev.arboreal.omp-antigravity.tool-log","display":true,"content":"Receipt two"}
{"type":"custom_message","id":"d","parentId":"c","customType":"external-agent-activity","display":true,"content":"Duplicate dump","details":{"provider":"agy","schemaVersion":1,"items":[{"kind":"tool","title":"Scan","toolKind":"read","status":"completed","rawOutput":"private"}]}}
{"type":"message","id":"e","parentId":"d","message":{"role":"user","content":"Next turn"}}"#,
        );
        assert_eq!(
            rows.iter().map(|row| row.text.as_str()).collect::<Vec<_>>(),
            ["Receipt one", "Receipt two", "", "Answer", "Next turn"]
        );
        assert_eq!(rows[2].tool.as_ref().unwrap().intent, "Scan");
    }

    #[test]
    fn cold_shake_is_work_without_revealing_delta_contents_or_hiding_prose() {
        let messages = transcript(
            r#"
{"type":"custom","id":"a","customType":"shake-delta-v1","data":{"marker":{"method":"shake","trigger":"cold-resume","tokensBefore":474000,"tokensAfter":437000},"ops":["private"]}}
{"type":"custom","id":"b","parentId":"a","customType":"shake-delta-v1","data":{"ops":["private"]}}
{"type":"custom_message","id":"c","parentId":"b","customType":"idle-compaction-marker","display":true,"content":"private","details":{"method":"shake","trigger":"shake","tokensBefore":100,"tokensFreed":10}}"#,
        );
        assert_eq!(
            messages
                .iter()
                .map(|m| (m.role.as_str(), m.text.as_str()))
                .collect::<Vec<_>>(),
            [
                ("compaction", "Shaken [cold] · 474000 → 437000 tokens"),
                ("compaction", "Shaken · 10 tokens freed"),
            ]
        );
        let wire = |role: &str, text: &str| {
            serde_json::from_value::<Message>(json!({"role":role,"text":text})).unwrap()
        };
        let label = "Shaken [cold] · 474K → 437K tokens";
        assert_eq!(wire("custom", label).role, "compaction");
        assert_eq!(wire("user", label).role, "user");
        assert_eq!(
            wire("custom", &format!("{label}\nMore information")).role,
            "custom"
        );
    }

    #[test]
    fn saved_compactions_show_only_the_live_label_and_keep_branch_summaries() {
        let messages = transcript(
            r#"
{"type":"message","id":"u","message":{"role":"user","content":"Before"}}
{"type":"compaction","id":"a","parentId":"u","summary":"[Private](private.txt)","tokensBefore":4200,"tokensAfter":2100}
{"type":"compaction","id":"b","parentId":"a","summary":"Private","tokensBefore":3000}
{"type":"compaction","id":"c","parentId":"b","summary":"Private","tokensBefore":0,"tokensAfter":1200}
{"type":"compaction","id":"d","parentId":"c","summary":"Private","tokensBefore":9007199254740992,"tokensAfter":1000}
{"type":"compaction","id":"e","parentId":"d","tokensBefore":1500,"tokensAfter":0}
{"type":"compaction","id":"f","parentId":"e","tokensBefore":1200,"tokensAfter":3.5}
{"type":"branch_summary","id":"s","parentId":"f","summary":"Visible branch context"}
{"type":"message","id":"r","parentId":"s","message":{"role":"assistant","content":"After"}}"#,
        );
        assert_eq!(
            messages
                .iter()
                .map(|row| (row.role.as_str(), row.text.as_str()))
                .collect::<Vec<_>>(),
            [
                ("user", "Before"),
                ("compaction", "Compacted · 4200 → ~2100 tokens"),
                ("compaction", "Compacted · 3000 tokens before"),
                ("compaction", "Compacted"),
                ("compaction", "Compacted"),
                ("compaction", "Compacted · 1500 → ~0 tokens"),
                ("compaction", "Compacted · 1200 tokens before"),
                ("branchSummary", "Visible branch context"),
                ("assistant", "After"),
            ]
        );
        let frame = serde_json::to_string(&messages).unwrap();
        assert!(!frame.contains("Private"));
    }

    #[test]
    fn saved_snapcompact_rescue_replaces_only_the_matching_parent_marker() {
        let messages = transcript(
            r#"
{"type":"message","id":"u","message":{"role":"user","content":"Before"}}
{"type":"compaction","id":"stale","parentId":"u","method":"snapcompact","firstKeptEntryId":"u","tokensBefore":4200,"tokensAfter":3000}
{"type":"compaction","id":"inactive","parentId":"stale","method":"snapcompact","firstKeptEntryId":"u","tokensBefore":4200,"tokensAfter":2700}
{"type":"compaction","id":"rescue","parentId":"stale","method":"snapcompact","firstKeptEntryId":"u","tokensBefore":4200,"tokensAfter":2100}
{"type":"compaction","id":"new","parentId":"rescue","method":"snapcompact","firstKeptEntryId":"u","tokensBefore":3900,"tokensAfter":1800}
{"type":"model_change","id":"model","parentId":"new"}
{"type":"compaction","id":"later","parentId":"model","method":"snapcompact","firstKeptEntryId":"u","tokensBefore":3900,"tokensAfter":1500}
{"type":"message","id":"r","parentId":"later","message":{"role":"assistant","content":"After"}}"#,
        );
        assert_eq!(
            messages
                .iter()
                .map(|row| row.text.as_str())
                .collect::<Vec<_>>(),
            [
                "Before",
                "Compacted · 4200 → ~2100 tokens",
                "Compacted · 3900 → ~1800 tokens",
                "Compacted · 3900 → ~1500 tokens",
                "After",
            ]
        );
    }

    #[test]
    fn legacy_wire_compaction_summaries_cannot_expose_text_or_reference_files() {
        let row: Message = serde_json::from_value(json!({
            "role": "compactionSummary",
            "text": "Private summary [notes](private.txt) ![photo](private.png)",
        }))
        .unwrap();
        assert_eq!(row.text, "Compacted");
        assert!(
            crate::files::texts(None, std::slice::from_ref(&row))
                .next()
                .is_none()
        );
    }

    #[test]
    fn message_wire_timestamp_is_optional_and_round_trips_as_unix_milliseconds() {
        let legacy = json!({"role": "assistant", "text": "Saved reply"});
        let row: Message = serde_json::from_value(legacy.clone()).unwrap();
        assert_eq!(row.timestamp, None);
        assert_eq!(serde_json::to_value(row).unwrap(), legacy);

        let timed =
            json!({"role": "assistant", "text": "Saved reply", "timestamp": 1760000000123i64});
        let row: Message = serde_json::from_value(timed.clone()).unwrap();
        assert_eq!(row.timestamp, Some(1760000000123));
        assert_eq!(serde_json::to_value(row).unwrap(), timed);
        for timestamp in [0, -1, 9_007_199_254_740_992i64] {
            let row: Message = serde_json::from_value(json!({
                "role": "assistant", "text": "Saved reply", "timestamp": timestamp,
            }))
            .unwrap();
            assert_eq!(row.timestamp, None);
        }
    }

    #[test]
    fn saved_reply_uses_only_positive_safe_integers_in_both_projections() {
        let cases = [
            (json!(null), json!(1), Some(1)),
            (json!(0), json!(23), Some(23)),
            (json!(-1), json!(0), None),
            (json!(0), json!(-1), None),
            (json!(1.5), json!(1.5), None),
            (
                json!(9_007_199_254_740_992i64),
                json!(9_007_199_254_740_992i64),
                None,
            ),
            (
                json!(9_007_199_254_740_991i64),
                json!(3),
                Some(9_007_199_254_740_991),
            ),
        ];
        for (completed, timestamp, expected) in cases {
            let body = json!({
                "type": "message",
                "id": "reply",
                "message": {
                    "role": "assistant",
                    "content": "Reply",
                    "completedAt": completed,
                    "timestamp": timestamp,
                },
            });
            let journal = format!("{HEADER}\n{body}");
            for projection in [Projection::Full(None), Projection::Chat("/example")] {
                let conversation =
                    load_transcript(&mut Cursor::new(&journal), "test", None, projection).unwrap();
                assert_eq!(conversation.messages[0].timestamp, expected, "{body}");
            }
        }
    }

    #[test]
    fn saved_chat_includes_only_displayable_rows_on_the_selected_branch_in_the_same_project() {
        let journal = format!(
            r#"{HEADER}
{{"type":"message","id":"a","message":{{"role":"user","content":"Start"}}}}
{{"type":"message","id":"b","parentId":"a","message":{{"role":"assistant","content":"Inactive"}}}}
{{"type":"message","id":"c","parentId":"a","message":{{"role":"user","synthetic":true,"content":"Internal"}}}}
{{"type":"message","id":"d","parentId":"c","message":{{"role":"assistant","content":[{{"type":"thinking","thinking":"Private"}},{{"type":"thinking","thinking":"Provider reasoning","summary":false}},{{"type":"redactedThinking","data":"redacted"}},{{"type":"thinking","thinking":"Provider summary","summary":true,"thinkingSignature":"opaque"}},{{"type":"thinking","thinking":"Narration","summary":false,"narration":true}},{{"type":"text","text":"Reply"}},{{"type":"toolCall","arguments":{{"command":"private"}}}}]}}}}
{{"type":"message","id":"e","parentId":"d","message":{{"role":"toolResult","content":"Output"}}}}
{{"type":"model_usage","id":"late","parentId":"b","activeLeafId":"e"}}
"#
        );
        let read = |project| {
            load_transcript(
                &mut Cursor::new(&journal),
                "test",
                None,
                Projection::Chat(project),
            )
        };
        assert!(read("/other").is_err());
        let chat = read("/example").unwrap();
        assert_eq!(
            chat.messages
                .iter()
                .map(|m| (m.role.as_str(), m.text.as_str()))
                .collect::<Vec<_>>(),
            [
                ("user", "Start"),
                ("reasoning", "Provider reasoning"),
                ("reasoningSummary", "Provider summary"),
                ("assistant", "Reply"),
            ]
        );
        assert!(chat.messages.iter().all(|row| row.tool.is_none()));
        assert!(chat.images.is_empty());
    }

    #[test]
    fn saved_reasoning_budget_keeps_newest_and_preserves_dialogue_and_images() {
        use std::fmt::Write as _;

        let mut journal = format!(
            "{HEADER}\n{{\"type\":\"message\",\"id\":\"root\",\"message\":{{\"role\":\"user\",\"content\":[{{\"type\":\"text\",\"text\":\"Question\"}},{{\"type\":\"image\",\"mimeType\":\"image/png\",\"data\":\"{PNG}\"}}]}}}}\n"
        );
        let filler = "x".repeat(64 * 1024 - 4);
        let mut parent = "root".to_owned();
        for i in 0..257 {
            writeln!(
                journal,
                r#"{{"type":"message","id":"r{i}","parentId":"{parent}","message":{{"role":"assistant","content":[{{"type":"text","text":"Reply "}},{{"type":"thinking","summary":false,"thinking":"{i:03}:{filler}"}},{{"type":"text","text":"{i}"}}]}}}}"#
            )
            .unwrap();
            parent = format!("r{i}");
        }
        let library = ImageTestDir::new();
        let bytes = STANDARD.decode(PNG).unwrap();
        let hash = image_blob_id(&bytes);
        fs::write(library.0.join(&hash), bytes).unwrap();
        writeln!(
            journal,
            r#"{{"type":"message","id":"attachment","parentId":"{parent}","message":{{"role":"assistant","content":[{{"type":"image","mimeType":"image/png","data":"blob:sha256:{hash}"}}]}}}}"#
        )
        .unwrap();
        let inspect = |projection| {
            load_transcript(
                &mut Cursor::new(&journal),
                "test",
                Some(&library.0),
                projection,
            )
            .unwrap()
        };
        let full = inspect(Projection::Full(None));
        let chat = inspect(Projection::Chat("/example"));
        let expected_last = format!("256:{filler}");
        for conversation in [&full, &chat] {
            let saved = serde_json::to_vec(&conversation.messages).unwrap();
            assert!(
                saved.len() < crate::protocol::MAX_BYTES,
                "saved frame is {} bytes",
                saved.len()
            );
            let reasons = conversation
                .messages
                .iter()
                .filter(|row| row.role == "reasoning");
            assert_eq!(
                reasons
                    .clone()
                    .map(|row| &row.text[..4])
                    .collect::<Vec<_>>(),
                [
                    "249:", "250:", "251:", "252:", "253:", "254:", "255:", "256:"
                ]
            );
            assert_eq!(reasons.last().unwrap().text, expected_last);
            assert_eq!(conversation.messages[0].text, "Question");
            let joined: String = conversation
                .messages
                .iter()
                .filter(|row| row.role == "assistant")
                .map(|row| row.text.as_str())
                .collect();
            assert_eq!(
                joined,
                (0..257).map(|i| format!("Reply {i}")).collect::<String>()
            );
        }
        let url = format!("data:image/png;base64,{PNG}");
        for row in [&full.messages[1], full.messages.last().unwrap()] {
            assert_eq!(row.role, "image");
            assert_eq!(row.text, url);
        }
        assert!(chat.messages.iter().all(|row| row.role != "image"));
    }

    #[test]
    fn saved_reasoning_does_not_change_file_scan_byte_budget() {
        use crate::files;
        let root = Path::new("/example");
        let shown = files::target(root, "shown.txt").unwrap();
        let part = "b".repeat(32);
        let filler = "a".repeat(2 * 1024 * 1024 - 32);
        for interleaved in [false, true] {
            let middle = if interleaved {
                r#",{"type":"thinking","summary":false,"thinking":"Checking"}"#
            } else {
                ""
            };
            let journal = format!(
                r#"{HEADER}
{{"type":"message","id":"a","message":{{"role":"user","content":"[Shown](shown.txt)"}}}}
{{"type":"message","id":"b","parentId":"a","message":{{"role":"assistant","content":[{{"type":"text","text":"{part}"}}{middle},{{"type":"text","text":"{part}"}}]}}}}
{{"type":"message","id":"c","parentId":"b","message":{{"role":"user","content":"{filler}"}}}}"#
            );
            let saved = load_transcript(
                &mut Cursor::new(journal),
                "test",
                None,
                Projection::Full(None),
            )
            .unwrap();
            let refs = files::saved_references(root, &saved.messages, &saved.layout);
            assert!(
                refs.contains(&shown),
                "link lost with interleaved={interleaved}"
            );
        }
    }

    #[test]
    fn saved_failures_keep_partial_replies_and_never_include_provider_diagnostics() {
        let journal = format!(
            r#"{HEADER}
{{"type":"message","id":"a","message":{{"role":"user","content":"Question"}}}}
{{"type":"message","id":"b","parentId":"a","message":{{"role":"assistant","stopReason":"error","errorMessage":"connection reset: [token](private.txt)","content":[{{"type":"text","text":"Partial "}},{{"type":"thinking","summary":true,"thinking":"Progress"}},{{"type":"text","text":"reply"}},{{"type":"toolCall","id":"read","name":"read"}}]}}}}
{{"type":"message","id":"c","parentId":"b","message":{{"role":"assistant","stopReason":"error","errorMessage":"","content":[]}}}}
{{"type":"message","id":"d","parentId":"c","message":{{"role":"assistant","stopReason":"aborted","errorMessage":"__omp.silent_abort__","content":[]}}}}
{{"type":"message","id":"e","parentId":"d","message":{{"role":"assistant","stopReason":"error","retryRecovery":{{"status":"recovered"}},"errorStatus":429,"content":[]}}}}
{{"type":"custom","id":"f","parentId":"e","customType":"companion-turn-failure","data":"contextLength"}}
{{"type":"message","id":"g","parentId":"f","message":{{"role":"assistant","stopReason":"error","errorStatus":401,"content":[]}}}}
{{"type":"message","id":"h","parentId":"g","message":{{"role":"assistant","stopReason":"error","errorId":528384,"content":[]}}}}"#
        );
        for projection in [Projection::Full(None), Projection::Chat("/example")] {
            let saved =
                load_transcript(&mut Cursor::new(&journal), "test", None, projection).unwrap();
            let visible = saved
                .messages
                .iter()
                .filter(|row| !row.is_tool())
                .collect::<Vec<_>>();
            assert_eq!(
                visible
                    .iter()
                    .map(|row| (row.role.as_str(), row.text.as_str()))
                    .collect::<Vec<_>>(),
                [
                    ("user", "Question"),
                    ("assistant", "Partial "),
                    ("reasoningSummary", "Progress"),
                    ("assistant", "reply"),
                    ("assistantError", "The connection to the provider failed."),
                    (
                        "assistantError",
                        "The assistant could not finish the reply."
                    ),
                    (
                        "assistantError",
                        "The conversation exceeded the model's context limit."
                    ),
                    ("assistantError", "The provider denied access."),
                    ("assistantError", "The provider usage limit was reached."),
                ],
            );
            assert_eq!(saved.saved_replies, [[1, 3]]);
        }
    }

    #[test]
    fn provider_blocks_match_live_and_saved_without_diagnostics() {
        for (fields, category) in [
            (json!({"errorStatus":429}), "rateLimit"),
            (
                json!({"errorStatus":429, "errorMessage":"insufficient_quota"}),
                "usageLimit",
            ),
            (json!({"errorMessage":"429 quota exceeded"}), "usageLimit"),
            (
                json!({"errorMessage":"Antigravity quota or rate limit reached: exhausted"}),
                "usageLimit",
            ),
            (
                json!({"errorMessage":"Antigravity quota or rate limit reached: Too many requests"}),
                "rateLimit",
            ),
            (
                json!({"errorMessage":"Retry budget exhausted after 3 retries: 429 rate_limit_error"}),
                "rateLimitExhausted",
            ),
            (
                json!({"errorStatus":403, "errorId":0xc000}),
                "accountPolicy",
            ),
            (
                json!({"errorStatus":429, "errorMessage":"content_filter"}),
                "safety",
            ),
            (
                json!({"errorMessage":"code=cyber_policy private detail"}),
                "cyber",
            ),
            (
                json!({"stopDetails":{"type":"refusal", "category":"cyber", "explanation":"private detail"}}),
                "cyber",
            ),
        ] {
            let mut message = fields;
            message["stopReason"] = json!("error");
            let text = saved_assistant_failure(&message).unwrap();
            assert_ne!(text, FAILED_REPLY);
            assert_eq!(text, failure_text(category));
            assert!(!text.contains("private detail"));
            let live: Message = serde_json::from_value(json!({
                "role":"assistantError", "text":text,
            }))
            .unwrap();
            assert_eq!(live.text, text);
        }
    }

    #[test]
    fn live_failure_rows_accept_only_safe_plain_text() {
        let incoming: Message = serde_json::from_value(json!({
            "role": "assistantError",
            "text": "Unauthorized: [private key](private.txt)",
        }))
        .unwrap();
        assert_eq!(incoming.text, "The assistant could not finish the reply.");
        assert!(!incoming.can_reference_files());
    }

    #[test]
    fn saved_reasoning_caps_short_rows_but_keeps_long_utf8_blocks_in_order() {
        let mut content = vec![
            json!({"type": "text", "text": "Start "}),
            json!({"type": "thinking", "summary": false, "thinking": "displaced"}),
            json!({"type": "text", "text": "of reply "}),
        ];
        for i in 0..63 {
            content.push(json!({
                "type": "thinking", "summary": true, "thinking": format!("summary {i}")
            }));
        }
        content.push(json!({
            "type": "thinking", "summary": false, "thinking": "🧪".repeat(32 * 1024)
        }));
        content.push(json!({"type": "text", "text": "end"}));
        let entry = json!({
            "type": "message", "id": "a", "message": {"role": "assistant", "content": content}
        });
        let journal = format!("{HEADER}\n{entry}\n");
        for projection in [Projection::Full(None), Projection::Chat("/example")] {
            let messages = load_transcript(&mut Cursor::new(&journal), "test", None, projection)
                .unwrap()
                .messages;
            assert_eq!(messages.first().unwrap().text, "Start of reply ");
            assert_eq!(messages[1].text, "summary 0");
            assert_eq!(messages[63].text, "summary 62");
            assert_eq!(messages[64].text, "🧪".repeat(32 * 1024));
            assert_eq!(messages.last().unwrap().text, "end");
        }
    }

    #[test]
    fn saved_reasoning_beyond_the_preview_never_exposes_a_partial_token() {
        let body = format!("{}private", "x".repeat(MAX_SAVED_REASONING_BYTES - 1));
        let entry = json!({
            "type": "message", "id": "a", "message": {"role": "assistant", "content": [
                {"type": "thinking", "summary": true, "thinking": body},
                {"type": "text", "text": "Reply"}
            ]}
        });
        let journal = format!("{HEADER}\n{entry}\n");
        for projection in [Projection::Full(None), Projection::Chat("/example")] {
            let messages = load_transcript(&mut Cursor::new(&journal), "test", None, projection)
                .unwrap()
                .messages;
            assert_eq!(messages[0].text, OVERSIZED_REASONING);
            assert_eq!(messages[1].text, "Reply");
        }
    }

    #[test]
    fn a_cleared_leaf_stays_empty_and_an_unavailable_leaf_falls_back() {
        let reply = r#"{"type":"message","id":"answer","parentId":null,"message":{"role":"assistant","content":[{"type":"text","text":"Saved"}]}}"#;
        for (leaf, expected) in [("null", None), ("\"removed\"", Some("Saved"))] {
            let messages = transcript(&format!(
                "{reply}\n{{\"type\":\"model_usage\",\"id\":\"late\",\"parentId\":null,\"activeLeafId\":{leaf}}}"
            ));
            assert_eq!(messages.first().map(|m| m.text.as_str()), expected);
        }
    }

    #[test]
    fn only_classified_provider_text_is_displayable() {
        let rows = transcript(
            r#"{"type":"message","id":"a","message":{"role":"assistant","content":[{"type":"thinking","thinking":"unknown"},{"type":"thinking","summary":false,"thinking":"raw"},{"type":"thinking","summary":true,"thinking":"Checking","thinkingSignature":"opaque"},{"type":"redactedThinking","data":"hidden"},{"type":"text","text":"Ready"}]}}"#,
        );
        assert_eq!(
            rows.iter()
                .map(|m| (m.role.as_str(), m.text.as_str()))
                .collect::<Vec<_>>(),
            [
                ("reasoning", "raw"),
                ("reasoningSummary", "Checking"),
                ("assistant", "Ready")
            ]
        );
    }

    #[test]
    fn saved_irc_links_use_only_delivered_counterparts() {
        let rows = transcript(r#"
{"type":"custom_message","id":"a","parentId":null,"customType":"irc:incoming","display":true,"content":"From 123","details":{"chat":"source_1"}}
{"type":"message","id":"b","parentId":"a","message":{"role":"toolResult","toolName":"write","content":"Delivered","details":{"chat":"dest-2"}}}
{"type":"message","id":"c","parentId":"b","message":{"role":"toolResult","toolName":"write","isError":true,"content":"Failed","details":{"chat":"wrong"}}}
{"type":"custom_message","id":"d","parentId":"c","customType":"irc:incoming","display":true,"content":"From 456","details":{"chat":"wrong?body=text"}}"#);
        let wire = serde_json::to_value(&rows).unwrap();
        assert_eq!(wire[0]["tool"]["name"], "irc");
        assert_eq!(wire[0]["tool"]["chat"], "source_1");
        assert_eq!(wire[1]["tool"]["chat"], "dest-2");
        assert_eq!(rows.len(), 4);
        assert!(wire[2]["tool"]["chat"].is_null() && wire[3]["tool"].is_null());
        assert_eq!(serde_json::from_value::<Vec<Message>>(wire).unwrap(), rows);
    }

    #[test]
    fn preserves_markdown_and_tools_but_excludes_thinking() {
        let messages = transcript(
            r#"
{"type":"message","id":"call","parentId":null,"message":{"role":"assistant","content":[{"type":"thinking","thinking":"hidden"},{"type":"text","text":"**Checking.**"},{"type":"toolCall","name":"read","arguments":{"path":"notes.txt"}}]}}
{"type":"message","id":"result","parentId":"call","message":{"role":"toolResult","toolName":"read","content":[{"type":"text","text":"```\noutput\n```"}]}}"#,
        );
        assert_eq!(
            messages.iter().map(|m| m.role.as_str()).collect::<Vec<_>>(),
            ["assistant", "toolCall", "toolResult"]
        );
        assert_eq!(messages[0].text, "**Checking.**");
        assert!(messages[1].text.contains("\"path\": \"notes.txt\""));
        assert_eq!(messages[1].tool.as_ref().unwrap().target, "notes.txt");
        assert_eq!(messages[2].text, "```\noutput\n```");
    }

    const PNG: &str = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+jB9sAAAAASUVORK5CYII=";

    #[test]
    fn saved_reply_ranges_follow_visible_fragments_of_one_journal_message() {
        const SENT: i64 = 1_760_000_040_000;
        const STARTED: i64 = SENT - 1;
        const IMAGE_SENT: i64 = SENT + 1;
        let journal = format!(
            r#"{HEADER}
{{"type":"message","id":"u","message":{{"role":"user","timestamp":1760000000000,"content":"Prompt"}}}}
{{"type":"message","id":"a","parentId":"u","timestamp":"2026-12-01T10:00:00Z","message":{{"role":"assistant","timestamp":{STARTED},"completedAt":{SENT},"content":[{{"type":"thinking","summary":false,"thinking":"Before"}},{{"type":"text","text":"Alpha"}},{{"type":"thinking","summary":false,"thinking":"Between"}},{{"type":"text","text":"Beta"}},{{"type":"toolCall","id":"call","name":"read"}},{{"type":"image","mimeType":"image/png","data":"{PNG}"}},{{"type":"text","text":"Gamma"}},{{"type":"thinking","summary":false,"thinking":"After"}}]}}}}
{{"type":"message","id":"b","parentId":"a","message":{{"role":"assistant","timestamp":{IMAGE_SENT},"content":[{{"type":"image","mimeType":"image/png","data":"{PNG}"}}]}}}}
{{"type":"message","id":"c","parentId":"b","timestamp":"2026-12-01T10:00:00Z","message":{{"role":"assistant","content":"Single reply"}}}}
{{"type":"message","id":"d","parentId":"c","message":{{"role":"assistant","timestamp":"invalid","content":"Another reply"}}}}
{{"type":"message","id":"e","parentId":"d","message":{{"role":"toolResult","timestamp":1760000000999,"toolCallId":"call","content":[{{"type":"image","mimeType":"image/png","data":"{PNG}"}}]}}}}
{{"type":"message","id":"f","parentId":"e","message":{{"role":"assistant","content":[{{"type":"image","mimeType":"image/png","data":"invalid"}}]}}}}
"#
        );
        let read = |projection| {
            load_transcript(&mut Cursor::new(&journal), "test", None, projection).unwrap()
        };
        let full = read(Projection::Full(None));
        assert_eq!(full.saved_replies, [[2, 7], [9, 9]]);
        let [first, last] = full.saved_replies[0];
        assert_eq!(
            full.messages[first..=last]
                .iter()
                .map(|row| row.role.as_str())
                .collect::<Vec<_>>(),
            [
                "assistant",
                "reasoning",
                "assistant",
                "toolCall",
                "image",
                "assistant"
            ]
        );
        assert_eq!(full.messages[9].role, "image");
        let sent_rows = |conversation: &Conversation| {
            conversation
                .messages
                .iter()
                .enumerate()
                .filter_map(|(i, row)| row.timestamp.map(|timestamp| (i, timestamp)))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            sent_rows(&full),
            [
                (0, 1_760_000_000_000),
                (2, SENT),
                (4, SENT),
                (6, SENT),
                (7, SENT),
                (9, IMAGE_SENT),
                (12, 1_760_000_000_999),
            ]
        );

        let chat = read(Projection::Chat("/example"));
        assert_eq!(chat.saved_replies, [[2, 4]]);
        assert_eq!(chat.messages[2].text, "Alpha");
        assert_eq!(chat.messages[4].text, "BetaGamma");
        assert_eq!(
            sent_rows(&chat),
            [(0, 1_760_000_000_000), (2, SENT), (4, SENT)]
        );
    }

    #[test]
    fn gallery_can_include_images_with_links_without_deduplicating() {
        let markdown = "![One](one.png) [![Two](two.png)](preview.html) ![Again](one.png)";
        let captions = |include_linked| {
            let mut found = Vec::new();
            visit_gallery(markdown, include_linked, |media| {
                if let Media::Raster(src, caption) = media {
                    found.push(format!("{src}: {caption}"));
                }
            });
            found
        };
        assert_eq!(captions(false), ["one.png: One", "one.png: Again"]);
        assert_eq!(
            captions(true),
            ["one.png: One", "two.png: Two", "one.png: Again"]
        );
    }

    #[test]
    fn gallery_visits_each_card_and_column_body_before_the_next_title() {
        for pane in ["card", "column"] {
            let markdown = format!(
                ":::{pane} ![First title](first.png)\n\
                 ```svg\n<svg/>\n```\n:::\n\n\
                 :::{pane} ![Second title](second.png)\n\
                 ![Second body](third.png)\n:::"
            );
            let mut found = Vec::new();
            visit_gallery(&markdown, false, |media| {
                found.push(match media {
                    Media::Raster(src, _) => src.to_owned(),
                    Media::Figure(FigureKind::Svg, svg) => svg.to_owned(),
                    Media::Figure(FigureKind::Mermaid, _) => unreachable!(),
                });
            });
            assert_eq!(
                found,
                ["first.png", "<svg/>", "second.png", "third.png"],
                "{pane}"
            );
        }
    }

    #[test]
    fn saved_images_are_separate_rows_without_private_content_or_placeholders() {
        let journal = format!(
            r#"{HEADER}
{{"type":"message","id":"u","message":{{"role":"user","content":[{{"type":"text","text":"Photo"}},{{"type":"image","mimeType":"image/png","data":"{PNG}"}}]}}}}
{{"type":"message","id":"a","parentId":"u","message":{{"role":"assistant","content":[{{"type":"text","text":"Reply"}},{{"type":"image","mimeType":"image/png","data":"{PNG}"}},{{"type":"toolCall","id":"call","name":"read"}}],"providerPayload":{{"type":"image","mimeType":"image/png","data":"{PNG}"}}}}}}
{{"type":"message","id":"r","parentId":"a","message":{{"role":"toolResult","toolCallId":"call","toolName":"read","content":[{{"type":"text","text":"Screenshot"}},{{"type":"image","mimeType":"image/png","data":"{PNG}"}}]}}}}
{{"type":"message","id":"s","parentId":"r","message":{{"role":"user","synthetic":true,"content":[{{"type":"text","text":"Private"}},{{"type":"image","mimeType":"image/png","data":"{PNG}"}}]}}}}
{{"type":"message","id":"t","parentId":"s","message":{{"role":"toolResult","details":{{"__synthetic":true}},"content":[{{"type":"image","mimeType":"image/png","data":"{PNG}"}}]}}}}
{{"type":"custom_message","id":"h","parentId":"t","display":false,"content":[{{"type":"image","mimeType":"image/png","data":"{PNG}"}}]}}"#,
        );
        let saved = load_transcript(
            &mut Cursor::new(journal),
            "test",
            None,
            Projection::Full(None),
        )
        .unwrap();
        assert_eq!(saved.saved_replies, [[2, 3]]);
        let messages = saved.messages;
        let url = format!("data:image/png;base64,{PNG}");
        let visible: Vec<_> = messages
            .iter()
            .map(|row| (row.role.as_str(), row.text.as_str()))
            .collect();
        assert_eq!(
            visible,
            [
                ("user", "Photo"),
                ("image", url.as_str()),
                ("assistant", "Reply"),
                ("image", url.as_str()),
                ("toolCall", ""),
                ("toolResult", "Screenshot"),
                ("image", url.as_str()),
            ]
        );
        assert_eq!(messages[5].tool.as_ref().unwrap().id, "call");
        assert_eq!(messages[6].tool.as_ref().unwrap().id, "call");
        assert!(messages[1].tool.is_none() && messages[3].tool.is_none());
    }

    #[test]
    fn saved_albums_keep_each_send_separate_across_tool_rows_and_reasoning() {
        use std::fmt::Write as _;

        let image = json!({"type": "image", "mimeType": "image/png", "data": PNG});
        let invalid = json!({"type": "image", "mimeType": "image/png", "data": "invalid"});
        let message = |id: &str, parent: Option<&str>, message: Value| json!({"type": "message", "id": id, "parentId": parent, "message": message});
        for with_reasoning in [false, true] {
            let summary = with_reasoning.then_some(false);
            let entries = [
                message(
                    "first",
                    None,
                    json!({"role": "user", "content": [
                        {"type": "text", "text": "Photos"}, image, image
                    ]}),
                ),
                message(
                    "second",
                    Some("first"),
                    json!({"role": "user", "content": [
                        image, invalid, image
                    ]}),
                ),
                message(
                    "tool",
                    Some("second"),
                    json!({"role": "toolResult", "content": [
                        image, image
                    ]}),
                ),
                message(
                    "synthetic",
                    Some("tool"),
                    json!({"role": "user", "synthetic": true, "content": [
                        image, image
                    ]}),
                ),
                message(
                    "agent",
                    Some("synthetic"),
                    json!({"role": "user", "attribution": "agent", "content": [
                        image, image
                    ]}),
                ),
                message(
                    "reply",
                    Some("agent"),
                    json!({"role": "assistant", "content": [
                        {"type": "text", "text": "Before "},
                        {"type": "thinking", "summary": summary, "thinking": "Between"},
                        {"type": "text", "text": "after"}
                    ]}),
                ),
                message(
                    "reason",
                    Some("reply"),
                    json!({"role": "assistant", "content": [
                        {"type": "thinking", "summary": summary, "thinking": "Before the next send"}
                    ]}),
                ),
                message(
                    "third",
                    Some("reason"),
                    json!({"role": "user", "content": [image, image]}),
                ),
            ];
            let mut journal = HEADER.to_owned();
            for entry in entries {
                write!(journal, "\n{entry}").unwrap();
            }
            let mut saved = load_transcript(
                &mut Cursor::new(&journal),
                "test",
                None,
                Projection::Full(None),
            )
            .unwrap();
            let last = if with_reasoning { [13, 14] } else { [10, 11] };
            assert_eq!(saved.saved_albums, [[1, 2], [3, 5], last]);
            assert_eq!(saved.messages[0].text, "Photos");
            assert!(saved.messages[4].text.is_empty());
            assert_eq!(saved.messages[6].role, "toolResult");
            assert!(saved.messages[7..=8].iter().all(|row| row.role == "image"));
            assert_eq!(saved.messages.len(), last[1] + 1);
            for [first, last] in saved.saved_albums.iter().copied() {
                assert!(
                    saved.messages[first..=last]
                        .iter()
                        .all(|row| row.role == "image")
                );
            }
            if with_reasoning {
                assert_eq!(saved.saved_replies, [[9, 11]]);
                assert_eq!(saved.messages[12].text, "Before the next send");
                saved.layout.remove_reasoning(
                    &mut saved.messages,
                    &mut saved.saved_replies,
                    &mut saved.saved_albums,
                );
            }
            assert_eq!(saved.saved_albums, [[1, 2], [3, 5], [10, 11]]);
            assert_eq!(saved.messages[9].text, "Before after");
            assert!(saved.saved_replies.is_empty());
        }
    }

    #[test]
    fn image_budget_keeps_recent_rows_and_streams_earlier_ones() {
        use serde_json::json;
        let mut out = Vec::new();
        let mut images = SavedImages::new(None, image_url_len("image/png", PNG.len()));
        let image = json!({"type": "image", "mimeType": "image/png", "data": PNG});
        images.push(&mut out, &image, None);
        push(&mut out, "user", "Keep the caption.".into());
        images.push(&mut out, &image, None);
        images.push(
            &mut out,
            &json!({"type": "image", "mimeType": "image/svg+xml", "data": PNG}),
            None,
        );
        let mut snapshots = HashMap::new();
        images.finish(&mut out, &[], &mut MarkdownImages::new(), &mut snapshots);
        let ticket = &out[0].text;
        assert_eq!(
            attachment_hash(ticket),
            Some(image_blob_id(&STANDARD.decode(PNG).unwrap()).as_str())
        );
        assert_eq!(snapshots[ticket].chunk(0).unwrap(), PNG);
        assert_eq!(out[1].text, "Keep the caption.");
        assert_eq!(out[2].text, format!("data:image/png;base64,{PNG}"));
        assert_eq!(out[3].text, "");
    }

    struct ImageTestDir(PathBuf);

    impl ImageTestDir {
        fn new() -> Self {
            use std::sync::atomic::{AtomicUsize, Ordering};

            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let path = std::env::temp_dir().join(format!(
                "omp-session-images-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed),
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for ImageTestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn project_images_resolve_rendered_references_without_leaving_the_root() {
        let dir = ImageTestDir::new();
        let root = dir.0.join("project");
        let shots = root.join("shots");
        fs::create_dir_all(&shots).unwrap();
        let png = STANDARD.decode(PNG).unwrap();
        for name in ["chart 1.png", "dashboard.png", "code.png", ".secret.png"] {
            fs::write(shots.join(name), &png).unwrap();
        }
        fs::write(shots.join("not-an-image.png"), b"Not a raster.").unwrap();
        fs::write(dir.0.join("outside.png"), &png).unwrap();
        fs::hard_link(dir.0.join("outside.png"), shots.join("hard-link.png")).unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(dir.0.join("outside.png"), shots.join("sym.png")).unwrap();
            std::os::unix::fs::symlink(&dir.0, root.join("shortcut")).unwrap();
        }
        let markdown = r#"
> ![Chart][chart]
>
> [chart]: ./shots/chart%201.png?view=1#panel

<img src='shots/dashboard.png' alt='Dashboard'>

`![Example](shots/code.png)`

~~~markdown
<img src='shots/code.png'>
~~~

<!-- <img src='shots/code.png'> -->

![a](../outside.png) ![b](%2e%2e/outside.png) ![c](/outside.png)
![d](https://example.test/shots/dashboard.png) ![e](file:///outside.png)
![f](shots/.secret.png) ![g](shots/hard-link.png) ![h](shots/sym.png)
![i](shortcut/outside.png) ![j](shots/not-an-image.png)
"#;
        let images = project_images(&root, [markdown], MAX_TRANSCRIPT_IMAGE_BYTES);
        let url = format!("data:image/png;base64,{PNG}");
        assert_eq!(
            images,
            MarkdownImages::from([
                (
                    "./shots/chart%201.png?view=1#panel".into(),
                    url.clone().into()
                ),
                ("shots/dashboard.png".into(), url.into()),
            ]),
        );
        assert!(project_images(&root, [markdown], PNG.len()).is_empty());
    }

    #[test]
    fn a_large_art_board_and_the_last_of_many_images_are_offered_separately() {
        let dir = ImageTestDir::new();
        let root = fs::canonicalize(&dir.0).unwrap();
        let mut data = STANDARD.decode(PNG).unwrap();
        data.resize(4_742_005, 0);
        fs::write(root.join("board.png"), &data).unwrap();
        let text = (0..150)
            .map(|n| format!("![shot]({n}.png)\n\n"))
            .collect::<String>()
            + "![Final](board.png)";
        let sources = markdown_image_sources([text.as_str()]);
        let page = project_image_page(&root, &sources, MAX_TRANSCRIPT_IMAGE_BYTES);
        assert!(page["board.png"].starts_with(IMAGE_STREAM));
        let frame = project_image_sources(&root, &["board.png".into()], MAX_OFFER_BYTES);
        let bytes = frame["board.png"].split_once(',').unwrap().1;
        assert_eq!(STANDARD.decode(bytes).unwrap(), data);
    }

    #[test]
    fn artifact_images_resolve_in_html_and_markdown_without_exposing_hidden_files() {
        let dir = ImageTestDir::new();
        let root = fs::canonicalize(&dir.0).unwrap();
        let folder = root.join(".artifacts/reviewer-captures-7qymgC");
        fs::create_dir_all(&folder).unwrap();
        let png = STANDARD.decode(PNG).unwrap();
        fs::write(folder.join("captures.png"), &png).unwrap();
        fs::write(folder.join(".private.png"), &png).unwrap();
        fs::write(root.join("outside.png"), &png).unwrap();
        fs::hard_link(root.join("outside.png"), folder.join("copy.png")).unwrap();
        let source = ".artifacts/reviewer-captures-7qymgC/captures.png";
        let candidate = ".artifacts/run/bake/.candidate/output/original/albedo.png";
        let output = root.join(candidate);
        fs::create_dir_all(output.parent().unwrap()).unwrap();
        fs::write(output, &png).unwrap();
        let text = format!(
            "<img src=\"{source}\" alt=\"Captures\">\n\n![Chart](./{source})\n\n\
             <img src=\"{candidate}\" alt=\"Texture\">\n\n\
             ![Hidden](.artifacts/reviewer-captures-7qymgC/.private.png)\n\
             ![Alias](.artifacts/reviewer-captures-7qymgC/copy.png)\n\
             ![Outside](.artifacts/%2e%2e/outside.png)"
        );
        let images = project_images(&root, [text.as_str()], MAX_TRANSCRIPT_IMAGE_BYTES);
        let url = format!("data:image/png;base64,{PNG}");
        assert_eq!(
            images,
            MarkdownImages::from([
                (source.into(), url.clone().into()),
                (candidate.into(), url.clone().into()),
                (format!("./{source}"), url.into())
            ])
        );
        assert_eq!(
            crate::files::read(&root, &crate::files::target(&root, source).unwrap())
                .unwrap()
                .mime,
            "image/png"
        );
    }

    #[test]
    fn saved_session_cwd_does_not_authorize_project_files() {
        let dir = ImageTestDir::new();
        let root = dir.0.join("approved");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("plot.png"), STANDARD.decode(PNG).unwrap()).unwrap();
        let header = json!({"type":"session", "version":3, "cwd":root, "id":"test"});
        let entry = json!({"type":"message", "id":"a", "message":{
            "role":"assistant", "content":"![Plot](plot.png)"
        }});
        let read = |trusted| {
            load_transcript(
                &mut Cursor::new(format!("{header}\n{entry}\n")),
                "test",
                None,
                Projection::Full(trusted),
            )
            .unwrap()
            .images
        };
        assert!(read(None).is_empty());
        assert!(read(Some(&dir.0)).is_empty());
        assert_eq!(
            read(Some(&root))["plot.png"].as_ref(),
            format!("data:image/png;base64,{PNG}")
        );
    }

    #[test]
    fn saved_blob_references_resolve_only_to_matching_library_files() {
        let dir = ImageTestDir::new();
        let sessions = dir.0.join("sessions");
        let bucket = sessions.join("project");
        let blobs = dir.0.join("blobs");
        fs::create_dir_all(&bucket).unwrap();
        fs::create_dir(&blobs).unwrap();
        let bytes = STANDARD.decode(PNG).unwrap();
        let hash = image_blob_id(&bytes);
        let mismatched = "a".repeat(64);
        let missing = "b".repeat(64);
        fs::write(blobs.join(&hash), &bytes).unwrap();
        fs::write(blobs.join(&mismatched), &bytes).unwrap();
        let mut foreign = bytes;
        foreign.push(0);
        let foreign_hash = image_blob_id(&foreign);
        fs::write(blobs.join(&foreign_hash), foreign).unwrap();
        let images = json!({"type":"message","id":"reply","parentId":"u","message":{
            "role":"assistant", "content":format!(
                "![Authorized](blob:sha256:{hash}) ![Unrelated](blob:sha256:{foreign_hash})"
            )
        }});
        fs::write(
            bucket.join("test.jsonl"),
            format!(
                concat!(
                    "{header}\n",
                    r#"{{"type":"message","id":"u","message":{{"role":"user","content":["#,
                    r#"{{"type":"image","mimeType":"image/png","data":"blob:sha256:{hash}"}},"#,
                    r#"{{"type":"image","mimeType":"image/png","data":"blob:sha256:{mismatched}"}},"#,
                    r#"{{"type":"image","mimeType":"image/png","data":"blob:sha256:{missing}"}},"#,
                    r#"{{"type":"image","mimeType":"image/png","data":"blob:sha256:../{hash}"}}]}}}}"#,
                    "\n{images}\n",
                ),
                header = HEADER,
                hash = hash,
                mismatched = mismatched,
                missing = missing,
                images = images,
            ),
        )
        .unwrap();
        for root in [&sessions, &bucket] {
            let session = list(root).unwrap().pop().unwrap();
            let conversation = load(&session).unwrap();
            let url = format!("data:image/png;base64,{PNG}");
            assert_eq!(
                conversation
                    .messages
                    .iter()
                    .filter(|row| row.role == "image")
                    .map(|row| row.text.as_str())
                    .collect::<Vec<_>>(),
                [url.as_str(), "", "", ""],
            );
            assert_eq!(
                conversation.images,
                MarkdownImages::from([(format!("blob:sha256:{hash}"), url.into())]),
            );
        }
    }

    #[test]
    fn todo_snapshot_follows_branch_and_ignores_failed_or_viewed_edits() {
        let body = r#"
{"type":"message","id":"a","parentId":null,"message":{"role":"toolResult","toolName":"todo","details":{"phases":[{"name":"Build","tasks":[{"content":"Compile","status":"in_progress"}]}]}}}
{"type":"custom","id":"b","parentId":"a","customType":"user_todo_edit","data":{"phases":[{"name":"Ship","tasks":[{"content":"Publish","status":"pending"}]}]}}
{"type":"custom","id":"c","parentId":"b","customType":"user_todo_edit","data":{"phases":[]}}
{"type":"message","id":"d","parentId":"b","message":{"role":"toolResult","toolName":"todo","isError":true,"details":{"phases":[]}}}
{"type":"message","id":"e","parentId":"d","message":{"role":"toolResult","toolName":"todo","details":{"op":"view","phases":[]}}}"#;
        let read = |text: &str| {
            load_transcript(
                &mut Cursor::new(format!("{HEADER}\n{text}")),
                "test",
                None,
                Projection::Full(None),
            )
            .unwrap()
            .todos
        };
        assert_eq!(read(body)[0].tasks[0].content, "Publish");
        assert_eq!(read(body.lines().nth(1).unwrap())[0].name, "Build");
        assert!(read(&format!("{body}\n{{\"type\":\"custom\",\"id\":\"f\",\"parentId\":\"e\",\"customType\":\"user_todo_edit\",\"data\":{{\"phases\":[]}}}}")).is_empty());
    }

    #[test]
    fn saved_todo_landmarks_follow_committed_active_branch_results() {
        let body = r#"
{"type":"message","id":"a","message":{"role":"toolResult","toolName":"todo","toolCallId":"seed","details":{"op":"init","phases":[{"name":"Ship","tasks":[{"content":"Build","status":"in_progress","links":"untrusted"}]}]}}}
{"type":"message","id":"b","parentId":"a","message":{"role":"toolResult","toolName":"todo","toolCallId":"append","details":{"op":"append","phases":[{"name":"Ship","tasks":[{"content":"Build","status":"in_progress"},{"content":"Publish","status":"pending"}]}]}}}
{"type":"message","id":"c","parentId":"b","message":{"role":"toolResult","toolName":"todo","toolCallId":"resume","timestamp":100,"details":{"op":"start","started":"untrusted","phases":[{"name":"Ship","tasks":[{"content":"Build","status":"in_progress"},{"content":"Publish","status":"pending"}]}]}}}
{"type":"message","id":"off","parentId":"c","message":{"role":"toolResult","toolName":"todo","toolCallId":"resume","details":{"op":"init","phases":[]}}}
{"type":"message","id":"d","parentId":"c","message":{"role":"toolResult","toolName":"todo","toolCallId":"failed","isError":true,"details":{"op":"init","phases":[]}}}
{"type":"message","id":"e","parentId":"d","message":{"role":"toolResult","toolName":"todo","toolCallId":"declined","details":{"op":"init","uncommitted":null,"phases":[]}}}
{"type":"message","id":"f","parentId":"e","message":{"role":"toolResult","toolName":"todo","toolCallId":"view","details":{"op":"view","phases":[]}}}
{"type":"message","id":"g","parentId":"f","message":{"role":"toolResult","toolName":"todo","toolCallId":"synthetic","details":{"op":"init","__synthetic":true,"phases":[]}}}
{"type":"message","id":"h","parentId":"g","message":{"role":"toolResult","toolName":"todo","toolCallId":"finish","timestamp":134100,"details":{"op":"done","completedTasks":[{"phase":"Ship","content":"Build"}],"phases":[{"name":"Ship","tasks":[{"content":"Build","status":"completed"},{"content":"Publish","status":"in_progress"}]}]}}}
{"type":"message","id":"i","parentId":"h","message":{"role":"toolResult","toolName":"todo","toolCallId":"no-proof","details":{"op":"done","phases":[{"name":"Ship","tasks":[{"content":"Build","status":"completed"},{"content":"Publish","status":"completed"}]}]}}}
{"type":"custom","id":"j","parentId":"i","customType":"user_todo_edit","data":{"phases":[{"name":"Ship","tasks":[{"content":"Build","status":"completed"},{"content":"Publish","status":"completed"},{"content":"Hand edit","status":"completed","links":{"registered":"forged","completed":"forged","agents":["forged"]}}]}]}}
{"type":"message","id":"k","parentId":"j","message":{"role":"toolResult","toolName":"task","toolCallId":"delegate","details":{"todoAssignments":[{"phase":"Ship","content":"Publish","agentId":"raw"}]}}}
"#;
        let conversation = load_transcript(
            &mut Cursor::new(format!("{HEADER}\n{body}")),
            "test",
            None,
            Projection::Full(None),
        )
        .unwrap();
        let tasks = &conversation.todos[0].tasks;
        assert_eq!(
            tasks[0].links,
            Some(TodoLinks {
                registered: Some("seed".into()),
                starts: vec!["resume".into()],
                completed: Some("finish".into()),
                elapsed_ms: Some(134000),
                ..TodoLinks::default()
            })
        );
        assert_eq!(
            tasks[1].links,
            Some(TodoLinks {
                registered: Some("append".into()),
                ..TodoLinks::default()
            })
        );
        assert_eq!(tasks[2].links, None);
        assert_eq!(
            conversation
                .messages
                .iter()
                .filter_map(|row| {
                    let tool = row.tool.as_ref()?;
                    Some((
                        tool.id.as_str(),
                        tool.todo_op.as_deref(),
                        tool.started.as_deref(),
                    ))
                })
                .collect::<Vec<_>>(),
            [
                ("seed", Some("init"), None),
                ("append", Some("append"), None),
                ("resume", Some("start"), Some("Build")),
                ("failed", None, None),
                ("declined", None, None),
                ("view", None, None),
                ("finish", Some("done"), None),
                ("no-proof", Some("done"), None),
                ("delegate", None, None),
            ]
        );
    }

    #[test]
    fn saved_todo_links_bound_repeated_starts_and_omit_ambiguous_destinations() {
        let primary = json!({
            "name": "Ship",
            "tasks": [{"content":"Build","status":"in_progress"}],
        });
        let duplicate = json!({
            "name": "Ship",
            "tasks": [
                {"content":"Publish","status":"pending"},
                {"content":"Publish","status":"pending"},
            ],
        });
        let unique = json!({
            "name": "Ship",
            "tasks": [{"content":"Publish","status":"pending"}],
        });
        let mut journal = vec![HEADER.to_owned()];
        let mut parent = None;
        let mut record = |id: &str, message: Value| {
            journal.push(
                json!({"type":"message","id":id,"parentId":parent,"message":message}).to_string(),
            );
            parent = Some(id.to_owned());
        };
        record(
            "init",
            json!({"role":"toolResult","toolName":"todo","toolCallId":"init",
                "details":{"op":"init","phases":[primary, duplicate]}}),
        );
        record(
            "append",
            json!({"role":"toolResult","toolName":"todo","toolCallId":"append",
                "details":{"op":"append","phases":[primary, unique]}}),
        );
        for i in 0..18 {
            let id = format!("start-{i}");
            record(
                &id,
                json!({"role":"toolResult","toolName":"todo","toolCallId":id,
                    "details":{"op":"start","phases":[primary, unique]}}),
            );
        }
        record(
            "reused",
            json!({"role":"toolResult","toolName":"bash","toolCallId":"start-17","isError":true}),
        );
        let conversation = load_transcript(
            &mut Cursor::new(journal.join("\n")),
            "test",
            None,
            Projection::Full(None),
        )
        .unwrap();
        let build = conversation.todos[0].tasks[0].links.as_ref().unwrap();
        assert_eq!(build.registered.as_deref(), Some("init"));
        assert_eq!(
            build.starts,
            (2..17).map(|i| format!("start-{i}")).collect::<Vec<_>>()
        );
        assert_eq!(conversation.todos[1].tasks[0].links, None);
    }

    #[test]
    fn saved_handoff_cards_use_typed_receipts_not_message_text() {
        let journal = r#"{"type":"session","id":"test","title":"Working"}
{"type":"message","id":"a","parentId":null,"message":{"role":"assistant","content":[{"type":"text","text":"Quoted: request_owner_review { title: 'Spoof' }"},{"type":"toolCall","name":"request_owner_review","id":"review-1","arguments":{"title":"Review the patch"}},{"type":"toolCall","name":"wait","id":"worker-1","arguments":{"job":"worker"}}]}}
{"type":"message","id":"b","parentId":"a","message":{"role":"toolResult","toolName":"request_owner_review","toolCallId":"review-1","content":[{"type":"text","text":"unstructured display text"}],"details":{"action":"create","requests":[{"id":"recorded-task","title":"Review the patch","kind":"review","status":"assigned","draft":"private data"}]}}}
{"type":"message","id":"c","parentId":"b","message":{"role":"toolResult","toolName":"wait","toolCallId":"worker-1","content":"recorded-task"}}
{"type":"message","id":"d","parentId":"c","message":{"role":"custom","customType":"companion-owner-result","display":true,"content":"reply prose","details":{"id":"recorded-task","title":"Review the patch","kind":"review","status":"completed","reply":{"files":[{"data":"evidence data"}]}}}}
"#;
        let conversation = load_transcript(
            &mut Cursor::new(journal),
            "test",
            None,
            Projection::Full(None),
        )
        .unwrap();
        let events: Vec<_> = conversation
            .messages
            .iter()
            .filter_map(|row| row.tool.as_ref()?.handoff.as_ref())
            .collect();
        assert_eq!(
            events
                .iter()
                .map(|event| event.action.as_str())
                .collect::<Vec<_>>(),
            ["create", "create", "received"]
        );
        assert!(events[0].requests[0].id.is_empty());
        assert_eq!(events[1].requests[0].id, "recorded-task");
        assert_eq!(events[2].requests[0].status, "completed");
        let metadata = serde_json::to_string(&events).unwrap();
        assert!(metadata.contains("Review the patch"));
        assert!(!metadata.contains("private data"));
        assert!(!metadata.contains("evidence data"));
        assert!(!metadata.contains("Spoof"));
    }

    #[test]
    fn todo_landmarks_round_trip_without_changing_old_wire_rows() {
        let legacy = json!({"content":"Build","status":"pending"});
        let todo: Todo = serde_json::from_value(legacy.clone()).unwrap();
        assert_eq!(serde_json::to_value(todo).unwrap(), legacy);

        let linked = json!({
            "content":"Build", "status":"in_progress",
            "links":{"registered":"init", "starts":["start"]},
        });
        let todo: Todo = serde_json::from_value(linked.clone()).unwrap();
        assert_eq!(todo.links.as_ref().unwrap().completed, None);
        assert_eq!(serde_json::to_value(todo).unwrap(), linked);

        let mut tool = serde_json::to_value(Tool::default()).unwrap();
        assert!(tool.get("todoOp").is_none());
        assert!(tool.get("started").is_none());
        tool["todoOp"] = json!("start");
        tool["started"] = json!("Build");
        let metadata: Tool = serde_json::from_value(tool.clone()).unwrap();
        assert_eq!(metadata.todo_op.as_deref(), Some("start"));
        assert_eq!(serde_json::to_value(metadata).unwrap(), tool);
    }

    #[test]
    fn blank_title_slot_uses_first_prompt_instead_of_stale_header_title() {
        let mut reader = Cursor::new(concat!(
            "{\"type\":\"title\",\"v\":1,\"title\":\"\",\"updatedAt\":\"2026-12-20\",\"pad\":\"\"}\n",
            "{\"type\":\"session\",\"id\":\"test\",\"title\":\"Stale title\"}\n",
            "{\"type\":\"message\",\"message\":{\"role\":\"user\",\"content\":[{\"type\":\"text\",\"text\":\"Find the bug\\nMore details\"}]}}",
        ));
        let mut line = Vec::new();
        let header = read_header(&mut reader, &mut line).unwrap();
        assert_eq!(header.title.as_deref().and_then(display_title), None);
        assert_eq!(
            first_prompt(&mut reader, &mut line).unwrap().as_deref(),
            Some("Find the bug")
        );
    }
}
