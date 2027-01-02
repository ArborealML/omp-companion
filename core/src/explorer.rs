//! Read-only workspace requests. Paths are literal, slash-separated names, never Markdown targets.
use serde::{Deserialize, Serialize};
pub mod tree;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "camelCase", deny_unknown_fields)]
pub enum Query {
    List {
        dir: String,
        offset: usize,
    },
    Find {
        query: String,
        offset: usize,
    },
    Open {
        path: String,
    },
    /// Only an exact local:// reference from the task detail sent to this reader.
    TaskFile {
        task: String,
        revision: u64,
        path: String,
    },
    Changes {
        path: Option<String>,
        record: Option<String>,
    },
    Git {
        scope: Comparison,
        path: Option<String>,
    },
    Refs,
    Github,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
pub enum Comparison {
    #[default]
    Working,
    Staged,
    Unstaged,
    Between {
        base: String,
        head: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub path: String,
    pub directory: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reference {
    pub label: String,
    pub commit: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Change {
    pub path: String,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Edit {
    pub path: String,
    pub record: String,
    pub actor: String,
    pub tool: String,
    pub at: u64,
    pub turn: Option<String>,
    pub call: Option<String>,
    pub confirmed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Patch {
    pub path: String,
    pub before: Option<String>,
    pub after: Option<String>,
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum Reply {
    Entries {
        entries: Vec<Entry>,
        more: bool,
        truncated: bool,
    },
    File {
        path: String,
        mime: String,
        data: String,
        revision: String,
    },
    Git {
        label: String,
        revision: String,
        changes: Vec<Change>,
        truncated: bool,
        patch: Option<Patch>,
    },
    Changes {
        edits: Vec<Edit>,
        truncated: bool,
        patch: Option<Patch>,
    },
    Refs {
        refs: Vec<Reference>,
        truncated: bool,
    },
    Github {
        repository: String,
    },
    Error {
        message: String,
    },
}

/// Only owner/repo crosses the wire. Neither side accepts URL syntax here.
pub fn github_repository(value: &str) -> bool {
    let Some((owner, repo)) = value.split_once('/') else {
        return false;
    };
    (1..=39).contains(&owner.len())
        && owner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && (1..=100).contains(&repo.len())
        && !matches!(repo, "." | "..")
        && repo
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}
