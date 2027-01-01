//! Linked devices share tab membership, not execution or input authority.
use serde::{Deserialize, Serialize};

mod layout;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Layout {
    pub tabs: Vec<String>,
    pub projects: Vec<String>,
    pub pinned: Vec<String>,
    pub pinned_sessions: Vec<String>,
    pub groups: Vec<Group>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Group {
    pub id: String,
    pub project: String,
    pub name: String,
    pub tabs: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Device {
    pub id: String,
    pub label: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub id: String,
    pub name: String,
    pub devices: Vec<Device>,
    pub tabs: usize,
    pub projects: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    #[serde(default)]
    pub drafts_supported: bool,
    #[serde(default)]
    pub drafts: bool,
    pub device: String,
    pub entries: Vec<Entry>,
    pub selected: String,
    pub revision: u64,
    pub layout: Layout,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Action {
    Read,
    Drafts { enabled: bool },
    IssueCode,
    Switch { id: String },
    Create { name: String, duplicate: bool },
    Rename { name: String },
    Delete,
    Link { id: String, merge: bool },
    Unlink { device: String },
    Edit { batch: String, changes: Vec<Change> },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Change {
    Open {
        id: String,
    },
    Close {
        id: String,
    },
    Move {
        id: String,
        before: Option<String>,
    },
    Project {
        path: String,
        before: Option<String>,
    },
    Pin {
        id: String,
        project: bool,
        pinned: bool,
    },
    Group {
        group: Group,
    },
    RenameGroup {
        id: String,
        name: String,
    },
    Assign {
        id: String,
        project: String,
        group: Option<String>,
    },
    Ungroup {
        id: String,
    },
}
