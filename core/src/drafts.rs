//! Only opted-in devices in the selected workbench exchange composer content.
//! A version is immutable. Concurrent replacements of a version leave two heads.
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct File {
    pub id: String,
    pub name: String,
    pub size: u64,
    pub image: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Content {
    pub text: String,
    pub files: Vec<File>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Version {
    pub id: String,
    pub author: String,
    pub content: Content,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Action {
    Read,
    // Start or resume uploading a private immutable attachment.
    Begin {
        file: File,
    },
    Chunk {
        id: String,
        offset: u64,
        data: String,
    },
    Fetch {
        id: String,
        offset: u64,
    },
    // A client generated UUID makes uncertain writes safe to retry.
    Save {
        id: String,
        replaces: Vec<String>,
        content: Content,
    },
    // Remove only the exact versions delivered or deliberately discarded.
    Clear {
        versions: Vec<String>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Event {
    State {
        versions: Vec<Version>,
    },
    Offset {
        id: String,
        offset: u64,
    },
    Chunk {
        id: String,
        offset: u64,
        data: String,
    },
    Error {
        message: String,
    },
}
