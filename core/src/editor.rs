//! Editing uses literal, approved workspace paths. A read is never a write.
use serde::{Deserialize, Serialize};

pub const MAX_SOURCE_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "camelCase", deny_unknown_fields)]
pub enum Operation {
    Read,
    Save { baseline: String, source: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum Result {
    Document {
        source: String,
        revision: String,
        actor: Option<String>,
    },
    Saved {
        revision: String,
        actor: String,
    },
    Conflict,
    Error {
        message: String,
    },
}
