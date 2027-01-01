use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Zero disables suspension. Missing workspace entries inherit `minutes`.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub minutes: u32,
    pub workspaces: BTreeMap<String, u32>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            minutes: 60,
            workspaces: BTreeMap::new(),
        }
    }
}
