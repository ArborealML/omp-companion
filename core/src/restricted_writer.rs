//! Private hub-to-writer channel, never a personal bridge or client route.
//! One compact UTF-8 JSON record per line. The record limit excludes the LF.
//! Wire validation is not permission to act: the host still owns the channel,
//! ticket redemption, current grants, journal transactions and call budget.
use std::num::NonZeroU32;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error};
use uuid::Uuid;

pub const MAX_BYTES: usize = 64 * 1024;
const MAX_TEXT: usize = 8192;
pub const MAX_CHOICES: usize = 8;
const VERSION: u16 = 1;
const CAPABILITY: &str = "restricted_text";

// A single representation on both sides, including for otherwise opaque IDs.
// No Debug on the wire types: a binding exchange contains a launch ticket.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Id(pub Uuid);

impl Serialize for Id {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&self.0.simple())
    }
}

impl<'de> Deserialize<'de> for Id {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = <&str>::deserialize(deserializer)?;
        if raw.len() != 32 || raw.bytes().any(|b| b.is_ascii_uppercase()) {
            return Err(D::Error::custom("invalid writer identifier"));
        }
        Uuid::try_parse(raw)
            .map(Self)
            .map_err(|_| D::Error::custom("invalid writer identifier"))
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub binding: Id,
    pub session: Id,
    pub branch: Id,
    pub generation: NonZeroU32,
    pub policy: NonZeroU32,
}

/// A command can outlive a delivery claim. Never match a later claim by run alone.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    pub run: Id,
    pub command: Id,
    pub claim: Id,
    pub audience: NonZeroU32,
    pub grant: NonZeroU32,
    pub journal: NonZeroU32,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Input {
    Prompt {
        text: String,
    },
    Steer {
        text: String,
    },
    Answer {
        question: Id,
        version: NonZeroU32,
        choice: Id,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
    Bind {
        ticket: Id,
    },
    Activate {
        challenge: Id,
    },
    Suspend {
        challenge: Id,
    },
    Resume {
        challenge: Id,
    },
    Deliver {
        target: Target,
        author: Id,
        input: Input,
    },
    Admitted {
        target: Target,
    },
    Question {
        target: Target,
        call: Id,
        question: Id,
        version: NonZeroU32,
        choices: Vec<Id>,
    },
    Complete {
        target: Target,
        call: Id,
        text: String,
    },
    Committed {
        target: Target,
        event: Id,
    },
    Status {
        target: Target,
    },
    Stop {},
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    NotAdmitted,
    Admitted,
    Active,
    Settled,
    Failed,
    Unknown,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Refusal {
    Stale,
    Busy,
    Unavailable,
}

/// Proposals, not grants. Only the host supplies authors, model routes and
/// approved inputs. Consumption identifies a claim, not a replacement answer.
#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Reply {
    Redeem {
        ticket: Id,
    },
    Ready {
        challenge: Id,
    },
    Suspended {
        challenge: Id,
    },
    Resumed {
        challenge: Id,
    },
    Admit {
        target: Target,
    },
    Consume {
        target: Target,
        event: Id,
    },
    Request {
        target: Target,
        call: Id,
    },
    Waiting {
        target: Target,
        question: Id,
    },
    Publish {
        target: Target,
        event: Id,
        text: String,
    },
    Disposition {
        target: Target,
        state: State,
    },
    Refused {
        target: Target,
        reason: Refusal,
    },
    Stopped {},
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Frame<'a, T> {
    version: u16,
    #[serde(borrow)]
    required: [&'a str; 1],
    scope: Scope,
    op: T,
}

fn valid_text(text: &str) -> bool {
    (1..=MAX_TEXT).contains(&text.len())
}

impl Scope {
    pub fn encode(&self, command: &Command) -> Option<Vec<u8>> {
        match command {
            Command::Deliver {
                input: Input::Prompt { text } | Input::Steer { text },
                ..
            }
            | Command::Complete { text, .. }
                if !valid_text(text) =>
            {
                return None;
            }
            Command::Question { choices, .. }
                if !(2..=MAX_CHOICES).contains(&choices.len())
                    || choices.iter().enumerate().any(|(i, id)| choices[..i].contains(id)) =>
            {
                return None;
            }
            _ => (),
        }
        let bytes = serde_json::to_vec(&Frame {
            version: VERSION,
            required: [CAPABILITY],
            scope: *self,
            op: command,
        })
        .ok()?;
        (bytes.len() <= MAX_BYTES).then_some(bytes)
    }

    /// Use `None` only for lifecycle exchanges, never as a wildcard.
    pub fn decode(&self, bytes: &[u8], expected: Option<&Target>) -> Option<Reply> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let frame: Frame<Reply> = serde_json::from_slice(bytes).ok()?;
        if frame.version != VERSION || frame.required != [CAPABILITY] || frame.scope != *self {
            return None;
        }
        let target = match &frame.op {
            Reply::Admit { target }
            | Reply::Consume { target, .. }
            | Reply::Request { target, .. }
            | Reply::Waiting { target, .. }
            | Reply::Publish { target, .. }
            | Reply::Disposition { target, .. }
            | Reply::Refused { target, .. } => Some(target),
            Reply::Redeem { .. }
            | Reply::Ready { .. }
            | Reply::Suspended { .. }
            | Reply::Resumed { .. }
            | Reply::Stopped {} => None,
        };
        if target != expected {
            return None;
        }
        if let Reply::Publish { text, .. } = &frame.op
            && !valid_text(text)
        {
            return None;
        }
        // Require the same canonical encoding as the CLI. In particular, do
        // not let two parsers disagree about duplicate keys or numeric values.
        (serde_json::to_vec(&frame).ok()? == bytes).then_some(frame.op)
    }
}

#[cfg(test)]
mod tests;
