//! A shell belongs to a paired device, not to a workbench or chat.
use std::fmt;

use serde::{Deserialize, Serialize};

pub const MAX_INPUT: usize = 64 * 1024;
pub const MAX_OUTPUT: usize = 128 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Personal,
    Service,
    Task,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Invocation {
    pub argv: Vec<String>,
    pub elevated: bool,
}

impl Invocation {
    pub fn valid(&self) -> bool {
        let Some(exe) = self.argv.first() else {
            return false;
        };
        let absolute = exe.starts_with('/')
            || matches!(exe.as_bytes(), [drive, b':', b'/' | b'\\', ..] if drive.is_ascii_alphabetic());
        if !absolute
            || self.argv.len() > 128
            || self.argv.iter().map(String::len).sum::<usize>() > 8192
        {
            return false;
        }
        let name = exe.rsplit(['/', '\\']).next().unwrap().to_ascii_lowercase();
        let name = name.strip_suffix(".exe").unwrap_or(&name);
        if matches!(name, "" | "." | ".." | "sudo" | "doas" | "pkexec" | "su")
            || self.elevated && matches!(name, "sh" | "bash" | "dash" | "ksh" | "zsh" | "fish")
        {
            return false;
        }
        self.argv.iter().all(|arg| {
            if arg.chars().any(|ch| {
                matches!(
                    unicode_general_category::get_general_category(ch).abbreviation(),
                    "Cc" | "Cf" | "Cs" | "Zl" | "Zp"
                ) || matches!(ch as u32, 0x034f | 0x115f..=0x1160 | 0x17b4..=0x17b5 |
                        0x180b..=0x180f | 0x2065 | 0x3164 | 0xfe00..=0xfe0f | 0xffa0 |
                        0xfff0..=0xfff8 | 0xe0000..=0xe0fff)
            }) || crate::files::contains_credentials(arg.as_bytes())
            {
                return false;
            }
            let key = arg
                .split(['=', ':'])
                .next()
                .unwrap()
                .trim_start_matches('-');
            ![
                "password",
                "passwd",
                "token",
                "secret",
                "api-key",
                "api_key",
                "authorization",
            ]
            .iter()
            .any(|k| key.eq_ignore_ascii_case(k))
                && !arg.split_once("://").is_some_and(|(_, url)| {
                    url.split('/')
                        .next()
                        .is_some_and(|host| host.contains('@') && host.contains(':'))
                })
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Exit {
    Interrupted,
    #[serde(untagged)]
    Code(i32),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tab {
    pub id: String,
    pub kind: Kind,
    pub title: String,
    pub exit: Option<Exit>,
    pub controlled: bool,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Action {
    List,
    RunTask {
        id: String,
        revision: u64,
        cwd: String,
        command: Invocation,
    },
    Start {
        path: String,
        kind: Kind,
        cols: u16,
        rows: u16,
    },
    Attach {
        id: String,
        /// Only an explicit owner request may cancel an active offer.
        #[serde(default)]
        cancel_offer: bool,
    },
    /// Release control and issue a short-lived code for another paired device.
    Offer {
        id: String,
    },
    /// Take control using a code from a different device in this workspace.
    Claim {
        code: String,
    },
    Read {
        id: String,
        cursor: u64,
    },
    Write {
        id: String,
        data: String,
        paste: bool,
    },
    Resize {
        id: String,
        cols: u16,
        rows: u16,
        width: u16,
        height: u16,
    },
    Detach {
        id: String,
    },
    Close {
        id: String,
    },
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Event {
    List {
        tabs: Vec<Tab>,
    },
    Attached {
        tab: Tab,
        screen: String,
        history: String,
        cursor: u64,
    },
    /// Until claimed, an explicit reattach from the offering device can cancel this code.
    Offered {
        id: String,
        code: String,
    },
    Output {
        id: String,
        cursor: u64,
        data: String,
        more: bool,
        exit: Option<Exit>,
        password: bool,
    },
    Done,
    Error {
        message: String,
    },
}

// Terminal input, output, and transfer codes must not enter debug logs.
impl fmt::Debug for Action {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let op = match self {
            Self::List => return f.write_str("List"),
            Self::Start { .. } => "Start",
            Self::RunTask { .. } => "RunTask",
            Self::Attach { .. } => "Attach",
            Self::Offer { .. } => "Offer",
            Self::Claim { .. } => "Claim",
            Self::Read { .. } => "Read",
            Self::Write { .. } => "Write",
            Self::Resize { .. } => "Resize",
            Self::Detach { .. } => "Detach",
            Self::Close { .. } => "Close",
        };
        f.debug_struct(op).finish_non_exhaustive()
    }
}

impl fmt::Debug for Event {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self {
            Self::List { .. } => "List",
            Self::Attached { .. } => "Attached",
            Self::Offered { .. } => "Offered",
            Self::Output { .. } => "Output",
            Self::Done => return f.write_str("Done"),
            Self::Error { message } => {
                return f.debug_struct("Error").field("message", message).finish();
            }
        };
        f.debug_struct(kind).finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_does_not_expose_transfer_codes() {
        let code = String::from("0123-4567-89AB-CDEF");
        let claim = Action::Claim { code: code.clone() };
        let offered = Event::Offered {
            id: "tab".into(),
            code: code.clone(),
        };
        assert!(!format!("{claim:?}").contains(code.as_str()));
        assert!(!format!("{offered:?}").contains(code.as_str()));
    }
}
