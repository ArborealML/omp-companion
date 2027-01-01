use std::fmt;

use serde::{Deserialize, Serialize};

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum Action {
    List,
    Refresh,
    Login {
        provider: String,
        method: String,
    },
    Key {
        provider: String,
        key: String,
    },
    Custom {
        provider: String,
        base_url: String,
        model: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        key: Option<String>,
    },
    Test {
        provider: String,
        model: String,
    },
    Select {
        provider: String,
        model: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        effort: Option<String>,
    },
    Logout {
        provider: String,
        account: String,
    },
    Answer {
        value: String,
    },
    Cancel,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum Event {
    Catalog {
        providers: Vec<Provider>,
        #[serde(skip_serializing_if = "Option::is_none")]
        selected: Option<Selection>,
    },
    Challenge {
        message: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        url: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        code: Option<String>,
        input: bool,
        secret: bool,
    },
    Done,
    Error {
        message: String,
    },
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Provider {
    pub id: String,
    pub name: String,
    pub connected: bool,
    pub methods: Vec<Method>,
    pub accounts: Vec<Account>,
    pub models: Vec<Model>,
    pub key: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Method {
    pub id: String,
    pub name: String,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Account {
    pub id: String,
    pub label: String,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Model {
    pub id: String,
    pub name: String,
    #[serde(
        default,
        rename = "tuningAvailable",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub tuning_available: bool,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Selection {
    pub provider: String,
    pub model: String,
}

// Even display metadata and URLs can contain user-supplied names or OAuth data.
impl fmt::Debug for Action {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let op = match self {
            Self::List => return f.write_str("List"),
            Self::Refresh => return f.write_str("Refresh"),
            Self::Login { .. } => "Login",
            Self::Key { .. } => "Key",
            Self::Custom { .. } => "Custom",
            Self::Test { .. } => "Test",
            Self::Select { .. } => "Select",
            Self::Logout { .. } => "Logout",
            Self::Answer { .. } => "Answer",
            Self::Cancel => return f.write_str("Cancel"),
        };
        f.debug_struct(op).finish_non_exhaustive()
    }
}

impl fmt::Debug for Event {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self {
            Self::Catalog { .. } => "Catalog",
            Self::Challenge { .. } => "Challenge",
            Self::Done => return f.write_str("Done"),
            Self::Error { .. } => "Error",
        };
        f.debug_struct(kind).finish_non_exhaustive()
    }
}

macro_rules! redact_debug {
    ($($type:ident),+ $(,)?) => {
        $(
            impl fmt::Debug for $type {
                fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.debug_struct(stringify!($type)).finish_non_exhaustive()
                }
            }
        )+
    };
}

redact_debug!(Provider, Method, Account, Model, Selection);

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{from_value, json, to_value};

    #[test]
    fn provider_wire_names_and_secret_redaction() {
        let action = json!({ "op": "custom", "provider": "local", "baseUrl": "https://example.test", "model": "test", "key": "private_key" });
        let parsed: Action = from_value(action.clone()).unwrap();
        assert_eq!(to_value(&parsed).unwrap(), action);
        assert!(!format!("{parsed:?}").contains("private_key"));
        let answer = Action::Answer {
            value: "private_answer".into(),
        };
        assert_eq!(
            to_value(&answer).unwrap(),
            json!({ "op": "answer", "value": "private_answer" })
        );
        assert!(!format!("{answer:?}").contains("private_answer"));

        let event = json!({ "kind": "challenge", "message": "Open the browser", "url": "https://example.test/?nonce=private_nonce", "code": "private_code", "input": false, "secret": false });
        let parsed: Event = from_value(event.clone()).unwrap();
        assert_eq!(to_value(&parsed).unwrap(), event);
        assert!(!format!("{parsed:?}").contains("private_"));
    }
}
