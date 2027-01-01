use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ReviewScope {
    Task,
    Phase,
    Chat,
    Workspace,
    Global,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ReviewRule {
    pub id: String,
    pub scope: ReviewScope,
    pub text: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ReviewSettings {
    pub revision: String,
    pub model: String,
    pub investigate: bool,
    #[serde(default, rename = "agyAutoApprove", skip_serializing_if = "Option::is_none")]
    pub agy_auto_approve: Option<bool>,
    pub rules: Vec<ReviewRule>,
    pub scopes: Vec<ReviewScope>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "op", rename_all = "lowercase", deny_unknown_fields)]
pub enum ReviewEdit {
    Add {
        scope: ReviewScope,
        text: String,
    },
    Update {
        id: String,
        text: String,
        enabled: bool,
    },
    Delete {
        id: String,
    },
    Configure {
        model: String,
        investigate: bool,
    },
    #[serde(rename = "agy-auto-approve")]
    AgyAutoApprove {
        enabled: bool,
    },
}

/// No variant answers the pending permission request. Only a separate, explicit
/// Answer may pick an option, including after saving a rule or reassessing.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "op", rename_all = "lowercase", deny_unknown_fields)]
pub enum ReviewAction {
    Retry,
    Ask {
        text: String,
    },
    Save {
        revision: String,
        scope: ReviewScope,
        text: String,
    },
    Update {
        revision: String,
        id: String,
        text: String,
    },
    Delete {
        revision: String,
        id: String,
    },
    Settings {
        revision: String,
        edit: Option<ReviewEdit>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ReviewTurn {
    pub question: String,
    pub answer: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReviewInstruction {
    pub id: String,
    pub scope: ReviewScope,
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ApprovalReview {
    pub action: String,
    pub purpose: String,
    pub risk: String,
    pub command: String,
    pub source: String,
    pub reviewer: String,
    pub recommendation: String,
    #[serde(default, rename = "timedOut")]
    pub timed_out: bool,
    pub inspected: Vec<String>,
    pub instructions: Vec<String>,
    #[serde(default, rename = "instructionRules", skip_serializing_if = "Vec::is_empty")]
    pub instruction_rules: Vec<ReviewInstruction>,
    pub suggestion: String,
    pub turns: Vec<ReviewTurn>,
    pub busy: bool,
    pub scopes: Vec<ReviewScope>,
    pub revision: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn standing_instruction_details_are_optional_for_older_reviews() {
        let mut wire = json!({
            "action": "Build",
            "purpose": "Build test fixtures",
            "risk": "",
            "command": "build fixtures",
            "source": "Arbalest",
            "reviewer": "Fixture reviewer",
            "recommendation": "ask",
            "inspected": [],
            "instructions": ["chat: Build locally."],
            "suggestion": "",
            "turns": [],
            "busy": false,
            "scopes": ["chat"],
            "revision": "initial"
        });
        let old: ApprovalReview = serde_json::from_value(wire.clone()).unwrap();
        assert_eq!(old.instructions, ["chat: Build locally."]);
        assert!(old.instruction_rules.is_empty());

        wire["instructionRules"] = json!([{"id":"one","scope":"chat","text":"Build locally."}]);
        let current: ApprovalReview = serde_json::from_value(wire).unwrap();
        assert_eq!(current.instructions, old.instructions);
        assert_eq!(
            current.instruction_rules,
            [ReviewInstruction {
                id: "one".into(),
                scope: ReviewScope::Chat,
                text: "Build locally.".into(),
            }],
        );
    }

    #[test]
    fn agy_auto_approval_distinguishes_off_from_an_older_cli() {
        let mut wire = json!({
            "revision": "one",
            "model": "",
            "investigate": true,
            "scopes": ["chat"],
            "rules": []
        });
        assert_eq!(
            serde_json::from_value::<ReviewSettings>(wire.clone())
                .unwrap()
                .agy_auto_approve,
            None,
        );
        wire["agyAutoApprove"] = json!(false);
        let off: ReviewSettings = serde_json::from_value(wire.clone()).unwrap();
        assert_eq!(off.agy_auto_approve, Some(false));
        assert_eq!(serde_json::to_value(off).unwrap(), wire);

        for invalid in [
            json!({"op":"agy-auto-approve","enabled":true,"scope":"global"}),
            json!({"op":"agy-auto-approve","enabled":true,"choice":1}),
        ] {
            assert!(serde_json::from_value::<ReviewEdit>(invalid).is_err());
        }
    }

    #[test]
    fn pending_edits_cannot_carry_scope_or_answer_changes() {
        for (wire, action) in [
            (
                json!({"op":"update","revision":"r1","id":"one","text":"Build locally."}),
                ReviewAction::Update {
                    revision: "r1".into(),
                    id: "one".into(),
                    text: "Build locally.".into(),
                },
            ),
            (
                json!({"op":"delete","revision":"r1","id":"one"}),
                ReviewAction::Delete {
                    revision: "r1".into(),
                    id: "one".into(),
                },
            ),
        ] {
            assert_eq!(
                serde_json::from_value::<ReviewAction>(wire.clone()).unwrap(),
                action,
            );
            assert_eq!(serde_json::to_value(action).unwrap(), wire);
            for (field, value) in [("scope", json!("global")), ("choice", json!(1))] {
                let mut invalid = wire.clone();
                invalid[field] = value;
                assert!(serde_json::from_value::<ReviewAction>(invalid).is_err());
            }
        }
        assert!(serde_json::from_value::<ReviewAction>(json!({"op":"remove","id":"one"})).is_err());
    }
}
