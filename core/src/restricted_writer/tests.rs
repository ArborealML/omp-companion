use super::*;

// The CLI consumes these same records in test/fixtures/restricted-writer.tsv.
const VECTORS: &str = include_str!("vectors.tsv");

fn vectors() -> impl Iterator<Item = (&'static str, &'static str)> {
    VECTORS.lines().map(|line| line.split_once('\t').unwrap())
}

fn example(kind: &str) -> (&'static str, Scope, Target) {
    let prefix = format!(r#""op":{{"type":"{kind}""#);
    let (_, raw) = vectors().find(|(_, raw)| raw.contains(&prefix)).unwrap();
    #[derive(Deserialize)]
    struct Targeted {
        target: Target,
    }
    let frame: Frame<Targeted> = serde_json::from_str(raw).unwrap();
    (raw, frame.scope, frame.op.target)
}

#[test]
fn hub_sends_exact_cli_commands_and_only_accepts_writer_records() {
    let (_, scope, target) = example("deliver");
    for (sender, raw) in vectors() {
        let expected = raw.contains("\"target\":").then_some(&target);
        let decoded = scope.decode(raw.as_bytes(), expected);
        match sender {
            "hub" => {
                let frame: Frame<Command> = serde_json::from_str(raw).unwrap();
                assert_eq!(scope.encode(&frame.op).unwrap(), raw.as_bytes());
                assert!(decoded.is_none());
            }
            "writer" => {
                assert!(decoded.is_some(), "refused synthetic record {raw}");
                assert!(serde_json::from_str::<Frame<Command>>(raw).is_err());
                let wrong = if expected.is_some() {
                    None
                } else {
                    Some(&target)
                };
                assert!(scope.decode(raw.as_bytes(), wrong).is_none());
            }
            _ => panic!("unknown sender"),
        }
    }
}

#[test]
fn rejects_other_bindings_stale_claims_and_authority_fields() {
    let (raw, scope, target) = example("publish");
    let denied = |bytes: &[u8]| assert!(scope.decode(bytes, Some(&target)).is_none());
    for change in [
        raw.replace("\"version\":1", "\"version\":2"),
        raw.replace("\"version\":1,", ""),
        raw.replace("\"version\":1,", "\"version\":1,\"version\":1,"),
        raw.replace("restricted_text", "personal_link"),
        raw.replace("restricted_text", "restricted_text\",\"tools"),
        raw.replace("\"scope\":", "\"token\":\"private\",\"scope\":"),
        raw.replace("\"event\":", "\"author\":"),
        raw.replace("\"text\":", "\"author\":\"private\",\"text\":"),
        raw.replace("\"target\":", "\"endpoint\":\"elsewhere\",\"target\":"),
        raw.replace("\"publish\"", "\"command\""),
        raw.replace("\"generation\":4", "\"generation\":4294967296"),
        raw.replace("\"grant\":8,", ""),
        raw.replace("\"journal\":9", "\"journal\":0"),
        raw.replace(&"a".repeat(32), &"A".repeat(32)),
        raw.replace('雪', "\\ud800"),
    ] {
        denied(change.as_bytes());
    }
    let other = Id(Uuid::from_u128(42));
    let later = NonZeroU32::new(42).unwrap();
    for stale in [
        Scope {
            binding: other,
            ..scope
        },
        Scope {
            session: other,
            ..scope
        },
        Scope {
            branch: other,
            ..scope
        },
        Scope {
            generation: later,
            ..scope
        },
        Scope {
            policy: later,
            ..scope
        },
    ] {
        assert!(stale.decode(raw.as_bytes(), Some(&target)).is_none());
    }
    for stale in [
        Target {
            run: other,
            ..target
        },
        Target {
            command: other,
            ..target
        },
        Target {
            claim: other,
            ..target
        },
        Target {
            audience: later,
            ..target
        },
        Target {
            grant: later,
            ..target
        },
        Target {
            journal: later,
            ..target
        },
    ] {
        assert!(scope.decode(raw.as_bytes(), Some(&stale)).is_none());
    }
    denied(&[0xff]);
    denied(&vec![b'x'; MAX_BYTES + 1]);
}

#[test]
fn fixed_choice_questions_refuse_ambiguous_choices() {
    let (raw, scope, _) = example("question");
    let mut frame: Frame<Command> = serde_json::from_str(raw).unwrap();
    let choice = Id(Uuid::from_u128(21));
    let set_choices = |frame: &mut Frame<Command>, choices: Vec<Id>| {
        let Command::Question { choices: stored, .. } = &mut frame.op else {
            unreachable!();
        };
        *stored = choices;
    };
    for bad in [
        vec![],
        vec![choice],
        vec![choice, choice],
        (0..=MAX_CHOICES as u128).map(|value| Id(Uuid::from_u128(value))).collect(),
    ] {
        set_choices(&mut frame, bad);
        assert!(scope.encode(&frame.op).is_none());
    }
    set_choices(&mut frame, (0..MAX_CHOICES as u128).map(|value| Id(Uuid::from_u128(value))).collect());
    assert!(scope.encode(&frame.op).is_some());
}

#[test]
fn text_limits_count_utf8_bytes_not_escaped_characters() {
    let (raw, scope, target) = example("publish");
    for (text, allowed) in [
        (String::new(), false),
        ("\0".repeat(MAX_TEXT), true),
        ("é".repeat(MAX_TEXT / 2), true),
        ("é".repeat(MAX_TEXT / 2) + "x", false),
    ] {
        let mut frame: Frame<Reply> = serde_json::from_str(raw).unwrap();
        let Reply::Publish { text: output, .. } = &mut frame.op else {
            unreachable!()
        };
        output.clone_from(&text);
        let bytes = serde_json::to_vec(&frame).unwrap();
        assert_eq!(scope.decode(&bytes, Some(&target)).is_some(), allowed);
        let command = Command::Complete {
            target,
            call: Id(Uuid::from_u128(42)),
            text,
        };
        assert_eq!(scope.encode(&command).is_some(), allowed);
    }
}
