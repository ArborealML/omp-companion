use serde::{Deserialize, Serialize};

/// Masked text from an in-flight Bash call. It grants no file access.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(from = "WirePreview", rename_all = "camelCase")]
pub struct CommandPreview {
    pub id: String,
    pub command: String,
    pub output: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub styled_output: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WirePreview {
    id: String,
    command: String,
    output: String,
    styled_output: Option<String>,
}

impl From<WirePreview> for CommandPreview {
    fn from(wire: WirePreview) -> Self {
        // Validate once on receipt, not on every repaint. An older bridge, an
        // unsupported style or a mismatch always leaves the plain text usable.
        let styled_output = wire
            .styled_output
            .filter(|s| matches_output(s, &wire.output));
        Self {
            id: wire.id,
            command: wire.command,
            output: wire.output,
            styled_output,
        }
    }
}

fn matches_output(styled: &str, mut plain: &str) -> bool {
    if styled.len() > 64 * 1024 || styled.len() <= plain.len() {
        return false;
    }
    let mut parts = styled.split('\x1b');
    for (i, part) in parts.by_ref().enumerate() {
        let text = if i == 0 {
            part
        } else {
            let Some((params, text)) = part.strip_prefix('[').and_then(|s| s.split_once('m'))
            else {
                return false;
            };
            if params.len() > 93 || !colors_only(params) {
                return false;
            }
            text
        };
        let Some(rest) = plain.strip_prefix(text) else {
            return false;
        };
        if text
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
        {
            return false;
        }
        plain = rest;
    }
    plain.is_empty()
}

fn colors_only(params: &str) -> bool {
    if params.is_empty() {
        return true;
    }
    let mut codes = params.split(';').map(|p| {
        if p.len() > 3 || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        p.parse::<u8>().ok()
    });
    while let Some(code) = codes.next() {
        match code {
            Some(0 | 1 | 22 | 30..=37 | 39 | 40..=47 | 49 | 90..=97 | 100..=107) => (),
            Some(38 | 48) => {
                let channels = match codes.next() {
                    Some(Some(5)) => 1,
                    Some(Some(2)) => 3,
                    _ => return false,
                };
                if !(0..channels).all(|_| codes.next().flatten().is_some()) {
                    return false;
                }
            }
            _ => return false,
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_preview_allows_only_colors_over_identical_masked_text() {
        let read = |styled: &str| {
            serde_json::from_value::<CommandPreview>(serde_json::json!({
                "id":"a", "command":"build", "output":"masked", "styledOutput":styled
            }))
            .unwrap()
        };
        let valid = "\x1b[1;32;48;5;78mma\x1b[38;2;11;22;33msked\x1b[m";
        assert_eq!(read(valid).styled_output.as_deref(), Some(valid));
        for invalid in [
            "\x1b[32msecret",
            "\x1b[8mmasked",
            "\x1b[2Jmasked",
            "\x1b]52;c;abc\x07masked",
            "\x1b[38;5;256mmasked",
            "\x1b[38;2;4;9mmasked",
            "masked\x1b[31",
        ] {
            let preview = read(invalid);
            assert!(preview.styled_output.is_none());
            assert_eq!(preview.output, "masked");
        }
        assert!(!matches_output(&"\x1b[0m".repeat(16385), ""));
    }
}
