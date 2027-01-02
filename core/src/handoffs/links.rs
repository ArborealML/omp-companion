//! Shared boundaries for what a task displays and what its hub may serve.
use std::ops::Range;

/// The flag distinguishes explicit Markdown destinations and code spans from prose.
pub fn candidates(text: &str) -> impl Iterator<Item = (Range<usize>, bool)> + '_ {
    let mut rest = text;
    std::iter::from_fn(move || {
        rest = rest.trim_start_matches(|ch: char| {
            ch.is_whitespace() || matches!(ch, '(' | ',' | ';' | '•')
        });
        if rest.is_empty() {
            return None;
        }
        let offset = text.len() - rest.len();
        let (candidate, consumed, explicit) = wrapped(rest).unwrap_or_else(|| {
            let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
            (0..end_of_link(&rest[..end]).len(), end, false)
        });
        rest = &rest[consumed..];
        Some((offset + candidate.start..offset + candidate.end, explicit))
    })
}

// Explicit delimiters mark the end of the target, not the end of a word.
fn wrapped(text: &str) -> Option<(Range<usize>, usize, bool)> {
    let first = text.chars().next()?;
    if first == '[' || text.starts_with("![") {
        let label = if first == '[' { 1 } else { 2 };
        let end = label + text[label..].find(['[', ']', '\n', '\r'])?;
        let tail = &text[end..];
        if let Some(destination) = tail.strip_prefix("](") {
            let start = end + 2;
            if let Some(angled) = destination.strip_prefix('<') {
                let close = angled.find(['>', '\n', '\r'])?;
                if angled[close..].starts_with(">)") {
                    return Some((start + 1..start + 1 + close, start + close + 3, true));
                }
                return None;
            }
            let mut depth = 0;
            for (i, ch) in destination.char_indices() {
                match ch {
                    '(' => depth += 1,
                    ')' if depth == 0 => return Some((start..start + i, start + i + 1, true)),
                    ')' => depth -= 1,
                    ch if ch.is_whitespace() => break,
                    _ => (),
                }
            }
            return None;
        }
        return tail.starts_with(']').then_some((label..end, end + 1, false));
    }
    let close = match first {
        '<' => '>',
        '`' | '"' | '\'' => first,
        _ => return None,
    };
    let end = 1 + text[1..].find([close, '\n', '\r'])?;
    (text.as_bytes()[end] == close as u8).then_some((1..end, end + 1, first == '`'))
}

fn end_of_link(mut text: &str) -> &str {
    text = text.trim_end_matches(['`', '>', '"', '\'', '.', ',', ';', '!', '?']);
    // Strip prose delimiters without losing balanced parentheses in a URL.
    for (open, close) in [('(', ')'), ('[', ']')] {
        if text.ends_with(close) {
            let opening = text.matches(open).count();
            let closing = text.matches(close).count();
            for _ in 0..closing.saturating_sub(opening) {
                let Some(shorter) = text.strip_suffix(close) else { break };
                text = shorter;
            }
        }
    }
    text
}
