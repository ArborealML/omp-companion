use std::{borrow::Cow, fmt::Write as _, ops::Range, path::Path};

use stencil_markdown::{Block, BlockKind, HtmlToken, Run, RunKind, TagKind, html_tag, html_tokens};

use crate::files::{self, Access};

pub const INTERACTIVE_SUFFIX: &str = "#omp-interactive";

/// Turn standalone local HTML iframes into links without interpreting any other HTML.
pub fn markdown(source: &str) -> Cow<'_, str> {
    if !source.match_indices('<').any(|(at, _)| {
        source.as_bytes()[at..]
            .get(..7)
            .is_some_and(|tag| tag.eq_ignore_ascii_case(b"<iframe"))
    }) {
        return Cow::Borrowed(source);
    }
    let (document, map) =
        stencil_markdown::parse_mapped(source, &Default::default(), &Default::default());
    let mut sites = map
        .blocks
        .iter()
        .filter(|block| block.kind.is_leaf())
        .scan(None, |prior, block| Some((prior.replace(block), block)))
        .filter(|(_, block)| block.kind == BlockKind::Html);
    let mut output = None;
    let mut copied = 0;
    let mut matched = true;
    visit_html(&document.blocks, &mut |raw| {
        let Some((prior, site)) = sites.next() else {
            matched = false;
            return;
        };
        let start = site.span.start as usize;
        let end = site.span.end as usize;
        let Some(frames) = frames(raw) else {
            return;
        };
        let out = output.get_or_insert_with(|| String::with_capacity(source.len()));
        let before = out.len();
        out.push_str(&source[copied..start]);
        // Unlike an HTML block, a link can be read as part of the paragraph
        // just above it (including an unfinished reference definition).
        if let Some(prior) = prior
            && matches!(prior.kind, BlockKind::Paragraph | BlockKind::Table { .. })
        {
            let between = &source[prior.span.end as usize..start];
            let prefix = between
                .rsplit_once(['\r', '\n'])
                .map_or(between, |(_, tail)| tail);
            let ending = between.strip_suffix(prefix).unwrap_or_default();
            let ending = ending.trim_start_matches([' ', '\t']);
            if matches!(ending, "\n" | "\r\n" | "\r")
                && prefix.bytes().all(|b| matches!(b, b' ' | b'\t' | b'>'))
            {
                out.push_str(ending);
                out.push_str(prefix);
            }
        }
        if rewrite(raw, &source[start..end], frames, out).is_some() {
            copied = end;
        } else {
            out.truncate(before);
        }
    });
    if copied == 0 || !matched || sites.next().is_some() {
        return Cow::Borrowed(source);
    }
    output.map_or(Cow::Borrowed(source), |mut output| {
        output.push_str(&source[copied..]);
        Cow::Owned(output)
    })
}

fn visit_html(blocks: &[Block<'_>], visit: &mut impl FnMut(&str)) {
    for block in blocks {
        if let Block::Html(raw) = block {
            visit(raw);
        } else {
            block.for_each_nested(&mut |nested| visit_html(nested, visit));
        }
    }
}

struct Frame<'a> {
    span: Range<usize>,
    path: Cow<'a, str>,
    title: Cow<'a, str>,
}

fn frames(raw: &str) -> Option<Vec<Frame<'_>>> {
    let mut frames = Vec::new();
    let (mut tag_start, mut at, mut after) = (0, 0, 0);
    let mut open = None;
    let mut valid = true;
    html_tokens(raw, |token, text| {
        let start = at;
        at += text.len();
        if !valid {
            return;
        }
        match (token, text) {
            (HtmlToken::Punct, "<" | "</") => tag_start = start,
            (HtmlToken::Punct, ">") => {
                let gap = &raw[after..tag_start];
                let tag = &raw[tag_start..at];
                after = at;
                if !gap.trim_ascii().is_empty() {
                    valid = false;
                    return;
                }
                match (html_tag(tag), open.take()) {
                    (Some((TagKind::Open, name)), None)
                        if name.eq_ignore_ascii_case("iframe")
                            && (frames.is_empty() || gap.contains('\n')) =>
                    {
                        open = frame_attrs(tag).map(|(path, title)| (tag_start, path, title));
                        valid = open.is_some();
                    }
                    (Some((TagKind::Close, _)), Some((start, path, title)))
                        if tag[2..tag.len() - 1]
                            .trim_ascii_end()
                            .eq_ignore_ascii_case("iframe") =>
                    {
                        frames.push(Frame {
                            span: start..at,
                            path,
                            title,
                        });
                    }
                    _ => valid = false,
                }
            }
            (HtmlToken::Punct, "/>") | (HtmlToken::Comment, _) => valid = false,
            _ => {}
        }
    });
    // The native parser reads the whole HTML block as literal source. Rewriting
    // just part of it could turn unrelated literal text into live Markdown.
    (valid && open.is_none() && !frames.is_empty() && raw[after..].trim_ascii().is_empty())
        .then_some(frames)
}

fn frame_attrs(tag: &str) -> Option<(Cow<'_, str>, Cow<'_, str>)> {
    let mut body = &tag["<iframe".len()..tag.len() - 1];
    let (mut src, mut title) = (None, None);
    while !body.is_empty() {
        if !body.as_bytes()[0].is_ascii_whitespace() {
            return None;
        }
        body = body.trim_ascii_start();
        if body.is_empty() {
            break;
        }
        let len = body
            .bytes()
            .take_while(|&b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':' | b'.'))
            .count();
        if len == 0 {
            return None;
        }
        let (name, rest) = body.split_at(len);
        body = rest;
        let mut value = "";
        if let Some(rest) = rest.trim_ascii_start().strip_prefix('=') {
            let rest = rest.trim_ascii_start();
            if let Some(quote @ ('\'' | '"')) = rest.chars().next() {
                let (quoted, tail) = rest[1..].split_once(quote)?;
                value = quoted;
                body = tail;
            } else {
                let end = rest
                    .bytes()
                    .position(|b| b.is_ascii_whitespace())
                    .unwrap_or(rest.len());
                (value, body) = rest.split_at(end);
                if value.is_empty() || value.contains(['"', '\'', '`', '=', '<', '>']) {
                    return None;
                }
            }
        }
        if name.eq_ignore_ascii_case("srcdoc") {
            return None; // srcdoc takes precedence over src in HTML.
        }
        if name.eq_ignore_ascii_case("src") {
            if src.replace(value).is_some() {
                return None;
            }
        } else if name.eq_ignore_ascii_case("title") && title.is_none() {
            title = Some(value);
        }
    }
    let path = decode_entities(src?, true)?;
    if !local_html(&path) {
        return None;
    }
    let title = title
        .and_then(|value| decode_entities(value, false))
        .unwrap_or_default();
    Some((path, title))
}

fn local_html(path: &str) -> bool {
    if path.starts_with('/') || path.contains([':', '?', '#', '\\']) {
        return false;
    }
    let relative = path.strip_prefix("./").unwrap_or(path);
    let file = relative.rsplit('/').next().unwrap_or_default();
    if !file.rsplit_once('.').is_some_and(|(stem, ext)| {
        !stem.is_empty() && (ext.eq_ignore_ascii_case("html") || ext.eq_ignore_ascii_case("htm"))
    }) {
        return false;
    }
    if path.contains('%') {
        // Apply the same URI decoding and confinement rules as on activation.
        files::target(Path::new(""), path).is_some()
    } else {
        files::safe_relative_path(relative, Access::Link)
    }
}

fn decode_entities(value: &str, path: bool) -> Option<Cow<'_, str>> {
    if !value.contains('&') {
        return Some(Cow::Borrowed(value));
    }
    let mut out = String::with_capacity(value.len());
    let mut rest = value;
    while let Some((head, tail)) = rest.split_once('&') {
        out.push_str(head);
        let len = tail
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'#')
            .count();
        if tail.as_bytes().get(len) == Some(&b';') {
            let entity = &rest[head.len()..head.len() + len + 2];
            let decoded = Run {
                kind: RunKind::Entity,
                src: 0..entity.len() as u32,
            }
            .visible(entity);
            if !decoded.is_empty() {
                out.push_str(&decoded);
                rest = &tail[len + 1..];
                continue;
            }
        }
        // Do not guess the URL when an HTML reference uses syntax or a name
        // outside the Markdown parser's entity table. A title may show it verbatim.
        if path && len != 0 {
            return None;
        }
        out.push('&');
        rest = tail;
    }
    out.push_str(rest);
    Some(Cow::Owned(out))
}

fn rewrite(raw: &str, source: &str, frames: Vec<Frame<'_>>, out: &mut String) -> Option<()> {
    // The parsed HTML has its quote/list prefixes removed. Match its lines
    // back to source so each link keeps the prefix of the tag's opening line.
    let mut raw_at = 0;
    let mut source_at = 0;
    let mut remaining = source;
    let mut aligned = true;
    let mut lines = raw.split('\n').map(|line| {
        let line_start = raw_at;
        raw_at += line.len() + 1;
        let offset = source_at;
        let line_end = remaining.find(['\r', '\n']).unwrap_or(remaining.len());
        let physical = &remaining[..line_end];
        aligned &= physical.ends_with(line.trim_ascii_start());
        let rest = &remaining[line_end..];
        let rest = rest
            .strip_prefix("\r\n")
            .or_else(|| rest.strip_prefix(['\r', '\n']))
            .unwrap_or(rest);
        source_at += remaining.len() - rest.len();
        remaining = rest;
        (line_start, line_start + line.len(), offset, physical)
    });
    // Keep the untouched source between frames, including original line endings.
    let mut copied = 0;
    for frame in frames {
        let (_, open_end, offset, physical) =
            lines.find(|&(_, end, _, _)| frame.span.start < end)?;
        let opening = &raw[frame.span.start..open_end];
        let start = offset + physical.strip_suffix(opening)?.len();
        let end = if frame.span.end <= open_end {
            offset + physical.len()
        } else {
            let (_, _, offset, physical) = lines.find(|&(_, end, _, _)| frame.span.end <= end)?;
            offset + physical.len()
        };
        out.push_str(source.get(copied..start)?);
        write_link(out, &frame);
        copied = end;
    }
    out.push_str(&source[copied..]);
    aligned.then_some(())
}

fn write_link(out: &mut String, frame: &Frame<'_>) {
    let title = frame
        .title
        .trim_matches(|c: char| c.is_whitespace() || c.is_control());
    let title = if title.is_empty() {
        frame.path.rsplit('/').next().unwrap_or_default()
    } else {
        title
    };
    out.push('[');
    for (i, word) in title
        .split(|c: char| c.is_whitespace() || c.is_control())
        .filter(|s| !s.is_empty())
        .enumerate()
    {
        if i != 0 {
            out.push(' ');
        }
        for c in word.chars() {
            if c.is_ascii_punctuation() {
                write!(out, "&#{};", u32::from(c)).unwrap();
            } else {
                out.push(c);
            }
        }
    }
    out.push_str("](<");
    for (i, part) in frame.path.split('&').enumerate() {
        if i != 0 {
            out.push_str("&amp;");
        }
        out.push_str(part);
    }
    out.push_str(INTERACTIVE_SUFFIX);
    out.push_str(">)");
}

#[cfg(test)]
mod tests {
    use super::*;
    use stencil_markdown::Inline;

    fn links_after(source: &str) -> Vec<(String, String)> {
        let source = markdown(source);
        let document = stencil_markdown::parse(&source, &Default::default());
        let mut links = Vec::new();
        crate::sessions::visit_blocks(&document.blocks, &mut |inline, _| {
            if let Inline::Link { href, content, .. } = inline {
                links.push((
                    href.to_string(),
                    stencil_markdown::plain(content).into_owned(),
                ));
            }
        });
        links
    }

    #[test]
    fn links_labeled_frames_in_paragraphs_quotes_and_lists() {
        let source = concat!(
            "Before.\n<iframe src=\".artifacts/demo/yard.html\" title=\"Crane Yard — First freight lift\"></iframe>\n\n",
            "After.\n\n> - <IFRAME\r\n>     SRC=./fixtures/second.htm\r\n>     allowfullscreen></IFRAME>\r\n",
            ">   <iframe src=fixtures/third.HTML></iframe>\r\n",
        );
        let rewritten = markdown(source);
        assert!(rewritten.contains("Before.\n\n[Crane Yard — First freight lift]"));
        assert!(rewritten.contains("\r\n>   [third"));
        assert_eq!(
            links_after(source),
            [
                (
                    ".artifacts/demo/yard.html#omp-interactive".into(),
                    "Crane Yard — First freight lift".into()
                ),
                (
                    "./fixtures/second.htm#omp-interactive".into(),
                    "second.htm".into()
                ),
                (
                    "fixtures/third.HTML#omp-interactive".into(),
                    "third.HTML".into()
                ),
            ]
        );
    }

    #[test]
    fn labels_and_paths_cannot_inject_markdown() {
        let source = "<iframe src='fixtures/a [draft] &amp; (2).html' title='[x](https://example.test) &amp; `code`'></iframe>";
        assert_eq!(
            links_after(source),
            [(
                "fixtures/a [draft] & (2).html#omp-interactive".into(),
                "[x](https://example.test) & `code`".into(),
            )]
        );
    }

    #[test]
    fn leaves_code_comments_prose_and_other_raw_html_untouched() {
        let tag = "<iframe src='fixtures/example.html'></iframe>";
        for source in [
            format!("```html\n{tag}\n```"),
            format!("    {tag}"),
            format!("`{tag}`"),
            format!("Inline {tag}"),
            format!("<!--\n\n{tag}\n\n-->"),
            format!("<pre>\n\n{tag}\n\n</pre>"),
            format!("<div>\n{tag}\n</div>"),
            format!("{tag}\n[not a link here](https://example.test)"),
            "<iframe src='fixtures/example.html'>".into(),
            "<iframe src='fixtures/example.html' srcdoc='other'></iframe>".into(),
        ] {
            assert!(matches!(markdown(&source), Cow::Borrowed(_)), "{source}");
        }
    }

    #[test]
    fn rejects_nonlocal_and_ambiguous_sources() {
        for path in [
            "https://example.test/demo.html",
            "//example.test/demo.html",
            "/fixture/demo.html",
            "file:///fixture/demo.html",
            "C:/fixture/demo.html",
            "../fixture/demo.html",
            "%2e%2e/demo.html",
            "fixtures%2fdemo.html",
            "fixtures/demo.html?x=.html",
            "fixtures/demo.html#two.html",
            "fixtures/demo.html&#35;two.html",
            "fixtures/demo.svg",
            "fixtures/demo.html&#35two.html",
            "https&colon;example.test.html",
        ] {
            let source = format!("<iframe src='{path}'></iframe>");
            assert!(matches!(markdown(&source), Cow::Borrowed(_)), "{path}");
        }
        assert_eq!(
            links_after("<iframe src='fixtures/first%20lift.html'></iframe>")[0].0,
            "fixtures/first%20lift.html#omp-interactive"
        );
    }
}
