//! Only workspace-local, capability-read ignore and text rules participate.
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use cap_fs_ext::DirExt as _;
use cap_std::fs::Dir;
use git2::{ObjectType, Oid, Repository};
use ignore::gitignore::{Gitignore, GitignoreBuilder};

use super::{Result, TOO_LARGE, UNAVAILABLE, optional_meta, tree};

const MAX_RULE_FILE: u64 = 32 * 1024;
const MAX_CONFIG: u64 = 256 * 1024;
const MAX_RULE_BYTES: usize = 256 * 1024;
const MAX_RULES: usize = 1024;
const MAX_ATTRIBUTE_DIRS: usize = 50_000;
const MAX_LINE: usize = 2048;
const IGNORE_UNSUPPORTED: &str = "These Git ignore rules cannot be applied safely.";
const ATTR_UNSUPPORTED: &str =
    "These Git attributes or text conversion settings are not supported for working files.";

pub(super) type IndexedAttributes = BTreeMap<String, Oid>;

#[derive(Default)]
struct Attributes {
    text: Option<Gitignore>,
    eol: Option<Gitignore>,
}

#[derive(PartialEq, Eq)]
pub(super) enum TextRule {
    On,
    Off,
    Auto,
    Default,
}

impl TextRule {
    pub(super) fn normalize(&self, bytes: &[u8]) -> Result<bool> {
        match self {
            Self::On => Ok(true),
            Self::Off | Self::Default => Ok(false),
            Self::Auto if !bytes.windows(2).any(|pair| pair == b"\r\n") => Ok(false),
            // Git's automatic mode also depends on binary detection and whether
            // this path already contains CRLF in the index. Do not guess.
            Self::Auto => Err(ATTR_UNSUPPORTED),
        }
    }
}

struct Budget {
    bytes: usize,
    rules: usize,
}

impl Budget {
    fn text<'a>(&mut self, bytes: &'a [u8], message: &'static str) -> Result<&'a str> {
        self.bytes = self.bytes.checked_sub(bytes.len()).ok_or(message)?;
        Ok(std::str::from_utf8(bytes)
            .map_err(|_| message)?
            .trim_start_matches('\u{feff}'))
    }

    fn line(&mut self, line: &str, message: &'static str) -> Result<()> {
        if line.len() > MAX_LINE {
            return Err(message);
        }
        self.rules = self.rules.checked_sub(1).ok_or(message)?;
        Ok(())
    }
}

fn control(dir: &Dir, name: &str, limit: u64, message: &'static str) -> Result<Option<Vec<u8>>> {
    let Some(meta) = optional_meta(dir, name).map_err(|_| message)? else {
        return Ok(None);
    };
    // Git does not follow links in working-tree ignore or attribute files.
    if meta.is_symlink() && matches!(name, ".gitignore" | ".gitattributes") {
        return Ok(None);
    }
    tree::git_control(dir, name, limit).map(Some).ok_or(message)
}

fn matcher(prefix: &str, ignore_case: bool, message: &'static str) -> Result<GitignoreBuilder> {
    let mut matcher = GitignoreBuilder::new(prefix);
    matcher.case_insensitive(ignore_case).map_err(|_| message)?;
    Ok(matcher)
}

fn bracket_len(bytes: &[u8]) -> Option<usize> {
    let mut offset = 1;
    if matches!(bytes.get(offset), Some(b'!' | b'^')) {
        offset += 1;
    }
    if bytes.get(offset) == Some(&b']') {
        offset += 1;
    }
    loop {
        match *bytes.get(offset)? {
            b']' => return Some(offset + 1),
            b'\\' => return None,
            b'[' if bytes.get(offset + 1) == Some(&b':') => {
                // A POSIX class has an internal closing bracket.
                let end = bytes[offset + 2..].windows(2).position(|pair| pair == b":]")?;
                offset += end + 4;
            }
            _ => offset += 1,
        }
    }
}

fn git_pattern<'a>(pattern: &'a str, message: &'static str) -> Result<Cow<'a, str>> {
    if !pattern.contains(['{', '}']) {
        return Ok(Cow::Borrowed(pattern));
    }

    // Git wildmatch has no brace alternation. Escape braces for globset
    // except inside bracket classes and when already escaped.
    let bytes = pattern.as_bytes();
    let mut offset = 0;
    let mut copied = 0;
    let mut translated = None;
    while let Some(&byte) = bytes.get(offset) {
        match byte {
            b'\\' => offset += 2,
            b'[' => offset += bracket_len(&bytes[offset..]).ok_or(message)?,
            b'{' | b'}' => {
                let output =
                    translated.get_or_insert_with(|| String::with_capacity(pattern.len() + 2));
                output.push_str(&pattern[copied..offset]);
                output.push('\\');
                copied = offset;
                offset += 1;
            }
            _ => offset += 1,
        }
    }
    if let Some(mut translated) = translated {
        translated.push_str(&pattern[copied..]);
        Ok(Cow::Owned(translated))
    } else {
        Ok(Cow::Borrowed(pattern))
    }
}

#[derive(Default)]
struct Config {
    auto_crlf: bool,
    ignore_case: bool,
    global_ignores: bool,
    global_attributes: bool,
    includes: bool,
    worktree_config: bool,
}

impl Config {
    fn read(&mut self, git: &Dir, name: &str) -> Result<()> {
        let Some(bytes) = control(git, name, MAX_CONFIG, UNAVAILABLE)? else {
            return Ok(());
        };
        let text = std::str::from_utf8(&bytes).map_err(|_| UNAVAILABLE)?;
        let mut section = "";
        for line in text.trim_start_matches('\u{feff}').lines() {
            let line = line.split(['#', ';']).next().unwrap_or_default().trim();
            if let Some((header, _)) = line.strip_prefix('[').and_then(|line| line.split_once(']'))
            {
                section = header.trim();
                let name = section.split(['.', ' ', '\t']).next().unwrap_or_default();
                self.includes |=
                    name.eq_ignore_ascii_case("include") || name.eq_ignore_ascii_case("includeif");
                continue;
            }

            let (key, value) = line.split_once('=').unwrap_or((line, "true"));
            let key = key.trim();
            if section.eq_ignore_ascii_case("core") {
                if key.eq_ignore_ascii_case("autocrlf") {
                    let value = value.trim().trim_matches('"');
                    self.auto_crlf = !["false", "no", "off", "0", ""]
                        .iter()
                        .any(|off| value.eq_ignore_ascii_case(off));
                } else if key.eq_ignore_ascii_case("ignorecase") {
                    self.ignore_case = git2::Config::parse_bool(value.trim().trim_matches('"'))
                        .map_err(|_| UNAVAILABLE)?;
                } else if key.eq_ignore_ascii_case("excludesfile") {
                    self.global_ignores = true;
                } else if key.eq_ignore_ascii_case("attributesfile") {
                    self.global_attributes = true;
                }
            } else if name == "config"
                && section.eq_ignore_ascii_case("extensions")
                && key.eq_ignore_ascii_case("worktreeConfig")
            {
                self.worktree_config = git2::Config::parse_bool(value.trim().trim_matches('"'))
                    .map_err(|_| UNAVAILABLE)?;
            }
        }
        Ok(())
    }
}

pub(super) struct Rules<'a> {
    repo: &'a Repository,
    indexed: &'a IndexedAttributes,
    attributes: BTreeMap<String, Attributes>,
    info: Attributes,
    budget: Budget,
    auto_crlf: bool,
    ignore_case: bool,
}

impl<'a> Rules<'a> {
    pub(super) fn new(
        root: &Dir,
        repo: &'a Repository,
        indexed: &'a IndexedAttributes,
        untracked: bool,
    ) -> Result<(Self, Vec<Gitignore>)> {
        let git = root.open_dir_nofollow(".git").map_err(|_| UNAVAILABLE)?;
        let mut config = Config::default();
        config.read(&git, "config")?;
        if config.worktree_config {
            config.read(&git, "config.worktree")?;
        }
        if config.global_attributes || config.includes {
            return Err(ATTR_UNSUPPORTED);
        }
        if untracked && config.global_ignores {
            return Err(IGNORE_UNSUPPORTED);
        }
        let mut rules = Self {
            repo,
            indexed,
            attributes: BTreeMap::new(),
            info: Attributes::default(),
            budget: Budget {
                bytes: MAX_RULE_BYTES,
                rules: MAX_RULES,
            },
            auto_crlf: config.auto_crlf,
            ignore_case: config.ignore_case,
        };
        let mut ignore = Vec::new();
        if optional_meta(&git, "info")?.is_some() {
            let info = git.open_dir_nofollow("info").map_err(|_| UNAVAILABLE)?;
            if let Some(bytes) = control(&info, "attributes", MAX_RULE_FILE, ATTR_UNSUPPORTED)? {
                rules.info = rules.parse_attributes("", &bytes)?;
            }
            if untracked {
                ignore.extend(rules.ignores(&info, "", "exclude")?);
            }
        }
        rules.load_attributes(root, "")?;
        Ok((rules, ignore))
    }

    pub(super) fn ignores(
        &mut self,
        dir: &Dir,
        prefix: &str,
        name: &str,
    ) -> Result<Option<Gitignore>> {
        let Some(bytes) = control(dir, name, MAX_RULE_FILE, IGNORE_UNSUPPORTED)? else {
            return Ok(None);
        };
        let mut builder = matcher(prefix, self.ignore_case, IGNORE_UNSUPPORTED)?;
        for line in self.budget.text(&bytes, IGNORE_UNSUPPORTED)?.lines() {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            self.budget.line(line, IGNORE_UNSUPPORTED)?;
            builder
                .add_line(None, &git_pattern(line, IGNORE_UNSUPPORTED)?)
                .map_err(|_| IGNORE_UNSUPPORTED)?;
        }
        Ok(Some(builder.build().map_err(|_| IGNORE_UNSUPPORTED)?))
    }

    pub(super) fn load_attributes(&mut self, dir: &Dir, prefix: &str) -> Result<()> {
        if self.attributes.contains_key(prefix) {
            return Ok(());
        }
        if self.attributes.len() >= MAX_ATTRIBUTE_DIRS {
            return Err(TOO_LARGE);
        }
        let attrs =
            if let Some(bytes) = control(dir, ".gitattributes", MAX_RULE_FILE, ATTR_UNSUPPORTED)? {
                self.parse_attributes(prefix, &bytes)?
            } else if let Some(id) = self.indexed.get(prefix).copied() {
                // A missing working attributes file falls back to the index.
                let (size, ty) = self
                    .repo
                    .odb()
                    .and_then(|odb| odb.read_header(id))
                    .map_err(|_| ATTR_UNSUPPORTED)?;
                if size as u64 > MAX_RULE_FILE || ty != ObjectType::Blob {
                    return Err(ATTR_UNSUPPORTED);
                }
                let blob = self.repo.find_blob(id).map_err(|_| ATTR_UNSUPPORTED)?;
                self.parse_attributes(prefix, blob.content())?
            } else {
                Attributes::default()
            };
        self.attributes.insert(prefix.to_owned(), attrs);
        Ok(())
    }

    fn parse_attributes(&mut self, prefix: &str, bytes: &[u8]) -> Result<Attributes> {
        let mut text = None;
        let mut eol = None;
        for line in self.budget.text(bytes, ATTR_UNSUPPORTED)?.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            self.budget.line(line, ATTR_UNSUPPORTED)?;
            let mut parts = line.split_ascii_whitespace();
            let pattern = parts.next().ok_or(ATTR_UNSUPPORTED)?;
            if pattern.starts_with(['!', '"'])
                || pattern.contains('\\')
                || pattern.starts_with("[attr]")
            {
                return Err(ATTR_UNSUPPORTED);
            }
            let mut line_text = None;
            let mut line_eol = None;
            for attribute in parts {
                match attribute {
                    "text" => line_text = Some("on"),
                    "-text" | "binary" => line_text = Some("off"),
                    "text=auto" => line_text = Some("auto"),
                    "!text" => line_text = Some("default"),
                    "eol=lf" | "eol=crlf" => line_eol = Some("on"),
                    "-eol" | "!eol" => line_eol = Some("default"),
                    other => {
                        let key = other.split_once('=').map_or(other, |(key, _)| key);
                        if matches!(
                            key,
                            "text" | "eol" | "crlf" | "filter" | "working-tree-encoding" | "ident"
                        ) {
                            return Err(ATTR_UNSUPPORTED);
                        }
                    }
                }
            }
            if line_text.is_none() && line_eol.is_none() {
                continue;
            }
            let pattern = git_pattern(pattern, ATTR_UNSUPPORTED)?;
            for (builder, marker) in [(&mut text, line_text), (&mut eol, line_eol)] {
                if let Some(marker) = marker {
                    let builder = match builder {
                        Some(builder) => builder,
                        slot @ None => {
                            slot.insert(matcher(prefix, self.ignore_case, ATTR_UNSUPPORTED)?)
                        }
                    };
                    // The matcher's unused source slot carries the attribute value.
                    builder
                        .add_line(Some(PathBuf::from(marker)), &pattern)
                        .map_err(|_| ATTR_UNSUPPORTED)?;
                }
            }
        }
        let build = |builder: Option<GitignoreBuilder>| {
            builder
                .map(|builder| builder.build())
                .transpose()
                .map_err(|_| ATTR_UNSUPPORTED)
        };
        Ok(Attributes {
            text: build(text)?,
            eol: build(eol)?,
        })
    }

    pub(super) fn text_rule(&self, path: &str) -> TextRule {
        let lookup = |rules: Option<&Gitignore>| -> Option<TextRule> {
            let hit = rules?.matched(path, false);
            let marker = hit.inner()?.from()?.as_os_str();
            Some(match marker.to_str()? {
                "on" => TextRule::On,
                "off" => TextRule::Off,
                "auto" => TextRule::Auto,
                _ => TextRule::Default,
            })
        };
        let mut text = lookup(self.info.text.as_ref());
        let mut eol = lookup(self.info.eol.as_ref());
        let parents = std::iter::successors(Some(path), |p| {
            p.rsplit_once('/')
                .map(|(parent, _)| parent)
                .or((!p.is_empty()).then_some(""))
        });
        for parent in parents.skip(1) {
            if let Some(attrs) = self.attributes.get(parent) {
                text = text.or_else(|| lookup(attrs.text.as_ref()));
                eol = eol.or_else(|| lookup(attrs.eol.as_ref()));
            }
            if text.is_some() && eol.is_some() {
                break;
            }
        }
        match text.unwrap_or(TextRule::Default) {
            TextRule::Default if eol == Some(TextRule::On) => TextRule::On,
            TextRule::Default if self.auto_crlf => TextRule::Auto,
            rule => rule,
        }
    }
}

pub(super) fn ignored(rules: &[Gitignore], path: &str, dir: bool) -> bool {
    rules
        .iter()
        .rev()
        .find_map(|rule| {
            let hit = rule.matched(Path::new(path), dir);
            (!hit.is_none()).then(|| hit.is_ignore())
        })
        .unwrap_or(false)
}

pub(super) fn normalize_crlf(bytes: &mut Vec<u8>) {
    let Some(mut dest) = bytes.windows(2).position(|pair| pair == b"\r\n") else {
        return;
    };
    for src in dest..bytes.len() {
        if bytes[src] == b'\r' && bytes.get(src + 1) == Some(&b'\n') {
            continue;
        }
        bytes[dest] = bytes[src];
        dest += 1;
    }
    bytes.truncate(dest);
}
