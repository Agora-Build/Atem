//! Session v1 feature `session.last_message`: a session's newest message as
//! one viewer's chat history shows it, as a one-line preview for a chat
//! list. Pure: the runtime hands it the retained history, whether the
//! viewer is shown approval cards, and how the prompt tags are masked for
//! it (`runtime/prompt_tags.rs`); the credential redactor applies here.
//!
//! The newest message is chosen among those the viewer may see: an approval
//! card only for a viewer shown cards (as history pages leave them out for
//! the others), and only in its final state (a pending card isn't final).
//! A message's preview is its text, with Markdown's markers removed (link
//! and code text kept); a message without text but with tool use gives its
//! last tool's `<title>: <summary>` (a card, its tool's); one with neither
//! (empty, or Atem's truncation marker alone) is passed over for an older
//! one, as is one whose id isn't an opaque id (session-v1 §1: chat history
//! can't name it). Every preview's white space collapses to single spaces,
//! trimmed, and it is cut at 160 Unicode scalar values (on a scalar
//! boundary, with no ellipsis).
use super::adapter::{ApprovalCardState, Part};
use super::session::{ChatMessage, Role, TRUNCATED_ID, redact};
use atem_client::canonical::MAX_SAFE_INTEGER;
use atem_client::session::wire::{self, LastMessage, MAX_PREVIEW_CHARS, MessageRole};

/// The newest message of `history` (oldest first) a viewer may see, as its
/// `last_message`: `cards` whether it is shown approval cards, `mask` its
/// prompt tags' masking (the identity for a viewer with `control`).
pub fn last_message<'a>(
    history: impl DoubleEndedIterator<Item = &'a ChatMessage>,
    cards: bool,
    mask: &dyn Fn(&str) -> String,
) -> Option<LastMessage> {
    history.rev().find_map(|m| of(m, cards, mask))
}

fn of(m: &ChatMessage, cards: bool, mask: &dyn Fn(&str) -> String) -> Option<LastMessage> {
    if !wire::is_opaque_id(&m.message_id) {
        return None;
    }
    let preview = preview_of(m, cards, mask)?;
    let role = match m.role {
        Role::User => MessageRole::User,
        Role::Assistant => MessageRole::Assistant,
    };
    let at = u64::try_from(m.created_at_ms)
        .unwrap_or(0)
        .min(MAX_SAFE_INTEGER);
    LastMessage::new(m.message_id.clone(), role, at, preview).ok()
}

/// `m`'s preview for this viewer, if it shows it one.
fn preview_of(m: &ChatMessage, cards: bool, mask: &dyn Fn(&str) -> String) -> Option<String> {
    let mut texts = Vec::new();
    let mut tool = None;
    for part in &m.parts {
        match part {
            Part::Text { id, markdown } if id != TRUNCATED_ID => texts.push(markdown.as_str()),
            Part::Text { .. } => {}
            Part::Tool { name, summary, .. } => tool = Some((name.as_str(), summary.as_str())),
            Part::Approval(card) => {
                if !cards || card.state == ApprovalCardState::Pending {
                    return None;
                }
                tool = Some((card.tool.as_str(), card.summary.as_str()));
            }
        }
    }
    if !texts.is_empty()
        && let Some(preview) = finish(&texts.join("\n"), true, mask)
    {
        return Some(preview);
    }
    let (name, summary) = tool?;
    let line = if summary.trim().is_empty() {
        name.to_string()
    } else {
        format!("{name}: {summary}")
    };
    finish(&line, false, mask)
}

/// `raw` as a preview: credentials redacted, Markdown's markers removed
/// (`markdown`), one line, tags masked and credentials redacted again (a
/// removed marker can join a secret or a tag; removing markers never drops
/// a tag's own characters, and the placeholder's `*`s would read as
/// markers), cut; `None` when nothing is left.
fn finish(raw: &str, markdown: bool, mask: &dyn Fn(&str) -> String) -> Option<String> {
    let text = redact(raw);
    let text = if markdown { plain_text(&text) } else { text };
    let line = one_line(&redact(&mask(&one_line(&text))));
    cut(&line)
}

/// `text` on one line: every run of white space or control characters one
/// space, none at either end.
pub fn one_line(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut gap = false;
    for c in text.chars() {
        if c.is_whitespace() || c.is_control() {
            gap = !out.is_empty();
        } else {
            if gap {
                out.push(' ');
                gap = false;
            }
            out.push(c);
        }
    }
    out
}

/// `line`'s first [`MAX_PREVIEW_CHARS`] Unicode scalar values, no space at
/// the end; `None` when empty.
fn cut(line: &str) -> Option<String> {
    let end = line
        .char_indices()
        .nth(MAX_PREVIEW_CHARS)
        .map_or(line.len(), |(i, _)| i);
    let kept = line[..end].trim_end_matches(' ');
    (!kept.is_empty()).then(|| kept.to_string())
}

/// `markdown` as plain text, line by line: block markers dropped (a
/// heading's `#`s, a quote's `>`s, a bullet's marker and a task's box, a
/// code fence's lines, thematic breaks and setext underlines, a table's
/// rule row and a row's outer pipes, link reference definitions) and inline
/// ones removed (emphasis and strikethrough delimiters that pair, a code
/// span's backticks, a link's or image's brackets and destination, an
/// autolink's angle brackets, backslash escapes), the text they mark kept:
/// a link's text, an image's alt text, code. An ordered list's number stays,
/// as it is rendered.
pub fn plain_text(markdown: &str) -> String {
    let mut out = String::with_capacity(markdown.len());
    let mut fence: Option<(char, usize)> = None;
    for line in markdown.lines() {
        if let Some((c, n)) = fence {
            match fence_of(line) {
                Some((fc, fn_, true)) if fc == c && fn_ >= n => fence = None,
                _ => {
                    out.push_str(line);
                    out.push('\n');
                }
            }
            continue;
        }
        if let Some((c, n, _)) = fence_of(line) {
            fence = Some((c, n));
            continue;
        }
        if let Some(body) = block_body(line) {
            out.push_str(&inline(&body.chars().collect::<Vec<_>>()));
            out.push('\n');
        }
    }
    out
}

/// A code fence: at most 3 spaces, then 3 or more backticks or tildes (a
/// backtick fence's info has no backtick). Its character, its length and
/// whether nothing follows it (a closing fence has no info).
fn fence_of(line: &str) -> Option<(char, usize, bool)> {
    let rest = line.trim_start_matches(' ');
    if line.len() - rest.len() > 3 {
        return None;
    }
    let c = rest.chars().next().filter(|c| matches!(c, '`' | '~'))?;
    let n = rest.chars().take_while(|&x| x == c).count();
    let info = &rest[n..];
    if n < 3 || (c == '`' && info.contains('`')) {
        return None;
    }
    Some((c, n, info.trim().is_empty()))
}

/// A line's text without its block markers; `None` for a line that is all
/// marker (a thematic break, a setext underline, a table's rule row, a link
/// reference definition).
fn block_body(line: &str) -> Option<&str> {
    let mut rest = line.trim_start();
    if is_rule(rest) || is_table_rule(rest) || is_link_definition(rest) {
        return None;
    }
    while let Some(r) = rest.strip_prefix('>') {
        rest = r.trim_start();
    }
    if let Some(r) = bullet(rest) {
        rest = r;
        for task in ["[ ]", "[x]", "[X]"] {
            if let Some(r) = rest.strip_prefix(task)
                && (r.is_empty() || r.starts_with([' ', '\t']))
            {
                rest = r.trim_start();
                break;
            }
        }
    }
    let hashes = rest.chars().take_while(|&c| c == '#').count();
    if (1..=6).contains(&hashes) {
        let after = &rest[hashes..];
        if after.is_empty() || after.starts_with([' ', '\t']) {
            rest = after.trim();
            // A closing sequence: `#`s after a space.
            let open = rest.trim_end_matches('#');
            if open.len() < rest.len() && (open.is_empty() || open.ends_with([' ', '\t'])) {
                rest = open.trim_end();
            }
        }
    }
    if let Some(r) = rest.strip_prefix('|') {
        let r = r.trim_end();
        rest = r.strip_suffix('|').unwrap_or(r);
    }
    Some(rest)
}

/// A thematic break (3 or more `-`, `*` or `_`, spaces between) or a
/// setext heading's `=` underline.
fn is_rule(s: &str) -> bool {
    let Some(c) = s.chars().next() else {
        return false;
    };
    let marks = s.chars().filter(|&x| x == c).count();
    let only = s.chars().all(|x| x == c || x == ' ' || x == '\t');
    only && match c {
        '-' | '*' | '_' => marks >= 3,
        '=' => true,
        _ => false,
    }
}

/// A table's delimiter row: pipes, colons, dashes and spaces, with a pipe
/// and a dash.
fn is_table_rule(s: &str) -> bool {
    s.contains('|')
        && s.contains('-')
        && s.chars().all(|c| matches!(c, '|' | ':' | '-' | ' ' | '\t'))
}

/// A link reference definition, `[label]: destination` (a footnote's
/// `[^label]:` holds text, and stays).
fn is_link_definition(s: &str) -> bool {
    let Some(label) = s.strip_prefix('[') else {
        return false;
    };
    let Some(end) = label.find("]:") else {
        return false;
    };
    let name = &label[..end];
    !name.is_empty()
        && !name.starts_with('^')
        && !name.contains(['[', ']'])
        && !label[end + 2..].trim().is_empty()
}

/// What follows a bullet's marker (`-`, `*` or `+`, then white space or the
/// end of the line).
fn bullet(s: &str) -> Option<&str> {
    let rest = s.strip_prefix(['-', '*', '+'])?;
    (rest.is_empty() || rest.starts_with([' ', '\t'])).then(|| rest.trim_start())
}

/// One inline piece: text, or a run of emphasis delimiters.
enum Piece {
    Text(String),
    Run {
        ch: char,
        len: usize,
        open: bool,
        close: bool,
        paired: bool,
    },
}

/// A line's inline markers removed (see [`plain_text`]).
fn inline(chars: &[char]) -> String {
    let mut pieces = pieces(chars);
    pair(&mut pieces);
    let mut out = String::new();
    for piece in pieces {
        match piece {
            Piece::Text(text) => out.push_str(&text),
            Piece::Run { paired: true, .. } => {}
            Piece::Run { ch, len, .. } => out.extend(std::iter::repeat_n(ch, len)),
        }
    }
    out
}

fn pieces(chars: &[char]) -> Vec<Piece> {
    let mut pieces = Vec::new();
    let mut text = String::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        match c {
            '\\' => match chars.get(i + 1) {
                Some(&n) if n.is_ascii_punctuation() => {
                    text.push(n);
                    i += 2;
                }
                // A hard line break's backslash.
                None => i += 1,
                Some(_) => {
                    text.push('\\');
                    i += 1;
                }
            },
            '`' => {
                let n = run(chars, i, '`');
                match closing_run(chars, i + n, n) {
                    Some(end) => {
                        text.extend(&chars[i + n..end]);
                        i = end + n;
                    }
                    None => {
                        text.extend(&chars[i..i + n]);
                        i += n;
                    }
                }
            }
            '!' if chars.get(i + 1) == Some(&'[') => match link(chars, i + 1) {
                Some((label, next)) => {
                    text.push_str(&inline(label));
                    i = next;
                }
                None => {
                    text.push('!');
                    i += 1;
                }
            },
            '[' => match link(chars, i) {
                Some((label, next)) => {
                    text.push_str(&inline(label));
                    i = next;
                }
                None => {
                    text.push('[');
                    i += 1;
                }
            },
            '<' => match autolink(chars, i) {
                Some((inner, next)) => {
                    text.extend(inner);
                    i = next;
                }
                None => {
                    text.push('<');
                    i += 1;
                }
            },
            '*' | '_' | '~' => {
                let n = run(chars, i, c);
                let before = i.checked_sub(1).map(|b| chars[b]);
                let (open, close) = flanking(c, n, before, chars.get(i + n).copied());
                if open || close {
                    if !text.is_empty() {
                        pieces.push(Piece::Text(std::mem::take(&mut text)));
                    }
                    pieces.push(Piece::Run {
                        ch: c,
                        len: n,
                        open,
                        close,
                        paired: false,
                    });
                } else {
                    text.extend(&chars[i..i + n]);
                }
                i += n;
            }
            _ => {
                text.push(c);
                i += 1;
            }
        }
    }
    if !text.is_empty() {
        pieces.push(Piece::Text(text));
    }
    pieces
}

/// The length of the run of `c` at `at`.
fn run(chars: &[char], at: usize, c: char) -> usize {
    chars[at..].iter().take_while(|&&x| x == c).count()
}

/// Where the next backtick run of exactly `n` starts, from `from`.
fn closing_run(chars: &[char], from: usize, n: usize) -> Option<usize> {
    let mut i = from;
    while i < chars.len() {
        if chars[i] == '`' {
            let len = run(chars, i, '`');
            if len == n {
                return Some(i);
            }
            i += len;
        } else {
            i += 1;
        }
    }
    None
}

/// A link at `at` (its `[`): `[text](destination)` or `[text][label]`;
/// its text and where the link ends. A bracket alone isn't a link and
/// stays.
fn link(chars: &[char], at: usize) -> Option<(&[char], usize)> {
    let close = matching(chars, at, '[', ']')?;
    let label = &chars[at + 1..close];
    match chars.get(close + 1) {
        Some('(') => matching(chars, close + 1, '(', ')').map(|end| (label, end + 1)),
        Some('[') => chars[close + 2..]
            .iter()
            .position(|&c| c == ']')
            .map(|p| (label, close + 2 + p + 1)),
        _ => None,
    }
}

/// The `close` matching the `open` at `at`, nested pairs and escapes
/// skipped.
fn matching(chars: &[char], at: usize, open: char, close: char) -> Option<usize> {
    let mut depth = 0usize;
    let mut i = at;
    while i < chars.len() {
        match chars[i] {
            '\\' => i += 1,
            c if c == open => depth += 1,
            c if c == close => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// An autolink at `at` (its `<`): `<scheme:…>` or `<name@host>`, no space
/// inside; what it shows and where it ends.
fn autolink(chars: &[char], at: usize) -> Option<(&[char], usize)> {
    let len = chars[at + 1..]
        .iter()
        .position(|&c| c == '>' || c == '<' || c.is_whitespace())?;
    let end = at + 1 + len;
    if chars[end] != '>' || len == 0 {
        return None;
    }
    let inner = &chars[at + 1..end];
    let scheme = inner.iter().position(|&c| c == ':').is_some_and(|p| {
        (2..=32).contains(&p)
            && inner[0].is_ascii_alphabetic()
            && inner[..p]
                .iter()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-'))
    });
    let email = inner.contains(&'@') && !inner.contains(&':');
    (scheme || email).then_some((inner, end + 1))
}

/// Whether a run of `c` of length `n` between `before` and `after` may open
/// or close emphasis (CommonMark's flanking rules; `_` not inside a word;
/// strikethrough `~` only in runs of one or two).
fn flanking(c: char, n: usize, before: Option<char>, after: Option<char>) -> (bool, bool) {
    let space = |x: Option<char>| x.is_none_or(char::is_whitespace);
    let punct = |x: Option<char>| x.is_some_and(|x| !x.is_alphanumeric() && !x.is_whitespace());
    let left = !space(after) && (!punct(after) || space(before) || punct(before));
    let right = !space(before) && (!punct(before) || space(after) || punct(after));
    match c {
        '_' => (
            left && (!right || punct(before)),
            right && (!left || punct(after)),
        ),
        '~' if n > 2 => (false, false),
        _ => (left, right),
    }
}

/// Pairs each closing run with the nearest open run of its character
/// before it; the runs between them stay as they are.
fn pair(pieces: &mut [Piece]) {
    let mut openers: Vec<usize> = Vec::new();
    for i in 0..pieces.len() {
        let Piece::Run {
            ch, open, close, ..
        } = pieces[i]
        else {
            continue;
        };
        if close {
            let found = openers
                .iter()
                .rposition(|&j| matches!(pieces[j], Piece::Run { ch: c, .. } if c == ch));
            if let Some(at) = found {
                let j = openers[at];
                openers.truncate(at);
                for k in [j, i] {
                    if let Piece::Run { paired, .. } = &mut pieces[k] {
                        *paired = true;
                    }
                }
                continue;
            }
        }
        if open {
            openers.push(i);
        }
    }
}

#[cfg(test)]
#[path = "preview_tests.rs"]
mod tests;
