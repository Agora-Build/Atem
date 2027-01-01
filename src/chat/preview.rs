//! Session v1 feature `session.last_message`: a session's newest message
//! with text as one viewer's chat history shows it, as a one-line preview
//! for a chat list. Pure: the runtime hands it the retained history with
//! which of a prompt's lines are Atem's own (`History`), then each viewer
//! (`Viewer`: how the prompt tags are masked for it,
//! `runtime/prompt_tags.rs`); the credential redactor applies here.
//!
//! The newest message with text is chosen (agreed with Astation, #120
//! 7689564172): a message of tool use only, and an approval card, pending
//! or final, never count, so a working agent's tool steps move nothing a
//! chat list shows (its `activity` says it is working); a message that
//! gains a text part later counts from then on. A message's preview is its
//! text, with Markdown's markers removed (link and code text kept) unless it is
//! a command, whose output never counts; a user
//! message's own lines of Atem's (the framing lines, which hold the
//! session's tags) are left out first, so a remote prompt previews its
//! sender's text, as are the notes that Claude Code adds in tags of its own
//! ([`NOTES`]); one of files alone previews their names. One whose text leaves
//! nothing (empty, only such notes, or Atem's truncation marker alone) is
//! passed over for an older one, as is one
//! whose id isn't an opaque id (session-v1 §1: chat history can't name
//! it). Every preview's white space collapses to single spaces, trimmed,
//! bidirectional controls go, and it is cut to at most 160 Unicode scalar
//! values, back to the last whole character (an extended grapheme
//! cluster), with no ellipsis.
//!
//! Bounded on the runtime's pass: a message without text is passed over
//! unread; the whole text is only searched for Atem's lines and redacted,
//! once per message whatever the number of viewers (neither depends on the
//! viewer: `History` keeps the result for the next viewer), and masked,
//! once per viewer (each one linear scan); Markdown is read from its first
//! [`MAX_SCAN_CHARS`] scalar values only, in time linear in them (bracket
//! and code-span matches found in one pass each, link labels nested at
//! most [`MAX_LINK_DEPTH`] deep, emphasis paired with one stack per
//! delimiter).
use super::adapter::Part;
use super::session::{ChatMessage, Role, TRUNCATED_ID, redact};
use atem_client::canonical::MAX_SAFE_INTEGER;
use atem_client::session::wire::{self, LastMessage, MAX_PREVIEW_CHARS, MessageRole};
use std::cell::OnceCell;
use std::collections::{HashMap, VecDeque};
use unicode_segmentation::UnicodeSegmentation;

/// How much of a text (Unicode scalar values) Markdown is read from: far
/// more than a 160-scalar preview needs once markers go.
pub const MAX_SCAN_CHARS: usize = 4096;
/// How deep link labels nest before a bracket stays text.
pub const MAX_LINK_DEPTH: usize = 8;
/// What stands for a masked tag while Markdown is read (its `*`s would
/// read as emphasis): a private-use scalar, restored after.
const MASKED: char = '\u{E000}';

/// The tags around what Claude Code adds to a user's message, or writes as one:
/// the news of a background task, for example. The apps show a short line or
/// nothing for them (the Mac's `PromptNote`, the phones' `_notes`), so a tag added
/// there belongs here too.
const NOTES: [&str; 10] = [
    "task-notification",
    "system-reminder",
    "agent-message",
    "local-command-caveat",
    "local-command-stdout",
    "local-command-stderr",
    "command-name",
    "command-message",
    "command-args",
    "command-contents",
];

/// What a viewer is shown of a session's chat.
pub struct Viewer<'a> {
    /// Its prompt tags' masking (the identity for a viewer with `control`).
    pub mask: &'a dyn Fn(&str) -> String,
}

/// A session's retained history (oldest first), to preview for each
/// viewer in turn: what doesn't depend on the viewer (a user message's own
/// lines of Atem's left out, the credential redactor over the whole text)
/// is done once per message, by the first viewer that reaches it, and kept
/// for the others.
pub struct History<'a> {
    messages: Vec<&'a ChatMessage>,
    /// Whether a line of a user message is Atem's own: it holds one of the
    /// session's tags.
    atem_line: &'a dyn Fn(&str) -> bool,
    /// Each message's text (its text parts joined, a user message's own
    /// lines of Atem's left out), the credential redactor gone over it
    /// whole, once a viewer reached it.
    redacted: Vec<OnceCell<String>>,
}

impl<'a> History<'a> {
    pub fn new(
        messages: impl IntoIterator<Item = &'a ChatMessage>,
        atem_line: &'a dyn Fn(&str) -> bool,
    ) -> Self {
        let messages: Vec<&ChatMessage> = messages.into_iter().collect();
        let redacted = messages.iter().map(|_| OnceCell::new()).collect();
        Self {
            messages,
            atem_line,
            redacted,
        }
    }

    /// The newest message with text, as `viewer`'s `last_message`.
    pub fn last_message(&self, viewer: &Viewer) -> Option<LastMessage> {
        (0..self.messages.len())
            .rev()
            .find_map(|i| self.of(i, viewer))
    }

    /// How many messages were redacted so far (each at most once).
    #[cfg(test)]
    fn redacted(&self) -> usize {
        self.redacted.iter().filter(|r| r.get().is_some()).count()
    }

    fn of(&self, i: usize, viewer: &Viewer) -> Option<LastMessage> {
        let m = self.messages[i];
        if !wire::is_opaque_id(&m.message_id) || !(has_text(m) || !m.files.is_empty()) {
            return None;
        }
        let redacted = self.redacted[i].get_or_init(|| redact_message(m, self.atem_line));
        let preview = match m.command {
            // As it was sent: it is no Markdown.
            true => cut(&one_line(&(viewer.mask)(redacted))),
            false => finish(redacted, viewer).or_else(|| file_names(m, viewer)),
        }?;
        let role = match m.role {
            Role::User => MessageRole::User,
            Role::Assistant => MessageRole::Assistant,
        };
        let at = u64::try_from(m.created_at_ms)
            .unwrap_or(0)
            .min(MAX_SAFE_INTEGER);
        LastMessage::new(m.message_id.clone(), role, at, preview).ok()
    }
}

/// The names of `m`'s files, what it previews as without a text of its own.
fn file_names(m: &ChatMessage, viewer: &Viewer) -> Option<String> {
    let names: Vec<&str> = m.files.iter().map(|f| f.name.as_str()).collect();
    cut(&one_line(&redact(&(viewer.mask)(&names.join(", ")))))
}

/// Whether `m` may give a preview: it has a text part other than Atem's
/// truncation marker and is no approval card. Tool use only, a card
/// (pending or final, for any viewer) and the marker alone never count.
fn has_text(m: &ChatMessage) -> bool {
    let mut text = false;
    for part in &m.parts {
        match part {
            Part::Text { id, .. } if id != TRUNCATED_ID => text = true,
            Part::Approval(_) => return false,
            Part::Text { .. } | Part::Tool { .. } | Part::Output { .. } => {}
        }
    }
    text
}

/// The note that starts where `text` does, if one does: its tag's name.
fn note(text: &str) -> Option<&'static str> {
    let (tag, _) = text.lines().next()?.strip_prefix('<')?.split_once('>')?;
    let name = tag.split(char::is_whitespace).next()?;
    NOTES.into_iter().find(|note| *note == name)
}

/// `text` without its notes ([`NOTES`]): each from the start of a line to its
/// closing tag, or to the end when it was cut short.
fn without_notes(text: &str) -> String {
    let (mut out, mut rest) = (String::new(), text);
    while !rest.is_empty() {
        if let Some(name) = note(rest) {
            let end = format!("</{name}>");
            rest = rest.split_once(&end).map_or("", |(_, after)| after);
        }
        let line = rest.find('\n').map_or(rest.len(), |at| at + 1);
        out.push_str(&rest[..line]);
        rest = &rest[line..];
    }
    out
}

/// `m`'s text parts joined (a user message's own lines of Atem's and its notes
/// left out), redacted over its whole length, whoever views it.
fn redact_message(m: &ChatMessage, atem_line: &dyn Fn(&str) -> bool) -> String {
    let texts: Vec<&str> = m
        .parts
        .iter()
        .filter_map(|part| match part {
            Part::Text { id, markdown } if id != TRUNCATED_ID => Some(markdown.as_str()),
            _ => None,
        })
        .collect();
    let mut text = texts.join("\n");
    if m.role == Role::User {
        text = text
            .lines()
            .filter(|l| !atem_line(l))
            .collect::<Vec<_>>()
            .join("\n");
        if !m.command {
            text = without_notes(&text);
        }
    }
    redact(&text)
}

/// `redacted` (a text the credential redactor went over whole) as a
/// preview: tags masked over the whole text; then from its first
/// [`MAX_SCAN_CHARS`] scalar values Markdown's markers removed, one line,
/// tags masked and credentials redacted again (a removed marker can join a
/// tag or a secret; removing markers never drops a tag's own characters),
/// cut; `None` when nothing is left.
fn finish(redacted: &str, viewer: &Viewer) -> Option<String> {
    let text = (viewer.mask)(redacted).replace(
        crate::runtime::prompt_tags::PLACEHOLDER,
        &MASKED.to_string(),
    );
    let text = plain_text(prefix(&text, MAX_SCAN_CHARS));
    let text = one_line(&text).replace(MASKED, crate::runtime::prompt_tags::PLACEHOLDER);
    cut(&one_line(&redact(&(viewer.mask)(&text))))
}

/// `text`'s first `n` Unicode scalar values.
fn prefix(text: &str, n: usize) -> &str {
    &text[..text.char_indices().nth(n).map_or(text.len(), |(i, _)| i)]
}

/// A bidirectional control (U+061C, U+200E, U+200F, U+202A–U+202E,
/// U+2066–U+2069): never in a preview, which could otherwise reorder what a
/// chat list shows around it.
fn is_bidi_control(c: char) -> bool {
    matches!(c, '\u{61C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

/// `text` on one line: every run of white space or control characters one
/// space, none at either end; bidirectional controls left out.
pub fn one_line(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut gap = false;
    for c in text.chars() {
        if is_bidi_control(c) {
            continue;
        }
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

/// `line`'s whole characters (extended grapheme clusters) that fit in
/// [`MAX_PREVIEW_CHARS`] Unicode scalar values, no space at the end; when
/// its first character alone is longer than that (combining marks piled on
/// one letter), its first [`MAX_PREVIEW_CHARS`] scalar values instead, so
/// the message still shows (passing it over would show an older one's id,
/// a wrong unread signal). `None` when nothing is left.
fn cut(line: &str) -> Option<String> {
    let mut scalars = 0;
    let mut end = 0;
    for (at, grapheme) in line.grapheme_indices(true) {
        scalars += grapheme.chars().count();
        if scalars > MAX_PREVIEW_CHARS {
            break;
        }
        end = at + grapheme.len();
    }
    if end == 0 {
        end = prefix(line, MAX_PREVIEW_CHARS).len();
    }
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
/// as it is rendered. Linear in `markdown`'s length (see the module's doc).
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
            let line = Line::new(body.chars().collect());
            out.push_str(&line.inline(0, line.chars.len(), 0));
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

/// A run of emphasis delimiters in a line's output: where it starts (a
/// byte offset; the delimiters are ASCII), its character and length, and
/// whether it may open, may close, and was paired.
struct Run {
    at: usize,
    ch: char,
    len: usize,
    open: bool,
    close: bool,
    paired: bool,
}

/// One line's characters and what one pass over them each finds (each only
/// when the line holds the characters it is about): each `[`'s matching
/// `]` and each `(`'s matching `)` (nested pairs and escapes skipped), each
/// code span's closing backtick run, and the first `]` at or after each
/// position.
struct Line {
    chars: Vec<char>,
    close: Vec<Option<usize>>,
    code_end: Vec<Option<usize>>,
    next_bracket: Vec<usize>,
}

impl Line {
    fn new(chars: Vec<char>) -> Self {
        let n = chars.len();
        let has = |c: char| chars.contains(&c);
        let mut close = Vec::new();
        if has('[') || has('(') {
            close = vec![None; n];
            let (mut brackets, mut parens) = (Vec::new(), Vec::new());
            let mut i = 0;
            while i < n {
                match chars[i] {
                    '\\' => i += 1,
                    '[' => brackets.push(i),
                    '(' => parens.push(i),
                    ']' => {
                        if let Some(open) = brackets.pop() {
                            close[open] = Some(i);
                        }
                    }
                    ')' => {
                        if let Some(open) = parens.pop() {
                            close[open] = Some(i);
                        }
                    }
                    _ => {}
                }
                i += 1;
            }
        }
        let mut next_bracket = Vec::new();
        if has(']') {
            next_bracket = vec![n; n + 1];
            for i in (0..n).rev() {
                next_bracket[i] = if chars[i] == ']' {
                    i
                } else {
                    next_bracket[i + 1]
                };
            }
        }
        let code_end = if has('`') {
            code_spans(&chars)
        } else {
            Vec::new()
        };
        Self {
            chars,
            close,
            code_end,
            next_bracket,
        }
    }

    fn close_of(&self, i: usize) -> Option<usize> {
        self.close.get(i).copied().flatten()
    }

    /// `chars[from..to]` with its inline markers removed (see
    /// [`plain_text`]), inside `depth` link labels: from
    /// [`MAX_LINK_DEPTH`] on, a bracket stays text. The text goes straight
    /// into one string; the emphasis runs that pair are cut from it after.
    fn inline(&self, from: usize, to: usize, depth: usize) -> String {
        let chars = &self.chars;
        let at = |i: usize| (i < to).then(|| chars[i]);
        let mut out = String::new();
        let mut runs = Vec::new();
        let mut i = from;
        while i < to {
            let c = chars[i];
            match c {
                '\\' => match at(i + 1) {
                    Some(n) if n.is_ascii_punctuation() => {
                        out.push(n);
                        i += 2;
                    }
                    // A hard line break's backslash.
                    None => i += 1,
                    Some(_) => {
                        out.push('\\');
                        i += 1;
                    }
                },
                '`' => {
                    let n = run(chars, i, to, '`');
                    match self.code_end.get(i).copied().flatten() {
                        Some(end) if run(chars, end, to, '`') == n && end + n <= to => {
                            out.extend(&chars[i + n..end]);
                            i = end + n;
                        }
                        _ => {
                            out.extend(&chars[i..i + n]);
                            i += n;
                        }
                    }
                }
                '!' if at(i + 1) == Some('[') && depth < MAX_LINK_DEPTH => {
                    match self.link(i + 1, to) {
                        Some((label, next)) => {
                            out.push_str(&self.inline(label.0, label.1, depth + 1));
                            i = next;
                        }
                        None => {
                            out.push('!');
                            i += 1;
                        }
                    }
                }
                '[' if depth < MAX_LINK_DEPTH => match self.link(i, to) {
                    Some((label, next)) => {
                        out.push_str(&self.inline(label.0, label.1, depth + 1));
                        i = next;
                    }
                    None => {
                        out.push('[');
                        i += 1;
                    }
                },
                '<' => match autolink(&chars[..to], i) {
                    Some((inner, next)) => {
                        out.extend(inner);
                        i = next;
                    }
                    None => {
                        out.push('<');
                        i += 1;
                    }
                },
                '*' | '_' | '~' => {
                    let n = run(chars, i, to, c);
                    let before = (i > from).then(|| chars[i - 1]);
                    let (open, close) = flanking(c, n, before, at(i + n));
                    if open || close {
                        runs.push(Run {
                            at: out.len(),
                            ch: c,
                            len: n,
                            open,
                            close,
                            paired: false,
                        });
                    }
                    out.extend(std::iter::repeat_n(c, n));
                    i += n;
                }
                _ => {
                    out.push(c);
                    i += 1;
                }
            }
        }
        pair(&mut runs);
        if !runs.iter().any(|r| r.paired) {
            return out;
        }
        let mut kept = String::with_capacity(out.len());
        let mut from = 0;
        for r in runs.iter().filter(|r| r.paired) {
            kept.push_str(&out[from..r.at]);
            from = r.at + r.len;
        }
        kept.push_str(&out[from..]);
        kept
    }

    /// A link at `at` (its `[`), within `..to`: `[text](destination)` or
    /// `[text][label]`; its text's range and where the link ends. A bracket
    /// alone isn't a link and stays.
    fn link(&self, at: usize, to: usize) -> Option<((usize, usize), usize)> {
        let close = self.close_of(at).filter(|&c| c < to)?;
        let label = (at + 1, close);
        match (close + 1 < to).then(|| self.chars[close + 1]) {
            Some('(') => self
                .close_of(close + 1)
                .filter(|&end| end < to)
                .map(|end| (label, end + 1)),
            Some('[') => {
                let end = self.next_bracket.get(close + 2).copied().unwrap_or(to);
                (end < to).then_some((label, end + 1))
            }
            _ => None,
        }
    }
}

/// The length of the run of `c` at `at`, before `to`.
fn run(chars: &[char], at: usize, to: usize, c: char) -> usize {
    chars[at..to].iter().take_while(|&&x| x == c).count()
}

/// For each backtick run that opens a code span, where the run that closes
/// it starts: left to right, a run closes at the next run of exactly its
/// length (a backslash before a backtick escapes it outside a span). One
/// pass, the next run of each length kept in a queue.
fn code_spans(chars: &[char]) -> Vec<Option<usize>> {
    let n = chars.len();
    let mut by_len: HashMap<usize, VecDeque<usize>> = HashMap::new();
    let mut i = 0;
    while i < n {
        if chars[i] == '`' {
            let k = run(chars, i, n, '`');
            by_len.entry(k).or_default().push_back(i);
            i += k;
        } else {
            i += 1;
        }
    }
    let mut ends = vec![None; n];
    let mut i = 0;
    while i < n {
        match chars[i] {
            '\\' => i += 2,
            '`' => {
                let k = run(chars, i, n, '`');
                let queue = by_len.entry(k).or_default();
                while queue.front().is_some_and(|&s| s < i + k) {
                    queue.pop_front();
                }
                match queue.pop_front() {
                    Some(end) => {
                        ends[i] = Some(end);
                        i = end + k;
                    }
                    None => i += k,
                }
            }
            _ => i += 1,
        }
    }
    ends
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
/// before it; the open runs of other characters between them can no longer
/// pair. One stack per character, each run pushed and popped at most once.
fn pair(runs: &mut [Run]) {
    let mut stacks: [Vec<usize>; 3] = Default::default();
    let slot = |c: char| match c {
        '*' => 0,
        '_' => 1,
        _ => 2,
    };
    for i in 0..runs.len() {
        let s = slot(runs[i].ch);
        if runs[i].close
            && let Some(j) = stacks[s].pop()
        {
            for (t, stack) in stacks.iter_mut().enumerate() {
                while t != s && stack.last().is_some_and(|&k| k > j) {
                    stack.pop();
                }
            }
            runs[j].paired = true;
            runs[i].paired = true;
            continue;
        }
        if runs[i].open {
            stacks[s].push(i);
        }
    }
}

#[cfg(test)]
#[path = "preview_tests.rs"]
mod tests;
