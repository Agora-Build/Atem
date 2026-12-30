//! The strict JSON a sealed value is read from and written as
//! (credentials.md "The two kinds": "strict JSON with exactly the members
//! shown").
//!
//! A sealed value holds a secret, so nothing here goes through a parser
//! that keeps scratch copies: every string is read into a buffer of its
//! final size, which is wiped when dropped, and written into one sized
//! before the first byte.
//!
//! Read: RFC 8259, the whole input one value, with no duplicate member name
//! in any object (compared after unescaping), no `\u` escape that leaves a
//! lone surrogate, and nesting of at most [`MAX_DEPTH`] (deeper than any
//! sealed value). Written: no white space, `"` and `\` escaped, U+0008,
//! U+000C, U+000A, U+000D and U+0009 as `\b`, `\f`, `\n`, `\r` and `\t`,
//! every other character below U+0020 as `\u00xx` in lowercase hex, and
//! everything else as it is.
use zeroize::Zeroizing;

/// The deepest nesting a sealed value has is 5 (the list, its entries, an
/// entry, its scopes, a scope).
pub(super) const MAX_DEPTH: usize = 8;

pub(super) enum Json {
    /// The members in their order, each name once.
    Object(Vec<(String, Json)>),
    Array(Vec<Json>),
    String(Zeroizing<String>),
    /// A number: whether it is the integer literal `1`.
    Number(bool),
    Bool(bool),
    Null,
}

impl Json {
    pub(super) fn as_str(&self) -> Option<&str> {
        match self {
            Json::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub(super) fn as_bool(&self) -> Option<bool> {
        match self {
            Json::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// An object's members by name: each of `required` there, and nothing
    /// beyond them and `optional`.
    pub(super) fn members<const R: usize, const O: usize>(
        &self,
        required: [&str; R],
        optional: [&str; O],
    ) -> Option<([&Json; R], [Option<&Json>; O])> {
        let Json::Object(members) = self else {
            return None;
        };
        let find = |name: &str| members.iter().find(|(n, _)| n == name).map(|(_, v)| v);
        if members
            .iter()
            .any(|(n, _)| !required.contains(&n.as_str()) && !optional.contains(&n.as_str()))
        {
            return None;
        }
        let found: Vec<&Json> = required
            .iter()
            .map(|name| find(name))
            .collect::<Option<_>>()?;
        Some((found.try_into().ok()?, optional.map(find)))
    }
}

/// One strict JSON value, or none.
pub(super) fn parse(text: &str) -> Option<Json> {
    let mut p = Parser {
        s: text.as_bytes(),
        text,
        pos: 0,
    };
    let value = p.value(0)?;
    p.ws();
    (p.pos == p.s.len()).then_some(value)
}

struct Parser<'a> {
    s: &'a [u8],
    text: &'a str,
    pos: usize,
}

impl Parser<'_> {
    fn ws(&mut self) {
        while matches!(self.s.get(self.pos), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    fn eat(&mut self, byte: u8) -> Option<()> {
        (self.s.get(self.pos) == Some(&byte)).then(|| self.pos += 1)
    }

    fn value(&mut self, depth: usize) -> Option<Json> {
        self.ws();
        match *self.s.get(self.pos)? {
            b'{' => self.object(depth + 1),
            b'[' => self.array(depth + 1),
            b'"' => self.string().map(Json::String),
            b'-' | b'0'..=b'9' => self.number(),
            _ => self.literal(),
        }
    }

    fn object(&mut self, depth: usize) -> Option<Json> {
        if depth > MAX_DEPTH {
            return None;
        }
        self.eat(b'{')?;
        let mut members = Vec::new();
        self.ws();
        if self.eat(b'}').is_some() {
            return Some(Json::Object(members));
        }
        loop {
            self.ws();
            let name = self.string()?;
            self.ws();
            self.eat(b':')?;
            let value = self.value(depth)?;
            members.push((name.as_str().to_owned(), value));
            self.ws();
            if self.eat(b',').is_some() {
                continue;
            }
            self.eat(b'}')?;
            break;
        }
        let mut names: Vec<&str> = members.iter().map(|(name, _)| name.as_str()).collect();
        names.sort_unstable();
        if names.windows(2).any(|pair| pair[0] == pair[1]) {
            return None;
        }
        Some(Json::Object(members))
    }

    fn array(&mut self, depth: usize) -> Option<Json> {
        if depth > MAX_DEPTH {
            return None;
        }
        self.eat(b'[')?;
        let mut items = Vec::new();
        self.ws();
        if self.eat(b']').is_some() {
            return Some(Json::Array(items));
        }
        loop {
            items.push(self.value(depth)?);
            self.ws();
            if self.eat(b',').is_some() {
                continue;
            }
            self.eat(b']')?;
            return Some(Json::Array(items));
        }
    }

    /// The raw length of the string that starts after the quote at `from`.
    fn raw_len(&self, from: usize) -> Option<usize> {
        let mut i = from;
        loop {
            match *self.s.get(i)? {
                b'"' => return Some(i - from),
                b'\\' => i += 2,
                _ => i += 1,
            }
        }
    }

    fn hex4(&mut self) -> Option<u32> {
        let digits = self.s.get(self.pos..self.pos + 4)?;
        let mut n = 0u32;
        for d in digits {
            n = n * 16 + (*d as char).to_digit(16)?;
        }
        self.pos += 4;
        Some(n)
    }

    fn string(&mut self) -> Option<Zeroizing<String>> {
        self.eat(b'"')?;
        // No escape decodes to more bytes than it takes, so the string never
        // outgrows its raw length and its buffer is never reallocated.
        let capacity = self.raw_len(self.pos)?;
        let mut out = Zeroizing::new(String::with_capacity(capacity));
        loop {
            let start = self.pos;
            while let Some(&b) = self.s.get(self.pos) {
                if b == b'"' || b == b'\\' || b < 0x20 {
                    break;
                }
                self.pos += 1;
            }
            // The input is UTF-8 and the run stops at an ASCII byte.
            out.push_str(&self.text[start..self.pos]);
            match *self.s.get(self.pos)? {
                b'"' => {
                    self.pos += 1;
                    debug_assert_eq!(out.capacity(), capacity);
                    return Some(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let escape = *self.s.get(self.pos)?;
                    self.pos += 1;
                    out.push(match escape {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => {
                            let hi = self.hex4()?;
                            let code = match hi {
                                0xD800..=0xDBFF => {
                                    self.eat(b'\\')?;
                                    self.eat(b'u')?;
                                    let lo = self.hex4()?;
                                    if !(0xDC00..=0xDFFF).contains(&lo) {
                                        return None;
                                    }
                                    0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
                                }
                                _ => hi,
                            };
                            // A lone low surrogate is no character.
                            char::from_u32(code)?
                        }
                        _ => return None,
                    });
                }
                // A raw control character.
                _ => return None,
            }
        }
    }

    fn digits(&mut self) -> Option<()> {
        let start = self.pos;
        while matches!(self.s.get(self.pos), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
        (self.pos > start).then_some(())
    }

    fn number(&mut self) -> Option<Json> {
        let start = self.pos;
        let _ = self.eat(b'-');
        if self.eat(b'0').is_none() {
            self.digits()?;
        }
        if self.eat(b'.').is_some() {
            self.digits()?;
        }
        if matches!(self.s.get(self.pos), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.s.get(self.pos), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            self.digits()?;
        }
        Some(Json::Number(&self.s[start..self.pos] == b"1"))
    }

    fn literal(&mut self) -> Option<Json> {
        for (word, value) in [
            ("true", Json::Bool(true)),
            ("false", Json::Bool(false)),
            ("null", Json::Null),
        ] {
            if self.s[self.pos..].starts_with(word.as_bytes()) {
                self.pos += word.len();
                return Some(value);
            }
        }
        None
    }
}

/// Where a sealed value is written: counted first, then written into a
/// buffer of that size.
pub(super) trait Sink {
    fn raw(&mut self, text: &str);

    /// A JSON string.
    fn string(&mut self, text: &str) {
        self.raw("\"");
        let mut start = 0;
        for (i, c) in text.char_indices() {
            let escape: Option<&str> = match c {
                '"' => Some("\\\""),
                '\\' => Some("\\\\"),
                '\u{8}' => Some("\\b"),
                '\u{c}' => Some("\\f"),
                '\n' => Some("\\n"),
                '\r' => Some("\\r"),
                '\t' => Some("\\t"),
                _ => None,
            };
            if escape.is_none() && c >= '\u{20}' {
                continue;
            }
            self.raw(&text[start..i]);
            match escape {
                Some(escape) => self.raw(escape),
                None => {
                    const HEX: &[u8; 16] = b"0123456789abcdef";
                    let code = c as usize;
                    let low = [HEX[code >> 4], HEX[code & 15]];
                    self.raw("\\u00");
                    self.raw(std::str::from_utf8(&low).expect("hex digits"));
                }
            }
            start = i + 1;
        }
        self.raw(&text[start..]);
        self.raw("\"");
    }
}

/// The size of what is written.
pub(super) struct Count(pub usize);

impl Sink for Count {
    fn raw(&mut self, text: &str) {
        self.0 += text.len();
    }
}

impl Sink for String {
    fn raw(&mut self, text: &str) {
        self.push_str(text);
    }
}

/// Writes what `each` writes of every item, with a comma between two.
fn separated<T>(
    out: &mut dyn Sink,
    items: impl IntoIterator<Item = T>,
    each: impl Fn(&mut dyn Sink, T),
) {
    for (i, item) in items.into_iter().enumerate() {
        if i > 0 {
            out.raw(",");
        }
        each(out, item);
    }
}

/// Writes an array of strings.
pub(super) fn write_array<'a>(out: &mut dyn Sink, items: impl IntoIterator<Item = &'a str>) {
    out.raw("[");
    separated(out, items, |out, item| out.string(item));
    out.raw("]");
}

/// Writes an object of strings, its members as they come.
pub(super) fn write_object<'a>(
    out: &mut dyn Sink,
    members: impl IntoIterator<Item = (&'a str, &'a str)>,
) {
    out.raw("{");
    separated(out, members, |out, (name, value)| {
        out.string(name);
        out.raw(":");
        out.string(value);
    });
    out.raw("}");
}

/// What `write` writes, in a buffer of exactly its size, wiped when dropped.
pub(super) fn written(write: impl Fn(&mut dyn Sink)) -> Zeroizing<String> {
    let mut count = Count(0);
    write(&mut count);
    let mut out = Zeroizing::new(String::with_capacity(count.0));
    write(&mut *out);
    debug_assert_eq!(out.len(), count.0);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn string(text: &str) -> Option<String> {
        parse(text)?.as_str().map(str::to_owned)
    }

    #[test]
    fn strings_unescape_and_refuse_what_json_refuses() {
        assert_eq!(
            string(r#""a\"b\\c\/d\b\f\n\r\t""#).unwrap(),
            "a\"b\\c/d\u{8}\u{c}\n\r\t"
        );
        assert_eq!(string(r#""\u00e9\u00E9""#).unwrap(), "éé");
        assert_eq!(string(r#""\ud83d\ude00""#).unwrap(), "\u{1F600}");
        assert_eq!(string("\"é\u{1F600}\u{7f}\"").unwrap(), "é\u{1F600}\u{7f}");
        assert_eq!(string(r#""\u0000""#).unwrap(), "\0");
        for bad in [
            r#""\ud83d""#,
            r#""\ude00""#,
            r#""\ud83d\u0041""#,
            r#""\ud83dx""#,
            r#""\x41""#,
            r#""\u12""#,
            r#""\u12g4""#,
            "\"a\nb\"",
            "\"a\u{1f}b\"",
            r#""open"#,
            r#""open\"#,
            r#""open\""#,
        ] {
            assert!(parse(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn the_whole_input_is_one_value() {
        assert!(parse(" {\"a\" : [1 , \"x\" , true , null , false , -0.5e+3 ] } \n").is_some());
        for bad in [
            "",
            " ",
            "{} {}",
            "{}x",
            "{\"a\":1,}",
            "{\"a\":1 \"b\":2}",
            "{\"a\"}",
            "{a:1}",
            "[1,]",
            "[1 2]",
            "01",
            "1.",
            ".5",
            "-",
            "1e",
            "+1",
            "NaN",
            "Infinity",
            "tru",
            "nul",
            "'a'",
            "\u{feff}{}",
        ] {
            assert!(parse(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn a_member_name_is_there_once_after_unescaping() {
        assert!(parse(r#"{"a":1,"b":2}"#).is_some());
        assert!(parse(r#"{"a":1,"a":2}"#).is_none());
        assert!(parse(r#"{"a":1,"\u0061":2}"#).is_none());
        assert!(parse(r#"{"x":{"a":1,"a":2}}"#).is_none());
        assert!(parse(r#"[{"a":1},{"a":2}]"#).is_some());
    }

    #[test]
    fn only_the_literal_1_is_one() {
        for (text, one) in [
            ("1", true),
            (" 1 ", true),
            ("1.0", false),
            ("1e0", false),
            ("10e-1", false),
            ("-1", false),
            ("0", false),
            ("11", false),
        ] {
            match parse(text) {
                Some(Json::Number(got)) => assert_eq!(got, one, "{text}"),
                _ => panic!("{text}"),
            }
        }
    }

    #[test]
    fn nesting_stops_at_the_bound() {
        let deep = |n: usize| format!("{}{}", "[".repeat(n), "]".repeat(n));
        assert!(parse(&deep(MAX_DEPTH)).is_some());
        assert!(parse(&deep(MAX_DEPTH + 1)).is_none());
        let objects = |n: usize| format!("{}1{}", "{\"a\":".repeat(n), "}".repeat(n));
        assert!(parse(&objects(MAX_DEPTH)).is_some());
        assert!(parse(&objects(MAX_DEPTH + 1)).is_none());
    }

    #[test]
    fn a_string_is_written_as_it_is_read() {
        let text = "a\"b\\c/\u{8}\u{c}\n\r\t\u{0}\u{1f}\u{7f}é\u{1F600}";
        let out = written(|sink| sink.string(text));
        assert_eq!(
            out.as_str(),
            "\"a\\\"b\\\\c/\\b\\f\\n\\r\\t\\u0000\\u001f\u{7f}é\u{1F600}\""
        );
        assert_eq!(out.capacity(), out.len());
        assert_eq!(string(&out).unwrap(), text);
    }
}
