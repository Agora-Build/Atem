//! A credential's name and value (e2e-encryption.md "Names and values",
//! "Credentials formats (build step 5)", "Identifiers").
//!
//! A name is `[A-Za-z0-9][A-Za-z0-9._-]{0,63}`, ASCII only. It keeps its
//! spelling for display and is matched case-insensitively: `name_hmac` is
//! computed over [`ascii_lowercase`] of it, which maps `A`–`Z` to `a`–`z`
//! and nothing else (exact for this alphabet), so two names that differ
//! only in case can't both exist in a scope. A value is 1 to 65,536 bytes
//! of UTF-8 with no NUL: an empty value is never stored (deleting is the
//! way).

/// A value's largest size in bytes.
pub const MAX_VALUE_BYTES: usize = 65_536;

/// A name's longest length.
pub const MAX_NAME_LEN: usize = 64;

/// `[A-Za-z0-9][A-Za-z0-9._-]{0,63}`.
pub fn name_ok(name: &str) -> bool {
    let bytes = name.as_bytes();
    let Some((first, rest)) = bytes.split_first() else {
        return false;
    };
    bytes.len() <= MAX_NAME_LEN
        && first.is_ascii_alphanumeric()
        && rest
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// `A`–`Z` to `a`–`z`, nothing else.
pub fn ascii_lowercase(name: &str) -> String {
    name.to_ascii_lowercase()
}

/// 1 to 65,536 bytes of UTF-8 (a `&str` is), no NUL.
pub fn value_ok(value: &str) -> bool {
    (1..=MAX_VALUE_BYTES).contains(&value.len()) && !value.as_bytes().contains(&0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_name_rule() {
        for ok in ["A", "OPENAI_API_KEY", "a.b-c_d", "9lives", &"x".repeat(64)] {
            assert!(name_ok(ok), "{ok}");
        }
        for bad in [
            "",
            "_lead",
            ".env",
            "-x",
            &"x".repeat(65),
            "has space",
            "café",
            "a/b",
            "a\nb",
            "ä",
        ] {
            assert!(!name_ok(bad), "{bad:?}");
        }
    }

    #[test]
    fn lowercase_maps_ascii_letters_only() {
        assert_eq!(ascii_lowercase("OpenAI_API_Key"), "openai_api_key");
        assert_eq!(ascii_lowercase("A.B-C_9"), "a.b-c_9");
        // Not a name, but nothing else moves.
        assert_eq!(ascii_lowercase("ÄÖ"), "ÄÖ");
    }

    #[test]
    fn the_value_rule() {
        assert!(value_ok("x"));
        assert!(value_ok(&"k".repeat(MAX_VALUE_BYTES)));
        assert!(value_ok("-----BEGIN KEY-----\n{\"json\": true}\n"));
        assert!(!value_ok(""));
        assert!(!value_ok(&"k".repeat(MAX_VALUE_BYTES + 1)));
        assert!(!value_ok("a\0b"));
        // Bytes, not characters.
        assert!(!value_ok(&"é".repeat(MAX_VALUE_BYTES / 2 + 1)));
    }
}
