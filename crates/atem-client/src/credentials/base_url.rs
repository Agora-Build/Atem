//! The `credentials` launch mode's rules for what a scope holds
//! (e2e-encryption.md "The `credentials` launch mode", Atem's readings
//! agreed with Astation, #236 7671136081; #236 review M11, re-review N-M5,
//! key-proxy review #237). Astation calls these, with no parser of its own.
//!
//! - An Anthropic key (`ANTHROPIC_API_KEY` or `ANTHROPIC_AUTH_TOKEN`), and
//!   Codex's OpenAI key (`OPENAI_API_KEY`), is 1 to 4,096 bytes of visible
//!   ASCII (0x21–0x7e), so it can't break a header ([`key_ok`]); otherwise
//!   `no_key`, `key_invalid`.
//! - `ANTHROPIC_BASE_URL`, and `OPENAI_BASE_URL` beside an OpenAI key, is
//!   `https://`, a DNS name, an optional `:port`
//!   (1–65535, no leading zero) and an optional path, in visible ASCII
//!   only, with no `?` or `#`, at most 2,048 bytes ([`base_url_ok`]);
//!   otherwise `no_key`, `base_url_invalid`. So no user info, no `http:`
//!   (a loopback host included: any OS user can listen on a free loopback
//!   port), no IP literal.
//! - The DNS name ([`dns_name_ok`]): labels of 1 to 63 letters, digits and
//!   hyphens, none starting or ending with a hyphen, joined by single dots,
//!   at most 253 bytes (so no empty label and no trailing dot); and exactly
//!   WHATWG's "ends in a number" test on the last label: not decimal digits
//!   only (which covers a leading-zero octal label such as `0177`), nor
//!   `0x` or `0X` followed only by hex digits, none included (`0x` alone is
//!   the number 0). Every other label follows only the label rules
//!   (`https://api.123.example.com/v1` is accepted). So a WHATWG parser
//!   (Rust's `url` crate, browsers) classifies every host accepted here as
//!   a domain, never as an IPv4 or IPv6 address, and the reader and the key
//!   proxy agree on every host the label rules allow.
//! - The path is RFC 3986 `pchar` and `/` only (no `\\`, which WHATWG reads
//!   as `/`; `%` only before two hex digits), and the host is also run
//!   through the WHATWG host parser itself (the `url` crate's), so an
//!   `xn--` label must be what UTS 46 `domain_to_ascii` takes.
//! - A single-label name, `localhost` included, is a DNS name: what guards
//!   the credential is TLS to that name, as for any other.
//! - Without it the upstream is [`DEFAULT_UPSTREAM`] (Anthropic's), or
//!   [`DEFAULT_OPENAI_BASE_URL`] (OpenAI's); the proxy follows no
//!   redirects.
//! - A base URL means what its provider's own SDK means.
//!   `ANTHROPIC_BASE_URL` has no `/v1` (`https://api.anthropic.com`): the
//!   agent's `/v1/messages` is appended to it whole. `OPENAI_BASE_URL` has
//!   it, the value as OpenAI's SDKs take it (`https://api.openai.com/v1`,
//!   `https://openrouter.ai/api/v1`): the key proxy maps the agent's
//!   `/v1/<path>` to `<base>/<path>`.

/// The upstream when the scope holds no `ANTHROPIC_BASE_URL`.
pub const DEFAULT_UPSTREAM: &str = "https://api.anthropic.com";

/// The base URL when the scope of an OpenAI key holds no
/// `OPENAI_BASE_URL` (Codex's `credentials` launch): OpenAI's SDKs' own
/// default, `/v1` included.
pub const DEFAULT_OPENAI_BASE_URL: &str = "https://api.openai.com/v1";

/// A key's largest size in bytes.
pub const MAX_KEY_BYTES: usize = 4096;

/// A base URL's largest size in bytes.
pub const MAX_BASE_URL_BYTES: usize = 2048;

fn visible_ascii(value: &str) -> bool {
    value.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

/// 1 to 4,096 bytes of visible ASCII.
pub fn key_ok(value: &str) -> bool {
    (1..=MAX_KEY_BYTES).contains(&value.len()) && visible_ascii(value)
}

/// 1 to 63 letters, digits and hyphens, neither first nor last a hyphen.
fn label_ok(label: &str) -> bool {
    let b = label.as_bytes();
    (1..=63).contains(&b.len())
        && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-')
        && b[0] != b'-'
        && b[b.len() - 1] != b'-'
}

/// WHATWG's "ends in a number" on the last label: decimal digits only, or
/// `0x`/`0X` followed only by hex digits (none included).
fn ipv4_number(label: &str) -> bool {
    let b = label.as_bytes();
    if !b.is_empty() && b.iter().all(u8::is_ascii_digit) {
        return true;
    }
    match b {
        [b'0', b'x' | b'X', rest @ ..] => rest.iter().all(u8::is_ascii_hexdigit),
        _ => false,
    }
}

/// A host a WHATWG URL parser classifies as a domain, within the label
/// rules: the label rules, the last label's "ends in a number" test, and
/// the WHATWG host parser itself (the `url` crate's, the key proxy's), so
/// an `xn--` label is valid only as UTS 46 `domain_to_ascii` takes it
/// (`xn--a.com` is refused).
pub fn dns_name_ok(host: &str) -> bool {
    if !(1..=253).contains(&host.len()) {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    labels.iter().all(|l| label_ok(l))
        && !ipv4_number(labels[labels.len() - 1])
        && matches!(url::Host::parse(host), Ok(url::Host::Domain(_)))
}

/// RFC 3986 `pchar` (`unreserved`, `pct-encoded`, `sub-delims`, `:`, `@`)
/// and `/`: a path after the authority. No `\` (which WHATWG reads as
/// `/` in an `https` URL), no `%` but before two hex digits.
fn path_ok(path: &str) -> bool {
    let b = path.as_bytes();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                let hex = |j: usize| b.get(j).is_some_and(u8::is_ascii_hexdigit);
                if !hex(i + 1) || !hex(i + 2) {
                    return false;
                }
                i += 3;
                continue;
            }
            c if c.is_ascii_alphanumeric() => {}
            b'-' | b'.' | b'_' | b'~' => {}
            b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'=' => {}
            b':' | b'@' | b'/' => {}
            _ => return false,
        }
        i += 1;
    }
    true
}

/// `https://`, a DNS name, an optional `:port` (1–65535, no leading zero),
/// an optional path of RFC 3986 `pchar` and `/`; visible ASCII only, no `?`
/// or `#`, at most 2,048 bytes. A single-label name (`localhost` included)
/// is a DNS name too: TLS to that name is the guard, never the name.
pub fn base_url_ok(value: &str) -> bool {
    url_ok(value, "https://", dns_name_ok)
}

/// The base-URL rule with `http://` to this machine: the host is exactly
/// `localhost` or `127.0.0.1`. Only for an MCP server with nothing secret
/// ([`super::mcp`]).
pub(super) fn local_url_ok(value: &str) -> bool {
    url_ok(value, "http://", |host| {
        matches!(host, "localhost" | "127.0.0.1")
    })
}

fn url_ok(value: &str, scheme: &str, host_ok: impl Fn(&str) -> bool) -> bool {
    if !(1..=MAX_BASE_URL_BYTES).contains(&value.len()) || !visible_ascii(value) {
        return false;
    }
    let Some(rest) = value.strip_prefix(scheme) else {
        return false;
    };
    if value.contains(['?', '#']) {
        return false;
    }
    let (authority, path) = match rest.find('/') {
        Some(i) => rest.split_at(i),
        None => (rest, ""),
    };
    if !path_ok(path) {
        return false;
    }
    let (host, port) = match authority.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (authority, None),
    };
    if !host_ok(host) {
        return false;
    }
    match port {
        None => true,
        Some(port) => {
            let b = port.as_bytes();
            (1..=5).contains(&b.len())
                && b[0] != b'0'
                && b.iter().all(u8::is_ascii_digit)
                && port.parse::<u32>().is_ok_and(|p| p <= 65_535)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys() {
        assert!(key_ok("sk-ant-test"));
        assert!(key_ok(&"k".repeat(MAX_KEY_BYTES)));
        for bad in ["", "sk-ant test", "sk-ant-tëst", "a\tb", &"k".repeat(4097)] {
            assert!(!key_ok(bad), "{bad:?}");
        }
    }

    #[test]
    fn base_urls() {
        for ok in [
            "https://gateway.example.com/anthropic",
            "https://gateway.example.com:8443/v1",
            "https://api.123.example.com/v1",
            "https://a",
            "https://x-1.y",
            "https://gateway.example.com:65535",
            "https://gateway.example.com/",
            "https://a.0x7g",
            "https://1.a",
            "https://localhost",
            "https://localhost:8443/v1",
            "https://xn--bcher-kva.ch/v1",
            "https://XN--BCHER-KVA.ch",
            "https://gateway.example.com/a%2Fb/~u-v_w.x!$&'()*+,;=:@/",
        ] {
            assert!(base_url_ok(ok), "{ok}");
        }
        for bad in [
            "http://127.0.0.1:8080",
            "https://u:p@gateway.example.com",
            "https://u@gateway.example.com",
            "https://gateway.example.com/v1?x=1",
            "https://gateway.example.com/#f",
            "gateway.example.com",
            "https://[::1/x",
            "https://[::1]/x",
            "https://10.0.0.1/v1",
            "https://-/",
            "https://a..b",
            "https://gateway.example.com./v1",
            "https://0x7f000001",
            "https://0x7f.0x0.0x0.0x1",
            "https://0x",
            "https://0X",
            "https://0177.0.0.1",
            "https://a.1",
            "https://gateway.example.com:08443/v1",
            "https://gateway.example.com:0/",
            "https://gateway.example.com:65536/",
            "https://gateway.example.com:/",
            "https://gateway.example.com:+1/",
            "HTTPS://gateway.example.com",
            "https://",
            "https://a-.b",
            "https://gate way.example.com",
            "",
            // UTS 46: punycode that doesn't decode, or decodes to what
            // domain_to_ascii refuses.
            "https://xn--a.com",
            "https://xn--.com",
            "https://a.xn--zz",
            // The path: pchar and / only.
            "https://gateway.example.com/a\\b",
            "https://gateway.example.com\\@evil.example/",
            "https://gateway.example.com/%zz",
            "https://gateway.example.com/%4",
            "https://gateway.example.com/a%",
            "https://gateway.example.com/a\"b",
            "https://gateway.example.com/<x>",
            "https://gateway.example.com/a^b",
            "https://gateway.example.com/a`b",
            "https://gateway.example.com/{x}",
            "https://gateway.example.com/a|b",
            "https://gateway.example.com/[x]",
        ] {
            assert!(!base_url_ok(bad), "{bad}");
        }
        let long = format!("https://{}.com", ["a"; 125].join("."));
        assert_eq!(long.len() - 8, 253);
        assert!(base_url_ok(&long));
        let longer = format!("https://{}.com", ["a"; 126].join("."));
        assert!(!base_url_ok(&longer));
        let label63 = format!("https://{}.com", "a".repeat(63));
        assert!(base_url_ok(&label63));
        let label64 = format!("https://{}.com", "a".repeat(64));
        assert!(!base_url_ok(&label64));
        let path = format!("https://a.com/{}", "p".repeat(MAX_BASE_URL_BYTES - 14));
        assert_eq!(path.len(), MAX_BASE_URL_BYTES);
        assert!(base_url_ok(&path));
        assert!(!base_url_ok(&format!("{path}p")));
    }

    #[test]
    fn local_urls() {
        for ok in [
            "http://localhost",
            "http://localhost:8931/mcp",
            "http://127.0.0.1:3000/",
        ] {
            assert!(local_url_ok(ok), "{ok}");
        }
        for bad in [
            "https://localhost",
            "http://LOCALHOST",
            "http://127.0.0.2",
            "http://localhost.example.com",
            "http://localhost@example.com",
            "http://[::1]:3000",
            "http://localhost:0",
            "http://localhost/mcp?key=1",
        ] {
            assert!(!local_url_ok(bad), "{bad}");
        }
    }

    /// Exactly WHATWG's classification for every host the label rules
    /// allow: the `url` crate (the key proxy's parser) calls each accepted
    /// host a domain, and each host refused only by the last label's number
    /// test an IPv4 address (or a failure).
    #[test]
    fn whatwg_agrees_on_every_host_within_the_label_rules() {
        let hosts = [
            "a",
            "example.com",
            "api.123.example.com",
            "123.example.com",
            "a.0x",
            "0x.a",
            "a.0x1g",
            "a.1x",
            "a.x1",
            "1a",
            "a.01",
            "a.1",
            "0x7f000001",
            "0x7f.0x0.0x0.0x1",
            "0x",
            "0X",
            "0X1F",
            "0177.0.0.1",
            "10.0.0.1",
            "1",
            "a.b-c",
            "xn--bcher-kva.ch",
            "a.0xg",
            "a.08",
            "a.0x0x",
            "xn--a.com",
            "a.xn--zz",
            "localhost",
            "XN--BCHER-KVA.ch",
            "ab--cd.example",
        ];
        for host in hosts {
            let labels_ok = host.split('.').all(label_ok);
            assert!(labels_ok, "{host}: the label rules allow it");
            let url = url::Url::parse(&format!("https://{host}/")).ok();
            let domain = url.as_ref().is_some_and(|u| u.domain().is_some());
            assert_eq!(dns_name_ok(host), domain, "{host}: {url:?}");
        }
    }
}
