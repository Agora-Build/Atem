//! Binary frames for `Crypt` on the cred agent's socket: the texts and files
//! to seal and the opened ones travel raw, with no base64 and no JSON pass,
//! and each buffer is allocated once at its declared length. Every other
//! request stays on v2 JSON lines (agent_socket.rs). See
//! designs/e2e-encryption.md "Keys on disk (atem)".
//!
//! **Agreement, per connection.** An agent says which frames it reads in its
//! answer to a `status` (`"frames": 2`, [`VERSION`]) and from then on reads
//! them on that connection, beside JSON lines. A client sends a `Crypt` only
//! on a connection whose build check got that answer: an agent of a build
//! that reads other frames has to be restarted.
//!
//! **Layout.** A header, then the body; integers are little-endian.
//!
//! | bytes | field |
//! |---|---|
//! | 1 | [`MAGIC`] (0xFF): never the first byte of a JSON line, which is UTF-8 |
//! | 1 | kind |
//! | 4 | count: the request's ops, the reply's results (0 for `REPLY_JSON`) |
//! | 4 | body length |
//!
//! - `REQUEST_CRYPT`: `astation_id`, then `count` ops ([`CryptOp`]).
//! - `REPLY_CRYPTED`: `count` results ([`CryptOut`]), in the order of the ops.
//! - `REPLY_JSON`: the v2 JSON response (a refusal).
//!
//! What a body carries is [`Wire`]: an op or a result is a tag and its
//! fields, a text or a file's bytes a 4-byte length and the bytes.
//!
//! **Bounds first.** A request names 1 to 1,024 ops and at most 2 MiB of
//! body, or 6 MiB for one op alone: the batches `EncryptionContext` makes. A
//! reply names its request's count and at most `MAX_REPLY`. Both are checked
//! on the header, before the body is allocated (once, at its declared
//! length), and every field must fit in what is left of its body. Anything
//! else is malformed: the agent closes the connection, the client drops it.
use anyhow::{Result, bail};
use atem_client::rows::scope::RowScope;
use atem_client::rows::skill::{SealedFiles, SkillFile};
use zeroize::Zeroizing;

use crate::memory::crypto::{CRYPT_BATCH_BYTES, CRYPT_BATCH_OPS, CRYPT_OP_MAX_BYTES};
use crate::memory::encoding::{SecretBytes, WipingBuf};
use crate::memory::model::Scope;
use crate::memory::row_ops::{CryptOp, CryptOut, VaultField};

/// The frames this build reads and writes, as its `status` names them.
pub(crate) const VERSION: u32 = 2;
pub(crate) const MAGIC: u8 = 0xFF;
pub(crate) const HEADER: usize = 10;

pub(crate) const REQUEST_CRYPT: u8 = 1;
pub(crate) const REPLY_CRYPTED: u8 = 1;
pub(crate) const REPLY_JSON: u8 = 2;

/// The longest reply body a client reads: `CryptOp::wire_len` counts the
/// reply, so one to a batch within its bounds fits.
const MAX_REPLY: usize = CRYPT_OP_MAX_BYTES * 2;

/// A frame's header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Head {
    pub(crate) kind: u8,
    pub(crate) count: usize,
    pub(crate) len: usize,
}

fn parse_head(bytes: &[u8; HEADER]) -> Result<Head> {
    if bytes[0] != MAGIC {
        bail!("not a frame");
    }
    let number = |at: usize| {
        u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]) as usize
    };
    Ok(Head {
        kind: bytes[1],
        count: number(2),
        len: number(6),
    })
}

/// The most body a request of `count` ops may have.
fn request_limit(count: usize) -> usize {
    if count == 1 {
        CRYPT_OP_MAX_BYTES
    } else {
        CRYPT_BATCH_BYTES
    }
}

/// A request's header, within the bounds.
pub(crate) fn request_head(bytes: &[u8; HEADER]) -> Result<Head> {
    let head = parse_head(bytes)?;
    if head.kind != REQUEST_CRYPT {
        bail!("a frame of unknown kind {}", head.kind);
    }
    if head.count == 0 || head.count > CRYPT_BATCH_OPS {
        bail!("a frame of {} ops", head.count);
    }
    if head.len > request_limit(head.count) {
        bail!("a frame of {} bytes for {} ops", head.len, head.count);
    }
    Ok(head)
}

/// The header of the reply to a request of `count` ops, within the bounds.
pub(crate) fn reply_head(bytes: &[u8; HEADER], count: usize) -> Result<Head> {
    let head = parse_head(bytes)?;
    let named = match head.kind {
        REPLY_CRYPTED => count,
        REPLY_JSON => 0,
        kind => bail!("a reply frame of unknown kind {kind}"),
    };
    if head.count != named || head.len > MAX_REPLY {
        bail!(
            "a reply frame of {} results and {} bytes",
            head.count,
            head.len
        );
    }
    Ok(head)
}

/// A frame of `len` body bytes being written: allocated at its full size
/// (it grows only by wiped copies, should the size ever be wrong).
fn frame(kind: u8, count: usize, len: usize) -> WipingBuf {
    let mut out = WipingBuf::with_capacity(HEADER + len);
    out.append(&[MAGIC, kind]);
    // Within the bounds, so both fit in a u32.
    out.append(&(count as u32).to_le_bytes());
    out.append(&(len as u32).to_le_bytes());
    out
}

/// `parts` as the body of a frame.
fn framed(kind: u8, count: usize, parts: impl Fn(&mut dyn FnMut(&[u8]))) -> WipingBuf {
    let mut len = 0;
    parts(&mut |bytes| len += bytes.len());
    let mut out = frame(kind, count, len);
    parts(&mut |bytes| out.append(bytes));
    out
}

/// `ops` for `astation_id` as a request frame; refused when they don't fit
/// the bounds.
pub(crate) fn crypt_request(astation_id: &str, ops: &[CryptOp]) -> Result<SecretBytes> {
    let out = framed(REQUEST_CRYPT, ops.len(), |out| {
        put_bytes(astation_id.as_bytes(), out);
        ops.iter().for_each(|op| op.put(out));
    });
    let len = out.0.len() - HEADER;
    if ops.is_empty() || ops.len() > CRYPT_BATCH_OPS || len > request_limit(ops.len()) {
        bail!("a cred agent request of {} ops and {len} bytes", ops.len());
    }
    Ok(out.into_secret())
}

/// Reads fields off a body, refusing any that runs past its end.
struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn tag(&mut self) -> Result<u8> {
        let Some((&tag, rest)) = self.0.split_first() else {
            bail!("a frame ends early");
        };
        self.0 = rest;
        Ok(tag)
    }

    fn bytes(&mut self) -> Result<&'a [u8]> {
        let Some((len, rest)) = self.0.split_first_chunk::<4>() else {
            bail!("a frame ends early");
        };
        let len = u32::from_le_bytes(*len) as usize;
        if len > rest.len() {
            bail!("a frame's field runs past its end");
        }
        let (field, rest) = rest.split_at(len);
        self.0 = rest;
        Ok(field)
    }

    fn end(&self) -> Result<()> {
        if !self.0.is_empty() {
            bail!("a frame has {} bytes past its last field", self.0.len());
        }
        Ok(())
    }
}

/// What a frame's body carries: written once to count and once to fill, read
/// off its [`Fields`].
trait Wire: Sized {
    fn put(&self, out: &mut dyn FnMut(&[u8]));
    fn get(body: &mut Fields) -> Result<Self>;
}

fn put_bytes(bytes: &[u8], out: &mut dyn FnMut(&[u8])) {
    out(&(bytes.len() as u32).to_le_bytes());
    out(bytes);
}

impl Wire for String {
    fn put(&self, out: &mut dyn FnMut(&[u8])) {
        put_bytes(self.as_bytes(), out);
    }
    fn get(body: &mut Fields) -> Result<Self> {
        match std::str::from_utf8(body.bytes()?) {
            Ok(text) => Ok(text.to_string()),
            Err(_) => bail!("a frame's text field is not UTF-8"),
        }
    }
}

impl Wire for Zeroizing<String> {
    fn put(&self, out: &mut dyn FnMut(&[u8])) {
        (**self).put(out);
    }
    fn get(body: &mut Fields) -> Result<Self> {
        String::get(body).map(Zeroizing::new)
    }
}

impl Wire for u64 {
    fn put(&self, out: &mut dyn FnMut(&[u8])) {
        out(&self.to_le_bytes());
    }
    fn get(body: &mut Fields) -> Result<Self> {
        let Some((number, rest)) = body.0.split_first_chunk::<8>() else {
            bail!("a frame ends early");
        };
        body.0 = rest;
        Ok(u64::from_le_bytes(*number))
    }
}

impl<T: Wire> Wire for Vec<T> {
    fn put(&self, out: &mut dyn FnMut(&[u8])) {
        (self.len() as u64).put(out);
        self.iter().for_each(|item| item.put(out));
    }
    fn get(body: &mut Fields) -> Result<Self> {
        (0..u64::get(body)?).map(|_| T::get(body)).collect()
    }
}

impl Wire for Option<String> {
    fn put(&self, out: &mut dyn FnMut(&[u8])) {
        self.iter().cloned().collect::<Vec<String>>().put(out);
    }
    fn get(body: &mut Fields) -> Result<Self> {
        Ok(Vec::get(body)?.pop())
    }
}

impl Wire for (String, String) {
    fn put(&self, out: &mut dyn FnMut(&[u8])) {
        self.0.put(out);
        self.1.put(out);
    }
    fn get(body: &mut Fields) -> Result<Self> {
        Ok((String::get(body)?, String::get(body)?))
    }
}

impl Wire for Scope {
    fn put(&self, out: &mut dyn FnMut(&[u8])) {
        put_bytes(self.name().as_bytes(), out);
        put_bytes(self.id().as_bytes(), out);
    }
    fn get(body: &mut Fields) -> Result<Self> {
        Scope::of(&String::get(body)?, &String::get(body)?)
    }
}

impl Wire for RowScope {
    fn put(&self, out: &mut dyn FnMut(&[u8])) {
        for field in [self.scope(), self.host(), self.project(), self.repo()] {
            put_bytes(field.as_bytes(), out);
        }
    }
    fn get(body: &mut Fields) -> Result<Self> {
        let mut field = || String::get(body);
        let (scope, host, project, repo) = (field()?, field()?, field()?, field()?);
        Ok(RowScope::read(&scope, &host, &project, &repo)?)
    }
}

impl Wire for SkillFile {
    fn put(&self, out: &mut dyn FnMut(&[u8])) {
        self.path.put(out);
        put_bytes(&self.bytes, out);
    }
    fn get(body: &mut Fields) -> Result<Self> {
        Ok(SkillFile {
            path: Wire::get(body)?,
            bytes: Zeroizing::new(body.bytes()?.to_vec()),
        })
    }
}

impl Wire for SealedFiles {
    fn put(&self, out: &mut dyn FnMut(&[u8])) {
        (self.iter().count() as u64).put(out);
        for (path, file) in self.iter() {
            put_bytes(path.as_bytes(), out);
            put_bytes(file.as_bytes(), out);
        }
    }
    fn get(body: &mut Fields) -> Result<Self> {
        let files = Vec::<(String, String)>::get(body)?;
        Ok(SealedFiles::read(files.into_iter().collect())?)
    }
}

/// An enum as a tag and its variant's fields, in order.
macro_rules! tagged {
    ($name:ident { $($tag:literal $variant:ident { $($field:ident),* })* }) => {
        impl Wire for $name {
            fn put(&self, out: &mut dyn FnMut(&[u8])) {
                match self {
                    $($name::$variant { $($field),* } => {
                        out(&[$tag]);
                        $($field.put(out);)*
                    })*
                }
            }
            fn get(body: &mut Fields) -> Result<Self> {
                Ok(match body.tag()? {
                    $($tag => $name::$variant { $($field: Wire::get(body)?),* },)*
                    tag => bail!("a frame names an unknown {} {tag}", stringify!($name)),
                })
            }
        }
    };
}

tagged!(VaultField { 1 Summary {} 2 Entry {} 3 RepoName {} });

tagged!(CryptOp {
    1 SealFact { id, scope, content }
    2 OpenFact { id, content }
    3 SealSkill { scope, name, version, files }
    4 OpenSkill { scope, name, version, files }
    5 SealVault { id, field, text }
    6 OpenVault { id, field, text }
    7 RowScope { scope, kid }
});

tagged!(CryptOut {
    1 Fact { scope, content, content_hash }
    2 Skill { scope, files, content_hash }
    3 RowScope { scope }
    4 Sealed { text }
    5 Opened { text }
    6 Files { files }
    7 Unopened { why }
});

/// The `astation_id` and ops of a request frame's body.
pub(crate) fn decode_crypt(head: Head, body: &[u8]) -> Result<(String, Vec<CryptOp>)> {
    let mut body = Fields(body);
    let astation_id = String::get(&mut body)?;
    let ops = (0..head.count)
        .map(|_| CryptOp::get(&mut body))
        .collect::<Result<_>>()?;
    body.end()?;
    Ok((astation_id, ops))
}

/// `results` as a reply frame.
pub(crate) fn crypted_reply(results: &[CryptOut]) -> SecretBytes {
    let put = |out: &mut dyn FnMut(&[u8])| results.iter().for_each(|result| result.put(out));
    framed(REPLY_CRYPTED, results.len(), put).into_secret()
}

/// A JSON response (a refusal) as a reply frame.
pub(crate) fn json_reply(json: &[u8]) -> SecretBytes {
    let mut out = frame(REPLY_JSON, 0, json.len());
    out.append(json);
    out.into_secret()
}

/// The results of a `REPLY_CRYPTED` body.
pub(crate) fn decode_crypted(head: Head, body: &[u8]) -> Result<Vec<CryptOut>> {
    let mut body = Fields(body);
    let results = (0..head.count)
        .map(|_| CryptOut::get(&mut body))
        .collect::<Result<_>>()?;
    body.end()?;
    Ok(results)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::model::Skill;
    use crate::memory::test_rows::{open_op, repo_op, seal_op, seal_skill};

    fn head_of(frame: &[u8]) -> [u8; HEADER] {
        frame[..HEADER].try_into().unwrap()
    }

    /// An op of each kind, with a scope of each kind and a file that isn't
    /// text.
    fn mixed_ops() -> Vec<CryptOp> {
        let sealed = seal_skill(skill());
        let project = "3f2b1c9e-8a4d-4f6b-9c1e-2d3a4b5c6d7e";
        vec![
            CryptOp::SealFact {
                id: "mem-1".into(),
                scope: Scope::Project(project.into()),
                content: Zeroizing::new("SECRET fact".into()),
            },
            CryptOp::OpenFact {
                id: "mem-1".into(),
                content: "e1.0123abcd.AAAA".into(),
            },
            CryptOp::SealSkill {
                scope: Scope::Host("m1".into()),
                name: "demo".into(),
                version: u64::MAX,
                files: vec![SkillFile {
                    path: Zeroizing::new("a.bin".into()),
                    bytes: Zeroizing::new(b"\x00\xff bytes".to_vec()),
                }],
            },
            CryptOp::OpenSkill {
                scope: sealed.scope,
                name: "demo".into(),
                version: 2,
                files: sealed.files,
            },
            seal_op("", ""),
            open_op("v-1", "e1.0123abcd.AAAA"),
            repo_op("github.com/agora/atem", None),
            repo_op("github.com/agora/atem", Some("89abcdef")),
        ]
    }

    fn skill() -> Skill {
        let files = [
            ("SKILL.md".to_string(), b"# hi".to_vec()),
            ("empty".into(), Vec::new()),
        ];
        Skill {
            scope: Scope::Repo("github.com/agora/atem".into()),
            name: "demo".into(),
            version: 2,
            files: files.into(),
            content_hash: String::new(),
            source_agent: "cli".into(),
            source_machine: "m1".into(),
            created_at: 1,
            deleted: false,
            seq: 0,
        }
    }

    #[test]
    fn a_request_frame_carries_every_op_raw_and_exactly_sized() {
        let ops = mixed_ops();
        let frame = crypt_request("astation-1", &ops).unwrap();
        // Raw: the plain bytes are in the frame as they are, never base64.
        assert!(frame.windows(8).any(|w| w == b"\x00\xff bytes"));
        let head = request_head(&head_of(&frame)).unwrap();
        assert_eq!((head.kind, head.count), (REQUEST_CRYPT, ops.len()));
        assert_eq!(HEADER + head.len, frame.len(), "one allocation of its size");
        let (astation, back) = decode_crypt(head, &frame[HEADER..]).unwrap();
        assert_eq!(astation, "astation-1");
        assert!(crypt_request("astation-1", &back).unwrap()[..] == frame[..]);
        assert!(
            matches!(&back[2], CryptOp::SealSkill { files, .. } if *files[0].bytes == b"\x00\xff bytes")
        );
        assert!(matches!(&back[7], CryptOp::RowScope { kid: Some(kid), .. } if kid == "89abcdef"));
    }

    #[test]
    fn a_reply_frame_carries_every_result() {
        let sealed = seal_skill(skill());
        let results = vec![
            CryptOut::Fact {
                scope: RowScope::for_host("m1").unwrap(),
                content: "e1.0123abcd.AAAA".into(),
                content_hash: "h1.0123abcd.00".into(),
            },
            CryptOut::Skill {
                scope: sealed.scope.clone(),
                files: sealed.files,
                content_hash: sealed.content_hash,
            },
            CryptOut::RowScope {
                scope: sealed.scope,
            },
            CryptOut::Sealed {
                text: String::new(),
            },
            CryptOut::Opened {
                text: Zeroizing::new("opened".into()),
            },
            CryptOut::Files {
                files: vec![SkillFile {
                    path: Zeroizing::new("a.bin".into()),
                    bytes: Zeroizing::new(b"\x00\xff".to_vec()),
                }],
            },
            CryptOut::Unopened { why: "why".into() },
        ];
        let count = results.len();
        let frame = crypted_reply(&results);
        let head = reply_head(&head_of(&frame), count).unwrap();
        assert_eq!(HEADER + head.len, frame.len());
        let back = decode_crypted(head, &frame[HEADER..]).unwrap();
        assert!(crypted_reply(&back)[..] == frame[..]);
        assert!(matches!(&back[5], CryptOut::Files { files } if *files[0].bytes == b"\x00\xff"));
        // A reply to another count, or of another kind, is refused.
        assert!(reply_head(&head_of(&frame), count - 1).is_err());
        let refusal = json_reply(br#"{"v":2,"ok":false,"error":"locked"}"#);
        let head = reply_head(&head_of(&refusal), 4).unwrap();
        assert_eq!((head.kind, head.count), (REPLY_JSON, 0));
        assert_eq!(
            &refusal[HEADER..],
            br#"{"v":2,"ok":false,"error":"locked"}"#
        );
    }

    #[test]
    fn the_bounds_are_the_batches_encryption_contexts_make() {
        // Two seals, the last of a length that makes the body `len` bytes.
        let batch = |len: usize| {
            let short = crypt_request("a", &[seal_op("r", "x"), seal_op("r", "")]).unwrap();
            let text = "x".repeat(len - (short.len() - HEADER));
            [seal_op("r", "x"), seal_op("r", &text)]
        };
        let frame = crypt_request("a", &batch(2 << 20)).unwrap();
        assert_eq!(frame.len() - HEADER, 2 << 20, "exactly at the limit");
        let head = request_head(&head_of(&frame)).unwrap();
        assert_eq!(decode_crypt(head, &frame[HEADER..]).unwrap().1.len(), 2);
        // One byte more, or one op more than 1,024, is refused.
        assert!(crypt_request("a", &batch((2 << 20) + 1)).is_err());
        let ops = |n: usize| (0..n).map(|_| seal_op("r", "x")).collect::<Vec<_>>();
        assert!(crypt_request("a", &ops(1024)).is_ok());
        assert!(crypt_request("a", &ops(1025)).is_err());
        assert!(crypt_request("a", &[]).is_err(), "no empty frame");
        // One op alone may be bigger, up to 6 MiB.
        let alone = |len: usize| {
            let short = crypt_request("a", &[seal_op("r", "")]).unwrap();
            crypt_request(
                "a",
                &[seal_op("r", &"x".repeat(len - (short.len() - HEADER)))],
            )
        };
        let frame = alone(6 << 20).unwrap();
        assert_eq!(frame.len() - HEADER, 6 << 20);
        let head = request_head(&head_of(&frame)).unwrap();
        assert!(decode_crypt(head, &frame[HEADER..]).is_ok());
        assert!(alone((6 << 20) + 1).is_err());
    }

    /// A header with these fields.
    fn header(kind: u8, count: u32, len: u32) -> [u8; HEADER] {
        let mut head = [0u8; HEADER];
        head[0] = MAGIC;
        head[1] = kind;
        head[2..6].copy_from_slice(&count.to_le_bytes());
        head[6..10].copy_from_slice(&len.to_le_bytes());
        head
    }

    #[test]
    fn a_header_out_of_bounds_is_refused_before_anything_is_allocated() {
        assert!(request_head(&header(REQUEST_CRYPT, 1, 6 << 20)).is_ok());
        assert!(request_head(&header(REQUEST_CRYPT, 2, 2 << 20)).is_ok());
        for (kind, count, len) in [
            (REQUEST_CRYPT, 0, 0),
            (REQUEST_CRYPT, 1025, 100),
            (REQUEST_CRYPT, 1, (6 << 20) + 1),
            (REQUEST_CRYPT, 2, (2 << 20) + 1),
            (REQUEST_CRYPT, u32::MAX, u32::MAX),
            (REQUEST_CRYPT, 1, u32::MAX),
            (0, 1, 10),
            (2, 1, 10),
            (0xFF, 1, 10),
        ] {
            assert!(
                request_head(&header(kind, count, len)).is_err(),
                "{kind} {count} {len}"
            );
        }
        let mut not_magic = header(REQUEST_CRYPT, 1, 10);
        not_magic[0] = b'{';
        assert!(request_head(&not_magic).is_err());
        assert!(reply_head(&header(REPLY_CRYPTED, 1, (12 << 20) + 1), 1).is_err());
        assert!(reply_head(&header(REPLY_JSON, 1, 10), 1).is_err());
        assert!(reply_head(&header(3, 1, 10), 1).is_err());
    }

    #[test]
    fn every_truncation_of_a_body_is_refused_without_a_panic() {
        let frame = crypt_request("astation-1", &mixed_ops()).unwrap();
        let head = request_head(&head_of(&frame)).unwrap();
        let body = &frame[HEADER..];
        for cut in 0..body.len() {
            assert!(decode_crypt(head, &body[..cut]).is_err(), "cut at {cut}");
        }
        let mut longer = body.to_vec();
        longer.push(0);
        assert!(decode_crypt(head, &longer).is_err(), "a byte past the end");
        let reply = crypted_reply(&[
            CryptOut::Sealed {
                text: "e1.x".into(),
            },
            CryptOut::Opened {
                text: Zeroizing::new("hi".into()),
            },
        ]);
        let head = reply_head(&head_of(&reply), 2).unwrap();
        for cut in 0..reply.len() - HEADER {
            assert!(decode_crypted(head, &reply[HEADER..HEADER + cut]).is_err());
        }
    }

    #[test]
    fn wrong_lengths_tags_and_counts_are_refused() {
        let frame = crypt_request("a", &[seal_op("r", "plain")]).unwrap();
        let head = request_head(&head_of(&frame)).unwrap();
        let body = frame[HEADER..].to_vec();
        // The astation id's length is 4 bytes at the start of the body.
        let mut long_field = body.clone();
        long_field[0..4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(decode_crypt(head, &long_field).is_err());
        let mut tag = body.clone();
        tag[5] = 9;
        let error = decode_crypt(head, &tag).err().unwrap();
        assert!(error.to_string().contains("unknown CryptOp 9"), "{error}");
        // The header names two ops, the body holds one.
        let two = Head { count: 2, ..head };
        assert!(decode_crypt(two, &body).is_err());
        // Not UTF-8 where a name goes.
        let mut name = body.clone();
        name[4] = 0xFF;
        assert!(decode_crypt(head, &name).is_err());
        let reply = crypted_reply(&[CryptOut::Sealed { text: "e1".into() }]);
        let mut bad = reply[HEADER..].to_vec();
        bad[0] = 99;
        let head = reply_head(&head_of(&reply), 1).unwrap();
        assert!(decode_crypted(head, &bad).is_err());
    }

    #[test]
    fn random_bytes_never_panic_the_parsers() {
        // xorshift64: no dependency, the same bytes every run.
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let valid = crypt_request("astation-1", &mixed_ops()).unwrap();
        for round in 0..20_000 {
            let len = (next() % 160) as usize;
            let mut bytes: Vec<u8> = if round % 2 == 0 {
                (0..len).map(|_| next() as u8).collect()
            } else {
                // A valid frame with a few bytes changed.
                let mut bytes = valid.to_vec();
                for _ in 0..1 + next() % 3 {
                    let at = (next() as usize) % bytes.len();
                    bytes[at] = next() as u8;
                }
                bytes
            };
            bytes.resize(bytes.len().max(HEADER), 0);
            let head = head_of(&bytes);
            if let Ok(head) = request_head(&head) {
                let body = &bytes[HEADER..];
                let _ = decode_crypt(head, &body[..body.len().min(head.len)]);
            }
            let count = (next() % 4) as usize;
            if let Ok(head) = reply_head(&head, count) {
                let body = &bytes[HEADER..];
                let _ = decode_crypted(head, &body[..body.len().min(head.len)]);
            }
            let any = Head {
                kind: REQUEST_CRYPT,
                count: 1 + (next() % 8) as usize,
                len: bytes.len(),
            };
            let _ = decode_crypt(any, &bytes);
            let _ = decode_crypted(any, &bytes);
        }
    }
}
