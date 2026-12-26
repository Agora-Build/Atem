//! A P-256 signing key of this machine's TPM 2.0, over the TPM's own command
//! stream. The key is a primary key: the TPM derives it from its owner seed
//! and [`template`], so the same machine always has the same key and no file
//! holds anything. The kernel's resource manager (`/dev/tpmrm0`) drops the
//! loaded key when the device is closed.
use std::fs::File;
use std::io::{self, Read, Write};

use sha2::{Digest, Sha256};

const DEVICE: &str = "/dev/tpmrm0";
const CREATE_PRIMARY: u32 = 0x131;
const SIGN: u32 = 0x15D;
const OWNER: u32 = 0x4000_0001;
const SESSIONS: u16 = 0x8002;
const ECDSA: u16 = 0x0018;
const SHA256: u16 = 0x000B;
const NULL: u16 = 0x0010;

/// This machine's key: its public half, SEC1 uncompressed. An error where the
/// device doesn't open for this user or the TPM gives no such key.
pub fn public() -> io::Result<[u8; 65]> {
    key(&mut open()?).map(|key| key.public)
}

/// `r‖s` by this machine's key over the SHA-256 of `message`.
pub fn sign(message: &[u8]) -> io::Result<[u8; 64]> {
    let mut tpm = open()?;
    let key = key(&mut tpm)?;
    signature(&mut tpm, &key, &Sha256::digest(message).into())
}

fn open() -> io::Result<File> {
    File::options().read(true).write(true).open(DEVICE)
}

/// One password session with an empty password.
fn password() -> Vec<u8> {
    let mut out = 9u32.to_be_bytes().to_vec();
    out.extend(0x4000_0009u32.to_be_bytes()); // TPM_RS_PW
    out.extend([0; 5]); // no nonce, no attributes, no password
    out
}

/// The key's template (TPMT_PUBLIC): ECC P-256, ECDSA with SHA-256; fixedTPM,
/// fixedParent, sensitiveDataOrigin, userWithAuth, noDA, sign.
fn template() -> Vec<u8> {
    let mut t = Vec::new();
    t.extend(0x0023u16.to_be_bytes()); // TPM_ALG_ECC
    t.extend(SHA256.to_be_bytes()); // the name's hash
    t.extend(0x0004_0472u32.to_be_bytes());
    t.extend(0u16.to_be_bytes()); // no policy
    t.extend(NULL.to_be_bytes()); // no symmetric cipher
    t.extend(ECDSA.to_be_bytes());
    t.extend(SHA256.to_be_bytes());
    t.extend(0x0003u16.to_be_bytes()); // TPM_ECC_NIST_P256
    t.extend(NULL.to_be_bytes()); // no KDF
    t.extend([0; 4]); // an empty unique point
    t
}

fn bad(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what.to_string())
}

/// Reads big-endian fields from a response.
struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn take(&mut self, n: usize) -> io::Result<&'a [u8]> {
        let (head, rest) = self
            .0
            .split_at_checked(n)
            .ok_or_else(|| bad("a short TPM response"))?;
        self.0 = rest;
        Ok(head)
    }

    fn u16(&mut self) -> io::Result<u16> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().expect("2")))
    }

    fn u32(&mut self) -> io::Result<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().expect("4")))
    }

    fn sized(&mut self) -> io::Result<&'a [u8]> {
        let n = self.u16()? as usize;
        self.take(n)
    }

    /// A coordinate or a signature half in 32 bytes: a TPM may drop leading
    /// zeros.
    fn number(&mut self) -> io::Result<[u8; 32]> {
        let value = self.sized()?;
        let start = 32usize
            .checked_sub(value.len())
            .ok_or_else(|| bad("a TPM number over 32 bytes"))?;
        let mut out = [0; 32];
        out[start..].copy_from_slice(value);
        Ok(out)
    }
}

/// Sends one command with sessions and returns the body of its answer.
fn call(tpm: &mut (impl Read + Write), code: u32, body: &[u8]) -> io::Result<Vec<u8>> {
    let mut command = SESSIONS.to_be_bytes().to_vec();
    command.extend((body.len() as u32 + 10).to_be_bytes());
    command.extend(code.to_be_bytes());
    command.extend(body);
    tpm.write_all(&command)?;
    let mut answer = vec![0u8; 4096];
    let n = tpm.read(&mut answer)?;
    let mut fields = Fields(&answer[..n]);
    fields.u16()?;
    if fields.u32()? as usize != n {
        return Err(bad("a TPM response of another length"));
    }
    match fields.u32()? {
        0 => Ok(fields.0.to_vec()),
        code => Err(bad(&format!("TPM error {code:#x}"))),
    }
}

struct Key {
    handle: u32,
    public: [u8; 65],
}

fn key(tpm: &mut (impl Read + Write)) -> io::Result<Key> {
    let mut body = OWNER.to_be_bytes().to_vec();
    body.extend(password());
    body.extend([0, 4, 0, 0, 0, 0]); // no password, no data of ours
    let template = template();
    body.extend((template.len() as u16).to_be_bytes());
    body.extend(&template);
    body.extend([0; 6]); // no outside info, no PCRs
    let answer = call(tpm, CREATE_PRIMARY, &body)?;
    let mut fields = Fields(&answer);
    let handle = fields.u32()?;
    fields.u32()?; // the parameters' size
    let mut made = Fields(fields.sized()?);
    let before_point = template.len() - 4;
    if made.take(before_point)? != &template[..before_point] {
        return Err(bad("the TPM made another kind of key"));
    }
    let mut public = [4; 65];
    public[1..33].copy_from_slice(&made.number()?);
    public[33..].copy_from_slice(&made.number()?);
    Ok(Key { handle, public })
}

fn signature(tpm: &mut (impl Read + Write), key: &Key, digest: &[u8; 32]) -> io::Result<[u8; 64]> {
    let mut body = key.handle.to_be_bytes().to_vec();
    body.extend(password());
    body.extend([0, 32]);
    body.extend(digest);
    body.extend(NULL.to_be_bytes()); // the key's own scheme
    body.extend(0x8024u16.to_be_bytes()); // no ticket: the digest is ours
    body.extend(0x4000_0007u32.to_be_bytes());
    body.extend([0, 0]);
    let answer = call(tpm, SIGN, &body)?;
    let mut fields = Fields(&answer);
    fields.u32()?; // the parameters' size
    if (fields.u16()?, fields.u16()?) != (ECDSA, SHA256) {
        return Err(bad("the TPM signed another way"));
    }
    let mut out = [0; 64];
    out[..32].copy_from_slice(&fields.number()?);
    out[32..].copy_from_slice(&fields.number()?);
    Ok(out)
}

/// Against a small TPM in the test. No test opens the machine's.
#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::hazmat::PrehashVerifier;
    use p256::ecdsa::{Signature, SigningKey, signature::hazmat::PrehashSigner};

    const HANDLE: u32 = 0x8000_0000;

    /// Reads one command and answers it, as `/dev/tpmrm0` does: a number
    /// without its leading zeros, as a TPM may send it.
    struct Fake {
        key: SigningKey,
        commands: Vec<Vec<u8>>,
        /// In place of the answer it would give.
        instead: Option<Vec<u8>>,
    }

    impl Fake {
        fn new() -> Fake {
            Fake {
                key: SigningKey::from_bytes(&[7; 32].into()).unwrap(),
                commands: Vec::new(),
                instead: None,
            }
        }

        fn answer(&self) -> Vec<u8> {
            let command = self.commands.last().expect("a command");
            let code = u32::from_be_bytes(command[6..10].try_into().unwrap());
            let mut out = Vec::new();
            let mut parameters = Vec::new();
            match code {
                CREATE_PRIMARY => {
                    out.extend(HANDLE.to_be_bytes());
                    let point = self.key.verifying_key().to_encoded_point(false);
                    let mut public = template();
                    public.truncate(public.len() - 4);
                    public.extend(short(point.x().unwrap()));
                    public.extend(short(point.y().unwrap()));
                    parameters.extend((public.len() as u16).to_be_bytes());
                    parameters.extend(public);
                    // The creation data, its hash, its ticket and the name,
                    // which Atem doesn't read.
                    parameters.extend([0; 12]);
                }
                SIGN => {
                    let digest = &command[command.len() - 42..command.len() - 10];
                    let signed: Signature = self.key.sign_prehash(digest).unwrap();
                    parameters.extend(ECDSA.to_be_bytes());
                    parameters.extend(SHA256.to_be_bytes());
                    parameters.extend(short(&signed.r().to_bytes()));
                    parameters.extend(short(&signed.s().to_bytes()));
                }
                code => panic!("command {code:#x}"),
            }
            out.extend((parameters.len() as u32).to_be_bytes());
            out.extend(parameters);
            out.extend([0, 0, 1, 0, 0]); // the session's answer
            response(0, &out)
        }
    }

    /// A number as a TPM2B, its leading zeros dropped.
    fn short(number: &[u8]) -> Vec<u8> {
        let zeros = number.iter().take_while(|b| **b == 0).count();
        let mut out = ((number.len() - zeros) as u16).to_be_bytes().to_vec();
        out.extend(&number[zeros..]);
        out
    }

    fn response(code: u32, body: &[u8]) -> Vec<u8> {
        let mut out = SESSIONS.to_be_bytes().to_vec();
        out.extend((body.len() as u32 + 10).to_be_bytes());
        out.extend(code.to_be_bytes());
        out.extend(body);
        out
    }

    impl Write for Fake {
        fn write(&mut self, command: &[u8]) -> io::Result<usize> {
            self.commands.push(command.to_vec());
            Ok(command.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Read for Fake {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            let answer = self.instead.clone().unwrap_or_else(|| self.answer());
            out[..answer.len()].copy_from_slice(&answer);
            Ok(answer.len())
        }
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// The commands the trial sent to a software TPM (swtpm), byte for byte:
    /// another template would be another key.
    #[test]
    fn the_commands_are_exactly_these() {
        let mut tpm = Fake::new();
        let made = key(&mut tpm).unwrap();
        signature(&mut tpm, &made, &[0xab; 32]).unwrap();
        let session = "00000009400000090000000000";
        let template = "0023000b0004047200000010 0018000b0003001000000000".replace(' ', "");
        let create = format!(
            "80020000004100000131{}{session}{}{}{template}{}",
            "40000001", "000400000000", "0018", "000000000000"
        );
        assert_eq!(create.len() / 2, 0x41);
        assert_eq!(hex(&tpm.commands[0]), create);
        let sign = format!(
            "8002000000470000015d{}{session}{}{}{}{}",
            "80000000",
            "0020",
            "ab".repeat(32),
            "0010",
            "8024400000070000"
        );
        assert_eq!(sign.len() / 2, 0x47);
        assert_eq!(hex(&tpm.commands[1]), sign);
        assert_eq!(tpm.commands.len(), 2);
    }

    #[test]
    fn the_key_and_its_signatures_are_the_tpms() {
        let mut tpm = Fake::new();
        let made = key(&mut tpm).unwrap();
        let public = *tpm.key.verifying_key();
        assert_eq!(made.handle, HANDLE);
        assert_eq!(
            made.public[..],
            *public.to_encoded_point(false).as_bytes(),
            "SEC1, uncompressed"
        );
        // Until both halves came without a leading zero byte once.
        let mut padded = [false; 2];
        for n in 0u32.. {
            let digest: [u8; 32] = Sha256::digest(n.to_be_bytes()).into();
            let signed = signature(&mut tpm, &made, &digest).unwrap();
            for (half, padded) in padded.iter_mut().enumerate() {
                if signed[half * 32] == 0 {
                    *padded = true;
                }
            }
            if n == 0 || signed[0] == 0 || signed[32] == 0 {
                let signed = Signature::from_slice(&signed).unwrap();
                public.verify_prehash(&digest, &signed).unwrap();
            }
            if padded == [true; 2] {
                break;
            }
        }
    }

    #[test]
    fn an_answer_that_is_no_key_is_an_error() {
        let mut tpm = Fake::new();
        let refused = |tpm: &mut Fake, answer: Vec<u8>| {
            tpm.instead = Some(answer);
            key(tpm).err().expect("no key").to_string()
        };
        // TPM_RC_AUTH_FAIL for the owner hierarchy: it has a password.
        assert_eq!(refused(&mut tpm, response(0x9a2, &[])), "TPM error 0x9a2");
        assert_eq!(refused(&mut tpm, Vec::new()), "a short TPM response");
        tpm.instead = None;
        key(&mut tpm).unwrap();
        let whole = tpm.answer();
        let cut = |n: usize| response(0, &whole[10..n]);
        assert_eq!(refused(&mut tpm, cut(60)), "a short TPM response");
        let cut_off = whole[..60].to_vec();
        assert_eq!(
            refused(&mut tpm, cut_off),
            "a TPM response of another length"
        );
        let mut other = whole.clone();
        other[20] ^= 1; // the made key's type
        assert_eq!(refused(&mut tpm, other), "the TPM made another kind of key");
    }

    #[test]
    fn an_answer_that_is_no_signature_is_an_error() {
        let mut tpm = Fake::new();
        let made = key(&mut tpm).unwrap();
        let mut refused = |answer: Vec<u8>| {
            tpm.instead = Some(answer);
            let signed = signature(&mut tpm, &made, &[1; 32]);
            signed.expect_err("no signature").to_string()
        };
        assert_eq!(refused(response(0x0921, &[])), "TPM error 0x921");
        let with = |body: &[u8]| {
            let mut out = (body.len() as u32).to_be_bytes().to_vec();
            out.extend(body);
            response(0, &out)
        };
        assert_eq!(
            refused(with(&[0, 0x18, 0, 0x0b, 0, 32, 1, 2])),
            "a short TPM response"
        );
        assert_eq!(
            refused(with(&[0, 0x14, 0, 0x0b])),
            "the TPM signed another way"
        );
        let long = [vec![0, 0x18, 0, 0x0b, 0, 33], vec![1; 33]].concat();
        assert_eq!(refused(with(&long)), "a TPM number over 32 bytes");
    }
}
