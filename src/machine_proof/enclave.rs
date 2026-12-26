//! A P-256 signing key of this Mac's Secure Enclave, by `enclave.swift`
//! (`build.rs` compiles it, for macOS only). The key never leaves the
//! Enclave: the blob Atem keeps opens in this one alone.

/// Why a Mac without an Enclave (an Intel one with no T2 chip, a virtual
/// machine) makes no key.
#[cfg(target_os = "macos")]
pub const NONE: &str = "this Mac has no Secure Enclave";

#[cfg(target_os = "macos")]
mod mac {
    use super::NONE;

    unsafe extern "C" {
        fn atem_enclave_make(blob: *mut u8, capacity: isize, public: *mut u8) -> isize;
        fn atem_enclave_sign(
            blob: *const u8,
            blob_length: isize,
            message: *const u8,
            message_length: isize,
            signature: *mut u8,
        ) -> isize;
    }

    fn failure(result: isize, what: &str) -> String {
        match result {
            -1 => NONE.to_string(),
            _ => format!("the Secure Enclave {what}"),
        }
    }

    /// A new key: its blob and its public half, SEC1 uncompressed.
    pub fn make() -> Result<(Vec<u8>, [u8; 65]), String> {
        let (mut blob, mut public) = (vec![0u8; 4096], [0u8; 65]);
        // SAFETY: both buffers are valid for the lengths the call is given
        // or knows (65).
        let made = unsafe {
            atem_enclave_make(
                blob.as_mut_ptr(),
                blob.len() as isize,
                public.as_mut_ptr(),
            )
        };
        let length = usize::try_from(made).map_err(|_| failure(made, "made no key"))?;
        blob.truncate(length);
        Ok((blob, public))
    }

    /// `r‖s` by the key of `blob` over the SHA-256 of `message`.
    pub fn sign(blob: &[u8], message: &[u8]) -> Result<[u8; 64], String> {
        let mut signature = [0u8; 64];
        // SAFETY: the pointers are valid for the lengths beside them, and
        // `signature` for its 64 bytes.
        let signed = unsafe {
            atem_enclave_sign(
                blob.as_ptr(),
                blob.len() as isize,
                message.as_ptr(),
                message.len() as isize,
                signature.as_mut_ptr(),
            )
        };
        if signed != 0 {
            return Err(failure(signed, "didn't sign with this host's key"));
        }
        Ok(signature)
    }
}

#[cfg(target_os = "macos")]
pub use mac::{make, sign};

#[cfg(not(target_os = "macos"))]
pub fn make() -> Result<(Vec<u8>, [u8; 65]), String> {
    Err("this machine isn't a Mac".into())
}

#[cfg(not(target_os = "macos"))]
pub fn sign(_blob: &[u8], _message: &[u8]) -> Result<[u8; 64], String> {
    Err("this machine isn't a Mac".into())
}
