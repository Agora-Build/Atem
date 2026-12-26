//! The proof that this host runs on the machine it was paired on
//! (designs/credentials.md, "The machine proof"). A pairing registers the
//! first kind the machine has ([`register`]): a key in a Mac's Secure
//! Enclave, a key in a Linux machine's TPM 2.0, else a fingerprint. Every
//! unlock proves it ([`prove`]) for the `machine` of the host's own
//! `add_host`, and a custodian checks it.
mod enclave;
mod fingerprint;
mod tpm;

use atem_client::custody::unlock::MachineProof;
use atem_client::domain::SigningInput;
use atem_client::keys::{Alg, PublicKey};
use atem_client::membership::Machine;

use crate::paths::PairingPaths;
use crate::runtime::test_hooks::fingerprint_only;

/// What a pairing reveals of this machine.
pub struct Registered {
    pub machine: Machine,
    /// The Secure Enclave key's blob, kept as `pairing/enclave_key` with the
    /// pin. The other kinds keep nothing.
    pub enclave_key: Option<Vec<u8>>,
}

/// The first kind this machine has. A Secure Enclave makes a new key each
/// time.
pub fn register(pairing: &PairingPaths) -> Registered {
    let hardware = if fingerprint_only(pairing.dir()) {
        Err("a test".into())
    } else {
        by_hardware()
    };
    match hardware {
        Ok(registered) => registered,
        Err(why) => {
            eprintln!("atem runtime: machine proof: a fingerprint, no hardware key ({why})");
            Registered {
                machine: Machine::Fingerprint {
                    value: fingerprint::value(),
                },
                enclave_key: None,
            }
        }
    }
}

fn by_hardware() -> Result<Registered, String> {
    let key = |public: [u8; 65]| {
        PublicKey::new(Alg::P256, &public).map_err(|error| format!("its public half: {error}"))
    };
    if cfg!(target_os = "macos") {
        let (blob, public) = enclave::make()?;
        return Ok(Registered {
            machine: Machine::SecureEnclave { key: key(public)? },
            enclave_key: Some(blob),
        });
    }
    let public = tpm::public().map_err(|error| format!("no usable TPM 2.0: {error}"))?;
    Ok(Registered {
        machine: Machine::Tpm2 { key: key(public)? },
        enclave_key: None,
    })
}

/// This machine's proof of `machine`'s kind, over `input`
/// (`machine_proof_input`). It takes up to a second with a hardware key.
/// `Err` says why there is none.
pub fn prove(
    machine: &Machine,
    pairing: &PairingPaths,
    input: &SigningInput,
) -> Result<MachineProof, String> {
    let signature = match machine {
        Machine::Fingerprint { .. } => {
            return Ok(MachineProof::Fingerprint {
                value: fingerprint::value(),
            });
        }
        _ if fingerprint_only(pairing.dir()) => return Err("a test has no hardware key".into()),
        Machine::SecureEnclave { .. } => by_enclave(pairing, input)?,
        Machine::Tpm2 { .. } => {
            tpm::sign(input.as_bytes()).map_err(|error| format!("the TPM: {error}"))?
        }
    };
    MachineProof::signed(machine.kind(), &signature).map_err(|_| "a bad signature".into())
}

fn by_enclave(pairing: &PairingPaths, input: &SigningInput) -> Result<[u8; 64], String> {
    enclave::sign(&kept_blob(pairing)?, input.as_bytes())
}

/// The Secure Enclave key's blob that this host's pin keeps.
pub fn kept_blob(pairing: &PairingPaths) -> Result<Vec<u8>, String> {
    std::fs::read(&pairing.enclave_key)
        .map_err(|error| format!("{}: {error}", pairing.enclave_key.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use atem_client::custody::unlock::machine_proof_input;
    use atem_client::encoding::Hash32;

    fn pairing(dir: &std::path::Path) -> PairingPaths {
        crate::paths::ProfilePaths::in_dir(dir).pairing
    }

    /// A test registers a fingerprint whatever its machine has, and proves
    /// it with the same value. A list that names a hardware key gets no
    /// proof.
    #[test]
    fn a_test_registers_and_proves_a_fingerprint() {
        let dir = tempfile::tempdir().unwrap();
        let pairing = pairing(dir.path());
        let registered = register(&pairing);
        let Machine::Fingerprint { value } = registered.machine else {
            panic!("{:?}", registered.machine);
        };
        assert!(registered.enclave_key.is_none());
        let input = machine_proof_input("acct", "host-1", &Hash32([1; 32]));
        assert_eq!(
            prove(&registered.machine, &pairing, &input),
            Ok(MachineProof::Fingerprint { value })
        );
        let mut g = [0; 65];
        g.copy_from_slice(
            p256::ecdsa::SigningKey::from_bytes(&[5; 32].into())
                .unwrap()
                .verifying_key()
                .to_encoded_point(false)
                .as_bytes(),
        );
        let key = PublicKey::new(Alg::P256, &g).unwrap();
        for machine in [
            Machine::Tpm2 { key: key.clone() },
            Machine::SecureEnclave { key },
        ] {
            let error = prove(&machine, &pairing, &input).unwrap_err();
            assert_eq!(error, "a test has no hardware key");
        }
    }

    /// One real key: made, its blob kept in a file, and a signature by it
    /// that verifies with the public half a pairing would register.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_macs_enclave_key_signs_from_its_blob() {
        let made = match by_hardware() {
            Err(why) if why == enclave::NONE => {
                eprintln!("skipped: {why}");
                return;
            }
            made => made.unwrap_or_else(|why| panic!("{why}")),
        };
        let Machine::SecureEnclave { key } = &made.machine else {
            panic!("{:?}", made.machine);
        };
        let dir = tempfile::tempdir().unwrap();
        let pairing = pairing(dir.path());
        let input = machine_proof_input("acct", "host-1", &Hash32([1; 32]));
        assert!(by_enclave(&pairing, &input).is_err(), "no blob");
        std::fs::create_dir_all(pairing.dir()).unwrap();
        std::fs::write(&pairing.enclave_key, made.enclave_key.unwrap()).unwrap();
        let signature = by_enclave(&pairing, &input).unwrap();
        let proof = MachineProof::signed(made.machine.kind(), &signature).unwrap();
        let MachineProof::SecureEnclave { sig } = proof else {
            panic!("{proof:?}");
        };
        key.verify(&input, &sig).unwrap();
        let other = machine_proof_input("acct", "host-2", &Hash32([1; 32]));
        assert!(key.verify(&other, &sig).is_err());
        // A blob that isn't one.
        std::fs::write(&pairing.enclave_key, b"another").unwrap();
        assert!(by_enclave(&pairing, &input).is_err());
    }
}
