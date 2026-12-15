//! The checks across statements of one read (e2e-encryption.md "Reading",
//! steps 2 to 6; "Floors"). The host's read path runs them with its
//! Station fetches between; a manager runs the same ones over what the
//! Station offers before it builds on it ("Writing": it never builds on a
//! state below its own floor). [`check_read`] runs them all over one read's
//! statements at hand, as the vectors' whole reads do.
//!
//! In order:
//! 1. this read's grants ([`ReadGrants`]), each verified (a bad one is
//!    ignored), each accepted one's `dir_counter` raising the floor; the
//!    grant set of a read is exactly the verified grants its response
//!    carried;
//! 2. the directory ([`check_directory`]): verified, then the floor rule;
//!    the floor becomes its counter and hash before anything else of it is
//!    used;
//! 3. this read's index grant at the directory's `index_kid`, and its scope
//!    grant at the kid the directory pins for the scope (an older kid's
//!    grant counts as none): `no_grant`, exit 3;
//! 4. the manifest ([`check_manifest`]): verified, its `scope_hmac` the one
//!    asked for, and its counter, SHA-256 and kid exactly the directory's
//!    pin; a manifest above the pin (a write landed between two requests)
//!    asks for the directory once more ([`ManifestPin::AbovePin`]);
//! 5. the row ([`check_row`]): verified with its value's `c1.` text, its
//!    `scope_hmac` and kid the manifest's, its `name_hmac`, `version` and
//!    `ct_hash` exactly the manifest's entry, and both `c1.` texts naming
//!    that kid with `ct_hash` and `name_ct_hash` the SHA-256 of the texts
//!    received.
use super::floor::Floor;
use super::statements::{Directory, DirectoryPin, GrantType, Manifest, Row};
use super::value::{C1, ct_hash};
use super::verify::{
    Device, VerifiedGrant, verify_directory, verify_grant, verify_manifest, verify_row,
};
use super::{CredResult, Refusal, RefusalClass};
use crate::encoding::Hash32;
use crate::membership::Membership;

/// A statement as received: its exact bytes and the 64-byte signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signed {
    pub statement: Vec<u8>,
    pub signature: Vec<u8>,
}

/// The verified grants of one read (a grant that fails is left out, with
/// its refusal).
#[derive(Debug, Clone, Default)]
pub struct ReadGrants {
    grants: Vec<VerifiedGrant>,
    ignored: Vec<Refusal>,
}

impl ReadGrants {
    /// Each of `grants` verified for `device` against `list`.
    pub fn verify(list: &Membership, device: &Device, grants: &[Signed]) -> ReadGrants {
        let mut out = ReadGrants::default();
        for g in grants {
            match verify_grant(list, device, &g.statement, &g.signature) {
                Ok(grant) => out.grants.push(grant),
                Err(refusal) => out.ignored.push(refusal),
            }
        }
        out
    }

    /// The accepted grants, in the order received.
    pub fn grants(&self) -> &[VerifiedGrant] {
        &self.grants
    }

    /// Why each ignored grant was refused.
    pub fn ignored(&self) -> &[Refusal] {
        &self.ignored
    }

    /// `floor` raised by every accepted grant's `dir_counter`.
    pub fn raise(&self, floor: Floor) -> CredResult<Floor> {
        self.grants
            .iter()
            .try_fold(floor, |f, g| f.after_grant(g.dir_counter))
    }

    /// This read's index grant for the directory's `index_kid`, or
    /// `no_grant` (exit 3: "this device has no credentials grant yet").
    pub fn index_grant(&self, directory: &VerifiedDirectory) -> CredResult<&VerifiedGrant> {
        self.grants
            .iter()
            .find(|g| g.grant_type == GrantType::Index && g.kid == directory.index_kid)
            .ok_or_else(|| {
                Refusal::new(
                    RefusalClass::NoGrant,
                    "no index grant for the directory's index_kid",
                )
            })
    }

    /// This read's grant of the scope `pin` names, at the kid it pins (an
    /// older kid's grant counts as none), or `no_grant` (exit 3).
    pub fn scope_grant(&self, pin: &DirectoryPin) -> CredResult<&VerifiedGrant> {
        self.grants
            .iter()
            .find(|g| {
                g.grant_type == GrantType::Scope
                    && g.scope_hmac == Some(pin.scope_hmac)
                    && g.kid == pin.kid
            })
            .ok_or_else(|| {
                Refusal::new(
                    RefusalClass::NoGrant,
                    "no grant for the scope at the kid the directory pins",
                )
            })
    }
}

/// A directory verified against the list and accepted against a floor:
/// only [`check_directory`] makes one, and only it pins manifests
/// ([`check_manifest`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedDirectory {
    directory: Directory,
    hash: Hash32,
}

impl VerifiedDirectory {
    pub fn directory(&self) -> &Directory {
        &self.directory
    }

    /// SHA-256 of its statement (what the floor recorded).
    pub fn hash(&self) -> Hash32 {
        self.hash
    }
}

impl std::ops::Deref for VerifiedDirectory {
    type Target = Directory;

    fn deref(&self) -> &Directory {
        &self.directory
    }
}

/// A manifest verified against the list and exactly its verified
/// directory's pin (counter, hash, kid): only [`check_manifest`] makes one,
/// and only it takes rows ([`check_row`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedManifest {
    manifest: Manifest,
}

impl PinnedManifest {
    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }
}

impl std::ops::Deref for PinnedManifest {
    type Target = Manifest;

    fn deref(&self) -> &Manifest {
        &self.manifest
    }
}

/// The directory verified against `list`, then against `floor`: the floor
/// after it (unchanged when refused) and the directory or the refusal.
pub fn check_directory(
    list: &Membership,
    floor: Floor,
    directory: &Signed,
) -> (Floor, CredResult<VerifiedDirectory>) {
    let d = match verify_directory(list, &directory.statement, &directory.signature) {
        Ok(d) => d,
        Err(r) => return (floor, Err(r)),
    };
    let hash = Hash32::of(&directory.statement);
    match floor.accept_directory(d.counter, hash) {
        Ok(next) => (next, Ok(VerifiedDirectory { directory: d, hash })),
        Err(r) => (floor, Err(r)),
    }
}

/// A verified manifest against the directory's pin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestPin {
    /// Exactly the pin (counter, hash, kid).
    Pinned(PinnedManifest),
    /// Above the pin's counter: fetch the directory once more and check the
    /// manifest against the new pin; still not its pin, exit 6.
    AbovePin(Manifest),
}

/// The manifest of `scope_hmac` verified against `list`, then against
/// `directory`'s pin of that scope.
pub fn check_manifest(
    list: &Membership,
    directory: &VerifiedDirectory,
    scope_hmac: &Hash32,
    manifest: &Signed,
) -> CredResult<ManifestPin> {
    let m = verify_manifest(list, &manifest.statement, &manifest.signature)?;
    if m.scope_hmac != *scope_hmac {
        return Err(Refusal::mismatch(
            "the manifest's scope_hmac isn't the scope asked for (not in the directory)",
        ));
    }
    let Some(pin) = directory.pin(scope_hmac) else {
        return Err(Refusal::mismatch(
            "the scope asked for isn't in the directory",
        ));
    };
    if m.counter > pin.manifest_counter {
        return Ok(ManifestPin::AbovePin(m));
    }
    if m.counter != pin.manifest_counter {
        return Err(Refusal::mismatch(
            "the manifest counter isn't the directory's pin",
        ));
    }
    if Hash32::of(&manifest.statement) != pin.manifest_hash {
        return Err(Refusal::mismatch(
            "the manifest's hash isn't the directory's pin",
        ));
    }
    if m.kid != pin.kid {
        return Err(Refusal::mismatch(
            "the manifest's kid isn't the directory's pin",
        ));
    }
    Ok(ManifestPin::Pinned(PinnedManifest { manifest: m }))
}

/// The row of `name_hmac` verified against `list` with its value's `c1.`
/// text, then against its pinned manifest's entry and kid, and its
/// display name's `c1.` text.
pub fn check_row(
    list: &Membership,
    manifest: &PinnedManifest,
    name_hmac: &Hash32,
    row: &Signed,
    value_c1: &str,
    name_c1: &str,
) -> CredResult<Row> {
    let Some(entry) = manifest.entry(name_hmac) else {
        return Err(Refusal::new(
            RefusalClass::NotListed,
            "the name isn't in its manifest",
        ));
    };
    let r = verify_row(list, &row.statement, &row.signature, Some(value_c1))?;
    if r.scope_hmac != manifest.scope_hmac {
        return Err(Refusal::mismatch(
            "the row's scope_hmac isn't its manifest's",
        ));
    }
    if r.name_hmac != *name_hmac || r.version != entry.version || r.ct_hash != entry.ct_hash {
        return Err(Refusal::mismatch("the row isn't its manifest entry"));
    }
    if r.kid != manifest.kid {
        return Err(Refusal::mismatch("the row's kid isn't its manifest's"));
    }
    if C1::parse(name_c1)?.kid() != r.kid {
        return Err(Refusal::mismatch(
            "the display name's c1. kid isn't the row's kid",
        ));
    }
    if ct_hash(name_c1) != r.name_ct_hash {
        return Err(Refusal::mismatch(
            "name_ct_hash isn't the SHA-256 of the display name's c1. text",
        ));
    }
    Ok(r)
}

/// One read of one name in one scope, its statements at hand: what
/// [`check_read`] takes.
#[derive(Debug, Clone)]
pub struct ReadInput<'a> {
    pub device: &'a Device,
    pub floor: Floor,
    /// This read's grants as the Station's `GET device` carried them.
    pub grants: &'a [Signed],
    pub directory: &'a Signed,
    /// The directory fetched once more, for a manifest above the pin.
    pub refetch: Option<&'a Signed>,
    pub scope_hmac: Hash32,
    pub name_hmac: Hash32,
    pub manifest: &'a Signed,
    pub row: &'a Signed,
    pub value_c1: &'a str,
    pub name_c1: &'a str,
}

/// A read's outcome and the floor after it (the floor is written as soon as
/// a directory is accepted, so a later refusal keeps it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadOutcome {
    pub result: CredResult<Row>,
    pub floor: Floor,
}

impl ReadOutcome {
    /// `atem cred get`'s exit code: 0 found, else the refusal's.
    pub fn exit(&self) -> u8 {
        match &self.result {
            Ok(_) => 0,
            Err(r) => r.exit(),
        }
    }
}

/// Steps 2 to 6 of "Reading" over one read's statements (the value itself
/// is the cred agent's to open). A scope the directory doesn't hold, or a
/// name its manifest doesn't list, is `not_listed`. A manifest above the
/// pin with no directory fetched again, or above the re-fetched one's pin
/// too, is `mismatch`.
pub fn check_read(list: &Membership, input: &ReadInput<'_>) -> ReadOutcome {
    let grants = ReadGrants::verify(list, input.device, input.grants);
    let mut floor = input.floor;
    let result = grants.raise(input.floor).and_then(|raised| {
        floor = raised;
        read_steps(list, input, &grants, &mut floor)
    });
    ReadOutcome { result, floor }
}

fn read_steps(
    list: &Membership,
    input: &ReadInput<'_>,
    grants: &ReadGrants,
    floor: &mut Floor,
) -> CredResult<Row> {
    let mut directories = vec![input.directory];
    directories.extend(input.refetch);
    let last = directories.len() - 1;
    let mut manifest = None;
    for (attempt, signed) in directories.into_iter().enumerate() {
        let (next, directory) = check_directory(list, *floor, signed);
        *floor = next;
        let directory = directory?;
        grants.index_grant(&directory)?;
        let Some(pin) = directory.pin(&input.scope_hmac) else {
            return Err(Refusal::new(
                RefusalClass::NotListed,
                "the scope isn't in the directory",
            ));
        };
        grants.scope_grant(pin)?;
        match check_manifest(list, &directory, &input.scope_hmac, input.manifest)? {
            ManifestPin::Pinned(m) => {
                manifest = Some(m);
                break;
            }
            ManifestPin::AbovePin(_) if attempt < last => continue,
            ManifestPin::AbovePin(_) => {
                return Err(Refusal::mismatch(
                    "the manifest counter isn't the directory's pin",
                ));
            }
        }
    }
    let manifest = manifest.expect("a pinned manifest, or a refusal above");
    check_row(
        list,
        &manifest,
        &input.name_hmac,
        input.row,
        input.value_c1,
        input.name_c1,
    )
}
