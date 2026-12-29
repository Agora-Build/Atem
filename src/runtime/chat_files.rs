//! The files a device sends beside a prompt (designs/agent-chat-host.md
//! "Files"; wire: designs/protocol/atem-session-v1.md §6 "Files").
//!
//! A file stands at `<state>/files/<session>/<file id>/<name>` (0600, in
//! directories of 0700, all this user's), its record beside its directory
//! (`<file id>.json`: [`About`]). There is no database: `received` is the
//! file's length, so an upload goes on where it was after a lost channel or
//! a restart.
//!
//! The session host checks who may ask ([`Effect::File`]); this answers.
//! Pieces are appended on the runtime's pass. Once the last is there, a
//! thread writes the file through to the disk and compares its digest, and
//! the answer waits for it ([`ChatFiles::pass`]). Only then is the file
//! `ready` and may a prompt name it.
//!
//! [`Effect::File`]: crate::session_protocol::host::Effect::File
use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc;

use atem_client::session::files::{ChatFile, FileState, PIECE_BYTES};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::chat::files::{FOLDER, FileRef};
use crate::paths::create_private_dir;
use crate::session_protocol::host::FileRequest;
use crate::session_protocol::wire::{ErrorCode, is_session_id, is_uuid_v4};

const GIB: u64 = 1 << 30;
const HOUR_MS: u64 = 60 * 60 * 1000;

/// What the host keeps (designs/agent-hosting.md "Limits").
#[derive(Debug, Clone)]
pub struct Limits {
    /// Every file together, as announced.
    pub total: u64,
    /// What an upload leaves free on the disk.
    pub free: u64,
    /// From the prompt that named a file.
    pub named_ms: u64,
    /// From the start of an upload no prompt named.
    pub unnamed_ms: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            total: 5 * GIB,
            free: 5 * GIB,
            named_ms: 7 * 24 * HOUR_MS,
            unnamed_ms: 24 * HOUR_MS,
        }
    }
}

/// Where the files of `session` stand, under the runtime's state directory.
pub fn folder(state: &Path, session: &str) -> PathBuf {
    state.join(FOLDER[1]).join(session)
}

/// How often expired files are looked for.
const CLEAN_EVERY_MS: u64 = 60 * 1000;

/// Who asked, and the message to answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asked {
    pub attachment: String,
    pub re: String,
}

/// A request's answer: the file as it is now, or why not (a code and, for
/// a person, a detail).
pub type Answer = Result<FileState, (ErrorCode, &'static str)>;

/// A file of a session: `(session id, file id)`.
pub type Key = (String, String);

/// What one pass finished.
#[derive(Debug, Default)]
pub struct Pass {
    pub answers: Vec<(Asked, Answer)>,
    /// Files a prompt may name from now on, with who uploaded each.
    pub ready: Vec<(Key, String)>,
    /// Files a prompt may no longer name.
    pub gone: Vec<Key>,
}

/// A file's record on disk.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct About {
    file: ChatFile,
    /// The principal that uploads it: only it may go on, or name the file.
    owner: String,
    opened_at: u64,
    #[serde(default)]
    ready: bool,
    /// When a prompt last named it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    named_at: Option<u64>,
}

struct Kept {
    about: About,
    received: u64,
    /// Those who wait for the digest's check, while it runs.
    checking: Option<Vec<Asked>>,
}

impl Kept {
    fn state(&self) -> FileState {
        FileState {
            file_id: self.about.file.file_id.clone(),
            received: self.received,
            ready: self.about.ready,
        }
    }
}

pub struct ChatFiles {
    root: PathBuf,
    limits: Limits,
    kept: BTreeMap<Key, Kept>,
    checks: (mpsc::Sender<Checked>, mpsc::Receiver<Checked>),
    cleaned_at: u64,
}

/// Whether the bytes are the file named.
type Checked = (Key, io::Result<bool>);

const NOT_OPEN: &str = "no such upload; send file_open again";
const WRONG_OFFSET: &str = "not the next piece; send file_open again";
const NOT_SAVED: &str = "the file could not be saved";

impl ChatFiles {
    /// The files under the runtime's state directory `state`, as an earlier
    /// run left them.
    pub fn open(state: &Path, limits: Limits) -> Self {
        let mut files = Self {
            root: state.join(FOLDER[1]),
            limits,
            kept: BTreeMap::new(),
            checks: mpsc::channel(),
            cleaned_at: 0,
        };
        for session in names_in(&files.root) {
            if !is_session_id(&session) {
                continue;
            }
            for entry in names_in(&files.root.join(&session)) {
                let Some(id) = entry.strip_suffix(".json").filter(|id| is_uuid_v4(id)) else {
                    continue;
                };
                let key = (session.clone(), id.to_string());
                if let Some(kept) = files.read(&key) {
                    files.kept.insert(key, kept);
                } else {
                    files.delete(&key);
                }
            }
        }
        files
    }

    /// Every file a prompt may name, with who uploaded it.
    pub fn ready(&self) -> Vec<(Key, String)> {
        self.kept
            .iter()
            .filter(|(_, k)| k.about.ready)
            .map(|(key, k)| (key.clone(), k.about.owner.clone()))
            .collect()
    }

    /// Does `request` for the session `session`, asked by the principal
    /// `owner`. The answer is in `out`, or comes with a later
    /// [`Self::pass`] (a whole file's, once it is checked).
    pub fn handle(
        &mut self,
        session: &str,
        owner: &str,
        request: FileRequest,
        asked: Asked,
        now_ms: u64,
        out: &mut Pass,
    ) {
        let answer = match request {
            FileRequest::Open(file) => self.start(session, owner, file, &asked, now_ms),
            FileRequest::Put {
                file_id,
                offset,
                data,
            } => {
                let key = (session.to_string(), file_id);
                self.put(&key, owner, offset, &data, &asked, out)
            }
            FileRequest::Drop { file_id } => {
                let key = (session.to_string(), file_id);
                self.drop_file(&key, owner, out).map(Some)
            }
        };
        if let Some(answer) = answer.transpose() {
            out.answers.push((asked, answer));
        }
    }

    /// `file_open`.
    fn start(
        &mut self,
        session: &str,
        owner: &str,
        file: ChatFile,
        asked: &Asked,
        now_ms: u64,
    ) -> Result<Option<FileState>, (ErrorCode, &'static str)> {
        file.check().map_err(|field| {
            let detail = match field {
                "size" => "a file may hold at most 50 MB",
                "name" => "this file name can't be used",
                _ => "invalid file",
            };
            (ErrorCode::InvalidRequest, detail)
        })?;
        let key = (session.to_string(), file.file_id.clone());
        // Bytes that went without this store (removed by hand).
        if self.kept.get(&key).is_some_and(|k| {
            k.checking.is_none() && length(&self.path(&key, &k.about.file)) != Some(k.received)
        }) {
            self.kept.remove(&key);
            self.delete(&key);
        }
        if let Some(kept) = self.kept.get(&key) {
            if kept.about.file != file || kept.about.owner != owner {
                return Err((
                    ErrorCode::RequestIdReused,
                    "this file_id is another file's; use a new one",
                ));
            }
        } else {
            self.make(&key, owner, file, now_ms)?;
        }
        Ok(self.progress(&key, asked))
    }

    /// A new upload's record and empty file.
    fn make(
        &mut self,
        key: &Key,
        owner: &str,
        file: ChatFile,
        now_ms: u64,
    ) -> Result<(), (ErrorCode, &'static str)> {
        let announced: u64 = self.kept.values().map(|k| k.about.file.size).sum();
        if announced + file.size > self.limits.total {
            return Err((ErrorCode::NoSpace, "this host keeps no more files"));
        }
        let to_come: u64 = self
            .kept
            .values()
            .map(|k| k.about.file.size - k.received)
            .sum();
        self.room(to_come + file.size)?;
        let about = About {
            file,
            owner: owner.to_string(),
            opened_at: now_ms,
            ready: false,
            named_at: None,
        };
        let path = self.path(key, &about.file);
        let made = path
            .parent()
            .map_or(Ok(()), create_private_dir)
            .and_then(|()| self.write_about(key, &about))
            .and_then(|()| {
                std::fs::OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .mode(0o600)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(&path)
            });
        if let Err(error) = made {
            self.delete(key);
            return Err(not_saved("open", &error));
        }
        let kept = Kept {
            about,
            received: 0,
            checking: None,
        };
        self.kept.insert(key.clone(), kept);
        Ok(())
    }

    /// `file_put`.
    fn put(
        &mut self,
        key: &Key,
        owner: &str,
        offset: u64,
        data: &str,
        asked: &Asked,
        out: &mut Pass,
    ) -> Result<Option<FileState>, (ErrorCode, &'static str)> {
        let invalid = |detail| (ErrorCode::InvalidRequest, detail);
        let kept = self
            .kept
            .get(key)
            .filter(|k| k.about.owner == owner)
            .ok_or(invalid(NOT_OPEN))?;
        let bytes = STANDARD
            .decode(data)
            .ok()
            .filter(|b| (1..=PIECE_BYTES).contains(&b.len()))
            .ok_or(invalid("a piece holds 1 to 98304 bytes in base64"))?;
        // The offset first: any number may stand there.
        if offset != kept.received || bytes.len() as u64 > kept.about.file.size - offset {
            return Err(invalid(WRONG_OFFSET));
        }
        let path = self.path(key, &kept.about.file);
        self.room(bytes.len() as u64)?;
        if let Err(error) = append(&path, offset, &bytes) {
            if length(&path) != Some(offset) {
                // Nothing to go on from.
                self.forget(key, out);
            }
            return Err(not_saved("piece", &error));
        }
        let kept = self.kept.get_mut(key).expect("read above");
        kept.received += bytes.len() as u64;
        Ok(self.progress(key, asked))
    }

    /// `file_drop`. A file that isn't there is dropped already.
    fn drop_file(
        &mut self,
        key: &Key,
        owner: &str,
        out: &mut Pass,
    ) -> Result<FileState, (ErrorCode, &'static str)> {
        if let Some(kept) = self.kept.get(key).filter(|k| k.about.owner == owner) {
            if kept.about.named_at.is_some() {
                return Err((ErrorCode::InvalidRequest, "a message has this file"));
            }
            if kept.checking.is_some() {
                return Err((ErrorCode::Busy, "the file is being checked; try again"));
            }
            self.forget(key, out);
        }
        Ok(FileState {
            file_id: key.1.clone(),
            received: 0,
            ready: false,
        })
    }

    /// Where the upload is; none once it is whole and its check runs (the
    /// check's end answers `asked`).
    fn progress(&mut self, key: &Key, asked: &Asked) -> Option<FileState> {
        let kept = self.kept.get_mut(key)?;
        if kept.about.ready || kept.received < kept.about.file.size {
            return Some(kept.state());
        }
        if let Some(waiting) = &mut kept.checking {
            waiting.push(asked.clone());
            return None;
        }
        kept.checking = Some(vec![asked.clone()]);
        let (key, digest) = (key.clone(), kept.about.file.digest.clone());
        let path = self.path(&key, &self.kept[&key].about.file);
        let done = self.checks.0.clone();
        std::thread::spawn(move || {
            let checked = check(&path, &digest);
            let _ = done.send((key, checked));
        });
        None
    }

    /// The checks that ended since the last pass, and the files whose time
    /// is over.
    pub fn pass(&mut self, now_ms: u64, out: &mut Pass) {
        while let Ok((key, checked)) = self.checks.1.try_recv() {
            self.checked(&key, checked, out);
        }
        if now_ms >= self.cleaned_at.saturating_add(CLEAN_EVERY_MS) || now_ms < self.cleaned_at {
            self.cleaned_at = now_ms;
            self.clean(now_ms, out);
        }
    }

    fn checked(&mut self, key: &Key, checked: io::Result<bool>, out: &mut Pass) {
        let Some(kept) = self.kept.get_mut(key) else {
            return;
        };
        let waiting = kept.checking.take().unwrap_or_default();
        let answer = match checked {
            Ok(true) => {
                kept.about.ready = true;
                let (about, state) = (kept.about.clone(), kept.state());
                // Lost with the power, it is checked again.
                if let Err(error) = self.write_about(key, &about) {
                    not_saved("record", &error);
                }
                out.ready.push((key.clone(), about.owner));
                Ok(state)
            }
            Ok(false) => {
                self.forget(key, out);
                Err((
                    ErrorCode::DigestMismatch,
                    "the file changed while it was sent",
                ))
            }
            Err(error) => Err(not_saved("check", &error)),
        };
        out.answers
            .extend(waiting.into_iter().map(|asked| (asked, answer.clone())));
    }

    fn clean(&mut self, now_ms: u64, out: &mut Pass) {
        let over: Vec<Key> = self
            .kept
            .iter()
            .filter(|(_, k)| k.checking.is_none())
            .filter(|(_, k)| match k.about.named_at {
                Some(at) => now_ms >= at.saturating_add(self.limits.named_ms),
                None => now_ms >= k.about.opened_at.saturating_add(self.limits.unnamed_ms),
            })
            .map(|(key, _)| key.clone())
            .collect();
        for key in over {
            self.forget(&key, out);
        }
    }

    /// The files `ids` of `session` as a prompt names them; none when one is
    /// no longer there.
    pub fn refs(&self, session: &str, ids: &[String]) -> Option<Vec<FileRef>> {
        ids.iter()
            .map(|id| {
                let key = (session.to_string(), id.clone());
                let file = &self.kept.get(&key).filter(|k| k.about.ready)?.about.file;
                let path = self.path(&key, file);
                (length(&path) == Some(file.size)).then(|| FileRef {
                    file_id: id.clone(),
                    name: file.name.clone(),
                    size: file.size,
                    media_type: file.media_type.clone(),
                    path: path.to_string_lossy().into_owned(),
                })
            })
            .collect()
    }

    /// A prompt that names `ids` goes to the agent: they are kept from now
    /// for as long as a message's files are.
    pub fn named(&mut self, session: &str, ids: &[String], now_ms: u64) {
        for id in ids {
            let key = (session.to_string(), id.clone());
            let Some(kept) = self.kept.get_mut(&key) else {
                continue;
            };
            kept.about.named_at = Some(now_ms);
            let about = kept.about.clone();
            if let Err(error) = self.write_about(&key, &about) {
                not_saved("record", &error);
            }
        }
    }

    fn room(&self, needed: u64) -> Result<(), (ErrorCode, &'static str)> {
        let full = (ErrorCode::NoSpace, "the disk of this host is almost full");
        // A disk that can't be asked decides by itself: the write fails.
        match free_bytes(&self.root) {
            Ok(free) if free < self.limits.free.saturating_add(needed) => Err(full),
            _ => Ok(()),
        }
    }

    fn forget(&mut self, key: &Key, out: &mut Pass) {
        self.kept.remove(key);
        self.delete(key);
        out.gone.push(key.clone());
    }

    /// Removes a file's bytes and then its record; what fails is tried
    /// again at the next start.
    fn delete(&self, (session, id): &Key) {
        let session = self.root.join(session);
        let gone = |r: io::Result<()>| match r {
            Err(e) if e.kind() != io::ErrorKind::NotFound => {
                eprintln!("atem runtime: an uploaded file could not be removed: {e}");
            }
            _ => {}
        };
        gone(std::fs::remove_dir_all(session.join(id)));
        gone(std::fs::remove_file(session.join(format!("{id}.json"))));
        // Only when it was the session's last.
        let _ = std::fs::remove_dir(&session);
    }

    fn path(&self, (session, id): &Key, file: &ChatFile) -> PathBuf {
        self.root.join(session).join(id).join(&file.name)
    }

    fn about_path(&self, (session, id): &Key) -> PathBuf {
        self.root.join(session).join(format!("{id}.json"))
    }

    fn write_about(&self, key: &Key, about: &About) -> io::Result<()> {
        let bytes = serde_json::to_vec(about).map_err(io::Error::other)?;
        super::worker::write_atomic(&self.about_path(key), &bytes)
    }

    /// A file an earlier run left; none when its record or bytes are no
    /// good.
    fn read(&self, key: &Key) -> Option<Kept> {
        let bytes = std::fs::read(self.about_path(key)).ok()?;
        let about: About = serde_json::from_slice(&bytes).ok()?;
        if about.file.check().is_err() || about.file.file_id != key.1 {
            return None;
        }
        let received = length(&self.path(key, &about.file))?;
        let whole = received == about.file.size;
        (received <= about.file.size && (whole || !about.ready)).then_some(Kept {
            about,
            received,
            checking: None,
        })
    }
}

/// The names in `dir`, none when it can't be read.
fn names_in(dir: &Path) -> Vec<String> {
    let entries = std::fs::read_dir(dir).into_iter().flatten().flatten();
    entries
        .filter_map(|e| e.file_name().into_string().ok())
        .collect()
}

/// A plain file's length.
fn length(path: &Path) -> Option<u64> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    meta.is_file().then_some(meta.len())
}

fn free_bytes(dir: &Path) -> io::Result<u64> {
    let st = super::workspaces::prepare::filesystem(dir)?;
    // Their widths differ by platform.
    #[allow(clippy::unnecessary_cast)]
    Ok((st.f_bavail as u64).saturating_mul(st.f_frsize as u64))
}

/// Writes `bytes` at `offset`, the file's end; a write cut short leaves the
/// file as it was.
fn append(path: &Path, offset: u64, bytes: &[u8]) -> io::Result<()> {
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    if file.metadata()?.len() != offset {
        return Err(io::Error::other("the file changed on disk"));
    }
    file.write_all(bytes).inspect_err(|_| {
        let _ = file.set_len(offset);
    })
}

/// The file's bytes are on the disk and have `digest`.
fn check(path: &Path, digest: &str) -> io::Result<bool> {
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    file.sync_all()?;
    let mut hash = Sha256::new();
    let mut buffer = vec![0; 256 * 1024];
    loop {
        match file.read(&mut buffer)? {
            0 => break,
            n => hash.update(&buffer[..n]),
        }
    }
    Ok(atem_client::encoding::hex(&hash.finalize()) == digest)
}

/// The refusal for a failed write (its reason in runtime.log, without the
/// file's name).
fn not_saved(step: &str, error: &io::Error) -> (ErrorCode, &'static str) {
    eprintln!("atem runtime: an uploaded file: {step}: {error}");
    match error.raw_os_error() {
        Some(libc::ENOSPC | libc::EDQUOT) => {
            (ErrorCode::NoSpace, "the disk of this host is almost full")
        }
        _ => (ErrorCode::Busy, NOT_SAVED),
    }
}

#[cfg(test)]
#[path = "chat_files_tests.rs"]
mod tests;
