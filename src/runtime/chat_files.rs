//! The files a device sends beside a prompt, and those of messages that
//! another device reads (designs/agent-chat-host.md "Files"; wire:
//! designs/protocol/atem-session-v1.md §6 "Files").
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
//! `ready` and may a prompt name it. From then on its bytes are the agent's
//! to change: the store only looks whether it is there, and removes its
//! directory when its time is over.
//!
//! A piece of a message's file goes out only while the file is the one that
//! was sent: its digest is compared once, on a thread, and what the disk
//! says of it ([`Stamp`]) before and after each read. Nothing is kept for
//! the device that reads.
//!
//! [`Effect::File`]: crate::session_protocol::host::Effect::File
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read, Write};
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::mpsc;

use atem_client::session::files::{ChatFile, FileState, PIECE_BYTES};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::chat::files::{FOLDER, FileRef};
use crate::paths::create_private_dir;
use crate::session_protocol::host::FileRequest;
use crate::session_protocol::wire::{ErrorCode, Op, is_session_id, is_uuid_v4};

const GIB: u64 = 1 << 30;
const HOUR_MS: u64 = 60 * 60 * 1000;

/// What the host keeps (designs/agent-hosting.md "Limits").
#[derive(Debug, Clone)]
pub struct Limits {
    /// Every file together, as announced; a small one counts as one piece,
    /// so their number has a bound too.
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
    root(state).join(session)
}

/// Without links on the way: the agent may be allowed the folder itself.
fn root(state: &Path) -> PathBuf {
    let real = state.canonicalize();
    real.unwrap_or_else(|_| state.to_path_buf()).join(FOLDER)
}

/// How often expired files are looked for.
const CLEAN_EVERY_MS: u64 = 60 * 1000;

/// Who asked, and the message to answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asked {
    pub attachment: String,
    pub re: String,
}

/// A request's answer: `file_state` or `file_data`, or why not (a code and,
/// for a person, a detail).
pub type Answer = Result<Op, Refusal>;

type Refusal = (ErrorCode, &'static str);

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
    checking: Option<Vec<(Asked, Want)>>,
    /// The last check: whether the bytes that stood there then are the file
    /// that was sent.
    judged: Option<(Stamp, bool)>,
}

/// What waits for a check.
#[derive(Debug, Clone, Copy)]
enum Want {
    /// The end of an upload.
    State,
    /// The piece at this offset.
    Piece(u64),
}

/// What the disk says of a file. The same twice: nothing wrote to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Stamp {
    file: (u64, u64),
    size: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

impl Stamp {
    fn of(meta: &std::fs::Metadata) -> Self {
        Self {
            file: (meta.dev(), meta.ino()),
            size: meta.len(),
            modified: (meta.mtime(), meta.mtime_nsec()),
            changed: (meta.ctime(), meta.ctime_nsec()),
        }
    }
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

/// Whether the bytes are the file named, and what the disk said before they
/// were read.
type Checked = (Key, io::Result<(Stamp, bool)>);

const NOT_OPEN: &str = "no such upload; send file_open again";
const WRONG_OFFSET: &str = "not the next piece; send file_open again";
const NOT_SAVED: &str = "the file could not be saved";
const GONE: Refusal = (ErrorCode::FileGone, "the file is no longer on this host");
const CHANGED: Refusal = (
    ErrorCode::FileChanged,
    "the file was changed on this host after it was sent",
);

impl ChatFiles {
    /// The files under the runtime's state directory `state`, as an earlier
    /// run left them.
    pub fn open(state: &Path, limits: Limits) -> Self {
        let mut files = Self {
            root: root(state),
            limits,
            kept: BTreeMap::new(),
            checks: mpsc::channel(),
            cleaned_at: 0,
        };
        for session in names_in(&files.root) {
            if !is_session_id(&session) {
                continue;
            }
            // By its record or its directory: one without the other, as a
            // crash or a failed removal leaves them, goes.
            let ids: BTreeSet<String> = names_in(&files.root.join(&session))
                .iter()
                .map(|name| name.split('.').next().unwrap_or_default().to_string())
                .filter(|id| is_uuid_v4(id))
                .collect();
            for id in ids {
                let key = (session.clone(), id);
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
            .filter(|(key, k)| k.about.ready && self.there(key, k))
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
            FileRequest::Get { file_id, offset } => {
                if let Some(answer) = self.get(session, file_id, offset, &asked).transpose() {
                    out.answers.push((asked, answer));
                }
                return;
            }
            FileRequest::Open(file) => self.start(session, owner, file, &asked, now_ms, out),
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
            out.answers.push((asked, answer.map(Op::FileState)));
        }
    }

    /// `file_get`, for an own device that sees `session`. A conversation
    /// continued in a new session still shows its older messages: a file
    /// that isn't this session's is any session's with its id, which only
    /// someone who read its message has.
    fn get(
        &mut self,
        session: &str,
        file_id: String,
        offset: u64,
        asked: &Asked,
    ) -> Result<Option<Op>, Refusal> {
        let key = (session.to_string(), file_id);
        let mut keys = self.kept.keys();
        let key = match self.kept.contains_key(&key) {
            true => key,
            false => keys.find(|k| k.1 == key.1).cloned().ok_or(GONE)?,
        };
        self.piece(&key, offset, asked)
    }

    /// The piece of a message's file at `offset`; none while the file is
    /// compared with the one that was sent (the check's end answers `asked`).
    fn piece(&mut self, key: &Key, offset: u64, asked: &Asked) -> Result<Option<Op>, Refusal> {
        let kept = self.kept.get_mut(key).ok_or(GONE)?;
        let file = &kept.about.file;
        if !kept.about.ready || kept.about.named_at.is_none() {
            return Err(GONE);
        }
        if offset >= file.size {
            return Err((ErrorCode::InvalidRequest, "the file ends before this piece"));
        }
        if let Some(waiting) = &mut kept.checking {
            waiting.push((asked.clone(), Want::Piece(offset)));
            return Ok(None);
        }
        let path = self.root.join(&key.0).join(&key.1).join(&file.name);
        let (disk, stamp) = open(&path).map_err(|error| not_read(&error))?;
        if stamp.size != file.size {
            return Err(CHANGED);
        }
        if let Some((judged, same)) = kept.judged
            && judged == stamp
        {
            if !same {
                return Err(CHANGED);
            }
            let mut bytes = vec![0; (file.size - offset).min(PIECE_BYTES as u64) as usize];
            let read = disk.read_exact_at(&mut bytes, offset);
            let after = disk.metadata().map(|meta| Stamp::of(&meta));
            // Else it changed under the read.
            if read.is_ok() && after.is_ok_and(|after| after == stamp) {
                return Ok(Some(Op::FileData {
                    file_id: key.1.clone(),
                    offset,
                    data: STANDARD.encode(bytes),
                }));
            }
        }
        self.check(key, asked, Want::Piece(offset))?;
        Ok(None)
    }

    /// Starts the check of a file's digest, which `asked` waits for.
    fn check(&mut self, key: &Key, asked: &Asked, want: Want) -> Result<(), Refusal> {
        let Some(kept) = self.kept.get(key) else {
            return Err((ErrorCode::Busy, NOT_SAVED));
        };
        let digest = kept.about.file.digest.clone();
        // An upload's bytes are written through to the disk first.
        let sync = !kept.about.ready;
        let path = self.path(key, &kept.about.file);
        let (of, done) = (key.clone(), self.checks.0.clone());
        let thread = std::thread::Builder::new().name("file check".into());
        thread
            .spawn(move || {
                let checked = check(&path, &digest, sync);
                let _ = done.send((of, checked));
            })
            .map_err(|error| not_saved("check", &error))?;
        if let Some(kept) = self.kept.get_mut(key) {
            kept.checking = Some(vec![(asked.clone(), want)]);
        }
        Ok(())
    }

    /// `file_open`.
    fn start(
        &mut self,
        session: &str,
        owner: &str,
        file: ChatFile,
        asked: &Asked,
        now_ms: u64,
        out: &mut Pass,
    ) -> Result<Option<FileState>, Refusal> {
        file.check().map_err(|field| {
            let detail = match field {
                "size" => "a file may hold at most 50 MB",
                "name" => "this file name can't be used",
                _ => "invalid file",
            };
            (ErrorCode::InvalidRequest, detail)
        })?;
        let key = (session.to_string(), file.file_id.clone());
        let reused = |detail| Err((ErrorCode::RequestIdReused, detail));
        if let Some(kept) = self.kept.get(&key) {
            if kept.about.file != file || kept.about.owner != owner {
                return reused("this file_id is another file's; use a new one");
            }
            // Its bytes went without this store.
            if kept.checking.is_none() && !self.there(&key, kept) {
                if kept.about.named_at.is_some() {
                    // What stands there now is the agent's.
                    out.gone.push(key);
                    return reused("a message's file is gone from this host; use a new file_id");
                }
                self.forget(&key, out);
            }
        }
        if !self.kept.contains_key(&key) {
            self.make(&key, owner, file, now_ms)?;
        }
        let state = self.progress(&key, asked)?;
        // Said again, as one that was gone may be back.
        if state.as_ref().is_some_and(|s| s.ready) {
            out.ready.push((key, owner.to_string()));
        }
        Ok(state)
    }

    /// A new upload's record and empty file.
    fn make(&mut self, key: &Key, owner: &str, file: ChatFile, now_ms: u64) -> Result<(), Refusal> {
        let counted = |file: &ChatFile| file.size.max(PIECE_BYTES as u64);
        let kept: u64 = self.kept.values().map(|k| counted(&k.about.file)).sum();
        if kept + counted(&file) > self.limits.total {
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
            judged: None,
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
    ) -> Result<Option<FileState>, Refusal> {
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
        self.progress(key, asked)
    }

    /// `file_drop`. A file that isn't there is dropped already.
    fn drop_file(&mut self, key: &Key, owner: &str, out: &mut Pass) -> Result<FileState, Refusal> {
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
    fn progress(&mut self, key: &Key, asked: &Asked) -> Result<Option<FileState>, Refusal> {
        let kept = self.kept.get_mut(key).ok_or((ErrorCode::Busy, NOT_SAVED))?;
        if kept.about.ready || kept.received < kept.about.file.size {
            return Ok(Some(kept.state()));
        }
        if let Some(waiting) = &mut kept.checking {
            waiting.push((asked.clone(), Want::State));
            return Ok(None);
        }
        self.check(key, asked, Want::State)?;
        Ok(None)
    }

    /// The checks that ended since the last pass, and the files whose time
    /// is over, but for those of a message that `waits`.
    pub fn pass(&mut self, now_ms: u64, waits: &dyn Fn(&Key) -> bool, out: &mut Pass) {
        while let Ok((key, checked)) = self.checks.1.try_recv() {
            self.checked(&key, checked, out);
        }
        if now_ms >= self.cleaned_at.saturating_add(CLEAN_EVERY_MS) || now_ms < self.cleaned_at {
            self.cleaned_at = now_ms;
            self.clean(now_ms, waits, out);
        }
    }

    fn checked(&mut self, key: &Key, checked: io::Result<(Stamp, bool)>, out: &mut Pass) {
        let Some(kept) = self.kept.get_mut(key) else {
            return;
        };
        let waiting = kept.checking.take().unwrap_or_default();
        kept.judged = checked.as_ref().ok().copied();
        if kept.about.ready {
            for (asked, want) in waiting {
                let answer = match (&checked, want) {
                    (Err(error), _) => Err(not_read(error)),
                    (Ok(_), Want::Piece(offset)) => self.piece(key, offset, &asked),
                    (Ok(_), Want::State) => Ok(Some(Op::FileState(self.kept[key].state()))),
                };
                if let Some(answer) = answer.transpose() {
                    out.answers.push((asked, answer));
                }
            }
            return;
        }
        let answer = match checked.map(|(_, same)| same) {
            Ok(true) => {
                kept.about.ready = true;
                let (about, state) = (kept.about.clone(), kept.state());
                if let Err(error) = self.write_about(key, &about) {
                    not_saved("record", &error);
                }
                out.ready.push((key.clone(), about.owner));
                Ok(Op::FileState(state))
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
        out.answers.extend(
            waiting
                .into_iter()
                .map(|(asked, _)| (asked, answer.clone())),
        );
    }

    fn clean(&mut self, now_ms: u64, waits: &dyn Fn(&Key) -> bool, out: &mut Pass) {
        let over: Vec<Key> = self
            .kept
            .iter()
            .filter(|(_, k)| k.checking.is_none())
            .filter(|(_, k)| match k.about.named_at {
                Some(at) => now_ms >= at.saturating_add(self.limits.named_ms),
                None => now_ms >= k.about.opened_at.saturating_add(self.limits.unnamed_ms),
            })
            .map(|(key, _)| key.clone())
            .filter(|key| !waits(key))
            .collect();
        for key in over {
            self.forget(&key, out);
        }
    }

    /// The files `ids` of `session` as a prompt names them; none when one is
    /// no longer there (`out.gone`).
    pub fn refs(&self, session: &str, ids: &[String], out: &mut Pass) -> Option<Vec<FileRef>> {
        let mut refs = Vec::new();
        for id in ids {
            let key = (session.to_string(), id.clone());
            let kept = self.kept.get(&key).filter(|k| k.about.ready);
            let Some(kept) = kept.filter(|k| self.there(&key, k)) else {
                out.gone.push(key);
                continue;
            };
            let file = &kept.about.file;
            refs.push(FileRef {
                file_id: id.clone(),
                name: file.name.clone(),
                size: file.size,
                media_type: file.media_type.clone(),
                path: self.path(&key, file).to_string_lossy().into_owned(),
            });
        }
        (refs.len() == ids.len()).then_some(refs)
    }

    /// An accepted prompt names `ids`: they are kept from now for as long as
    /// a message's files are.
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

    fn room(&self, needed: u64) -> Result<(), Refusal> {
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

    /// Removes a file's directory and then its record; a directory that
    /// can't be removed keeps it, so the next start tries again.
    fn delete(&self, key: &Key) {
        let dir = self.root.join(&key.0);
        match std::fs::remove_dir_all(dir.join(&key.1)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => {
                eprintln!("atem runtime: an uploaded file could not be removed: {e}");
                return;
            }
            _ => {}
        }
        let record = self.about_path(key);
        let _ = std::fs::remove_file(record.with_extension("tmp"));
        let _ = std::fs::remove_file(record);
        // Only when it was the session's last.
        let _ = std::fs::remove_dir(&dir);
    }

    /// Its bytes are where the store left them: an upload's whole count; a
    /// ready file may have changed since (the agent's edit).
    fn there(&self, key: &Key, kept: &Kept) -> bool {
        let length = length(&self.path(key, &kept.about.file));
        length.is_some_and(|n| kept.about.ready || n == kept.received)
    }

    fn path(&self, (session, id): &Key, file: &ChatFile) -> PathBuf {
        self.root.join(session).join(id).join(&file.name)
    }

    fn about_path(&self, (session, id): &Key) -> PathBuf {
        self.root.join(session).join(format!("{id}.json"))
    }

    /// Whole or not at all, but not written through to the disk: this is
    /// the runtime's pass. One lost with the power costs the file.
    fn write_about(&self, key: &Key, about: &About) -> io::Result<()> {
        let bytes = serde_json::to_vec(about).map_err(io::Error::other)?;
        let path = self.about_path(key);
        let tmp = path.with_extension("tmp");
        let _ = std::fs::remove_file(&tmp);
        std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&tmp)?
            .write_all(&bytes)?;
        std::fs::rename(&tmp, &path)
    }

    /// A file an earlier run left; none when its record or bytes are no
    /// good.
    fn read(&self, key: &Key) -> Option<Kept> {
        let bytes = std::fs::read(self.about_path(key)).ok()?;
        let about: About = serde_json::from_slice(&bytes).ok()?;
        if about.file.check().is_err() || about.file.file_id != key.1 {
            return None;
        }
        let path = self.path(key, &about.file);
        let received = if about.ready {
            // Kept for its time, whatever the agent did with it.
            path.parent()?.is_dir().then_some(about.file.size)?
        } else {
            length(&path).filter(|n| *n <= about.file.size)?
        };
        Some(Kept {
            about,
            received,
            checking: None,
            judged: None,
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

/// The plain file at `path`, open for reading.
fn open(path: &Path) -> io::Result<(std::fs::File, Stamp)> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        // Not blocked by a pipe the agent put there.
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::ErrorKind::NotFound.into());
    }
    Ok((file, Stamp::of(&meta)))
}

/// Whether the file's bytes have `digest`, and its stamp from before they
/// were read; `sync`: they are written through to the disk first.
fn check(path: &Path, digest: &str, sync: bool) -> io::Result<(Stamp, bool)> {
    let (mut file, stamp) = open(path)?;
    if sync {
        file.sync_all()?;
    }
    let mut hash = Sha256::new();
    let mut buffer = vec![0; 256 * 1024];
    loop {
        match file.read(&mut buffer)? {
            0 => break,
            n => hash.update(&buffer[..n]),
        }
    }
    let same = atem_client::encoding::hex(&hash.finalize()) == digest;
    Ok((stamp, same))
}

/// The refusal for a file that couldn't be read (its reason in runtime.log,
/// without the file's name).
fn not_read(error: &io::Error) -> Refusal {
    let gone = [Some(libc::ENOENT), Some(libc::ELOOP), Some(libc::ENOTDIR)];
    if error.kind() == io::ErrorKind::NotFound || gone.contains(&error.raw_os_error()) {
        return GONE;
    }
    eprintln!("atem runtime: a message's file: {error}");
    (ErrorCode::Busy, "the file could not be read")
}

/// The refusal for a failed write (its reason in runtime.log, without the
/// file's name).
fn not_saved(step: &str, error: &io::Error) -> Refusal {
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
