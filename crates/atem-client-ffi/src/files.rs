//! Files in chat (designs/protocol/atem-session-v1.md §6 "Files") over
//! `atem_client::session::files`: a file as its sender describes it, its
//! rules, a disk name made one the host takes, and the limits. The
//! connection sends the files
//! ([`crate::connection::ClientConnection::send_file_open`]) and names them
//! in a prompt. Vectors: `designs/protocol/fixtures/session/files-v1.json`.
use atem_client::session::files as core;

io_record! {
    /// A file as its sender describes it (`send_file_open`).
    pub struct ChatFile {
        /// A UUID v4 the app makes once per file: the same one after a new
        /// channel, and in the prompt's `files`.
        pub file_id: String,
        /// Shown to people and to the agent: `chat_file_name` of its name on
        /// disk.
        pub name: String,
        /// Its bytes, 0 to `chat_file_limits`' `file_bytes`.
        pub size: u64,
        /// Lowercase hex SHA-256 of the whole file.
        pub digest: String,
        /// `application/pdf`: 1 to 127 printable ASCII characters, only
        /// shown, never trusted.
        pub media_type: String,
    }
}

impl From<ChatFile> for core::ChatFile {
    fn from(file: ChatFile) -> Self {
        core::ChatFile {
            file_id: file.file_id,
            name: file.name,
            size: file.size,
            digest: file.digest,
            media_type: file.media_type,
        }
    }
}

record! {
    /// What a file and a prompt may hold (`chat_file_limits`).
    pub struct ChatFileLimits {
        /// The bytes of one file.
        pub file_bytes: u64,
        /// The files of one prompt.
        pub files: u32,
        /// The bytes of one piece (`send_file_put`, `send_file_get`).
        pub piece_bytes: u32,
    }
}

/// `name`, a file's name on disk, as one a `ChatFile` takes: control and
/// invisible formatting characters left out, `/` as `_`, composed (NFC),
/// white space trimmed at both ends, cut to 255 bytes with its extension kept, `file` when
/// nothing is left.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn chat_file_name(name: String) -> String {
    core::file_name(&name)
}

/// The first field of `file` that breaks its rule (`file_id`, `name`,
/// `size`, `digest` or `media_type`, in that order); none when the file may
/// be sent. `send_file_open` refuses such a file (`Request` "invalid file").
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn chat_file_check(file: ChatFile) -> Option<String> {
    let file = core::ChatFile::from(file);
    file.check().err().map(str::to_owned)
}

/// The limits of files in chat.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn chat_file_limits() -> ChatFileLimits {
    ChatFileLimits {
        file_bytes: core::MAX_FILE_BYTES,
        files: core::MAX_FILES as u32,
        piece_bytes: core::PIECE_BYTES as u32,
    }
}
