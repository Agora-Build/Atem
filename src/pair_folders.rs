//! `atem pair`'s one question: where agents may start on this machine
//! (`runtime.toml`'s `folders`). Pairing is the consent to run agents here,
//! so the command says so and asks for the folders once, before it
//! connects: when `runtime.toml` has no `folders` key (or doesn't exist)
//! and a terminal is there. The answer is read from the terminal, never
//! from stdin, as the safety-code question is.

use anyhow::{Result, bail};
use std::io;
use std::path::Path;

use crate::pair_verify::{Terminal, read_line};
use crate::runtime::host_work::{CONFIG_FILE, config_bytes, read_folders, usable_folders};

/// The question, asked again after an answer that doesn't hold.
const QUESTION: &str = "Folders where agents may start (separated by commas; empty for none): ";

/// What the command says before the question; `file`: the `runtime.toml`.
fn notice(file: &Path) -> String {
    format!(
        "Pairing lets every manager device of your account start agents on this machine, as \
         this user.\nThe folders you name limit where agents start, not what they can read.\n\
         You can change them later in {}.\n",
        file.display()
    )
}

/// Whether a `runtime.toml`'s text reads as TOML with no `folders` key.
fn lacks_folders(text: &str) -> bool {
    text.parse::<toml::Table>()
        .is_ok_and(|table| !table.contains_key("folders"))
}

/// Whether the question is due in `dir`: no `runtime.toml`, or one with no
/// `folders` key. A file the runtime's loader refuses (not private, not
/// TOML) is left as it is: a key in it would have no effect (`atem status`
/// says what is wrong with it).
fn due(dir: &Path) -> bool {
    match config_bytes(dir) {
        Ok(None) => true,
        Ok(Some(bytes)) => std::str::from_utf8(&bytes).is_ok_and(lacks_folders),
        Err(_) => false,
    }
}

fn say<T: Terminal>(terminal: &mut T, text: &str) -> Result<()> {
    if let Err(error) = terminal
        .write_all(text.as_bytes())
        .and_then(|_| terminal.flush())
    {
        bail!("couldn't write to the terminal ({error})");
    }
    Ok(())
}

/// The folders a person names on `terminal`, as `runtime.toml` lists them:
/// asked until the loader would take every one (`read_folders`,
/// `usable_folders`), each it would skip said in the loader's words. Keys
/// typed before the question are discarded.
fn answer<T: Terminal>(terminal: &mut T, file: &Path) -> Result<toml::Value> {
    terminal.discard_pending();
    say(terminal, &notice(file))?;
    loop {
        say(terminal, QUESTION)?;
        let line = match read_line(terminal, usize::MAX) {
            Ok(Some(line)) => line,
            Ok(None) => bail!(
                "atem pair asks where agents may start, and the terminal closed before you \
                 answered. Nothing was changed."
            ),
            Err(error) => bail!(
                "atem pair asks where agents may start, and your answer couldn't be read from \
                 the terminal ({error}). Nothing was changed."
            ),
        };
        let folders = toml::Value::Array(
            line.split(',')
                .map(str::trim)
                .filter(|folder| !folder.is_empty())
                .map(toml::Value::from)
                .collect(),
        );
        let mut problems = Vec::new();
        usable_folders(&read_folders(&folders, &mut problems), &mut problems);
        if problems.is_empty() {
            return Ok(folders);
        }
        for problem in problems {
            say(terminal, &format!("{problem}\n"))?;
        }
    }
}

/// Writes `folders = [...]` at the top of `dir`'s `runtime.toml` (a new
/// file is 0600; an existing one keeps every other line and its mode;
/// replaced atomically, `config::edit_config_file`). Whether it wrote: not
/// when the file got the key meanwhile.
fn write(dir: &Path, folders: &toml::Value) -> Result<bool> {
    let mut wrote = false;
    crate::config::edit_config_file(&dir.join(CONFIG_FILE), |text| {
        if !lacks_folders(text) {
            return Ok(text.to_owned());
        }
        wrote = true;
        Ok(format!("folders = {folders}\n{text}"))
    })?;
    Ok(wrote)
}

/// `atem pair`, before it connects, in the config directory `dir`: says
/// what pairing allows and asks for the folders, once. Whether it wrote
/// them. With the key already in `runtime.toml`, or with no terminal,
/// nothing is asked.
pub fn ask(dir: &Path) -> Result<bool> {
    ask_with(dir, || {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
    })
}

fn ask_with<T: Terminal>(dir: &Path, open: impl FnOnce() -> io::Result<T>) -> Result<bool> {
    if !due(dir) {
        return Ok(false);
    }
    let Ok(mut terminal) = open() else {
        return Ok(false);
    };
    let folders = answer(&mut terminal, &dir.join(CONFIG_FILE))?;
    write(dir, &folders)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::os::unix::fs::PermissionsExt;

    /// A terminal that answers with `input` and keeps what was written.
    struct Fake {
        input: io::Cursor<Vec<u8>>,
        output: Vec<u8>,
        discarded: bool,
    }

    impl Fake {
        fn new(input: &str) -> Self {
            Self {
                input: io::Cursor::new(input.as_bytes().to_vec()),
                output: Vec::new(),
                discarded: false,
            }
        }

        fn shown(&self) -> String {
            String::from_utf8_lossy(&self.output).into_owned()
        }
    }

    impl Read for Fake {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.input.read(buf)
        }
    }

    impl Write for Fake {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.output.write(buf)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Terminal for Fake {
        fn discard_pending(&mut self) {
            self.discarded = true;
        }
    }

    /// A config directory and two folders a load takes.
    fn rig() -> (tempfile::TempDir, std::path::PathBuf, String, String) {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        let (a, b) = (base.join("a"), base.join("b"));
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(&b).unwrap();
        let config = base.join("config");
        std::fs::create_dir_all(&config).unwrap();
        (
            dir,
            config,
            a.to_str().unwrap().to_owned(),
            b.to_str().unwrap().to_owned(),
        )
    }

    fn file(config: &Path) -> std::path::PathBuf {
        config.join(CONFIG_FILE)
    }

    /// Writes `text` as the `runtime.toml`, with `mode`.
    fn existing(config: &Path, text: &str, mode: u32) {
        std::fs::write(file(config), text).unwrap();
        std::fs::set_permissions(file(config), std::fs::Permissions::from_mode(mode)).unwrap();
    }

    impl Terminal for &mut Fake {
        fn discard_pending(&mut self) {
            self.discarded = true;
        }
    }

    /// The question asked on a terminal that answers with `input`: what
    /// `ask_with` returned and what the terminal showed.
    fn asked(config: &Path, input: &str) -> (Result<bool>, String) {
        let mut terminal = Fake::new(input);
        let result = ask_with(config, || Ok(&mut terminal));
        assert!(terminal.discarded, "keys typed ahead were not discarded");
        (result, terminal.shown())
    }

    /// No `runtime.toml`: the notice, the question, and the answer written
    /// as the file's one line, in a file only this user reads.
    #[test]
    fn the_folders_are_asked_for_and_written_to_a_new_private_file() {
        let (_dir, config, a, b) = rig();
        let (result, shown) = asked(&config, &format!(" {a} ,{b}\n"));
        assert!(result.unwrap());
        assert_eq!(
            shown,
            format!(
                "Pairing lets every manager device of your account start agents on this machine, \
                 as this user.\nThe folders you name limit where agents start, not what they can \
                 read.\nYou can change them later in {}.\nFolders where agents may start \
                 (separated by commas; empty for none): ",
                file(&config).display()
            )
        );
        let text = std::fs::read_to_string(file(&config)).unwrap();
        assert_eq!(text, format!("folders = [{a:?}, {b:?}]\n"));
        let mode = std::fs::metadata(file(&config))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(mode, 0o600);
        // What the runtime's loader reads back: both, no problem.
        let loaded = crate::runtime::host_work::Config::load(&config);
        assert!(loaded.problems.is_empty(), "{:?}", loaded.problems);
        assert_eq!(loaded.config.folders, [a, b]);
        // Asked once: the key is there now.
        let (result, shown) = asked_never(&config);
        assert!(!result.unwrap());
        assert_eq!(shown, "");
    }

    /// `ask_with` on a profile where nothing may be asked: the terminal is
    /// never opened.
    fn asked_never(config: &Path) -> (Result<bool>, String) {
        let result = ask_with(config, || -> io::Result<Fake> {
            panic!("opened the terminal")
        });
        (result, String::new())
    }

    /// An empty answer writes `folders = []`, so the question is asked once.
    #[test]
    fn an_empty_answer_writes_no_folder_and_is_not_asked_again() {
        let (_dir, config, ..) = rig();
        let (result, _) = asked(&config, "\n");
        assert!(result.unwrap());
        assert_eq!(
            std::fs::read_to_string(file(&config)).unwrap(),
            "folders = []\n"
        );
        assert!(!asked_never(&config).0.unwrap());
    }

    /// A bad folder is said with what is wrong with it, by the loader's own
    /// checks (form, listed once, on disk), and the question asked again;
    /// nothing is written until an answer holds.
    #[test]
    fn a_bad_folder_is_said_and_the_question_asked_again() {
        let (_dir, config, a, b) = rig();
        let missing = format!("{a}/missing");
        let inner = format!("{a}/inner");
        std::fs::create_dir_all(&inner).unwrap();
        let input = format!("relative/dir\n{a}, {a}\n{missing}\n{a}, {inner}\n{a}, {b}\n");
        let (result, shown) = asked(&config, &input);
        assert!(result.unwrap());
        let said: Vec<&str> = shown
            .split(QUESTION)
            .skip(1)
            .map(|after| after.trim_end())
            .collect();
        assert_eq!(said.len(), 5, "{shown}");
        assert_eq!(
            said[0],
            "folders: entry 1 (\"relative/dir\") skipped: must be an absolute path or `~/…`, with \
             no `.` or `..` component"
        );
        assert_eq!(
            said[1],
            format!("folders: entry 2 ({a:?}) skipped: listed twice")
        );
        assert!(
            said[2].starts_with(&format!("folders: {missing:?} skipped: no such directory")),
            "{}",
            said[2]
        );
        assert!(
            said[3].starts_with(&format!("folders: {inner:?} skipped: it and {a:?} overlap")),
            "{}",
            said[3]
        );
        assert_eq!(said[4], "");
        assert_eq!(
            std::fs::read_to_string(file(&config)).unwrap(),
            format!("folders = [{a:?}, {b:?}]\n")
        );
    }

    /// An existing file with no `folders` key keeps every other line and
    /// its mode; the key goes at the top, before any table, and the loader
    /// takes both.
    #[test]
    fn an_existing_file_keeps_its_lines_and_its_mode() {
        let (_dir, config, a, _) = rig();
        let before = "# mine\n[workspaces]\nmax = 3\n";
        existing(&config, before, 0o600);
        let (result, _) = asked(&config, &format!("{a}\n"));
        assert!(result.unwrap());
        assert_eq!(
            std::fs::read_to_string(file(&config)).unwrap(),
            format!("folders = [{a:?}]\n{before}")
        );
        let mode = std::fs::metadata(file(&config))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(mode, 0o600);
        let loaded = crate::runtime::host_work::Config::load(&config);
        assert!(loaded.problems.is_empty(), "{:?}", loaded.problems);
        assert_eq!(loaded.config.workspaces.max, 3);
        assert_eq!(loaded.config.folders, [a]);
    }

    /// A file the loader refuses (others may read it, or it is a link):
    /// folders written there would have no effect, so nothing is asked and
    /// the file stays as it is.
    #[test]
    fn nothing_is_asked_about_a_file_the_loader_refuses() {
        let text = "[workspaces]\nmax = 3\n";
        let (_dir, config, ..) = rig();
        existing(&config, text, 0o644);
        assert!(!asked_never(&config).0.unwrap());
        assert_eq!(std::fs::read_to_string(file(&config)).unwrap(), text);
        // A link, to a file that is private itself.
        existing(&config, text, 0o600);
        let target = config.join("elsewhere.toml");
        std::fs::rename(file(&config), &target).unwrap();
        std::os::unix::fs::symlink(&target, file(&config)).unwrap();
        assert!(!asked_never(&config).0.unwrap());
        assert_eq!(std::fs::read_to_string(&target).unwrap(), text);
    }

    /// The key already there (even empty, or of the wrong type), or a file
    /// that isn't TOML: nothing is asked and the file stays as it is.
    #[test]
    fn nothing_is_asked_with_the_key_there_or_a_file_that_does_not_read() {
        for text in [
            "folders = [\"/srv\"]\n",
            "folders = []\n",
            "folders = 3\n",
            "not toml [\n",
        ] {
            let (_dir, config, ..) = rig();
            existing(&config, text, 0o600);
            assert!(!asked_never(&config).0.unwrap(), "{text}");
            assert_eq!(std::fs::read_to_string(file(&config)).unwrap(), text);
        }
    }

    /// No terminal: nothing is asked and nothing written.
    #[test]
    fn nothing_is_asked_without_a_terminal() {
        let (_dir, config, ..) = rig();
        let result = ask_with(&config, || -> io::Result<Fake> {
            Err(io::Error::from(io::ErrorKind::NotFound))
        });
        assert!(!result.unwrap());
        assert!(!file(&config).exists());
    }

    /// The terminal closes before an answer: an error, and nothing written.
    #[test]
    fn a_terminal_that_closes_leaves_nothing_written() {
        let (_dir, config, ..) = rig();
        let (result, shown) = asked(&config, "");
        assert_eq!(
            result.unwrap_err().to_string(),
            "atem pair asks where agents may start, and the terminal closed before you \
             answered. Nothing was changed."
        );
        assert!(shown.ends_with(QUESTION), "{shown}");
        assert!(!file(&config).exists());
        // After a bad answer too.
        let (result, _) = asked(&config, "relative\n");
        assert!(result.is_err());
        assert!(!file(&config).exists());
    }

    /// A folder whose name needs escaping is written as TOML reads it back.
    #[test]
    fn a_folder_is_written_as_toml_reads_it() {
        let (_dir, config, a, _) = rig();
        let odd = format!("{a}/it's \"quoted\" \\ here");
        std::fs::create_dir_all(&odd).unwrap();
        let (result, _) = asked(&config, &format!("{odd}\n"));
        assert!(result.unwrap());
        let table: toml::Table = std::fs::read_to_string(file(&config))
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(table["folders"][0].as_str(), Some(odd.as_str()));
    }

    /// The key written meanwhile by another `atem pair`: its answer stands.
    #[test]
    fn a_key_written_meanwhile_stands() {
        let (_dir, config, a, _) = rig();
        std::fs::write(file(&config), "folders = []\n").unwrap();
        let folders = toml::Value::Array(vec![a.into()]);
        assert!(!write(&config, &folders).unwrap());
        assert_eq!(
            std::fs::read_to_string(file(&config)).unwrap(),
            "folders = []\n"
        );
    }
}
