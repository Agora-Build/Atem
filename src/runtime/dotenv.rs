//! A profile's `env_file` read as a dotenv file (designs/agent-auth.md §1),
//! which files are, and the one of `atem cred run --env-file`
//! (designs/credentials.md): their strict `NAME=value` lines. Errors name
//! the line, never its text or a value.
use anyhow::{Result, anyhow, bail};
use std::collections::BTreeMap;
use std::path::Path;

/// Whether an `env_file` at `path` holding `bytes` is read as dotenv (§1):
/// a name ending in `.env`, unless its first non-whitespace byte is `{`
/// (JSON, as `.env` files written before dotenv hold).
pub(super) fn reads_as_dotenv(path: &Path, bytes: &[u8]) -> bool {
    path.file_name()
        .is_some_and(|name| name.as_encoded_bytes().ends_with(b".env"))
        && bytes.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{')
}

/// A dotenv `env_file`'s variables (§1), each name in `approved`.
pub(super) fn parse_dotenv(bytes: &[u8], approved: &[String]) -> Result<BTreeMap<String, String>> {
    parse("profile environment file", bytes, Some(approved))
}

/// The variables of a dotenv file, `file` in its errors: blank lines,
/// comments (first non-space character `#`) and `NAME=value` lines, the
/// value literal but for one pair of matching surrounding quotes. Each name
/// once, and in `approved` when that is given. Errors name the line, never
/// its text.
pub fn parse(
    file: &str,
    bytes: &[u8],
    approved: Option<&[String]>,
) -> Result<BTreeMap<String, String>> {
    let text = std::str::from_utf8(bytes).map_err(|_| anyhow!("{file} is not UTF-8"))?;
    let mut values = BTreeMap::new();
    for (index, line) in text.split('\n').enumerate() {
        let n = index + 1;
        let line = line.strip_suffix('\r').unwrap_or(line);
        let start = line.trim_start_matches([' ', '\t']);
        if start.is_empty() || start.starts_with('#') {
            continue;
        }
        if start
            .strip_prefix("export")
            .is_some_and(|rest| rest.starts_with([' ', '\t']))
        {
            bail!("{file} line {n}: `export` isn't supported, only NAME=value");
        }
        let Some((name, value)) = line.split_once('=') else {
            let hint = if approved.is_some() && start.starts_with('{') {
                " (a JSON environment file must begin with `{`)"
            } else {
                ""
            };
            bail!("{file} line {n} is not NAME=value{hint}");
        };
        if line.contains('\0') {
            bail!("{file} line {n} holds a NUL byte");
        }
        if name.is_empty() {
            bail!("{file} line {n} has no name before `=`");
        }
        if name.trim_matches([' ', '\t']) != name {
            bail!("{file} line {n}: spaces around the name aren't allowed");
        }
        if approved.is_some_and(|approved| !approved.iter().any(|a| a == name)) {
            bail!("{file} line {n}: the name is not in the profile's env_names");
        }
        let value = ['"', '\'']
            .into_iter()
            .find_map(|q| {
                (value.len() >= 2 && value.starts_with(q) && value.ends_with(q))
                    .then(|| &value[1..value.len() - 1])
            })
            .unwrap_or(value);
        if values.insert(name.to_owned(), value.to_owned()).is_some() {
            bail!("{file} line {n}: the name repeats an earlier line");
        }
    }
    Ok(values)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "sk-secret-value";

    #[test]
    fn dotenv_lines_are_literal_values() {
        let approved: Vec<String> = ["A", "B", "C", "D", "E", "F", "G", "H"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let text = "\n# a comment\n   # an indented one\n\t\nA=plain value\nB=\"double quoted\"\nC='single \
                    quoted'\nD=x=y=z\nE=\nF=\"mismatched'\nG=\"\r\nH= spaced #not a comment ";
        let values = parse_dotenv(text.as_bytes(), &approved).unwrap();
        let expected: BTreeMap<String, String> = [
            ("A", "plain value"),
            ("B", "double quoted"),
            ("C", "single quoted"),
            ("D", "x=y=z"),
            ("E", ""),
            ("F", "\"mismatched'"),
            ("G", "\""),
            ("H", " spaced #not a comment "),
        ]
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        assert_eq!(values, expected);
        assert_eq!(
            parse_dotenv(b"A=\"\"", &approved).unwrap()["A"],
            "",
            "the quotes only"
        );
        assert!(parse_dotenv(b"", &approved).unwrap().is_empty());
    }

    /// Each refusal names the line, never its text or value.
    #[test]
    fn dotenv_refusals_name_the_line_not_the_value() {
        let approved = vec!["KEY".to_string(), "OTHER".to_string()];
        for (text, error) in [
            (
                format!("# key\nexport KEY={SECRET}"),
                "line 2: `export` isn't supported, only NAME=value",
            ),
            (
                format!("KEY=a\n  export\tOTHER={SECRET}"),
                "line 2: `export` isn't supported",
            ),
            (
                format!("KEY={SECRET}\nKEY=again"),
                "line 2: the name repeats",
            ),
            (
                format!("UNLISTED={SECRET}"),
                "line 1: the name is not in the profile's env_names",
            ),
            (format!("\n\n{SECRET}"), "line 3 is not NAME=value"),
            (format!("={SECRET}"), "line 1 has no name before `=`"),
            (format!(" KEY={SECRET}"), "line 1: spaces around the name"),
            (format!("KEY ={SECRET}"), "line 1: spaces around the name"),
            (format!("KEY={SECRET}\0"), "line 1 holds a NUL byte"),
            (
                format!("# key\n{{\"KEY\": \"{SECRET}\"}}"),
                "line 2 is not NAME=value (a JSON environment file must begin with `{`)",
            ),
        ] {
            let got = parse_dotenv(text.as_bytes(), &approved)
                .unwrap_err()
                .to_string();
            assert!(got.contains(error), "{got}");
            assert!(got.starts_with("profile environment file "), "{got}");
            assert!(!got.contains(SECRET) && !got.contains("UNLISTED"), "{got}");
        }
        let got = parse_dotenv(b"KEY=\xff", &approved)
            .unwrap_err()
            .to_string();
        assert_eq!(got, "profile environment file is not UTF-8");
    }

    #[test]
    fn a_dotenv_file_is_a_env_name_not_beginning_with_a_brace() {
        assert!(reads_as_dotenv(Path::new("a.env"), b"KEY=v"));
        assert!(reads_as_dotenv(Path::new("a.env"), b""));
        assert!(!reads_as_dotenv(Path::new("a.env"), b"\r\n {}"));
        assert!(!reads_as_dotenv(Path::new("a.json"), b"KEY=v"));
        assert!(!reads_as_dotenv(Path::new("env"), b"KEY=v"));
    }
}
