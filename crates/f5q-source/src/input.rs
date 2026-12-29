// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! The files that a query reads. An archive stays open, so the engine gets its
//! files and not only their text.

use std::cell::OnceCell;
use std::fmt::Write as _;
use std::io::Read as _;
use std::path::Path;
use std::rc::Rc;

use bigip_archive::{
    ConfigSet, UcsError, is_pgp_bytes, is_ucs_bytes, open, ucs_archive_to_scf_source,
};
use bigip_conf::input::{PassphraseOptions, PathError, read_source, resolve_passphrase};

pub struct Input {
    /// The path, or `-`.
    pub path: String,
    pub uri: String,
    pub source: String,
    pub archive: Option<Rc<ConfigSet>>,
    /// An error if the text does not hold each byte of the file. An edit of it
    /// would then change bytes that the person did not name.
    pub faithful: Result<(), PathError>,
}

/// Reads a file, or the standard input for `-`. `strict` refuses text that
/// does not hold each byte of the file.
pub fn read_input(
    path: &str,
    strict: bool,
    options: &PassphraseOptions,
) -> Result<Input, PathError> {
    let mut input = read_any(path, options)?;
    if strict {
        std::mem::replace(&mut input.faithful, Ok(()))?;
    }
    Ok(input)
}

fn read_any(path: &str, options: &PassphraseOptions) -> Result<Input, PathError> {
    let stdin = path == "-";
    let suffix = Path::new(path).extension();
    let archive_name = suffix.is_some_and(|suffix| {
        ["ucs", "qkview"]
            .iter()
            .any(|s| suffix.eq_ignore_ascii_case(s))
    });
    let raw = if stdin {
        let mut raw = Vec::new();
        std::io::stdin()
            .read_to_end(&mut raw)
            .map_err(|error| PathError::Io(format!("failed to read stdin: {error}")))?;
        raw
    } else {
        // `read_path` gives the error of a file that does not open.
        std::fs::read(path).unwrap_or_default()
    };
    let (uri, label) = if stdin {
        ("stdin://input".to_owned(), "stdin")
    } else {
        (String::new(), path)
    };
    if is_pgp_bytes(&raw) || (is_ucs_bytes(&raw) && (stdin || archive_name)) {
        let uri = if stdin { uri } else { file_uri(path)? };
        return read_archive(path, uri, &raw, label, options);
    }
    if stdin {
        let faithful = std::str::from_utf8(&raw)
            .map(|_| ())
            .map_err(|error| PathError::Io(format!("invalid UTF-8 in input: {error}")));
        return Ok(Input {
            path: path.to_owned(),
            uri,
            source: String::from_utf8_lossy(&raw).into_owned(),
            archive: None,
            faithful,
        });
    }
    let input = read_source(path, false, options)?;
    let faithful = input.require_faithful();
    Ok(Input {
        path: path.to_owned(),
        uri: input.uri,
        source: input.source,
        archive: None,
        faithful,
    })
}

fn read_archive(
    path: &str,
    uri: String,
    raw: &[u8],
    label: &str,
    options: &PassphraseOptions,
) -> Result<Input, PathError> {
    // A person who types the passphrase does so once.
    let passphrase = OnceCell::new();
    let provider = || {
        let resolve = || resolve_passphrase(options).map_err(|error| error.0);
        passphrase.get_or_init(resolve).clone().map_err(UcsError)
    };
    let open_options = open::Options {
        passphrase: Some(&provider),
        ..open::Options::default()
    };
    // The adaptor refuses an archive that is not all UTF-8, or that is over a
    // limit. Its text can still answer a query.
    let archive = open::open(raw, &open_options).ok().map(Rc::new);
    let (source, faithful) = if let Some(archive) = &archive {
        (archive.text(), Ok(()))
    } else {
        let source = ucs_archive_to_scf_source(raw, &provider, false, label)?;
        let faithful = source.require_faithful().map_err(PathError::from);
        (source.text().to_owned(), faithful)
    };
    Ok(Input {
        path: path.to_owned(),
        uri,
        source,
        archive,
        faithful,
    })
}

/// The URI that [`read_path`] gives to a file.
fn file_uri(path: &str) -> Result<String, PathError> {
    let path = std::fs::canonicalize(path).map_err(|_| PathError::NotAFile(path.to_owned()))?;
    let mut uri = "file://".to_owned();
    for byte in path.to_string_lossy().bytes() {
        if byte.is_ascii_alphanumeric() || b"/_.-~".contains(&byte) {
            uri.push(char::from(byte));
        } else {
            let _ = write!(uri, "%{byte:02X}");
        }
    }
    Ok(uri)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bigip_conf::input::read_path;

    /// An open archive has the URI and text that every other command sees.
    #[test]
    fn an_archive_reads_as_it_does_for_the_other_commands() {
        let id = std::process::id();
        let directory = std::env::temp_dir().join(format!("f5q-input-{id}"));
        std::fs::create_dir_all(&directory).unwrap();
        let options = PassphraseOptions {
            explicit: Some("correct horse battery staple".to_owned()),
            ..PassphraseOptions::default()
        };
        for name in ["sample.ucs", "sample-encrypted.ucs", "ucs-cert-sample.ucs"] {
            let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("../f5q-cli/tests/fixtures");
            let path = directory.join(format!("a b~é {name}"));
            std::fs::copy(fixture.join(name), &path).unwrap();
            let path = path.to_str().unwrap();
            let input = read_input(path, false, &options).unwrap();
            assert!(input.archive.is_some(), "{name}");
            let expected = read_path(path, false, &options).unwrap();
            assert_eq!((input.uri, input.source), expected, "{name}");
        }
        std::fs::remove_dir_all(directory).unwrap();
    }
}
