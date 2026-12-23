// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! Single-object iControl REST round-trip helpers.
//!
//! Endpoint shape (iControl REST):
//!
//! ```text
//!   GET  /mgmt/tm/<module>/<type>/<encoded-name>   -> JSON describing the object
//!   PUT  /mgmt/tm/<module>/<type>/<encoded-name>   -> replace the object
//!   POST /mgmt/tm/<module>/<type>                  -> create a new object
//! ```
//!
//! The `<encoded-name>` for a full-path is `~Common~name` (slashes become
//! tildes).

use bigip_control::blocking::{Adaptor, Providers};
use bigip_control::driver::rest::{RestDriver, rest_name};
use bigip_control::transport::Connection;
use bigip_control::{Call, ObjectRef, Read};
use serde_json::Value;

use super::auth::Credentials;
use super::rest;
use super::stanza::stanzas;

/// The object kinds of `pull` and `push`, sorted, with the kind of the catalogue.
const OBJECT_KINDS: [(&str, &str); 7] = [
    ("data-group-internal", "ltm data-group internal"),
    ("monitor-http", "ltm monitor http"),
    ("monitor-tcp", "ltm monitor tcp"),
    ("node", "ltm node"),
    ("pool", "ltm pool"),
    ("rule", "ltm rule"),
    ("virtual", "ltm virtual"),
];

/// The kind names alone, for clap's `value_parser`.
#[must_use]
pub fn object_kind_names() -> Vec<&'static str> {
    OBJECT_KINDS.iter().map(|(name, _)| *name).collect()
}

/// The key of an object that the command line names.
pub(in crate::commands) fn object_key(kind: &str, full_path: &str) -> Result<ObjectRef, String> {
    OBJECT_KINDS
        .iter()
        .find(|(name, _)| *name == kind)
        .map(|(_, kind)| ObjectRef::new(*kind, full_path))
        .ok_or_else(|| format!("unsupported object kind '{kind}'"))
}

/// The PUT/POST endpoint a `--dry-run` would target, plus the human verb label.
pub struct DryRunPlan {
    /// `would <verb> <kind> <target>` line printed to stderr.
    pub verb_label: &'static str,
    /// `fullPath` (preferred) or `name` (fallback) or `(unnamed)`.
    pub target: String,
}

/// Compute the `--dry-run` summary: target name (`fullPath`, else `name`, else
/// `(unnamed)`) plus the verb label (`POST (create)` / `PUT (replace)`).
#[must_use]
pub fn dry_run_plan(payload: &Value, create: bool) -> DryRunPlan {
    let target = payload
        .get("fullPath")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .or_else(|| payload.get("name").and_then(Value::as_str))
        .map_or_else(|| "(unnamed)".to_owned(), str::to_owned);
    DryRunPlan {
        verb_label: if create {
            "POST (create)"
        } else {
            "PUT (replace)"
        },
        target,
    }
}

/// GETs one object with its subcollections, as the device wrote it.
pub fn pull_object(
    credentials: &Credentials,
    kind: &str,
    full_path: &str,
    insecure: bool,
    timeout: f64,
) -> Result<Value, String> {
    let key = object_key(kind, full_path)?;
    let path = format!(
        "/mgmt/tm/{}/{}?expandSubcollections=true",
        key.kind.path(),
        rest_name(full_path)
    );
    let object = rest::driver(credentials, insecure, timeout)?
        .get(&Call::new(), &path)
        .map_err(|problem| rest::describe(&problem))?;
    if object.get("fullPath").and_then(Value::as_str) != Some(full_path) {
        return Err(format!("the reply for {full_path} is not that object"));
    }
    Ok(object)
}

/// Reads one object through the adaptor, as configuration text.
pub fn pull_text(
    credentials: &Credentials,
    kind: &str,
    full_path: &str,
    insecure: bool,
    timeout: f64,
) -> Result<String, String> {
    let key = object_key(kind, full_path)?;
    let exchange = rest::exchange(credentials, insecure, timeout)?;
    let drivers = RestDriver::new(Connection::exchange(exchange));
    let host = credentials.host.as_str();
    let view = Adaptor::open([(host, drivers)], Providers::in_memory())
        .and_then(|adaptor| adaptor.device(host))
        .and_then(|device| device.load(&Call::new(), Read::key(key.clone())))
        .map_err(|error| rest::describe(error.problem()))?;
    if view.get(&key).is_none() {
        return Err(format!("{key} was not found"));
    }
    let read = stanzas(&view);
    for field in &read.left_out {
        eprintln!("warning: {field} is not in the text, use --json");
    }
    Ok(read.text)
}

/// Parse a JSON payload, reproducing the
/// `Expecting value: line L column C (char N)` decoder message for the common
/// no-value / leading-garbage cases. The position is recomputed from the first
/// non-whitespace character (serde reports a different offset).
///
/// # Errors
/// Returns `invalid JSON payload: <message>` on any parse failure.
pub fn parse_payload(raw: &str) -> Result<Value, String> {
    if let Ok(v) = serde_json::from_str::<Value>(raw) {
        return Ok(v);
    }
    let (line, col, ch) = expecting_value_position(raw);
    Err(format!(
        "invalid JSON payload: Expecting value: line {line} column {col} (char {ch})"
    ))
}

/// Compute the `(line, column, char)` for an `Expecting value` error: the
/// offset of the first non-whitespace byte (or the end of input when the string
/// is empty / all whitespace), with 1-based line / column.
fn expecting_value_position(raw: &str) -> (usize, usize, usize) {
    // Skip the ASCII whitespace set " \t\n\r"; the error points at the first
    // non-whitespace char, or at end-of-string when none remains.
    let bytes = raw.as_bytes();
    let mut idx = 0;
    while idx < bytes.len() && matches!(bytes[idx], b' ' | b'\t' | b'\n' | b'\r') {
        idx += 1;
    }
    char_position(raw, idx)
}

/// Translate a byte offset into a 1-based `(line, column, char)` triple.
/// Inputs here are ASCII-dominated config payloads; the char index counts
/// Unicode scalar values to match the decoder's string indexing.
fn char_position(raw: &str, byte_idx: usize) -> (usize, usize, usize) {
    let mut line = 1usize;
    let mut col = 1usize;
    let mut char_idx = 0usize;
    for (b, c) in raw.char_indices() {
        if b >= byte_idx {
            break;
        }
        if c == '\n' {
            line += 1;
            col = 1;
        } else {
            col += 1;
        }
        char_idx += 1;
    }
    (line, col, char_idx)
}
