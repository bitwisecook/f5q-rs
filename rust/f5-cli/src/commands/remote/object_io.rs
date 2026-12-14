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

use serde_json::Value;

use super::auth::Credentials;
use super::rest;

pub use tcl_bigip_rest::objects::{object_kind_names, object_to_scf_stanza};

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

pub fn pull_object(
    credentials: &Credentials,
    kind: &str,
    full_path: &str,
    insecure: bool,
    timeout: f64,
) -> Result<Value, String> {
    let appliance =
        rest::appliance(credentials, insecure, timeout).map_err(|error| error.to_string())?;
    appliance.pull_object(kind, full_path)
}

pub fn push_object(
    credentials: &Credentials,
    kind: &str,
    payload: &Value,
    create: bool,
    insecure: bool,
    timeout: f64,
) -> Result<Value, String> {
    let appliance =
        rest::appliance(credentials, insecure, timeout).map_err(|error| error.to_string())?;
    appliance.push_object(kind, payload, create)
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
