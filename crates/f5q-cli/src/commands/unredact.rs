// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! The `unredact` (`unmap`) verb — reverse a redaction using its map file.
//!
//! Reads the TOML map produced by `f5 redact` and rewrites every IPv4 / IPv6
//! literal back to its original value via [`bigip_conf::redact::apply_map`].
//!
//! `--format scf` (default) emits the recovered text verbatim. `tmsh` /
//! `tmsh-delta` re-render the recovered config via the BIG-IP tmsh emit engine
//! (`bigip_conf::tmsh_emit`); no pre-edit original is threaded, so `tmsh-delta`
//! treats every object as freshly created (and a non-config input falls back to
//! raw text).

use std::path::Path;

use bigip_conf::input::read_path;
use bigip_conf::redact::{RedactionMap, apply_map};

use crate::cli::FormatArgs;

/// `f5 unredact`.
pub fn run_unredact(
    map_file: &str,
    path: &str,
    format: &FormatArgs,
    output: Option<&Path>,
) -> anyhow::Result<u8> {
    if map_file == "-" && path == "-" {
        eprintln!("error: cannot read both map file and input from stdin");
        return Ok(2);
    }

    let opts = crate::cli::PassphraseArgs::default().to_options();
    let (_map_uri, map_text) = match read_path(map_file, false, &opts) {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("error: {e}");
            return Ok(2);
        }
    };
    let (_uri, source) = match read_path(path, false, &opts) {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("error: {e}");
            return Ok(2);
        }
    };

    let mut rm = match RedactionMap::from_toml(&map_text) {
        Ok(rm) => rm,
        Err(e) => {
            eprintln!("error: cannot load map: {e}");
            return Ok(2);
        }
    };

    let (out, count) = apply_map(&mut rm, &source, true);

    // `--format scf` => verbatim; `tmsh` / `tmsh-delta` re-render. No pre-edit
    // original is threaded (delta treats all as new).
    let out = crate::commands::emit::render_config(
        &out,
        &format.format,
        "modify",
        format.transaction,
        "",
    );
    if let Some(o) = output {
        super::private::write(o, out.as_bytes())?;
    } else {
        print!("{out}");
    }

    eprintln!("unredacted: {count} IP(s) recovered");
    Ok(0)
}
