// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

#![cfg(feature = "cli")]

//! CLI-level tests for the `f5 tmsh` verb (SCF → tmsh emit engine).
//!
//! These cover argument-validation behaviour, asserted against literal
//! expected values rather than external fixtures.

use std::path::PathBuf;
use std::process::Command;

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn conf() -> String {
    fixtures_dir()
        .join("bigip.conf")
        .to_string_lossy()
        .into_owned()
}

#[test]
fn unknown_include_kind_errors() {
    let conf = conf();
    let output = Command::new(env!("CARGO_BIN_EXE_f5-query"))
        .args(["tmsh", &conf, "--include", "bogus"])
        .output()
        .expect("failed to spawn f5-query binary");
    assert_eq!(output.status.code(), Some(2));
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(
        err.contains("unknown kind 'bogus'"),
        "stderr should flag the unknown kind: {err}"
    );
}
