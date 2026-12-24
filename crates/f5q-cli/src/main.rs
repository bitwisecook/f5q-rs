// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! Native `f5-query` CLI binary entry point.
//!
//! Thin-main-over-lib (same pattern as `tcl-lsp-server` / `tcl-cli`): all
//! parsing and dispatch lives in [`f5q_cli`].

#![forbid(unsafe_code)]

fn main() -> std::process::ExitCode {
    tcl_catalogue::install().expect("the shipped surface set installs");
    f5q_cli::run(std::env::args_os())
}
