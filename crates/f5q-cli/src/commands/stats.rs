// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! `f5 stats` (alias `summary`) — object counts, partition breakdown, iRule
//! stats, and top-referenced objects.

use std::path::Path;

use bigip_conf::stats::{compute_stats, report_to_json};
use tcl_cli_support::{OutputTarget, write_text_output};

/// Read `inputs` into one view (UCS-aware) and print aggregate
/// statistics as text or JSON.
pub fn run_stats(
    inputs: &[std::path::PathBuf],
    top: Option<usize>,
    json: bool,
    output: Option<&Path>,
    passphrase: &crate::cli::PassphraseArgs,
) -> anyhow::Result<u8> {
    let opts = passphrase.to_options();
    let paths: Vec<String> = inputs
        .iter()
        .map(|p| {
            p.to_str()
                .map(str::to_owned)
                .ok_or_else(|| anyhow::anyhow!("input path is not representable as Unicode"))
        })
        .collect::<anyhow::Result<_>>()?;
    let loaded =
        bigip_conf::input::load_paths(&paths, &opts).map_err(|e| anyhow::anyhow!("{e}"))?;
    let view = super::object_view(&loaded);
    let files = super::view_files(&loaded);

    let report = compute_stats(&view, &files, top.unwrap_or(10));

    let mut rendered = if json {
        report_to_json(&report)
    } else {
        report.text_report.clone()
    };
    if !rendered.ends_with('\n') {
        rendered.push('\n');
    }

    write_text_output(&OutputTarget::from_arg(output), &rendered)?;
    Ok(0)
}
