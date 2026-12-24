// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! `f5 graph` (alias `deps`) — emit the BIG-IP object reference graph as
//! DOT / JSON / Mermaid.

use std::path::Path;

use bigip_conf::graph::export_graph;
use tcl_cli_support::{OutputTarget, write_text_output};

/// Read `inputs` into one view (UCS-aware, via `load_paths`) and
/// serialise it to `format`, optionally filtered to the subgraph reachable from
/// `seeds`.
pub fn run_graph(
    inputs: &[std::path::PathBuf],
    format: &str,
    seeds: &[String],
    reverse: bool,
    max_depth: Option<usize>,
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

    let export = export_graph(&view, &files, format, seeds, reverse, max_depth)
        .map_err(|e| anyhow::anyhow!("{e}"))?;

    write_text_output(&OutputTarget::from_arg(output), &export.text)?;
    Ok(0)
}
