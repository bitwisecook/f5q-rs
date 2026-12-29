// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! `f5 graph` (alias `deps`) — emit the BIG-IP object reference graph as
//! DOT / JSON / Mermaid.

use std::path::Path;

use bigip_conf::graph::export_graph;
use tcl_cli_support::{OutputTarget, write_text_output};

use super::answer::{Answer, Form, answer_each};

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
    sources: &crate::cli::SourceArgs,
) -> anyhow::Result<u8> {
    let form = match format {
        "json" => Form::Json,
        "mermaid" => Form::Text("%%"),
        _ => Form::Text("//"),
    };
    let answer = answer_each(inputs, sources, form, |configuration| {
        let view = super::object_view(&configuration.loaded);
        let files = super::view_files(&configuration.loaded);

        let export = export_graph(&view, &files, format, seeds, reverse, max_depth)
            .map_err(|e| anyhow::anyhow!("{e}"))?;

        Ok(Answer {
            text: export.text,
            code: 0,
        })
    })?;
    write_text_output(&OutputTarget::from_arg(output), &answer.text)?;
    Ok(answer.code)
}
