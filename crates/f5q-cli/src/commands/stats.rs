// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! `f5 stats` (alias `summary`) — object counts, partition breakdown, iRule
//! stats, and top-referenced objects.

use std::path::Path;

use bigip_conf::stats::{compute_stats, report_to_json};
use tcl_cli_support::{OutputTarget, write_text_output};

use super::answer::{Answer, Form, answer_each};

/// Read `inputs` into one view (UCS-aware) and print aggregate
/// statistics as text or JSON.
pub fn run_stats(
    inputs: &[std::path::PathBuf],
    top: Option<usize>,
    json: bool,
    output: Option<&Path>,
    sources: &crate::cli::SourceArgs,
) -> anyhow::Result<u8> {
    let form = if json { Form::Json } else { Form::Text("#") };
    let answer = answer_each(inputs, sources, form, |configuration| {
        let view = super::object_view(&configuration.loaded);
        let files = super::view_files(&configuration.loaded);

        let report = compute_stats(&view, &files, top.unwrap_or(10));

        let mut rendered = if json {
            report_to_json(&report)
        } else {
            report.text_report.clone()
        };
        if !rendered.ends_with('\n') {
            rendered.push('\n');
        }
        Ok(Answer {
            text: rendered,
            code: 0,
        })
    })?;
    write_text_output(&OutputTarget::from_arg(output), &answer.text)?;
    Ok(answer.code)
}
