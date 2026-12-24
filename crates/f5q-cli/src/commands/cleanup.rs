// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! `f5 cleanup` (alias `clean`) — emit `tmsh delete` commands for objects
//! unreferenced by any virtual / wide-IP.

use std::path::Path;

use bigip_conf::cleanup::{compute_cleanup, report_to_json};
use f5q_source::cleanup::{supplied_names, unknown_users};
use tcl_cli_support::{OutputTarget, write_text_output};

use super::answer::{Answer, Form, answer_each};

/// Read `inputs` into one view (UCS-aware) and emit a cleanup script
/// (or JSON report). `--keep` entries ending in `/` are partition prefixes;
/// `/Common/` is kept implicitly unless `no_keep_common`.
pub fn run_cleanup(
    inputs: &[std::path::PathBuf],
    keep: &[String],
    no_keep_common: bool,
    json: bool,
    output: Option<&Path>,
    sources: &crate::cli::SourceArgs,
) -> anyhow::Result<u8> {
    // An entry with a `/` at its end is a partition.
    let partitions = keep.iter().filter(|one| one.ends_with('/'));
    let mut keep_partitions: Vec<String> = partitions.cloned().collect();
    if !no_keep_common {
        keep_partitions.push("/Common/".to_owned());
    }

    let form = if json { Form::Json } else { Form::Text("#") };
    let answer = answer_each(inputs, sources, form, |configuration| {
        let users = unknown_users(configuration);
        if !users.is_empty() {
            anyhow::bail!("cannot tell what is unused, because these were not read: {users:?}");
        }
        let view = super::object_view(&configuration.loaded);
        let files = super::view_files(&configuration.loaded);

        let mut keep_paths = supplied_names(&view);
        keep_paths.extend(keep.iter().filter(|one| !one.ends_with('/')).cloned());
        let report = compute_cleanup(&view, &files, &keep_paths, &keep_partitions);

        let mut rendered = if json {
            report_to_json(&report)
        } else {
            report.tmsh_script.clone()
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
