// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! `f5 cleanup` (alias `clean`) — emit `tmsh delete` commands for objects
//! unreferenced by any virtual / wide-IP.

use std::path::Path;

use bigip_conf::cleanup::{compute_cleanup, report_to_json};
use f5q_source::cleanup::{Keep, unknown_users};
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
    let mut wanted = keep.to_vec();
    if !no_keep_common {
        wanted.push("/Common/".to_owned());
    }

    let form = if json { Form::Json } else { Form::Text("#") };
    let answer = answer_each(inputs, sources, form, |configuration| {
        let users = unknown_users(configuration);
        if !users.is_empty() {
            anyhow::bail!("cannot tell what is unused, because these were not read: {users:?}");
        }
        let view = super::object_view(&configuration.loaded);
        let files = super::view_files(&configuration.loaded);

        let keep = Keep::new(&view, &files, &wanted);
        if !keep.as3.is_empty() {
            eprintln!(
                "warning: {}: AS3 manages {}, so no object there is in the answer. Change its \
                 declaration to delete one",
                configuration.uri(),
                keep.as3.join(", ")
            );
        }
        let report = compute_cleanup(&view, &files, &keep.paths, &keep.prefixes);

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
