// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! `f5 grep` (alias `related`) — list every BIG-IP object related to a given
//! object path or pattern.

use std::path::Path;

use bigip_conf::grep::{GrepArgs, GrepReport, compute_grep, report_to_json};
use tcl_cli_support::{OutputTarget, write_text_output};

use super::answer::{Answer, Form, answer_each};

/// Read `inputs` into one view (UCS-aware) and walk it from the
/// objects matching `pattern`, emitting the text / JSON / tmsh report.
// Args and bool flags mirror the verb's CLI options one-for-one; a struct would
// just re-wrap the same one-shot parameters.
#[allow(clippy::too_many_arguments, clippy::fn_params_excessive_bools)]
pub fn run_grep(
    pattern: &str,
    inputs: &[std::path::PathBuf],
    use_regex: bool,
    use_cidr: bool,
    direction: &str,
    max_depth: Option<usize>,
    recurse: bool,
    max_nodes: usize,
    include_body: bool,
    json: bool,
    output_format: &str,
    output: Option<&Path>,
    sources: &crate::cli::SourceArgs,
) -> anyhow::Result<u8> {
    let form = if json { Form::Json } else { Form::Text("#") };
    let answer = answer_each(inputs, sources, form, |configuration| {
        let view = super::object_view(&configuration.loaded);
        let files = super::view_files(&configuration.loaded);

        let report = compute_grep(
            &view,
            &files,
            &GrepArgs {
                pattern,
                use_regex,
                use_cidr,
                use_exact: false,
                direction,
                max_depth,
                max_nodes,
                include_body,
                recurse,
            },
        )
        .map_err(|e| anyhow::anyhow!("{e}"))?;

        let mut rendered = if json {
            report_to_json(&report, include_body)
        } else if output_format == "tmsh" {
            matched_stanzas_as_tmsh(&report)
        } else {
            report.text_report.clone()
        };
        if !rendered.ends_with('\n') {
            rendered.push('\n');
        }
        // Exit 0 when at least one object matched, else 1 (the `grep` convention).
        let code = u8::from(report.seeds.is_empty());
        Ok(Answer {
            text: rendered,
            code,
        })
    })?;
    write_text_output(&OutputTarget::from_arg(output), &answer.text)?;
    Ok(answer.code)
}

/// Render every matched object as a one-line `tmsh create` command. Dedup is on
/// `node_id`; order is seeds then related.
fn matched_stanzas_as_tmsh(report: &GrepReport) -> String {
    use std::fmt::Write as _;
    let mut parts = String::new();
    let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for obj in report.seeds.iter().chain(report.related.iter()) {
        if !seen.insert(obj.node_id.as_str()) {
            continue;
        }
        let header = obj.header.trim();
        let body: String = obj.body.split_whitespace().collect::<Vec<_>>().join(" ");
        if body.is_empty() {
            let _ = writeln!(parts, "tmsh create {header} {{ }}");
        } else {
            let _ = writeln!(parts, "tmsh create {header} {{ {body} }}");
        }
    }
    parts
}
