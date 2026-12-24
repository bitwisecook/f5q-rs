// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! `f5 cleanup` (alias `clean`) — emit `tmsh delete` commands for objects
//! unreferenced by any virtual / wide-IP.

use std::collections::HashSet;
use std::path::Path;

use bigip_conf::cleanup::{compute_cleanup, report_to_json};
use bigip_conf::graph::registry_kind;
use bigip_object::Kind;
use tcl_cli_support::{OutputTarget, write_text_output};
use tcl_registry::bigip::reference_edges_from;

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
    // Split --keep into exact paths and partition prefixes (trailing '/').
    let mut keep_paths: HashSet<String> = HashSet::new();
    let mut keep_partitions: Vec<String> = Vec::new();
    for entry in keep {
        if entry.ends_with('/') {
            keep_partitions.push(entry.clone());
        } else {
            keep_paths.insert(entry.clone());
        }
    }
    if !no_keep_common {
        keep_partitions.push("/Common/".to_owned());
    }

    let form = if json { Form::Json } else { Form::Text("#") };
    let answer = answer_each(inputs, sources, form, |configuration| {
        let users: Vec<_> = configuration
            .unread
            .iter()
            .filter(|kind| can_use(kind))
            .collect();
        if !users.is_empty() {
            anyhow::bail!(
                "cannot tell what is unused, because these kinds were not read: {users:?}"
            );
        }
        let fields: Vec<_> = configuration
            .left_out
            .iter()
            .filter(|field| can_name_a_user(field))
            .collect();
        if !fields.is_empty() {
            anyhow::bail!(
                "cannot tell what is unused, because these fields were not read: {fields:?}"
            );
        }
        let view = super::object_view(&configuration.loaded);
        let files = super::view_files(&configuration.loaded);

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

/// Whether an object of this kind can use one that a cleanup deletes. A kind
/// that the registry does not know can.
fn can_use(kind: &str) -> bool {
    let Some(kind) = registry_kind(&Kind::new(kind)) else {
        return true;
    };
    reference_edges_from(kind)
        .flat_map(|edge| edge.to_kinds)
        .any(|target| target.starts_with("ltm_") || target.starts_with("gtm_"))
}

/// Whether what was left out, `kind` or `kind field`, can hide the use of an
/// object that a cleanup deletes. A description names no object.
fn can_name_a_user(left_out: &str) -> bool {
    if registry_kind(&Kind::new(left_out)).is_some() {
        return can_use(left_out);
    }
    match left_out.rsplit_once(' ') {
        Some((_, "description")) => false,
        Some((kind, _)) => can_use(kind),
        None => true,
    }
}

#[cfg(test)]
mod tests {
    use super::can_name_a_user;

    #[test]
    fn only_a_field_that_can_name_an_object_stops_a_cleanup() {
        for harmless in [
            "sys dns",
            "sys dns name-servers",
            "sys ntp",
            "sys snmp",
            "sys global-settings",
            "auth password-policy",
            "ltm persistence global-settings",
            "ltm virtual description",
        ] {
            assert!(!can_name_a_user(harmless), "{harmless}");
        }
        for user in ["ltm virtual", "ltm virtual rules", "new kind", "new"] {
            assert!(can_name_a_user(user), "{user}");
        }
    }
}
