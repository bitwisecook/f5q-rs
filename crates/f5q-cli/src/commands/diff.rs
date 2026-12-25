// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! The `diff` verb — object-aware diff between two BIG-IP configs. The
//! comparison is in [`f5q_source::diff`].

use std::path::Path;

use f5q_source::diff::{Diff, Side, compare};

use super::answer::{One, read_one_configuration};

/// `f5 diff` — object-aware diff between two configs.
pub fn run_diff(
    before_path: &Path,
    after_path: &Path,
    json: bool,
    output: Option<&Path>,
    sources: &crate::cli::SourceArgs,
) -> anyhow::Result<u8> {
    // Accept tmsh-script input as well as SCF so `tmsh create/modify` headers
    // compare against the same objects, not `tmsh`-module generics.
    let read = |path: &Path| -> anyhow::Result<One> {
        let mut one =
            read_one_configuration(&path.to_string_lossy(), sources).map_err(anyhow::Error::msg)?;
        let text = one.with_supplied.take().unwrap_or(one.text);
        one.text = crate::commands::scf::to_scf(&text);
        Ok(one)
    };
    let (before, after) = (read(before_path)?, read(after_path)?);
    let report = compare(side(&before), side(&after));
    if !report.not_compared.is_empty() {
        let kinds: Vec<_> = report.not_compared.iter().map(String::as_str).collect();
        eprintln!(
            "warning: not compared, because a device or a file does not give them: {}",
            kinds.join(", ")
        );
    }
    if !report.uncertain.is_empty() {
        let all = report.uncertain.len();
        let some: Vec<_> = report
            .uncertain
            .iter()
            .take(10)
            .map(String::as_str)
            .collect();
        eprintln!(
            "warning: {all} setting(s) can differ, because only one side states them and F5Q does \
             not know the default: {}{}",
            some.join(", "),
            if all > some.len() {
                " and more, see --json"
            } else {
                ""
            }
        );
    }
    if let Some(first) = report.hidden_secrets.first() {
        eprintln!(
            "warning: {} secret(s) not compared, because one side hides them, the first is {} {}: {}",
            report.hidden_secrets.len(),
            first.kind,
            first.full_path,
            first.setting
        );
    }

    let mut rendered = if json {
        tcl_cli_support::ensure_ascii(&serde_json::to_string_pretty(&report)?)
    } else {
        format_text(&report)
    };
    if !rendered.ends_with('\n') {
        rendered.push('\n');
    }

    let target = tcl_cli_support::OutputTarget::from_arg(output);
    tcl_cli_support::write_text_output(&target, &rendered)?;
    Ok(u8::from(!report.is_empty()))
}

fn side(one: &One) -> Side<'_> {
    Side {
        text: &one.text,
        unread: one.unread.as_deref(),
    }
}

/// Text report.
fn format_text(report: &Diff) -> String {
    let mut lines: Vec<String> = vec![format!(
        "diff: +{} added, -{} removed, ~{} modified",
        report.added.len(),
        report.removed.len(),
        report.modified.len()
    )];
    for c in &report.added {
        lines.push(format!("+ [{}] {}", c.kind, c.full_path));
    }
    for c in &report.removed {
        lines.push(format!("- [{}] {}", c.kind, c.full_path));
    }
    for c in &report.modified {
        lines.push(format!("~ [{}] {}", c.kind, c.full_path));
        for fc in &c.fields {
            lines.push(format!(
                "    {}: {} -> {}",
                fc.field,
                py_repr(&fc.before),
                py_repr(&fc.after)
            ));
        }
    }
    for secret in &report.secrets {
        lines.push(format!("~ [{}] {}", secret.kind, secret.full_path));
        lines.push(format!("    {}: another secret", secret.setting));
    }
    lines.join("\n")
}

/// Render a string in repr form (single-quoted with escapes).
fn py_repr(s: &str) -> String {
    use std::fmt::Write as _;
    let use_double = s.contains('\'') && !s.contains('"');
    let quote = if use_double { '"' } else { '\'' };
    let mut out = String::with_capacity(s.len() + 2);
    out.push(quote);
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\x{:02x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push(quote);
    out
}
