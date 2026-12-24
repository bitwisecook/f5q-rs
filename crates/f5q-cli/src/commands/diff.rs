// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! The `diff` verb — object-aware diff between two BIG-IP configs.
//!
//! Parses both configs with `bigip-conf`, groups objects by kind, and classifies
//! each full-path as added / removed / modified, comparing a fixed set of
//! "interesting" fields.
//!
//! Field values are read from each object's canonical JSON (`canon_fields`).
//! Object-list fields (pool `members`, data-group `records`) are formatted
//! deterministically, so change *detection* is correct even where their display
//! form differs.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::Path;

use bigip_conf::canonical::Canon;
use bigip_conf::parser::{BigipConfig, parse_bigip_conf};
use serde::Serialize;
use serde_json::Value;

/// Fields compared inside a modified object.
const INTERESTING_FIELDS: &[&str] = &[
    "destination",
    "pool",
    "rules",
    "profiles",
    "persist",
    "snatpool",
    "source_address_translation",
    "members",
    "monitor",
    "load_balancing_mode",
    "address",
    "kind",
    "value_type",
    "records",
    "monitor_type",
    "persistence_type",
    "profile_type",
    "source",
];

/// `(module, object_type)` pairs with a specialised typed inventory, excluded
/// from the `generic` kind.
const SPECIALISED: &[(&str, &str)] = &[
    ("ltm", "virtual"),
    ("ltm", "pool"),
    ("ltm", "node"),
    ("ltm", "monitor"),
    ("ltm", "snatpool"),
    ("ltm", "persistence"),
    ("ltm", "rule"),
    ("ltm", "data-group"),
    ("ltm", "profile"),
];

/// Map a `Placed.table_name` to the diff "kind".
fn table_to_kind(table: &str) -> Option<&'static str> {
    match table {
        "virtual_servers" => Some("virtual"),
        "pools" => Some("pool"),
        "nodes" => Some("node"),
        "profiles" => Some("profile"),
        "monitors" => Some("monitor"),
        "data_groups" => Some("data-group"),
        "snat_pools" => Some("snatpool"),
        "persistence" => Some("persistence"),
        "rules" => Some("rule"),
        _ => None,
    }
}

/// `kind -> {full_path: canonical-fields}`.
type Inventories = BTreeMap<String, BTreeMap<String, Value>>;

fn kind_inventories(cfg: &BigipConfig, skip: &mut impl FnMut(&str) -> bool) -> Inventories {
    let mut inv: Inventories = BTreeMap::new();
    // All typed kinds are always present (possibly empty).
    for kind in [
        "virtual",
        "pool",
        "node",
        "profile",
        "monitor",
        "data-group",
        "snatpool",
        "persistence",
        "rule",
        "generic",
    ] {
        inv.insert(kind.to_owned(), BTreeMap::new());
    }

    for placed in &cfg.objects {
        if let Some(kind) = table_to_kind(placed.table_name) {
            inv.get_mut(kind)
                .unwrap()
                .insert(placed.full_path.clone(), placed.object.canon_fields());
        }
    }

    let specialised: HashSet<(&str, &str)> = SPECIALISED.iter().copied().collect();
    let generic = inv.get_mut("generic").unwrap();
    for (_key, obj) in &cfg.generic_objects {
        if specialised.contains(&(obj.module.as_str(), obj.object_type.as_str())) {
            continue;
        }
        if skip(&format!("{} {}", obj.module, obj.object_type)) {
            continue;
        }
        generic.insert(obj.identifier.clone(), obj.canon_fields());
    }
    inv
}

#[derive(Serialize)]
struct FieldChange {
    field: &'static str,
    before: String,
    after: String,
}

#[derive(Serialize)]
struct ObjectChange {
    #[serde(rename = "fullPath")]
    full_path: String,
    kind: String,
    status: &'static str,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    fields: Vec<FieldChange>,
}

#[derive(Serialize)]
struct Summary {
    added: usize,
    removed: usize,
    modified: usize,
}

#[derive(Serialize)]
struct DiffReport {
    added: Vec<ObjectChange>,
    removed: Vec<ObjectChange>,
    modified: Vec<ObjectChange>,
    summary: Summary,
}

/// `f5 diff` — object-aware diff between two configs.
pub fn run_diff(
    before_path: &Path,
    after_path: &Path,
    json: bool,
    output: Option<&Path>,
    sources: &crate::cli::SourceArgs,
) -> anyhow::Result<u8> {
    let mut unread = BTreeSet::new();
    let device = [before_path, after_path]
        .iter()
        .any(|path| f5q_source::is_remote(&path.to_string_lossy()));
    let mut skip = |kind: &str| {
        let skipped = device && !f5q_source::live::is_read(kind);
        if skipped {
            unread.insert(kind.to_owned());
        }
        skipped
    };
    let a_inv = read_inventories(before_path, sources, &mut skip)?;
    let b_inv = read_inventories(after_path, sources, &mut skip)?;
    if !unread.is_empty() {
        let kinds = unread.into_iter().collect::<Vec<_>>().join(", ");
        eprintln!("warning: not compared, because F5Q does not read them from a device: {kinds}");
    }

    let mut added: Vec<ObjectChange> = Vec::new();
    let mut removed: Vec<ObjectChange> = Vec::new();
    let mut modified: Vec<ObjectChange> = Vec::new();

    let mut kinds: BTreeSet<&String> = BTreeSet::new();
    kinds.extend(a_inv.keys());
    kinds.extend(b_inv.keys());

    let empty = BTreeMap::new();
    for kind in kinds {
        let a_kind = a_inv.get(kind).unwrap_or(&empty);
        let b_kind = b_inv.get(kind).unwrap_or(&empty);

        let mut b_only: Vec<&String> = b_kind.keys().filter(|p| !a_kind.contains_key(*p)).collect();
        b_only.sort();
        for path in b_only {
            added.push(ObjectChange {
                full_path: path.clone(),
                kind: kind.clone(),
                status: "added",
                fields: Vec::new(),
            });
        }

        let mut a_only: Vec<&String> = a_kind.keys().filter(|p| !b_kind.contains_key(*p)).collect();
        a_only.sort();
        for path in a_only {
            removed.push(ObjectChange {
                full_path: path.clone(),
                kind: kind.clone(),
                status: "removed",
                fields: Vec::new(),
            });
        }

        let mut common: Vec<&String> = a_kind.keys().filter(|p| b_kind.contains_key(*p)).collect();
        common.sort();
        for path in common {
            let fields = diff_object(&a_kind[path], &b_kind[path]);
            if !fields.is_empty() {
                modified.push(ObjectChange {
                    full_path: path.clone(),
                    kind: kind.clone(),
                    status: "modified",
                    fields,
                });
            }
        }
    }

    let report = DiffReport {
        summary: Summary {
            added: added.len(),
            removed: removed.len(),
            modified: modified.len(),
        },
        added,
        removed,
        modified,
    };

    let has_changes =
        !report.added.is_empty() || !report.removed.is_empty() || !report.modified.is_empty();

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
    Ok(u8::from(has_changes))
}

/// Reads the objects of a configuration.
/// It leaves out the kinds that `skip` accepts.
fn read_inventories(
    path: &Path,
    sources: &crate::cli::SourceArgs,
    skip: &mut impl FnMut(&str) -> bool,
) -> anyhow::Result<Inventories> {
    let source = super::answer::read_one_path(path, sources)?;
    // Accept tmsh-script input as well as SCF so `tmsh create/modify` headers
    // compare against the same objects, not `tmsh`-module generics.
    let text = crate::commands::scf::to_scf(&source);
    let mut inventories = kind_inventories(&parse_bigip_conf(&text, "Common"), skip);
    for object in inventories.values_mut().flat_map(BTreeMap::values_mut) {
        offsets_to_text(object, &text);
    }
    Ok(inventories)
}

/// Puts the text in place of its position, because an object can be at another
/// position and still be the same.
fn offsets_to_text(value: &mut Value, text: &str) {
    match value {
        Value::Array(items) => items
            .iter_mut()
            .for_each(|item| offsets_to_text(item, text)),
        Value::Object(fields) => {
            for (name, field) in fields {
                if name != "field_offsets" {
                    offsets_to_text(field, text);
                    continue;
                }
                let offsets = field.get_mut("m").and_then(Value::as_object_mut);
                for offset in offsets.into_iter().flat_map(|all| all.values_mut()) {
                    let at = |end: usize| usize::try_from(offset["t"][end].as_u64()?).ok();
                    let found = at(0).zip(at(1)).and_then(|(from, to)| text.get(from..to));
                    if let Some(found) = found {
                        *offset = found.into();
                    }
                }
            }
        }
        _ => {}
    }
}

/// Compare the interesting fields of two objects.
fn diff_object(before: &Value, after: &Value) -> Vec<FieldChange> {
    let mut changes = Vec::new();
    for &field in INTERESTING_FIELDS {
        let b = field_value(before, field);
        let a = field_value(after, field);
        if b != a {
            changes.push(FieldChange {
                field,
                before: b,
                after: a,
            });
        }
    }
    changes
}

/// Extract a field as a comparable string.
fn field_value(obj: &Value, field: &str) -> String {
    let Some(val) = obj.get(field) else {
        return String::new();
    };
    if val.is_null() {
        return String::new();
    }
    if field == "source" {
        return normalise_irule_source(val.as_str().unwrap_or(""));
    }
    if let Some(arr) = val.as_array() {
        let mut items: Vec<String> = arr.iter().map(py_str).collect();
        items.sort();
        return items.join(",");
    }
    py_str(val)
}

/// Best-effort string form of a JSON scalar/collection (object elements are
/// rendered approximately).
fn py_str(val: &Value) -> String {
    match val {
        Value::Null => "None".to_owned(),
        Value::Bool(true) => "True".to_owned(),
        Value::Bool(false) => "False".to_owned(),
        // `*:*` and `"*:*"` are the same word.
        Value::String(s) => s
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .filter(|s| !s.contains(['"', '\\']))
            .unwrap_or(s)
            .to_owned(),
        Value::Number(n) => n.to_string(),
        other => other.to_string(),
    }
}

/// Strip comments and collapse whitespace.
fn normalise_irule_source(source: &str) -> String {
    let mut no_comments = String::with_capacity(source.len());
    for line in source.split_inclusive('\n') {
        let body = line.find('#').map_or(line, |idx| &line[..idx]);
        no_comments.push_str(body);
        if body.len() < line.len() && line.ends_with('\n') {
            no_comments.push('\n');
        }
    }
    no_comments.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Text report.
fn format_text(report: &DiffReport) -> String {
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
