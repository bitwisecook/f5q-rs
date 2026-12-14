// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

#![cfg(feature = "probes")]

use std::collections::BTreeSet;

const REFERENCE: &str = include_str!("../../../docs/references/f5_query/builtins.md");

/// Every builtin name the query DSL actually dispatches, straight from the
/// registry — the same list `all_specs()` builds `--help-builtins` from.
fn registry_names() -> BTreeSet<&'static str> {
    tcl_bigip_query::builtins::all_specs()
        .into_iter()
        .map(|spec| spec.name)
        .collect()
}

/// Every builtin name given a `### ...` heading in `builtins.md`.
///
/// A heading line may name more than one builtin
/// (`` ### `files` / `file` / `glob` / `grep` ``) — every backtick-quoted
/// token on the line counts, not just the first.
fn doc_heading_names(doc: &str) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for line in doc.lines() {
        let Some(rest) = line.strip_prefix("### ") else {
            continue;
        };
        // Splitting on the backtick delimiter alternates
        // [outside, inside, outside, inside, ...] starting with "outside" —
        // every odd-indexed piece is one backtick-quoted token. Pairing
        // opening/closing backticks by re-scanning for the *next* backtick
        // after each match (the naive approach) double-counts: the closing
        // backtick of one name is itself a valid "opening" backtick for the
        // next search, so it would also capture the plain-text separator
        // (`` " / " ``) between names as a bogus extra "name".
        for (i, token) in rest.split('`').enumerate() {
            if i % 2 == 1 {
                names.insert(token.to_owned());
            }
        }
    }
    names
}

/// Read the doc and diff it against the registry: `(undocumented, stale)`.
///
/// `undocumented` is every registered builtin with no doc heading;
/// `stale` is every doc heading name the registry no longer dispatches
/// (a retired or renamed builtin left behind).
fn diff(doc: &str) -> (Vec<String>, Vec<String>) {
    let registry = registry_names();
    let documented = doc_heading_names(doc);

    let undocumented: Vec<String> = registry
        .iter()
        .filter(|name| !documented.contains(**name))
        .map(|name| (*name).to_owned())
        .collect();
    let stale: Vec<String> = documented
        .iter()
        .filter(|name| !registry.contains(name.as_str()))
        .cloned()
        .collect();
    (undocumented, stale)
}

#[test]
fn reference_covers_every_registered_builtin() {
    let (undocumented, stale) = diff(REFERENCE);
    assert!(
        undocumented.is_empty() && stale.is_empty(),
        "Undocumented builtins: {undocumented:?}. Stale headings: {stale:?}",
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heading_extraction_takes_every_name_on_a_combined_heading() {
        let doc = "### `files` / `file` / `glob` / `grep`\n\nsome prose\n";
        let names = doc_heading_names(doc);
        assert_eq!(
            names,
            BTreeSet::from([
                "files".to_owned(),
                "file".to_owned(),
                "glob".to_owned(),
                "grep".to_owned(),
            ])
        );
    }

    #[test]
    fn heading_extraction_ignores_non_heading_backticks() {
        let doc = "Some prose mentioning `select` inline.\n\n### `map`\n\nmore `noise` here\n";
        let names = doc_heading_names(doc);
        assert_eq!(names, BTreeSet::from(["map".to_owned()]));
    }

    #[test]
    fn diff_flags_an_undocumented_registry_name() {
        let doc = "### `select`\n";
        let (undocumented, stale) = diff(doc);
        assert!(undocumented.contains(&"map".to_owned()), "{undocumented:?}");
        assert!(stale.is_empty());
    }

    #[test]
    fn diff_flags_a_stale_doc_heading() {
        let doc = "### `this_builtin_was_retired_years_ago`\n";
        let (_undocumented, stale) = diff(doc);
        assert!(
            stale.contains(&"this_builtin_was_retired_years_ago".to_owned()),
            "{stale:?}"
        );
    }
}
