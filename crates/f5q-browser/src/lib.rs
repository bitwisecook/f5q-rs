// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! Browser bindings for the F5Q engine.
//!
//! The caller supplies saved configuration as ordered JSON pairs of source
//! names and SCF text. The browser build omits the engine's network features.

mod inventory;

pub use inventory::{InventoryCursor, InventoryMatches, InventoryPage, PinnedInventory};

use f5q_query::{QueryOptions, output, run_query as evaluate_query};
#[cfg(target_arch = "wasm32")]
use wasm_bindgen::prelude::{JsError, wasm_bindgen};

/// Evaluate a query over saved configuration and render the result.
///
/// An empty output mode selects JSON. Set `merge` to evaluate the sources as
/// one namespace.
///
/// # Errors
///
/// Returns an error for invalid sources, query syntax, evaluation or rendering.
/// Queries that produce configuration edits also return an error.
pub fn query_saved(
    expression: &str,
    sources_json: &str,
    mode: &str,
    merge: bool,
) -> Result<String, String> {
    let sources: Vec<(String, String)> = serde_json::from_str(sources_json)
        .map_err(|error| format!("invalid sources JSON: {error}"))?;
    let options = QueryOptions {
        merge,
        ..QueryOptions::default()
    };
    let result =
        evaluate_query(expression, &sources, &options).map_err(|error| error.to_string())?;
    if result.has_mutation {
        return Err("mutating queries are not supported in the browser console (read-only)".into());
    }

    let values = result
        .values_per_file
        .into_iter()
        .flat_map(|(_, values)| values)
        .collect::<Vec<_>>();
    let mode = if mode.is_empty() { "json" } else { mode };
    output::render(&values, mode).map_err(|error| error.to_string())
}

/// JavaScript entry point for a saved-configuration query.
#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn run_query(
    expression: &str,
    sources_json: &str,
    mode: &str,
    merge: bool,
) -> Result<String, JsError> {
    query_saved(expression, sources_json, mode, merge).map_err(|error| JsError::new(&error))
}

/// The version of the F5Q engine in this WebAssembly module.
#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn engine_version() -> String {
    f5q_query::VERSION.to_owned()
}

#[cfg(test)]
mod tests {
    use super::query_saved;

    const SOURCES: &str =
        r#"[["saved.conf","ltm pool /Common/p1 {\n    monitor /Common/old_mon\n}\n"]]"#;

    #[test]
    fn reads_from_saved_configuration() {
        let rendered = query_saved(r#".ltm.pool[] | ."full-path""#, SOURCES, "raw", false).unwrap();
        assert_eq!(rendered.trim(), "/Common/p1");
    }

    #[test]
    fn rejects_configuration_edits() {
        let error = query_saved(
            r#".ltm.pool[] | .monitor = "/Common/new_mon""#,
            SOURCES,
            "",
            false,
        )
        .unwrap_err();
        assert!(error.contains("read-only"));
    }

    #[test]
    fn rejects_invalid_source_framing() {
        let error = query_saved(".", "{}", "", false).unwrap_err();
        assert!(error.starts_with("invalid sources JSON:"));
    }
}
