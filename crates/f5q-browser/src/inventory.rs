// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

use std::num::NonZeroUsize;

use bigip_adaptor::inventory::{Continuation, Inventory, ProjectedSnapshot};
use bigip_call::Call;
use bigip_control_protocol::{
    inventory_search, observation::observation_out, projected_inventory::read_document,
};
use f5q_query::{InventorySession, output};

#[cfg(target_arch = "wasm32")]
use wasm_bindgen::prelude::{JsError, wasm_bindgen};

/// Read-only F5Q and SDK search over the same imported inventory revision.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub struct PinnedInventory(InventorySession);

impl PinnedInventory {
    /// Assembles bounded SDK capture documents into one observed view.
    ///
    /// # Errors
    /// Malformed documents, different capture identities, or duplicate keys.
    pub fn load(uri: &str, documents: &[String]) -> Result<Self, String> {
        let captures = documents
            .iter()
            .map(|document| read_document(document))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())?;
        let snapshot =
            ProjectedSnapshot::new(&Call::new(), captures).map_err(|error| error.to_string())?;
        Ok(Self(InventorySession::new(uri, snapshot)))
    }

    /// Applies a read-only F5Q expression. Empty mode selects JSON.
    ///
    /// # Errors
    /// Invalid syntax, an evaluation failure, an edit, or an invalid output mode.
    pub fn evaluate(&self, expression: &str, mode: &str) -> Result<String, String> {
        let values = self
            .0
            .query(expression)
            .map_err(|error| error.to_string())?
            .into_iter()
            .flat_map(|(_, values)| values)
            .collect::<Vec<_>>();
        let mode = if mode.is_empty() { "json" } else { mode };
        output::render(&values, mode).map_err(|error| error.to_string())
    }

    /// Indexes typed predicates in the SDK's tagged search format.
    ///
    /// # Errors
    /// Invalid criteria or inconsistent evidence.
    pub fn select(&self, query: &str) -> Result<InventoryMatches, String> {
        let query = inventory_search::query(query).map_err(|error| error.to_string())?;
        self.0
            .search(&Call::new(), query)
            .map(|scan| InventoryMatches(scan.into_owned()))
            .map_err(|error| error.to_string())
    }
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
impl PinnedInventory {
    /// Import observations on the caller's authority from captured documents.
    /// Import does not authenticate their provenance.
    ///
    /// # Errors
    /// Invalid, incompatible or repeated observations.
    #[wasm_bindgen(js_name = fromDocuments)]
    pub fn from_documents(uri: &str, documents: Vec<String>) -> Result<Self, JsError> {
        Self::load(uri, &documents).map_err(|error| JsError::new(&error))
    }

    /// Runs a read-only F5Q query on this revision.
    ///
    /// # Errors
    /// Invalid or mutating queries and unsupported output modes.
    pub fn query(&self, expression: &str, mode: &str) -> Result<String, JsError> {
        self.evaluate(expression, mode)
            .map_err(|error| JsError::new(&error))
    }

    /// Searches the same revision using typed SDK predicates.
    ///
    /// # Errors
    /// Invalid criteria or conflicting evidence.
    pub fn search(&self, criteria: &str) -> Result<InventoryMatches, JsError> {
        self.select(criteria).map_err(|error| JsError::new(&error))
    }
}

/// A local indexed search that retains its captured data.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub struct InventoryMatches(Inventory<'static>);

/// A continuation belonging to the search that produced it.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub struct InventoryCursor(Continuation);

/// Copied SDK observations in tagged JSON and an optional owned continuation.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub struct InventoryPage {
    rows: String,
    next: Option<Continuation>,
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
impl InventoryPage {
    /// Tagged observations. Generations and integer values use decimal strings.
    #[must_use]
    pub fn document(&self) -> String {
        self.rows.clone()
    }

    /// An independent cursor that can outlive this page.
    #[must_use]
    pub fn next(&self) -> Option<InventoryCursor> {
        self.next.clone().map(InventoryCursor)
    }
}

impl InventoryMatches {
    /// Gets a page using a cursor from this exact search, when present.
    ///
    /// # Errors
    /// An invalid limit or foreign cursor.
    pub fn read_page(
        &self,
        limit: usize,
        after: Option<&InventoryCursor>,
    ) -> Result<InventoryPage, String> {
        let limit = NonZeroUsize::new(limit)
            .ok_or_else(|| "inventory page size must be positive".to_owned())?;
        let page = self
            .0
            .page(&Call::new(), limit, after.map(|cursor| &cursor.0))
            .map_err(|error| error.to_string())?;
        let rows: Vec<_> = page
            .rows
            .into_iter()
            .map(|row| observation_out(&row.to_observation()))
            .collect();
        Ok(InventoryPage {
            rows: serde_json::Value::Array(rows).to_string(),
            next: page.next,
        })
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
impl InventoryMatches {
    /// Whether this search has evidence for coverage apart from pagination.
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen(getter, js_name = hasCoverage))]
    #[must_use]
    pub fn has_coverage(&self) -> bool {
        self.0.is_complete()
    }

    /// Whether two searches share their captured revision. Cursors stay scan-specific.
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen(js_name = sharesRevision))]
    #[must_use]
    pub fn shares_revision(&self, other: &InventoryMatches) -> bool {
        self.0.revision() == other.0.revision()
    }
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
impl InventoryMatches {
    /// Reads the first page.
    ///
    /// # Errors
    /// An invalid page size.
    pub fn page(&self, limit: u32) -> Result<InventoryPage, JsError> {
        self.read_page(limit as usize, None)
            .map_err(|error| JsError::new(&error))
    }

    /// Continues the search that produced the cursor.
    ///
    /// # Errors
    /// An invalid limit or foreign cursor.
    #[wasm_bindgen(js_name = continuePage)]
    pub fn continue_page(
        &self,
        limit: u32,
        after: &InventoryCursor,
    ) -> Result<InventoryPage, JsError> {
        self.read_page(limit as usize, Some(after))
            .map_err(|error| JsError::new(&error))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::*;

    fn documents() -> Vec<String> {
        serde_json::from_str::<Vec<Value>>(include_str!(
            "../test/fixtures/projected-inventory.json"
        ))
        .unwrap()
        .into_iter()
        .map(|document| document.to_string())
        .collect()
    }

    #[test]
    fn sdk_search_and_f5q_share_one_read_only_revision() {
        let session = PinnedInventory::load("edge", &documents()).unwrap();
        let capture = session.0.capture().snapshot();
        let query = r#"{"kind":"ltm/pool","criteria":[{"type":"name","text":"/Common/"}]}"#;
        let pools = session.select(query).unwrap();
        let named = session
            .select(
                r#"{"criteria":[
                    {"type":"name","text":"frnt","max_edits":1},
                    {"type":"field","field":"default-pool","test":{"match":"equals",
                        "value":{"type":"text","value":"/Common/back"}}},
                    {"type":"address","ip":"192.0.2.1","route_domain":{"mode":"exact","id":42}}
                ],"fields":[]}"#,
            )
            .unwrap();
        assert_eq!(pools.0.revision(), capture.revision());
        assert!(pools.shares_revision(&named));
        assert!(!pools.has_coverage());

        let first = pools.read_page(1, None).unwrap();
        let rows: Value = serde_json::from_str(&first.document()).unwrap();
        assert_eq!(rows[0]["key"]["name"], "/Common/back");
        assert_eq!(rows[0]["revision"], "9007199254740993");
        let front = named.read_page(1, None).unwrap();
        let rows: Value = serde_json::from_str(&front.document()).unwrap();
        assert_eq!(rows[0]["key"]["name"], "/Common/front");
        assert!(rows[0]["fields"].as_object().unwrap().is_empty());
        let other_domain = session
            .select(
                r#"{"criteria":[{"type":"address","ip":"192.0.2.1",
                "route_domain":{"mode":"unqualified"}}]}"#,
            )
            .unwrap();
        let other_rows: Value =
            serde_json::from_str(&other_domain.read_page(1, None).unwrap().document()).unwrap();
        assert_eq!(other_rows[0]["key"]["name"], "/Common/pending");

        let expression = r#".ltm.virtual["/Common/front"] | refs(.)"#;
        let result = session.evaluate(expression, "raw").unwrap();
        assert_eq!(result.trim(), "/Common/back");
        assert_eq!(
            session
                .evaluate(
                    r#".ltm.virtual["/Common/pending"] | refs(.) | length"#,
                    "raw"
                )
                .unwrap()
                .trim(),
            "0"
        );
        assert!(
            session
                .evaluate(r#".ltm.pool[] | .description = "changed""#, "raw")
                .unwrap_err()
                .contains("read-only")
        );
        assert_eq!(session.evaluate(expression, "raw").unwrap(), result);

        let after = first.next().unwrap();
        assert!(named.read_page(1, Some(&after)).is_err());
        assert!(pools.read_page(0, Some(&after)).is_err());
        drop(session);
        let last = pools.read_page(1, Some(&after)).unwrap();
        let rows: Value = serde_json::from_str(&last.document()).unwrap();
        assert_eq!(rows[0]["key"]["name"], "/Common/later");
        assert_eq!(rows[0]["fields"]["description"]["state"], "unread");
        assert!(last.next().is_none());
        assert!(!pools.has_coverage());
    }

    #[test]
    fn mixed_member_and_duplicate_captures_are_refused() {
        let mut documents = documents();
        documents[1] = documents[1].replace("machineId:lab", "machineId:other");
        assert!(matches!(PinnedInventory::load("edge", &documents),
            Err(error) if error.contains("bigip.device.identity-changed")));
        let duplicate = [documents[0].clone(), documents[0].clone()];
        assert!(matches!(PinnedInventory::load("edge", &duplicate),
            Err(error) if error.contains("bigip.inventory.duplicate")));
    }
}
