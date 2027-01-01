// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! Typed discovery and read-only F5Q on the same captured revision.

use crate::{QueryError, ReadOnlySession, Value};
use bigip_adaptor::inventory::{Inventory, ProjectedSnapshot, SearchQuery};
use bigip_call::{Call, Problem};

/// A read-only session over one bounded observation of an appliance.
///
/// Search, relationship lookups and F5Q use the same immutable view. Keep the
/// snapshot's scope and provenance when interpreting F5Q results. An empty
/// F5Q result alone does not establish that an object is absent.
pub struct InventorySession {
    snapshot: ProjectedSnapshot,
    f5q: ReadOnlySession,
}

impl InventorySession {
    /// Retains the captured revision and uses `uri` as its F5Q source name.
    #[must_use]
    pub fn new(uri: impl Into<String>, snapshot: ProjectedSnapshot) -> Self {
        let f5q = ReadOnlySession::from_view(uri, snapshot.snapshot().view());
        Self { snapshot, f5q }
    }

    /// The original SDK capture, for identity, exact observations and links.
    #[must_use]
    pub fn capture(&self) -> &ProjectedSnapshot {
        &self.snapshot
    }

    /// Searches only observations pinned to this revision.
    ///
    /// # Errors
    /// Invalid criteria, conflicting evidence, or an ended call.
    pub fn search(&self, call: &Call, query: SearchQuery) -> Result<Inventory<'_>, Problem> {
        self.snapshot.snapshot().search(call, query)
    }

    /// Evaluates a read-only F5Q expression against the same view as search.
    ///
    /// # Errors
    /// A syntax error, evaluation error or attempted edit.
    pub fn query(&self, expression: &str) -> Result<Vec<(String, Vec<Value>)>, QueryError> {
        self.f5q.query(expression)
    }
}
