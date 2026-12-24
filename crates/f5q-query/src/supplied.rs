// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! The objects that BIG-IP supplies itself, such as the profile `/Common/tcp`.
//!
//! A saved configuration leaves them out, and a device gives them with the
//! objects of the user. Without this, each one that nothing uses looks like an
//! object to delete.

use bigip_object::{FieldState, Object};
use tcl_registry::base_objects::is_base_object;

/// Supplied monitors that inherit from another one.
const MONITORS: [(&str, &str); 3] = [
    ("http", "http_head_f5"),
    ("https", "https_443"),
    ("https", "https_head_f5"),
];

/// The start of the names of the monitors for Bot Defense and Data Safe, one for
/// each region of the service. They inherit from `/Common/tcp`.
const SERVICE_MONITORS: [&str; 2] = ["standard_ap_ai_csd_ati_monitor_", "standard_bd_monitor_"];

/// Whether BIG-IP supplies the object. The names of the profiles come from the
/// registry. A monitor, profile or persistence that inherits from nothing is
/// also one, because a user can create one only from a parent.
#[must_use]
pub fn is_supplied(object: Object<'_>) -> bool {
    let kind = object.kind().as_str();
    let Some((leaf, (module, type_name))) = object
        .name()
        .and_then(|name| name.strip_prefix("/Common/"))
        .zip(kind.split_once(' '))
    else {
        return false;
    };
    let full = format!("/Common/{leaf}");
    if [leaf, &full]
        .iter()
        .any(|name| is_base_object(module, type_name, name))
    {
        return true;
    }
    let Some((family, last)) = type_name.split_once(' ') else {
        return false;
    };
    match (module, family) {
        ("ltm", "monitor") if MONITORS.contains(&(last, leaf)) => true,
        ("ltm", "monitor")
            if last == "tcp" && SERVICE_MONITORS.iter().any(|start| leaf.starts_with(start)) =>
        {
            true
        }
        ("ltm", "monitor" | "profile" | "persistence") => match parent(object) {
            FieldState::Unset | FieldState::ExplicitNull => true,
            FieldState::Known { value, .. } => is_none(&value.to_string()),
            FieldState::Opaque(parent) => is_none(&parent),
            FieldState::Unread(_) => false,
        },
        _ => false,
    }
}

fn is_none(parent: &str) -> bool {
    let leaf = parent.trim().rsplit('/').next().unwrap_or_default();
    matches!(leaf, "" | "none")
}

/// What the object inherits from. The catalogue does not describe the field for
/// a newer kind, such as `ltm monitor mqtt`. The view then has it with the name
/// that the source uses, or does not have it if the source gave none.
fn parent(object: Object<'_>) -> FieldState {
    let described = object
        .view()
        .schema()
        .get(object.kind())
        .is_some_and(|kind| kind.get("defaults-from").is_some());
    match object.observation() {
        Some(seen) if !described => ["defaults-from", "defaultsFrom"]
            .iter()
            .find_map(|name| seen.fields.get(*name))
            .cloned()
            .unwrap_or(FieldState::Unset),
        _ => object.field("defaults-from"),
    }
}
