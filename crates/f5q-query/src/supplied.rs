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
        ("ltm", "monitor" | "profile" | "persistence") => match object.field("defaults-from") {
            FieldState::Unset | FieldState::ExplicitNull => true,
            FieldState::Known { value, .. } => {
                let parent = value.to_string();
                let parent = parent.rsplit('/').next().unwrap_or_default();
                matches!(parent, "" | "none")
            }
            FieldState::Unread(_) | FieldState::Opaque(_) => false,
        },
        _ => false,
    }
}
