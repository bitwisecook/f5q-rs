// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! What a cleanup of a device must know before it proposes to delete.

use std::collections::HashSet;

use bigip_conf::graph::registry_kind;
use bigip_object::{Kind, View};
use f5q_query::supplied::is_supplied_name;
use tcl_registry::bigip::reference_edges_from;

use crate::configuration::Configuration;

/// Kinds that the registry does not have and that name no LTM or GTM object.
const NAMES_NOTHING: [&str; 1] = ["apm report default-report"];

/// What was not read and can be the user of an object, so that nobody can tell
/// what is unused.
#[must_use]
pub fn unknown_users(configuration: &Configuration) -> Vec<&str> {
    let kinds = configuration.unread.iter().filter(|kind| can_use(kind));
    let fields = configuration.left_out.iter();
    let fields = fields.filter(|field| can_name_a_user(field));
    kinds.chain(fields).map(String::as_str).collect()
}

/// The names of the objects that F5 supplies. A cleanup must keep them.
#[must_use]
pub fn supplied_names(view: &View) -> HashSet<String> {
    let supplied = view.objects().filter(|object| is_supplied_name(*object));
    supplied
        .filter_map(|object| object.name().map(str::to_owned))
        .collect()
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
    if NAMES_NOTHING.contains(&left_out) {
        return false;
    }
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
            "apm report default-report",
            "ltm virtual description",
        ] {
            assert!(!can_name_a_user(harmless), "{harmless}");
        }
        for user in ["ltm virtual", "ltm virtual rules", "new kind", "new"] {
            assert!(can_name_a_user(user), "{user}");
        }
    }
}
