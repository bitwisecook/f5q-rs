// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! What a cleanup of a device must know before it proposes to delete.

use std::collections::{BTreeSet, HashSet};

use bigip_conf::graph::registry_kind;
use bigip_conf_tree::tmsh::stanzas;
use bigip_object::{Direction, Kind, Object, View};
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

/// The start of the names under which AS3, its service discovery and FAST store
/// their data. Without it, AS3 does not know what it deployed.
const TOOL_DATA: [&str; 5] = [
    "/Common/appsvcs/",
    "/Common/ServiceDiscovery/",
    "/Common/f5-appsvcs-templates/",
    "/Common/__appsvcs",
    "/Common/____appsvcs",
];

/// The part of `/Common` that an AS3 declaration can fill.
const AS3_SHARED: &str = "/Common/Shared/";

/// What a cleanup must keep.
#[derive(Debug, Default)]
pub struct Keep {
    /// The names of objects.
    pub paths: HashSet<String>,
    /// The start of the names of objects.
    pub prefixes: Vec<String>,
    /// Those of `prefixes` that AS3 manages. A change there belongs in the
    /// declaration, so the user must learn that these were not looked at.
    pub as3: Vec<String>,
    /// There are objects outside `/Common` and no `auth partition` stanza, so
    /// nothing tells which partitions AS3 manages.
    pub as3_unknown: bool,
}

impl Keep {
    /// What the user keeps, F5's own objects, the data of AS3 and FAST, the
    /// tenants of AS3, and all that these use. An entry of `wanted` with a `/`
    /// at its end is a partition or folder. `files` are the `(file, text)` pairs
    /// that the view was read from.
    #[must_use]
    pub fn new(view: &View, files: &[(&str, &str)], wanted: &[String]) -> Self {
        let (prefixes, paths): (Vec<_>, Vec<_>) =
            wanted.iter().cloned().partition(|one| one.ends_with('/'));
        let as3 = as3_folders(files);
        let mut keep = Self {
            paths: supplied_names(view),
            prefixes,
            as3,
            as3_unknown: is_as3_unknown(view, files),
        };
        keep.paths.extend(paths);
        keep.prefixes.extend(TOOL_DATA.map(str::to_owned));
        keep.prefixes.extend(keep.as3.iter().cloned());

        let kept = view.objects().filter(|object| keep.has(*object));
        let used: Vec<_> = kept
            .flat_map(|object| object.walk(Direction::Uses, &|_| true, None))
            .filter_map(|found| found.object.name().map(str::to_owned))
            .collect();
        keep.paths.extend(used);
        keep
    }

    /// What the user must know about the answer.
    #[must_use]
    pub fn warnings(&self) -> Vec<String> {
        let mut warnings = Vec::new();
        if !self.as3.is_empty() {
            warnings.push(format!(
                "AS3 manages {}, so no object there is in the answer. Change its declaration to \
                 delete one",
                self.as3.join(", ")
            ));
        }
        if self.as3_unknown {
            warnings.push(
                "there is no \"auth partition\" stanza, so cleanup cannot tell which partitions \
                 AS3 manages. Do not delete an object of such a partition. A UCS has these stanzas"
                    .to_owned(),
            );
        }
        warnings
    }

    fn has(&self, object: Object<'_>) -> bool {
        object.name().is_some_and(|name| {
            self.paths.contains(name) || self.prefixes.iter().any(|start| name.starts_with(start))
        })
    }
}

fn is_as3_unknown(view: &View, files: &[(&str, &str)]) -> bool {
    let mut names = view.objects().filter_map(Object::name);
    let mut all = files.iter().flat_map(|(_, text)| stanzas(text).0);
    names.any(|name| name.starts_with('/') && !name.starts_with("/Common/"))
        && !all.any(|stanza| stanza.header.starts_with("auth partition "))
}

/// The folders of AS3's tenants. AS3 writes its name into the description of
/// each partition that it changes.
fn as3_folders(files: &[(&str, &str)]) -> Vec<String> {
    let mut folders = BTreeSet::new();
    for stanza in files.iter().flat_map(|(_, text)| stanzas(text).0) {
        let name = stanza.header.rsplit(' ').next().unwrap_or_default();
        let is_tenant = stanza.header.starts_with("auth partition ")
            && name != "Common"
            && stanza.body.contains("Updated by AS3");
        if is_tenant {
            folders.insert(format!("/{name}/"));
        } else if name.starts_with(AS3_SHARED) {
            folders.insert(AS3_SHARED.to_owned());
        }
    }
    folders.into_iter().collect()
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
    use bigip_conf::cleanup::compute_cleanup;
    use f5q_query::view::{TextSource, read_view};
    use serde_json::json;

    use super::*;
    use crate::canned;

    #[test]
    fn a_cleanup_keeps_what_as3_and_fast_store_and_manage() {
        let mut text: String = [
            "/Common/appsvcs/dataStore",
            "/Common/appsvcs/settings",
            "/Common/__appsvcs_update",
            "/Common/____appsvcs_declaration-1766600000000",
            "/Common/ServiceDiscovery/tasks",
            "/Common/f5-appsvcs-templates/dataStore",
            "/Common/f5-appsvcs-templates/config",
            "/Common/mine",
        ]
        .map(|name| format!("ltm data-group internal {name} {{\n    type string\n}}\n"))
        .concat();
        text += "auth partition Sales {\n    description \"Updated by AS3 at Thu, 24 Dec 2026\"\n}\n\
                 auth partition Shop {\n    description \"By hand\"\n}\n\
                 ltm monitor http /Common/used {\n    defaults-from /Common/http\n}\n\
                 ltm pool /Sales/app/web {\n    monitor /Common/used\n}\n\
                 ltm pool /Common/Shared/web { }\n\
                 ltm pool /Shop/web { }\n";
        let source = TextSource {
            uri: "f",
            text: &text,
            partition: "Common",
        };
        let (view, _) = read_view(&[source]);
        let keep = Keep::new(&view, &[("f", &text)], &[]);
        assert_eq!(keep.as3, ["/Common/Shared/", "/Sales/"]);
        let report = compute_cleanup(&view, &[("f", &text)], &keep.paths, &keep.prefixes);
        let mut names: Vec<_> = report.candidates.iter().map(|one| &one.full_path).collect();
        names.sort();
        assert_eq!(names, ["/Common/mine", "/Shop/web"]);
        assert!(!keep.as3_unknown);
        assert_eq!(keep.warnings().len(), 1);
    }

    #[test]
    fn a_file_without_partitions_does_not_tell_what_as3_manages() {
        for (text, unknown) in [
            ("ltm pool /Shop/web { }\n", true),
            ("ltm pool /Common/web { }\n", false),
            ("auth partition Shop { }\nltm pool /Shop/web { }\n", false),
        ] {
            let source = TextSource {
                uri: "f",
                text,
                partition: "Common",
            };
            let (view, _) = read_view(&[source]);
            let keep = Keep::new(&view, &[("f", text)], &[]);
            assert_eq!(keep.as3_unknown, unknown, "{text}");
            assert_eq!(keep.warnings().len(), usize::from(unknown), "{text}");
        }
    }

    #[test]
    fn a_device_tells_which_partition_as3_manages() {
        let description = "Updated by AS3 at Thu, 24 Dec 2026";
        let rest = canned::rest(
            "auth partition",
            &json!({ "name": "Sales", "fullPath": "Sales", "description": description }),
        );
        let text = format!("auth partition Sales {{\n    description \"{description}\"\n}}\n");
        for view in [rest, canned::tmsh("auth partition", &text)] {
            let written = crate::stanza::stanzas(&view).text;
            assert_eq!(as3_folders(&[("d", &written)]), ["/Sales/"]);
            assert!(written.starts_with("auth partition Sales {"), "{written}");
        }
    }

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
