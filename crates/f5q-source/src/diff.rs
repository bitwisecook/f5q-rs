// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! Object-aware diff between two configurations.
//!
//! A saved configuration leaves out what a device states: F5's own objects,
//! and each setting with its default. Such a difference is not in the report.
//! A setting with another value is.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use bigip_conf::hide::{HIDDEN, SecretValue, secrets_in_block};
use bigip_conf_tree::canonical::Canon;
use bigip_conf_tree::parser::{BigipConfig, parse_bigip_conf};
use bigip_conf_tree::range::StanzaSourceIndex;
use f5q_query::supplied::is_supplied;
use f5q_query::view::{TextSource, listed_partition, read_view};
use serde::Serialize;
use serde_json::Value;

use crate::live::is_read;

/// One of the two configurations.
#[derive(Clone, Copy)]
pub struct Side<'a> {
    /// SCF text.
    pub text: &'a str,
    /// For a device, the kinds that it refused. For a file, none.
    pub unread: Option<&'a [String]>,
}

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

/// The settings of a pool member with their defaults, and the fields that are
/// a status of a running device.
const MEMBER_DEFAULTS: &[(&str, &[&str])] = &[
    ("connection-limit", &["0"]),
    ("delay-timeout", &["0"]),
    ("dynamic-ratio", &["1"]),
    ("ephemeral", &["false"]),
    ("inherit-profile", &["enabled"]),
    ("logging", &["disabled"]),
    ("monitor", &["default"]),
    ("priority-group", &["0"]),
    ("rate-limit", &["disabled", "0"]),
    ("ratio", &["1"]),
    ("session", &["user-enabled", "monitor-enabled"]),
    (
        "state",
        &[
            "user-up",
            "up",
            "down",
            "unchecked",
            "checking",
            "fqdn-up",
            "fqdn-down",
        ],
    ),
];

/// The defaults of [`INTERESTING_FIELDS`]. An empty value is the same as one.
const DEFAULTS: &[(&str, &[&str])] = &[
    ("load_balancing_mode", &["round-robin"]),
    ("destination", &["*:*"]),
    ("source", &["0.0.0.0/0", "::/0"]),
];

/// Kinds that show the same objects under two names, and the one to use.
const SAME_KIND: &[(&str, &str)] = &[
    ("net address-list", "security firewall address-list"),
    ("net port-list", "security firewall port-list"),
    (
        "security shared-objects address-list",
        "security firewall address-list",
    ),
    (
        "security shared-objects port-list",
        "security firewall port-list",
    ),
];

/// Objects that only a device or only a file gives.
const ONE_SIDED: [(&str, &str); 2] = [("auth user", "root"), ("net interface", "mgmt")];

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

/// An object of a configuration.
struct Entry {
    fields: Value,
    /// For an iRule, whether the text has the brace that ends it.
    rule_closed: Option<bool>,
    secrets: Vec<SecretValue>,
    /// The settings with a hidden secret.
    hidden: BTreeSet<String>,
    /// The device or F5 made it, so a saved configuration can leave it out.
    own: bool,
}

/// `(kind, full path)` to the object.
type Inventory = BTreeMap<(String, String), Entry>;

#[derive(Clone, Debug, Serialize)]
pub struct FieldChange {
    pub field: &'static str,
    pub before: String,
    pub after: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct ObjectChange {
    #[serde(rename = "fullPath")]
    pub full_path: String,
    pub kind: String,
    pub status: &'static str,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<FieldChange>,
}

/// A setting with a secret value. The value is not here.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Secret {
    #[serde(rename = "fullPath")]
    pub full_path: String,
    pub kind: String,
    /// The setting, such as `cert-key-chain rsa passphrase`.
    pub setting: String,
}

#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct Summary {
    pub added: usize,
    pub removed: usize,
    pub modified: usize,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct Diff {
    pub added: Vec<ObjectChange>,
    pub removed: Vec<ObjectChange>,
    pub modified: Vec<ObjectChange>,
    pub summary: Summary,
    /// Secrets that are not the same.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub secrets: Vec<Secret>,
    /// Secrets that one side hides. A device always hides them.
    #[serde(skip)]
    pub hidden_secrets: Vec<Secret>,
    /// Kinds, or a kind with a name, that one side has and the other cannot
    /// give.
    #[serde(skip)]
    pub not_compared: BTreeSet<String>,
}

impl Diff {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.added.is_empty()
            && self.removed.is_empty()
            && self.modified.is_empty()
            && self.secrets.is_empty()
    }
}

#[must_use]
pub fn compare(before: Side<'_>, after: Side<'_>) -> Diff {
    let mut diff = Diff::default();
    let sides = [before, after];
    let refused = |kind: &str| {
        let devices = sides.iter().filter_map(|side| side.unread);
        devices
            .into_iter()
            .any(|unread| !is_read(kind) || unread.iter().any(|one| one == kind))
    };
    let device = sides.iter().any(|side| side.unread.is_some());
    let mut a = inventory(before.text, &refused, &mut diff.not_compared);
    let mut b = inventory(after.text, &refused, &mut diff.not_compared);
    if device {
        let mut drop_one_sided = |one: &mut Inventory, other: &Inventory| {
            one.retain(|key, _| {
                let (kind, path) = (key.0.as_str(), key.1.as_str());
                let leaf = path.rsplit('/').next().unwrap_or(path);
                let keep = other.contains_key(key) || !ONE_SIDED.contains(&(kind, leaf));
                if !keep {
                    diff.not_compared.insert(format!("{kind} {path}"));
                }
                keep
            });
        };
        drop_one_sided(&mut a, &b);
        drop_one_sided(&mut b, &a);
    }

    let only = |one: &Inventory, other: &Inventory, status| -> Vec<ObjectChange> {
        one.iter()
            .filter(|(key, entry)| !(other.contains_key(*key) || device && entry.own))
            .map(|((kind, path), _)| change(kind, path, status, Vec::new()))
            .collect()
    };
    diff.added = only(&b, &a, "added");
    diff.removed = only(&a, &b, "removed");
    for (key, entry) in &a {
        let Some(other) = b.get(key) else { continue };
        let fields = changed_fields(entry, other);
        if !fields.is_empty() {
            diff.modified
                .push(change(&key.0, &key.1, "modified", fields));
        }
        for (setting, is_hidden) in changed_secrets(entry, other) {
            let secret = Secret {
                full_path: key.1.clone(),
                kind: key.0.clone(),
                setting: setting.to_owned(),
            };
            if device || is_hidden {
                diff.hidden_secrets.push(secret);
            } else {
                diff.secrets.push(secret);
            }
        }
    }
    diff.summary = Summary {
        added: diff.added.len(),
        removed: diff.removed.len(),
        modified: diff.modified.len(),
    };
    diff
}

fn change(kind: &str, path: &str, status: &'static str, fields: Vec<FieldChange>) -> ObjectChange {
    ObjectChange {
        full_path: path.to_owned(),
        kind: kind.to_owned(),
        status,
        fields,
    }
}

fn inventory(
    text: &str,
    refused: &impl Fn(&str) -> bool,
    not_compared: &mut BTreeSet<String>,
) -> Inventory {
    let config: BigipConfig = parse_bigip_conf(text, "Common");
    let partition = listed_partition(text);
    let source = TextSource {
        uri: "",
        text,
        partition: partition.as_deref().unwrap_or("Common"),
    };
    let (view, _) = read_view(&[source]);
    let supplied: HashSet<(&str, &str)> = view
        .objects()
        .filter(|object| object.parent().is_none() && is_supplied(*object))
        .filter_map(|object| Some((object.kind().as_str(), object.name()?)))
        .collect();

    let shells = StanzaSourceIndex::new(text);
    let mut typed = BTreeMap::new();
    for placed in &config.objects {
        if let Some(kind) = table_to_kind(placed.table_name) {
            typed.insert((kind, placed.full_path.as_str()), &placed.object);
        }
    }
    let mut inventory = Inventory::new();
    for (_, object) in &config.generic_objects {
        let (module, path) = (object.module.as_str(), object.identifier.as_str());
        let mut kind = format!("{module} {}", object.object_type);
        let is_ours = supplied.contains(&(kind.as_str(), path));
        if let Some((_, other)) = SAME_KIND.iter().find(|(one, _)| *one == kind) {
            (*other).clone_into(&mut kind);
        }
        if refused(&kind) {
            not_compared.insert(kind);
            continue;
        }
        let header = object.canon_fields();
        let block = block(&header, text);
        if kind == "sys provision" && !provisions(block) {
            continue;
        }
        // A setting without a name is on every device, and so is this partition,
        // which a saved configuration leaves out.
        let is_everywhere = path.is_empty() || kind == "auth partition" && path == "Common";
        let own = is_ours || is_everywhere || is_hidden(block) || is_root(&kind, path, block);
        let body = block.split_once('{').map_or("", |(_, body)| body);
        let body = body.rsplit_once('}').map_or(body, |(body, _)| body);
        let secrets = secrets_in_block(&kind, body);
        let hidden = hidden_settings(body);
        let family = object.object_type.split(' ').next().unwrap_or_default();
        let known = typed
            .get_key_value(&(family, path))
            .filter(|_| module == "ltm");
        let mut rule_closed = None;
        let (kind, fields) = match known {
            Some(((family, _), typed)) => {
                let mut fields = typed.canon_fields();
                offsets_to_text(&mut fields, text);
                if *family == "rule" {
                    // The typed object has a trimmed body.
                    fields["source"] = Value::String(object.body.clone());
                    let shell = object.range.and_then(|range| shells.at(range.start));
                    rule_closed = shell.map(|shell| shell.closed);
                }
                ((*family).to_owned(), fields)
            }
            None => (kind, Value::Null),
        };
        inventory.insert(
            (kind, path.to_owned()),
            Entry {
                fields,
                rule_closed,
                secrets,
                hidden,
                own,
            },
        );
    }
    inventory
}

/// The text of an object, from its canonical range: line, column and offset of
/// the start, then of the end.
fn block<'t>(fields: &Value, text: &'t str) -> &'t str {
    let at = |index: usize| usize::try_from(fields["range"]["r"][index].as_u64()?).ok();
    let range = at(2).zip(at(5));
    range
        .and_then(|(from, to)| text.get(from..to))
        .unwrap_or_default()
}

/// The words of a line of a block.
fn settings(block: &str) -> impl Iterator<Item = Vec<&str>> {
    block.lines().map(|line| line.split_whitespace().collect())
}

/// A device lists each module that it can have. A file has those with a level.
fn provisions(block: &str) -> bool {
    settings(block).any(|words| matches!(words[..], ["level", level] if level != "none"))
}

/// The device made the object and does not list it.
fn is_hidden(block: &str) -> bool {
    settings(block).any(|words| words == ["hidden", "true"])
}

/// A monitor, profile or persistence that states no parent. A user can create one
/// only from a parent.
fn is_root(kind: &str, path: &str, block: &str) -> bool {
    let family = kind.split(' ').take(2).collect::<Vec<_>>();
    matches!(family[..], ["ltm", "monitor" | "profile" | "persistence"])
        && path.starts_with("/Common/")
        && !settings(block).any(|words| words.first() == Some(&"defaults-from"))
}

fn hidden_settings(block: &str) -> BTreeSet<String> {
    let hidden = block.lines().filter(|line| line.contains(HIDDEN));
    hidden
        .filter_map(|line| line.split_whitespace().next())
        .map(str::to_owned)
        .collect()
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

/// The settings with other secrets, and whether one side hides them.
fn changed_secrets<'a>(before: &'a Entry, after: &'a Entry) -> Vec<(&'a str, bool)> {
    let sides = [before, after];
    let paths: BTreeSet<&str> = sides
        .iter()
        .flat_map(|side| &side.secrets)
        .map(|one| one.path.as_str())
        .collect();
    let changed = paths.into_iter().filter_map(|path| {
        let values = |side: &'a Entry| -> Vec<&'a str> {
            let all = side.secrets.iter().filter(|one| one.path == path);
            all.map(|one| one.value.as_str()).collect()
        };
        let setting = path.rsplit(' ').next().unwrap_or(path);
        let is_hidden = sides.iter().any(|side| side.hidden.contains(setting));
        (values(before) != values(after)).then_some((path, is_hidden))
    });
    changed.collect()
}

/// Compare the interesting fields of two objects.
fn changed_fields(before: &Entry, after: &Entry) -> Vec<FieldChange> {
    let mut changes = Vec::new();
    let both_closed = before.rule_closed == Some(true) && after.rule_closed == Some(true);
    for &field in INTERESTING_FIELDS {
        let (b, a) = (
            field_value(&before.fields, field),
            field_value(&after.fields, field),
        );
        let is_default = |value: &str| value.is_empty() || is_one_of(DEFAULTS, field, value);
        let same = b == a
            || (b.is_empty() || a.is_empty()) && is_default(&b) && is_default(&a)
            || field == "source" && both_closed && tcl_irules::same_rule_source_for_diff(&b, &a);
        if !same {
            changes.push(FieldChange {
                field,
                before: b,
                after: a,
            });
        }
    }
    if let (Some(a), Some(b)) = (before.rule_closed, after.rule_closed)
        && a != b
    {
        changes.push(FieldChange {
            field: "stanza_closed",
            before: a.to_string(),
            after: b.to_string(),
        });
    }
    changes
}

fn is_one_of(defaults: &[(&str, &[&str])], field: &str, value: &str) -> bool {
    let mut defaults = defaults.iter().filter(|(name, _)| *name == field);
    defaults.any(|(_, values)| values.contains(&value))
}

/// Extract a field as a comparable string.
fn field_value(object: &Value, field: &str) -> String {
    let Some(value) = object.get(field) else {
        return String::new();
    };
    if let Value::String(value) = value {
        let value = unquoted(value);
        return if value == "none" { "" } else { value }.to_owned();
    }
    let items = value["L"]["items"].as_array().or(value["t"].as_array());
    let Some(items) = items.or(value.as_array()) else {
        return match value {
            Value::Null => String::new(),
            _ => value["s"]
                .as_str()
                .or(value["e"].as_str())
                .map_or_else(|| value.to_string(), |word| unquoted(word).to_owned()),
        };
    };
    let mut items: Vec<String> = items.iter().filter_map(item).collect();
    // iRules run in their order.
    if field != "rules" {
        items.sort();
    }
    items.join(", ")
}

/// One item of a list, or none if it is only a status of the device.
fn item(item: &Value) -> Option<String> {
    let value = item.get("v").unwrap_or(item);
    if let Some(word) = value.as_str() {
        return Some(unquoted(word).to_owned());
    }
    let fields = &value["d"];
    match value["__t"].as_str() {
        Some("BigipPoolMember") => {
            let name = item["k"].as_str()?;
            let settings = fields["field_offsets"]["m"].as_object()?;
            // The device made the member from the answer of a DNS server.
            if settings.get("ephemeral").and_then(Value::as_str) == Some("true") {
                return None;
            }
            let mut stated = Vec::new();
            for (setting, value) in settings {
                let value = value.as_str().map_or_default(unquoted);
                if !matches!(value, "" | "none") && !is_one_of(MEMBER_DEFAULTS, setting, value) {
                    let value = value.split_whitespace().collect::<Vec<_>>().join(" ");
                    stated.push(format!("{setting} {value}"));
                }
            }
            stated.sort();
            Some(format!("{name} {{ {} }}", stated.join(" ")))
        }
        Some("ProfileAttachment") => {
            let path = fields["path"].as_str()?;
            Some(match fields["context"].as_str() {
                None | Some("" | "all") => path.to_owned(),
                Some(context) => format!("{path} {{ context {context} }}"),
            })
        }
        Some("PersistenceAttachment") => {
            let path = fields["path"].as_str()?;
            let default = fields["default"].as_bool() == Some(true);
            let default = if default { " { default yes }" } else { "" };
            Some(format!("{path}{default}"))
        }
        _ => Some(value.to_string()),
    }
}

/// `*:*` and `"*:*"` are the same word.
fn unquoted(word: &str) -> &str {
    word.strip_prefix('"')
        .and_then(|word| word.strip_suffix('"'))
        .filter(|word| !word.contains(['"', '\\']))
        .unwrap_or(word)
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE: &str = include_str!("../tests/fixtures/saved.conf");
    const DEVICE: &str = include_str!("../tests/fixtures/device.conf");

    fn both_ways(device: &str) -> [Diff; 2] {
        let file = Side {
            text: FILE,
            unread: None,
        };
        let device = Side {
            text: device,
            unread: Some(&[]),
        };
        [compare(file, device), compare(device, file)]
    }

    #[test]
    fn a_device_equals_its_own_file() {
        for diff in both_ways(DEVICE) {
            assert!(diff.is_empty(), "{diff:#?}");
            let kinds: Vec<_> = diff.not_compared.iter().map(String::as_str).collect();
            assert_eq!(
                kinds,
                [
                    "apm resource remote-desktop rdp",
                    "auth user /Common/root",
                    "net interface mgmt"
                ]
            );
        }
    }

    #[test]
    fn a_value_that_is_not_the_default_is_a_difference() {
        for (from, to, path, field) in [
            ("dynamic-ratio 1", "dynamic-ratio 2", "/Shop/p", "members"),
            ("delay-timeout 0", "delay-timeout 9", "/Shop/p", "members"),
            ("logging disabled", "logging enabled", "/Shop/p", "members"),
            ("state up", "state user-down", "/Shop/p", "members"),
            (
                "session monitor-enabled",
                "session user-disabled",
                "/Shop/p",
                "members",
            ),
            (
                "load-balancing-mode round-robin",
                "load-balancing-mode least-sessions",
                "/Shop/p",
                "load_balancing_mode",
            ),
            ("context all", "context clientside", "/Shop/v", "profiles"),
            ("snatpool none", "snatpool /Shop/s", "/Shop/v", "snatpool"),
            (
                "destination \"*:*\"",
                "destination *:81",
                "/Shop/m",
                "destination",
            ),
        ] {
            assert_eq!(DEVICE.matches(from).count(), 1, "{from}");
            for diff in both_ways(&DEVICE.replace(from, to)) {
                let changes: Vec<_> = diff
                    .modified
                    .iter()
                    .flat_map(|one| {
                        let fields = one.fields.iter();
                        fields.map(|change| (one.full_path.as_str(), change.field))
                    })
                    .collect();
                assert_eq!(changes, [(path, field)], "{to}");
                assert_eq!(diff.added.len() + diff.removed.len(), 0, "{to}");
            }
        }
    }

    #[test]
    fn an_object_of_the_user_is_a_difference() {
        let more = "ltm profile tcp /Common/mine {\n    defaults-from /Common/tcp\n}\n\
                    sys provision apm {\n    level nominal\n}\n\
                    ltm monitor http2 /Common/mine {\n    defaults-from /Common/http2\n}\n";
        let [added, removed] = both_ways(&format!("{DEVICE}{more}"));
        for changes in [&added.added, &removed.removed] {
            let names: Vec<_> = changes
                .iter()
                .map(|one| (one.kind.as_str(), one.full_path.as_str()))
                .collect();
            let expected = [
                ("ltm monitor http2", "/Common/mine"),
                ("profile", "/Common/mine"),
                ("sys provision", "apm"),
            ];
            assert_eq!(names, expected);
        }
    }

    #[test]
    fn a_changed_object_of_f5_is_a_difference() {
        let monitor = |interval: &str| {
            format!("ltm monitor http /Common/http {{\n    destination *:{interval}\n}}\n")
        };
        let (old, new) = (monitor("80"), monitor("81"));
        let device = Side {
            text: &new,
            unread: Some(&[]),
        };
        let file = |text| Side { text, unread: None };
        let changed = compare(file(&old), device).modified;
        assert_eq!(changed[0].full_path, "/Common/http");
        assert!(compare(file(&new), device).is_empty());
        assert!(compare(file(""), device).is_empty());
    }

    #[test]
    fn an_object_that_only_the_file_has_is_a_difference() {
        let text = "net port-list /Shop/web {\n    ports {\n        80 { }\n    }\n}\n\
                    security nat policy /Shop/out { }\n";
        let file = Side { text, unread: None };
        let device = |unread| Side {
            text: "",
            unread: Some(unread),
        };
        let removed = compare(file, device(&[])).removed;
        assert_eq!(removed.len(), 2, "{removed:#?}");
        let refused = ["security nat policy".to_owned()];
        let diff = compare(file, device(&refused));
        assert_eq!(diff.removed.len(), 1);
        assert_eq!(diff.not_compared.len(), 1);
    }

    #[test]
    fn a_secret_that_differs_has_a_name_and_no_value() {
        let profile = |secret: &str| {
            format!(
                "ltm profile client-ssl /Shop/tls {{\n    cert-key-chain {{\n        rsa {{\n            \
                 passphrase {secret}\n        }}\n    }}\n}}\n"
            )
        };
        let (one, two, hidden) = (profile("first-one"), profile("other-one"), profile(HIDDEN));
        let file = |text| Side { text, unread: None };
        assert!(compare(file(&one), file(&one)).is_empty());

        let diff = compare(file(&one), file(&two));
        assert_eq!(diff.secrets.len(), 1);
        assert_eq!(diff.secrets[0].setting, "cert-key-chain rsa passphrase");
        let shown = format!("{diff:?} {}", serde_json::to_string(&diff).unwrap());
        assert!(!shown.contains("-one"), "{shown}");

        let device = Side {
            text: &hidden,
            unread: Some(&[]),
        };
        for diff in [
            compare(file(&one), device),
            compare(file(&one), file(&hidden)),
        ] {
            assert!(diff.is_empty());
            assert_eq!(diff.hidden_secrets.len(), 1);
        }
    }

    #[test]
    fn two_files_keep_the_objects_of_f5_apart() {
        let file = |text| Side { text, unread: None };
        let supplied = "ltm profile tcp /Common/s3-tcp {\n    defaults-from /Common/tcp\n}\n";
        assert_eq!(compare(file(""), file(supplied)).added.len(), 1);
    }
}
