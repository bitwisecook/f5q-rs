// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! Object-aware diff between two configurations.
//!
//! A saved configuration leaves out what a device states: F5's own objects,
//! and each setting with its default. Such a difference is not in the report.
//! A setting with another value is.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use bigip_conf::hide::{HIDDEN, SecretValue, hide_in_block, places_to_check, secrets_in_block};
use bigip_conf_tree::canonical::Canon;
use bigip_conf_tree::parser::parse_bigip_conf;
use f5q_query::supplied::is_supplied;
use f5q_query::view::{TextSource, listed_partition, read_view};
use serde::Serialize;
use serde_json::Value;

use crate::live::is_read;
use crate::settings::{self, EMPTY, PRESENT, Settings};

/// One of the two configurations.
#[derive(Clone, Copy)]
pub struct Side<'a> {
    /// SCF text.
    pub text: &'a str,
    /// For a file, none. For a device, the kinds that it refused, and `kind
    /// field` for each field that its text leaves out.
    pub unread: Option<&'a [String]>,
}

/// Defaults that the SDK does not have, by the end of the name of a setting.
const DEFAULTS: &[(&str, &[&str])] = &[
    ("destination", &["*:*"]),
    ("load-balancing-mode", &["round-robin"]),
    ("source", &["0.0.0.0/0", "::/0"]),
    ("source-address-translation type", &[""]),
    // The status of a policy. The SDK has the one of a new draft.
    ("status", &["published"]),
    ("translate-address", &["enabled"]),
    ("translate-port", &["enabled"]),
    // The server listens on every VLAN except those in its list.
    ("vlans-disabled", &[PRESENT]),
];

/// The same for a member of a pool.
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
];

/// Words without a value that are the default in an entry of a list. A saved
/// configuration has only the opposite word, such as `response` or `tagged`.
const DEFAULT_WORDS: &[(&str, &[&str])] = &[
    (
        "rules ",
        &[
            "case-insensitive",
            "external",
            "present",
            "remote",
            "request",
        ],
    ),
    ("interfaces ", &["untagged"]),
    // The SDK reads the interfaces of a VLAN as its members.
    ("members ", &["untagged"]),
];

/// What the `session` and `state` of a node or a member are without a decision
/// of a person. The device sets them from the answers of its monitors.
const STATUS: &[(&str, &[&str])] = &[
    ("session", &["", "user-enabled", "monitor-enabled"]),
    (
        "state",
        &[
            "",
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

/// The settings of a text that a person writes, such as code. A secret in one has
/// no name, so its value is not shown if the text sounds like it has one.
const FREE_TEXT: [&str; 6] = ["args", "code", "definition", "records", "run", "send"];

/// Settings that REST does not give, or that the SDK does not read from it.
const NOT_GIVEN: &[(&str, &[&str])] = &[
    (
        "apm policy agent response-analytics",
        &["excluded-content-types"],
    ),
    ("cm device-group", &["hidden"]),
    ("cm trust-domain", &["guid"]),
    ("ltm profile client-ssl", &["inherit-ca-certkeychain"]),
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

/// The short name of a kind.
fn short_kind(kind: &str) -> &str {
    let mut words = kind.split(' ');
    match (words.next(), words.next()) {
        (
            Some("ltm"),
            Some(
                family @ ("virtual" | "pool" | "node" | "profile" | "monitor" | "data-group"
                | "snatpool" | "persistence" | "rule"),
            ),
        ) => family,
        _ => kind,
    }
}

/// An object of a configuration.
struct Entry {
    kind: String,
    settings: Settings,
    /// A person can have written a secret in its text.
    check: bool,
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
    pub field: String,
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
    /// Settings that only one side states, with a default that is not known.
    /// Nobody can tell if they are the same.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub uncertain: BTreeSet<String>,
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
        let pair = Pair {
            before: entry,
            after: other,
            inventories: [&a, &b],
            sides,
        };
        let fields = pair.changes(&mut diff.uncertain);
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
    let config = parse_bigip_conf(text, "Common");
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

    let kinds: BTreeSet<String> = config
        .generic_objects
        .iter()
        .map(|(_, object)| format!("{} {}", object.module, object.object_type))
        .collect();
    let kinds: Vec<_> = kinds.iter().map(String::as_str).collect();
    let mut settings = settings::read(text, &kinds);
    let to_check: HashSet<String> = places_to_check(text).into_iter().collect();
    let mut inventory = Inventory::new();
    for (_, object) in &config.generic_objects {
        let (module, path) = (object.module.as_str(), object.identifier.as_str());
        let mut kind = format!("{module} {}", object.object_type);
        let is_ours = supplied.contains(&(kind.as_str(), path));
        let check = to_check.contains(&format!("{kind} {path}"));
        let leaf = path.rsplit('/').next().unwrap_or(path);
        let settings = [path.to_owned(), leaf.to_owned(), format!("/Common/{path}")]
            .into_iter()
            .find_map(|name| settings.remove(&(kind.clone(), name)));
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
        let shown = hide_in_block(&kind, body);
        let mut settings = settings.unwrap_or_else(|| settings::of_block(&shown));
        settings.add_unread(&shown);
        // The folder gives this status, and a file does not repeat it.
        if kind == "ltm policy" && path.contains("/Drafts/") {
            let status = settings.stated.entry("status".to_owned());
            status.or_insert_with(|| "draft".to_owned());
        }
        inventory.insert(
            (short_kind(&kind).to_owned(), path.to_owned()),
            Entry {
                kind,
                settings,
                check,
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

/// One object on both sides.
struct Pair<'a> {
    before: &'a Entry,
    after: &'a Entry,
    inventories: [&'a Inventory; 2],
    sides: [Side<'a>; 2],
}

impl Pair<'_> {
    fn changes(&self, uncertain: &mut BTreeSet<String>) -> Vec<FieldChange> {
        let [a, b] = [self.before, self.after].map(|entry| &entry.settings.stated);
        let names: BTreeSet<&String> = a.keys().chain(b.keys()).collect();
        let mut changes: Vec<FieldChange> = Vec::new();
        // An entry that only one side has, such as a member, is one change.
        let mut entry: Option<&str> = None;
        for name in names {
            if entry.is_some_and(|entry| {
                name.strip_prefix(entry)
                    .is_some_and(|rest| rest.starts_with(' '))
            }) {
                continue;
            }
            let (before, after) = match (a.get(name), b.get(name)) {
                (Some(before), Some(after)) => (before.clone(), after.clone()),
                (Some(before), None) => match self.other(name, before, 0) {
                    Other::Value(after) => (before.clone(), after),
                    Other::Unknown => {
                        uncertain.insert(format!("{} {name}", self.before.kind));
                        continue;
                    }
                },
                (None, Some(after)) => match self.other(name, after, 1) {
                    Other::Value(before) => (before, after.clone()),
                    Other::Unknown => {
                        uncertain.insert(format!("{} {name}", self.after.kind));
                        continue;
                    }
                },
                (None, None) => continue,
            };
            if is_secret(&before) || is_secret(&after) || self.is_same(name, &before, &after) {
                continue;
            }
            if before == PRESENT && after.is_empty() || after == PRESENT && before.is_empty() {
                entry = Some(name);
            }
            let first = name.split(' ').next().unwrap_or(name);
            let shown = |value: String| {
                if (self.before.check || self.after.check) && FREE_TEXT.contains(&first) {
                    "(not shown, because it can hold a secret)".to_owned()
                } else {
                    value
                }
            };
            changes.push(FieldChange {
                field: name.clone(),
                before: shown(before),
                after: shown(after),
            });
        }
        changes
    }

    /// The value that a setting has on the side that does not state it. `at` is
    /// the side that states it.
    fn other(&self, name: &str, value: &str, at: usize) -> Other {
        let entries = [self.before, self.after];
        let (stating, silent) = (entries[at], entries[1 - at]);
        let unset = || Other::Value(String::new());
        if value.is_empty() {
            return unset();
        }
        // REST gives a list of one word as the word: `allow-service default`.
        let list = name.rsplit_once(' ').filter(|_| value == PRESENT);
        let as_word = list.is_some_and(|(list, word)| {
            let other = silent.settings.stated.get(list);
            other.is_some_and(|other| other == word)
        });
        let as_list = silent.settings.stated.get(&format!("{name} {value}"));
        if as_word || as_list.is_some_and(|other| other == PRESENT) {
            return Other::Value(value.to_owned());
        }
        let device = |side: usize| self.sides[side].unread;
        let left_out = |setting: &str| {
            let all = device(1 - at).unwrap_or_default().iter();
            all.into_iter()
                .any(|one| *one == format!("{} {setting}", stating.kind))
        };
        let first = name.split(' ').next().unwrap_or(name);
        let not_given = |(kind, settings): &(&str, &[&str])| {
            device(1 - at).is_some() && *kind == stating.kind && settings.contains(&first)
        };
        if left_out(first) || NOT_GIVEN.iter().any(not_given) {
            return Other::Unknown;
        }
        // The SDK gives no chain that a profile inherits.
        let chain = |side: &Entry| {
            let mut paths = side.settings.stated.keys();
            paths.any(|path| path.starts_with("cert-key-chain "))
        };
        let own_certificate = silent.settings.stated.contains_key("cert");
        if first == "cert-key-chain"
            && !own_certificate
            && !chain(silent)
            && device(1 - at).is_some()
        {
            return Other::Unknown;
        }
        // The SDK gives a chain that repeats the certificate and the key of the
        // profile only as these two.
        if let Some(chain) = name.strip_prefix("cert-key-chain ")
            && let Some((_, setting)) = chain.split_once(' ')
            && let Some(own) = silent.settings.stated.get(setting)
        {
            return Other::Value(own.clone());
        }
        if matches!(name, "cert" | "chain" | "key") {
            let stated = &silent.settings.stated;
            let chain = |(path, _): &(&String, &String)| {
                path.starts_with("cert-key-chain ") && path.rsplit(' ').next() == Some(name)
            };
            if let Some((_, value)) = stated.iter().find(chain) {
                return Other::Value(value.clone());
            }
        }
        // A device gives only the names of the entries in some lists.
        let only_name = |(end, _): (usize, &str)| {
            let entry = &name[..end];
            let inside = format!("{entry} ");
            let stated = &silent.settings.stated;
            let next = stated.range(inside.clone()..).next();
            stated.get(entry).is_some_and(|value| value == PRESENT)
                && !next.is_some_and(|(name, _)| name.starts_with(&inside))
        };
        // A profile without a side is for both sides.
        let can_miss = device(1 - at).is_some() && first != "profiles";
        let is_name = name != first && silent.settings.names.contains(first);
        if can_miss && (is_name || name.match_indices(' ').any(only_name)) {
            return Other::Unknown;
        }
        if value == PRESENT {
            let inside = format!("{name} ");
            let mut next = silent.settings.stated.range(inside.clone()..);
            if next
                .next()
                .is_some_and(|(path, _)| path.starts_with(&inside))
            {
                return Other::Value(value.to_owned());
            }
            let word = name.rsplit(' ').next().unwrap_or(name);
            let is_switch = matches!(word, "enabled" | "disabled");
            return if is_switch && device(at).is_some() {
                Other::Unknown
            } else {
                unset()
            };
        }
        if let Some(parent) = stating.settings.stated.get("defaults-from") {
            if let Some(inherited) = self.inherited(&stating.kind, parent, name) {
                return Other::Value(inherited);
            }
        } else if self.defaults(name).is_some() {
            return unset();
        } else if let Some(default) = silent.settings.defaults.get(name) {
            return Other::Value(default.clone());
        }
        // A file leaves out only what is the default, and a device states all.
        if device(at).is_some() && device(1 - at).is_none() {
            return Other::Unknown;
        }
        unset()
    }

    /// The value of a setting in the nearest parent that states it.
    fn inherited(&self, kind: &str, parent: &str, name: &str) -> Option<String> {
        let mut parent = parent.to_owned();
        // A profile cannot inherit from itself, but a text can say so.
        for _ in 0..16 {
            let key = (short_kind(kind).to_owned(), parent);
            let found: Vec<_> = self
                .inventories
                .iter()
                .filter_map(|all| all.get(&key))
                .collect();
            let stated = |setting: &str| {
                let mut all = found.iter().map(|entry| &entry.settings.stated);
                all.find_map(|all| all.get(setting).cloned())
            };
            if let Some(value) = stated(name) {
                return Some(value);
            }
            parent = stated("defaults-from").filter(|parent| !parent.is_empty())?;
        }
        None
    }

    fn is_same(&self, name: &str, before: &str, after: &str) -> bool {
        // REST has `true` for a word that tmsh writes without a value.
        let is_on = |value: &str| matches!(value, PRESENT | "true");
        if before == after || is_on(before) && is_on(after) {
            return true;
        }
        let word = name.rsplit(' ').next().unwrap_or(name);
        let in_entry = name.split(' ').count() > 2
            && DEFAULT_WORDS
                .iter()
                .any(|(list, words)| name.starts_with(list) && words.contains(&word));
        if in_entry
            && [before, after]
                .iter()
                .all(|one| matches!(*one, "" | "false") || is_on(one))
        {
            return true;
        }
        if name == "code" {
            return normalise_irule_source(before) == normalise_irule_source(after);
        }
        let is_device = self.sides.iter().any(|side| side.unread.is_some());
        let default = |value: &str| {
            value.is_empty()
                || value == EMPTY && is_device
                || self.defaults(name).is_some_and(|all| all.contains(&value))
        };
        let is_status = matches!(name.rsplit(' ').next(), Some("session" | "state"));
        (is_status || before.is_empty() || after.is_empty()) && default(before) && default(after)
    }

    /// The defaults of a setting that the tables have.
    fn defaults(&self, name: &str) -> Option<&'static [&'static str]> {
        let (block, word) = name.rsplit_once(' ').unwrap_or(("", name));
        let member = block.strip_prefix("members ");
        let is_member = member.is_some_and(|member| !member.contains(' '));
        let is_node = short_kind(&self.before.kind) == "node" && block.is_empty();
        let (table, name): (&[_], _) = if is_member {
            (MEMBER_DEFAULTS, word)
        } else {
            (DEFAULTS, name)
        };
        let status = if is_member || is_node { STATUS } else { &[] };
        let mut all = table.iter().chain(status);
        all.find(|(setting, _)| *setting == name)
            .map(|(_, values)| *values)
    }
}

enum Other {
    Value(String),
    Unknown,
}

fn is_secret(value: &str) -> bool {
    value.contains(HIDDEN) || matches!(value, "<clear>" | "<encrypted>")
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

#[cfg(test)]
mod tests {
    use bigip_conf::view_text::full_text;
    use serde_json::json;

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

    /// REST replies of a lab guest, with the text of the same objects in its UCS.
    fn traffic_objects() -> Vec<(&'static str, Value, &'static str)> {
        vec![
            (
                "ltm virtual-address",
                json!({ "name": "192.0.2.9", "address": "192.0.2.9", "arp": "enabled",
                    "icmpEcho": "enabled", "mask": "255.255.255.255" }),
                "address 192.0.2.9\n arp enabled\n icmp-echo enabled\n mask 255.255.255.255",
            ),
            (
                "ltm monitor http",
                json!({ "name": "m", "defaultsFrom": "/Common/http", "adaptive": "disabled",
                    "ipDscp": 0, "interval": 5 }),
                "adaptive disabled\n defaults-from /Common/http\n interval 5\n ip-dscp 0",
            ),
            (
                "cm trust-domain",
                json!({ "name": "Root", "caDevices": ["/Common/a"],
                    "caDevicesReference": [{ "link": "https://localhost/mgmt/tm/cm/device/a" }],
                    "trustGroup": "/Common/g" }),
                "ca-devices { /Common/a }\n guid 3e7b\n trust-group /Common/g",
            ),
            (
                "ltm profile client-ssl",
                json!({ "name": "own", "defaultsFrom": "/Common/clientssl",
                    "cert": "/Common/default.crt", "key": "/Common/default.key",
                    "certKeyChain": [{ "name": "default", "appService": "none",
                        "cert": "/Common/default.crt", "chain": "none",
                        "key": "/Common/default.key", "usage": "SERVER" }] }),
                "cert-key-chain {\n default {\n \
                 cert /Common/default.crt\n key /Common/default.key\n }\n }\n \
                 defaults-from /Common/clientssl\n inherit-certkeychain true",
            ),
            (
                "ltm monitor external",
                json!({ "name": "me", "defaultsFrom": "/Common/external",
                    "apiRawValues": { "userDefined LABQ": r"a \\ c" } }),
                r#"defaults-from /Common/external
                   user-defined LABQ "a \\ c""#,
            ),
            (
                "ltm profile client-ssl",
                json!({ "name": "cs", "defaultsFrom": "/Common/clientssl",
                    "inheritCaCertkeychain": "true", "inheritCertkeychain": "true",
                    "certKeyChain": [{ "name": "default", "cert": "/Common/default.crt",
                        "key": "/Common/default.key" }] }),
                "cert-key-chain {\n default {\n cert /Common/default.crt\n \
                 key /Common/default.key\n }\n }\n defaults-from /Common/clientssl\n \
                 inherit-ca-certkeychain true\n inherit-certkeychain true",
            ),
            (
                "ltm virtual",
                json!({ "name": "v", "creationTime": "2026-12-24T13:09:41Z",
                    "lastModifiedTime": "2026-12-24T13:09:41Z", "vlansDisabled": true,
                    "serversslUseSni": "disabled", "destination": "/Shop/192.0.2.9:80" }),
                "creation-time 2026-12-24:13:09:41\n destination /Shop/192.0.2.9:80\n \
                 last-modified-time 2026-12-24:13:09:41\n serverssl-use-sni disabled",
            ),
        ]
    }

    fn other_objects() -> Vec<(&'static str, Value, &'static str)> {
        vec![
            (
                "net route-domain",
                json!({ "name": "0", "id": 0,
                    "vlans": ["/Common/ha", "/Common/server", "/Common/client"] }),
                "id 0\n vlans {\n /Common/client\n /Common/server\n /Common/ha\n }",
            ),
            (
                "net self",
                json!({ "name": "s", "address": "192.0.2.1/24", "allowService": ["default"] }),
                "address 192.0.2.1/24\n allow-service {\n default\n }",
            ),
            (
                "net vlan",
                json!({ "name": "l", "interfacesReference": { "isSubcollection": true,
                    "items": [{ "name": "1.1", "fullPath": "1.1", "untagged": true }] } }),
                "interfaces {\n 1.1 { }\n }",
            ),
            (
                "sys folder",
                json!({ "name": "s", "deviceGroup": "/Common/dg", "hidden": "false",
                    "inheritedDevicegroup": "false", "trafficGroup": "/Common/t" }),
                "device-group /Common/dg\n hidden false\n inherited-devicegroup false\n \
                 traffic-group /Common/t",
            ),
            (
                "apm policy policy-item",
                json!({ "name": "i", "color": 1, "itemType": "action", "agents": [
                    { "name": "/Shop/a", "partition": "Shop", "type": "ending-deny" }] }),
                "agents {\n /Shop/a {\n type ending-deny\n }\n }\n color 1\n item-type action",
            ),
            (
                "apm policy access-policy",
                json!({ "name": "p", "defaultEnding": "/Shop/no", "startItem": "/Shop/ent",
                    "items": [{ "name": "/Shop/ent" }, { "name": "/Shop/no" }] }),
                "default-ending /Shop/no\n items {\n /Shop/ent { }\n /Shop/no { }\n }\n \
                 start-item /Shop/ent",
            ),
            (
                "security firewall policy",
                json!({ "name": "f", "rulesReference": { "isSubcollection": true, "items": [
                    { "name": "r1", "action": "accept", "ipProtocol": "any",
                      "description": "a b" }] } }),
                "rules {\n r1 {\n action accept\n description \"a b\"\n ip-protocol any\n }\n }",
            ),
        ]
    }

    #[test]
    fn a_tagged_interface_is_not_the_same_as_an_untagged_one() {
        let vlan = json!({ "name": "l", "partition": "Shop", "fullPath": "/Shop/l",
            "interfacesReference": { "isSubcollection": true,
                "items": [{ "name": "1.1", "fullPath": "1.1", "untagged": true }] } });
        let device = full_text(&crate::canned::rest("net vlan", &vlan), |_| true).text;
        let file = "net vlan /Shop/l {\n interfaces {\n 1.1 {\n tagged\n }\n }\n}\n";
        for (text, same) in [(file, false), (&file.replace("tagged\n", ""), true)] {
            let diff = compare(
                Side { text, unread: None },
                Side {
                    text: &device,
                    unread: Some(&[]),
                },
            );
            assert_eq!(diff.is_empty(), same, "{diff:?}");
        }
    }

    #[test]
    fn a_rest_reply_equals_its_own_file() {
        let all = traffic_objects().into_iter().chain(other_objects());
        for (kind, item, file) in all {
            let mut item = item;
            let name = format!("/Shop/{}", item["name"].as_str().unwrap());
            item["partition"] = json!("Shop");
            item["fullPath"] = json!(name);
            let read = full_text(&crate::canned::rest(kind, &item), |_| true);
            let left_out: Vec<_> = read.left_out.into_iter().collect();
            let file = format!("{kind} {name} {{\n {file}\n}}\n");
            let (file, device) = (
                Side {
                    text: &file,
                    unread: None,
                },
                Side {
                    text: &read.text,
                    unread: Some(&left_out),
                },
            );
            for diff in [compare(file, device), compare(device, file)] {
                assert!(diff.is_empty(), "{kind}: {:?}", diff.modified);
                // The SDK reads only the names of the agents. The others are not in REST.
                let uncertain: Vec<_> = diff.uncertain.iter().map(String::as_str).collect();
                let expected: &[&str] = match name.as_str() {
                    "/Shop/i" => &["apm policy policy-item agents /Shop/a type"],
                    "/Shop/cs" => &[
                        "ltm profile client-ssl cert-key-chain default cert",
                        "ltm profile client-ssl cert-key-chain default key",
                    ],
                    "/Shop/own" => &["ltm profile client-ssl cert-key-chain default usage"],
                    "/Shop/Root" => &["cm trust-domain guid"],
                    _ => &[],
                };
                assert_eq!(uncertain, expected);
            }
        }
    }

    #[test]
    fn a_value_that_is_not_the_default_is_a_difference() {
        for (from, to, path, field) in [
            (
                "dynamic-ratio 1",
                "dynamic-ratio 2",
                "/Shop/p",
                "members /Shop/192.0.2.1:80 dynamic-ratio",
            ),
            (
                "delay-timeout 0",
                "delay-timeout 9",
                "/Shop/p",
                "members /Shop/192.0.2.1:80 delay-timeout",
            ),
            (
                "logging disabled",
                "logging enabled",
                "/Shop/p",
                "members /Shop/192.0.2.1:80 logging",
            ),
            (
                "state up",
                "state user-down",
                "/Shop/p",
                "members /Shop/192.0.2.1:80 state",
            ),
            (
                "session monitor-enabled",
                "session user-disabled",
                "/Shop/p",
                "members /Shop/192.0.2.1:80 session",
            ),
            (
                "load-balancing-mode round-robin",
                "load-balancing-mode least-sessions",
                "/Shop/p",
                "load-balancing-mode",
            ),
            (
                "context all",
                "context clientside",
                "/Shop/v",
                "profiles /Common/http context",
            ),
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
                        fields.map(|change| (one.full_path.as_str(), change.field.as_str()))
                    })
                    .collect();
                assert_eq!(changes, [(path, field)], "{to}");
                assert_eq!(diff.added.len() + diff.removed.len(), 0, "{to}");
            }
        }
    }

    #[test]
    fn every_setting_is_compared() {
        let text = |address: &str, timeout: &str| {
            format!(
                "ltm profile tcp /Common/tcp {{\n    idle-timeout 300\n    nagle auto\n}}\n\
                 net self /Shop/s {{\n    address {address}/24\n    vlan /Common/v\n}}\n\
                 ltm profile tcp /Shop/t {{\n    defaults-from /Common/tcp\n{timeout}}}\n"
            )
        };
        let file = |text| Side { text, unread: None };
        let device = |text| Side {
            text,
            unread: Some(&[]),
        };
        let old = text("192.0.2.1", "    idle-timeout 600\n");
        let new = text("192.0.2.7", "    idle-timeout 900\n");
        for diff in [
            compare(file(&old), file(&new)),
            compare(file(&old), device(&new)),
        ] {
            let shown = serde_json::to_value(&diff.modified).unwrap();
            assert_eq!(shown[0]["fields"][0]["field"], "address");
            assert_eq!(shown[1]["fields"][0]["field"], "idle-timeout");
            assert_eq!(shown[1]["fields"][0]["after"], "900");
            assert_eq!(diff.summary.modified, 2, "{diff:#?}");
        }

        // The device states what the profile has from its parent.
        let saved = text("192.0.2.1", "");
        let same = text("192.0.2.1", "    idle-timeout 300\n    nagle auto\n");
        assert!(compare(file(&saved), device(&same)).is_empty());
        let changed = text("192.0.2.1", "    idle-timeout 300\n    nagle disabled\n");
        let diff = compare(file(&saved), device(&changed));
        assert_eq!(diff.modified[0].fields[0].field, "nagle");
        assert_eq!(diff.modified[0].fields[0].before, "auto");
    }

    #[test]
    fn an_unknown_default_has_a_name() {
        let stanza =
            |more: &str| format!("ltm monitor mqtt /Shop/q {{\n    interval 5\n{more}}}\n");
        let (saved, stated) = (stanza(""), stanza("    new-setting 7\n"));
        let file = |text| Side { text, unread: None };
        let device = Side {
            text: &stated,
            unread: Some(&[]),
        };
        let diff = compare(file(&saved), device);
        assert!(diff.is_empty(), "{diff:#?}");
        let names: Vec<_> = diff.uncertain.iter().collect();
        assert_eq!(names, ["ltm monitor mqtt new-setting"]);
        // A file states only what is not the default.
        assert_eq!(compare(file(&saved), file(&stated)).summary.modified, 1);

        // The text of the device does not hold the field.
        let left_out = ["ltm monitor mqtt new-setting".to_owned()];
        let device = Side {
            text: &saved,
            unread: Some(&left_out),
        };
        let diff = compare(file(&stated), device);
        assert!(diff.is_empty());
        assert_eq!(diff.uncertain.len(), 1);
    }

    #[test]
    fn a_text_that_can_hold_a_secret_is_not_shown() {
        let monitor = |token: &str| {
            format!("ltm monitor http /Shop/m {{\n    send \"GET / Authorization: {token}\"\n}}\n")
        };
        let (old, new) = (monitor("abc123"), monitor("xyz789"));
        let file = |text| Side { text, unread: None };
        let diff = compare(file(&old), file(&new));
        assert_eq!(diff.modified[0].fields[0].field, "send");
        let shown = format!("{diff:?}");
        assert!(!shown.contains("abc123") && !shown.contains("xyz789"));
    }

    #[test]
    fn a_member_that_one_side_has_is_one_change() {
        let more = "        /Shop/192.0.2.3:80 {\n            address 192.0.2.3\n            \
                    ratio 4\n        }\n    }\n    monitor /Shop/m";
        let device = DEVICE.replacen("    }\n    monitor /Shop/m", more, 1);
        let [added, _] = both_ways(&device);
        let fields = &added.modified[0].fields;
        assert_eq!(fields.len(), 1, "{fields:#?}");
        assert_eq!(fields[0].field, "members /Shop/192.0.2.3:80");
        assert_eq!(fields[0].after, "present");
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
                ("monitor", "/Common/mine"),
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
