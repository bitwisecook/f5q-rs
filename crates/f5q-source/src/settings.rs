// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! Every setting of the objects in a configuration text, for a comparison.

use std::collections::{BTreeMap, BTreeSet};

use bigip_conf::hide::hide_secrets;
use bigip_conf_tree::tmsh;
use bigip_control::blocking::{Adaptor, Providers};
use bigip_control::driver::archive::ArchiveDriver;
use bigip_control::transport::Connection;
use bigip_control::{Call, Read, View};
use bigip_object::{FieldState, Observation, Origin, Schema, Value};

/// The value of an entry that has only a name, such as a member of a pool.
pub const PRESENT: &str = "present";

/// The value of a setting whose block has nothing in it.
pub const EMPTY: &str = "{ }";

/// What a device writes about its own work, by the last word of the name. A
/// person does not set these.
const RECORDS: [&str; 13] = [
    "cache-path",
    "create-time",
    "created-by",
    "creation-time",
    "generation",
    "generation-action",
    "if-index",
    "last-discovery-time",
    "last-modified",
    "last-modified-time",
    "last-update-time",
    "self-link",
    "updated-by",
];

/// The settings of one object. A setting in a block has the names of the block
/// first, such as `members /Shop/192.0.2.1:80 ratio`.
#[derive(Debug, Default)]
pub struct Settings {
    /// What the text states. A value of `none` is empty.
    pub stated: BTreeMap<String, String>,
    /// The defaults of what it does not state, as far as the SDK knows them.
    pub defaults: BTreeMap<String, String>,
    /// The lists that the SDK reads as names, without what is in an entry.
    pub names: BTreeSet<String>,
    /// The blocks that the SDK reads as one text. It has them on one line, where
    /// a setting has no clear end.
    blocks: BTreeMap<String, String>,
    /// What the device sets itself, so it is in no comparison.
    device: BTreeSet<String>,
}

impl Settings {
    /// Adds what the text of the object states and the SDK does not give: other
    /// settings, and what the entries of [`Self::names`] have.
    pub fn add_unread(&mut self, body: &str) {
        let first = |path: &str| path.split(' ').next().unwrap_or(path).to_owned();
        let body = of_block(body).stated;
        for (path, text) in std::mem::take(&mut self.blocks) {
            let inside = format!("{path} ");
            let is_inside = |one: &&String| **one == path || one.starts_with(&inside);
            if !body.keys().any(|one| is_inside(&one)) {
                add_text(&text, path, &mut self.stated);
                continue;
            }
            let settings = body.iter().filter(|(one, _)| is_inside(one));
            self.stated
                .extend(settings.map(|(path, value)| (path.clone(), value.clone())));
        }
        let read: BTreeSet<String> = self.stated.keys().map(|path| first(path)).collect();
        for (path, value) in body {
            let name = first(&path);
            let in_entry = self.names.contains(&name) && path.split(' ').count() > 2;
            if in_entry || !read.contains(&name) && !self.device.contains(&name) {
                self.stated.insert(path, value);
            }
        }
    }
}

/// The settings of each object, by kind and name.
pub type All = BTreeMap<(String, String), Settings>;

/// Reads a text as the SDK reads an archive, so that two texts that write a
/// value differently give the same one. It is empty if the SDK cannot read it.
pub fn read(text: &str, kinds: &[&str]) -> All {
    let text = hide_secrets(text).0;
    let Some(view) = view(text, kinds) else {
        return All::new();
    };
    let mut all = All::new();
    for (key, one) in view.observations() {
        let mut settings = Settings::default();
        add_object(one, "", view.schema(), &mut settings);
        settings
            .stated
            .retain(|path, value| is_setting(path, value));
        let name = key.name.as_ref().map(ToString::to_string);
        all.insert(
            (key.kind.as_str().to_owned(), name.unwrap_or_default()),
            settings,
        );
    }
    all
}

/// The settings of a block that the SDK does not read.
pub fn of_block(body: &str) -> Settings {
    let mut settings = Settings::default();
    add_block(body, "", &mut settings.stated);
    settings
        .stated
        .retain(|path, value| is_setting(path, value));
    settings
}

fn is_setting(path: &str, value: &str) -> bool {
    value == PRESENT || !RECORDS.contains(&path.rsplit(' ').next().unwrap_or(path))
}

fn view(text: String, kinds: &[&str]) -> Option<View> {
    let driver = ArchiveDriver::new(Connection::bytes("text", text.into_bytes()));
    let adaptor = Adaptor::open([("text", driver)], Providers::in_memory()).ok()?;
    let device = adaptor.device("text").ok()?;
    let load = |kinds: &[&str]| {
        let read = Read::all_of(kinds.iter().copied()).partial();
        device.load(&Call::new(), read)
    };
    load(kinds).or_else(|_| load(&known(kinds))).ok()
}

/// The kinds that the SDK knows. It refuses to read any if it does not know one.
fn known<'a>(kinds: &[&'a str]) -> Vec<&'a str> {
    let driver = ArchiveDriver::new(Connection::bytes("text", Vec::new()));
    let Ok(adaptor) = Adaptor::open([("text", driver)], Providers::in_memory()) else {
        return Vec::new();
    };
    let Ok(device) = adaptor.device("text") else {
        return Vec::new();
    };
    let is_known = |kind: &&str| {
        let read = Read::all_of([*kind]).partial();
        device.load(&Call::new(), read).is_ok()
    };
    kinds.iter().copied().filter(is_known).collect()
}

fn add_object(one: &Observation, start: &str, schema: &Schema, out: &mut Settings) {
    let known = schema.get(&one.key.kind);
    for (name, state) in &one.fields {
        // The parts of the object have these with their own settings.
        let in_parts = one.parts.keys().any(|key| {
            key.split_once('/').is_some_and(|(list, _)| list == &**name) || &**name == "members"
        });
        let field = known.and_then(|known| known.get(name));
        // The catalogue gives a setting in a block as `block.setting`.
        let name = field
            .map_or(&**name, |field| &*field.tmsh)
            .replace('.', " ");
        if field.is_some_and(|field| field.device) {
            out.device.insert(format!("{start}{name}"));
            continue;
        }
        if in_parts {
            continue;
        }
        let path = format!("{start}{name}");
        match state {
            FieldState::Known { value, origin } => match origin {
                Origin::Explicit => {
                    if matches!(value, Value::List(_)) {
                        out.names.insert(path.clone());
                    }
                    match value {
                        Value::Text(text) if text.starts_with('{') => {
                            out.blocks.insert(path, text.to_string());
                        }
                        value => add_value(value, path, &mut out.stated),
                    }
                }
                // The device names the bundle in the partition of the profile.
                Origin::Default { .. } if path == "citrix-client-bundle" => {}
                Origin::Default { .. } => add_value(value, path, &mut out.defaults),
                Origin::Inherited { .. } | Origin::Calculated => {}
            },
            FieldState::Opaque(text) if text.starts_with('{') => {
                out.blocks.insert(path, text.to_string());
            }
            FieldState::Opaque(text) => add_text(text, path, &mut out.stated),
            FieldState::ExplicitNull => {
                out.stated.insert(path, String::new());
            }
            // Without a value, a link has no target.
            FieldState::Unset => {
                let is_link = field.is_some_and(|field| !field.form.targets().is_empty());
                if is_link || matches!(&*path, "description" | "app-service") {
                    out.defaults.insert(path, String::new());
                }
            }
            FieldState::Unread(_) => {}
        }
    }
    for (key, part) in &one.parts {
        // The key of a member is its name, and another part has its list first.
        let path = match key.split_once('/') {
            Some(("", _)) | None => format!("{start}members {key}"),
            Some((list, name)) => format!("{start}{list} {name}"),
        };
        // The device made this member from the answer of a DNS server.
        if matches!(part.fields.get("ephemeral"), Some(state) if state_text(state) == "true") {
            continue;
        }
        add_object(part, &format!("{path} "), schema, out);
        out.stated.insert(path, PRESENT.to_owned());
    }
}

fn state_text(state: &FieldState) -> String {
    match state {
        FieldState::Known { value, .. } => value.to_string(),
        FieldState::Opaque(text) => text.to_string(),
        _ => String::new(),
    }
}

fn add_value(value: &Value, path: String, out: &mut BTreeMap<String, String>) {
    match value {
        Value::List(items) => {
            let mut items: Vec<_> = items.iter().map(ToString::to_string).collect();
            // iRules run in their order.
            if !path.ends_with("rules") {
                items.sort();
            }
            out.insert(path, items.join(", "));
        }
        Value::Text(text) => add_text(text, path, out),
        other => {
            out.insert(path, other.to_string());
        }
    }
}

fn add_text(text: &str, path: String, out: &mut BTreeMap<String, String>) {
    let text = text.trim();
    let block = text.strip_prefix('{').and_then(|t| t.strip_suffix('}'));
    if let Some(block) = block {
        if block.trim().is_empty() {
            out.insert(path, String::new());
        } else {
            add_block(block, &format!("{path} "), out);
        }
        return;
    }
    let text = tmsh::unquote(text);
    let text = if text == "none" { "" } else { text };
    out.insert(path, text.to_owned());
}

fn add_block(body: &str, start: &str, out: &mut BTreeMap<String, String>) {
    // A list of paths, which can be on one line.
    if body.trim_start().starts_with('/') && !body.contains('{') {
        for path in body.split_whitespace() {
            out.insert(format!("{start}{path}"), PRESENT.to_owned());
        }
        return;
    }
    for setting in tmsh::settings(body) {
        let path = format!("{start}{}", tmsh::unquote(&setting.key));
        let is_entry = setting.value.trim().is_empty() || is_name(&setting.key);
        if is_entry {
            out.insert(path.clone(), PRESENT.to_owned());
        }
        if !setting.value.trim().is_empty() {
            let mut inner = BTreeMap::new();
            add_text(&setting.value, path.clone(), &mut inner);
            if inner.get(&path).is_some_and(String::is_empty) && setting.value.starts_with('{') {
                let value = if is_entry { PRESENT } else { EMPTY };
                inner.insert(path, value.to_owned());
            }
            out.extend(inner);
        }
    }
}

/// Whether a key of a block is the name of an entry and not a word of tmsh.
fn is_name(key: &str) -> bool {
    !key.starts_with(|c: char| c.is_ascii_lowercase())
        || key.contains(|c: char| !(c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_kind_that_the_sdk_does_not_know_does_not_stop_the_others() {
        let text = "foo bar /Shop/x {\n    a b\n}\nltm pool /Shop/p {\n    description x\n}\n";
        let all = read(text, &["foo bar", "ltm pool"]);
        let kinds: Vec<_> = all.keys().map(|(kind, _)| kind.as_str()).collect();
        assert_eq!(kinds, ["ltm pool"]);
    }
}
