// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! Configuration text for the objects of an adaptor view.
//!
//! A saved configuration leaves out each default. REST and `all-properties`
//! state them, so a value that equals the catalogue default is left out here
//! too. Only `pull` writes this text. A query reads the fields of the view.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use bigip_conf_tree::objects::{keeps_backslashes, quote, quote_field};
use bigip_object::{Field, FieldState, Form, Object, Schema, Value, View};
use f5q_query::facts::{kebab, rooted, tmsh_text};
use f5q_query::projection::fields_of;

/// The text of every object of a view, and the fields that it leaves out.
#[derive(Debug, Default)]
pub struct Stanzas {
    pub text: String,
    /// `kind field` for each field that a query can name, that the source
    /// gave, and that the view holds in a form without a structure.
    pub left_out: BTreeSet<String>,
}

#[must_use]
pub fn stanzas(view: &View) -> Stanzas {
    stanzas_of(view, |_| true)
}

/// The stanzas of the objects that `wanted` accepts.
#[must_use]
pub fn stanzas_of(view: &View, wanted: impl Fn(Object<'_>) -> bool) -> Stanzas {
    let mut out = Stanzas::default();
    let objects = view.objects().filter(|object| object.parent().is_none());
    for object in objects.filter(|object| wanted(*object)) {
        out.object(object, view.schema());
    }
    out
}

impl Stanzas {
    fn object(&mut self, object: Object<'_>, schema: &Schema) {
        let code = schema
            .get(object.kind())
            .and_then(|kind| kind.code.as_ref());
        let _ = write!(self.text, "{}", object.kind());
        if let Some(name) = object.name() {
            let _ = write!(self.text, " {}", quote(name));
        }
        self.text.push_str(" {\n");
        if code.is_some() {
            if let FieldState::Known { value, .. } = object.field("code") {
                let _ = writeln!(self.text, "{value}");
            }
        } else {
            self.fields(object, schema, 1);
        }
        self.text.push_str("}\n");
    }

    fn fields(&mut self, object: Object<'_>, schema: &Schema, depth: usize) {
        let Some(observation) = object.observation() else {
            return;
        };
        let pad = "    ".repeat(depth);
        let known = schema.get(object.kind());
        let translation = ["source-address-translation", "sourceAddressTranslation"]
            .iter()
            .any(|name| observation.fields.contains_key(*name));
        // The adaptor reads `source-address-translation` as `snat` and `snatpool`
        // too. The partition is in the name, and text has no such setting.
        let not_text = |name: &str| match name {
            "snat" => object.kind().as_str() == "ltm virtual",
            "snatpool" => translation,
            _ => name == "tm-partition",
        };
        let mut blocks: BTreeMap<&str, Vec<String>> = BTreeMap::new();
        let fields = observation.fields.iter();
        for (name, state) in fields.filter(|(name, _)| !not_text(name)) {
            let field = known.and_then(|kind| kind.get(name));
            let from_rest_source = &*observation.provenance.source == "rest";
            let line = match (state, field) {
                (FieldState::Known { value, .. }, Some(field)) => stated(object, field, value),
                (FieldState::Opaque(text), Some(field))
                    if from_rest_source && let Some(text) = tmsh_text(text, depth) =>
                {
                    (text != "{ }").then(|| format!("{} {text}", field.tmsh))
                }
                (FieldState::Opaque(text), _) if from_rest_source => {
                    let line = from_rest(object, name, text, depth);
                    if let Err(left_out) = &line {
                        self.left_out.extend(left_out.clone());
                    }
                    line.ok()
                }
                (FieldState::Opaque(text), _) if text.trim() != "none" => {
                    Some(format!("{name} {}", rooted(text, object.view())))
                }
                _ => None,
            };
            // The catalogue gives a setting in a block as `block.setting`.
            let block = field.and_then(|field| field.tmsh.split_once('.'));
            match (line, block) {
                (Some(line), Some((block, _))) => {
                    let line = line[block.len() + 1..].to_owned();
                    blocks.entry(block).or_default().push(line);
                }
                (Some(line), None) => {
                    let _ = writeln!(self.text, "{pad}{line}");
                }
                (None, _) => {}
            }
        }
        for (block, lines) in blocks {
            let _ = writeln!(self.text, "{pad}{block} {{");
            for line in lines {
                let _ = writeln!(self.text, "{pad}    {line}");
            }
            let _ = writeln!(self.text, "{pad}}}");
        }
        let parts = known.into_iter().flat_map(|kind| &kind.fields);
        for field in parts {
            let Form::Parts(kind) = &field.form else {
                continue;
            };
            let mut parts = object.parts().filter(|part| part.kind() == kind).peekable();
            if parts.peek().is_none() {
                continue;
            }
            let _ = writeln!(self.text, "{pad}{} {{", field.tmsh);
            for part in parts {
                let name = quote(part.name().unwrap_or_default());
                let _ = writeln!(self.text, "{pad}    {name} {{");
                self.fields(part, schema, depth + 2);
                let _ = writeln!(self.text, "{pad}    }}");
            }
            let _ = writeln!(self.text, "{pad}}}");
        }
    }
}

/// The line of a field that the catalogue describes. `None` for a default, and
/// for a field that a saved configuration does not have.
fn stated(object: Object<'_>, field: &Field, value: &Value) -> Option<String> {
    if is_state(object, &field.name) {
        return state(&field.name, &value.to_string());
    }
    let default = field.omitted.as_ref().map(|text| field.form.read(text));
    // The device calculates the node of a pool member from its name.
    let from_name = object.parent().is_some() && &*field.name == "node";
    if field.device || from_name || default.as_ref() == Some(value) {
        return None;
    }
    let name = &field.tmsh;
    let value = match (&field.form, value) {
        (Form::Parts(_), _) => return None,
        (Form::Flag, Value::Flag(true)) => return Some(name.to_string()),
        (Form::Flag, Value::Flag(false)) => {
            return field.opposite.as_ref().map(|(tmsh, _)| tmsh.to_string());
        }
        (_, Value::List(items)) if items.is_empty() => return None,
        (_, Value::List(items)) => {
            let items = items
                .iter()
                .map(|item| quote(&item.to_string()).into_owned());
            format!("{{ {} }}", items.collect::<Vec<_>>().join(" "))
        }
        (Form::Endpoint(_), Value::Endpoint(endpoint)) => {
            let folder = object.links_at(&field.name).into_iter().find_map(|link| {
                let name = match link.target {
                    Ok(target) => target.name().map(str::to_owned),
                    Err(missing) => missing.target.map(String::from),
                };
                name?.rsplit_once('/').map(|(folder, _)| folder.to_owned())
            });
            match folder {
                Some(folder) => format!("{folder}/{endpoint}"),
                None => endpoint.to_string(),
            }
        }
        (Form::Monitors(_), value) => value.to_string(),
        (_, Value::Text(text)) if text.starts_with('{') && text.ends_with('}') => {
            rooted(text, object.view())
        }
        // The catalogue has some links as text, so the adaptor leaves the path
        // that tmsh wrote. A description is not a path.
        (Form::Text, Value::Text(text))
            if &*field.name != "description"
                && !keeps_backslashes(object.kind().as_str(), name)
                && !text.contains(char::is_whitespace) =>
        {
            quote(&rooted(text, object.view())).into_owned()
        }
        (_, value) => quote_field(object.kind().as_str(), name, &value.to_string()).into_owned(),
    };
    Some(format!("{name} {value}"))
}

/// Whether the field is the state of a node or a pool member.
fn is_state(object: Object<'_>, field: &str) -> bool {
    ["ltm node", "ltm pool members"].contains(&object.kind().as_str())
        && ["session", "state"].contains(&field)
}

/// The line of a state. Only a user disables a member or forces it offline. Any
/// other value is the default, or what the monitors found.
fn state(field: &str, value: &str) -> Option<String> {
    ["user-disabled", "user-down"]
        .contains(&value)
        .then(|| format!("{field} {value}"))
}

/// The line of a REST field that the catalogue does not describe. The error has
/// the field if a query can name it and the text is not enough to write it.
fn from_rest(
    object: Object<'_>,
    rest: &str,
    text: &str,
    depth: usize,
) -> Result<String, Option<String>> {
    let name = kebab(rest.strip_suffix("Reference").unwrap_or(rest));
    if is_state(object, &name) {
        return state(&name, text).ok_or(None);
    }
    if let Some(block) = tmsh_text(text, depth) {
        let words: Vec<_> = block.split_whitespace().collect();
        // REST states these also for an object that does not use them.
        let unused = match name.as_str() {
            "fqdn" => !words.contains(&"name"),
            "source-address-translation" => words == ["{", "type", "none", "}"],
            _ => words == ["{", "}"],
        };
        return if unused {
            Err(None)
        } else {
            Ok(format!("{name} {block}"))
        };
    }
    let mut lines = text.lines();
    match (lines.next(), lines.next()) {
        // An empty subcollection has only its flag.
        (Some("true"), None) if rest.ends_with("Reference") => Err(None),
        (Some(value), None) if named(object, &name) => Ok(format!("{name} {}", quote(value))),
        _ => Err(named(object, &name).then(|| format!("{} {name}", object.kind()))),
    }
}

/// Whether a query can name the field.
fn named(object: Object<'_>, field: &str) -> bool {
    fields_of(object.kind().as_str()).contains_key(field)
}

#[cfg(test)]
mod tests {
    use crate::canned;
    use serde_json::json;

    use super::*;

    fn rest(kind: &str, item: &serde_json::Value) -> Stanzas {
        stanzas(&canned::rest(kind, item))
    }

    fn tmsh(kind: &str, text: &str) -> Stanzas {
        stanzas(&canned::tmsh(kind, text))
    }

    #[test]
    fn rest_gives_structure_to_the_fields_of_a_virtual_server() {
        let read = rest(
            "ltm virtual",
            &json!({
                "name": "web", "partition": "Shop", "fullPath": "/Shop/web",
                "destination": "/Shop/192.0.2.1:0", "source": "0.0.0.0/0", "enabled": true,
                "persist": [{ "name": "cookie", "partition": "Common", "tmDefault": "yes",
                    "nameReference": { "link": "https://localhost/x" } }],
                "sourceAddressTranslation": { "type": "snat", "pool": "/Common/out",
                    "poolReference": { "link": "https://localhost/y" } },
            }),
        );
        assert_eq!(
            read.text,
            "ltm virtual /Shop/web {\n    \
                 destination /Shop/192.0.2.1:0\n    \
                 persist {\n        /Common/cookie {\n            default yes\n        }\n    }\n    \
                 source 0.0.0.0/0\n    \
                 source-address-translation {\n        pool /Common/out\n        type snat\n    }\n\
             }\n"
        );
        assert!(read.left_out.is_empty(), "{:?}", read.left_out);
    }

    #[test]
    fn the_text_of_a_monitor_keeps_its_backslashes() {
        let read = rest(
            "ltm monitor http",
            &json!({ "name": "m", "fullPath": "/Common/m", "description": r"a\\d b",
                "recv": r"a\d+", "send": r#"GET /x\r\nHost: \"h\"\r\n"# }),
        );
        for line in [
            r#"description "a\d b""#,
            r#"recv "a\d+""#,
            r#"send "GET /x\r\nHost: \"h\"\r\n""#,
        ] {
            assert!(read.text.contains(line), "{line}: {}", read.text);
        }
    }

    #[test]
    fn the_lookup_of_a_node_is_written_if_it_has_a_name() {
        let node = |fqdn| json!({ "name": "n", "fullPath": "/Common/n", "fqdn": fqdn });
        let read = rest("ltm node", &node(json!({ "addressFamily": "ipv4" })));
        assert_eq!(read.text, "ltm node /Common/n {\n}\n");
        assert!(read.left_out.is_empty(), "{:?}", read.left_out);
        let read = rest("ltm node", &node(json!({ "tmName": "www.example.net" })));
        assert_eq!(
            read.text,
            "ltm node /Common/n {\n    fqdn {\n        name www.example.net\n    }\n}\n"
        );
        assert!(read.left_out.is_empty(), "{:?}", read.left_out);
    }

    #[test]
    fn a_member_keeps_only_the_state_that_a_user_gave_it() {
        let member = |session, state| {
            let item = json!({ "name": "p", "fullPath": "/Common/p", "membersReference": {
                "isSubcollection": true, "items": [{ "name": "a:80", "partition": "Common",
                    "fullPath": "/Common/a:80", "address": "192.0.2.1", "session": session,
                    "state": state }] } });
            rest("ltm pool", &item).text
        };
        let up = member("monitor-enabled", "up");
        assert!(!up.contains("session") && !up.contains("state"), "{up}");
        let down = member("user-disabled", "user-down");
        assert!(down.contains("session user-disabled\n"), "{down}");
        assert!(down.contains("state user-down\n"), "{down}");
    }

    #[test]
    fn a_rest_list_is_written_as_tmsh_writes_it() {
        let item = |controls| json!({ "name": "p", "fullPath": "/Common/p", "controls": controls });
        let read = rest("ltm policy", &item(json!(["forwarding", "asm"])));
        assert!(read.text.contains("    controls { forwarding asm }\n"));
        assert!(read.left_out.is_empty(), "{:?}", read.left_out);
        assert!(
            !rest("ltm policy", &item(json!([])))
                .text
                .contains("controls")
        );
    }

    #[test]
    fn tmsh_paths_become_full_and_defaults_are_left_out() {
        let read = tmsh(
            "ltm virtual",
            "ltm virtual Shop/web {\n    description \"see Common/doc\"\n    \
             enabled\n    ip-protocol tcp\n    persist {\n        Common/cookie {\n            \
             default yes\n        }\n    }\n    pool Shop/web\n    snatpool none\n}\n",
        );
        let words: Vec<_> = read.text.split_whitespace().collect();
        assert_eq!(
            words.join(" "),
            "ltm virtual /Shop/web { pool /Shop/web description \"see Common/doc\" \
             ip-protocol tcp persist { /Common/cookie { default yes } } }"
        );
    }

    #[test]
    fn a_word_with_quotes_reads_back_the_same() {
        let text = "a \"b\" {c} \\d; e";
        let item = json!({ "name": "p", "fullPath": "/Common/p", "description": text });
        let written = rest("ltm pool", &item).text;
        let read = bigip_conf_tree::objects::read_objects(
            &written,
            "/Common",
            &bigip_conf_tree::ltm::schema(),
        );
        assert!(read.complete);
        assert_eq!(
            read.inputs[0].words.get("description").map(|w| &**w),
            Some(text)
        );
    }
}
