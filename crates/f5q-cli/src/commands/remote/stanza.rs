// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! Configuration text for the objects of an adaptor view.
//!
//! A saved configuration leaves out each default. REST and `all-properties`
//! state them, so a value that equals the catalogue default is left out here
//! too. Then a query gives the same answer for each source.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use bigip_conf_tree::objects::quote;
use bigip_object::{Field, FieldState, Form, Object, Schema, Value, View};
use f5q_query::projection::fields_of;

/// The text of every object of a view, and the fields that it leaves out.
#[derive(Debug, Default)]
pub(in crate::commands) struct Stanzas {
    pub text: String,
    /// `kind field` for each field that a query can name, that the source
    /// gave, and that the view holds in a form without a structure.
    pub left_out: BTreeSet<String>,
}

pub(in crate::commands) fn stanzas(view: &View) -> Stanzas {
    let mut out = Stanzas::default();
    for object in view.objects().filter(|object| object.parent().is_none()) {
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
        for (name, state) in &observation.fields {
            let field = known.and_then(|kind| kind.get(name));
            let from_rest_source = &*observation.provenance.source == "rest";
            let line = match (state, field) {
                // The adaptor gives a REST list as no value if the catalogue
                // has the field as text. It looks the same as an empty list.
                (FieldState::Unset, Some(field))
                    if from_rest_source && field.form == Form::Text =>
                {
                    let fields = fields_of(object.kind().as_str());
                    let lost = (fields.get(&*field.tmsh) == Some(&true))
                        .then(|| format!("{} {}", object.kind(), field.tmsh));
                    self.left_out.extend(lost);
                    None
                }
                (FieldState::Known { value, .. }, Some(field)) => stated(object, field, value),
                (FieldState::Opaque(text), _) if from_rest_source => {
                    let line = from_rest(object, name, text);
                    if let Err(left_out) = &line {
                        self.left_out.extend(left_out.clone());
                    }
                    line.ok()
                }
                (FieldState::Opaque(text), _) if text.trim() != "none" => {
                    Some(format!("{name} {}", rooted(text, object)))
                }
                _ => None,
            };
            if let Some(line) = line {
                let _ = writeln!(self.text, "{pad}{line}");
            }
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
            rooted(text, object)
        }
        // The catalogue has some links as text, so the adaptor leaves the path
        // that tmsh wrote. A description is not a path.
        (Form::Text, Value::Text(text))
            if &*field.name != "description" && !text.contains(char::is_whitespace) =>
        {
            quote(&rooted(text, object)).into_owned()
        }
        (_, value) => quote(&value.to_string()).into_owned(),
    };
    Some(format!("{name} {value}"))
}

/// The line of a REST field that the catalogue does not describe. The view
/// holds its values without their keys, one on each line. The error has the
/// field if a query can name it and the values are not enough to write it.
fn from_rest(object: Object<'_>, rest: &str, text: &str) -> Result<String, Option<String>> {
    let lines: Vec<&str> = text.lines().collect();
    let name = kebab(rest.strip_suffix("Reference").unwrap_or(rest));
    let paths: Vec<&str> = lines
        .iter()
        .copied()
        .filter(|v| v.starts_with('/'))
        .collect();
    let virtual_server = object.kind().as_str() == "ltm virtual";
    let items = |paths: &[&str]| {
        let items: Vec<_> = paths
            .iter()
            .map(|path| format!("{} {{ }}", quote(path)))
            .collect();
        format!("{name} {{ {} }}", items.join(" "))
    };
    match (name.as_str(), lines.as_slice()) {
        // An empty subcollection has only its flag.
        (_, ["true"]) if rest.ends_with("Reference") => Err(None),
        // The settings of a name lookup, which a node without a name has too.
        ("fqdn", lines) => {
            let word = |v: &&str| matches!(*v, "ipv4" | "ipv6" | "enabled" | "disabled");
            let setting = |v: &&str| word(v) || v.bytes().all(|byte| byte.is_ascii_digit());
            Err((!lines.iter().all(setting)).then(|| format!("{} fqdn", object.kind())))
        }
        ("profiles" | "policies", _) if virtual_server => Ok(items(&paths)),
        ("source-address-translation", ["none"]) if virtual_server => Err(None),
        ("source-address-translation", [kind]) if virtual_server => {
            Ok(format!("{name} {{ type {kind} }}"))
        }
        ("source-address-translation", [one, other]) if virtual_server => {
            let (pool, kind) = if one.starts_with('/') {
                (one, other)
            } else {
                (other, one)
            };
            Ok(format!("{name} {{ pool {} type {kind} }}", quote(pool)))
        }
        // Each entry has its name, its partition and `tmDefault`.
        ("persist", lines) if virtual_server && lines.len() % 3 == 0 => {
            let entries: Vec<_> = lines
                .chunks(3)
                .map(|entry| {
                    let path = format!("/{}/{}", entry[1], entry[0]);
                    format!("{} {{ default {} }}", quote(&path), entry[2])
                })
                .collect();
            Ok(format!("{name} {{ {} }}", entries.join(" ")))
        }
        (_, [value]) if named(object, &name) => Ok(format!("{name} {}", quote(value))),
        _ => Err(named(object, &name).then(|| format!("{} {name}", object.kind()))),
    }
}

/// Whether a query can name the field.
fn named(object: Object<'_>, field: &str) -> bool {
    fields_of(object.kind().as_str()).contains_key(field)
}

/// tmsh writes a path relative to `/`, such as `Common/http`, also in text that
/// the adaptor does not read.
fn rooted(text: &str, object: Object<'_>) -> String {
    let partitions: BTreeSet<&str> = object
        .view()
        .objects()
        .filter_map(Object::partition)
        .chain(["Common"])
        .collect();
    let mut out = String::with_capacity(text.len());
    for word in text.split_inclusive(char::is_whitespace) {
        let relative = word
            .split_once('/')
            .is_some_and(|(first, _)| partitions.contains(first));
        if relative {
            out.push('/');
        }
        out.push_str(word);
    }
    out
}

fn kebab(rest: &str) -> String {
    let mut out = String::with_capacity(rest.len() + 4);
    for letter in rest.chars() {
        if letter.is_ascii_uppercase() {
            out.push('-');
        }
        out.push(letter.to_ascii_lowercase());
    }
    out
}

#[cfg(test)]
mod tests {
    use bigip_control::blocking::{Adaptor, Providers};
    use bigip_control::driver::{rest::RestDriver, tmsh::TmshDriver};
    use bigip_control::transport::{
        Connection, HttpExchange, HttpReply, HttpRequest, TmshCarrier, TmshReply, TmshRequest,
    };
    use bigip_control::{Call, Problem, Read};
    use serde_json::json;

    use super::*;

    /// Gives the same reply to each request.
    #[derive(Clone, Debug)]
    struct Always(String);

    impl HttpExchange for Always {
        fn exchange(&self, _: &Call, _: &HttpRequest) -> Result<HttpReply, Problem> {
            Ok(HttpReply {
                status: 200,
                headers: vec![],
                body: self.0.clone().into_bytes(),
            })
        }
    }

    impl TmshCarrier for Always {
        fn run(&self, _: &Call, _: &TmshRequest) -> Result<TmshReply, Problem> {
            Ok(TmshReply {
                stdout: self.0.clone(),
                stderr: String::new(),
                exit: Some(0),
            })
        }
    }

    fn rest(kind: &str, item: &serde_json::Value) -> Stanzas {
        let words = kind.replace(' ', ":");
        let last = kind.rsplit(' ').next().unwrap();
        let page = json!({ "kind": format!("tm:{words}:{last}collectionstate"), "items": [item] });
        let driver = RestDriver::new(Connection::exchange(Always(page.to_string())));
        let adaptor = Adaptor::open([("d", driver)], Providers::in_memory()).unwrap();
        let device = adaptor.device("d").unwrap();
        stanzas(&device.load(&Call::new(), Read::kind(kind)).unwrap())
    }

    fn tmsh(kind: &str, text: &str) -> Stanzas {
        let driver = TmshDriver::new(Connection::tmsh(Always(text.to_owned())));
        let adaptor = Adaptor::open([("d", driver)], Providers::in_memory()).unwrap();
        let device = adaptor.device("d").unwrap();
        stanzas(&device.load(&Call::new(), Read::kind(kind)).unwrap())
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
                 persist { /Common/cookie { default yes } }\n    \
                 source-address-translation { pool /Common/out type snat }\n\
             }\n"
        );
        assert!(read.left_out.is_empty(), "{:?}", read.left_out);
    }

    #[test]
    fn a_rest_value_without_a_structure_is_named_and_not_written() {
        let node = |fqdn| json!({ "name": "n", "fullPath": "/Common/n", "fqdn": fqdn });
        let read = rest("ltm node", &node(json!({ "addressFamily": "ipv4" })));
        assert_eq!(read.text, "ltm node /Common/n {\n}\n");
        assert!(read.left_out.is_empty(), "{:?}", read.left_out);
        let read = rest("ltm node", &node(json!({ "tmName": "www.example.net" })));
        assert_eq!(read.text, "ltm node /Common/n {\n}\n");
        assert_eq!(read.left_out, ["ltm node fqdn".to_owned()].into());
    }

    #[test]
    fn a_list_that_the_adaptor_drops_is_named() {
        let read = rest(
            "ltm policy",
            &json!({ "name": "p", "fullPath": "/Common/p", "controls": ["forwarding"] }),
        );
        assert!(!read.text.contains("forwarding"), "{}", read.text);
        assert!(
            read.left_out.contains("ltm policy controls"),
            "{:?}",
            read.left_out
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
