// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! What a source says about the fields of one object.
//!
//! A projection asks for a field by its tmsh name. The answer has the same form
//! for an archive, iControl REST and tmsh, and says how much the source knows.

use std::collections::{BTreeSet, HashMap};

use bigip_adaptor::CODE;
use bigip_conf_tree::objects::{keeps_backslashes, port_number, quote};
use bigip_conf_tree::parser::helpers::{
    Property, parse_list_block, parse_property_occurrences, unquote,
};
use bigip_conf_tree::tmsh;
use bigip_object::{
    Field, FieldState, Form, Input, KindSchema, Object, ObjectRef, Observation, Origin, Value,
    View, unescape,
};
use serde_json::Value as Json;

/// How much a source knows about a field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldStatus {
    /// The source states a value.
    Stated,
    /// The field has the default of the catalogue.
    Default,
    /// The source proves that the field has no value.
    Unset,
    /// The source does not state the field, and the catalogue does not
    /// describe it.
    Absent,
    /// The source does not give the field, so it can have a value. Examples are
    /// a field that only the device sets, in a file, and a field that a `QKView`
    /// leaves out.
    Unknown,
    /// The source gave the field, and the view holds it without its structure.
    Unstructured,
}

impl FieldStatus {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Stated => "stated",
            Self::Default => "default",
            Self::Unset => "unset",
            Self::Absent => "absent",
            Self::Unknown => "unknown",
            Self::Unstructured => "unstructured",
        }
    }
}

/// The value of a field, without the differences between the sources.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Content {
    Nothing,
    /// A keyword that is there, or not, such as `reject`.
    Flag(bool),
    Word(String),
    Items(Vec<String>),
    /// tmsh text in braces.
    Block(String),
    /// The words of a REST field that the catalogue does not describe. They are
    /// a list, or one text with more than one line.
    Lines(Vec<String>),
}

pub(crate) struct Fact {
    pub status: FieldStatus,
    pub content: Content,
}

impl Fact {
    fn nothing(status: FieldStatus) -> Self {
        Self {
            status,
            content: Content::Nothing,
        }
    }

    fn stated(content: Content) -> Self {
        Self {
            status: FieldStatus::Stated,
            content,
        }
    }

    fn text(text: &str) -> Self {
        Self::stated(written(text))
    }
}

/// Text as a configuration writes it.
fn written(text: &str) -> Content {
    let text = text.trim();
    match text.as_bytes().first() {
        None => Content::Flag(true),
        Some(b'{') => Content::Block(text.to_owned()),
        Some(_) => Content::Word(unescape(unquote(text))),
    }
}

/// The driver that read an object. Each one writes what the catalogue does not
/// describe in its own form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Carrier {
    /// Configuration text, from a file or an archive.
    Text,
    Tmsh,
    Rest,
}

/// The objects of one view, and what is needed to read them.
#[derive(Debug)]
pub(crate) struct Reader {
    carrier: Carrier,
    partitions: BTreeSet<String>,
}

impl Reader {
    pub(crate) fn text() -> Self {
        Self {
            carrier: Carrier::Text,
            partitions: BTreeSet::new(),
        }
    }

    pub(crate) fn device(view: &View) -> Self {
        let source = view.observations().values().next();
        let carrier = match source.map(|observation| &*observation.provenance.source) {
            Some("rest") => Carrier::Rest,
            _ => Carrier::Tmsh,
        };
        Self {
            carrier,
            partitions: partitions(view),
        }
    }

    pub(crate) fn object<'v>(&'v self, object: Object<'v>, stanza: &'v str) -> Facts<'v> {
        if let Some(settings) = one_line_settings(object, stanza) {
            return Facts {
                reader: self,
                name: object.name().unwrap_or_default().to_owned(),
                body: Body::Settings {
                    settings,
                    source: String::new(),
                },
            };
        }
        Facts {
            reader: self,
            name: object.name().unwrap_or_default().to_owned(),
            body: match observation_of(object) {
                Some(observation) => Body::Object {
                    object,
                    observation,
                    known: object.view().schema().get(object.kind()),
                    stanza,
                },
                None => Body::Settings {
                    settings: Vec::new(),
                    source: String::new(),
                },
            },
        }
    }

    /// An object that the catalogue does not describe, or an entry of a list.
    pub(crate) fn block<'v>(&'v self, name: &str, body: &str) -> Facts<'v> {
        let body = body.trim();
        let body = body.strip_prefix('{').unwrap_or(body);
        let body = body.strip_suffix('}').unwrap_or(body);
        Facts {
            reader: self,
            name: name.to_owned(),
            body: Body::Settings {
                settings: parse_property_occurrences(body)
                    .into_iter()
                    .map(|setting| (setting.key, setting.value))
                    .collect(),
                source: body.trim().to_owned(),
            },
        }
    }
}

/// The facts of an object that is not part of another. A setting without a
/// name, such as `sys dns`, has an empty one in the key of its facts.
pub(crate) fn observation<'v>(view: &'v View, key: &ObjectRef) -> Option<&'v Observation> {
    let name = key.name.as_deref().unwrap_or_default();
    view.observation(&ObjectRef::new(key.kind.clone(), name))
}

/// The facts of an object. A part of a list that shares its owner with other
/// lists has the name of its list in its key.
fn observation_of(object: Object<'_>) -> Option<&Observation> {
    let Some(owner) = object.parent() else {
        return observation(object.view(), object.reference());
    };
    let parts = &observation_of(owner)?.parts;
    let name = object.name().unwrap_or_default();
    let list = object.kind().as_str().rsplit(' ').next()?;
    parts
        .get(name)
        .filter(|part| part.key.kind == *object.kind())
        .or_else(|| parts.get(&*format!("{list}/{name}")))
}

/// The place of each entry in a list of a stanza.
fn places(stanza: &str, list: &str) -> HashMap<String, usize> {
    let body = stanza.find('{').map_or("", |open| &stanza[open + 1..]);
    let list = parse_property_occurrences(body)
        .into_iter()
        .find(|setting| setting.key == list);
    let entries = list.map_or_else(Vec::new, |list| parse_list_block(&list.value));
    let mut places = HashMap::with_capacity(entries.len());
    for (place, entry) in entries.iter().enumerate() {
        places.entry(port_number(&unescape(entry))).or_insert(place);
    }
    places
}

/// The place of a part. The view gives a full name to an entry that the text
/// names without its folder.
fn place(places: &HashMap<String, usize>, name: &str) -> Option<usize> {
    let short = || {
        name.strip_prefix('/')?
            .split_once('/')
            .map(|(_, short)| short)
    };
    let exact = places.get(name).or_else(|| places.get(&port_number(name)));
    exact.or_else(|| places.get(short()?)).copied()
}

/// The kinds that a person can write with several settings on one line, such as
/// `destination /Common/192.0.2.1:80 pool /Common/web`. tmsh never does.
const ONE_LINE_KINDS: [&str; 4] = [
    "ltm virtual",
    "ltm virtual-address",
    "net route",
    "net self",
];

/// The settings of a stanza that has more than one on a line. The reader of
/// the adaptor takes such a line as one value.
fn one_line_settings(object: Object<'_>, stanza: &str) -> Option<Vec<(String, String)>> {
    let kind = object.kind().as_str();
    if !ONE_LINE_KINDS.contains(&kind) {
        return None;
    }
    let (module, object_type) = kind.split_once(' ')?;
    let spec = tcl_registry::bigip::default_registry().get_by_header(module, object_type)?;
    let known = |word: &str| spec.properties.iter().any(|property| property.name == word);
    let mut split = false;
    let mut settings: Vec<(String, String)> = Vec::new();
    let body = &stanza[stanza.find('{')? + 1..];
    let body = body.strip_suffix('}').unwrap_or(body);
    for Property { key, value, .. } in parse_property_occurrences(body) {
        settings.push((key, String::new()));
        if value.starts_with(['{', '"']) || !value.contains(' ') {
            settings.last_mut()?.1 = value;
            continue;
        }
        let mut depth = 0;
        for (place, word) in tmsh::words(&value).into_iter().enumerate() {
            if place > 0 && depth == 0 && known(&word) {
                split = true;
                settings.push((word, String::new()));
                continue;
            }
            match word.as_str() {
                "{" => depth += 1,
                "}" => depth -= 1,
                _ => {}
            }
            let text = &mut settings.last_mut()?.1;
            if !text.is_empty() {
                text.push(' ');
            }
            text.push_str(&word);
        }
    }
    split.then_some(settings)
}

/// The partitions of a view. tmsh writes a path of one relative to `/`.
fn partitions(view: &View) -> BTreeSet<String> {
    view.objects()
        .filter_map(Object::partition)
        .chain(["Common"])
        .map(str::to_owned)
        .collect()
}

/// Text of tmsh with a `/` before each path that is relative to `/`, such as
/// `Common/http`.
#[must_use]
pub fn rooted(text: &str, view: &View) -> String {
    rooted_in(text, &partitions(view))
}

fn rooted_in(text: &str, partitions: &BTreeSet<String>) -> String {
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

/// One object, or one entry of a list in it.
pub(crate) struct Facts<'v> {
    reader: &'v Reader,
    pub name: String,
    body: Body<'v>,
}

enum Body<'v> {
    Object {
        object: Object<'v>,
        observation: &'v Observation,
        known: Option<&'v KindSchema>,
        /// The text of the stanza. Empty for a device and for a part.
        stanza: &'v str,
    },
    Settings {
        settings: Vec<(String, String)>,
        source: String,
    },
}

impl<'v> Facts<'v> {
    /// The last word of the kind, such as `http` of `ltm monitor http`.
    pub(crate) fn kind_word(&self) -> &'v str {
        match &self.body {
            Body::Object { object, .. } => object.kind().as_str().rsplit(' ').next().unwrap_or(""),
            Body::Settings { .. } => "",
        }
    }

    /// An entry of a list, or a block, in this object.
    pub(crate) fn entry(&self, name: &str, body: &str) -> Facts<'v> {
        self.reader.block(name, body)
    }

    /// The text between the braces of an entry.
    pub(crate) fn source(&self) -> &str {
        match &self.body {
            Body::Settings { source, .. } => source,
            Body::Object { .. } => "",
        }
    }

    /// The settings without a value, in order.
    pub(crate) fn keywords(&self) -> impl Iterator<Item = &str> {
        let settings = match &self.body {
            Body::Settings { settings, .. } => settings.as_slice(),
            Body::Object { .. } => &[],
        };
        settings
            .iter()
            .filter(|(_, value)| value.is_empty())
            .map(|(key, _)| key.as_str())
    }

    pub(crate) fn code(&self) -> Fact {
        let Body::Object { observation, .. } = &self.body else {
            return Fact::nothing(FieldStatus::Unknown);
        };
        match observation.fields.get(CODE) {
            Some(FieldState::Known { value, .. }) => Fact::stated(Content::Word(value.to_string())),
            _ => Fact::nothing(FieldStatus::Unknown),
        }
    }

    /// A field by its tmsh name.
    pub(crate) fn field(&self, name: &str) -> Fact {
        let (object, observation, known, stanza) = match &self.body {
            Body::Object {
                object,
                observation,
                known,
                stanza,
            } => (*object, *observation, *known, *stanza),
            Body::Settings { settings, .. } => {
                let stated = settings.iter().rev().find(|(key, _)| key == name);
                return match stated {
                    None => Fact::nothing(FieldStatus::Absent),
                    Some((_, value))
                        if self.reader.carrier == Carrier::Tmsh && value.trim() == "none" =>
                    {
                        Fact::nothing(FieldStatus::Unset)
                    }
                    Some((_, value)) => Fact::text(value),
                };
            }
        };
        let field = known.and_then(|known| {
            known.fields.iter().find_map(|field| {
                let opposite = field.opposite.as_ref().map(|(tmsh, _)| &**tmsh);
                ((*field.tmsh == *name) || opposite == Some(name))
                    .then_some((field, *field.tmsh == *name))
            })
        });
        if let Some((field, same)) = field
            && let Some(state) = observation.fields.get(&*field.name)
        {
            return self.described(object, field, same, state, stanza);
        }
        if let Some(FieldState::Opaque(text)) = observation.fields.get(name) {
            return match self.reader.carrier {
                Carrier::Rest => lines(name, text),
                Carrier::Tmsh if text.trim() == "none" => Fact::nothing(FieldStatus::Unset),
                Carrier::Tmsh => Fact::text(&rooted_in(text, &self.reader.partitions)),
                Carrier::Text => Fact::text(&Self::unsealed(name, text, stanza)),
            };
        }
        if self.reader.carrier == Carrier::Rest {
            let plain = camel(name);
            let reference = format!("{plain}Reference");
            for native in [plain, reference] {
                if let Some(FieldState::Opaque(text)) = observation.fields.get(&*native) {
                    return lines(&native, text);
                }
            }
        }
        Fact::nothing(FieldStatus::Absent)
    }

    /// A field that the catalogue describes. `same` is false for the keyword
    /// that turns a flag off.
    fn described(
        &self,
        object: Object<'v>,
        field: &Field,
        same: bool,
        state: &FieldState,
        stanza: &str,
    ) -> Fact {
        let carrier = self.reader.carrier;
        match state {
            FieldState::Known {
                origin: Origin::Default { .. },
                ..
            } => Fact::nothing(FieldStatus::Default),
            // REST states each default, and a saved configuration none.
            FieldState::Known { value, .. }
                if carrier != Carrier::Text
                    && field
                        .omitted
                        .as_ref()
                        .is_some_and(|text| field.form.read(text) == *value) =>
            {
                Fact::nothing(FieldStatus::Default)
            }
            FieldState::Known {
                value: Value::List(items),
                ..
            } if items.is_empty() => Fact::nothing(FieldStatus::Unset),
            FieldState::Known { value, .. } => Fact::stated(match value {
                Value::Flag(on) => Content::Flag(*on == same),
                Value::List(items) => {
                    Content::Items(items.iter().map(ToString::to_string).collect())
                }
                Value::Endpoint(endpoint) => Content::Word(match folder(object, field) {
                    Some(folder) => format!("{folder}/{endpoint}"),
                    None => endpoint.to_string(),
                }),
                Value::Text(text) => self.word(object, field, text),
                value => Content::Word(value.to_string()),
            }),
            FieldState::Opaque(text) => match carrier {
                Carrier::Text => Fact::text(&Self::unsealed(&field.tmsh, text, stanza)),
                Carrier::Rest => match tmsh_text(text, 0) {
                    Some(text) => block(&text),
                    None => Fact::stated(Content::Word(text.to_string())),
                },
                Carrier::Tmsh => Fact::stated(self.word(object, field, text)),
            },
            FieldState::Unread(_) => Fact::nothing(FieldStatus::Unknown),
            _ => Fact::nothing(FieldStatus::Unset),
        }
    }

    /// The catalogue has some links and lists as text, so the adaptor leaves
    /// them as the source wrote them. A description is not a path.
    fn word(&self, object: Object<'_>, field: &Field, text: &str) -> Content {
        if keeps_backslashes(object.kind().as_str(), &field.tmsh) {
            return Content::Word(text.to_owned());
        }
        let block = text.starts_with('{') && text.ends_with('}');
        let path = field.form == Form::Text
            && &*field.name != "description"
            && !text.contains(char::is_whitespace);
        let text = match self.reader.carrier {
            Carrier::Tmsh if block || path => rooted_in(text, &self.reader.partitions),
            _ => text.to_owned(),
        };
        if block {
            Content::Block(text)
        } else {
            Content::Word(text)
        }
    }

    /// The adaptor hides a secret. The user of a file has its text already, so
    /// the file gives the value.
    fn unsealed(name: &str, text: &str, stanza: &str) -> String {
        if !bigip_call::secret::is_secret_field(name) {
            return text.to_owned();
        }
        let body = stanza.find('{').map_or("", |open| &stanza[open + 1..]);
        parse_property_occurrences(body)
            .into_iter()
            .rfind(|setting| setting.key == name)
            .map_or_else(|| text.to_owned(), |setting| setting.value)
    }

    /// The entries of a list that has settings in each entry. `None` if the
    /// source does not give their structure.
    pub(crate) fn entries(&self, name: &str) -> (Vec<Facts<'v>>, FieldStatus) {
        let parts = self.parts(name);
        if !parts.is_empty() {
            let parts = parts.into_iter().map(|part| self.reader.object(part, ""));
            return (parts.collect(), FieldStatus::Stated);
        }
        self.written_entries(name)
    }

    /// The entries of a list from its text, for a kind whose parts do not have
    /// each setting.
    pub(crate) fn written_entries(&self, name: &str) -> (Vec<Facts<'v>>, FieldStatus) {
        let fact = self.field(name);
        match &fact.content {
            Content::Block(text) => {
                let inside = &text[1..text.len() - usize::from(text.ends_with('}'))];
                if inside.trim_start().starts_with('{') {
                    let blocks = nameless_blocks(inside);
                    let entries = blocks.map(|block| self.reader.block("", block));
                    return (entries.collect(), fact.status);
                }
                let entries = parse_property_occurrences(inside)
                    .into_iter()
                    .map(|entry| {
                        self.reader
                            .block(&unescape(unquote(&entry.key)), &entry.value)
                    })
                    .collect();
                (entries, fact.status)
            }
            Content::Lines(_) => (Vec::new(), FieldStatus::Unstructured),
            _ => (Vec::new(), fact.status),
        }
    }

    /// The parts of the object in one of its lists. A view sorts them by name,
    /// so the text gives their order.
    fn parts(&self, name: &str) -> Vec<Object<'v>> {
        let Body::Object { object, stanza, .. } = &self.body else {
            return Vec::new();
        };
        let kind = format!("{} {name}", object.kind());
        let parts = object.parts();
        let mut parts: Vec<_> = parts.filter(|part| part.kind().as_str() == kind).collect();
        if !parts.is_empty() && !stanza.is_empty() {
            let places = places(stanza, name);
            parts.sort_by_key(|part| part.name().and_then(|name| place(&places, name)));
        }
        parts
    }

    /// The names in a list.
    pub(crate) fn items(&self, name: &str) -> (Vec<String>, FieldStatus) {
        let parts = self.parts(name);
        if !parts.is_empty() {
            let names = parts.iter().filter_map(|part| part.name());
            return (names.map(str::to_owned).collect(), FieldStatus::Stated);
        }
        let fact = self.field(name);
        let items = match fact.content {
            Content::Items(items) => items,
            Content::Block(text) => parse_list_block(&text)
                .iter()
                .map(|item| unescape(item))
                .collect(),
            Content::Word(word) => vec![word],
            Content::Lines(lines) => lines,
            Content::Nothing | Content::Flag(_) => {
                return (Vec::new(), fact.status);
            }
        };
        (items, fact.status)
    }

    /// Whether the source is a device, which also states what is a default.
    pub(crate) fn is_device(&self) -> bool {
        self.reader.carrier != Carrier::Text
    }
}

/// A REST field that the catalogue does not describe.
fn lines(native: &str, text: &str) -> Fact {
    if let Some(text) = tmsh_text(text, 0) {
        return block(&text);
    }
    let lines: Vec<String> = text.lines().map(str::to_owned).collect();
    match lines.as_slice() {
        [] => Fact::nothing(FieldStatus::Unset),
        [one] if one == "none" => Fact::nothing(FieldStatus::Unset),
        // An empty subcollection has only its flag.
        [one] if one == "true" && native.ends_with("Reference") => {
            Fact::nothing(FieldStatus::Unset)
        }
        _ => Fact::stated(Content::Lines(lines)),
    }
}

/// A REST list or object, as tmsh writes it.
fn block(text: &str) -> Fact {
    if text == "{ }" {
        Fact::nothing(FieldStatus::Unset)
    } else {
        Fact::text(text)
    }
}

/// The folder of the object that an address belongs to. The value has none.
fn folder(object: Object<'_>, field: &Field) -> Option<String> {
    object.links_at(&field.name).into_iter().find_map(|link| {
        let name = match link.target {
            Ok(target) => target.name().map(str::to_owned),
            Err(missing) => missing.target.map(String::from),
        };
        name?.rsplit_once('/').map(|(folder, _)| folder.to_owned())
    })
}

/// The entries of a list whose entries have no name, such as the
/// `unicast-address` of a device.
fn nameless_blocks(text: &str) -> impl Iterator<Item = &str> {
    let (mut depth, mut start, mut quoted, mut escaped) = (0_usize, 0, false, false);
    text.char_indices().filter_map(move |(place, letter)| {
        match letter {
            _ if escaped => {
                escaped = false;
                return None;
            }
            '\\' => escaped = true,
            '"' => quoted = !quoted,
            '{' if !quoted => {
                if depth == 0 {
                    start = place;
                }
                depth += 1;
            }
            '}' if !quoted && depth > 0 => {
                depth -= 1;
                return (depth == 0).then(|| &text[start..=place]);
            }
            _ => {}
        }
        None
    })
}

/// A REST list or object as tmsh writes it. The adaptor keeps its JSON if the
/// catalogue does not describe it. `depth` is the indent of the field. `None`
/// for other text.
#[must_use]
pub fn tmsh_text(json: &str, depth: usize) -> Option<String> {
    let json: Json = serde_json::from_str(json).ok()?;
    (json.is_array() || json.is_object()).then(|| tmsh_value(&json, depth))
}

fn tmsh_value(json: &Json, depth: usize) -> String {
    match json {
        Json::Null => "none".to_owned(),
        Json::String(text) => quote(text).into_owned(),
        Json::Bool(_) | Json::Number(_) => json.to_string(),
        Json::Array(items) if items.iter().any(Json::is_object) => {
            let entries = items.iter().map(|item| tmsh_entry(item, depth + 1));
            lines_in_braces(&entries.collect::<Vec<_>>(), depth)
        }
        Json::Array(items) if items.is_empty() => "{ }".to_owned(),
        Json::Array(items) => {
            let items: Vec<_> = items.iter().map(|item| tmsh_value(item, depth)).collect();
            format!("{{ {} }}", items.join(" "))
        }
        Json::Object(fields) => match fields.get("items") {
            Some(items)
                if fields
                    .keys()
                    .all(|key| key == "items" || key == SUBCOLLECTION) =>
            {
                tmsh_value(items, depth)
            }
            _ => lines_in_braces(&tmsh_settings(fields, &[], depth + 1), depth),
        },
    }
}

/// Each setting has its own line, as in a file that BIG-IP saves.
fn lines_in_braces(lines: &[String], depth: usize) -> String {
    if lines.is_empty() {
        return "{ }".to_owned();
    }
    let end = format!("\n{}", "    ".repeat(depth));
    let start = format!("{end}    ");
    format!("{{{start}{}{end}}}", lines.join(&start))
}

const SUBCOLLECTION: &str = "isSubcollection";

/// The fields that make the name of an entry, and its count of changes.
const IDENTITY: &[&str] = &["name", "partition", "subPath", "fullPath", "generation"];

/// An entry of a list. One with a name has the name before its settings.
fn tmsh_entry(json: &Json, depth: usize) -> String {
    let word = |name: &str| json.get(name).and_then(Json::as_str);
    let (Json::Object(fields), Some(name)) = (json, word("name")) else {
        return tmsh_value(json, depth);
    };
    let path = match (word("fullPath"), word("partition"), word("subPath")) {
        (Some(path), ..) => path.to_owned(),
        (None, Some(partition), Some(folder)) => format!("/{partition}/{folder}/{name}"),
        (None, Some(partition), None) => format!("/{partition}/{name}"),
        (None, None, _) => name.to_owned(),
    };
    let settings = lines_in_braces(&tmsh_settings(fields, IDENTITY, depth + 1), depth);
    format!("{} {settings}", quote(&path))
}

/// The settings in the order of their tmsh names, as tmsh lists them.
fn tmsh_settings(
    fields: &serde_json::Map<String, Json>,
    without: &[&str],
    depth: usize,
) -> Vec<String> {
    let mut settings: Vec<_> = fields
        .iter()
        .filter(|(name, _)| !without.contains(&name.as_str()) && *name != SUBCOLLECTION)
        .filter_map(|(name, value)| tmsh_setting(name, value, depth))
        .collect();
    settings.sort();
    settings
}

/// `None` for a keyword that is off, and for a link to another reply.
fn tmsh_setting(rest: &str, value: &Json, depth: usize) -> Option<String> {
    let reference = rest.strip_suffix("Reference");
    if reference.is_some() && value.get("items").is_none() {
        return None;
    }
    let name = kebab(reference.unwrap_or(rest));
    // REST has `tmName` where `name` has another meaning.
    let name = name.strip_prefix("tm-").unwrap_or(&name);
    match value {
        Json::Bool(on) => on.then(|| name.to_owned()),
        // The default side of a profile, which tmsh leaves out.
        Json::String(side) if name == "context" && side == "all" => None,
        value => Some(format!("{name} {}", tmsh_value(value, depth))),
    }
}

/// The tmsh name of a REST field.
#[must_use]
pub fn kebab(rest: &str) -> String {
    let mut out = String::with_capacity(rest.len() + 4);
    for letter in rest.chars() {
        if letter.is_ascii_uppercase() {
            out.push('-');
        }
        out.push(letter.to_ascii_lowercase());
    }
    out
}

/// The REST name of a tmsh field.
fn camel(tmsh: &str) -> String {
    let mut words = tmsh.split('-');
    let mut out = words.next().unwrap_or_default().to_owned();
    for word in words {
        let mut letters = word.chars();
        out.extend(letters.next().map(|first| first.to_ascii_uppercase()));
        out.push_str(letters.as_str());
    }
    out
}

/// The records that give the objects of a device their links. The adaptor makes
/// links only from the fields that the catalogue describes, and only to
/// objects in the same read.
pub(crate) fn native_inputs(view: &View) -> Vec<Input> {
    let reader = Reader::device(view);
    view.objects()
        .filter(|object| object.parent().is_none())
        .map(|object| native_input(&reader, object))
        .collect()
}

fn native_input(reader: &Reader, object: Object<'_>) -> Input {
    let mut input = Input::new(object.kind().clone(), object.name().unwrap_or_default());
    input.parts = object
        .parts()
        .map(|part| native_input(reader, part))
        .collect();
    let Some(observation) = observation_of(object) else {
        return input;
    };
    let known = object.view().schema().get(object.kind());
    for (name, state) in &observation.fields {
        let field = known.and_then(|known| known.get(name));
        match (state, field) {
            (
                FieldState::Known {
                    origin: Origin::Default { .. },
                    ..
                },
                _,
            ) => {}
            (FieldState::Known { value, .. }, _) if **name == *CODE => {
                input.code = Some(value.to_string().into());
            }
            (FieldState::Known { .. }, Some(field)) if matches!(field.form, Form::Parts(_)) => {
                input.collections.insert(name.clone(), 1);
            }
            (
                FieldState::Known {
                    value: Value::List(items),
                    ..
                },
                _,
            ) => {
                let items = items.iter().map(|item| item.to_string().into());
                input.lists.insert(name.clone(), items.collect());
            }
            (FieldState::Known { value, .. }, _) => {
                let folder = field
                    .filter(|_| matches!(value, Value::Endpoint(_)))
                    .and_then(|field| folder(object, field));
                let text = match folder {
                    Some(folder) => format!("{folder}/{value}"),
                    None => value.to_string(),
                };
                input.words.insert(name.clone(), text.into());
            }
            (FieldState::Opaque(text), Some(_)) if let Some(text) = tmsh_text(text, 0) => {
                input.words.insert(name.clone(), text.into());
            }
            (FieldState::Opaque(text), _) => {
                input.lists.insert(name.clone(), reader.linked(text));
            }
            _ => {}
        }
    }
    input
}

impl Reader {
    /// The text of a field that the catalogue does not describe, with full
    /// paths, so the view finds the objects in it.
    fn linked(&self, text: &str) -> Vec<Box<str>> {
        if self.carrier != Carrier::Rest {
            return vec![rooted_in(text, &self.partitions).into()];
        }
        match tmsh_text(text, 0) {
            Some(text) => vec![text.into()],
            None => text.lines().map(Into::into).collect(),
        }
    }
}
