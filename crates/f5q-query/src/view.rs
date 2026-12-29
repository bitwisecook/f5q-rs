// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! The objects of a query source and their links, as a view of the adaptor.
//!
//! Every reference that a query follows comes from the links of a [`View`], so
//! an archive, iControl REST and tmsh give the same graph for the same
//! configuration.

use std::collections::hash_map::Entry;
use std::collections::{BTreeSet, HashMap, HashSet};

use bigip_conf::graph::{registry_kind, top};
use bigip_conf_tree::objects::{analyse_code, read_objects};
use bigip_conf_tree::{ltm, tmsh};
use bigip_object::{Coverage, Input, Object, ObjectRef, Schema, Via, View};
use tcl_registry::bigip::{reference_edges_from, reference_targets};

use crate::facts::native_inputs;
use crate::projection::MODULE_NAMES;
use bigip_conf::view_text::kebab;

/// Configuration text, with the partition of a name that has none.
#[derive(Clone, Copy, Debug)]
pub struct TextSource<'a> {
    pub uri: &'a str,
    pub text: &'a str,
    pub partition: &'a str,
}

/// One source of a graph.
#[derive(Clone, Copy, Debug)]
pub enum GraphSource<'a> {
    Text(TextSource<'a>),
    Device(&'a View),
}

/// The partition of the names without one in `tmsh list` output.
///
/// tmsh writes a name relative to its current folder, and a `partition` line
/// in the object. A saved configuration has full names and no such line.
/// `None` when no such object states a partition, or when they state more than one.
#[must_use]
pub fn listed_partition(text: &str) -> Option<String> {
    let mut found = None;
    for stanza in tmsh::stanzas(text).0 {
        let name = tmsh::words(&stanza.header).pop();
        if name.is_none_or(|name| name.starts_with('/')) {
            continue;
        }
        let mut settings = tmsh::settings(&stanza.body).into_iter();
        let Some(line) = settings.find(|setting| setting.key == "partition") else {
            continue;
        };
        let stated = tmsh::unquote(line.value.trim()).to_owned();
        match &found {
            Some(partition) if *partition != stated => return None,
            _ => found = Some(stated),
        }
    }
    found
}

/// Which end of a link to go to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Direction {
    /// What an object uses.
    Forward,
    /// What uses an object.
    Reverse,
}

/// The links between the objects of one or more sources.
#[derive(Clone, Debug)]
pub struct ObjectGraph {
    view: View,
    pinned: bool,
}

/// Reads text sources into one view, and names each definition that is not
/// merged.
///
/// The reader merges the stanzas of an object in one source where it knows the
/// rule of BIG-IP. The second list has each other object that an earlier source
/// or stanza already defined. The view has the values of its first definition.
#[must_use]
pub fn read_view(sources: &[TextSource<'_>]) -> (View, Vec<String>) {
    let sources: Vec<_> = sources.iter().copied().map(GraphSource::Text).collect();
    read_sources(&sources)
}

fn read_sources(sources: &[GraphSource<'_>]) -> (View, Vec<String>) {
    let schema = ltm::schema();
    let mut inputs = Vec::new();
    let mut folders = Vec::new();
    let mut complete = true;
    for source in sources {
        let source = match source {
            GraphSource::Text(source) => source,
            GraphSource::Device(view) => {
                let mut read = native_inputs(view);
                analyse_code(&mut read);
                folders.resize(folders.len() + read.len(), String::new());
                inputs.extend(read);
                complete = false;
                continue;
            }
        };
        let folder = format!("/{}", source.partition.trim_matches('/'));
        let read = read_objects(source.text, &folder, &schema).in_file(source.uri);
        complete &= read.complete;
        folders.resize(folders.len() + read.inputs.len(), folder);
        inputs.extend(read.inputs);
    }
    let known = kinds_by_name(&inputs);
    for (input, folder) in inputs.iter_mut().zip(&folders) {
        if !folder.is_empty() {
            complete_names(input, folder, &known);
        }
    }
    let mut repeated = Vec::new();
    let inputs = distinct(inputs, &mut repeated);
    let coverage = if complete {
        Coverage::Everything
    } else {
        Coverage::Kinds(BTreeSet::new())
    };
    let view = build(&schema, coverage, inputs);
    (view, repeated)
}

fn kinds_by_name(inputs: &[Input]) -> HashMap<String, Vec<&'static str>> {
    let mut known: HashMap<_, Vec<_>> = HashMap::new();
    for input in inputs {
        if let (Some(name), Some(kind)) = (&input.name, registry_kind(&input.kind)) {
            known.entry(name.to_string()).or_default().push(kind);
        }
    }
    known
}

/// Adds the full name of each object that a field names without its folder. The
/// view finds only full names in a field that its schema does not have. The
/// registry tells which kinds such a field can name.
fn complete_names(input: &mut Input, folder: &str, known: &HashMap<String, Vec<&'static str>>) {
    let owner = registry_kind(&input.kind).unwrap_or_default();
    for (field, texts) in &mut input.lists {
        let targets: Vec<_> = reference_edges_from(owner)
            .filter(|edge| edge.property == &**field || edge.section == Some(&**field))
            .flat_map(|edge| edge.to_kinds)
            .collect();
        let is_target = |name: &String| {
            let kinds = known.get(name).into_iter().flatten();
            kinds.into_iter().any(|kind| targets.contains(&kind))
        };
        let names: Vec<_> = texts
            .iter()
            .flat_map(|text| text.split(|c: char| c.is_whitespace() || "{}\"".contains(c)))
            .filter(|word| !word.is_empty() && !word.starts_with('/'))
            .map(|word| format!("{}/{word}", folder.trim_end_matches('/')))
            .filter(is_target)
            .collect();
        texts.extend(names.into_iter().map(Into::into));
    }
}

fn build(schema: &Schema, coverage: Coverage, inputs: Vec<Input>) -> View {
    View::build("text", schema, coverage, inputs)
        .expect("each object is there once, and the reader gives only its own links")
}

/// Each object once. If the reader did not merge its definitions, it has the
/// values of the first one and the links of all of them, because what a later
/// one names is in use too.
fn distinct(inputs: Vec<Input>, repeated: &mut Vec<String>) -> Vec<Input> {
    let mut places = HashMap::new();
    let mut kept: Vec<Input> = Vec::with_capacity(inputs.len());
    for mut input in inputs {
        match places.entry((input.kind.clone(), input.name.clone())) {
            Entry::Occupied(place) => {
                if !shares_names(&input) {
                    let name = input.name.as_deref().unwrap_or_default();
                    repeated.push(format!("{} {name}", input.kind).trim_end().to_owned());
                }
                absorb(&mut kept[*place.get()], input);
            }
            Entry::Vacant(place) => {
                place.insert(kept.len());
                input.parts = distinct(input.parts, repeated);
                kept.push(input);
            }
        }
    }
    kept
}

/// Adds the parts of `other`, and its values as text that can name an object.
fn absorb(kept: &mut Input, other: Input) {
    kept.unread.extend(other.unread);
    kept.unread.extend(other.words.into_values());
    kept.unread.extend(other.lists.into_values().flatten());
    kept.unread.extend(other.code);
    for part in other.parts {
        let same = |old: &&mut Input| old.kind == part.kind && old.name == part.name;
        match kept.parts.iter_mut().find(same) {
            Some(old) => absorb(old, part),
            None => kept.parts.push(part),
        }
    }
}

/// The header of each stanza of an object that an earlier stanza defined.
pub(crate) fn repeated_headers(text: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let headers = tmsh::stanzas(text)
        .0
        .into_iter()
        .map(|stanza| stanza.header);
    headers
        .map(|header| tmsh::words(&header).join(" "))
        .filter(|header| {
            let module = header.split(' ').next().unwrap_or_default();
            MODULE_NAMES.contains(&module) && !seen.insert(header.clone())
        })
        .collect()
}

/// Whether a header is that of the object. `family` is its kind, or the start
/// of it, such as `ltm monitor`. The header can have a name without a folder.
pub(crate) fn defines(header: &str, family: &str, path: &str) -> bool {
    let Some(rest) = header.strip_prefix(family) else {
        return false;
    };
    let name = rest.rsplit(' ').next().unwrap_or_default();
    rest.starts_with(' ') && (path == name || path.ends_with(&format!("/{name}")))
}

/// Kinds in which BIG-IP itself gives one name to different objects. Each of
/// these has its own `insp-id`.
const SHARED_NAMES: [&str; 1] = ["security protocol-inspection compliance-objects"];

/// The objects that the text defines more than one time in a way that the
/// reader does not merge. A query then gives the values of the first one.
#[must_use]
pub fn unmerged_definitions(text: &str) -> Vec<String> {
    let repeated = repeated_headers(text);
    if repeated.is_empty() {
        return repeated;
    }
    let read = read_objects(text, "/Common", bigip_adaptor::schema());
    let mut seen = HashSet::new();
    let inputs = read.inputs.iter().filter(|input| !shares_names(input));
    let names = inputs.map(|input| {
        let name = input.name.as_deref().unwrap_or_default();
        format!("{} {name}", input.kind).trim_end().to_owned()
    });
    names
        .filter(|name| {
            let module = name.split(' ').next().unwrap_or_default();
            MODULE_NAMES.contains(&module) && !seen.insert(name.clone())
        })
        .collect()
}

fn shares_names(input: &Input) -> bool {
    SHARED_NAMES.contains(&input.kind.as_str())
}

/// What an object uses. The view finds the names in a field that the catalogue
/// does not describe by text, and a profile and a monitor can have one name. The
/// registry then tells which of them the field can name.
fn targets(object: Object<'_>) -> Vec<Object<'_>> {
    let links: Vec<_> = object
        .links()
        .into_iter()
        .filter_map(|link| Some((link.field, link.via, link.target.ok()?)))
        .collect();
    // The registry has the property of the owner for an entry of its list, such
    // as a profile of a virtual server.
    let top = std::iter::successors(Some(object), |one| one.parent()).last();
    let top = top.unwrap_or(object).kind();
    let list = object.kind().as_str().strip_prefix(top.as_str());
    let list = list.and_then(|rest| rest.split_whitespace().next());
    let owner = registry_kind(top).unwrap_or_default();
    let named = |field: &str, target: Object<'_>| {
        let property = kebab(field.strip_suffix("Reference").unwrap_or(field));
        let property = list.unwrap_or(&property);
        registry_kind(target.kind())
            .is_some_and(|kind| reference_targets(owner, property).contains(&kind))
    };
    links
        .iter()
        .filter(|&&(field, via, target)| {
            // The current SDK exposes profile attachments both as a reference
            // field and as child objects. Text links in either shape are
            // profile references, even when a monitor has the same path.
            let profile_attachment = matches!(
                (object.kind().as_str(), field),
                ("ltm virtual", "profiles" | "profilesReference")
                    | ("ltm virtual profiles", "profile")
            );
            if via == Via::Text && profile_attachment {
                return target.kind().as_str().starts_with("ltm profile ");
            }
            let same = |other: &&(&str, Via, Object<'_>)| {
                other.0 == field && other.2.name() == target.name() && other.2 != target
            };
            via != Via::Text
                || !links.iter().filter(same).any(|other| named(field, other.2))
                || named(field, target)
        })
        .map(|&(_, _, target)| target)
        .collect()
}

impl ObjectGraph {
    /// The graph of sources that form one namespace.
    #[must_use]
    pub fn of(sources: &[GraphSource<'_>]) -> Self {
        Self {
            view: read_sources(sources).0,
            pinned: false,
        }
    }

    /// Shares the SDK's immutable view, including its scope and evidence.
    pub(crate) fn pinned(view: &View) -> Self {
        Self {
            view: view.clone(),
            pinned: true,
        }
    }

    /// The view that holds the objects.
    #[must_use]
    pub fn view(&self) -> &View {
        &self.view
    }

    /// The names of the objects that are not part of another.
    pub(crate) fn names(&self) -> BTreeSet<&str> {
        self.view
            .objects()
            .filter(|object| object.parent().is_none())
            .filter_map(Object::name)
            .collect()
    }

    /// The objects one link away from each object with this name, in the
    /// order of kind and name. A link of a part counts as one of its owner.
    pub(crate) fn neighbours(&self, name: &str, direction: Direction) -> Vec<Object<'_>> {
        let seeds = self
            .view
            .objects()
            .filter(|object| object.parent().is_none() && object.name() == Some(name));
        Self::walk(seeds, direction)
    }

    /// For an SDK snapshot, use the exact source key supplied by the query object.
    pub(crate) fn object_neighbours(
        &self,
        kind: &str,
        name: &str,
        direction: Direction,
    ) -> Vec<Object<'_>> {
        if self.pinned {
            let key = ObjectRef::new(kind, name);
            return Self::walk(self.view.get(&key), direction)
                .into_iter()
                .filter(|target| target.reference() != &key)
                .collect();
        }
        self.neighbours(name, direction)
            .into_iter()
            .filter(|target| target.name() != Some(name))
            .collect()
    }

    fn walk<'a>(
        seeds: impl IntoIterator<Item = Object<'a>>,
        direction: Direction,
    ) -> Vec<Object<'a>> {
        let seeds: Vec<_> = seeds.into_iter().collect();
        let mut found = Vec::new();
        let mut seen: HashSet<Object<'_>> = seeds.iter().copied().collect();
        let mut stack = seeds;
        while let Some(object) = stack.pop() {
            stack.extend(object.parts());
            let linked: Vec<Object<'_>> = match direction {
                Direction::Forward => targets(object),
                Direction::Reverse => object
                    .used_by()
                    .filter(|user| user.via != Via::Text || targets(user.object).contains(&object))
                    .map(|user| user.object)
                    .collect(),
            };
            found.extend(linked.into_iter().map(top).filter(|&end| seen.insert(end)));
        }
        found.sort_by_key(|object| (registry_kind(object.kind()).unwrap_or(""), object.name()));
        found
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn objects_that_share_a_name_are_no_repeated_definition() {
        let repeated = |text: &str| {
            let source = TextSource {
                uri: "a",
                partition: "Common",
                text,
            };
            [
                unmerged_definitions(text).len(),
                read_view(&[source]).1.len(),
            ]
        };
        let kind = SHARED_NAMES[0];
        let one = |id| format!("{kind} /Common/allowed {{\n    insp-id {id}\n}}\n");
        assert_eq!(repeated(&(one(11800) + &one(11801))), [0, 0]);
        let web = include_str!("../../f5q-cli/tests/fixtures/repeated-definitions.conf");
        assert_eq!(repeated(web), [1, 1]);
    }
}
