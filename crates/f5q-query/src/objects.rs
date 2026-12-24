// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! The objects of one query source, as the adaptor reads them.
//!
//! Text and archives go through the archive codec of the adaptor. A device
//! gives its views.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::sync::{Arc, OnceLock};

use bigip_adaptor::codec::archive::OpenedArchive;
use bigip_adaptor::{Read, ReadPlan, Source as _, assemble};
use bigip_archive::ConfigSet;
use bigip_archive::open::{Format, Limits, Options};
use bigip_call::Call;
use bigip_conf_tree::parser::header::{ObjectTypeIndex, parse_generic_header};
use bigip_conf_tree::parser::helpers::scan_blocks;
use bigip_object::{Kind, ObjectRef, View};

use bigip_conf::hide::hide_in_block;

use crate::facts::{Facts, Reader, observation};
use crate::projection::projected;
use crate::view::{defines, repeated_headers};

/// What the caller has already read for a source, instead of its text.
#[derive(Clone, Debug)]
pub enum Supplied {
    /// An archive. The text of the source is [`ConfigSet::text`].
    Archive(Rc<ConfigSet>),
    /// The views of a device. The source has no text.
    Device(Vec<View>),
}

/// Where the facts of an object come from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Provenance {
    /// `text`, `archive`, `rest` or `tmsh`.
    pub source: String,
    /// The file in the archive that holds the object.
    pub file: Option<String>,
    /// The SHA-256 digest of the archive or text, or the generation of the
    /// object on the device.
    pub revision: Option<String>,
    /// Whether the read covered every part of the object.
    pub complete: bool,
}

/// One object with a projection.
pub(crate) struct Found {
    /// The projected kind, such as `ltm monitor`.
    pub kind: &'static str,
    pub name: String,
    body: Body,
    /// The stanza in the text of the source.
    pub stanza: Option<(usize, usize)>,
    /// Whether the text has more than one stanza for the object.
    pub is_repeated: bool,
    file: Option<Arc<str>>,
}

enum Body {
    /// The position of the view, and the key of the object in it.
    Viewed(usize, ObjectRef),
    /// The catalogue does not describe the kind.
    Text,
}

pub(crate) struct Objects {
    views: Vec<(View, Reader)>,
    plain: Reader,
    digest: Option<String>,
    archive: bool,
    complete: bool,
    pub found: Vec<Found>,
}

/// Configuration text as an archive of one file.
fn text_set(text: &str) -> ConfigSet {
    let options = Options {
        format: Some(Format::Scf),
        limits: Limits {
            input: u64::MAX,
            scf: u64::MAX,
            ..Limits::default()
        },
        ..Options::default()
    };
    // Text can start with the magic number of an archive only if it is not
    // configuration.
    bigip_archive::open(text.as_bytes(), &options)
        .or_else(|_| bigip_archive::open(b"", &options))
        .expect("empty text is a configuration")
}

impl Objects {
    pub(crate) fn empty() -> Self {
        Self {
            views: Vec::new(),
            plain: Reader::text(),
            digest: None,
            archive: false,
            complete: false,
            found: Vec::new(),
        }
    }

    pub(crate) fn from_text(text: &str, partition: &str) -> Self {
        Self::from_set(text_set(text), Some(partition))
    }

    /// `partition` replaces the one of each file, for a name that has none.
    pub(crate) fn from_set(mut set: ConfigSet, partition: Option<&str>) -> Self {
        if let Some(partition) = partition {
            for file in &mut set.files {
                partition.trim_matches('/').clone_into(&mut file.partition);
            }
        }
        let archive = set.format != Format::Scf;
        let starts = starts(&set);
        let mut found = other_kinds(&set, &starts);
        let repeated: Vec<_> = set
            .config()
            .flat_map(|file| repeated_headers(file.text().unwrap_or_default()))
            .collect();
        let digest = set.sha256.clone();
        let plan = ReadPlan {
            kinds: [Kind::new("ltm virtual")].into(),
            ..ReadPlan::default()
        };
        let batch = OpenedArchive(set)
            .read(&Call::new(), &plan)
            .expect("an open archive gives its objects");
        let complete = batch.complete;
        let view = assemble("archive", batch, &Read::kind("ltm virtual")).expect(
            "the view keeps one definition of each object, and the kind is in the catalogue",
        );
        let reader = Reader::text();
        for object in view.objects().filter(|object| object.parent().is_none()) {
            let Some(kind) = projected(object.kind().as_str()) else {
                continue;
            };
            let span = object.span();
            let file = span.and_then(|span| span.file.clone());
            let start = file
                .as_deref()
                .map_or(Some(0), |file| starts.get(file).copied());
            let name = object.name().unwrap_or_default();
            found.push(Found {
                kind,
                name: name.to_owned(),
                is_repeated: repeated.iter().any(|header| defines(header, kind, name)),
                body: Body::Viewed(0, object.reference().clone()),
                stanza: span
                    .zip(start)
                    .map(|(span, start)| (start + span.start, start + span.end)),
                file,
            });
        }
        found.sort_by_key(|found| found.stanza);
        Self {
            views: vec![(view, reader)],
            plain: Reader::text(),
            digest: Some(digest),
            archive,
            complete,
            found,
        }
    }

    pub(crate) fn from_views(views: &[View]) -> Self {
        let views: Vec<_> = views
            .iter()
            .map(|view| (view.clone(), Reader::device(view)))
            .collect();
        let mut found = Vec::new();
        for (position, (view, _)) in views.iter().enumerate() {
            for object in view.objects().filter(|object| object.parent().is_none()) {
                let Some(kind) = projected(object.kind().as_str()) else {
                    continue;
                };
                found.push(Found {
                    kind,
                    name: object.name().unwrap_or_default().to_owned(),
                    body: Body::Viewed(position, object.reference().clone()),
                    stanza: None,
                    is_repeated: false,
                    file: None,
                });
            }
        }
        Self {
            views,
            found,
            ..Self::empty()
        }
    }

    pub(crate) fn show_secrets(mut self, show: bool) -> Self {
        let readers = self.views.iter_mut().map(|(_, reader)| reader);
        for reader in readers.chain([&mut self.plain]) {
            reader.show_secrets = show;
        }
        self
    }

    /// The fields of an object. `source` is the text of the query source.
    pub(crate) fn facts<'v>(&'v self, found: &'v Found, source: &'v str) -> Facts<'v> {
        let stanza = found
            .stanza
            .and_then(|(start, end)| source.get(start..end))
            .unwrap_or_default();
        let viewed = match &found.body {
            Body::Viewed(position, key) => {
                let (view, reader) = &self.views[*position];
                view.get(key).map(|object| reader.object(object, stanza))
            }
            Body::Text => None,
        };
        viewed.unwrap_or_else(|| {
            let body = stanza.find('{').map_or("", |open| &stanza[open..]);
            if self.plain.show_secrets {
                self.plain.block(&found.name, body)
            } else {
                let body = hide_in_block(found.kind, body);
                self.plain.block(&found.name, &body)
            }
        })
    }

    pub(crate) fn provenance(&self, found: &Found) -> Provenance {
        let observed = match &found.body {
            Body::Viewed(position, key) => observation(&self.views[*position].0, key),
            Body::Text => None,
        }
        .map(|observation| &observation.provenance);
        if self.digest.is_none()
            && let Some(observed) = observed
        {
            return Provenance {
                source: observed.source.to_string(),
                file: None,
                revision: observed.revision.map(|revision| revision.to_string()),
                complete: observed.complete,
            };
        }
        Provenance {
            source: if self.archive { "archive" } else { "text" }.to_owned(),
            file: found.file.as_deref().map(str::to_owned),
            revision: self.digest.clone(),
            complete: self.complete,
        }
    }
}

/// The position of each file of an archive in [`ConfigSet::text`].
fn starts(set: &ConfigSet) -> HashMap<String, usize> {
    let mut starts = HashMap::new();
    if set.format == Format::Scf {
        return starts;
    }
    let mut position = 0;
    for file in set.config() {
        let heading = format!("#\n# {}\n#\n", file.path).len();
        starts.insert(file.path.clone(), position + heading);
        // The text ends with a line break, and an empty line follows it.
        position += heading + file.text().unwrap_or_default().trim_end().len() + 2;
    }
    starts
}

/// The objects of the projected kinds that the catalogue does not describe,
/// such as `apm report default-report`. The adaptor leaves them out.
fn other_kinds(set: &ConfigSet, starts: &HashMap<String, usize>) -> Vec<Found> {
    static TYPES: OnceLock<ObjectTypeIndex> = OnceLock::new();
    let types =
        TYPES.get_or_init(|| ObjectTypeIndex::build(tcl_registry::bigip::default_registry()));
    let schema = bigip_adaptor::schema();
    let mut found: Vec<Found> = Vec::new();
    let mut known: HashSet<Kind> = HashSet::new();
    for file in set.config() {
        let start = starts.get(&file.path).copied().unwrap_or_default();
        for block in scan_blocks(file.text().unwrap_or_default(), |_| {}).0 {
            let Some((module, object_type, name)) = parse_generic_header(&block.header, types)
            else {
                continue;
            };
            let native = Kind::new(&format!("{module} {object_type}"));
            if known.contains(&native) || schema.get(&native).is_some() {
                known.insert(native);
                continue;
            }
            // The header of a setting without a name can read as a name.
            let whole = projected(&block.header).map(|kind| (kind, String::new()));
            let named = projected(native.as_str()).map(|kind| (kind, name));
            let Some((kind, name)) = whole.or(named) else {
                continue;
            };
            let name = if name.is_empty() || name.starts_with('/') {
                name
            } else {
                format!("/{}/{name}", file.partition)
            };
            if found
                .iter()
                .any(|other| other.kind == kind && other.name == name)
            {
                continue;
            }
            found.push(Found {
                kind,
                name,
                body: Body::Text,
                stanza: Some((start + block.header_offset, start + block.end_offset)),
                is_repeated: false,
                file: (set.format != Format::Scf).then(|| file.path.as_str().into()),
            });
        }
    }
    found
}
