// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! Offline estate preview for the CLI.

use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, BufReader, Write},
    path::{Path, PathBuf},
};

use anyhow::{Context, anyhow, bail};

use bigip_adaptor::codec::archive::ManagedArchive;
use bigip_conf::input::PassphraseOptions;
use bigip_control::{
    Call, ObjectId,
    driver::archive::{self, Format, Open},
    estate::{Manifest, Plan, lifecycle::Observation},
    transport::file::File as LocalFile,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

#[derive(Deserialize)]
struct Input {
    manifest: Manifest,
    #[serde(default)]
    observed: Vec<Observed>,
}

#[derive(Deserialize)]
struct Observed {
    id: ObjectId,
    observation: Observation,
}

/// Where the observations of one writer came from.
#[derive(Serialize)]
struct Provenance {
    format: &'static str,
    path: PathBuf,
    sha256: String,
    members: Vec<String>,
}

struct Archive {
    provenance: Provenance,
    managed: ManagedArchive,
}

pub(crate) fn run(path: &Path, archive: &[String]) -> anyhow::Result<u8> {
    let file =
        File::open(path).with_context(|| format!("opening estate manifest {}", path.display()))?;
    let input: Input =
        serde_json::from_reader(BufReader::new(file)).context("decoding estate manifest")?;
    let archives = load_archives(&input.manifest, archive)?;
    let writers: BTreeMap<_, _> = input
        .manifest
        .authorities
        .iter()
        .map(|(authority, binding)| (authority.clone(), binding.writer.clone()))
        .collect();
    let plan = Plan::build(input.manifest)?;
    let mut observed = BTreeMap::new();
    for entry in input.observed {
        if observed.insert(entry.id, entry.observation).is_some() {
            bail!("duplicate estate observation");
        }
    }
    for step in plan.steps() {
        let id = &step.object.id;
        let writer = &writers[&id.authority];
        let Some(source) = archives.get(writer) else {
            continue;
        };
        let observation = source
            .managed
            .observe(id, &step.object.desired)
            .map(Observation::from)
            .map_err(|problem| anyhow!("{id:?}: {}", problem.message))?;
        if observed.insert(id.clone(), observation).is_some() {
            bail!("estate observations overlap with an explicitly bound archive");
        }
    }
    let mut stdout = io::stdout().lock();
    let preview = plan.preview(&observed);
    if archives.is_empty() {
        serde_json::to_writer_pretty(&mut stdout, &preview)?;
    } else {
        let sources: BTreeMap<_, _> = archives
            .iter()
            .map(|(writer, source)| (writer, &source.provenance))
            .collect();
        serde_json::to_writer_pretty(
            &mut stdout,
            &json!({
                "archive_sources": sources,
                "archive_access": "read_only",
                "steps": preview,
            }),
        )?;
    }
    writeln!(stdout)?;
    Ok(0)
}

fn load_archives(
    manifest: &Manifest,
    inputs: &[String],
) -> anyhow::Result<BTreeMap<String, Archive>> {
    let mut archives = BTreeMap::new();
    let options = PassphraseOptions {
        allow_prompt: false,
        ..PassphraseOptions::default()
    };
    for input in inputs {
        let (writer, spec) = input
            .split_once('=')
            .ok_or_else(|| anyhow!("expected WRITER=FORMAT:PATH"))?;
        if !manifest
            .authorities
            .values()
            .any(|authority| authority.writer == writer)
        {
            bail!("archive writer {writer:?} is not designated by the manifest");
        }
        if archives.contains_key(writer) {
            bail!("duplicate archive for writer {writer:?}");
        }
        let (format, path) = spec
            .split_once(':')
            .ok_or_else(|| anyhow!("expected FORMAT:PATH"))?;
        let format = match format {
            "scf" => Format::Scf,
            "ucs" => Format::Ucs,
            "qkview" => Format::Qkview,
            _ => bail!("unsupported archive format {format:?}"),
        };
        let opened = open(Path::new(path), format, &options)
            .with_context(|| format!("opening archive for writer {writer:?}"))?;
        archives.insert(writer.to_owned(), opened);
    }
    Ok(archives)
}

fn open(path: &Path, format: Format, options: &PassphraseOptions) -> anyhow::Result<Archive> {
    let call = Call::new();
    let passphrase = || bigip_conf::input::resolve_passphrase(options);
    let how = Open {
        format: Some(format),
        passphrase: Some(&passphrase),
    };
    let set = archive::open(&call, &LocalFile::new(path), how)?.set;
    let members = if format == Format::Scf {
        Vec::new()
    } else {
        set.config().map(|file| file.path.clone()).collect()
    };
    Ok(Archive {
        provenance: Provenance {
            format: format.name(),
            path: path.to_owned(),
            sha256: set.sha256.clone(),
            members,
        },
        managed: ManagedArchive::from_set(&call, set)?,
    })
}
