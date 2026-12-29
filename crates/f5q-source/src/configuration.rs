// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! The whole configuration of each input, as the text and the model that most
//! commands read.
//!
//! Files on one command line are one configuration, as they always were. Each
//! device is one by itself, because two devices can give one name to different
//! objects.

use bigip_conf::input::{LoadedConfig, load_paths};
use bigip_conf_tree::parser::parse_bigip_conf;

use crate::{Named, Options, Source, is_remote, load_devices, open};

/// One configuration.
pub struct Configuration {
    pub loaded: Vec<LoadedConfig>,
    /// The kinds that the device has, or can have, and that were not read.
    pub unread: Vec<String>,
    /// `kind field` for each field that the device gave and that the text does
    /// not hold. The field can name an object that then seems to have no user.
    pub left_out: Vec<String>,
    /// For a device, its text with the objects that F5 supplies, which
    /// `loaded` leaves out. The user can have changed one.
    pub with_supplied: Option<String>,
}

impl Configuration {
    /// The inputs that it was read from.
    #[must_use]
    pub fn uri(&self) -> String {
        let uris: Vec<_> = self.loaded.iter().map(|one| one.uri.as_str()).collect();
        uris.join(", ")
    }
}

/// What a command reads.
#[derive(Default)]
pub struct Configurations {
    pub found: Vec<Configuration>,
    /// The devices of an estate that cannot be read, and why.
    pub faults: Vec<(String, String)>,
    /// Whether an estate is among the inputs, so that each answer needs the
    /// name of its device.
    pub estate: bool,
}

/// Reads every input.
///
/// # Errors
/// An input cannot be read, or every device of an estate has a fault.
pub fn configurations(inputs: &[String], options: &Options) -> Result<Configurations, String> {
    let mut all = Configurations::default();
    let (remote, files): (Vec<_>, Vec<_>) = inputs.iter().cloned().partition(|one| is_remote(one));
    if !files.is_empty() {
        let loaded = load_paths(&files, &options.passphrase).map_err(|error| error.to_string())?;
        all.found.push(Configuration {
            loaded,
            unread: Vec::new(),
            left_out: Vec::new(),
            with_supplied: None,
        });
    }
    for input in &remote {
        let mut opened = open(input, false, options)?;
        load_devices(&mut opened);
        for named in opened {
            let (uri, member) = (named.uri.clone(), named.name.is_some());
            all.estate |= member;
            match read(named) {
                Ok(configuration) => all.found.push(configuration),
                Err(why) if member => all.faults.push((uri, why)),
                Err(why) => return Err(why),
            }
        }
    }
    if all.found.is_empty() {
        let faults = all.faults.iter();
        let faults: Vec<_> = faults.map(|(uri, why)| format!("{uri}: {why}")).collect();
        return Err(faults.join("; "));
    }
    Ok(all)
}

fn read(named: Named) -> Result<Configuration, String> {
    let mut with_supplied = None;
    let (source, extracted_from_ucs, unread, left_out) = match named.source {
        Source::Fault(why) => return Err(why),
        Source::File(input) => {
            let from_ucs = input.archive.is_some();
            (input.source, from_ucs, Vec::new(), Vec::new())
        }
        Source::Device(device) => {
            let full = device.full();
            with_supplied = Some(full.text);
            let left_out = full.left_out.into_iter().collect();
            (
                device.saved_text(),
                true,
                device.unread().to_vec(),
                left_out,
            )
        }
    };
    let config = parse_bigip_conf(&source, "Common");
    Ok(Configuration {
        loaded: vec![LoadedConfig {
            uri: named.uri,
            source,
            extracted_from_ucs,
            config,
        }],
        unread,
        left_out,
        with_supplied,
    })
}
