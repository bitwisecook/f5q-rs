// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! What F5Q and a report read: a file, an archive, a device or an estate.
//!
//! A device is read through the adaptor, which chooses the driver of each
//! kind. Every source here is read-only.

pub mod auth;
pub mod cleanup;
pub mod configuration;
pub mod diff;
pub mod estate;
pub mod input;
pub mod live;
pub mod rest;
mod settings;
pub mod ssh;
pub mod stanza;

#[cfg(test)]
mod canned;

use std::panic::resume_unwind;

use bigip_conf::input::PassphraseOptions;

use estate::ESTATE;
use input::{Input, read_input};
use live::{Live, is_live};

/// Each device has its own connections, so this limits the load of this computer.
const DEVICES_AT_A_TIME: usize = 8;

/// How to reach the devices and open the archives.
#[derive(Clone, Debug, Default)]
pub struct Options {
    pub insecure: bool,
    pub no_prompt: bool,
    pub passphrase: PassphraseOptions,
}

/// One configuration of an input.
pub enum Source {
    File(Input),
    Device(Box<Live>),
    /// A device of an estate that cannot be read, and why.
    Fault(String),
}

/// A source, with the name that an answer gives it.
pub struct Named {
    pub uri: String,
    /// The name of the device in its estate.
    pub name: Option<String>,
    pub source: Source,
}

/// Reads the whole configuration of each device, several devices at a time. A
/// device that cannot be read becomes a [`Source::Fault`].
pub fn load_devices(all: &mut [Named]) {
    let mut devices: Vec<_> = all
        .iter_mut()
        .filter(|named| matches!(named.source, Source::Device(_)))
        .collect();
    for some in devices.chunks_mut(DEVICES_AT_A_TIME) {
        std::thread::scope(|scope| {
            let reads: Vec<_> = some
                .iter_mut()
                .filter_map(|named| match &mut named.source {
                    Source::Device(device) => Some(scope.spawn(|| device.load_configuration())),
                    _ => None,
                })
                .collect();
            let results: Vec<_> = reads
                .into_iter()
                .map(|read| read.join().unwrap_or_else(|panic| resume_unwind(panic)))
                .collect();
            results
        })
        .into_iter()
        .zip(some)
        .for_each(|(result, named)| {
            if let Err(why) = result {
                named.source = Source::Fault(why);
            }
        });
    }
}

/// Whether an input is a device or an estate, and not a file.
#[must_use]
pub fn is_remote(input: &str) -> bool {
    is_live(input) || input.starts_with(ESTATE)
}

/// Opens an input. An estate gives each of its devices.
///
/// # Errors
/// The input is not valid or cannot be read. In an estate, one device that
/// cannot be read is a [`Source::Fault`].
pub fn open(input: &str, strict: bool, options: &Options) -> Result<Vec<Named>, String> {
    if let Some(path) = input.strip_prefix(ESTATE) {
        return estate::open(path, options);
    }
    let named = if is_live(input) {
        Named {
            uri: input.to_owned(),
            name: None,
            source: Source::Device(Box::new(Live::open(input, options)?)),
        }
    } else {
        let input =
            read_input(input, strict, &options.passphrase).map_err(|error| error.to_string())?;
        Named {
            uri: input.uri.clone(),
            name: None,
            source: Source::File(input),
        }
    };
    Ok(vec![named])
}
