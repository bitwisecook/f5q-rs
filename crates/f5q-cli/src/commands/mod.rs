// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! Verb handlers for the `f5-query` CLI.
//!
//! The handlers here need only file I/O plus the `bigip-conf` parser.

#[cfg(feature = "cli")]
pub mod application_plan;
#[cfg(feature = "cli")]
pub mod cleanup;
#[cfg(feature = "cli")]
pub mod convert;
#[cfg(feature = "cli")]
pub mod diff;
#[cfg(feature = "cli")]
pub mod emit;
#[cfg(feature = "cli")]
pub mod enrich_pcapng;
#[cfg(feature = "cli")]
pub mod enrich_wireshark;
#[cfg(feature = "cli")]
pub mod estate_plan;
pub mod explain;
pub mod explain_flow;
#[cfg(feature = "cli")]
pub mod extract;
#[cfg(feature = "cli")]
pub mod fetch;
#[cfg(feature = "cli")]
pub mod graph;
#[cfg(feature = "cli")]
pub mod grep;
#[cfg(feature = "cli")]
mod input;
#[cfg(feature = "cli")]
pub mod irule;
#[cfg(feature = "cli")]
pub(crate) mod live;
#[cfg(feature = "cli")]
pub mod merge;
#[cfg(feature = "cli")]
pub mod pcap_remap;
#[cfg(feature = "cli")]
mod private;
#[cfg(feature = "cli")]
pub mod profile;
#[cfg(feature = "cli")]
pub mod pull;
#[cfg(feature = "cli")]
pub mod push;
#[cfg(feature = "cli")]
pub mod query;
#[cfg(feature = "cli")]
pub mod redact;
#[cfg(feature = "cli")]
pub mod registry_dump;
#[cfg(feature = "cli")]
pub mod remote;
#[cfg(feature = "cli")]
pub mod rename;
#[cfg(feature = "cli")]
pub mod scf;
#[cfg(feature = "cli")]
pub mod secrets;
#[cfg(feature = "cli")]
pub mod split;
#[cfg(feature = "cli")]
pub mod stats;
#[cfg(feature = "cli")]
pub mod tmsh;
#[cfg(feature = "cli")]
pub mod tmsh_read;
#[cfg(feature = "cli")]
pub mod unredact;
#[cfg(feature = "cli")]
pub mod validate;

/// One view of every loaded configuration.
///
/// A view holds an object once. When two inputs define the same object, such
/// as both members of a device group, the first definition stays and a warning
/// names the rest. A name without a partition gets the one that `tmsh list`
/// output states, or `Common`.
#[cfg(feature = "cli")]
pub(crate) fn object_view(loaded: &[bigip_conf::input::LoadedConfig]) -> bigip_object::View {
    let partitions: Vec<_> = loaded
        .iter()
        .map(|config| f5q_query::view::listed_partition(&config.source))
        .collect();
    let sources: Vec<_> = loaded
        .iter()
        .zip(&partitions)
        .map(|(config, partition)| f5q_query::view::TextSource {
            uri: &config.uri,
            text: &config.source,
            partition: partition.as_deref().unwrap_or("Common"),
        })
        .collect();
    let (view, repeated) = f5q_query::view::read_view(&sources);
    warn_of_repeated(&repeated);
    view
}

/// BIG-IP merges the definitions of an object in one file. The view does not.
#[cfg(feature = "cli")]
pub(crate) fn warn_of_repeated(repeated: &[String]) {
    if let Some(first) = repeated.first() {
        eprintln!(
            "warning: {} repeated definition(s), the first is {first}: only the values of the \
             first definition of an object are used",
            repeated.len()
        );
    }
}

/// The `(file, text)` pairs that [`object_view`] read.
#[cfg(feature = "cli")]
pub(crate) fn view_files(loaded: &[bigip_conf::input::LoadedConfig]) -> Vec<(&str, &str)> {
    loaded
        .iter()
        .map(|config| (config.uri.as_str(), config.source.as_str()))
        .collect()
}
