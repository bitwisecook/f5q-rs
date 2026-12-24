// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! The devices of an estate definition, which is the text form of
//! `bigip_control::estate::Estate`.
//!
//! ```tcl
//! estate shops
//! device lb-a -address 192.0.2.1
//! device lb-b -address 192.0.2.2 -labels {connect tmsh user reader}
//! device lb-c -labels {archive backup/lb-c.ucs}
//! ```
//!
//! The definition holds no password. A device gets its credentials as
//! `bigip://ADDRESS` does.

use std::collections::BTreeMap;
use std::path::Path;

use bigip_control::estate::{Estate, Field, Functions, Item, Labels};

use crate::input::read_input;
use crate::live::{Address, Live};
use crate::{Named, Options, Source};

/// The start of an input that names the file of an estate.
pub const ESTATE: &str = "estate:";

/// Opens each BIG-IP of the definition, in its order. `FILE#NAME` opens only
/// the device with that name.
///
/// # Errors
/// The file cannot be read, is not a definition, or has no BIG-IP.
pub fn open(path: &str, options: &Options) -> Result<Vec<Named>, String> {
    let (path, only) = match path.rsplit_once('#') {
        Some((file, name)) if !Path::new(path).exists() => (file, Some(name)),
        _ => (path, None),
    };
    let text = std::fs::read_to_string(path).map_err(|error| format!("{path}: {error}"))?;
    let directory = Path::new(path).parent().unwrap_or(Path::new(""));
    let mut members = members(&text).map_err(|error| format!("{path}: {error}"))?;
    if members.is_empty() {
        return Err(format!("{path}: the estate has no BIG-IP device"));
    }
    if let Some(only) = only {
        members.retain(|member| member.name == only);
        if members.is_empty() {
            return Err(format!("{path}: the estate has no BIG-IP device {only}"));
        }
    }
    let named = members.into_iter().map(|member| {
        let source = member
            .open(directory, options)
            .unwrap_or_else(Source::Fault);
        Named {
            uri: format!("bigip://{}", member.name),
            name: Some(member.name),
            source,
        }
    });
    Ok(named.collect())
}

#[derive(Debug, PartialEq, Eq)]
struct Member {
    name: String,
    address: Option<String>,
    labels: Labels,
}

fn members(text: &str) -> Result<Vec<Member>, String> {
    let estate = Estate::from_text(text, &Functions::new()).map_err(|error| error.to_string())?;
    let sites: BTreeMap<_, _> = estate
        .items
        .iter()
        .filter_map(|item| match item {
            Item::Site(site) => Some((&site.name, given(site.labels.as_ref())?)),
            _ => None,
        })
        .collect();
    let mut found = Vec::new();
    for item in &estate.items {
        let Item::Device(device) = item else {
            continue;
        };
        if given(device.kind.as_ref()).is_some_and(|kind| kind != "bigip") {
            continue;
        }
        let site = given(device.site.as_ref()).and_then(|site| sites.get(site));
        let mut labels = site.copied().cloned().unwrap_or_default();
        labels.extend(given(device.labels.as_ref()).cloned().unwrap_or_default());
        found.push(Member {
            name: device.name.clone(),
            address: given(device.address.as_ref()).cloned(),
            labels,
        });
    }
    Ok(found)
}

fn given<T>(field: Option<&Field<T>>) -> Option<&T> {
    field.and_then(Field::value)
}

impl Member {
    fn open(&self, directory: &Path, options: &Options) -> Result<Source, String> {
        let label = |name: &str| self.labels.get(name).map(String::as_str);
        if let Some(archive) = label("archive") {
            let path = directory.join(archive);
            return read_input(&path.to_string_lossy(), false, &options.passphrase)
                .map(Source::File)
                .map_err(|error| error.to_string());
        }
        let host = self
            .address
            .as_deref()
            .ok_or("the device needs -address, or the label archive")?;
        let port = |name| {
            label(name)
                .map(|port| {
                    port.parse()
                        .map_err(|_| format!("{name} {port} is not a port"))
                })
                .transpose()
        };
        let address = Address {
            carriers: Address::carriers(label("connect").unwrap_or("rest tmsh"))?,
            user: label("user"),
            host,
            port: port("port")?,
            ssh_port: port("ssh-port")?,
        };
        Live::connect(&self.name, &address, options).map(|live| Source::Device(Box::new(live)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_device_has_the_labels_of_its_site() {
        let text = "estate shops\nsite east -labels {user reader connect rest} {\n    \
             device a -address 192.0.2.1 -labels {connect tmsh}\n}\n\
             device fw -kind firewall -address 192.0.2.9\ndevice b -labels {archive b.ucs}\n";
        let found = members(text).unwrap();
        let names: Vec<_> = found.iter().map(|member| member.name.as_str()).collect();
        assert_eq!(names, ["a", "b"]);
        assert_eq!(found[0].labels["user"], "reader");
        assert_eq!(found[0].labels["connect"], "tmsh");
    }

    #[test]
    fn a_device_that_cannot_open_does_not_stop_the_others() {
        let directory = std::env::temp_dir().join(format!("f5q-estate-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join("b.conf"), "ltm pool /Common/p { }\n").unwrap();
        let path = directory.join("shops.tcl");
        let text = "estate shops\ndevice a -address 192.0.2.1 -labels {connect telnet}\n\
             device b -labels {archive b.conf}\ndevice c\n";
        std::fs::write(&path, text).unwrap();
        let found = open(path.to_str().unwrap(), &Options::default()).unwrap();
        std::fs::remove_dir_all(directory).unwrap();
        let faults = found
            .iter()
            .map(|named| matches!(named.source, Source::Fault(_)));
        assert_eq!(faults.collect::<Vec<_>>(), [true, false, true]);
        assert_eq!(found[1].uri, "bigip://b");
    }
}
