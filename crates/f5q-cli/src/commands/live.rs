// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! A device as the input of a query: `rest://HOST` or `tmsh://HOST`.
//!
//! The adaptor reads each kind that the query looks at into a view, and the
//! engine reads the text of those views as it reads a file. The source is
//! read-only.

use std::collections::BTreeMap;

use bigip_control::blocking::{Adaptor, Device, Drivers, Providers};
use bigip_control::driver::{rest::RestDriver, tmsh::TmshDriver};
use bigip_control::transport::Connection;
use bigip_control::{Call, Class, Error, Problem, Read};

use super::remote::auth::{Credentials, ResolveOptions, resolve_credentials};
use super::remote::stanza::stanzas;
use super::remote::{rest, ssh};

/// The limit of one REST exchange, in seconds.
const TIMEOUT: f64 = 30.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Carrier {
    Rest,
    Tmsh,
}

/// The parts of `rest://[USER@]HOST[:PORT]`. A host with colons is an IPv6
/// address and has brackets.
#[derive(Debug, PartialEq, Eq)]
struct Address<'a> {
    carrier: Carrier,
    user: Option<&'a str>,
    host: &'a str,
    port: Option<u16>,
}

/// Whether an input names a device and not a file.
pub(super) fn is_live(input: &str) -> bool {
    input.starts_with("rest://") || input.starts_with("tmsh://")
}

impl<'a> Address<'a> {
    fn parse(input: &'a str) -> Result<Self, String> {
        let invalid = || format!("{input}: expected rest://[USER@]HOST[:PORT] or tmsh://…");
        let (scheme, rest) = input.split_once("://").ok_or_else(invalid)?;
        let carrier = match scheme {
            "rest" => Carrier::Rest,
            "tmsh" => Carrier::Tmsh,
            _ => return Err(invalid()),
        };
        let rest = rest.strip_suffix('/').unwrap_or(rest);
        let (user, authority) = match rest.rsplit_once('@') {
            Some((user, _)) if user.contains(':') => {
                return Err(format!("{scheme}://…: put the password in F5_PASSWORD"));
            }
            Some((user, authority)) => (Some(user), authority),
            None => (None, rest),
        };
        let (host, port) = match authority.strip_prefix('[') {
            Some(bracketed) => {
                let (host, after) = bracketed.split_once(']').ok_or_else(invalid)?;
                match after.strip_prefix(':') {
                    Some(port) => (host, Some(port)),
                    None if after.is_empty() => (host, None),
                    None => return Err(invalid()),
                }
            }
            None => match authority.split_once(':') {
                Some((host, port)) => (host, Some(port)),
                None => (authority, None),
            },
        };
        let port = port.map(str::parse).transpose().map_err(|_| invalid())?;
        if host.is_empty() || host.contains('/') || user == Some("") {
            return Err(invalid());
        }
        Ok(Self {
            carrier,
            user,
            host,
            port,
        })
    }
}

/// One device, and the text of each kind that was read from it.
#[derive(Debug)]
pub(super) struct Live {
    device: Device,
    name: String,
    read: BTreeMap<String, String>,
    /// The kinds that the device, or the catalogue, does not have.
    absent: Vec<String>,
}

impl Live {
    pub(super) fn open(input: &str, insecure: bool, no_prompt: bool) -> Result<Self, String> {
        let address = Address::parse(input)?;
        let port = |carrier| address.port.filter(|_| address.carrier == carrier);
        let credentials = resolve_credentials(&ResolveOptions {
            host: Some(address.host),
            user: address.user,
            password: None,
            port: port(Carrier::Rest),
            ssh_port: port(Carrier::Tmsh),
            interactive: !no_prompt,
        })?;
        Ok(Self {
            device: open_device(address.carrier, &credentials, insecure)?,
            name: address.host.to_owned(),
            read: BTreeMap::new(),
            absent: Vec::new(),
        })
    }

    pub(super) fn has(&self, kind: &str) -> bool {
        self.read.contains_key(kind)
    }

    /// The text of every kind that was read.
    pub(super) fn text(&self) -> String {
        self.read.values().map(String::as_str).collect()
    }

    /// Reads every object of a kind, or of each kind in a family such as
    /// `ltm monitor`. `whole` is for a query that looks at every kind: then a
    /// kind that the adaptor cannot read, such as `sys dns` over REST, does not
    /// stop it.
    pub(super) fn load(&mut self, kind: &str, whole: bool) -> Result<(), String> {
        let mut text = String::new();
        let members = members(kind);
        if members.is_empty() {
            self.absent.push(kind.to_owned());
        }
        for one in members {
            match self.device.load(&Call::new(), Read::kind(&one)) {
                Ok(view) => {
                    let read = stanzas(&view);
                    for field in &read.left_out {
                        eprintln!("warning: {}: {field} is not in the answer", self.name);
                    }
                    text += &read.text;
                }
                Err(error) if absent(error.problem()) => self.absent.push(one),
                Err(Error::Invalid(_)) if whole => self.absent.push(one),
                Err(error) => {
                    let problem = rest::describe(error.problem());
                    return Err(format!("{}: {one}: {problem}", self.name));
                }
            }
        }
        self.read.insert(kind.to_owned(), text);
        Ok(())
    }
}

impl Drop for Live {
    /// An answer without these kinds can be incomplete, so the user learns it.
    fn drop(&mut self) {
        let what = match self.absent.as_slice() {
            [] => return,
            [first, second, third, _, ..] => {
                let more = self.absent.len() - 3;
                format!("{first}, {second}, {third} and {more} more")
            }
            few => few.join(", "),
        };
        eprintln!("warning: {}: cannot read {what}", self.name);
    }
}

fn open_device(
    carrier: Carrier,
    credentials: &Credentials,
    insecure: bool,
) -> Result<Device, String> {
    let drivers = match carrier {
        Carrier::Rest => {
            let exchange = rest::exchange(credentials, insecure, TIMEOUT)?;
            Drivers::from(RestDriver::new(Connection::exchange(exchange)))
        }
        Carrier::Tmsh => {
            let connection = Connection::tmsh(ssh::connection(credentials));
            Drivers::from(TmshDriver::new(connection))
        }
    };
    let describe = |error: &Error| rest::describe(error.problem());
    Adaptor::open(
        [(credentials.host.as_str(), drivers)],
        Providers::in_memory(),
    )
    .and_then(|adaptor| adaptor.device(&credentials.host))
    .map_err(|error| describe(&error))
}

/// The kinds of the catalogue in a projected kind: the kind itself, or each
/// kind that is one word longer.
fn members(kind: &str) -> Vec<String> {
    let schema = bigip_adaptor::schema();
    let kinds = || schema.kinds().map(|known| known.kind.as_str());
    if kinds().any(|known| known == kind) {
        return vec![kind.to_owned()];
    }
    kinds()
        .filter(|known| {
            known
                .strip_prefix(kind)
                .and_then(|rest| rest.strip_prefix(' '))
                .is_some_and(|last| !last.contains(' '))
        })
        .map(str::to_owned)
        .collect()
}

/// Whether this version, or a module that is not provisioned, does not have
/// the kind.
fn absent(problem: &Problem) -> bool {
    let text = problem.native.text.as_deref().unwrap_or_default();
    problem.class == Class::NotFound || text.contains("Syntax Error")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_has_an_optional_user_and_port() {
        let parse = |input| Address::parse(input).map(|a| (a.carrier, a.user, a.host, a.port));
        assert_eq!(
            parse("rest://bigip.example"),
            Ok((Carrier::Rest, None, "bigip.example", None))
        );
        assert_eq!(
            parse("tmsh://admin@192.0.2.1:2222/"),
            Ok((Carrier::Tmsh, Some("admin"), "192.0.2.1", Some(2222)))
        );
        assert_eq!(
            parse("rest://[2001:db8::1]:8443"),
            Ok((Carrier::Rest, None, "2001:db8::1", Some(8443)))
        );
        for bad in [
            "rest://",
            "rest://h:x",
            "rest://[::1",
            "rest://h/path",
            "ftp://h",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_password_in_an_address_is_refused_and_not_repeated() {
        let error = Address::parse("rest://admin:hunter2@h").unwrap_err();
        assert!(!error.contains("hunter2"), "{error}");
    }

    #[test]
    fn one_projected_kind_is_not_in_the_catalogue() {
        let unknown = f5q_query::projection::kinds().filter(|kind| members(kind).is_empty());
        assert_eq!(unknown.collect::<Vec<_>>(), ["cm ha-group"]);
        assert!(members("ltm monitor").contains(&"ltm monitor http".to_owned()));
        assert_eq!(members("ltm pool"), ["ltm pool"]);
    }
}
