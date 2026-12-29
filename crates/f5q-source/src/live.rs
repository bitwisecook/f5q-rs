// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! A device as the input of a query: `bigip://HOST`, `rest://HOST` or
//! `tmsh://HOST`.
//!
//! With `bigip://` the adaptor has iControl REST and tmsh, and uses tmsh for
//! what REST does not give. The adaptor reads each kind that the query looks at into a view, and the
//! engine reads the fields of those views. The source is read-only.

use std::cell::LazyCell;
use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;

use bigip_adaptor::access::{Access, AccountRef, Partition};
use bigip_conf::hide::hide_secrets;
use bigip_control::blocking::{Adaptor, Device, Driver, ListDriver, ListRule, Providers};
use bigip_control::driver::{rest::RestDriver, tmsh::TmshDriver};
use bigip_control::transport::Connection;
use bigip_control::{Call, Class, Delivery, Problem, Read, View};
use bigip_object::Object;
use f5q_query::projection::{self, unstructured};
use f5q_query::supplied::is_supplied;

use crate::auth::{Credentials, ResolveOptions, resolve_credentials};
use crate::stanza::{Stanzas, stanzas_of};
use crate::{Options, rest, ssh};
use bigip_conf::view_text::full_text;

/// The limit of one REST exchange, in seconds.
const TIMEOUT: f64 = 30.0;

/// The kinds that a report or another command reads and that have no
/// projection.
const UNPROJECTED: [&str; 15] = [
    "apm aaa",
    "apm policy access-policy",
    "apm policy policy-item",
    "apm policy agent",
    "apm profile access",
    "apm profile connectivity",
    "apm resource",
    "auth partition",
    "auth password-policy",
    "auth user",
    "cm device",
    "sys file ssl-key",
    "sys global-settings",
    "sys provision",
    "sys snmp",
];

/// Whether [`Live::load_configuration`] reads objects of this kind: one that it
/// names, or one of a family. See [`members`].
#[must_use]
pub fn is_read(kind: &str) -> bool {
    let family = kind.rsplit_once(' ').map(|(family, _)| family);
    projection::kinds()
        .chain(UNPROJECTED)
        .any(|known| known == kind || Some(known) == family)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Carrier {
    Rest,
    Tmsh,
}

/// The parts of `rest://[USER@]HOST[:PORT]`. A host with colons is an IPv6
/// address and has brackets.
#[derive(Debug, PartialEq, Eq)]
pub struct Address<'a> {
    /// The carriers, in the order that the adaptor asks them.
    pub carriers: Vec<Carrier>,
    pub user: Option<&'a str>,
    pub host: &'a str,
    pub port: Option<u16>,
    pub ssh_port: Option<u16>,
}

/// Whether an input names a device and not a file.
#[must_use]
pub fn is_live(input: &str) -> bool {
    ["bigip://", "rest://", "tmsh://"]
        .iter()
        .any(|scheme| input.starts_with(scheme))
}

impl<'a> Address<'a> {
    /// The carriers that words such as `rest tmsh` name.
    pub(crate) fn carriers(words: &str) -> Result<Vec<Carrier>, String> {
        let carriers: Vec<_> = words
            .split_whitespace()
            .map(|word| match word {
                "rest" => Ok(Carrier::Rest),
                "tmsh" => Ok(Carrier::Tmsh),
                _ => Err(format!("{word}: expected rest or tmsh")),
            })
            .collect::<Result<_, _>>()?;
        match carriers.as_slice() {
            [] => Err("expected rest or tmsh".to_owned()),
            [first, second] if first == second => Err(format!("{words}: a carrier is there twice")),
            [_] | [_, _] => Ok(carriers),
            _ => Err(format!("{words}: a carrier is there twice")),
        }
    }

    fn parse(input: &'a str) -> Result<Self, String> {
        let invalid = || format!("{input}: expected bigip://[USER@]HOST, rest://… or tmsh://…");
        let (scheme, rest) = input.split_once("://").ok_or_else(invalid)?;
        let carriers = match scheme {
            "bigip" => vec![Carrier::Rest, Carrier::Tmsh],
            "rest" => vec![Carrier::Rest],
            "tmsh" => vec![Carrier::Tmsh],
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
        // With both carriers, a port is the one of REST.
        let over_ssh = carriers[0] == Carrier::Tmsh;
        Ok(Self {
            carriers,
            user,
            host,
            port: port.filter(|_| !over_ssh),
            ssh_port: port.filter(|_| over_ssh),
        })
    }
}

pub(crate) type Administrator = LazyCell<bool, Box<dyn FnOnce() -> bool + Send>>;

/// One device, and the views of each kind that was read from it.
#[derive(Debug)]
pub struct Live {
    device: Device,
    name: String,
    read: BTreeMap<String, Vec<View>>,
    /// The kinds that the device, or the catalogue, does not have.
    absent: Vec<String>,
    /// The kinds that the device has, or can have, and that were not read.
    unread: Vec<String>,
    /// Whether one of these is unread because of `administrator`.
    hidden: bool,
    /// Whether the account can see every kind. Read on first use.
    administrator: Administrator,
    /// Why the device gives nothing of a kind.
    refused: BTreeMap<String, String>,
}

impl Live {
    /// # Errors
    /// The address is not valid, or the credentials are not complete.
    pub fn open(input: &str, options: &Options) -> Result<Self, String> {
        let address = Address::parse(input)?;
        Self::connect(address.host, &address, options)
    }

    /// `name` is the authority of the adaptor, and names the device in each
    /// message.
    pub(crate) fn connect(
        name: &str,
        address: &Address<'_>,
        options: &Options,
    ) -> Result<Self, String> {
        let (driver, administrator) = prepare_device(name, address, options)?;
        let adaptor = Adaptor::open([(name, driver)], Providers::in_memory())
            .map_err(|error| error.problem().to_string())?;
        Self::from_adaptor(name, &adaptor, administrator)
    }

    pub(crate) fn from_adaptor(
        name: &str,
        adaptor: &Adaptor,
        administrator: Administrator,
    ) -> Result<Self, String> {
        let device = adaptor
            .device(name)
            .map_err(|error| error.problem().to_string())?;
        Ok(Self {
            device,
            administrator,
            hidden: false,
            name: name.to_owned(),
            read: BTreeMap::new(),
            absent: Vec::new(),
            unread: Vec::new(),
            refused: BTreeMap::new(),
        })
    }

    /// Whether the device has a kind that the query looks at and that was not
    /// read.
    pub fn incomplete(&self) -> bool {
        !self.unread.is_empty()
    }

    /// The views of every kind that was read.
    pub fn views(&self) -> Vec<View> {
        self.read.values().flatten().cloned().collect()
    }

    /// The kinds that the device has, or can have, and that were not read.
    #[must_use]
    pub fn unread(&self) -> &[String] {
        &self.unread
    }

    /// Reads each kind, and goes on after one that the device refuses. See
    /// [`Self::unread`].
    ///
    /// # Errors
    /// The device cannot be read.
    pub fn load_each<'k>(
        &mut self,
        kinds: impl IntoIterator<Item = &'k str>,
    ) -> Result<(), String> {
        for kind in kinds {
            self.load(kind, false)?;
        }
        Ok(())
    }

    /// Reads every kind that F5Q knows. A module that the device does not have
    /// is no surprise here, so it gives no warning.
    ///
    /// # Errors
    /// The device cannot be read.
    pub fn load_configuration(&mut self) -> Result<(), String> {
        let kinds: Vec<_> = projection::kinds().chain(UNPROJECTED).collect();
        self.load_each(kinds)?;
        self.absent.clear();
        Ok(())
    }

    /// [`Self::text`] without the objects that BIG-IP supplies. A saved
    /// configuration leaves them out too, so the two can be compared.
    #[must_use]
    pub fn saved_text(&self) -> String {
        self.saved().text
    }

    /// [`Self::saved_text`], and the fields that it leaves out.
    #[must_use]
    pub fn saved(&self) -> Stanzas {
        self.written(|object| !is_supplied(object))
    }

    /// Every object and every value that the device gave, for a comparison.
    #[must_use]
    pub fn full(&self) -> Stanzas {
        self.written_by(|view, wanted| full_text(view, wanted), |_| true)
    }

    /// What was read, as configuration text with the version of the device.
    /// Queries read [`Self::views`]. This is for what needs a text, such as a
    /// page that shows it.
    #[must_use]
    pub fn text(&self) -> String {
        self.written(|_| true).text
    }

    fn written(&self, wanted: impl Fn(Object<'_>) -> bool) -> Stanzas {
        self.written_by(|view, wanted| stanzas_of(view, wanted), wanted)
    }

    fn written_by(
        &self,
        write: impl Fn(&View, &dyn Fn(Object<'_>) -> bool) -> Stanzas,
        wanted: impl Fn(Object<'_>) -> bool,
    ) -> Stanzas {
        let mut all = Stanzas::default();
        if let Some(version) = self.version() {
            let _ = writeln!(all.text, "#TMSH-VERSION: {version}\n");
        }
        // The device lists each port list a second time, with another kind.
        let port_lists: HashSet<String> = self
            .read
            .get("net port-list")
            .into_iter()
            .flatten()
            .flat_map(View::objects)
            .filter_map(|object| object.name().map(str::to_owned))
            .collect();
        let is_second = |object: Object<'_>| {
            object.kind().as_str() == "security firewall port-list"
                && object.name().is_some_and(|name| port_lists.contains(name))
        };
        for view in self.read.values().flatten() {
            let one = write(view, &|object| wanted(object) && !is_second(object));
            // The adaptor does not know the name of each secret.
            all.text += &hide_secrets(&one.text).0;
            all.left_out.extend(one.left_out);
        }
        all
    }

    /// The version that the device gives for itself, if `cm device` was read.
    fn version(&self) -> Option<String> {
        let devices = self.read.get("cm device")?.iter().flat_map(View::objects);
        let mut devices = devices.filter(|device| {
            let own = device.field("self-device").value().map(ToString::to_string);
            own.is_some_and(|own| own == "true")
        });
        let version = devices.next()?.field("version").value()?.to_string();
        Some(version).filter(|version| !version.is_empty())
    }

    /// Reads every object of a kind, or of each kind in a family such as
    /// `ltm monitor`, unless it was read. Returns whether it is new.
    ///
    /// A kind that the device refuses is an error if the query names it. It is
    /// a warning if a walk of the links can end there, or if the device gives
    /// another kind of the family.
    pub fn load(&mut self, kind: &str, named: bool) -> Result<bool, String> {
        let new = !self.read.contains_key(kind);
        if new {
            self.read_kind(kind)?;
        }
        match self.refused.get(kind) {
            Some(problem) if named => Err(problem.clone()),
            _ => Ok(new),
        }
    }

    fn read_kind(&mut self, kind: &str) -> Result<(), String> {
        let mut views = Vec::new();
        let mut refused = None;
        let members = members(kind);
        if members.is_empty() {
            self.absent.push(kind.to_owned());
        }
        let is_family = members.len() > 1;
        for one in members {
            match self.device.load(&Call::new(), Read::kind(&one)) {
                Ok(view) => {
                    for field in unstructured(&view) {
                        eprintln!("warning: {}: {field} is not in the answer", self.name);
                    }
                    views.push(view);
                }
                Err(error) => {
                    let problem = error.problem();
                    // Records of the running system, such as the entries of a
                    // cache, are not configuration.
                    if is_family && problem.code == "bigip.load.runtime" {
                        continue;
                    }
                    let text = || format!("{}: {one}: {problem}", self.name);
                    if stops(problem) {
                        return Err(text());
                    }
                    let unknown = unknown_word(problem);
                    if not_offered(problem) || (unknown && *self.administrator) {
                        self.absent.push(one);
                    } else {
                        self.hidden |= unknown;
                        refused.get_or_insert_with(text);
                        self.unread.push(one);
                    }
                }
            }
        }
        if let Some(problem) = refused.filter(|_| views.is_empty()) {
            self.refused.insert(kind.to_owned(), problem);
        }
        self.read.insert(kind.to_owned(), views);
        Ok(())
    }
}

impl Drop for Live {
    /// An answer without these kinds can be incomplete, so the user learns it.
    fn drop(&mut self) {
        let name = &self.name;
        if !self.absent.is_empty() {
            let kinds = self.absent.join(", ");
            eprintln!("warning: {name}: the device does not have {kinds}");
        }
        if self.incomplete() {
            let kinds = self.unread.join(", ");
            eprintln!(
                "warning: {name}: the answer can be incomplete, with objects or links missing: \
                 cannot read {kinds}"
            );
        }
        if self.hidden {
            eprintln!(
                "warning: {name}: the account is not known to be an administrator, so the device \
                 can have some of these kinds and hide them"
            );
        }
    }
}

/// Select the transport drivers for one authority. The caller opens the adaptor.
pub(crate) fn prepare_device(
    name: &str,
    address: &Address<'_>,
    options: &Options,
) -> Result<(ListDriver, Administrator), String> {
    let credentials = resolve_credentials(&ResolveOptions {
        host: Some(address.host),
        name: Some(name),
        user: address.user,
        password: None,
        port: address.port,
        ssh_port: address.ssh_port,
        interactive: !options.no_prompt,
    })?;
    prepare_drivers(name, &address.carriers, &credentials, options.insecure)
}

fn prepare_drivers(
    name: &str,
    carriers: &[Carrier],
    credentials: &Credentials,
    insecure: bool,
) -> Result<(ListDriver, Administrator), String> {
    let account = AccountRef {
        name: credentials.user.as_str().into(),
        authority: name.into(),
    };
    let mut drivers: Vec<Driver> = Vec::new();
    let mut readers: Vec<Box<dyn Fn() -> Result<Access, Problem> + Send>> = Vec::new();
    for carrier in carriers {
        let account = account.clone();
        match carrier {
            Carrier::Rest => {
                let connection =
                    Connection::exchange(rest::exchange(credentials, insecure, TIMEOUT)?);
                let driver = RestDriver::new(connection.clone());
                drivers.push(RestDriver::new(connection).into());
                readers.push(Box::new(move || {
                    Access::read_rest(&Call::new(), &driver, account.clone())
                }));
            }
            Carrier::Tmsh => {
                let connection = Connection::tmsh(ssh::reads(credentials)?);
                let driver = TmshDriver::new(connection.clone());
                drivers.push(TmshDriver::new(connection).into());
                readers.push(Box::new(move || {
                    Access::read_tmsh(&Call::new(), &driver, account.clone())
                }));
            }
        }
    }
    let read = move || {
        let access = readers.iter().find_map(|read| read().ok());
        access.is_some_and(|access| is_administrator(&access))
    };
    Ok((
        ListDriver::new(drivers, ListRule::Ordered),
        LazyCell::new(Box::new(read)),
    ))
}

/// An account that the device does not know, such as one of a TACACS+ server,
/// has no role to read.
fn is_administrator(access: &Access) -> bool {
    let role = access.roles.get(&Partition::All);
    role.is_some_and(|role| &**role == "admin")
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

/// Whether the next read would fail in the same way. A device can answer one
/// kind with a server error and still give the others.
fn stops(problem: &Problem) -> bool {
    match problem.class {
        Class::Unavailable => problem.delivery != Delivery::Answered,
        Class::Unauthenticated
        | Class::Exhausted
        | Class::Deadline
        | Class::Cancelled
        | Class::Internal => true,
        _ => false,
    }
}

/// Whether REST says that this version or its modules do not have the kind. Each
/// role gets the same text. A REST service that still starts also answers 404, and
/// its class is `Unavailable`.
fn not_offered(problem: &Problem) -> bool {
    problem.code == "bigip.rest.no-kind"
        || (problem.class == Class::NotFound && problem.native.status == Some(404))
}

/// Whether the device does not know the word of the kind. This version or its
/// modules do not have the kind, or the role of the account cannot see it: the
/// text is the same. REST gives it with status 400. If tmsh does not find an
/// object, or does not know an option of the command, it can have the kind.
fn unknown_word(problem: &Problem) -> bool {
    let text = problem.native.text.as_deref().unwrap_or_default();
    let option = ["recursive", "all-properties"]
        .iter()
        .any(|option| text.contains(option));
    (text.contains("Syntax Error") || text.contains("unexpected argument")) && !option
}

#[cfg(test)]
mod tests {
    use f5q_query::objects::Supplied;
    use f5q_query::runner::{QueryOptions, run_query};
    use serde_json::json;

    use super::*;
    use crate::canned;

    /// The JSON answer of a query to one view, or to text.
    fn answer(source: Result<View, &str>, query: &str) -> serde_json::Value {
        let mut options = QueryOptions::default();
        let text = match source {
            Ok(view) => {
                let views = Supplied::Device(vec![view]);
                options.supplied.insert("d".to_owned(), views);
                ""
            }
            Err(text) => text,
        };
        let sources = [("d".to_owned(), text.to_owned())];
        let result = run_query(query, &sources, &options).unwrap();
        let output = f5q_query::output::render(&result.values_per_file[0].1, "json").unwrap();
        serde_json::from_str(&output).unwrap()
    }

    #[test]
    fn a_virtual_server_is_the_same_from_each_source() {
        let rest = canned::rest(
            "ltm virtual",
            &json!({
                "name": "web", "partition": "Shop", "fullPath": "/Shop/web",
                "destination": "/Shop/192.0.2.1:0", "source": "10.0.0.0/8", "enabled": true,
                "description": "a \"b\" c",
                "persist": [{ "name": "cookie", "partition": "Common", "tmDefault": "yes",
                    "nameReference": { "link": "https://localhost/x" } }],
                "sourceAddressTranslation": { "type": "snat", "pool": "/Common/out",
                    "poolReference": { "link": "https://localhost/y" } },
            }),
        );
        let settings = "description \"a \\\"b\\\" c\"\n destination Shop/192.0.2.1:0\n \
             source 10.0.0.0/8\n persist {\n Common/cookie {\n default yes\n }\n }\n \
             source-address-translation {\n pool Common/out\n type snat\n }\n";
        let tmsh = format!("ltm virtual Shop/web {{\n enabled\n {settings}}}\n");
        let text = tmsh
            .replace(" enabled\n", "")
            .replace("Shop/", "/Shop/")
            .replace("Common/", "/Common/");
        let query = ".ltm.virtual[] | [.name, .description, .destination, .source, .state, \
             .persist, .\"source-address-translation\"]";
        let expected = answer(Err(&text), query);
        assert_eq!(expected[0][5], json!(["/Common/cookie { default yes }"]));
        assert_eq!(answer(Ok(rest), query), expected);
        let tmsh = canned::tmsh("ltm virtual", &tmsh);
        assert_eq!(answer(Ok(tmsh), query), expected);
    }

    #[test]
    fn the_state_of_a_field_tells_why_it_has_no_value() {
        let states = |source, label: &str, fields: &[&str]| {
            let states = fields
                .iter()
                .map(|name| format!("field_state(., \"{name}\")"));
            let states = states.collect::<Vec<_>>().join(", ");
            answer(source, &format!(".ltm.{label}[] | [{states}]"))
        };
        let pool = "ltm pool /Common/p {\n    monitor /Common/http\n}\n";
        let fields = [
            "monitor",
            "load-balancing-mode",
            "description",
            "min-active-members",
        ];
        assert_eq!(
            states(Err(pool), "pool", &fields),
            json!([["stated", "default", "unset", "default"]])
        );
        let item = json!({
            "name": "p", "fullPath": "/Common/p", "monitor": "/Common/http",
            "loadBalancingMode": "round-robin", "minActiveMembers": 0,
        });
        let rest = || Ok(canned::rest("ltm pool", &item));
        assert_eq!(
            states(rest(), "pool", &fields),
            json!([["stated", "default", "unset", "default"]])
        );
        // The default of a mask depends on the address, and the catalogue does
        // not have the other field.
        let web = "ltm virtual /Common/v { }\n";
        assert_eq!(
            states(Err(web), "virtual", &["mask", "clone-pools"]),
            json!([["unset", "absent"]])
        );
        let item = json!({
            "name": "v", "fullPath": "/Common/v", "mask": "255.255.255.255",
        });
        let web = canned::rest("ltm virtual", &item);
        assert_eq!(states(Ok(web), "virtual", &["mask"]), json!([["stated"]]));
        let query = ".ltm.pool[].\"load-balancing-mode\"";
        assert_eq!(answer(rest(), query), answer(Err(pool), query));

        let node = |fqdn| {
            let item = json!({ "name": "n", "fullPath": "/Common/n", "fqdn": fqdn });
            canned::rest("ltm node", &item)
        };
        let query = r#".ltm.node[] | [.fqdn, field_state(., "fqdn")]"#;
        let named = node(json!({ "addressFamily": "ipv4", "tmName": "www.example.net" }));
        assert!(unstructured(&named).is_empty());
        assert_eq!(
            answer(Ok(named), query),
            json!([["www.example.net", "stated"]])
        );
        let unnamed = node(json!({ "addressFamily": "ipv4" }));
        assert_eq!(answer(Ok(unnamed), query), json!([["", "default"]]));
    }

    #[test]
    fn an_object_with_no_monitor_has_an_empty_one() {
        let query = r#".ltm.node[] | [.monitor, field_state(., "monitor")]"#;
        let expected = json!([["", "unset"]]);
        for name in ["none", "/Common/none"] {
            let text = format!("ltm node /Common/n {{\n address 192.0.2.1\n monitor {name}\n}}\n");
            assert_eq!(answer(Err(&text), query), expected, "{name}");
            let item = json!({ "name": "n", "fullPath": "/Common/n", "monitor": name });
            let rest = canned::rest("ltm node", &item);
            assert_eq!(answer(Ok(rest), query), expected, "{name}");
        }
        let tmsh = "ltm node Common/n {\n address 192.0.2.1\n monitor Common/none\n}\n";
        let tmsh = canned::tmsh("ltm node", tmsh);
        assert_eq!(answer(Ok(tmsh), query), expected);
        let pool = "ltm pool /Common/p {\n members {\n /Common/n:80 {\n address 192.0.2.1\n \
             monitor /Common/none\n }\n }\n monitor /Common/none\n}\n";
        let query = ".ltm.pool[] | [.monitor, .members[].monitor]";
        assert_eq!(answer(Err(pool), query), json!([["", ""]]));
    }

    #[test]
    fn the_rules_of_a_policy_are_the_same_from_each_source() {
        let rest = canned::rest(
            "ltm policy",
            &json!({
                "name": "paths", "partition": "Shop", "fullPath": "/Shop/paths",
                "rulesReference": { "link": "https://localhost/r", "isSubcollection": true, "items": [{
                    "kind": "tm:ltm:policy:rules:rulesstate", "name": "new", "fullPath": "new",
                    "generation": 7, "ordinal": 1,
                    "conditionsReference": { "link": "https://localhost/c", "isSubcollection": true, "items": [{
                        "kind": "tm:ltm:policy:rules:conditions:conditionsstate",
                        "name": "0", "fullPath": "0", "generation": 7, "httpUri": true, "path": true,
                        "startsWith": true, "index": 0, "values": ["/new", "/a b"],
                    }] },
                    "actionsReference": { "link": "https://localhost/a", "isSubcollection": true, "items": [{
                        "kind": "tm:ltm:policy:rules:actions:actionsstate",
                        "name": "0", "fullPath": "0", "generation": 7, "forward": true, "select": true,
                        "pool": "/Shop/green", "poolReference": { "link": "https://localhost/p" }, "port": 0,
                    }] },
                }] },
            }),
        );
        let text = "ltm policy /Shop/paths {\n rules {\n new {\n actions {\n 0 {\n forward\n select\n \
             pool /Shop/green\n }\n }\n conditions {\n 0 {\n http-uri\n path\n starts-with\n \
             values { /new \"/a b\" }\n }\n }\n ordinal 1\n }\n }\n}\n";
        let query = ".ltm.policy[] | .rules";
        assert!(unstructured(&rest).is_empty());
        let expected = answer(Err(text), query);
        let pulled = crate::stanza::stanzas(&rest);
        assert!(pulled.left_out.is_empty(), "{:?}", pulled.left_out);
        assert_eq!(answer(Err(&pulled.text), query), expected);
        assert_eq!(answer(Ok(rest), query), expected);
    }

    #[test]
    fn a_setting_that_is_not_used_is_empty_over_tmsh() {
        let text = "ltm policy Shop/paths {\n rules {\n new {\n actions none\n conditions {\n 0 {\n \
             http-uri\n path\n starts-with\n values { /new }\n tm-name none\n }\n }\n ordinal 1\n }\n }\n}\n";
        let query =
            ".ltm.policy[].rules[] | [.actions, (.conditions[] | [.name, .\"case-insensitive\"])]";
        let expected = json!([[[], ["", true]]]);
        assert_eq!(
            answer(Ok(canned::tmsh("ltm policy", text)), query),
            expected
        );
        let sensitive = text.replace(" tm-name none", " case-sensitive");
        let query = ".ltm.policy[].rules[].conditions[].\"case-insensitive\"";
        for (text, expected) in [(text, true), (&sensitive, false)] {
            let text = text.replace("Shop/", "/Shop/");
            assert_eq!(answer(Err(&text), query), json!([expected]));
        }
        let node = |fqdn: &str| {
            let text = format!("ltm node Common/n {{\n address 192.0.2.1\n fqdn {fqdn}\n}}\n");
            canned::tmsh("ltm node", &text)
        };
        for fqdn in ["none", "{\n address-family ipv4\n name none\n }"] {
            assert_eq!(
                answer(Ok(node(fqdn)), ".ltm.node[].fqdn"),
                json!([""]),
                "{fqdn}"
            );
        }
    }

    /// A list that the catalogue does not describe has the same value as in a file,
    /// and is in the text for `validate` and the report.
    #[test]
    fn a_rest_list_without_a_description_keeps_each_word() {
        let kind = "ltm profile client-ssl";
        let query = r#".ltm.profile[] | [."cert-extension-includes", field_state(., "cert-extension-includes")]"#;
        for words in [
            &["basic-constraints", "subject-alternative-name"][..],
            &["basic-constraints"],
        ] {
            let view = canned::rest(
                kind,
                &json!({ "name": "c", "fullPath": "/Common/c", "certExtensionIncludes": words }),
            );
            assert!(unstructured(&view).is_empty(), "{:?}", unstructured(&view));
            let line = format!("cert-extension-includes {{ {} }}", words.join(" "));
            assert!(stanzas_of(&view, |_| true).text.contains(&line));
            let text = format!("{kind} /Common/c {{\n    {line}\n}}\n");
            let expected = answer(Err(&text), query);
            assert_eq!(expected[0][1], "stated");
            assert_eq!(answer(Ok(view), query), expected);
        }
    }

    /// The catalogue has these lists as text, so the view keeps their JSON.
    #[test]
    fn a_rest_list_is_the_same_as_in_text() {
        for (kind, query, fields, text) in [
            (
                "ltm policy",
                ".ltm.policy[] | [.controls, .requires]",
                json!({ "controls": ["forwarding", "asm"], "requires": ["http"] }),
                "controls { forwarding asm }\n requires { http }",
            ),
            (
                "cm device",
                r#".cm.device[] | [."unicast-address"]"#,
                json!({ "unicastAddress": [
                    { "effectiveIp": "10.1.0.5", "effectivePort": 1026, "ip": "10.1.0.5", "port": 1026 },
                    { "effectiveIp": "2001:db8::5", "effectivePort": 1026, "ip": "2001:db8::5" },
                ] }),
                "unicast-address {\n {\n effective-ip 10.1.0.5\n ip 10.1.0.5\n }\n \
                 {\n effective-ip 2001:db8::5\n ip 2001:db8::5\n }\n }",
            ),
            (
                "cm trust-domain",
                r#".cm["trust-domain"][] | [."ca-devices", refs(.)]"#,
                json!({ "caDevices": ["/Common/a.example", "/Common/b.example"] }),
                "ca-devices { /Common/a.example /Common/b.example }",
            ),
        ] {
            let mut item = fields;
            item["name"] = json!("x");
            item["fullPath"] = json!("/Common/x");
            let view = canned::rest(kind, &item);
            assert!(unstructured(&view).is_empty(), "{kind}");
            let text = format!("{kind} /Common/x {{\n {text}\n}}\n");
            let expected = answer(Err(&text), query);
            assert_ne!(expected[0][0], json!([]), "{kind}");
            assert_eq!(answer(Ok(view), query), expected, "{kind}");
        }
        let empty = json!({ "name": "p", "fullPath": "/Common/p", "controls": [] });
        let states = r#".ltm.policy[] | [.controls, field_state(., "controls")]"#;
        let view = canned::rest("ltm policy", &empty);
        assert_eq!(answer(Ok(view), states), json!([[[], "unset"]]));
    }

    #[test]
    fn a_setting_without_a_name_reads_over_rest() {
        for (kind, query, fields, text) in [
            (
                "sys dns",
                r#".sys.dns[] | [."name-servers", .search]"#,
                json!({ "nameServers": ["192.0.2.53", "2001:db8::53"], "search": ["example.test"] }),
                "name-servers { 192.0.2.53 2001:db8::53 }\n search { example.test }",
            ),
            (
                "sys ntp",
                ".sys.ntp[] | [.servers, .timezone]",
                json!({ "servers": ["ntp.example.test"], "timezone": "UTC" }),
                "servers { ntp.example.test }\n timezone UTC",
            ),
            (
                "sys snmp",
                r#".sys.snmp[] | [."agent-addresses"]"#,
                json!({ "agentAddresses": ["tcp6:161", "udp6:161"] }),
                "agent-addresses { tcp6:161 udp6:161 }",
            ),
        ] {
            let view = canned::rest_setting(kind, fields);
            let expected = answer(Err(&format!("{kind} {{\n {text}\n}}\n")), query);
            assert_ne!(expected[0][0], json!([]), "{kind}");
            assert_eq!(answer(Ok(view), query), expected, "{kind}");
        }
    }

    #[test]
    fn an_object_of_a_device_names_its_source() {
        let item = json!({ "name": "p", "fullPath": "/Common/p", "generation": 7 });
        let query = ".ltm.pool[] | provenance(.)";
        let rest = &answer(Ok(canned::rest("ltm pool", &item)), query)[0];
        assert_eq!(
            (&rest["source"], &rest["file"]),
            (&json!("rest"), &json!(null))
        );
        assert!(rest["revision"].is_string(), "{rest}");
        let tmsh = canned::tmsh("ltm pool", "ltm pool Common/p { }\n");
        assert_eq!(answer(Ok(tmsh), query)[0]["source"], "tmsh");
    }

    #[test]
    fn a_supplied_object_is_not_one_of_the_user() {
        let supplied = |view: View| {
            let mut objects = view.objects().filter(|object| object.parent().is_none());
            is_supplied(objects.next().unwrap())
        };
        for (kind, name, parent, expected) in [
            ("ltm monitor tcp", "/Common/tcp", "none", true),
            (
                "ltm monitor https",
                "/Common/https_443",
                "/Common/https",
                true,
            ),
            ("ltm monitor tcp", "/Common/mine", "/Common/tcp", false),
            (
                "ltm monitor tcp",
                "/Common/standard_bd_monitor_us",
                "/Common/tcp",
                true,
            ),
            (
                "ltm profile tcp",
                "/Common/tcp-lan-optimized",
                "/Common/tcp",
                true,
            ),
            ("ltm profile tcp", "/Common/mine", "/Common/tcp", false),
            ("ltm profile tcp", "/Common/s3-tcp", "/Common/tcp", true),
            (
                "ltm monitor http2",
                "/Common/http2_head_f5",
                "/Common/http2",
                true,
            ),
            ("ltm profile tcp", "/Shop/tcp", "/Common/tcp", false),
            ("ltm monitor mqtt", "/Common/mqtt", "none", true),
            ("ltm monitor mqtt", "/Common/mine", "/Common/mqtt", false),
            ("ltm profile sse", "/Common/new_one", "none", true),
            ("ltm profile sse", "/Common/mine", "/Common/sse", false),
        ] {
            let item = json!({ "name": "x", "fullPath": name, "defaultsFrom": parent });
            assert_eq!(
                supplied(canned::rest(kind, &item)),
                expected,
                "rest {kind} {name}"
            );
            let text = format!(
                "{kind} {} {{\n    defaults-from {}\n}}\n",
                &name[1..],
                parent.trim_start_matches('/')
            );
            assert_eq!(
                supplied(canned::tmsh(kind, &text)),
                expected,
                "tmsh {kind} {name}"
            );
        }
        let bare = json!({ "name": "http2", "fullPath": "/Common/http2" });
        assert!(supplied(canned::rest("ltm monitor http2", &bare)));
        let pool = json!({ "name": "http", "fullPath": "/Common/http" });
        assert!(!supplied(canned::rest("ltm pool", &pool)));
    }

    #[test]
    fn an_address_has_an_optional_user_and_port() {
        let parse =
            |input| Address::parse(input).map(|a| (a.carriers, a.user, a.host, a.port, a.ssh_port));
        let (rest, tmsh) = (Carrier::Rest, Carrier::Tmsh);
        assert_eq!(
            parse("bigip://bigip.example"),
            Ok((vec![rest, tmsh], None, "bigip.example", None, None))
        );
        assert_eq!(
            parse("tmsh://admin@192.0.2.1:2222/"),
            Ok((vec![tmsh], Some("admin"), "192.0.2.1", None, Some(2222)))
        );
        assert_eq!(
            parse("rest://[2001:db8::1]:8443"),
            Ok((vec![rest], None, "2001:db8::1", Some(8443), None))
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
    fn every_projected_kind_is_in_the_catalogue() {
        let unknown = f5q_query::projection::kinds().filter(|kind| members(kind).is_empty());
        assert_eq!(unknown.collect::<Vec<_>>(), [""; 0]);
        assert!(members("ltm monitor").contains(&"ltm monitor http".to_owned()));
        assert_eq!(members("ltm pool"), ["ltm pool"]);
    }

    /// A device has a profile and a monitor with the name `/Common/http`.
    #[test]
    fn a_profile_link_does_not_end_at_a_monitor_with_its_name() {
        let kinds = ["ltm profile http", "ltm monitor http"];
        let named = json!({ "name": "http", "fullPath": "/Common/http" });
        let web = json!({
            "name": "v", "fullPath": "/Common/v",
            "profilesReference": { "isSubcollection": true, "items": [named] },
        });
        let text = "ltm virtual /Common/v {\n    profiles {\n        /Common/http { }\n    }\n}\n";
        let empty = |kind| format!("{kind} /Common/http {{ }}\n");
        let mut rest = vec![canned::rest("ltm virtual", &web)];
        let mut tmsh = vec![canned::tmsh("ltm virtual", text)];
        for kind in kinds {
            rest.push(canned::rest(kind, &named));
            tmsh.push(canned::tmsh(kind, &empty(kind)));
        }
        let saved = kinds.map(empty).concat() + text;
        for (supplied, text) in [
            (Some(Supplied::Device(rest)), String::new()),
            (Some(Supplied::Device(tmsh)), String::new()),
            (None, saved),
        ] {
            let mut options = QueryOptions::default();
            options
                .supplied
                .extend(supplied.map(|views| ("d".to_owned(), views)));
            let query = "[.ltm.virtual[] | refs(.)], [.ltm.profile[] | referenced_by(.)]";
            let result = run_query(query, &[("d".to_owned(), text)], &options).unwrap();
            let values = &result.values_per_file[0].1;
            let output = f5q_query::output::render(values, "json").unwrap();
            let output: serde_json::Value = serde_json::from_str(&output).unwrap();
            assert_eq!(output, json!([[["/Common/http"]], [["/Common/v"]]]));
        }
    }
}

#[cfg(test)]
mod connection_tests;
