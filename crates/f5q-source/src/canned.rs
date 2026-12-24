// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! Views of a device that gives the same reply to each request.

use bigip_control::blocking::{Adaptor, Drivers, Providers};
use bigip_control::driver::{archive::ArchiveDriver, rest::RestDriver, tmsh::TmshDriver};
use bigip_control::transport::{
    Connection, HttpExchange, HttpReply, HttpRequest, TmshCarrier, TmshReply, TmshRequest,
};
use bigip_control::{Call, Problem, Read, View};
use serde_json::json;

#[derive(Clone, Debug)]
struct Always(String);

impl HttpExchange for Always {
    fn exchange(&self, _: &Call, _: &HttpRequest) -> Result<HttpReply, Problem> {
        Ok(HttpReply {
            status: 200,
            headers: vec![],
            body: self.0.clone().into_bytes(),
        })
    }
}

impl TmshCarrier for Always {
    fn run(&self, _: &Call, _: &TmshRequest) -> Result<TmshReply, Problem> {
        Ok(TmshReply {
            stdout: self.0.clone(),
            stderr: String::new(),
            exit: Some(0),
        })
    }
}

fn load(drivers: Drivers, kind: &str) -> View {
    let adaptor = Adaptor::open([("d", drivers)], Providers::in_memory()).unwrap();
    let device = adaptor.device("d").unwrap();
    device.load(&Call::new(), Read::kind(kind)).unwrap()
}

/// The view of one item of a REST collection.
pub fn rest(kind: &str, item: &serde_json::Value) -> View {
    let words = kind.replace(' ', ":");
    let last = kind.rsplit(' ').next().unwrap();
    let page = json!({ "kind": format!("tm:{words}:{last}collectionstate"), "items": [item] });
    let driver = RestDriver::new(Connection::exchange(Always(page.to_string())));
    load(driver.into(), kind)
}

/// The view of a REST object without a name, such as `sys dns`.
pub fn rest_setting(kind: &str, mut fields: serde_json::Value) -> View {
    let words = kind.replace(' ', ":");
    let last = kind.rsplit(' ').next().unwrap();
    fields["kind"] = json!(format!("tm:{words}:{last}state"));
    let driver = RestDriver::new(Connection::exchange(Always(fields.to_string())));
    load(driver.into(), kind)
}

/// The view of what `tmsh list` writes.
pub fn tmsh(kind: &str, text: &str) -> View {
    let driver = TmshDriver::new(Connection::tmsh(Always(text.to_owned())));
    load(driver.into(), kind)
}

/// The view of a saved configuration.
pub fn archive(text: &str, kind: &str) -> View {
    let driver = ArchiveDriver::new(Connection::bytes("saved.conf", text.as_bytes().to_vec()));
    load(driver.into(), kind)
}
