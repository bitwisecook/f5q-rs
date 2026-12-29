// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

use std::io::{self, Write};

use bigip_adaptor::{
    codec::tmsh::managed_read,
    projection::{self, Fields},
};
use bigip_conf::value::ObjectPath;
use bigip_control::{
    Call, Kind, ObjectId, driver::rest::RestDriver, estate::lifecycle::Observation,
    transport::shell_over_rest::ShellOverRest,
};
use serde_json::{Map, Value, json};

use crate::cli::{ProfileConnection, TmshCarrier, TmshKind};

use super::remote::{
    auth::{ResolveOptions, resolve_credentials},
    rest, ssh,
};

pub(crate) fn run(
    kind: TmshKind,
    path: &str,
    via: TmshCarrier,
    fields: &[String],
    ssh_port: Option<u16>,
    connection: &ProfileConnection,
) -> anyhow::Result<u8> {
    let object = ObjectPath::parse_qualified(path).map_err(|error| anyhow::anyhow!("{error}"))?;
    let kind = match kind {
        TmshKind::Rule => "ltm rule",
        TmshKind::Virtual => "ltm virtual",
        TmshKind::Pool => "ltm pool",
    };
    let requested = Value::Object(
        fields
            .iter()
            .map(|field| (field.clone(), Value::Null))
            .collect::<Map<_, _>>(),
    );
    // The adaptor gives `unknown` for these, and does not ask the device.
    let unread: Vec<_> = fields
        .iter()
        .filter(|field| {
            let one = json!({ field.as_str(): null });
            let asked = Fields::new(&Kind::new(kind), &one).ok().flatten();
            asked.is_none_or(|asked| !projection::reads(&Kind::new(kind), asked.native()))
        })
        .map(String::as_str)
        .collect();
    if !unread.is_empty() {
        anyhow::bail!(
            "tmsh-read cannot read {} of {kind}. Use a query of tmsh://HOST.",
            unread.join(", ")
        );
    }
    let credentials = resolve_credentials(&ResolveOptions {
        host: connection.host.as_deref(),
        name: None,
        user: connection.user.as_deref(),
        password: None,
        port: connection.port,
        ssh_port,
        interactive: !connection.no_prompt,
    })
    .map_err(anyhow::Error::msg)?;
    let id = ObjectId::new(credentials.host.clone(), kind, &object.to_string());
    let call = Call::new();
    let projected = match via {
        TmshCarrier::Ssh => {
            let carrier = ssh::reads(&credentials).map_err(anyhow::Error::msg)?;
            managed_read(&call, &carrier, &id, &requested)
        }
        TmshCarrier::Rest => {
            let exchange = rest::exchange(&credentials, connection.insecure, 30.0)
                .map_err(anyhow::Error::msg)?;
            let shell = ShellOverRest::new(RestDriver::new(exchange));
            managed_read(&call, &shell, &id, &requested)
        }
    };
    let observation = projected
        .map(Observation::from)
        .map_err(|problem| anyhow::anyhow!("{problem}"))?;
    let mut stdout = io::stdout().lock();
    serde_json::to_writer_pretty(&mut stdout, &observation)?;
    writeln!(stdout)?;
    Ok(0)
}
