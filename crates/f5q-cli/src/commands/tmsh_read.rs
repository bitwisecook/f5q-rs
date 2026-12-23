// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

use std::io::{self, Write};

use bigip_adaptor::codec::tmsh::managed_read;
use bigip_conf::value::ObjectPath;
use bigip_control::{
    Call, ObjectId, driver::rest::RestDriver, estate::lifecycle::Observation,
    transport::shell_over_rest::ShellOverRest,
};
use serde_json::{Map, Value};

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
    let credentials = resolve_credentials(&ResolveOptions {
        host: connection.host.as_deref(),
        user: connection.user.as_deref(),
        password: None,
        port: connection.port,
        ssh_port,
        interactive: !connection.no_prompt,
    })
    .map_err(anyhow::Error::msg)?;
    let kind = match kind {
        TmshKind::Rule => "ltm rule",
        TmshKind::Virtual => "ltm virtual",
        TmshKind::Pool => "ltm pool",
    };
    let id = ObjectId::new(credentials.host.clone(), kind, &object.to_string());
    let projection = Value::Object(
        fields
            .iter()
            .map(|field| (field.clone(), Value::Null))
            .collect::<Map<_, _>>(),
    );
    let call = Call::new();
    let projected = match via {
        TmshCarrier::Ssh => managed_read(&call, &ssh::connection(&credentials), &id, &projection),
        TmshCarrier::Rest => {
            let exchange = rest::exchange(&credentials, connection.insecure, 30.0)
                .map_err(anyhow::Error::msg)?;
            let shell = ShellOverRest::new(RestDriver::new(exchange));
            managed_read(&call, &shell, &id, &projection)
        }
    };
    let observation = projected
        .map(Observation::from)
        .map_err(|problem| anyhow::anyhow!(rest::describe(&problem)))?;
    let mut stdout = io::stdout().lock();
    serde_json::to_writer_pretty(&mut stdout, &observation)?;
    writeln!(stdout)?;
    Ok(0)
}
