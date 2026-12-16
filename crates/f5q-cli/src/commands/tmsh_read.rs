// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

use std::io::{self, Write};

use bigip_conf::value::ObjectPath;
use bigip_control::{
    lifecycle::{Kind, ObjectId},
    managed::{ReadDriver, TmshDriver},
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
    let id = ObjectId {
        authority: credentials.host.clone(),
        partition: object.partition().short_name().into(),
        kind: match kind {
            TmshKind::Rule => Kind::Rule,
            TmshKind::Virtual => Kind::Virtual,
            TmshKind::Pool => Kind::Pool,
        },
        name: object.to_string(),
    };
    let projection = Value::Object(
        fields
            .iter()
            .map(|field| (field.clone(), Value::Null))
            .collect::<Map<_, _>>(),
    );
    let observation = match via {
        TmshCarrier::Ssh => TmshDriver::new(
            credentials.host.clone(),
            ssh::connection(&credentials),
        )
        .observe(&credentials.host, &id, &projection)?,
        TmshCarrier::Rest => TmshDriver::new(
            credentials.host.clone(),
            rest::appliance(&credentials, connection.insecure, 30.0)?,
        )
        .observe(&credentials.host, &id, &projection)?,
    };
    let mut stdout = io::stdout().lock();
    serde_json::to_writer_pretty(&mut stdout, &observation)?;
    writeln!(stdout)?;
    Ok(0)
}
