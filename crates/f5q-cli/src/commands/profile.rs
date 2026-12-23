// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! Versioned profiling observations for CLI and editor consumers.

use std::{
    fs::File,
    io::{self, Read, Write},
    path::Path,
    time::{Duration, Instant},
};

use anyhow::{Context, bail};
use bigip_control::{
    Call, FieldState, ObjectRef, Problem, RetryClass, Value,
    blocking::{Adaptor, Device, Providers},
    driver::rest::{RestDriver, rest_name},
    profile::{
        CONNECTION_STATS_KIND, ConnectionSnapshot, RecordOrder, ReplayScope, TimingSample,
        attribute, decode_connections, decode_timing, disassemble, replay,
    },
    stats::rest::{RestSamples, Rule},
    transport::{Connection, HttpRequest},
};
use serde::Serialize;
use serde_json::json;

use super::remote::{
    auth::{Credentials, ResolveOptions, resolve_credentials},
    rest,
};
use crate::cli::{ProfileCommand, ProfileConnection};

pub(crate) fn run(command: &ProfileCommand) -> anyhow::Result<u8> {
    match command {
        ProfileCommand::Timing {
            rule,
            source,
            samples,
            connection,
        } => {
            timing(connection, rule, *samples, source.as_deref())?;
        }
        ProfileCommand::Connections {
            client_server_port,
            connection,
        } => {
            let connections = connections(&driver(connection)?, *client_server_port)?;
            emit("connections", &connections)?;
        }
        ProfileCommand::Disassemble { bytecode } => {
            let listing = disassemble(&read_profile_file(bytecode)?)
                .context("disassembling deployed handler bytecode")?;
            emit("disassemble", &listing)?;
        }
        ProfileCommand::Replay {
            virtual_path,
            rule,
            event,
            file,
            since,
            newest_first,
            bytecode,
            connection,
        } => {
            let (log, order) = if let Some(path) = file {
                let log = read_profile_file(path)?;
                let order = if *newest_first {
                    RecordOrder::NewestFirst
                } else {
                    RecordOrder::OldestFirst
                };
                (log, order)
            } else {
                let since: jiff::Timestamp = since
                    .as_deref()
                    .context("missing log start timestamp")?
                    .parse()?;
                let log = ltm_log_since(&driver(connection)?, &since.to_string())?;
                (log, RecordOrder::NewestFirst)
            };
            let scope = ReplayScope {
                virtual_path,
                rule,
                event,
            };
            let replay = replay(&log, &scope, order);
            let mut data = serde_json::to_value(&replay)?;
            if let Some(bytecode) = bytecode {
                data["attribution"] = serde_json::to_value(
                    attribute(&replay, &read_profile_file(bytecode)?)
                        .context("attributing the trace to deployed handler bytecode")?,
                )?;
            }
            data["scope"] = serde_json::to_value(scope)?;
            data["input_order"] = json!(match order {
                RecordOrder::OldestFirst => "oldest_first",
                RecordOrder::NewestFirst => "newest_first",
            });
            emit("replay", &data)?;
        }
    }
    Ok(0)
}

fn timing(
    connection: &ProfileConnection,
    rule: &str,
    samples: u32,
    source: Option<&Path>,
) -> anyhow::Result<()> {
    let call = Call::new();
    if samples == 1 && source.is_none() {
        let path = format!("/mgmt/tm/ltm/rule/{}/stats", rest_name(rule));
        let (body, warning) = statistics(&driver(connection)?, &path)?;
        let timing = decode_timing(&body, rule, warning)
            .with_context(|| format!("unexpected rule timing rows for {rule}"))?;
        return emit("timing", &json!({"timing": timing, "execution_deltas": []}));
    }
    let key = ObjectRef::new("ltm rule", rule);
    let rule: Rule = rule.parse()?;
    let identified = driver(connection)?.appliance_identity(&call)?;
    let timings = RestSamples::pinned(exchange(connection)?, identified);
    let device = device(connection)?;
    let source = source.map(read_profile_file).transpose()?;
    let mut previous: Option<(Instant, TimingSample)> = None;
    for index in 0..samples {
        if index != 0 {
            std::thread::sleep(Duration::from_secs(5));
        }
        let current = timings.rule_timing(&call, &rule)?;
        let observed_at = Instant::now();
        let deltas = previous.as_ref().map_or_else(Vec::new, |(time, sample)| {
            current.execution_deltas(sample, observed_at.duration_since(*time))
        });
        let source_matches =
            match &source {
                Some(local) => {
                    let view = device.load(&call, std::slice::from_ref(&key))?;
                    let deployed = view.observation(&key).context("the iRule was not read")?;
                    current.timing.generation.is_some_and(|generation| {
                        deployed.provenance.revision == Some(generation.0)
                    }) && is_source(&deployed.field("code"), local)
                        && driver(connection)?.appliance_identity(&call)? == current.device
                }
                None => false,
            };
        emit(
            "timing",
            &json!({
                "device": current.device, "timing": current.timing,
                "execution_deltas": deltas, "source_matches": source_matches,
            }),
        )?;
        previous = Some((observed_at, current));
    }
    Ok(())
}

fn read_profile_file(path: &Path) -> anyhow::Result<String> {
    const LIMIT: u64 = 16 * 1024 * 1024;
    let mut content = String::new();
    File::open(path)
        .with_context(|| format!("opening profile input {}", path.display()))?
        .take(LIMIT + 1)
        .read_to_string(&mut content)?;
    if content.len() as u64 > LIMIT {
        bail!("profile input exceeds 16 MiB");
    }
    Ok(content)
}

/// Whether the code of a deployed iRule is this text. A view holds the code
/// without the whitespace at either end.
fn is_source(code: &FieldState, local: &str) -> bool {
    match code {
        FieldState::Known {
            value: Value::Text(text),
            ..
        }
        | FieldState::Opaque(text) => text.trim() == local.trim(),
        _ => false,
    }
}

fn credentials(connection: &ProfileConnection) -> anyhow::Result<Credentials> {
    resolve_credentials(&ResolveOptions {
        host: connection.host.as_deref(),
        user: connection.user.as_deref(),
        password: None,
        port: connection.port,
        ssh_port: None,
        interactive: !connection.no_prompt,
    })
    .map_err(anyhow::Error::msg)
}

fn exchange(connection: &ProfileConnection) -> anyhow::Result<rest::Exchange> {
    rest::exchange(&credentials(connection)?, connection.insecure, 30.0).map_err(anyhow::Error::msg)
}

fn driver(connection: &ProfileConnection) -> anyhow::Result<RestDriver<rest::Exchange>> {
    exchange(connection).map(RestDriver::new)
}

fn device(connection: &ProfileConnection) -> anyhow::Result<Device> {
    let driver = RestDriver::new(Connection::exchange(exchange(connection)?));
    let adaptor = Adaptor::open([("device", driver)], Providers::in_memory())?;
    Ok(adaptor.device("device")?)
}

/// A statistics reply, and the warning in its header.
fn statistics(
    driver: &RestDriver<rest::Exchange>,
    path: &str,
) -> anyhow::Result<(serde_json::Value, Option<String>)> {
    let request = HttpRequest::new("GET", path).header("Accept", "application/json");
    let reply = driver
        .send_raw(&Call::new(), &request, RetryClass::Read)
        .map_err(|problem| anyhow::anyhow!(rest::describe(&problem)))?;
    let warning = reply
        .headers
        .into_iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("x-f5-api-status"))
        .map(|(_, warning)| warning);
    Ok((serde_json::from_slice(&reply.body)?, warning))
}

fn connections(
    driver: &RestDriver<rest::Exchange>,
    port: u16,
) -> anyhow::Result<ConnectionSnapshot> {
    let path = format!("/mgmt/tm/sys/connection?options=cs-server-port,{port},all-properties");
    let (body, warning) = statistics(driver, &path)?;
    if body["kind"] != CONNECTION_STATS_KIND {
        bail!("unexpected connection statistics reply");
    }
    decode_connections(&body, port, warning).context("unexpected connection statistics rows")
}

/// The device reports a range without a record as an error.
fn is_empty_log(problem: &Problem) -> bool {
    let text = problem.native.text.as_deref();
    text.is_some_and(|text| text.contains("No log message found"))
}

/// The LTM log from a time, newest first. A range without a record is empty.
fn ltm_log_since(driver: &RestDriver<rest::Exchange>, since: &str) -> anyhow::Result<String> {
    let path = format!("/mgmt/tm/sys/log/ltm/stats?options=range,{since}");
    let body = match driver.get(&Call::new(), &path) {
        Ok(body) => body,
        Err(problem) if is_empty_log(&problem) => return Ok(String::new()),
        Err(problem) => bail!(rest::describe(&problem)),
    };
    let text = body.pointer("/apiRawValues/apiAnonymous");
    text.and_then(serde_json::Value::as_str)
        .map(str::to_owned)
        .context("unexpected log reply")
}

fn emit(kind: &str, data: &impl Serialize) -> anyhow::Result<()> {
    let mut stdout = io::stdout().lock();
    serde_json::to_writer(
        &mut stdout,
        &json!({"schema_version": 1, "kind": kind, "data": data}),
    )?;
    writeln!(stdout)?;
    stdout.flush()?;
    Ok(())
}
