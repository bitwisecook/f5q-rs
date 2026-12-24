// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! A loopback iControl REST endpoint that serves recorded replies.

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use serde_json::{Value, json};

use crate::{PASSWORD, USER, shell};

pub struct Endpoint {
    pub port: u16,
    requests: Arc<Mutex<Vec<String>>>,
}

impl Endpoint {
    /// Serve until the test process ends.
    pub fn start(objects: &str) -> Self {
        let certificate = CertificateDer::from_pem_slice(include_bytes!("loopback.crt")).unwrap();
        let key = PrivateKeyDer::from_pem_slice(include_bytes!("loopback.key")).unwrap();
        let config = Arc::new(
            ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate], key)
            .unwrap(),
        );
        let collections: Arc<Value> = Arc::new(serde_json::from_str(objects).unwrap());
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&requests);
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let config = Arc::clone(&config);
                let collections = Arc::clone(&collections);
                let log = Arc::clone(&log);
                std::thread::spawn(move || {
                    let _ = exchange(stream, config, &collections, &log);
                });
            }
        });
        Self { port, requests }
    }

    pub fn requests(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }
}

fn exchange(
    stream: TcpStream,
    config: Arc<ServerConfig>,
    collections: &Value,
    log: &Mutex<Vec<String>>,
) -> std::io::Result<()> {
    let connection = ServerConnection::new(config).map_err(std::io::Error::other)?;
    let mut reader = BufReader::new(StreamOwned::new(connection, stream));
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let request = line.trim_end().trim_end_matches(" HTTP/1.1").to_owned();
    log.lock().unwrap().push(request.clone());
    let (mut length, mut authorised) = (0, false);
    let credentials =
        base64::engine::general_purpose::STANDARD.encode(format!("{USER}:{PASSWORD}"));
    loop {
        line.clear();
        reader.read_line(&mut line)?;
        let Some((name, value)) = line.trim_end().split_once(": ") else {
            break;
        };
        match name.to_ascii_lowercase().as_str() {
            "content-length" => length = value.parse().map_err(std::io::Error::other)?,
            "authorization" => authorised = value == format!("Basic {credentials}"),
            _ => {}
        }
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body)?;
    let (status, reply) = if authorised {
        answer(&request, &body, collections)
    } else {
        failure(401, "Authorization failed: no user authentication")
    };
    let reply = reply.to_string();
    let stream = reader.get_mut();
    write!(
        stream,
        "HTTP/1.1 {status} Fixture\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{reply}",
        reply.len()
    )?;
    stream.conn.send_close_notify();
    stream.flush()
}

fn failure(code: u16, message: &str) -> (u16, Value) {
    (
        code,
        json!({ "code": code, "message": message, "errorStack": [], "apiError": 3 }),
    )
}

fn answer(request: &str, body: &[u8], collections: &Value) -> (u16, Value) {
    if request == "POST /mgmt/tm/util/bash" {
        return bash(body);
    }
    let Some(path) = request.strip_prefix("GET /mgmt/tm/") else {
        return failure(400, "Fixture: not a request that it answers.");
    };
    // An object of the fixture is the whole reply to the request with its query.
    if collections[path].is_object() {
        return (200, collections[path].clone());
    }
    let (path, query) = path.split_once('?').unwrap_or((path, ""));
    let expand = query.contains("expandSubcollections=true");
    if let Some(items) = collections[path].as_array() {
        let words = path.replace('/', ":");
        let last = path.rsplit('/').next().unwrap();
        let items: Vec<_> = items.iter().map(|item| reply(item, expand)).collect();
        return (
            200,
            json!({ "kind": format!("tm:{words}:{last}collectionstate"), "items": items }),
        );
    }
    if let Some(message) = collections[path].as_str() {
        let code = if message.contains(" not registered") {
            404
        } else {
            400
        };
        return failure(code, message);
    }
    if path == "sys/dns" {
        let reply = json!({ "kind": "tm:sys:dns:dnsstate", "nameServers": ["192.0.2.53"] });
        return (200, reply);
    }
    if path == "sys/ntp" {
        return (200, json!({ "servers": ["192.0.2.123"] }));
    }
    if path == "ltm/persistence/universal" {
        return failure(500, "Fixture: this kind has a fault.");
    }
    let object = path.rsplit_once('/').and_then(|(collection, name)| {
        let path = name.replace('~', "/");
        collections[collection]
            .as_array()?
            .iter()
            .find(|object| object["fullPath"] == path.as_str())
    });
    match object {
        Some(object) => (200, reply(object, expand)),
        None => failure(404, "01020036:3: The requested object was not found."),
    }
}

/// The recording has expanded subcollections. A request that does not ask for
/// them gets only their links.
fn reply(object: &Value, expand: bool) -> Value {
    let mut object = object.clone();
    for value in object.as_object_mut().unwrap().values_mut() {
        if !expand && value.get("isSubcollection") == Some(&Value::Bool(true)) {
            value.as_object_mut().unwrap().remove("items");
        }
    }
    object
}

/// Shell over REST. The client puts the status after the output.
fn bash(body: &[u8]) -> (u16, Value) {
    let request: Value = serde_json::from_slice(body).unwrap();
    let arguments = request["utilCmdArgs"].as_str().unwrap();
    let command = arguments
        .strip_prefix("-c \"( ")
        .and_then(|rest| rest.split_once(" ) 2>&1; "))
        .expect("wrapped tmsh command")
        .0;
    let (output, status) = match shell(command) {
        Ok(output) => (output, 0),
        Err(message) => (message + "\n", 1),
    };
    let result = format!("{output}\n__bigip_shell_status={status}\n");
    (
        200,
        json!({
            "kind": "tm:util:bash:runstate",
            "command": "run",
            "utilCmdArgs": arguments,
            "commandResult": result,
        }),
    )
}
