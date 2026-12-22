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

use super::{PASSWORD, USER, tmsh_list};

pub struct Endpoint {
    pub port: u16,
    requests: Arc<Mutex<Vec<String>>>,
}

impl Endpoint {
    /// Serve until the test process ends.
    pub fn start(objects: &'static str) -> Self {
        let certificate =
            CertificateDer::from_pem_slice(include_bytes!("../fixtures/sources/loopback.crt"))
                .unwrap();
        let key = PrivateKeyDer::from_pem_slice(include_bytes!("../fixtures/sources/loopback.key"))
            .unwrap();
        let config = Arc::new(
            ServerConfig::builder()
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
    let object = request
        .strip_prefix("GET /mgmt/tm/")
        .and_then(|path| path.rsplit_once('/'))
        .and_then(|(collection, name)| {
            let path = name.replace('~', "/");
            collections[collection]
                .as_array()?
                .iter()
                .find(|object| object["fullPath"] == path.as_str())
        });
    let Some(object) = object else {
        return failure(404, "01020036:3: The requested object was not found.");
    };
    // The recording has expanded subcollections. A request that does not ask
    // for `expandSubcollections` gets only their links.
    let mut object = object.clone();
    for value in object.as_object_mut().unwrap().values_mut() {
        if value.get("isSubcollection") == Some(&Value::Bool(true)) {
            value.as_object_mut().unwrap().remove("items");
        }
    }
    (200, object)
}

/// Shell over REST. The client wraps one `tmsh list` in a status trailer.
fn bash(body: &[u8]) -> (u16, Value) {
    let request: Value = serde_json::from_slice(body).unwrap();
    let arguments = request["utilCmdArgs"].as_str().unwrap();
    let (command, rest) = arguments
        .strip_prefix("-c \"if ")
        .and_then(|rest| rest.split_once(" 2>&1; then printf '\\n"))
        .expect("wrapped tmsh command");
    let trailer = rest.split_once("ok\\n'").expect("status trailer").0;
    let result = match tmsh_list(command) {
        Ok(output) => format!("{output}\n{trailer}ok\n"),
        Err(message) => format!("{message}\n{trailer}failed\n"),
    };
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
