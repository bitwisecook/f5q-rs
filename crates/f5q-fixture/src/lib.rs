// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! A checkout application on loopback devices and in archives, for tests.
//!
//! [`https`] answers iControl REST and [`ssh`] answers tmsh. They panic on a
//! request that no fixture has.

#![allow(
    clippy::missing_panics_doc,
    reason = "a fixture panics if a test is wrong"
)]
#![allow(clippy::must_use_candidate)]

pub mod https;
pub mod ssh;

use std::path::Path;

pub const CHECKOUT: &str = include_str!("../../../fixtures/sources/checkout.conf");
pub const CHECKOUT_REST: &str = include_str!("../../../fixtures/sources/checkout.json");
pub const TMSH_VIRTUAL: &str = include_str!("../../../fixtures/sources/tmsh-list-virtual.txt");
pub const USER: &str = "reader";
pub const MASK_V6: &str = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff";
pub const PASSWORD: &str = "fixture";
/// The passphrase of `sample-encrypted.ucs`.
pub const PASSPHRASE: &str = "correct horse battery staple";

pub fn checkout_ucs() -> Vec<u8> {
    archive(&[
        ("config/ucs_version", "Product BIG-IP\n"),
        ("config/bigip.conf", CHECKOUT),
    ])
}

pub fn checkout_qkview() -> Vec<u8> {
    archive(&[("config/bigip.conf", CHECKOUT)])
}

/// A gzip tar, which is the form of a UCS and of a `QKView`.
pub fn archive(members: &[(&str, &str)]) -> Vec<u8> {
    let gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    let mut archive = tar::Builder::new(gzip);
    for (member, text) in members {
        let mut header = tar::Header::new_gnu();
        header.set_size(text.len() as u64);
        header.set_mode(0o644);
        archive
            .append_data(&mut header, member, text.as_bytes())
            .unwrap();
    }
    archive.into_inner().unwrap().finish().unwrap()
}

pub fn encrypted_ucs() -> Vec<u8> {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../f5q-cli/tests/fixtures");
    std::fs::read(fixtures.join("sample-encrypted.ucs")).unwrap()
}

/// A shell command of the client that starts tmsh, answered from the checkout
/// configuration.
fn shell(command: &str) -> Result<String, String> {
    if command == "true" {
        return Ok(String::new());
    }
    let command = command.strip_prefix("tmsh ").expect(command);
    let command = command.strip_prefix("-q ").unwrap_or(command);
    let command = match command.strip_prefix("-c ") {
        Some(quoted) => quoted.trim_matches('\''),
        None => command,
    };
    if let Some(target) = command.strip_prefix("cd /Common; list net stp") {
        assert_eq!(target, " all-properties");
        return Ok("net stp cist {\n    priority 4096\n}\n".to_owned());
    }
    let root = command.strip_prefix("cd / ; ");
    match root.or_else(|| command.strip_prefix("cd /; ")) {
        Some(command) => tmsh_list(command).map(|text| relative(&text)),
        None => tmsh_list(command),
    }
}

/// Text as tmsh writes it in the root folder: each path without its first `/`.
fn relative(text: &str) -> String {
    if text.starts_with("ltm rule ") {
        return text.replacen("ltm rule /", "ltm rule ", 1);
    }
    [" /Common/", " /Shop/"]
        .iter()
        .fold(text.to_owned(), |text, path| {
            text.replace(path, &path.replacen('/', "", 1))
        })
}

/// `tmsh list <type> <path>`, or `tmsh list <type> recursive`.
fn tmsh_list(command: &str) -> Result<String, String> {
    let target = command.strip_prefix("list ").expect(command);
    if target == "sys db security.configexport value" {
        return Ok("sys db security.configexport {\n    value \"true\"\n}\n".to_owned());
    }
    let target = target.strip_suffix(" all-properties").unwrap_or(target);
    // Some kinds do not take `recursive`, and tmsh then reads it as a name.
    if target == "net stp recursive" {
        return Err("01020036:3: The requested STP (/recursive) was not found.".to_owned());
    }
    if target == "sys folder recursive one-line" {
        return Ok("sys folder / { }\nsys folder Common { }\nsys folder Shop { }\n".to_owned());
    }
    if target == "net stp" {
        return Ok(String::new());
    }
    if target == "net interface recursive" {
        return Err("01070822:3: Access Denied: the role cannot read interfaces.".to_owned());
    }
    let (header, all) = match target.strip_suffix(" recursive") {
        Some(kind) => (format!("{kind} /"), true),
        None => (format!("{target} {{"), false),
    };
    let mut found = String::new();
    let mut depth = 0;
    for line in CHECKOUT.split_inclusive('\n') {
        if depth > 0 || line.starts_with(&header) {
            found += line;
            depth += line.matches('{').count();
            depth -= line.matches('}').count();
        }
    }
    if found.is_empty() && !all {
        let path = target.rsplit(' ').next().unwrap();
        return Err(format!(
            "01020036:3: The requested object ({path}) was not found."
        ));
    }
    // Unlike a saved configuration, `list` always states the mask.
    let source = "    source ::%5/0\n";
    Ok(found.replace(source, &format!("    mask {MASK_V6}\n{source}")))
}

/// A port that nothing listens on.
pub fn closed_port() -> u16 {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    listener.local_addr().unwrap().port()
}
