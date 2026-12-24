// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

#![cfg(feature = "cli")]

//! What each source gives today: an archive, iControl REST and tmsh.
//!
//! One checkout application is read by every route. The golden files record
//! current behaviour, including its gaps, so that a move to adaptor views
//! shows each difference. `docs/design/f5/f5-query-sources.md` explains them.
//!
//! Run with `F5Q_BLESS=1` to rewrite the golden files, then review the diff.

#[path = "sources/https.rs"]
mod https;
#[path = "sources/ssh.rs"]
mod ssh;

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::{Value, json};

const CHECKOUT: &str = include_str!("../../../fixtures/sources/checkout.conf");
const CHECKOUT_REST: &str = include_str!("../../../fixtures/sources/checkout.json");
const TMSH_VIRTUAL: &str = include_str!("../../../fixtures/sources/tmsh-list-virtual.txt");
const USER: &str = "reader";
const MASK_V6: &str = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff";
const PASSWORD: &str = "fixture";
/// The passphrase of `sample-encrypted.ucs`.
const PASSPHRASE: &str = "correct horse battery staple";

const QUERIES: &[&str] = &[
    // Every projected object, with the value of each absent field.
    ".ltm.virtual[]",
    ".ltm.pool[]",
    ".ltm.node[]",
    ".ltm.rule[]",
    ".ltm.monitor[]",
    ".ltm.policy[]",
    ".net.vlan[]",
    // Links: resolved, missing, from code, and in reverse.
    ".ltm.virtual[] | [.name, .pool.name]",
    ".ltm.virtual[].pool.members[].address",
    ".ltm.virtual[] | [.name, refs(.)]",
    ".ltm.pool[] | [.name, referenced_by(.)]",
    ".ltm.rule[].refs.pools[].name",
    "references_to(\"/Common/checkout_http\")",
    "check_partition_visibility()",
    // Absent, unknown and uncovered names.
    ".ltm.pool[\"/Shop/images\"].monitor",
    ".ltm.pool[\"/Shop/images\"].members",
    ".ltm.pool[\"/Shop/none\"]",
    ".ltm.pool[].nonsense",
    ".ltm.nonsense",
    ".asm",
    ".ltm.pool[] | select(.\"load-balancing-mode\" == \"\") | .name",
];

struct Run {
    stdout: String,
    stderr: String,
    code: i32,
}

fn f5(args: &[&str], stdin: &[u8], home: &Path) -> Run {
    let mut child = Command::new(env!("CARGO_BIN_EXE_f5-query"))
        .args(args)
        .env_remove("F5_HOST")
        .env_remove("F5_USER")
        .env_remove("F5_PORT")
        .env_remove("F5_SSH_PORT")
        .env("F5_PASSWORD", PASSWORD)
        .env("UCS_PASSPHRASE", PASSPHRASE)
        .env("XDG_CONFIG_HOME", home)
        .env("XDG_CACHE_HOME", home)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // A command that fails before it reads its input closes the pipe.
    let _ = child.stdin.take().unwrap().write_all(stdin);
    let output = child.wait_with_output().unwrap();
    Run {
        stdout: String::from_utf8(output.stdout).unwrap(),
        stderr: String::from_utf8(output.stderr).unwrap(),
        code: output.status.code().unwrap(),
    }
}

/// A directory for one test, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "f5q-sources-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(path.join("f5")).unwrap();
        Self(path)
    }

    fn write(&self, name: &str, bytes: &[u8]) -> String {
        let path = self.0.join(name);
        std::fs::write(&path, bytes).unwrap();
        path.to_str().unwrap().to_owned()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn check_golden(name: &str, captured: &Value) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/sources")
        .join(name);
    let captured = serde_json::to_string_pretty(captured).unwrap() + "\n";
    if std::env::var_os("F5Q_BLESS").is_some() {
        std::fs::write(&path, &captured).unwrap();
    }
    let expected = std::fs::read_to_string(&path).unwrap_or_default();
    assert_eq!(captured, expected, "{name}");
}

/// The answer to every query, or its error, for one input.
fn answers(input: &str, stdin: &[u8]) -> Value {
    let scratch = Scratch::new();
    QUERIES
        .iter()
        .map(|query| {
            let run = f5(&["query", "--json", query, input], stdin, &scratch.0);
            if run.code == 0 {
                let output: Value = serde_json::from_str(&run.stdout).unwrap();
                json!({ "query": query, "output": output })
            } else {
                json!({ "query": query, "exit": run.code, "error": run.stderr.trim_end() })
            }
        })
        .collect()
}

fn checkout_ucs() -> Vec<u8> {
    archive(&[
        ("config/ucs_version", "Product BIG-IP\n"),
        ("config/bigip.conf", CHECKOUT),
    ])
}

fn checkout_qkview() -> Vec<u8> {
    archive(&[("config/bigip.conf", CHECKOUT)])
}

/// A gzip tar, which is the form of a UCS and of a `QKView`.
fn archive(members: &[(&str, &str)]) -> Vec<u8> {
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

fn encrypted_ucs() -> Vec<u8> {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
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

// Archive

#[test]
fn scf_ucs_and_qkview_answer_every_query_alike() {
    let scratch = Scratch::new();
    let scf = scratch.write("bigip.conf", CHECKOUT.as_bytes());
    let archive = checkout_ucs();
    let ucs = scratch.write("bigip.ucs", &archive);
    let qkview = scratch.write("bigip.qkview", &checkout_qkview());
    let expected = answers(&scf, b"");
    check_golden("text.json", &expected);
    // A saved configuration leaves out the mask of an IPv6 virtual server. A
    // QKView can leave out more, so a value that it does not have is not known.
    let mask = format!(r#""mask":"{MASK_V6}""#);
    let unknown = expected.to_string().replace(&mask, r#""mask":"""#);
    assert_eq!(answers(&qkview, b"").to_string(), unknown);
    for (input, stdin) in [
        (ucs.as_str(), &b""[..]),
        ("-", CHECKOUT.as_bytes()),
        ("-", &archive),
    ] {
        assert_eq!(answers(input, stdin), expected, "{input}");
    }
}

#[test]
fn an_encrypted_ucs_answers_like_the_plain_one() {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let run = |name: &str, passphrase: Option<&str>| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_f5-query"));
        command
            .args(["query", "--json", ".ltm.virtual[], .ltm.pool[]"])
            .arg(fixtures.join(name))
            .env_remove("F5_UCS_PASSPHRASE")
            .stdin(Stdio::null());
        if let Some(passphrase) = passphrase {
            command.env("F5_UCS_PASSPHRASE", passphrase);
        }
        let output = command.output().unwrap();
        (
            output.status.code(),
            String::from_utf8(output.stdout).unwrap(),
        )
    };
    let plain = run("sample.ucs", None);
    assert_eq!(plain.0, Some(0));
    assert_eq!(run("sample-encrypted.ucs", Some(PASSPHRASE)), plain);
    assert_eq!(
        run("sample-encrypted.ucs", Some("wrong")),
        (Some(2), String::new())
    );
}

#[test]
fn the_source_of_an_object_is_the_input_and_not_the_archive_member() {
    let scratch = Scratch::new();
    let query = ".ltm.pool[\"/Shop/blue\"] | source_file(.)";
    let archive = checkout_ucs();
    let ucs = scratch.write("bigip.ucs", &archive);
    let uri = format!(
        "file://{}\n",
        std::fs::canonicalize(&ucs).unwrap().display()
    );
    for (input, stdin, expected) in [
        (ucs.as_str(), &b""[..], uri.as_str()),
        ("-", &archive, "stdin://input\n"),
    ] {
        let run = f5(&["query", "--raw", query, input], stdin, &scratch.0);
        assert_eq!((run.code, run.stdout.as_str()), (0, expected), "{input}");
    }
}

/// The fields of an object keep the file and the digest of their archive.
#[test]
fn an_object_keeps_the_file_and_digest_of_its_archive() {
    let scratch = Scratch::new();
    let bytes = checkout_ucs();
    let ucs = scratch.write("bigip.ucs", &bytes);
    let scf = scratch.write("bigip.conf", CHECKOUT.as_bytes());
    let digest = |bytes: &[u8]| {
        let options = bigip_archive::open::Options::default();
        bigip_archive::open::open(bytes, &options).unwrap().sha256
    };
    let from = |input: &str| -> Value {
        let query = ".ltm.pool[\"/Shop/blue\"].members[] | provenance(.)";
        let run = f5(&["query", "--json", query, input], b"", &scratch.0);
        assert_eq!(run.code, 0, "{}", run.stderr);
        serde_json::from_str::<Value>(&run.stdout).unwrap()[0].take()
    };
    assert_eq!(
        from(&ucs),
        json!({ "source": "archive", "file": "config/bigip.conf",
            "revision": digest(&bytes), "complete": true })
    );
    assert_eq!(
        from(&scf),
        json!({ "source": "text", "file": null,
            "revision": digest(CHECKOUT.as_bytes()), "complete": true })
    );
}

/// A `QKView` can leave data out, so it does not prove that a field is empty.
#[test]
fn a_field_that_a_qkview_leaves_out_is_unknown() {
    let scratch = Scratch::new();
    let ucs = scratch.write("bigip.ucs", &checkout_ucs());
    let qkview = scratch.write("bigip.qkview", &checkout_qkview());
    let query = ".ltm.pool[\"/Shop/green\"] | [field_state(., \"description\"), .description]";
    for (input, expected) in [(&ucs, "unset"), (&qkview, "unknown")] {
        let run = f5(&["query", "--json", query, input], b"", &scratch.0);
        let output: Value = serde_json::from_str(&run.stdout).unwrap();
        assert_eq!(output, json!([[expected, ""]]), "{input}");
    }
}

/// The file of a partition gives its partition to a name without one, unless the
/// user gives another.
#[test]
fn an_unqualified_name_in_a_partition_file_has_that_partition() {
    let scratch = Scratch::new();
    let member = "config/partitions/Shop/bigip.conf";
    let ucs = scratch.write("bigip.ucs", &archive(&[(member, "ltm pool bare { }\n")]));
    let query = ".ltm.pool[].\"full-path\"";
    let run = f5(&["query", "--raw", query, &ucs], b"", &scratch.0);
    assert_eq!((run.code, run.stdout.as_str()), (0, "/Shop/bare\n"));
    let other = format!("{ucs}=Other");
    let args = ["query", "--raw", "--partition", &other, query, &ucs];
    let run = f5(&args, b"", &scratch.0);
    assert_eq!((run.code, run.stdout.as_str()), (0, "/Other/bare\n"));
}

#[test]
fn an_edit_keeps_the_rest_of_the_text() {
    let scratch = Scratch::new();
    let scf = scratch.write("bigip.conf", CHECKOUT.as_bytes());
    let archive = checkout_ucs();
    let ucs = scratch.write("bigip.ucs", &archive);
    let extracted = f5(&["extract", &ucs], b"", &scratch.0).stdout;
    assert!(extracted.ends_with(CHECKOUT));
    for (query, old, new) in [
        (
            ".ltm.pool[\"/Shop/blue\"].description = \"Checkout\"",
            r#"description "Checkout \"blue\" (live\?)""#,
            "description Checkout",
        ),
        (
            ".ltm.pool[\"/Shop/blue\"].name = \"azure\"",
            "/Shop/blue",
            "/Shop/azure",
        ),
    ] {
        for (input, source) in [(&scf, CHECKOUT), (&ucs, extracted.as_str())] {
            let run = f5(&["query", "--write", query, input], b"", &scratch.0);
            assert_eq!(run.code, 0, "{query}: {}", run.stderr);
            assert_eq!(run.stdout, source.replace(old, new), "{query}");
        }
    }
    let edit = ".ltm.pool[\"/Shop/blue\"].name = \"azure\"";
    let run = f5(&["query", "--in-place", edit, &ucs], b"", &scratch.0);
    assert_eq!(run.code, 2);
    assert!(run.stderr.contains("not supported for UCS archives"));
    assert_eq!(std::fs::read(&ucs).unwrap(), archive);
}

/// BIG-IP keeps the backslashes in the text of a monitor.
#[test]
fn an_edit_of_a_monitor_keeps_its_backslashes() {
    let scratch = Scratch::new();
    let conf = r#"ltm monitor http /Common/m {
    description "a\\d b"
    recv "a\d+ x?"
    send "GET /x\r\nHost: \"h\"\r\n\r\n"
}
"#;
    let input = scratch.write("bigip.conf", conf.as_bytes());
    let edit = |query: &str| f5(&["query", "--write", query, &input], b"", &scratch.0);
    let monitor = ".ltm.monitor[\"/Common/m\"]";
    // Status 1 says that nothing changed.
    for field in ["send", "recv", "description"] {
        let same = edit(&format!("{monitor}.{field} = {monitor}.{field}"));
        assert_eq!((same.code, same.stdout.as_str()), (1, ""), "{field}");
    }
    let run = edit(&format!(r#"{monitor}.send = "GET /y\\r\\n""#));
    let old = r#"send "GET /x\r\nHost: \"h\"\r\n\r\n""#;
    assert_eq!(run.stdout, conf.replace(old, r#"send "GET /y\r\n""#));
    let run = edit(&format!(r#"{monitor}.recv = "say \"hi\"""#));
    assert_eq!(run.code, 2, "{}", run.stdout);
    assert!(run.stderr.contains("needs a backslash"), "{}", run.stderr);
}

// iControl REST

fn rest(endpoint: &https::Endpoint, args: &[&str]) -> Run {
    let port = endpoint.port.to_string();
    let mut args = args.to_vec();
    args.extend(["--host", "127.0.0.1", "--port", &port, "--user", USER]);
    args.extend(["--insecure", "--no-prompt"]);
    f5(&args, b"", &Scratch::new().0)
}

#[test]
fn rest_objects_answer_queries_after_pull_writes_them_as_text() {
    let endpoint = https::Endpoint::start(CHECKOUT_REST);
    let mut text = String::new();
    let mut requests = Vec::new();
    for (kind, collection) in [
        ("monitor-http", "ltm/monitor/http"),
        ("node", "ltm/node"),
        ("pool", "ltm/pool"),
        ("rule", "ltm/rule"),
        ("virtual", "ltm/virtual"),
    ] {
        let collections: Value = serde_json::from_str(CHECKOUT_REST).unwrap();
        for object in collections[collection].as_array().unwrap() {
            let path = object["fullPath"].as_str().unwrap();
            let run = rest(&endpoint, &["pull", kind, path]);
            assert_eq!(run.code, 0, "{path}: {}", run.stderr);
            text += &run.stdout;
            requests.push(format!(
                "GET /mgmt/tm/{collection}/{}?expandSubcollections=true",
                path.replace('/', "~")
            ));
        }
    }
    // The adaptor reads until two reads have the same revisions.
    let mut sent = endpoint.requests();
    sent.dedup();
    assert_eq!(sent, requests);
    let scratch = Scratch::new();
    let input = scratch.write("pulled.conf", text.as_bytes());
    check_golden(
        "rest-pull.json",
        &json!({
            "text": text.lines().collect::<Vec<_>>(),
            "queries": answers(&input, b""),
        }),
    );
}

#[test]
fn rest_reports_a_missing_object() {
    let endpoint = https::Endpoint::start(CHECKOUT_REST);
    let run = rest(&endpoint, &["pull", "pool", "/Shop/none"]);
    assert_eq!(run.code, 2);
    assert!(run.stdout.is_empty());
    assert!(run.stderr.contains("not found"), "{}", run.stderr);
}

/// The pinned REST client refuses every write, and a UCS save is one. A
/// refusal is not a failed connection, so `auto` does not try SSH.
#[test]
fn rest_cannot_fetch_a_whole_configuration() {
    let endpoint = https::Endpoint::start(CHECKOUT_REST);
    let device = ssh::Endpoint::start();
    let run = rest(&endpoint, &["fetch", "--transport", "rest", "-o", "-"]);
    assert_eq!((run.code, run.stdout.as_str()), (2, ""));
    assert!(
        run.stderr
            .contains("live iControl REST mutation is disabled"),
        "{}",
        run.stderr
    );
    assert!(endpoint.requests().is_empty());
    let ssh_port = device.port.to_string();
    let auto = rest(&endpoint, &["fetch", "--ssh-port", &ssh_port, "-o", "-"]);
    assert_eq!((auto.code, auto.stdout.as_str()), (2, ""));
    assert_eq!(endpoint.requests(), ["GET /mgmt/tm/sys/version"]);
    assert!(device.commands().is_empty());
}

// A device as the input of a query

fn ask(input: &str, query: &str) -> Run {
    let args = ["query", "--json", "--insecure", "--no-prompt", query, input];
    f5(&args, b"", &Scratch::new().0)
}

/// Each query with its answer from the text, and from each device where it is
/// different.
#[test]
fn a_device_answers_the_queries_over_rest_and_tmsh() {
    let https = https::Endpoint::start(CHECKOUT_REST);
    let device = ssh::Endpoint::start();
    let rest = format!("rest://{USER}@127.0.0.1:{}", https.port);
    let tmsh = format!("tmsh://{USER}@127.0.0.1:{}", device.port);
    let answer = |input: &str, query: &str| {
        let run = ask(input, query);
        let output: Option<Value> = serde_json::from_str(&run.stdout).ok();
        let stderr = run
            .stderr
            .trim_end()
            .replace(&https.port.to_string(), "PORT");
        match (output, stderr.as_str()) {
            (Some(output), "") => output,
            (output, stderr) => json!({ "exit": run.code, "output": output, "stderr": stderr }),
        }
    };
    let captured: Vec<_> = QUERIES
        .iter()
        .filter(|query| !query.contains("ref") && !query.contains("check_"))
        .map(|query| {
            let (rest, tmsh) = (answer(&rest, query), answer(&tmsh, query));
            if rest == tmsh {
                json!({ "query": query, "output": rest })
            } else {
                json!({ "query": query, "rest": rest, "tmsh": tmsh })
            }
        })
        .collect();
    check_golden("device.json", &Value::from(captured));
}

/// The projected fields of the objects that a query gives, by the name of the
/// object, each with its state.
fn fields(input: &str, query: &str) -> BTreeMap<String, BTreeMap<String, (Value, String)>> {
    let read = |query: &str| -> Value {
        let run = ask(input, query);
        assert_eq!(run.code, 0, "{input} {query}: {}", run.stderr);
        serde_json::from_str(&run.stdout).unwrap()
    };
    let objects = read(query);
    let objects = objects.as_array().unwrap();
    let names: Vec<&String> = objects[0]["fields"].as_object().unwrap().keys().collect();
    let states: Vec<_> = names
        .iter()
        .map(|name| format!("field_state(., \"{name}\")"))
        .collect();
    let states = read(&format!("{query} | [{}]", states.join(", ")));
    let mut read = BTreeMap::new();
    for (object, states) in objects.iter().zip(states.as_array().unwrap()) {
        let states = names.iter().enumerate().map(|(place, name)| {
            let state = states[place].as_str().unwrap().to_owned();
            ((*name).clone(), (object["fields"][*name].clone(), state))
        });
        let path = object["full-path"].as_str().unwrap().to_owned();
        read.insert(path, states.collect());
    }
    read
}

/// An archive, REST and tmsh give the same fields. REST can also state a value
/// that the catalogue does not know as the default, and the archive then has no
/// value.
#[test]
fn an_archive_and_a_device_give_the_same_projection() {
    let https = https::Endpoint::start(CHECKOUT_REST);
    let device = ssh::Endpoint::start();
    let rest = format!("rest://{USER}@127.0.0.1:{}", https.port);
    let tmsh = format!("tmsh://{USER}@127.0.0.1:{}", device.port);
    let scratch = Scratch::new();
    let ucs = scratch.write("bigip.ucs", &checkout_ucs());
    let mut only_rest = BTreeSet::new();
    for query in [
        ".ltm.virtual[]",
        ".ltm.pool[]",
        ".ltm.pool[].members[]",
        ".ltm.node[]",
        ".ltm.rule[]",
        ".ltm.monitor[]",
    ] {
        let archive = fields(&ucs, query);
        assert_eq!(fields(&tmsh, query), archive, "{query}");
        let rest = fields(&rest, query);
        for (path, expected) in &archive {
            let Some(found) = rest.get(path) else {
                panic!("{query}: no {path} over REST");
            };
            for (name, (value, state)) in expected {
                // The members have a query of their own.
                if query == ".ltm.pool[]" && name == "members" {
                    continue;
                }
                let (rest_value, rest_state) = &found[name];
                if ["absent", "unset"].contains(&&**state) && rest_state == "stated" {
                    only_rest.insert(format!("{query} {name} {rest_value}"));
                    continue;
                }
                // The answer of REST has the empty list.
                if state == "absent" && rest_state == "unset" {
                    assert_eq!(rest_value, value, "{query} {path} {name}");
                    continue;
                }
                assert_eq!(
                    (rest_value, rest_state),
                    (value, state),
                    "{query} {path} {name}"
                );
            }
        }
    }
    assert_eq!(
        Vec::from_iter(only_rest),
        [r#".ltm.virtual[] translate-address "enabled""#,]
    );
}

/// A walk of the links can end at any kind, so it reads every kind.
#[test]
fn a_link_query_reads_every_kind_of_a_device() {
    let https = https::Endpoint::start(CHECKOUT_REST);
    let input = format!("rest://{USER}@127.0.0.1:{}", https.port);
    let query = "[.ltm.pool[] | [.name, referenced_by(.)]]";
    let run = ask(&input, query);
    assert_eq!(run.code, 0, "{}", run.stderr);
    let output: Value = serde_json::from_str(&run.stdout).unwrap();
    assert_eq!(
        output,
        json!([[
            ["blue", ["/Shop/checkout"]],
            ["green", ["/Shop/route"]],
            ["images", []]
        ]])
    );
    assert_eq!(run.stderr.lines().count(), 2, "{}", run.stderr);
    assert!(run.stderr.contains("cannot read "), "{}", run.stderr);
}

/// The device of this test answers `ltm persistence universal` with a fault.
#[test]
fn a_refused_kind_stops_only_a_query_that_names_it() {
    let https = https::Endpoint::start(CHECKOUT_REST);
    let input = format!("rest://{USER}@127.0.0.1:{}", https.port);
    for walk in [".ltm.rule[].refs.pools[]", ".ltm.pool[] | refs(.)"] {
        let run = ask(&input, walk);
        assert_eq!(run.code, 0, "{walk}: {}", run.stderr);
        assert!(run.stderr.contains("cannot read "), "{}", run.stderr);
    }
    for named in [
        ".ltm.persistence[]",
        "[.ltm.rule[].refs.pools[]], [.ltm.persistence[]]",
    ] {
        let run = ask(&input, named);
        assert_eq!((run.code, run.stdout.as_str()), (2, ""), "{named}");
        assert!(
            run.stderr.contains("persistence universal"),
            "{}",
            run.stderr
        );
    }
}

/// Each login runs one probe. A kept connection takes no new read 60 seconds
/// after its login, so a slow machine can need a second one.
#[test]
fn the_reads_of_a_link_query_share_a_login() {
    let device = ssh::Endpoint::start();
    let input = format!("tmsh://{USER}@127.0.0.1:{}", device.port);
    let run = ask(&input, ".ltm.pool[] | refs(.)");
    assert_eq!(run.code, 0, "{}", run.stderr);
    let commands = device.commands();
    let (probes, reads): (Vec<_>, Vec<_>) = commands.iter().partition(|sent| *sent == "true");
    assert!(reads.len() > 200, "{} reads", reads.len());
    assert!(probes.len() <= 2, "{} logins", probes.len());
    assert_eq!(BTreeSet::from_iter(&reads).len(), reads.len());
}

/// `net stp` does not take `recursive`, so tmsh looks for an object of that name.
#[test]
fn a_kind_that_does_not_take_recursive_is_read() {
    let device = ssh::Endpoint::start();
    let input = format!("tmsh://{USER}@127.0.0.1:{}", device.port);
    let run = ask(&input, ".net.stp[] | [.name, .priority]");
    assert_eq!((run.code, run.stderr.as_str()), (0, ""));
    let output: Value = serde_json::from_str(&run.stdout).unwrap();
    assert_eq!(output, json!([["cist", "4096"]]));
}

#[test]
fn an_answer_without_a_kind_says_that_it_is_incomplete() {
    let device = ssh::Endpoint::start();
    let input = format!("tmsh://{USER}@127.0.0.1:{}", device.port);
    let walk = ".ltm.pool[\"/Shop/blue\"] | refs(.)";
    let run = ask(&input, walk);
    assert_eq!(run.code, 0, "{}", run.stderr);
    let warning =
        "the answer can be incomplete, with objects or links missing: cannot read net interface";
    assert!(run.stderr.trim_end().ends_with(warning), "{}", run.stderr);
    let named = ask(&input, ".net.interface[]");
    assert_eq!((named.code, named.stdout.as_str()), (2, ""));
    assert!(named.stderr.contains("Access Denied"), "{}", named.stderr);
}

/// The device gives one text for a kind that it does not have and for one that
/// the role of the account cannot see.
#[test]
fn only_an_administrator_knows_that_a_kind_is_missing() {
    let query = "[.ltm.profile[] | .name] | length";
    let strict = |input: &str| {
        let args = [
            "query",
            "--strict",
            "--insecure",
            "--no-prompt",
            query,
            input,
        ];
        f5(&args, b"", &Scratch::new().0)
    };
    for (role, code) in [("admin", 0), ("guest", 2)] {
        let mut replies: Value = serde_json::from_str(CHECKOUT_REST).unwrap();
        replies["ltm/profile/mssql"] = json!("\"mssql\" unexpected argument");
        replies["auth/user"] = json!([{ "name": USER, "fullPath": USER,
            "partitionAccess": [{ "name": "all-partitions", "role": role }], "shell": "none" }]);
        let https = https::Endpoint::start(&replies.to_string());
        let ssh = if role == "admin" {
            ssh::Endpoint::start()
        } else {
            ssh::Endpoint::start_strict()
        };
        for input in [
            format!("rest://{USER}@127.0.0.1:{}", https.port),
            format!("tmsh://{USER}@127.0.0.1:{}", ssh.port),
        ] {
            let run = strict(&input);
            assert_eq!(run.code, code, "{role} {input}: {}", run.stderr);
            let missing = run.stderr.lines().any(|line| {
                line.contains("the device does not have") && line.contains("ltm profile mssql")
            });
            assert_eq!(missing, role == "admin", "{input}: {}", run.stderr);
            let hidden = run.stderr.contains("not known to be an administrator");
            assert_eq!(hidden, role == "guest", "{input}: {}", run.stderr);
        }
    }
}

/// BIG-IP 21.1.0.4 gives these texts to each role. A device can list no runtime
/// records, so F5Q does not ask for them.
#[test]
fn rest_names_the_kinds_that_the_device_does_not_offer() {
    let mut replies: Value = serde_json::from_str(CHECKOUT_REST).unwrap();
    replies["ltm/profile/mssql"] = json!("Found unexpected URI tmapi_mapper/ltm/profile/mssql.");
    replies["ltm/profile/ilx"] = json!(
        "One of the following features must be licensed/provisioned for the URI ltm/profile/ilx : ilx"
    );
    replies["ltm/profile/ramcache"] = json!("enter ramcache identifier");
    let strict = |replies: &Value| {
        let https = https::Endpoint::start(&replies.to_string());
        let input = format!("rest://{USER}@127.0.0.1:{}", https.port);
        let query = "[.ltm.profile[] | .name] | length";
        let args = [
            "query",
            "--strict",
            "--insecure",
            "--no-prompt",
            query,
            &input,
        ];
        (f5(&args, b"", &Scratch::new().0), https.requests())
    };
    let (run, requests) = strict(&replies);
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert!(run.stderr.contains("ltm profile ilx, "), "{}", run.stderr);
    assert!(run.stderr.contains("ltm profile mssql, "), "{}", run.stderr);
    // A login token would stay on the device for 20 minutes.
    for kind in ["ramcache", "wa-cache", "authn/login"] {
        assert!(!requests.iter().any(|sent| sent.contains(kind)), "{kind}");
    }
    // While the REST service starts, a kind that each device has gives a 404 too.
    replies["ltm/profile/tcp"] = json!("Public URI path not registered: /tm/ltm/profile/tcp");
    let (starting, _) = strict(&replies);
    assert_eq!(starting.code, 2, "{}", starting.stderr);
    assert!(
        starting.stderr.contains("cannot read ltm profile tcp"),
        "{}",
        starting.stderr
    );
    replies["ltm/profile/tcp"] = json!([]);
    // Another text with the same status proves nothing.
    replies["ltm/profile/ilx"] = json!("The request is not valid.");
    assert_eq!(strict(&replies).0.code, 2);
}

/// A device without a kind gives a complete answer.
#[test]
fn a_strict_query_fails_only_if_a_kind_was_not_read() {
    let https = https::Endpoint::start(CHECKOUT_REST);
    let strict = |query: &str| {
        let input = format!("rest://{USER}@127.0.0.1:{}", https.port);
        let args = [
            "query",
            "--strict",
            "--insecure",
            "--no-prompt",
            query,
            &input,
        ];
        f5(&args, b"", &Scratch::new().0)
    };
    let run = strict(".ltm.monitor[]");
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert!(
        run.stderr
            .contains("the device does not have ltm monitor arp"),
        "{}",
        run.stderr
    );
    let run = strict(".ltm.pool[] | refs(.)");
    assert_eq!(run.code, 2, "{}", run.stderr);
    assert!(
        run.stderr.contains("cannot read ltm persistence universal"),
        "{}",
        run.stderr
    );
}

#[test]
fn a_query_reads_only_the_kinds_that_it_looks_at() {
    let https = https::Endpoint::start(CHECKOUT_REST);
    let input = format!("rest://{USER}@127.0.0.1:{}", https.port);
    let run = ask(&input, ".ltm.virtual[].pool.members[].address");
    assert_eq!(run.code, 0, "{}", run.stderr);
    let mut sent = https.requests();
    sent.dedup();
    let page = "expandSubcollections=true&%24top=500&%24skip=0";
    assert_eq!(
        sent,
        ["virtual", "pool"].map(|kind| format!("GET /mgmt/tm/ltm/{kind}?{page}"))
    );
}

#[test]
fn a_setting_without_a_name_is_read_over_rest() {
    let https = https::Endpoint::start(CHECKOUT_REST);
    let input = format!("rest://{USER}@127.0.0.1:{}", https.port);
    let run = ask(&input, ".sys.dns[].name-servers[]");
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert!(run.stdout.contains("192.0.2.53"), "{}", run.stdout);
}

/// A wrong answer looks the same as an empty one, so the exit status tells.
#[test]
fn a_reply_that_the_adaptor_cannot_read_is_an_error() {
    let https = https::Endpoint::start(CHECKOUT_REST);
    let input = format!("rest://{USER}@127.0.0.1:{}", https.port);
    let run = ask(&input, ".sys.ntp[]");
    assert_eq!((run.code, run.stdout.as_str()), (2, ""));
    assert!(run.stderr.contains("sys ntp"), "{}", run.stderr);
}

#[test]
fn a_query_does_not_change_a_device() {
    let https = https::Endpoint::start(CHECKOUT_REST);
    let input = format!("rest://{USER}@127.0.0.1:{}", https.port);
    let run = ask(&input, ".ltm.pool[\"/Shop/blue\"].description = \"x\"");
    assert_eq!((run.code, run.stdout.as_str()), (2, ""));
    assert!(
        run.stderr.contains("cannot change a device"),
        "{}",
        run.stderr
    );
    assert!(https.requests().iter().all(|sent| sent.starts_with("GET ")));
}

// tmsh

/// A BIG-IP in FIPS mode offers only the key exchanges with a NIST curve.
#[test]
fn a_fips_device_answers_over_ssh() {
    let device = ssh::Endpoint::start_fips();
    let port = device.port.to_string();
    let scratch = Scratch::new();
    let run = |args: &[&str]| {
        let mut args = args.to_vec();
        args.extend(["--host", "127.0.0.1", "--ssh-port", &port, "--user", USER]);
        args.push("--no-prompt");
        let run = f5(&args, b"", &scratch.0);
        assert_eq!(run.code, 0, "{args:?}: {}", run.stderr);
        run.stdout
    };
    let read = ["tmsh-read", "pool", "/Shop/blue", "--via", "ssh", "--field"];
    let read = run(&[&read[..], &["monitor_policy"]].concat());
    assert!(read.contains("/Common/checkout_http"), "{read}");
    let fetched = run(&["fetch", "--transport", "ssh", "-o", "-"]);
    assert_eq!(fetched, CHECKOUT);
    assert_eq!(device.saved(), [""; 0]);
}

#[test]
fn a_configuration_saved_by_tmsh_answers_like_the_archive() {
    let device = ssh::Endpoint::start();
    let port = device.port.to_string();
    let scratch = Scratch::new();
    let scf = scratch.write("bigip.conf", CHECKOUT.as_bytes());
    let expected = answers(&scf, b"");
    let bundle = scratch.0.join("bundle");
    let bundle = bundle.to_str().unwrap();
    for (format, saves) in [("scf", 1), ("ucs", 1), ("both", 2)] {
        let saved = || {
            let commands = device.commands();
            commands.iter().filter(|c| c.contains("'save ")).count()
        };
        let before = saved();
        let run = f5(
            &[
                "fetch",
                "--transport",
                "ssh",
                "--format",
                format,
                "--host",
                "127.0.0.1",
                "--ssh-port",
                &port,
                "--user",
                USER,
                "--no-prompt",
                "-o",
                bundle,
            ],
            b"",
            &scratch.0,
        );
        assert_eq!(run.code, 0, "{format}: {}", run.stderr);
        assert_eq!(saved() - before, saves, "{format}");
        assert_eq!(
            device.saved(),
            [""; 0],
            "{format}: a copy stays on the device"
        );
        assert_eq!(
            answers(&format!("{bundle}/config.scf"), b""),
            expected,
            "{format}"
        );
        let meta = std::fs::read_to_string(format!("{bundle}/fetch.meta")).unwrap();
        assert!(
            meta.starts_with(&format!(
                "host = 127.0.0.1\ntransport = ssh\nformat = {format}\nfetched_at = "
            )),
            "{meta}"
        );
    }
}

#[test]
fn a_device_that_needs_a_passphrase_gives_an_encrypted_ucs() {
    let device = ssh::Endpoint::start_strict();
    let port = device.port.to_string();
    let scratch = Scratch::new();
    let bundle = scratch.0.join("bundle");
    let fetch = |more: &[&str]| {
        let mut args = vec!["fetch", "--transport", "ssh", "--host", "127.0.0.1"];
        args.extend(["--ssh-port", &port, "--user", USER, "--no-prompt"]);
        args.extend(["-o", bundle.to_str().unwrap()]);
        args.extend(more);
        f5(&args, b"", &scratch.0)
    };

    for (args, problem) in [
        (
            &["--passphrase-env", "UCS_PASSPHRASE"][..],
            "only for --format ucs",
        ),
        (
            &["--format", "both", "--passphrase-env", "UCS_PASSPHRASE"],
            "only for --format ucs",
        ),
        (
            &["--format", "ucs", "--passphrase-env", "F5Q_NOT_SET"],
            "F5Q_NOT_SET has no passphrase",
        ),
    ] {
        let run = fetch(args);
        assert_eq!(run.code, 2, "{args:?}");
        assert!(run.stderr.contains(problem), "{}", run.stderr);
        assert_eq!(device.commands(), [""; 0], "{args:?}");
    }

    let run = fetch(&["--format", "ucs"]);
    assert_eq!(run.code, 2);
    assert!(run.stderr.contains("--passphrase-env"), "{}", run.stderr);

    // A file from an older version is open to other users.
    std::fs::create_dir_all(&bundle).unwrap();
    std::fs::write(bundle.join("config.scf"), "old").unwrap();
    let run = fetch(&["--format", "ucs", "--passphrase-env", "UCS_PASSPHRASE"]);
    assert_eq!(run.code, 0, "{}", run.stderr);
    let mut files = Vec::new();
    for entry in std::fs::read_dir(&bundle).unwrap() {
        let entry = entry.unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = entry.metadata().unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "{entry:?}");
        }
        files.push(entry.file_name().into_string().unwrap());
    }
    files.sort();
    assert_eq!(files, ["config.scf", "config.ucs", "fetch.meta"]);
    assert_eq!(
        std::fs::read(bundle.join("config.ucs")).unwrap(),
        encrypted_ucs()
    );
    let text = std::fs::read_to_string(bundle.join("config.scf")).unwrap();
    assert!(text.contains("ltm virtual "), "{text}");
    assert_eq!(device.saved(), [""; 0]);
    assert_eq!(device.inputs().len(), 1);
    let shown = [device.commands().concat(), run.stdout, run.stderr].concat();
    assert!(!shown.contains(PASSPHRASE), "{shown}");
}

#[test]
fn a_tmsh_read_gives_named_fields_and_no_query() {
    let https = https::Endpoint::start(CHECKOUT_REST);
    let device = ssh::Endpoint::start();
    let ssh_port = device.port.to_string();
    let read = |carrier: &str, kind: &str, path: &str, fields: &[&str]| {
        let mut args = vec!["tmsh-read", kind, path, "--via", carrier];
        args.extend(["--ssh-port", &ssh_port]);
        for field in fields {
            args.extend(["--field", field]);
        }
        let run = rest(&https, &args);
        if run.code == 0 {
            assert!(run.stderr.is_empty(), "{}", run.stderr);
            serde_json::from_str(&run.stdout).unwrap()
        } else {
            json!({ "exit": run.code, "error": run.stderr.trim_end() })
        }
    };
    let mut captured = Vec::new();
    for (kind, path, fields) in [
        (
            "virtual",
            "/Shop/checkout",
            &["destination", "pool", "rule_paths"][..],
        ),
        ("virtual", "/Shop/checkout_v6", &["destination", "pool"]),
        ("virtual", "/Shop/idle", &["destination", "pool"]),
        ("virtual", "/Shop/idle", &["rule_paths"]),
        ("rule", "/Shop/route", &["source"]),
        ("pool", "/Shop/blue", &["monitor_policy"]),
        ("pool", "/Shop/blue", &["member_endpoints"]),
        ("pool", "/Shop/blue", &["members"]),
        ("pool", "/Shop/images", &["monitor_policy"]),
        ("pool", "/Shop/images", &["member_endpoints"]),
        ("pool", "/Shop/blue", &["description"]),
        ("pool", "/Shop/none", &["monitor_policy"]),
    ] {
        let over_ssh = read("ssh", kind, path, fields);
        let over_rest = read("rest", kind, path, fields);
        let mut case = json!({ "kind": kind, "path": path, "fields": fields });
        if over_ssh == over_rest {
            case["observed"] = over_ssh;
        } else {
            case["ssh"] = over_ssh;
            case["rest"] = over_rest;
        }
        captured.push(case);
    }
    check_golden("tmsh-read.json", &Value::from(captured));
}

/// `tmsh list` output of a BIG-IP 21 device, which names objects without
/// their partition.
#[test]
fn tmsh_list_output_is_queried_as_configuration_text() {
    let scratch = Scratch::new();
    let run = f5(
        &["query", "--json", ".ltm.virtual[]", "-"],
        TMSH_VIRTUAL.as_bytes(),
        &scratch.0,
    );
    assert_eq!(run.code, 0, "{}", run.stderr);
    let output: Value = serde_json::from_str(&run.stdout).unwrap();
    check_golden("tmsh-list.json", &output);
}

/// In the folder of a partition, tmsh writes names without it, and the
/// partition on a line of its own.
#[test]
fn a_partition_line_gives_the_partition_of_a_name_without_one() {
    let scratch = Scratch::new();
    let paths = |text: &str, more: &[&str]| {
        let query = "(.ltm.virtual[], .ltm.pool[]) | .\"full-path\"";
        let args = [&["query", "--raw"], more, &[query, "-"]].concat();
        let run = f5(&args, text.as_bytes(), &scratch.0);
        assert_eq!(run.code, 0, "{}", run.stderr);
        run.stdout
    };
    let listed = "ltm virtual web {\n    partition Shop\n    pool blue\n}\n\
                  ltm pool blue {\n    partition Shop\n}\n";
    assert_eq!(paths(listed, &[]), "/Shop/web\n/Shop/blue\n");
    assert_eq!(
        paths(listed, &["--partition", "Other"]),
        "/Other/web\n/Other/blue\n"
    );
    let query = ".ltm.virtual[].pool.\"full-path\"";
    let run = f5(
        &["query", "--raw", query, "-"],
        listed.as_bytes(),
        &scratch.0,
    );
    assert_eq!(run.stdout, "/Shop/blue\n", "{}", run.stderr);
    let full = "ltm pool /Shop/blue {\n    partition Shop\n}\nltm pool bare { }\n";
    assert_eq!(paths(full, &[]), "/Shop/blue\n/Common/bare\n");
    let edit = ".ltm.pool[].description = \"x y\"";
    let text = "ltm pool blue {\n    description old\n    partition Shop\n}\n";
    let run = f5(
        &["query", "--write", edit, "-"],
        text.as_bytes(),
        &scratch.0,
    );
    assert_eq!(run.stdout, text.replace("old", "\"x y\""));
}

/// `grep`, `stats`, `graph` and `cleanup` take the partition from the
/// `partition` lines, as `query` does.
#[test]
fn every_reading_command_uses_the_partition_of_a_list() {
    let scratch = Scratch::new();
    let listed = "ltm pool blue {\n    partition Shop\n}\n\
                  ltm pool spare {\n    partition Shop\n}\n\
                  ltm virtual web {\n    partition Shop\n    pool blue\n}\n";
    let input = scratch.write("list.txt", listed.as_bytes());
    let run = |args: &[&str]| {
        let run = f5(args, b"", &scratch.0);
        assert_eq!(run.code, 0, "{args:?}: {}", run.stderr);
        assert!(!run.stdout.contains("/Common/"), "{args:?}: {}", run.stdout);
        run.stdout
    };
    assert!(run(&["grep", "--json", "/Shop/blue", &input]).contains("/Shop/web"));
    assert!(run(&["graph", "--seed", "/Shop/web", &input]).contains("/Shop/blue"));
    assert!(run(&["stats", "--json", &input]).contains("Shop"));
    let cleanup = run(&["cleanup", &input]);
    assert!(cleanup.contains("/Shop/spare"), "{cleanup}");
    assert!(!cleanup.contains("delete ltm pool /Shop/blue"), "{cleanup}");
}
