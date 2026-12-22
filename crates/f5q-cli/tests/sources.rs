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

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::{Value, json};

const CHECKOUT: &str = include_str!("../../../fixtures/sources/checkout.conf");
const CHECKOUT_REST: &str = include_str!("../../../fixtures/sources/checkout.json");
const TMSH_VIRTUAL: &str = include_str!("../../../fixtures/sources/tmsh-list-virtual.txt");
const USER: &str = "reader";
const PASSWORD: &str = "fixture";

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
    archive("config/bigip.conf", CHECKOUT)
}

/// A gzip tar with one member, which is the form of a UCS and of a `QKView`.
fn archive(member: &str, text: &str) -> Vec<u8> {
    let gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    let mut archive = tar::Builder::new(gzip);
    let mut header = tar::Header::new_gnu();
    header.set_size(text.len() as u64);
    header.set_mode(0o644);
    archive
        .append_data(&mut header, member, text.as_bytes())
        .unwrap();
    archive.into_inner().unwrap().finish().unwrap()
}

/// `tmsh list <type> <path>` over the checkout configuration.
fn tmsh_list(command: &str) -> Result<String, String> {
    let target = command.strip_prefix("tmsh list ").expect("tmsh list");
    let header = format!("{target} {{");
    let start = CHECKOUT
        .match_indices(&header)
        .map(|(at, _)| at)
        .find(|&at| CHECKOUT[..at].ends_with('\n'));
    let Some(start) = start else {
        let path = target.rsplit(' ').next().unwrap();
        return Err(format!(
            "01020036:3: The requested object ({path}) was not found."
        ));
    };
    let mut depth = 0;
    let stanza = CHECKOUT[start..].split_inclusive('\n').take_while(|line| {
        let open = depth > 0 || line.starts_with(&header);
        depth += line.matches('{').count();
        depth -= line.matches('}').count();
        open
    });
    Ok(stanza.collect())
}

// Archive

#[test]
fn scf_ucs_and_qkview_answer_every_query_alike() {
    let scratch = Scratch::new();
    let scf = scratch.write("bigip.conf", CHECKOUT.as_bytes());
    let archive = checkout_ucs();
    let ucs = scratch.write("bigip.ucs", &archive);
    let qkview = scratch.write("bigip.qkview", &archive);
    let expected = answers(&scf, b"");
    check_golden("text.json", &expected);
    for (input, stdin) in [
        (ucs.as_str(), &b""[..]),
        (&qkview, b""),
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
    assert_eq!(
        run("sample-encrypted.ucs", Some("correct horse battery staple")),
        plain
    );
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

/// The file of a partition gives no partition to a name without one.
#[test]
fn an_unqualified_name_in_a_partition_file_is_read_as_common() {
    let scratch = Scratch::new();
    let member = "config/partitions/Shop/bigip.conf";
    let ucs = scratch.write("bigip.ucs", &archive(member, "ltm pool bare { }\n"));
    let query = ".ltm.pool[].\"full-path\"";
    let run = f5(&["query", "--raw", query, &ucs], b"", &scratch.0);
    assert_eq!((run.code, run.stdout.as_str()), (0, "/Common/bare\n"));
    let shop = format!("{ucs}=Shop");
    let args = ["query", "--raw", "--partition", &shop, query, &ucs];
    let run = f5(&args, b"", &scratch.0);
    assert_eq!((run.code, run.stdout.as_str()), (0, "/Shop/bare\n"));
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

// iControl REST

fn rest(endpoint: &https::Endpoint, args: &[&str]) -> Run {
    let port = endpoint.port.to_string();
    let mut args = args.to_vec();
    args.extend(["--host", "127.0.0.1", "--port", &port, "--user", USER]);
    args.extend(["--insecure", "--no-prompt"]);
    f5(&args, b"", &Scratch::new().0)
}

#[test]
fn rest_objects_answer_queries_only_after_pull_renders_them_as_text() {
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
                "GET /mgmt/tm/{collection}/{}",
                path.replace('/', "~")
            ));
        }
    }
    assert_eq!(endpoint.requests(), requests);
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
    assert!(run.stderr.contains("404"), "{}", run.stderr);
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

// tmsh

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
        let before = device.commands().len();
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
        assert_eq!(device.commands().len() - before, saves, "{format}");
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
