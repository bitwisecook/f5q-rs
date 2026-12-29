// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! Every command that reads a configuration reads a device and an estate too.
//! The saved configuration of the device gives the expected answers.

use std::path::PathBuf;
use std::process::Command;

use f5q_fixture::{CHECKOUT, CHECKOUT_REST, PASSWORD, USER, checkout_ucs, closed_port, https, ssh};
use serde_json::Value;

struct Estate {
    directory: PathBuf,
    _rest: https::Endpoint,
    _tmsh: ssh::Endpoint,
}

struct Run {
    stdout: String,
    stderr: String,
    code: i32,
}

impl Estate {
    /// `lb-a` over REST, `lb-b` over tmsh, and `lb-c` as an archive.
    fn start(name: &str, more: &str) -> Self {
        let directory = std::env::temp_dir().join(format!("f5q-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let (rest, tmsh) = (
            https::Endpoint::start(CHECKOUT_REST),
            ssh::Endpoint::start(),
        );
        let text = format!(
            "device lb-a -address 127.0.0.1 -labels {{user {USER} connect rest port {}}}\n\
             device lb-b -address 127.0.0.1 -labels {{user {USER} connect tmsh ssh-port {}}}\n\
             device lb-c -labels {{archive lb-c.ucs}}\n{more}",
            rest.port, tmsh.port,
        );
        std::fs::write(directory.join("shops.tcl"), text).unwrap();
        std::fs::write(directory.join("lb-c.ucs"), checkout_ucs()).unwrap();
        std::fs::write(directory.join("bigip.conf"), CHECKOUT).unwrap();
        Self {
            directory,
            _rest: rest,
            _tmsh: tmsh,
        }
    }

    fn run(&self, args: &[&str]) -> Run {
        let output = Command::new(env!("CARGO_BIN_EXE_f5-query"))
            .args(args)
            .args(["--insecure", "--no-prompt"])
            .current_dir(&self.directory)
            .env("F5_PASSWORD", PASSWORD)
            .env("XDG_CONFIG_HOME", &self.directory)
            .output()
            .unwrap();
        Run {
            stdout: String::from_utf8(output.stdout).unwrap(),
            stderr: String::from_utf8(output.stderr).unwrap(),
            code: output.status.code().unwrap(),
        }
    }

    fn json(&self, args: &[&str]) -> Value {
        let run = self.run(args);
        serde_json::from_str(&run.stdout)
            .unwrap_or_else(|error| panic!("{args:?}: {error}: {}{}", run.stdout, run.stderr))
    }
}

impl Drop for Estate {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

/// The names in `/Shop` under a key, whatever their place. The devices have
/// more objects in `/Common` than the saved configuration.
fn names(value: &Value, key: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut stack = vec![value];
    while let Some(value) = stack.pop() {
        match value {
            Value::Array(items) => stack.extend(items),
            Value::Object(fields) => {
                let name = fields.get(key).and_then(Value::as_str);
                found.extend(
                    name.filter(|name| name.contains("/Shop/"))
                        .map(str::to_owned),
                );
                stack.extend(fields.values());
            }
            _ => {}
        }
    }
    found.sort_unstable();
    found.dedup();
    found
}

#[test]
fn each_device_answers_as_its_saved_configuration() {
    let estate = Estate::start("verbs", "");
    for (args, key) in [
        (&["stats", "--json"][..], "identifier"),
        (&["grep", "--json", "/Shop/green"], "fullPath"),
        (&["graph", "--format", "json"], "identifier"),
        (
            &["explain", "--json", "virtual", "/Shop/checkout"],
            "target",
        ),
    ] {
        let expected = names(&estate.json(&[args, &["bigip.conf"]].concat()), key);
        assert!(!expected.is_empty(), "{args:?}");
        let answers = estate.json(&[args, &["estate:shops.tcl"]].concat());
        let answers = answers.as_array().unwrap();
        let uris: Vec<_> = answers.iter().map(|answer| &answer["uri"]).collect();
        assert_eq!(uris, ["bigip://lb-a", "bigip://lb-b", "bigip://lb-c"]);
        for answer in answers {
            let uri = &answer["uri"];
            assert_eq!(names(&answer["answer"], key), expected, "{args:?} {uri}");
        }
    }
}

/// The REST device has a fault in a persistence kind, and such a profile can
/// use an iRule or a pool.
#[test]
fn a_cleanup_needs_every_kind_that_can_use_a_candidate() {
    let estate = Estate::start("cleanup", "");
    let args = ["cleanup", "--json", "--no-keep-common", "estate:shops.tcl"];
    let answers = estate.json(&args);
    let answer = |place: usize| &answers[place]["answer"];
    assert_eq!(answer(0)["candidates"], serde_json::json!([]), "{answers}");
    assert_eq!(answer(1)["candidates"], serde_json::json!([]), "{answers}");
    assert_eq!(answers[2]["uri"], "bigip://lb-a");
    let why = answers[2]["error"].as_str().unwrap();
    assert!(why.contains("ltm persistence universal"), "{why}");
    let run = estate.run(&["cleanup", "estate:shops.tcl#lb-a"]);
    assert_eq!((run.code, run.stdout.as_str()), (2, ""), "{}", run.stderr);
}

/// A pool that only moved in the file is the same pool.
#[test]
fn a_diff_shows_objects_and_not_positions() {
    let estate = Estate::start("moved", "");
    let moved = format!("ltm pool /Shop/first {{ }}\n{CHECKOUT}");
    let moved = moved.replace("priority-group 10", "priority-group 20");
    std::fs::write(estate.directory.join("moved.conf"), moved).unwrap();
    let diff = estate.json(&["diff", "--json", "bigip.conf", "moved.conf"]);
    assert_eq!(names(&diff["added"], "fullPath"), ["/Shop/first"]);
    assert_eq!(names(&diff["modified"], "fullPath"), ["/Shop/blue"]);
}

#[test]
fn quotation_marks_are_no_difference() {
    let estate = Estate::start("quoted", "");
    for (name, port) in [("plain", "*:*"), ("quoted", "\"*:*\"")] {
        let text = format!("ltm monitor http /Shop/m {{\n    destination {port}\n}}\n");
        std::fs::write(estate.directory.join(name), text).unwrap();
    }
    let run = estate.run(&["diff", "plain", "quoted"]);
    assert_eq!(run.code, 0, "{}", run.stdout);
}

/// A device lists each address list and port list for `net` and for `security
/// firewall`. A file has them once.
#[test]
fn a_list_with_two_kinds_counts_once() {
    let list = |kind: &str, name: &str, field: &str, entry: &str| {
        let mut object = serde_json::json!({
            "kind": format!("tm:{kind}:{0}state", kind.rsplit(':').next().unwrap()),
            "name": name, "partition": "Shop", "fullPath": format!("/Shop/{name}"),
            "generation": 1,
        });
        object[field] = serde_json::json!([{ "name": entry }]);
        serde_json::json!([object])
    };
    let mut device: Value = serde_json::from_str(CHECKOUT_REST).unwrap();
    for module in ["net", "security:firewall"] {
        for (kind, name, field, entry) in [
            ("address-list", "clients", "addresses", "192.0.2.0/24"),
            ("port-list", "web", "ports", "80"),
        ] {
            let kind = format!("{module}:{kind}");
            device[kind.replace(':', "/")] = list(&kind, name, field, entry);
        }
    }
    let device = https::Endpoint::start(&device.to_string());
    let input = format!("rest://{USER}@127.0.0.1:{}", device.port);
    let estate = Estate::start("lists", "");
    let pulled = estate.json(&["stats", "--json", &input]).to_string();
    for name in ["/Shop/clients", "/Shop/web"] {
        let found = pulled.matches(&format!("\"{name}\"")).count();
        assert!(found <= 1, "{name}: {pulled}");
    }
    let lists = "net address-list /Shop/clients {\n    addresses {\n        192.0.2.0/24 { }\n    }\n}\n\
                 net port-list /Shop/web {\n    ports {\n        80 { }\n    }\n}\n";
    let saved = std::fs::read_to_string(estate.directory.join("bigip.conf")).unwrap();
    std::fs::write(estate.directory.join("lists.conf"), saved + lists).unwrap();
    let diff = estate.json(&["diff", "--json", "lists.conf", &input]);
    assert_eq!(diff["added"], serde_json::json!([]), "{diff}");
    assert_eq!(names(&diff, "fullPath"), [""; 0], "{diff}");
    let diff = estate.json(&["diff", "--json", "bigip.conf", &input]);
    let added = diff["added"].as_array().unwrap();
    assert_eq!(added.len(), 2, "{diff}");
}

#[test]
fn a_name_chooses_one_device_of_an_estate() {
    let estate = Estate::start("one", "");
    for name in ["lb-a", "lb-b", "lb-c"] {
        let input = format!("estate:shops.tcl#{name}");
        let diff = estate.json(&["diff", "--json", "bigip.conf", &input]);
        for change in ["added", "removed", "modified"] {
            assert_eq!(names(&diff[change], "fullPath"), [""; 0], "{name}: {diff}");
        }
    }
    // F5Q does not read a revocation list from a device, so it cannot compare it.
    let saved = std::fs::read_to_string(estate.directory.join("bigip.conf")).unwrap();
    let more = format!("sys file ssl-crl /Shop/crl {{ }}\n{saved}");
    std::fs::write(estate.directory.join("saved.conf"), more).unwrap();
    let run = estate.run(&["diff", "saved.conf", "estate:shops.tcl#lb-a"]);
    assert!(!run.stdout.contains("/Shop/crl"), "{}", run.stdout);
    let warning = run
        .stderr
        .lines()
        .find(|line| line.contains("not compared, because a device or a file does not give them"));
    assert!(
        warning.is_some_and(|line| line.contains("sys file ssl-crl")),
        "{}",
        run.stderr
    );
    let run = estate.run(&["diff", "bigip.conf", "estate:shops.tcl"]);
    assert_eq!(run.code, 2, "{}", run.stdout);
    assert!(run.stderr.contains("Add #NAME"), "{}", run.stderr);
    let run = estate.run(&["stats", "estate:shops.tcl#lb-x"]);
    assert!(
        run.stderr.contains("no BIG-IP device lb-x"),
        "{}",
        run.stderr
    );
}

#[test]
fn a_device_that_does_not_answer_is_named() {
    let more = format!(
        "device lb-d -address 127.0.0.1 -labels {{user {USER} connect rest port {}}}\n",
        closed_port()
    );
    let estate = Estate::start("fault", &more);
    let run = estate.run(&["stats", "estate:shops.tcl"]);
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert!(run.stdout.starts_with("# bigip://lb-a\n"), "{}", run.stdout);
    assert!(
        run.stdout.contains("# bigip://lb-d: not read: "),
        "{}",
        run.stdout
    );
    assert!(
        run.stderr.contains("bigip://lb-d is not in the answer"),
        "{}",
        run.stderr
    );
    let answers = estate.json(&["stats", "--json", "estate:shops.tcl"]);
    assert!(answers[3]["error"].is_string(), "{answers}");
}

#[test]
fn the_rules_of_each_device_can_be_extracted_and_checked() {
    let estate = Estate::start("rules", "");
    let run = estate.run(&["irule", "extract", "estate:shops.tcl#lb-a", "rules"]);
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert_eq!(
        std::fs::read_dir(estate.directory.join("rules"))
            .unwrap()
            .count(),
        1
    );
    let run = estate.run(&["irule", "lint", "--json", "estate:shops.tcl"]);
    assert!(run.code <= 1, "{}", run.stderr);
    let run = estate.run(&["convert", "scf2as3", "estate:shops.tcl#lb-b"]);
    assert_eq!(run.code, 0, "{}", run.stderr);
}

/// The blocks of an HTTP profile are one object in REST.
#[test]
fn the_blocks_of_an_http_profile_are_the_same_as_in_a_file() {
    let mut device: Value = serde_json::from_str(CHECKOUT_REST).unwrap();
    device["ltm/profile/http"] = serde_json::json!([{
        "kind": "tm:ltm:profile:http:httpstate",
        "name": "explicit", "partition": "Shop", "fullPath": "/Shop/explicit",
        "defaultsFrom": "/Common/http-explicit",
        "proxyType": "explicit",
        "explicitProxy": {
            "defaultConnectHandling": "deny",
            "dnsResolver": "/Shop/resolver",
            "dnsResolverReference": {
                "link": "https://localhost/mgmt/tm/net/dns-resolver/~Shop~resolver?ver=21.1.0.4"
            },
            "ipv6": "no", "routeDomain": "/Common/0", "tunnelName": "/Common/http-tunnel",
        },
    }]);
    let device = https::Endpoint::start(&device.to_string());
    let input = format!("rest://{USER}@127.0.0.1:{}", device.port);
    let estate = Estate::start("http", "");
    let profile = "ltm profile http /Shop/explicit {\n    app-service none\n    \
                   defaults-from /Common/http-explicit\n    explicit-proxy {\n        \
                   dns-resolver /Shop/resolver\n    }\n    proxy-type explicit\n}\n";
    let saved = std::fs::read_to_string(estate.directory.join("bigip.conf")).unwrap();
    std::fs::write(estate.directory.join("http.conf"), saved + profile).unwrap();
    let diff = estate.json(&["diff", "--json", "http.conf", &input]);
    assert_eq!(diff["modified"], serde_json::json!([]), "{diff}");
}
