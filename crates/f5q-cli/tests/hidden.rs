// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! No answer shows a secret of a file, unless the user asks for it.

use std::process::{Command, Output};

const FILE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/secrets.conf");

fn run(args: &[&str]) -> Output {
    let output = Command::new(env!("CARGO_BIN_EXE_f5-query"))
        .args(args)
        .output();
    output.expect("f5-query starts")
}

fn text(args: &[&str]) -> String {
    let output = run(args);
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{args:?}: {error}");
    String::from_utf8(output.stdout).unwrap() + &error
}

#[test]
fn a_query_hides_each_secret_in_each_form() {
    let kinds = [
        ".ltm.monitor[]",
        ".ltm.profile[]",
        ".ltm.monitor[].password",
        ".sys.snmp",
        ".sys.snmp[]",
        ".auth[]",
        ".sys[]",
        ".net[]",
        ".ltm.virtual[] | refs(.)",
    ];
    for query in kinds {
        for form in ["--json", "--scf", "--table"] {
            let output = run(&["query", form, query, FILE]);
            let all = [output.stdout, output.stderr].concat();
            let all = String::from_utf8(all).unwrap();
            assert!(!all.contains("SENTINEL"), "{form} {query}: {all}");
        }
    }
}

#[test]
fn a_user_can_ask_for_the_secrets() {
    let query = ".ltm.monitor[] | .password";
    assert!(text(&["query", query, FILE]).contains("<REDACTED>"));
    let shown = text(&["query", "--show-secrets", query, FILE]);
    assert!(shown.contains("SENTINEL-monitor"), "{shown}");
}

#[test]
fn an_edit_does_not_lose_a_secret() {
    let set = r#".ltm.monitor["/Shop/m"].password = "fresh""#;
    let written = text(&["query", "--write", set, FILE]);
    assert!(written.contains("password fresh"), "{written}");
    // The other secrets of the file stay in the file.
    assert!(written.contains("bind-pw SENTINEL-bindpw"), "{written}");

    let shown = text(&["query", set, FILE]);
    assert!(shown.contains("-    password <REDACTED>"), "{shown}");
    assert!(shown.contains("+    password <REDACTED>"), "{shown}");
    assert!(
        !shown.contains("SENTINEL") && !shown.contains("fresh"),
        "{shown}"
    );

    let change = r#".ltm.monitor["/Shop/m"].password |= sub(., "$", "x")"#;
    let output = run(&["query", "--write", change, FILE]);
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(
        !output.status.success() && error.contains("--show-secrets"),
        "{error}"
    );
}

#[test]
fn redact_leaves_no_secret_and_names_the_places_to_check() {
    let all = text(&["redact", "--keep-ips", FILE]);
    assert!(!all.contains("SENTINEL"), "{all}");
    assert!(all.contains("before you share the output"), "{all}");
    assert!(all.contains("  ltm rule /Shop/r"), "{all}");
}
