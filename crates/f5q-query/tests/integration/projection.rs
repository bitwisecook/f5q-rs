// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! End-to-end golden differential test for the query *projection* layer.
//!
//! The pipeline captured in `tests/fixtures/projection.json`
//! from the captured query DSL fixtures: build a BIG-IP
//! `Root` from the real fixture config, parse → evaluate against the
//! projected `Container` tree → `output::render`. For each `(query, mode)`
//! the Rust output (or error message) must match the golden byte-for-byte.
//! Self-contained — no external reference at test time; the `bigip.conf` fixture is
//! embedded via `include_str!`.

use f5q_query::eval::{EvalContext, Root, evaluate};
use f5q_query::output::render;
use f5q_query::parser::parse_query;
use f5q_query::view::unmerged_definitions;
use f5q_query::{QueryOptions, run_query};
use serde_json::Value as J;

/// The same fixture the generator reads.
const FIXTURE: &str =
    include_str!("../../../../../bigip-conf-rs/crates/bigip-conf/tests/fixtures/bigip.conf");

fn run(query: &str, mode: &str) -> Result<String, String> {
    let root = Root::bigip("bigip.conf", FIXTURE.to_owned(), "Common");
    let mut ctx = EvalContext::new(root);
    let prog = parse_query(query).map_err(|e| e.to_string())?;
    let values = evaluate(&prog, &mut ctx).map_err(|e| e.to_string())?;
    render(&values, mode).map_err(|e| e.to_string())
}

#[test]
fn projection() {
    let raw = include_str!("../fixtures/projection.json");
    let cases: J = serde_json::from_str(raw).expect("fixture is valid JSON");
    let cases = cases.as_array().expect("fixture is an array");
    assert!(!cases.is_empty(), "fixture is empty");

    let mut failures = Vec::new();
    for case in cases {
        let query = case["query"].as_str().unwrap();
        let mode = case["mode"].as_str().unwrap();
        let kind = case["kind"].as_str().unwrap();
        let expected = case["output"].as_str().unwrap();
        let got = run(query, mode);
        let ok = match (kind, &got) {
            ("ok", Ok(out)) => out == expected,
            ("err", Err(msg)) => msg == expected,
            _ => false,
        };
        if !ok {
            failures.push(format!(
                "query={query:?} mode={mode} kind={kind}\n  expected: {expected:?}\n  got:      {got:?}"
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "{} / {} projection cases mismatched:\n{}",
        failures.len(),
        cases.len(),
        failures.join("\n")
    );
}

/// The reader merges two definitions where the rule of BIG-IP is known.
#[test]
fn the_definitions_of_an_object_are_merged() {
    let values = |text: &str, query: &str| -> J {
        let root = Root::bigip("bigip.conf", text.to_owned(), "Common");
        let values = evaluate(&parse_query(query).unwrap(), &mut EvalContext::new(root)).unwrap();
        serde_json::from_str(&render(&values, "json").unwrap()).unwrap()
    };
    let pools = "ltm pool /Common/p {\n    description one\n    monitor /Common/a\n}\n\
                 ltm pool /Common/p {\n    description two\n    slow-ramp-time 5\n}\n";
    let query = r#"[.ltm.pool[] | [.description, .monitor, ."slow-ramp-time"]]"#;
    let merged = serde_json::json!([[["two", "/Common/a", "5"]]]);
    assert_eq!(values(pools, query), merged);
    assert!(unmerged_definitions(pools).is_empty());

    let rules = "ltm rule /Common/r {\nwhen HTTP_REQUEST { }\n}\n\
                 ltm rule /Common/r {\nwhen CLIENT_ACCEPTED { }\n}\n";
    let first = serde_json::json!([["when HTTP_REQUEST { }"]]);
    assert_eq!(values(rules, "[.ltm.rule[] | .body]"), first);
    assert_eq!(unmerged_definitions(rules), ["ltm rule /Common/r"]);
}

#[test]
fn an_edit_of_an_object_with_two_definitions_is_refused() {
    let text = "ltm pool /Common/p {\n    description one\n}\nltm pool /Common/q {\n    description q\n}\n\
                ltm pool /Common/p {\n    description two\n}\n";
    let edit = |target: &str| {
        let query = format!(r#".ltm.pool{target} = "new""#);
        let sources = [("bigip.conf".to_owned(), text.to_owned())];
        run_query(&query, &sources, &QueryOptions::default())
    };
    let error = edit(r#"["/Common/p"].description"#)
        .err()
        .unwrap()
        .to_string();
    assert!(
        error.contains("more than one definition of ltm pool /Common/p"),
        "{error}"
    );
    assert!(edit(r#"["/Common/q"].description"#).is_ok());
}

/// The members of both definitions are there, and none has the place of
/// another.
#[test]
fn an_edit_of_a_merged_member_changes_nothing_else() {
    let member = |name: &str| {
        format!(
            "ltm pool /Common/p {{\n    members {{\n        /Common/{name}:80 {{\n            \
             address 192.0.2.1\n            description {name}\n        }}\n    }}\n}}\n"
        )
    };
    let text = member("b") + &member("a");
    let run = |query: &str| {
        let sources = [("bigip.conf".to_owned(), text.clone())];
        run_query(query, &sources, &QueryOptions::default())
    };
    assert!(run(".ltm.pool[].members[] | .description").is_ok());
    let edit = r#"(.ltm.pool[].members[] | select(.description == "a")).description = "new""#;
    let error = run(edit).err().map(|error| error.to_string());
    assert!(error.is_some(), "the edit has no place");
}
