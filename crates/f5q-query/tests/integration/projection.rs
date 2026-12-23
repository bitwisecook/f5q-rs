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

#[test]
fn the_first_definition_of_an_object_counts_whole() {
    let text = "ltm pool /Common/p {\n    description one\n    monitor /Common/a\n}\n\
                ltm pool /Common/p {\n    description two\n    slow-ramp-time 5\n}\n";
    let root = Root::bigip("bigip.conf", text.to_owned(), "Common");
    let query = r#"[.ltm.pool[] | [.description, .monitor, ."slow-ramp-time"]]"#;
    let values = evaluate(&parse_query(query).unwrap(), &mut EvalContext::new(root)).unwrap();
    let output: J = serde_json::from_str(&render(&values, "json").unwrap()).unwrap();
    assert_eq!(output, serde_json::json!([[["one", "/Common/a", ""]]]));
}
