// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! Engine-level tests for the forensic file builtins (`files` / `file` /
//! `glob` / `grep`) driven through `run_query` with a stub `files_reader`, so
//! the DSL surface is exercised without a real UCS archive.

use std::rc::Rc;

use f5q_query::eval::{FileOp, FilesReader};
use f5q_query::value::Value;
use f5q_query::{QueryOptions, run_query};

fn sources() -> Vec<(String, String)> {
    vec![(
        "file:///dev.ucs".to_owned(),
        "ltm pool /Common/p { }\n".to_owned(),
    )]
}

fn stub_reader() -> FilesReader {
    Rc::new(|_uri: &str, op: &FileOp| match op {
        FileOp::Inventory => Ok(Value::List(vec![
            Value::object([
                ("path".to_owned(), Value::Str("etc/passwd".to_owned())),
                ("size".to_owned(), Value::Int(60)),
                ("sha256".to_owned(), Value::Str("aa".to_owned())),
                ("is_text".to_owned(), Value::Bool(true)),
            ]),
            Value::object([
                (
                    "path".to_owned(),
                    Value::Str("root/.ssh/authorized_keys".to_owned()),
                ),
                ("size".to_owned(), Value::Int(40)),
                ("sha256".to_owned(), Value::Str("bb".to_owned())),
                ("is_text".to_owned(), Value::Bool(true)),
            ]),
        ])),
        FileOp::Content(p) => Ok(match p.as_str() {
            "etc/passwd" => Value::Str(
                "root:x:0:0::/root:/bin/bash\nbackdoor:x:0:0::/root:/bin/bash\n".to_owned(),
            ),
            "root/.ssh/authorized_keys" => Value::Str("ssh-rsa AAAA attacker\n".to_owned()),
            _ => Value::Null,
        }),
        FileOp::Exact(path) => {
            let (content, size, text) = match path.as_str() {
                "etc/passwd" => (
                    "root:x:0:0::/root:/bin/bash\nbackdoor:x:0:0::/root:/bin/bash\n",
                    60,
                    true,
                ),
                "root/.ssh/authorized_keys" => ("ssh-rsa AAAA attacker\n", 40, true),
                "etc/donor" => ("new\u{fffd}", 4, false),
                _ => return Ok(Value::Null),
            };
            Ok(Value::object([
                ("path".to_owned(), Value::Str(path.clone())),
                ("size".to_owned(), Value::Int(size)),
                ("sha256".to_owned(), Value::Str("cc".to_owned())),
                ("is_text".to_owned(), Value::Bool(text)),
                ("content".to_owned(), Value::Str(content.to_owned())),
            ]))
        }
    })
}

fn opts() -> QueryOptions {
    QueryOptions {
        files_reader: Some(stub_reader()),
        ..QueryOptions::default()
    }
}

fn run(q: &str) -> String {
    let r = run_query(q, &sources(), &opts()).expect("run");
    let vals = r.values_per_file[0].1.clone();
    f5q_query::jsonfmt::to_pretty(&Value::List(vals))
}

#[test]
fn files_lists_the_inventory() {
    let out = run("files");
    assert!(
        out.contains("etc/passwd") && out.contains("authorized_keys"),
        "inventory listed: {out}"
    );
}

#[test]
fn glob_filters_by_path() {
    let out = run(r#"glob("root/.ssh/*")"#);
    assert!(out.contains("authorized_keys"), "ssh key matched: {out}");
    assert!(
        !out.contains("etc/passwd"),
        "glob must not match passwd: {out}"
    );
}

#[test]
fn file_attaches_content() {
    let out = run(r#"file("etc/passwd") | .content"#);
    assert!(out.contains("backdoor"), "content attached: {out}");
}

#[test]
fn file_reads_explicit_lossy_members_without_expanding_discovery() {
    let out = run(r#"file("etc/donor") | .content"#);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&out).unwrap(),
        serde_json::json!(["new\u{fffd}"])
    );
    assert!(!run("files").contains("etc/donor"));
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&run(r#"file("donor")"#)).unwrap(),
        serde_json::json!([null])
    );
}

#[test]
fn grep_returns_matching_lines_scoped_by_glob() {
    let out = run(r#"grep("backdoor", "etc/passwd")"#);
    assert!(
        out.contains("\"line\"") && out.contains("backdoor"),
        "match row: {out}"
    );
    // The path glob scopes grep to passwd, not the authorized_keys file.
    assert!(!out.contains("attacker"), "grep scoped by path glob: {out}");
}

#[test]
fn file_builtins_error_without_a_reader() {
    // Default options have no files_reader → a clear, actionable error.
    let err = run_query("files", &sources(), &QueryOptions::default()).unwrap_err();
    assert!(
        err.to_string().contains("no UCS file reader"),
        "clear unwired error: {err}"
    );
}
