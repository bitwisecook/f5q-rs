// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! Contract tests for the report's socket-free x509 feature graph.

mod common;

use f5q_query::Value;
use f5q_query::builtins::lookup;
use f5q_query::eval::{EvalContext, Root, evaluate};
use f5q_query::parser::parse_query;

fn evaluate_query(query: &str) -> Result<Vec<f5q_query::Value>, String> {
    let root = Root::json("x509-only.json", f5q_query::Value::Null);
    let mut context = EvalContext::new(root);
    let program = parse_query(query).map_err(|error| error.to_string())?;
    evaluate(&program, &mut context).map_err(|error| error.to_string())
}

#[test]
fn pure_x509_builtins_are_registered_without_network_probes() {
    for name in [
        "ucs_cert",
        "x509_parse",
        "x509_from_config",
        "x509_eq",
        "cert_load",
    ] {
        assert!(lookup(name).is_some(), "{name} must be available with x509");
    }
    #[cfg(not(feature = "probes"))]
    for name in [
        "dns",
        "rev_dns",
        "ping",
        "portping",
        "traceroute",
        "socket_get",
        "tls_handshake",
        "url_get",
        "url_head",
        "url_options",
        "url_post",
    ] {
        assert!(
            lookup(name).is_none(),
            "{name} must be absent without probes"
        );
    }
}

#[test]
fn cert_load_dispatches_to_the_real_x509_implementation() {
    let fixture = common::certificate();
    let query = format!(
        "cert_load({})",
        serde_json::to_string(&fixture.path).expect("fixture path is JSON-encodable")
    );
    let values = evaluate_query(&query).expect("valid PEM must load with x509 only");
    let Some(Value::Object(certificate)) = values.first() else {
        panic!("cert_load must return one certificate object: {values:?}");
    };
    let Some(Value::Str(subject)) = certificate.get("subject") else {
        panic!("cert_load subject is missing or not a string: {certificate:?}");
    };
    assert_eq!(subject, "CN=example.test,O=Example Corp,C=US");
    let Some(Value::Str(fingerprint)) = certificate.get("fingerprint_sha256") else {
        panic!("cert_load fingerprint is missing or not a string");
    };
    assert!(
        fingerprint == &fixture.fingerprint,
        "parsed fingerprint must match OpenSSL"
    );
    let Some(Value::Str(public_key)) = certificate.get("public_key_pem") else {
        panic!("cert_load public key is missing or not a string");
    };
    assert!(
        public_key == &fixture.public_key,
        "parsed public key must match OpenSSL"
    );
}

#[test]
fn x509_parse_dispatches_through_the_x509_only_registry() {
    let error = evaluate_query("x509_parse(\"not a certificate\")")
        .expect_err("invalid PEM must be rejected by x509_parse");
    assert!(
        error.starts_with("x509_parse: not a PEM certificate ("),
        "unexpected x509_parse error: {error}"
    );
}

#[test]
fn x509_projection_and_equality_dispatch_without_probes() {
    let values = evaluate_query(
        "x509_eq(\
            x509_from_config({fingerprint: \"AA:BB\", subject: \"CN=leaf\", issuer: \"CN=root\"}), \
            {fingerprint_sha256: \"AABB\"})",
    )
    .expect("x509 projection/equality must be available");
    assert_eq!(values.len(), 1);
    assert!(matches!(values.first(), Some(Value::Bool(true))));
}
