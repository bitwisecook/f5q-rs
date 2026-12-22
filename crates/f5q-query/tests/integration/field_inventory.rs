// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! The fields of every projected kind, before the projection moves to adaptor
//! views.
//!
//! `field-inventory.json` holds two records:
//!
//! - `absent`: each kind projected from an empty stanza, which gives its field
//!   list and what a query returns for a field the text does not state.
//! - `stated`: for the committed configurations, the fields of each object that
//!   differ from its `absent` record.
//!
//! Run with `F5Q_BLESS=1` to rewrite the file, then review the diff.

use bigip_conf::parser::parse_bigip_conf;
use f5q_query::eval::{EvalContext, Root, evaluate};
use f5q_query::output::render;
use f5q_query::parser::parse_query;
use serde_json::{Map, Value, json};

const ABSENT: &str = include_str!("../../../../fixtures/sources/absent.conf");

macro_rules! fixture {
    ($path:literal) => {
        ($path, include_str!(concat!("../../../../fixtures/", $path)))
    };
}

const STATED: &[(&str, &str)] = &[
    fixture!("sources/checkout.conf"),
    fixture!("bigip/bigip.conf"),
    fixture!("bigip/bigip_base.conf"),
    fixture!("for_f5_query/ltm.conf"),
    fixture!("for_f5_query/gtm.conf"),
    fixture!("for_f5_query/apm.conf"),
    fixture!("for_f5_query/sysadmin/lab_localhost.conf"),
    fixture!("for_f5_query/sysadmin/lab_platform.conf"),
    fixture!("for_f5_query/multitier/tier1-ltm-ha.conf"),
];

/// The 54 labels the DSL exposed when this inventory was taken. A label that
/// goes away fails the capture.
const LABELS: &[(&str, &[&str])] = &[
    (
        "ltm",
        &[
            "virtual",
            "virtual-address",
            "pool",
            "node",
            "rule",
            "profile",
            "monitor",
            "persistence",
            "snatpool",
            "policy",
            "data-group",
            "snat-translation",
        ],
    ),
    (
        "net",
        &[
            "route",
            "vlan",
            "self",
            "route-domain",
            "port-list",
            "interface",
            "dns-resolver",
            "tunnel",
            "stp",
        ],
    ),
    (
        "sys",
        &[
            "dns",
            "ntp",
            "snmp",
            "global-settings",
            "provision",
            "folder",
            "file-ssl-cert",
            "file-ssl-key",
            "management-route",
        ],
    ),
    (
        "cm",
        &[
            "cert",
            "key",
            "device",
            "device-group",
            "traffic-group",
            "trust-domain",
            "ha-group",
        ],
    ),
    (
        "gtm",
        &["datacenter", "server", "pool", "wideip", "listener"],
    ),
    (
        "apm",
        &[
            "access-policy",
            "policy-item",
            "policy-agent",
            "customization-source",
            "oauth-db-instance",
            "default-report",
        ],
    ),
    (
        "security",
        &[
            "firewall-policy",
            "firewall-rule-list",
            "firewall-address-list",
            "firewall-port-list",
            "nat-policy",
            "nat-source-translation",
        ],
    ),
];

fn objects(source: &str, module: &str, label: &str) -> Vec<Value> {
    let query = format!(".{module}[\"{label}\"][]");
    let root = Root::bigip(
        "fixture.conf",
        source.to_owned(),
        parse_bigip_conf(source, "Common"),
    );
    let values = evaluate(&parse_query(&query).unwrap(), &mut EvalContext::new(root))
        .unwrap_or_else(|error| panic!("{query}: {error}"));
    serde_json::from_str(&render(&values, "json").unwrap()).unwrap()
}

fn fields(object: &Value) -> &Map<String, Value> {
    object["fields"].as_object().expect("projected object")
}

fn capture() -> Value {
    let mut absent = Map::new();
    let mut stated: Map<String, Value> = STATED
        .iter()
        .map(|(path, _)| ((*path).to_owned(), json!([])))
        .collect();
    for (module, labels) in LABELS {
        for label in *labels {
            let empty = objects(ABSENT, module, label);
            let [empty] = empty.as_slice() else {
                panic!("absent.conf needs exactly one {module} {label}");
            };
            absent.insert(format!("{module}.{label}"), empty.clone());
            for (path, source) in STATED {
                for object in objects(source, module, label) {
                    assert!(
                        fields(&object).keys().eq(fields(empty).keys()),
                        "{path}: {module} {label} has a field list of its own"
                    );
                    let set: Map<String, Value> = fields(&object)
                        .iter()
                        .filter(|(name, value)| fields(empty)[*name] != **value)
                        .map(|(name, value)| (name.clone(), value.clone()))
                        .collect();
                    stated[*path].as_array_mut().unwrap().push(json!({
                        "kind": object["kind"],
                        "full-path": object["full-path"],
                        "fields": set,
                    }));
                }
            }
        }
    }
    json!({ "absent": absent, "stated": stated })
}

#[test]
fn every_field_of_every_kind_matches_the_inventory() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/field-inventory.json"
    );
    let captured = serde_json::to_string_pretty(&capture()).unwrap() + "\n";
    if std::env::var_os("F5Q_BLESS").is_some() {
        std::fs::write(path, &captured).unwrap();
    }
    let expected = std::fs::read_to_string(path).expect("field-inventory.json");
    if let Some((line, (got, want))) = captured
        .lines()
        .zip(expected.lines())
        .enumerate()
        .find(|(_, (got, want))| got != want)
    {
        panic!(
            "field-inventory.json:{}: expected {want}, got {got}",
            line + 1
        );
    }
    assert_eq!(captured.len(), expected.len());
}
