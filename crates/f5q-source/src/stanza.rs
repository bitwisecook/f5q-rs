// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! Configuration text for the objects of a device, with each field that a
//! query can name.

pub use bigip_conf::view_text::ViewText as Stanzas;
use bigip_conf::view_text::view_text;
use bigip_object::{Object, View};
use f5q_query::projection::fields_of;

#[must_use]
pub fn stanzas(view: &View) -> Stanzas {
    stanzas_of(view, |_| true)
}

/// The stanzas of the objects that `wanted` accepts.
#[must_use]
pub fn stanzas_of(view: &View, wanted: impl Fn(Object<'_>) -> bool) -> Stanzas {
    view_text(view, wanted, |kind, field| {
        fields_of(kind).contains_key(field)
    })
}

#[cfg(test)]
mod tests {
    use crate::canned;
    use serde_json::json;

    use super::*;

    const CHECKOUT: &str = include_str!("../../../fixtures/sources/checkout.conf");

    fn rest(kind: &str, item: &serde_json::Value) -> Stanzas {
        stanzas(&canned::rest(kind, item))
    }

    fn tmsh(kind: &str, text: &str) -> Stanzas {
        stanzas(&canned::tmsh(kind, text))
    }

    #[test]
    fn rest_gives_structure_to_the_fields_of_a_virtual_server() {
        let read = rest(
            "ltm virtual",
            &json!({
                "name": "web", "partition": "Shop", "fullPath": "/Shop/web",
                "destination": "/Shop/192.0.2.1:0", "source": "0.0.0.0/0", "enabled": true,
                "persist": [{ "name": "cookie", "partition": "Common", "tmDefault": "yes",
                    "nameReference": { "link": "https://localhost/x" } }],
                "sourceAddressTranslation": { "type": "snat", "pool": "/Common/out",
                    "poolReference": { "link": "https://localhost/y" } },
            }),
        );
        assert_eq!(
            read.text,
            "ltm virtual /Shop/web {\n    \
                 destination /Shop/192.0.2.1:0\n    \
                 persist {\n        /Common/cookie {\n            default yes\n        }\n    }\n    \
                 source 0.0.0.0/0\n    \
                 source-address-translation {\n        pool /Common/out\n        type snat\n    }\n\
             }\n"
        );
        assert!(read.left_out.is_empty(), "{:?}", read.left_out);
    }

    #[test]
    fn the_text_of_a_monitor_keeps_its_backslashes() {
        let read = rest(
            "ltm monitor http",
            &json!({ "name": "m", "fullPath": "/Common/m", "description": r"a\\d b",
                "recv": r"a\d+", "send": r#"GET /x\r\nHost: \"h\"\r\n"# }),
        );
        for line in [
            r#"description "a\d b""#,
            r#"recv "a\d+""#,
            r#"send "GET /x\r\nHost: \"h\"\r\n""#,
        ] {
            assert!(read.text.contains(line), "{line}: {}", read.text);
        }
    }

    #[test]
    fn the_lookup_of_a_node_is_written_if_it_has_a_name() {
        let node = |fqdn| json!({ "name": "n", "fullPath": "/Common/n", "fqdn": fqdn });
        let read = rest("ltm node", &node(json!({ "addressFamily": "ipv4" })));
        assert_eq!(read.text, "ltm node /Common/n {\n}\n");
        assert!(read.left_out.is_empty(), "{:?}", read.left_out);
        let read = rest("ltm node", &node(json!({ "tmName": "www.example.net" })));
        assert_eq!(
            read.text,
            "ltm node /Common/n {\n    fqdn {\n        name www.example.net\n    }\n}\n"
        );
        assert!(read.left_out.is_empty(), "{:?}", read.left_out);
    }

    #[test]
    fn a_member_keeps_only_the_state_that_a_user_gave_it() {
        let member = |session, state| {
            let item = json!({ "name": "p", "fullPath": "/Common/p", "membersReference": {
                "isSubcollection": true, "items": [{ "name": "a:80", "partition": "Common",
                    "fullPath": "/Common/a:80", "address": "192.0.2.1", "session": session,
                    "state": state }] } });
            rest("ltm pool", &item).text
        };
        let up = member("monitor-enabled", "up");
        assert!(!up.contains("session") && !up.contains("state"), "{up}");
        let down = member("user-disabled", "user-down");
        assert!(down.contains("session user-disabled\n"), "{down}");
        assert!(down.contains("state user-down\n"), "{down}");
    }

    #[test]
    fn a_rest_list_is_written_as_tmsh_writes_it() {
        let item = |controls| json!({ "name": "p", "fullPath": "/Common/p", "controls": controls });
        let read = rest("ltm policy", &item(json!(["forwarding", "asm"])));
        assert!(read.text.contains("    controls { forwarding asm }\n"));
        assert!(read.left_out.is_empty(), "{:?}", read.left_out);
        assert!(
            !rest("ltm policy", &item(json!([])))
                .text
                .contains("controls")
        );
    }

    #[test]
    fn tmsh_paths_become_full_and_defaults_are_left_out() {
        let read = tmsh(
            "ltm virtual",
            "ltm virtual Shop/web {\n    description \"see Common/doc\"\n    \
             enabled\n    ip-protocol tcp\n    persist {\n        Common/cookie {\n            \
             default yes\n        }\n    }\n    pool Shop/web\n    snatpool none\n}\n",
        );
        let words: Vec<_> = read.text.split_whitespace().collect();
        assert_eq!(
            words.join(" "),
            "ltm virtual /Shop/web { pool /Shop/web description \"see Common/doc\" \
             ip-protocol tcp persist { /Common/cookie { default yes } } }"
        );
    }

    #[test]
    fn a_word_with_quotes_reads_back_the_same() {
        let text = "a \"b\" {c} \\d; e";
        let item = json!({ "name": "p", "fullPath": "/Common/p", "description": text });
        let written = rest("ltm pool", &item).text;
        let read = bigip_conf_tree::objects::read_objects(
            &written,
            "/Common",
            &bigip_conf_tree::ltm::schema(),
        );
        assert!(read.complete);
        assert_eq!(
            read.inputs[0].words.get("description").map(|w| &**w),
            Some(text)
        );
    }

    #[test]
    fn an_archive_is_written_as_the_configuration_that_it_holds() {
        let view = canned::archive(CHECKOUT, "ltm virtual");
        let written = stanzas(&view);
        assert!(written.left_out.is_empty(), "{:?}", written.left_out);
        let again = canned::archive(&written.text, "ltm virtual");
        assert_eq!(view.objects().count(), again.objects().count());
        assert!(!view.observations().is_empty());
        for object in view.objects() {
            let same = again.get(object.reference()).unwrap();
            for (field, value) in object.values() {
                assert_eq!(
                    same.value(field),
                    Some(value),
                    "{} {field}",
                    object.reference()
                );
            }
        }
    }
}
