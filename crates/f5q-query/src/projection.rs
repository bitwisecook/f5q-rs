// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! Lazy projection of the objects that the adaptor reads.
//!
//! Turns the objects of a [`Root`] into a navigable tree of
//! [`Container`]s. The synthetic `<root>` container holds one child per
//! module (`ltm`, …); each module container holds one child per kind
//! (`ltm virtual`, `ltm pool`, …); each kind container projects its
//! objects into [`ObjectRef`]s. Everything is lazy: a kind's objects only
//! materialise when navigated into, and the resulting refs are memoised on
//! `Root.object_cache` keyed by `(kind, full_path)`.
//!
//! Seven modules carry a projection — `ltm`, `net`, `sys`, `cm`, `gtm`,
//! `apm`, `security` — and the `PROJECTIONS` table below is the
//! contract for which kinds are navigable: a kind absent from the table is
//! absent from the DSL, and the module container reports `no entry`. The
//! remaining modules in `MODULE_NAMES` appear at the root with no kinds.
//!
//! Each object's top-level scalar properties get a `field_slot` (the byte
//! range of the value half) so the edit-plan engine can rewrite a single
//! property in place; pool members get theirs from `pool_member_slots`.
//! `stanza_slot` is populated from each object's span so `--scf` / auto output matches the canonical layout.
//! The synthesised `ltm rule .refs` sub-object is built by
//! `rule_refs_value`.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::rc::Rc;

use bigip_conf_tree::parser::helpers::{
    Property, parse_keyed_block_entries_with_offsets, parse_properties_with_spans,
};
use bigip_conf_tree::value::{
    Destination, IPAddress, MonitorExpression, Network, PersistenceAttachment, ProfileAttachment,
    try_parse_address,
};
use bigip_object::View;
use indexmap::IndexMap;

use crate::errors::QueryError;
use crate::eval::Root;
use crate::facts::{Content, Fact, Facts, FieldStatus};
use crate::objects::{Found, Objects, Provenance};
use crate::value::{FieldSlot, ObjectRef, PathRef, Value};

// Container

/// A navigable namespace / kind container projected from a `BigipConfig`
///
/// `kind` carries either a module name (`"ltm"`), the synthetic
/// `"<root>"`, or a full TMSH module+type (`"ltm virtual"`). Entries are
/// built lazily on first access and cached.
pub struct Container {
    pub kind: String,
    pub root: Rc<Root>,
    entries: RefCell<Option<IndexMap<String, Value>>>,
}

impl std::fmt::Debug for Container {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Container")
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

impl Container {
    fn new(kind: impl Into<String>, root: Rc<Root>) -> Rc<Self> {
        Rc::new(Container {
            kind: kind.into(),
            root,
            entries: RefCell::new(None),
        })
    }

    /// The lazily-built entry map. Keys are the user-visible identifiers —
    /// full-paths for object kinds, plain TMSH type names for module
    /// namespaces.
    #[must_use]
    pub fn entries(&self) -> IndexMap<String, Value> {
        if self.entries.borrow().is_none() {
            let built = build_entries(self);
            *self.entries.borrow_mut() = Some(built);
        }
        self.entries.borrow().clone().unwrap_or_default()
    }

    /// Look up *key* in this container's entries, with partition shorthand
    /// (`<name>` -> `/Common/<name>`).
    ///
    /// # Errors
    /// Returns an eval error for a missing or ambiguous entry.
    pub fn lookup(&self, key: &str) -> Result<Value, QueryError> {
        let ents = self.entries();
        if let Some(v) = ents.get(key) {
            return Ok(v.clone());
        }
        if self.is_object_kind() && !key.starts_with('/') {
            let full = format!("/Common/{key}");
            let suffix = format!("/{key}");
            let matches: Vec<&String> = ents.keys().filter(|k| k.ends_with(&suffix)).collect();
            if let Some(v) = ents.get(&full) {
                return Ok(v.clone());
            }
            if matches.len() == 1 {
                return Ok(ents[matches[0]].clone());
            }
            if matches.len() > 1 {
                return Err(QueryError::eval(format!(
                    "{}: name {} is ambiguous ({} matches; use a full path)",
                    self.kind,
                    crate::eval::pyr_pub(key),
                    matches.len()
                )));
            }
        }
        Err(QueryError::eval(format!(
            "{}: no entry {}",
            self.kind,
            crate::eval::pyr_pub(key)
        )))
    }

    /// Keys matching *pattern* (regex search).
    ///
    /// # Errors
    /// Returns an eval error if the pattern fails the shared regex guard.
    pub fn regex_keys(&self, pattern: &str) -> Result<Vec<String>, QueryError> {
        let rx = crate::builtins::safe_regex_compile(pattern, "regex subscript")
            .map_err(crate::eval::eval_from_builtin_pub)?;
        Ok(self
            .entries()
            .keys()
            .filter(|k| rx.is_match(k))
            .cloned()
            .collect())
    }

    fn is_object_kind(&self) -> bool {
        self.kind.contains(' ')
    }
}

// Public entry point

/// Return the synthetic top-level container or external JSON.
#[must_use]
pub fn root_container(root: &Rc<Root>) -> Value {
    if let Some(v) = &root.json_value {
        return v.clone();
    }
    Value::Container(Container::new("<root>", Rc::clone(root)))
}

// Module / kind tables

/// The module names exposed at `<root>`.
const MODULE_NAMES: &[&str] = &[
    "ltm",
    "net",
    "sys",
    "cm",
    "gtm",
    "apm",
    "security",
    "pem",
    "auth",
    "vcmp",
    "cli",
    "api-protection",
    "asm",
    "ilx",
    "wom",
    "analytics",
];

/// How a kind looks to a query.
struct Projection {
    /// The tmsh kind, or the start of the kinds of a family such as
    /// `ltm monitor`. A [`PathRef`] names its target with it.
    kind: &'static str,
    /// The name in the container of the module, such as `route-domain` in
    /// `.net["route-domain"]`. It does not follow from the kind: `apm policy
    /// access-policy` is `access-policy`.
    label: &'static str,
    /// The fields after `name` and `full-path`.
    rows: &'static [Row],
}

/// Every projected kind, by module. A kind that is not here is not navigable:
/// the container of its module reports `no entry`.
const PROJECTIONS: &[Projection] = &[
    Projection {
        kind: "ltm virtual",
        label: "virtual",
        rows: &[
            With("destination", destination),
            Path("pool", "ltm pool"),
            Paths("rules", "ltm rule"),
            ListWith("profiles", attached_profiles),
            ListWith("persist", attached_persistence),
            ListWith("policies", attached_policies),
            With("snatpool", snat_pool),
            With("source-address-translation", translation),
            Words(&[
                "description",
                "mask",
                "source",
                "ip-protocol",
                "connection-limit",
                "rate-limit",
                "rate-limit-mode",
                "rate-limit-dst-mask",
                "rate-limit-src-mask",
                "auto-lasthop",
                "translate-address",
                "translate-port",
            ]),
            State,
            Words(&[
                "address-status",
                "auto-discovery",
                "cmp-enabled",
                "eviction-protected",
            ]),
            Flag("dhcp-relay"),
            Flag("internal"),
            Flag("ip-forward"),
            Flag("l2-forward"),
            Flag("reject"),
            Words(&[
                "nat64",
                "gtm-score",
                "mirror",
                "service-down-immediate-action",
                "source-port",
                "serverssl-use-sni",
            ]),
            Path("rate-class", "ltm rate-class"),
            Path("per-flow-request-access-policy", "apm policy access-policy"),
            Path("transparent-nexthop", "net vlan"),
            Paths("vlans", "net vlan"),
            Flag("vlans-disabled"),
            Flag("vlans-enabled"),
            Path("fallback-persistence", "ltm persistence"),
            Path("last-hop-pool", "ltm pool"),
            Words(&[
                "fw-enforced-policy",
                "fw-staged-policy",
                "flow-eviction-policy",
                "service-policy",
            ]),
            Paths("auth", "ltm profile"),
            List("traffic-classes"),
            Paths("clone-pools", "ltm pool"),
        ],
    },
    Projection {
        kind: "ltm virtual-address",
        label: "virtual-address",
        rows: &[
            With("address", address),
            Words(&[
                "mask",
                "arp",
                "icmp-echo",
                "auto-delete",
                "connection-limit",
            ]),
            Path("traffic-group", "cm traffic-group"),
            Words(&[
                "inherited-traffic-group",
                "route-advertisement",
                "server-scope",
                "spanning",
                "unit",
                "description",
            ]),
            State,
            Words(&["floating", "traffic-group-restored"]),
        ],
    },
    Projection {
        kind: "ltm pool",
        label: "pool",
        rows: &[
            With("module", module),
            With("monitor", monitor),
            Words(&["load-balancing-mode"]),
            ListWith("members", pool_members),
            Words(&[
                "description",
                "min-active-members",
                "min-up-members",
                "service-down-action",
                "slow-ramp-time",
                "allow-snat",
                "allow-nat",
                "reselect-tries",
                "queue-depth-limit",
                "queue-time-limit",
                "connection-limit",
                "rate-limit",
                "ratio",
                "down-interval",
                "interval",
                "min-up-members-action",
                "min-up-members-checking",
                "ip-tos-to-client",
                "ip-tos-to-server",
                "link-qos-to-client",
                "link-qos-to-server",
                "gateway-failsafe-device",
                "ignore-persisted-weight",
                "inherit-profile",
                "queue-on-connection-limit",
                "address-family",
                "autopopulate",
            ]),
            Paths("profiles", "ltm profile"),
        ],
    },
    Projection {
        kind: "ltm node",
        label: "node",
        rows: &[
            With("address", address),
            Words(&["description"]),
            With("monitor", monitor),
            State,
            Words(&["connection-limit", "rate-limit", "ratio"]),
            With("fqdn", fqdn),
        ],
    },
    Projection {
        kind: "ltm rule",
        label: "rule",
        rows: &[With("body", code), Words(&["description"]), Refs],
    },
    Projection {
        kind: "ltm profile",
        label: "profile",
        rows: &[
            With("type", profile_type),
            Path("defaults-from", "ltm profile"),
            Words(&[
                "description",
                "idle-timeout",
                "insert-xforwarded-for",
                "request-chunking",
                "response-chunking",
                "lws-max-columns",
                "lws-separator",
                "server-agent-name",
                "via-request",
                "via-response",
                "ciphers",
            ]),
            Path("cipher-group", "ltm cipher group"),
            Path("cert", "sys file ssl-cert"),
            Path("key", "sys file ssl-key"),
            Path("chain", "sys file ssl-cert"),
            Path("ca-file", "sys file ssl-cert"),
            Words(&[
                "crl-file",
                "cert-extension-includes",
                "options",
                "peer-cert-mode",
                "sni-default",
                "sni-require",
                "server-name",
                "renegotiation",
                "secure-renegotiation",
            ]),
            Path("proxy-ca-cert", "sys file ssl-cert"),
            Path("proxy-ca-key", "sys file ssl-key"),
            Words(&[
                "keep-alive-interval",
                "ip-tos-to-client",
                "ip-tos-to-server",
                "link-qos-to-client",
                "link-qos-to-server",
                "nagle",
                "reset-on-timeout",
                "send-buffer-size",
                "receive-window-size",
                "proxy-buffer-low",
                "proxy-buffer-high",
                "pva-acceleration",
                "pva-dynamic-client-packets",
                "pva-dynamic-server-packets",
                "loose-close",
                "loose-initialization",
                "datagram-load-balancing",
                "allow-no-payload",
                "source-mask",
                "idle-timeout-override",
                "max-age",
                "max-reuse",
                "max-size",
                "source",
                "target",
            ]),
            Path("pool", "ltm pool"),
            Words(&[
                "collected-stats-internal-logging",
                "collected-stats-external-logging",
            ]),
            Path("publisher", "sys log-config publisher"),
            Words(&[
                "maximum-bytes",
                "maximum-entries",
                "maximum-non-json-bytes",
                "max-buffered-msg-bytes",
                "max-field-name-size",
            ]),
        ],
    },
    Projection {
        kind: "ltm monitor",
        label: "monitor",
        rows: &[
            With("type", last_word),
            Words(&[
                "description",
                "interval",
                "timeout",
                "destination",
                "send",
                "recv",
                "recv-disable",
                "username",
                "password",
                "base",
                "filter",
                "count",
                "database",
                "args",
                "run",
                "adaptive",
                "adaptive-divergence-type",
                "adaptive-divergence-value",
                "adaptive-limit",
                "adaptive-sampling-timespan",
                "transparent",
                "reverse",
                "manual-resume",
                "ignore-down-response",
                "ip-dscp",
                "up-interval",
                "time-until-up",
                "cipherlist",
            ]),
            Path("cert", "sys file ssl-cert"),
            Path("key", "sys file ssl-key"),
            Words(&[
                "compatibility",
                "community",
                "version",
                "agent-type",
                "cpu-coefficient",
                "cpu-threshold",
                "disk-coefficient",
                "disk-threshold",
                "memory-coefficient",
                "memory-threshold",
                "headers",
                "request",
                "response",
                "mode",
                "alias-address",
                "alias-service-port",
            ]),
            Path("defaults-from", "ltm monitor"),
        ],
    },
    Projection {
        kind: "ltm persistence",
        label: "persistence",
        rows: &[
            With("type", last_word),
            Path("defaults-from", "ltm persistence"),
            Words(&[
                "description",
                "timeout",
                "match-across-pools",
                "match-across-services",
                "match-across-virtuals",
                "mirror",
                "override-connection-limit",
                "always-send",
                "cookie-name",
                "cookie-encryption",
                "cookie-encryption-passphrase",
                "httponly",
                "secure",
                "expiration",
                "method",
                "hash-length",
                "hash-offset",
                "mcp-encryption-passphrase",
            ]),
        ],
    },
    Projection {
        kind: "ltm snatpool",
        label: "snatpool",
        rows: &[List("members"), Words(&["description"])],
    },
    Projection {
        kind: "ltm policy",
        label: "policy",
        rows: &[
            With("strategy", strategy),
            List("controls"),
            List("requires"),
            ListWith("rules", policy_rules),
            Words(&["description", "status", "last-modified"]),
        ],
    },
    Projection {
        kind: "ltm data-group",
        label: "data-group",
        rows: &[
            Words(&["type"]),
            With("kind", data_group_kind),
            List("records"),
            Words(&["description"]),
        ],
    },
    Projection {
        kind: "ltm snat-translation",
        label: "snat-translation",
        rows: &[
            Words(&["address", "description"]),
            Path("traffic-group", "cm traffic-group"),
            Words(&[
                "inherited-traffic-group",
                "connection-limit",
                "ip-idle-timeout",
                "tcp-idle-timeout",
                "udp-idle-timeout",
            ]),
            State,
        ],
    },
    Projection {
        kind: "net route",
        label: "route",
        rows: &[
            With("network", network),
            With("is-default-route", is_default_route),
            With("gw", gateway),
            Path("pool", "ltm pool"),
            Path("interface", "net vlan"),
            Flag("blackhole"),
            Words(&["mtu", "description"]),
        ],
    },
    Projection {
        kind: "net vlan",
        label: "vlan",
        rows: &[
            Number("tag"),
            Paths("interfaces", "net interface"),
            Words(&[
                "description",
                "mtu",
                "cmp-hash",
                "failsafe",
                "failsafe-action",
                "failsafe-timeout",
                "fwd-mode",
                "hardware-syncookie",
                "learning",
                "tag-mode",
                "virtual-wire",
                "auto-lasthop",
                "source-check",
                "source-checking",
                "syn-flood-rate-limit",
                "syncache-threshold",
                "service-policy",
            ]),
        ],
    },
    Projection {
        kind: "net self",
        label: "self",
        rows: &[
            With("address", self_address),
            Path("vlan", "net vlan"),
            Path("traffic-group", "cm traffic-group"),
            List("allow-service"),
            Words(&[
                "description",
                "floating",
                "unit",
                "service-policy",
                "fw-enforced-policy",
                "fw-staged-policy",
                "inherited-traffic-group",
                "address-source",
            ]),
        ],
    },
    Projection {
        kind: "net route-domain",
        label: "route-domain",
        rows: &[
            Number("id"),
            Paths("vlans", "net vlan"),
            Words(&["description"]),
            Path("parent", "net route-domain"),
            Words(&[
                "strict",
                "fw-enforced-policy",
                "fw-staged-policy",
                "bwc-policy",
                "connection-limit",
                "flow-eviction-policy",
            ]),
            List("routing-protocol"),
            Words(&["security-nat-policy", "service-policy"]),
        ],
    },
    Projection {
        kind: "net port-list",
        label: "port-list",
        rows: &[List("ports"), Words(&["description"])],
    },
    Projection {
        kind: "net interface",
        label: "interface",
        rows: &[
            Words(&["mac-address"]),
            Flag("enabled"),
            Flag("disabled"),
            Words(&[
                "description",
                "bundle",
                "bundle-speed",
                "lldp-admin",
                "mtu",
                "flow-control",
                "media-active",
                "media-fixed",
                "media-max",
                "media-sfp",
                "port-fwd-mode",
                "qinq-ethertype",
                "stp",
                "stp-edge-port",
                "stp-link-type",
                "stp-auto-edge-port",
                "stp-reset",
                "sflow-poll-interval",
                "sflow-poll-interval-global",
                "vendor",
                "vendor-oui",
                "vendor-partnum",
                "vendor-revision",
                "virtual-wire",
                "transmitter-technology",
                "lacp-port-priority",
            ]),
        ],
    },
    Projection {
        kind: "net dns-resolver",
        label: "dns-resolver",
        rows: &[
            Path("route-domain", "net route-domain"),
            List("nameservers"),
            List("forward-zones"),
            Words(&[
                "description",
                "cache-size",
                "randomize-query-name-case",
                "use-ipv4",
                "use-ipv6",
                "use-tcp",
                "use-udp",
                "answer-default-zones",
                "prefetch",
                "nameserver-min-rtt",
                "nameserver-ttl",
                "outbound-msg-retry",
            ]),
        ],
    },
    Projection {
        kind: "net tunnels tunnel",
        label: "tunnel",
        rows: &[
            Words(&[
                "profile",
                "local-address",
                "remote-address",
                "secondary-address",
            ]),
            Path("traffic-group", "cm traffic-group"),
            Words(&[
                "description",
                "mtu",
                "mode",
                "idle-timeout",
                "auto-lasthop",
                "transparent",
                "key",
                "use-pmtu",
                "tos",
            ]),
        ],
    },
    Projection {
        kind: "net stp",
        label: "stp",
        rows: &[
            Paths("interfaces", "net interface"),
            Paths("vlans", "net vlan"),
            Words(&[
                "description",
                "mode",
                "priority",
                "external-path-cost",
                "internal-path-cost",
            ]),
        ],
    },
    Projection {
        kind: "sys dns",
        label: "dns",
        rows: &[List("name-servers"), List("search")],
    },
    Projection {
        kind: "sys ntp",
        label: "ntp",
        rows: &[
            List("servers"),
            Words(&["timezone"]),
            ListWith("restrict", ntp_restrictions),
        ],
    },
    Projection {
        kind: "sys snmp",
        label: "snmp",
        rows: &[
            List("agent-addresses"),
            List("communities"),
            Words(&[
                "sys-contact",
                "sys-location",
                "sys-services",
                "trap-community",
            ]),
            ListWith("users", snmp_users),
            ListWith("traps", snmp_traps),
            ListWith("process-monitors", snmp_process_monitors),
            ListWith("disk-monitors", snmp_disk_monitors),
        ],
    },
    Projection {
        kind: "sys global-settings",
        label: "global-settings",
        rows: &[Words(&["hostname", "gui-setup", "mgmt-dhcp"])],
    },
    Projection {
        kind: "sys provision",
        label: "provision",
        rows: &[Words(&["level", "cpu-ratio", "memory-ratio", "disk-ratio"])],
    },
    Projection {
        kind: "sys folder",
        label: "folder",
        rows: &[
            Path("device-group", "cm device-group"),
            Path("traffic-group", "cm traffic-group"),
            Words(&[
                "hidden",
                "description",
                "inherited-device-group",
                "inherited-traffic-group",
            ]),
        ],
    },
    Projection {
        kind: "sys file ssl-cert",
        label: "file-ssl-cert",
        rows: &[
            Words(&[
                "source-path",
                "cache-path",
                "revision",
                "description",
                "issuer",
                "subject",
                "subject-alternative-name",
                "expiration-string",
                "expiration-date",
                "fingerprint",
                "serial-number",
                "version",
                "key-size",
                "key-type",
                "certificate-key-size",
                "is-bundle",
            ]),
            Path("issuer-cert", "sys file ssl-cert"),
            List("bundle-certificates"),
            List("cert-validation-options"),
            List("cert-validators"),
            Words(&[
                "checksum",
                "mode",
                "size",
                "create-time",
                "created-by",
                "last-update-time",
                "updated-by",
            ]),
        ],
    },
    Projection {
        kind: "sys file ssl-key",
        label: "file-ssl-key",
        rows: &[Words(&[
            "source-path",
            "cache-path",
            "revision",
            "passphrase",
            "description",
            "key-size",
            "key-type",
            "security-type",
            "checksum",
            "mode",
            "size",
            "create-time",
            "created-by",
            "last-update-time",
            "updated-by",
        ])],
    },
    Projection {
        kind: "sys management-route",
        label: "management-route",
        rows: &[Words(&["network", "gateway", "mtu", "description"])],
    },
    Projection {
        kind: "sys ha-group",
        label: "ha-group",
        rows: &[
            Words(&["description", "active-bonus"]),
            State,
            Paths("pools", "ltm pool"),
            Paths("trunks", "net trunk"),
        ],
    },
    Projection {
        kind: "cm cert",
        label: "cert",
        rows: &[Words(&[
            "source-path",
            "cache-path",
            "system-path",
            "revision",
            "issuer",
            "subject",
            "subject-alternative-name",
            "expiration-string",
            "expiration-date",
            "fingerprint",
            "serial-number",
            "version",
            "key-type",
            "certificate-key-size",
            "is-bundle",
            "email",
            "checksum",
            "mode",
            "size",
            "create-time",
            "created-by",
            "last-update-time",
            "updated-by",
        ])],
    },
    Projection {
        kind: "cm key",
        label: "key",
        rows: &[Words(&[
            "source-path",
            "cache-path",
            "system-path",
            "revision",
            "key-size",
            "key-type",
            "security-type",
            "checksum",
            "mode",
            "size",
            "create-time",
            "created-by",
            "last-update-time",
            "updated-by",
        ])],
    },
    Projection {
        kind: "cm device",
        label: "device",
        rows: &[
            Words(&[
                "hostname",
                "management-ip",
                "self-device",
                "base-mac",
                "build",
                "edition",
                "version",
                "product",
                "platform-id",
                "chassis-id",
                "marketing-name",
                "time-zone",
            ]),
            Path("cert", "cm cert"),
            Path("key", "cm key"),
            Words(&[
                "description",
                "comment",
                "contact",
                "location",
                "mirror-ip",
                "mirror-secondary-ip",
                "multicast-interface",
                "multicast-ip",
                "multicast-port",
            ]),
            ListWith("unicast-address", unicast_addresses),
        ],
    },
    Projection {
        kind: "cm device-group",
        label: "device-group",
        rows: &[
            Words(&["type"]),
            Paths("devices", "cm device"),
            Words(&[
                "auto-sync",
                "network-failover",
                "hidden",
                "description",
                "save-on-auto-sync",
                "full-load-on-sync",
                "asm-sync",
                "incremental-config-sync-size-max",
            ]),
        ],
    },
    Projection {
        kind: "cm traffic-group",
        label: "traffic-group",
        rows: &[
            Words(&["unit-id", "description"]),
            Path("default-device", "cm device"),
            Words(&["ha-load-factor"]),
            Paths("ha-order", "cm device"),
            Path("ha-group", "sys ha-group"),
            Words(&["auto-failback-enabled", "auto-failback-time", "mac"]),
        ],
    },
    Projection {
        kind: "cm trust-domain",
        label: "trust-domain",
        rows: &[
            Path("ca-cert", "cm cert"),
            Words(&["ca-cert-bundle"]),
            Path("ca-key", "cm key"),
            Paths("ca-devices", "cm device"),
            Words(&["guid", "status"]),
            Path("trust-group", "cm device-group"),
        ],
    },
    Projection {
        kind: "gtm datacenter",
        label: "datacenter",
        rows: &[
            Words(&["contact", "location", "description"]),
            Path("prober-pool", "gtm prober-pool"),
            Words(&["prober-preference", "prober-fallback"]),
            State,
        ],
    },
    Projection {
        kind: "gtm server",
        label: "server",
        rows: &[
            Path("datacenter", "gtm datacenter"),
            With("monitor", monitor),
            Words(&["product"]),
            ListWith("addresses", server_addresses),
            ListWith("virtual-servers", server_destinations),
            Words(&["description"]),
            State,
            Path("prober-pool", "gtm prober-pool"),
            Words(&["virtual-server-discovery"]),
        ],
    },
    Projection {
        kind: "gtm pool",
        label: "pool",
        rows: &[
            With("record-type", last_word),
            With("monitor", monitor),
            Words(&[
                "load-balancing-mode",
                "alternate-mode",
                "fallback-mode",
                "fallback-ip",
                "ttl",
                "max-answers-returned",
                "verify-member-availability",
            ]),
            ListWith("members", gtm_pool_members),
            Words(&["description"]),
            State,
        ],
    },
    Projection {
        kind: "gtm wideip",
        label: "wideip",
        rows: &[
            With("record-type", last_word),
            Paths("pools", "gtm pool"),
            List("aliases"),
            Words(&["pool-lb-mode"]),
            With("last-resort-pool", last_resort_pool),
            Words(&["persistence", "description"]),
            State,
        ],
    },
    Projection {
        kind: "gtm listener",
        label: "listener",
        rows: &[
            Words(&["address", "port", "ip-protocol", "mask"]),
            Path("pool", "gtm pool"),
            Paths("profiles", "ltm profile"),
            Paths("rules", "gtm rule"),
            Words(&["source-address-translation"]),
            List("vlans"),
            Flag("vlans-disabled"),
            Flag("vlans-enabled"),
            State,
            Words(&["description"]),
        ],
    },
    Projection {
        kind: "apm policy access-policy",
        label: "access-policy",
        rows: &[
            Path("start-item", "apm policy policy-item"),
            Path("default-ending", "apm policy policy-item"),
            Paths("items", "apm policy policy-item"),
            Words(&["description"]),
        ],
    },
    Projection {
        kind: "apm policy policy-item",
        label: "policy-item",
        rows: &[
            Words(&["caption", "color"]),
            With("type", item_type),
            Paths("agents", "apm policy agent"),
            Words(&["description"]),
        ],
    },
    Projection {
        kind: "apm policy agent",
        label: "policy-agent",
        rows: &[
            With("type", last_word),
            Words(&[
                "customization-group",
                "auth",
                "server",
                "max-logon-attempt",
                "auth-max-logon-attempt",
                "fetch-nested-groups",
                "fetch-primary-groups",
                "password-source",
                "query",
                "query-attrname",
                "query-filter",
                "show-extended-error",
                "upn",
                "username-source",
                "attribute-consuming-service",
                "attr-consuming-service-session-var",
                "hints",
            ]),
        ],
    },
    Projection {
        kind: "apm policy customization-source",
        label: "customization-source",
        rows: &[Words(&["description"])],
    },
    Projection {
        kind: "apm oauth db-instance",
        label: "oauth-db-instance",
        rows: &[Words(&[
            "db-name",
            "purge-frequency",
            "purge-time",
            "description",
        ])],
    },
    Projection {
        kind: "apm ephemeral-auth ssh-security-config",
        label: "ssh-security-config",
        rows: &[
            List("ciphers"),
            List("hmacs"),
            List("kex-methods"),
            List("compressions"),
            Words(&["description"]),
        ],
    },
    Projection {
        kind: "apm report default-report",
        label: "default-report",
        rows: &[Words(&["report-name", "user"])],
    },
    Projection {
        kind: "security firewall policy",
        label: "firewall-policy",
        rows: &[
            Words(&["description"]),
            List("rules"),
            ListWith("rule-lists", firewall_rule_lists),
        ],
    },
    Projection {
        kind: "security firewall rule-list",
        label: "firewall-rule-list",
        rows: &[Words(&["description"]), ListWith("rules", firewall_rules)],
    },
    Projection {
        kind: "security firewall address-list",
        label: "firewall-address-list",
        rows: &[
            Words(&["description"]),
            List("addresses"),
            Paths("address-lists", "security firewall address-list"),
            List("fqdns"),
        ],
    },
    Projection {
        kind: "security firewall port-list",
        label: "firewall-port-list",
        rows: &[Words(&["description"]), List("ports")],
    },
    Projection {
        kind: "security nat policy",
        label: "nat-policy",
        rows: &[
            Words(&["description"]),
            List("rules"),
            ListWith("rule-lists", nat_rule_lists),
        ],
    },
    Projection {
        kind: "security nat source-translation",
        label: "nat-source-translation",
        rows: &[
            Words(&["description", "type"]),
            List("addresses"),
            List("ports"),
        ],
    },
    Projection {
        kind: "security nat destination-translation",
        label: "nat-destination-translation",
        rows: &[
            Words(&["description", "type"]),
            List("addresses"),
            List("ports"),
        ],
    },
];

// Fields

/// The value of one field, and how much the source knows about it.
type Cell = (Value, FieldStatus);

/// One row of a projection: a field, or several, and the form of the value.
enum Row {
    /// Fields with one value.
    Words(&'static [&'static str]),
    /// A keyword that is there or not.
    Flag(&'static str),
    Number(&'static str),
    /// The name of an object of this kind.
    Path(&'static str, &'static str),
    Paths(&'static str, &'static str),
    /// Names, or values, in a list.
    List(&'static str),
    /// `enabled` or `disabled`.
    State,
    /// What an iRule uses.
    Refs,
    With(&'static str, fn(&Facts<'_>) -> Cell),
    /// As `With`, where the value is a list.
    ListWith(&'static str, fn(&Facts<'_>) -> Cell),
}

use Row::{Flag, List, ListWith, Number, Path, Paths, Refs, State, With, Words};

/// The fields of one object or entry, in the order that a query prints them.
#[derive(Default)]
struct Fields {
    values: IndexMap<String, Value>,
    statuses: IndexMap<String, FieldStatus>,
}

impl Fields {
    fn put(&mut self, name: &str, (value, status): Cell) {
        self.values.insert(name.to_owned(), value);
        self.statuses.insert(name.to_owned(), status);
    }

    fn named(name: &str) -> Self {
        let mut fields = Self::default();
        fields.put("name", stated(string(name)));
        fields
    }

    fn read(mut self, facts: &Facts<'_>, rows: &[Row]) -> Self {
        for row in rows {
            match row {
                Words(names) => {
                    for name in *names {
                        self.put(name, word(facts, name));
                    }
                }
                Flag(name) => self.put(name, flag(facts, name)),
                Number(name) => self.put(name, number(facts, name)),
                Path(name, kind) => self.put(name, path(facts, name, kind)),
                Paths(name, kind) => self.put(name, paths(facts, name, kind)),
                List(name) => self.put(name, list(facts, name)),
                State => self.put("state", state(facts)),
                Refs => self.put("refs", stated(Value::Null)),
                With(name, read) | ListWith(name, read) => self.put(name, read(facts)),
            }
        }
        self
    }

    fn object(self) -> Value {
        Value::Object(self.values)
    }

    /// An object that has no stanza of its own, such as a pool member.
    fn part(self, kind: &str, name: String) -> Value {
        Value::ObjectRef(Rc::new(ObjectRef {
            kind: kind.to_owned(),
            full_path: name,
            fields: self.values,
            statuses: self.statuses,
            ..ObjectRef::default()
        }))
    }
}

fn stated(value: Value) -> Cell {
    (value, FieldStatus::Stated)
}

fn string(text: impl Into<String>) -> Value {
    Value::Str(text.into())
}

fn path_ref(full_path: &str, expected_kind: &str) -> Value {
    Value::PathRef(Rc::new(PathRef::new(full_path, expected_kind)))
}

/// The text of a field with one value. Empty if it has none.
fn text(facts: &Facts<'_>, name: &str) -> (String, FieldStatus) {
    let Fact { status, content } = facts.field(name);
    let text = match content {
        Content::Nothing | Content::Flag(_) => String::new(),
        Content::Word(text) | Content::Block(text) => text,
        Content::Items(items) => format!("{{ {} }}", items.join(" ")),
        Content::Lines(mut lines) if lines.len() == 1 => lines.remove(0),
        Content::Lines(_) => return (String::new(), FieldStatus::Unstructured),
    };
    (text, status)
}

fn word(facts: &Facts<'_>, name: &str) -> Cell {
    let (text, status) = text(facts, name);
    (Value::Str(text), status)
}

fn flag(facts: &Facts<'_>, name: &str) -> Cell {
    let Fact { status, content } = facts.field(name);
    let on = match content {
        Content::Nothing => false,
        Content::Flag(on) => on,
        Content::Lines(lines) => lines == ["true"],
        _ => true,
    };
    (Value::Bool(on), status)
}

fn number(facts: &Facts<'_>, name: &str) -> Cell {
    let (text, status) = text(facts, name);
    (Value::Int(text.trim().parse().unwrap_or(0)), status)
}

fn path(facts: &Facts<'_>, name: &str, kind: &str) -> Cell {
    let (text, status) = text(facts, name);
    (path_ref(&text, kind), status)
}

fn list_of(items: &[String], item: impl Fn(&str) -> Value) -> Value {
    Value::List(items.iter().map(|text| item(text)).collect())
}

fn paths(facts: &Facts<'_>, name: &str, kind: &str) -> Cell {
    let (items, status) = facts.items(name);
    (list_of(&items, |item| path_ref(item, kind)), status)
}

fn list(facts: &Facts<'_>, name: &str) -> Cell {
    let (items, status) = facts.items(name);
    (list_of(&items, |item| string(item)), status)
}

/// A value for each entry of a list.
fn each(facts: &Facts<'_>, name: &str, entry: impl Fn(&Facts<'_>) -> Value) -> Cell {
    let (entries, status) = facts.entries(name);
    (Value::List(entries.iter().map(entry).collect()), status)
}

/// A device states `enabled`, which is the default. A saved configuration
/// states it only for some kinds.
fn state(facts: &Facts<'_>) -> Cell {
    for name in ["enabled", "disabled"] {
        if let (Value::Bool(true), status) = flag(facts, name) {
            return if name == "enabled" && facts.is_device() {
                (string(""), FieldStatus::Default)
            } else {
                (string(name), status)
            };
        }
    }
    let status = facts.field("disabled").status;
    (string(""), status)
}

/// The last word of the kind, such as `http` of `ltm monitor http`.
fn last_word(facts: &Facts<'_>) -> Cell {
    stated(string(facts.kind_word()))
}

/// The text with the spelling that every source shares, or as it is.
fn spelled<T: ToString>(facts: &Facts<'_>, name: &str, parse: impl Fn(&str) -> Option<T>) -> Cell {
    let (text, status) = text(facts, name);
    let shared = parse(&text).map(|value| value.to_string());
    let text = if text.contains(char::is_whitespace) && name != "monitor" {
        String::new()
    } else {
        text
    };
    (Value::Str(shared.unwrap_or(text)), status)
}

fn monitor(facts: &Facts<'_>) -> Cell {
    spelled(facts, "monitor", MonitorExpression::try_parse)
}

fn destination(facts: &Facts<'_>) -> Cell {
    spelled(facts, "destination", Destination::try_parse)
}

fn address(facts: &Facts<'_>) -> Cell {
    spelled(facts, "address", try_parse_address)
}

fn gateway(facts: &Facts<'_>) -> Cell {
    spelled(facts, "gw", IPAddress::try_parse)
}

fn self_address(facts: &Facts<'_>) -> Cell {
    spelled(facts, "address", Network::try_parse)
}

fn network(facts: &Facts<'_>) -> Cell {
    spelled(facts, "network", Network::try_parse)
}

fn is_default_route(facts: &Facts<'_>) -> Cell {
    let (text, status) = text(facts, "network");
    let network = Network::try_parse(&text);
    let default = network.as_ref().is_some_and(Network::is_default);
    (Value::Bool(default), status)
}

fn code(facts: &Facts<'_>) -> Cell {
    let Fact { status, content } = facts.code();
    let Content::Word(code) = content else {
        return (string(""), status);
    };
    (Value::Str(code), status)
}

fn module(_: &Facts<'_>) -> Cell {
    stated(string("ltm"))
}

/// REST gives a subcollection without the keys of its values. The path is the
/// only value of an entry that starts with `/`.
fn attached_policies(facts: &Facts<'_>) -> Cell {
    if let Fact {
        content: Content::Lines(lines),
        status,
    } = facts.field("policies")
    {
        let paths: Vec<_> = lines
            .into_iter()
            .filter(|line| line.starts_with('/'))
            .collect();
        return (list_of(&paths, |path| path_ref(path, "ltm policy")), status);
    }
    paths(facts, "policies", "ltm policy")
}

/// The profiles of a virtual server, each with its side of the connection.
fn attached_profiles(facts: &Facts<'_>) -> Cell {
    let fact = facts.field("profiles");
    if let Content::Lines(lines) = &fact.content {
        let paths: Vec<_> = lines.iter().filter(|line| line.starts_with('/')).collect();
        let sides: Vec<_> = lines
            .iter()
            .filter(|line| matches!(line.as_str(), "all" | "clientside" | "serverside"))
            .collect();
        let side = |place: usize| match sides.get(place).map(|side| side.as_str()) {
            Some(side) if side != "all" && sides.len() == paths.len() => side,
            _ => "",
        };
        let profiles = paths.iter().enumerate().map(|(place, path)| {
            let profile = ProfileAttachment {
                path: (*path).clone(),
                context: side(place).to_owned(),
                raw: String::new(),
            };
            string(profile.to_string())
        });
        return (Value::List(profiles.collect()), fact.status);
    }
    each(facts, "profiles", |entry| {
        string(ProfileAttachment::from_raw(&entry.name, entry.source()).to_string())
    })
}

/// Each entry from REST has its name, its partition and `tmDefault`.
fn attached_persistence(facts: &Facts<'_>) -> Cell {
    let fact = facts.field("persist");
    if let Content::Lines(lines) = &fact.content {
        let (entries, []) = lines.as_chunks::<3>() else {
            return (Value::List(Vec::new()), FieldStatus::Unstructured);
        };
        let entries = entries.iter().map(|[name, partition, default]| {
            let path = format!("/{partition}/{name}");
            let raw = format!("default {default}");
            string(PersistenceAttachment::from_raw(&path, &raw).to_string())
        });
        return (Value::List(entries.collect()), fact.status);
    }
    each(facts, "persist", |entry| {
        string(PersistenceAttachment::from_raw(&entry.name, entry.source()).to_string())
    })
}

/// The type and the pool of the address translation of a virtual server.
fn translation_parts(facts: &Facts<'_>) -> (String, String, FieldStatus) {
    let fact = facts.field("source-address-translation");
    let (kind, pool) = match &fact.content {
        Content::Block(block) => {
            let block = facts.entry("", block);
            (text(&block, "type").0, text(&block, "pool").0)
        }
        Content::Lines(lines) => match lines.as_slice() {
            [kind] => (kind.clone(), String::new()),
            [one, other] if one.starts_with('/') => (other.clone(), one.clone()),
            [one, other] => (one.clone(), other.clone()),
            _ => return (String::new(), String::new(), FieldStatus::Unstructured),
        },
        _ => return (String::new(), String::new(), fact.status),
    };
    // A device states `none`, which is the default.
    if facts.is_device() && kind == "none" {
        return (String::new(), pool, FieldStatus::Default);
    }
    (kind, pool, fact.status)
}

fn translation(facts: &Facts<'_>) -> Cell {
    let (kind, _, status) = translation_parts(facts);
    (Value::Str(kind), status)
}

/// The SNAT pool of a virtual server, also in the form of newer versions.
fn snat_pool(facts: &Facts<'_>) -> Cell {
    let (pool, status) = text(facts, "snatpool");
    let (pool, status) = if pool.is_empty() {
        let (_, pool, status) = translation_parts(facts);
        (pool, status)
    } else {
        (pool, status)
    };
    (path_ref(&pool, "ltm snatpool"), status)
}

fn pool_members(facts: &Facts<'_>) -> Cell {
    each(facts, "members", |member| {
        let port = |member: &Facts<'_>| {
            let from_name = member.name.rsplit_once(':');
            let from_name = from_name.filter(|_| text(member, "address").0.is_empty());
            match from_name.and_then(|(_, port)| port.parse().ok()) {
                Some(port) if port != 0 => stated(Value::Int(port)),
                _ => number(member, "port"),
            }
        };
        Fields::named(&member.name)
            .read(
                member,
                &[
                    With("address", address),
                    With("port", port),
                    With("monitor", member_monitor),
                    Words(&["description"]),
                    State,
                    Words(&["ratio", "priority-group", "connection-limit", "rate-limit"]),
                ],
            )
            .part("ltm pool-member", member.name.clone())
    })
}

fn member_monitor(member: &Facts<'_>) -> Cell {
    match text(member, "monitor") {
        (text, status) if text.is_empty() => (Value::Str(text), status),
        (text, status) => (path_ref(&text, "ltm monitor"), status),
    }
}

/// The name that a node looks up. REST gives the settings of the lookup for
/// each node, without their keys.
fn fqdn(facts: &Facts<'_>) -> Cell {
    let fact = facts.field("fqdn");
    match &fact.content {
        Content::Block(block) => {
            let name = text(&facts.entry("", block), "name").0;
            let status = if name.is_empty() {
                FieldStatus::Unset
            } else {
                fact.status
            };
            (Value::Str(name), status)
        }
        Content::Lines(lines) => {
            let setting = |line: &String| {
                matches!(line.as_str(), "ipv4" | "ipv6" | "enabled" | "disabled")
                    || line.bytes().all(|byte| byte.is_ascii_digit())
            };
            let status = if lines.iter().all(setting) {
                FieldStatus::Unset
            } else {
                FieldStatus::Unstructured
            };
            (string(""), status)
        }
        _ => (string(""), fact.status),
    }
}

fn profile_type(facts: &Facts<'_>) -> Cell {
    let name = match facts.kind_word() {
        "aimcp" => "AIMCP",
        "http" | "http2" | "http-compression" | "http-proxy-connect" | "web-acceleration" => "HTTP",
        "tcp" => "TCP",
        "udp" => "UDP",
        "client-ssl" => "CLIENT_SSL",
        "server-ssl" => "SERVER_SSL",
        "ftp" => "FTP",
        "dns" => "DNS",
        "sip" => "SIP",
        "diameter" => "DIAMETER",
        "fix" => "FIX",
        "radius" => "RADIUS",
        "mqtt" => "MQTT",
        "websocket" => "WEBSOCKET",
        "stream" => "STREAM",
        "sse" => "SSE",
        "html" => "HTML",
        "json" => "JSON",
        "rewrite" => "REWRITE",
        "fasthttp" => "FASTHTTP",
        "fastl4" => "FASTL4",
        "one-connect" => "ONE_CONNECT",
        _ => "OTHER",
    };
    stated(string(format!("ProfileType.{name}")))
}

fn data_group_kind(facts: &Facts<'_>) -> Cell {
    let name = match facts.kind_word() {
        "external" => "EXTERNAL",
        _ => "INTERNAL",
    };
    stated(string(format!("DataGroupType.{name}")))
}

/// The strategy of an LTM policy, without its folder.
fn strategy(facts: &Facts<'_>) -> Cell {
    let (text, status) = text(facts, "strategy");
    let name = text.rsplit('/').next().unwrap_or_default();
    match name {
        "" => (string("first-match"), status),
        name => (string(name), status),
    }
}

/// The rules in the order of their numbers.
fn policy_rules(facts: &Facts<'_>) -> Cell {
    let (mut rules, status) = facts.entries("rules");
    // The view holds the conditions of a rule from REST without their keys.
    if rules.iter().any(|rule| !rule.is_block()) {
        return (Value::List(Vec::new()), FieldStatus::Unstructured);
    }
    let ordinal = |rule: &Facts<'_>| text(rule, "ordinal").0.parse::<i64>().unwrap_or(0);
    rules.sort_by_cached_key(|rule| (ordinal(rule), rule.name.clone()));
    let rules = rules.iter().map(|rule| {
        Fields::named(&rule.name)
            .read(
                rule,
                &[
                    Number("ordinal"),
                    ListWith("conditions", |rule| {
                        numbered(rule, "conditions", policy_condition)
                    }),
                    ListWith("actions", |rule| numbered(rule, "actions", policy_action)),
                ],
            )
            .part("ltm policy-rule", rule.name.clone())
    });
    (Value::List(rules.collect()), status)
}

/// The entries that have a number for a name, in the order of the numbers.
fn numbered(facts: &Facts<'_>, name: &str, entry: fn(i64, &Facts<'_>) -> Value) -> Cell {
    let (entries, status) = facts.entries(name);
    let mut entries: Vec<_> = entries
        .iter()
        .filter_map(|entry| Some((entry.name.parse::<i64>().ok()?, entry)))
        .collect();
    entries.sort_by_key(|(number, _)| *number);
    let entries = entries
        .into_iter()
        .map(|(number, facts)| entry(number, facts));
    (Value::List(entries.collect()), status)
}

/// The last keyword without a value that is one of `words`, or the first.
fn keyword(facts: &Facts<'_>, words: &[&str], first: bool) -> String {
    let mut found = facts.keywords().filter(|word| words.contains(word));
    let found = if first { found.next() } else { found.last() };
    found.unwrap_or_default().to_owned()
}

fn first_text(facts: &Facts<'_>, names: &[&str]) -> String {
    names
        .iter()
        .map(|name| text(facts, name).0)
        .find(|text| !text.is_empty())
        .unwrap_or_default()
}

fn policy_condition(index: i64, facts: &Facts<'_>) -> Value {
    let mut fields = Fields::default();
    fields.put("index", stated(Value::Int(index)));
    fields.put(
        "operand",
        stated(Value::Str(keyword(facts, POLICY_OPERANDS, true))),
    );
    fields.put(
        "selector",
        stated(Value::Str(keyword(facts, POLICY_SELECTORS, true))),
    );
    let operator = keyword(facts, POLICY_OPERATORS, false);
    let operator = if operator.is_empty() {
        (string("equals"), FieldStatus::Default)
    } else {
        stated(Value::Str(operator))
    };
    fields.put("operator", operator);
    fields.put("values", list(facts, "values"));
    fields.put(
        "name",
        stated(Value::Str(first_text(facts, &["name", "tm-name"]))),
    );
    fields.put("negate", flag(facts, "not"));
    fields.put("case-insensitive", flag(facts, "case-insensitive"));
    fields.put(
        "event",
        stated(Value::Str(keyword(facts, POLICY_EVENTS, false))),
    );
    fields.part("ltm policy-condition", index.to_string())
}

fn policy_action(index: i64, facts: &Facts<'_>) -> Value {
    let mut fields = Fields::default();
    fields.put("index", stated(Value::Int(index)));
    fields.put(
        "target",
        stated(Value::Str(keyword(facts, POLICY_TARGETS, true))),
    );
    fields.put(
        "verb",
        stated(Value::Str(keyword(facts, POLICY_VERBS, true))),
    );
    fields.put("pool", path(facts, "pool", "ltm pool"));
    fields.put("location", word(facts, "location"));
    fields.put(
        "name",
        stated(Value::Str(first_text(facts, &["name", "tm-name"]))),
    );
    let mut fields = fields.read(facts, &[Words(&["value", "path", "query", "host"])]);
    fields.put(
        "event",
        stated(Value::Str(keyword(facts, POLICY_EVENTS, false))),
    );
    fields.part("ltm policy-action", index.to_string())
}

const POLICY_OPERANDS: &[&str] = &[
    "http-method",
    "geoip",
    "http-cookie",
    "http-version",
    "ssl-extension",
    "http-header",
    "http-host",
    "http-user-agent",
    "tcp",
    "http-referer",
    "http-status",
    "ssl-cert",
    "http-uri",
];
const POLICY_SELECTORS: &[&str] = &[
    "extension",
    "scheme",
    "query",
    "path",
    "method",
    "version",
    "port",
    "host",
    "all",
    "address",
];
const POLICY_OPERATORS: &[&str] = &[
    "less",
    "equals",
    "less-or-equal",
    "exists",
    "missing",
    "greater",
    "contains",
    "matches",
    "greater-or-equal",
    "ends-with",
    "starts-with",
];
const POLICY_EVENTS: &[&str] = &[
    "websocket-request",
    "response",
    "client-accepted",
    "server-connected",
    "ssl-client-hello",
    "proxy-response",
    "ssl-server-hello",
    "proxy-request",
    "request",
    "websocket-response",
];
const POLICY_TARGETS: &[&str] = &[
    "http-cookie",
    "shutdown",
    "http-header",
    "http-uri",
    "http-host",
    "tcp",
    "http-reply",
    "forward",
    "log",
];
const POLICY_VERBS: &[&str] = &[
    "redirect", "enable", "reset", "insert", "rewrite", "disable", "drop", "select", "replace",
    "remove",
];

const NTP_FLAGS: &[&str] = &[
    "ignore",
    "kod",
    "limited",
    "low-priority-trap",
    "no-modify",
    "no-peer",
    "no-query",
    "no-serve-packets",
    "no-trap",
    "no-trust",
];

fn ntp_restrictions(facts: &Facts<'_>) -> Cell {
    let flags = |entry: &Facts<'_>| {
        let on = NTP_FLAGS
            .iter()
            .filter(|flag| text(entry, flag).0 == "enabled")
            .map(|flag| string(*flag));
        stated(Value::List(on.collect()))
    };
    each(facts, "restrict", |entry| {
        Fields::named(&entry.name)
            .read(
                entry,
                &[
                    Words(&["address", "mask", "default-entry"]),
                    ListWith("flags", flags),
                    Words(&["description"]),
                ],
            )
            .object()
    })
}

fn words_of(facts: &Facts<'_>, name: &str, words: &'static [&'static str]) -> Cell {
    each(facts, name, |entry| {
        Fields::named(&entry.name)
            .read(entry, &[Words(words)])
            .object()
    })
}

fn snmp_users(facts: &Facts<'_>) -> Cell {
    words_of(
        facts,
        "users",
        &[
            "username",
            "security-level",
            "auth-protocol",
            "privacy-protocol",
            "oid-subset",
            "description",
        ],
    )
}

fn snmp_traps(facts: &Facts<'_>) -> Cell {
    words_of(
        facts,
        "traps",
        &[
            "host",
            "port",
            "version",
            "community",
            "security-name",
            "security-level",
            "auth-protocol",
            "privacy-protocol",
            "network",
            "description",
        ],
    )
}

fn snmp_process_monitors(facts: &Facts<'_>) -> Cell {
    words_of(
        facts,
        "process-monitors",
        &["process", "max-processes", "min-processes", "description"],
    )
}

fn snmp_disk_monitors(facts: &Facts<'_>) -> Cell {
    words_of(
        facts,
        "disk-monitors",
        &["partition", "min-space", "description"],
    )
}

fn unicast_addresses(facts: &Facts<'_>) -> Cell {
    let (entries, status) = facts.entries("unicast-address");
    let addresses = entries
        .iter()
        .map(|entry| text(entry, "ip").0)
        .filter(|address| !address.is_empty())
        .map(Value::Str);
    (Value::List(addresses.collect()), status)
}

/// The addresses of a DNS server, which its devices have.
fn server_addresses(facts: &Facts<'_>) -> Cell {
    let (devices, status) = facts.entries("devices");
    let addresses = devices.iter().flat_map(|device| {
        // The adaptor gives one text with a space between the addresses.
        let items = device.items("addresses").0;
        let items = items.iter().flat_map(|item| item.split_whitespace());
        items.map(string).collect::<Vec<_>>()
    });
    (Value::List(addresses.collect()), status)
}

/// The addresses that a DNS server balances. They link it to other devices.
fn server_destinations(facts: &Facts<'_>) -> Cell {
    let (servers, status) = facts.entries("virtual-servers");
    let destinations = servers
        .iter()
        .map(|server| text(server, "destination").0)
        .filter(|destination| !destination.is_empty())
        .map(Value::Str);
    (Value::List(destinations.collect()), status)
}

fn gtm_pool_members(facts: &Facts<'_>) -> Cell {
    each(facts, "members", |member| {
        Fields::named(&member.name)
            .read(
                member,
                &[
                    Words(&["service-port", "order", "member-order", "ratio"]),
                    With("monitor", monitor),
                    Words(&["static-target"]),
                    State,
                    Words(&["description"]),
                ],
            )
            .object()
    })
}

/// Newer versions write the record type before the name.
fn last_resort_pool(facts: &Facts<'_>) -> Cell {
    let (text, status) = text(facts, "last-resort-pool");
    let name = text
        .split_once(char::is_whitespace)
        .map_or(text.as_str(), |(_, name)| name.trim_start());
    (path_ref(name, "gtm pool"), status)
}

fn item_type(facts: &Facts<'_>) -> Cell {
    word(facts, "item-type")
}

/// One side of a firewall rule.
fn endpoint(facts: &Facts<'_>, side: &str) -> Cell {
    let fact = facts.field(side);
    let block = match &fact.content {
        Content::Block(block) => block.as_str(),
        _ => "",
    };
    let fields = Fields::default().read(
        &facts.entry("", block),
        &[
            List("addresses"),
            Paths("address-lists", "security firewall address-list"),
            List("ports"),
            Paths("port-lists", "security firewall port-list"),
        ],
    );
    (fields.object(), fact.status)
}

fn firewall_rules(facts: &Facts<'_>) -> Cell {
    each(facts, "rules", |rule| {
        Fields::named(&rule.name)
            .read(
                rule,
                &[
                    Words(&["action", "ip-protocol"]),
                    With("log", |rule| {
                        let (_, status) = flag(rule, "log");
                        (Value::Bool(status == FieldStatus::Stated), status)
                    }),
                    With("source", |rule| endpoint(rule, "source")),
                    With("destination", |rule| endpoint(rule, "destination")),
                    Words(&["rule-list"]),
                ],
            )
            .object()
    })
}

/// The rule lists that the rules of a policy name.
fn rule_lists(facts: &Facts<'_>, kind: &str) -> Cell {
    let (rules, status) = facts.entries("rules");
    let lists = rules
        .iter()
        .map(|rule| text(rule, "rule-list").0)
        .filter(|name| !name.is_empty())
        .map(|name| path_ref(&name, kind));
    (Value::List(lists.collect()), status)
}

fn firewall_rule_lists(facts: &Facts<'_>) -> Cell {
    rule_lists(facts, "security firewall rule-list")
}

fn nat_rule_lists(facts: &Facts<'_>) -> Cell {
    rule_lists(facts, "security nat rule-list")
}

/// The projection of a kind.
fn projection(kind: &str) -> Option<&'static Projection> {
    PROJECTIONS.iter().find(|known| known.kind == kind)
}

/// The projections of a module, in the order of the table.
fn module_kinds(module: &str) -> impl Iterator<Item = &'static Projection> + '_ {
    PROJECTIONS.iter().filter(move |known| {
        known
            .kind
            .strip_prefix(module)
            .is_some_and(|rest| rest.starts_with(' '))
    })
}

/// Every projected kind. One such as `ltm monitor` stands for a family.
pub fn kinds() -> impl Iterator<Item = &'static str> + Clone {
    PROJECTIONS.iter().map(|known| known.kind)
}

/// The kinds that have a type as their last word.
const FAMILIES: &[&str] = &[
    "ltm profile",
    "ltm monitor",
    "ltm persistence",
    "ltm data-group",
    "gtm pool",
    "gtm wideip",
    "apm policy agent",
];

/// The projected kind of a tmsh kind, such as `ltm monitor` for
/// `ltm monitor http`.
#[must_use]
pub fn projected(kind: &str) -> Option<&'static str> {
    let family = || {
        let (family, _) = kind.rsplit_once(' ')?;
        FAMILIES.contains(&family).then(|| projection(family))?
    };
    Some(projection(kind).or_else(family)?.kind)
}

/// The fields that a query can name on an object of a tmsh kind, such as
/// `ltm monitor http`, and whether the value is a list. Empty for a kind
/// without a projection.
#[must_use]
pub fn fields_of(kind: &str) -> BTreeMap<&'static str, bool> {
    let mut fields = BTreeMap::new();
    let Some(known) = projected(kind).and_then(projection) else {
        return fields;
    };
    fields.extend([("name", false), ("full-path", false)]);
    for row in known.rows {
        match row {
            Words(names) => fields.extend(names.iter().map(|name| (*name, false))),
            Flag(name) | Number(name) | Path(name, _) | With(name, _) => {
                fields.insert(name, false);
            }
            Paths(name, _) | List(name) | ListWith(name, _) => {
                fields.insert(name, true);
            }
            State => {
                fields.insert("state", false);
            }
            Refs => {
                fields.insert("refs", false);
            }
        }
    }
    fields
}

/// `kind field` for each field that a device gave, and that its view holds in
/// a form that a query cannot read.
#[must_use]
pub fn unstructured(view: &View) -> BTreeSet<String> {
    let objects = Objects::from_views(std::slice::from_ref(view));
    let mut lost = BTreeSet::new();
    for found in &objects.found {
        let fields = project_fields(found, &objects.facts(found, ""));
        for (name, status) in fields.statuses {
            if status == FieldStatus::Unstructured {
                lost.insert(format!("{} {name}", found.kind));
            }
        }
    }
    lost
}

/// Every projected kind as `(tmsh_kind, label)`, for the docs gate that holds
/// `--help-dsl`'s MODULES section to this table.
#[cfg(test)]
pub(crate) fn documented_kind_labels() -> impl Iterator<Item = (&'static str, &'static str)> {
    PROJECTIONS.iter().map(|known| (known.kind, known.label))
}

// Entry building

fn build_entries(container: &Container) -> IndexMap<String, Value> {
    let root = &container.root;
    let child = |kind: &str| Value::Container(Container::new(kind, Rc::clone(root)));
    let kind = container.kind.as_str();
    if kind == "<root>" {
        return MODULE_NAMES
            .iter()
            .map(|module| ((*module).to_owned(), child(module)))
            .collect();
    }
    if MODULE_NAMES.contains(&kind) {
        return module_kinds(kind)
            .map(|known| (known.label.to_owned(), child(known.kind)))
            .collect();
    }
    if projection(kind).is_none() {
        return IndexMap::new();
    }
    root.touch([kind], true);
    let found = root.objects().found.iter();
    found
        .filter(|found| found.kind == kind)
        .map(|found| (found.name.clone(), build_object_ref(found, root)))
        .collect()
}

// ObjectRef building

fn build_object_ref(found: &Found, root: &Rc<Root>) -> Value {
    let cache_key = (found.kind.to_owned(), found.name.clone());
    if let Some(cached) = root.object_cache.borrow().get(&cache_key) {
        return Value::ObjectRef(Rc::clone(cached));
    }
    let objects = root.objects();
    let mut fields = project_fields(found, &objects.facts(found, &root.source));
    if let Some(refs) = fields.values.get_mut("refs") {
        *refs = rule_refs_value(&found.name, root);
    }
    let stanza_slot = found
        .stanza
        .and_then(|(start, end)| slot(root, scan_back_to_line_start(&root.source, start), end));
    let mut field_slots = IndexMap::new();
    let mut member_slots = Vec::new().into_iter();
    // The slots are in the text after the header.
    if let Some((start, end)) = found.stanza
        && let Some(stanza) = root.source.get(start..end)
        && let Some(open) = stanza.find('{')
    {
        let body = &stanza[open..];
        for (key, from, to, _) in iter_top_level_scalar_slots(body) {
            if fields.values.contains_key(&key)
                && let Some(slot) = slot(root, start + open + from, start + open + to)
            {
                field_slots.insert(key, slot);
            }
        }
        if found.kind == "ltm pool" {
            member_slots = pool_member_slots(body, start + open, root).into_iter();
        }
    }
    let uri = &root.uri;
    let provenance = objects.provenance(found);
    for value in fields.values.values_mut() {
        locate(value, uri, &provenance, &mut member_slots);
    }

    let object_ref = Rc::new(ObjectRef {
        kind: found.kind.to_owned(),
        full_path: found.name.clone(),
        fields: fields.values,
        statuses: fields.statuses,
        provenance: Some(provenance),
        field_slots,
        stanza_slot,
        config_uri: uri.clone(),
    });
    root.object_cache
        .borrow_mut()
        .insert(cache_key, Rc::clone(&object_ref));
    Value::ObjectRef(object_ref)
}

fn project_fields(found: &Found, facts: &Facts<'_>) -> Fields {
    // These are in no partition, so a `/` in the name is part of it.
    let name = match found.kind {
        "net interface" | "sys provision" => found.name.as_str(),
        _ => found.name.rsplit('/').next().unwrap_or_default(),
    };
    let mut fields = Fields::named(name);
    fields.put("full-path", stated(string(&found.name)));
    let rows = projection(found.kind).map_or(&[][..], |known| known.rows);
    fields.read(facts, rows)
}

fn slot(root: &Root, start: usize, end: usize) -> Option<FieldSlot> {
    Some(FieldSlot {
        source_uri: root.uri.clone(),
        start,
        end,
        raw_text: root.source.get(start..end)?.to_owned(),
    })
}

/// Gives each part its source, and its slots if it has any.
fn locate(
    value: &mut Value,
    uri: &str,
    provenance: &Provenance,
    slots: &mut dyn Iterator<Item = IndexMap<String, FieldSlot>>,
) {
    match value {
        Value::List(items) => {
            for item in items {
                locate(item, uri, provenance, slots);
            }
        }
        Value::ObjectRef(part) => {
            if let Some(part) = Rc::get_mut(part) {
                uri.clone_into(&mut part.config_uri);
                part.provenance = Some(provenance.clone());
                part.field_slots = slots.next().unwrap_or_default();
                for value in part.fields.values_mut() {
                    locate(value, uri, provenance, &mut std::iter::empty());
                }
            }
        }
        _ => {}
    }
}

/// The places of the settings of each pool member, so an edit can change one.
/// `body` starts with its brace, at `start` in the source.
fn pool_member_slots(body: &str, start: usize, root: &Root) -> Vec<IndexMap<String, FieldSlot>> {
    let settings = parse_properties_with_spans(&body[1..]);
    let members = settings.into_iter().find(|(key, _)| key == "members");
    let Some((
        _,
        Property {
            value,
            value_start: Some(at),
            ..
        },
    )) = members
    else {
        return Vec::new();
    };
    let start = start + 1 + at;
    let mut seen = HashSet::new();
    parse_keyed_block_entries_with_offsets(&value)
        .into_iter()
        .filter(|entry| seen.insert(entry.0.clone()))
        .map(|(_, entry, _, _, from, ..)| {
            let settings = parse_properties_with_spans(&entry).into_iter();
            let slots = settings.filter_map(|(key, setting)| {
                let (first, last) = setting.value_start.zip(setting.value_end)?;
                let start = start + from;
                Some((key, slot(root, start + first, start + last)?))
            });
            slots.collect()
        })
        .collect()
}

/// The `refs` of an iRule: what it uses, one link away, as `refs()` and
/// `f5 grep` find it.
fn rule_refs_value(rule: &str, root: &Rc<Root>) -> Value {
    let (pools, persists, data_groups) = crate::builtins::extract_rule_refs(rule, root);
    let mut fields = Fields::default();
    for (name, paths, kind) in [
        ("pools", pools, "ltm pool"),
        ("persists", persists, "ltm persistence"),
        ("data-groups", data_groups, "ltm data-group"),
    ] {
        fields.put(name, stated(list_of(&paths, |path| path_ref(path, kind))));
    }
    fields.part("ltm rule-refs", rule.to_owned())
}

fn scan_back_to_line_start(source: &str, offset: usize) -> usize {
    let bytes = source.as_bytes();
    let mut i = offset.min(bytes.len());
    while i > 0 && bytes[i - 1] != b'\n' {
        i -= 1;
    }
    i
}

// Field-slot byte-range discovery

/// Yield `(key, value_start, value_end, value_text)` for scalar lines at the
/// stanza's top brace-depth.
fn iter_top_level_scalar_slots(body: &str) -> Vec<(String, usize, usize, String)> {
    let target_depth = i32::from(body.trim_start().starts_with('{'));
    let mut depth = 0i32;
    let mut line_start = 0usize;
    let mut out = Vec::new();
    for line in split_keep_ends(body) {
        let line_end = line_start + line.len();
        let stripped = line.trim();
        if !stripped.is_empty()
            && !stripped.starts_with('#')
            && depth == target_depth
            && let Some(parsed) = parse_scalar_slot_line(line, line_start)
        {
            out.push(parsed);
        }
        depth = brace_depth_after_line(line, depth);
        line_start = line_end;
    }
    out
}

/// Split *body* into lines keeping the trailing `\n` — splits on the
/// `\n`-only line endings SCF uses, keeping the newline on each line.
fn split_keep_ends(body: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0usize;
    let bytes = body.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'\n' {
            out.push(&body[start..=i]);
            start = i + 1;
        }
    }
    if start < body.len() {
        out.push(&body[start..]);
    }
    out
}

/// Parse one top-level scalar property line.
fn parse_scalar_slot_line(line: &str, line_start: usize) -> Option<(String, usize, usize, String)> {
    let content = line.strip_suffix('\n').unwrap_or(line);
    let bytes = content.as_bytes();
    let mut pos = 0usize;
    while pos < bytes.len() && (bytes[pos] == b' ' || bytes[pos] == b'\t') {
        pos += 1;
    }
    if pos >= bytes.len() || matches!(bytes[pos], b'{' | b'}' | b'#') {
        return None;
    }
    let key_start = pos;
    while pos < bytes.len() && !matches!(bytes[pos], b' ' | b'\t' | b'{' | b'}') {
        pos += 1;
    }
    let key = &content[key_start..pos];
    if key.is_empty() {
        return None;
    }
    while pos < bytes.len() && (bytes[pos] == b' ' || bytes[pos] == b'\t') {
        pos += 1;
    }
    if pos >= bytes.len() {
        return None;
    }
    let value = content[pos..].trim_end_matches([' ', '\t']);
    if value.is_empty() || value.contains('{') || value.contains('}') {
        return None;
    }
    let value_start = line_start + pos;
    let value_end = value_start + value.len();
    Some((key.to_owned(), value_start, value_end, value.to_owned()))
}

/// Update brace depth for one line, ignoring quoted strings.
fn brace_depth_after_line(line: &str, depth: i32) -> i32 {
    let mut depth = depth;
    let mut in_quote = false;
    let mut escaped = false;
    for ch in line.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && in_quote {
            escaped = true;
            continue;
        }
        if ch == '"' {
            in_quote = !in_quote;
            continue;
        }
        if in_quote {
            continue;
        }
        if ch == '{' {
            depth += 1;
        } else if ch == '}' {
            depth = (depth - 1).max(0);
        }
    }
    depth
}

// PathRef resolution

/// Resolve the `ObjectRef` a `PathRef` points to. Forces the relevant kind's
/// container so
/// the object cache populates, then looks up `(expected_kind, full_path)`.
#[must_use]
pub fn resolve_pathref(reference: &PathRef, root: &Rc<Root>) -> Option<Rc<ObjectRef>> {
    if reference.full_path.is_empty() {
        return None;
    }
    if let Some(found) = resolve_recorded(reference, root) {
        return Some(found);
    }
    // tmsh writes a name in its current folder without the folder. Some
    // objects, such as an interface, never have one.
    if reference.full_path.starts_with('/') {
        return None;
    }
    let partition = match root.partition.as_str() {
        "" => "Common",
        partition => partition.trim_matches('/'),
    };
    let full_path = format!("/{partition}/{}", reference.full_path);
    resolve_recorded(
        &PathRef::new(full_path, reference.expected_kind.clone()),
        root,
    )
}

fn resolve_recorded(reference: &PathRef, root: &Rc<Root>) -> Option<Rc<ObjectRef>> {
    // Fast path: cache hit on the recorded expected kind.
    if !reference.expected_kind.is_empty()
        && let Some(cached) = root
            .object_cache
            .borrow()
            .get(&(reference.expected_kind.clone(), reference.full_path.clone()))
    {
        return Some(Rc::clone(cached));
    }

    let Value::Container(container) = root_container(root) else {
        return None;
    };

    if !reference.expected_kind.is_empty() {
        // Targeted scope: build only the matching kind's container.
        let label = projection(&reference.expected_kind)?.label;
        let module = reference.expected_kind.split(' ').next().unwrap_or("");
        let module_container = container.lookup(module).ok()?;
        if let Value::Container(mc) = module_container
            && let Some(Value::Container(kc)) = mc.entries().get(label)
        {
            let _ = kc.entries();
        }
        return root
            .object_cache
            .borrow()
            .get(&(reference.expected_kind.clone(), reference.full_path.clone()))
            .map(Rc::clone);
    }

    // Fallback: no expected kind — build every covered kind, then look up
    // any cache entry sharing the full-path.
    for module in MODULE_NAMES {
        if let Ok(Value::Container(mc)) = container.lookup(module) {
            for (_label, value) in mc.entries() {
                if let Value::Container(kc) = value {
                    let _ = kc.entries();
                }
            }
        }
    }
    for ((_, path), cached) in root.object_cache.borrow().iter() {
        if path == &reference.full_path {
            return Some(Rc::clone(cached));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use bigip_conf_tree::objects::read_objects;

    use super::{documented_kind_labels, kinds, projected};
    use crate::objects::Objects;

    /// The committed configs the coverage gate reads. Between them they carry
    /// every module the parser types, so a kind the model gains without a
    /// projection shows up here.
    const FIXTURES: &[&str] = &[
        include_str!("../../../fixtures/bigip/bigip.conf"),
        include_str!("../../../fixtures/bigip/bigip_base.conf"),
        include_str!("../../../fixtures/for_f5_query/ltm.conf"),
        include_str!("../../../fixtures/for_f5_query/gtm.conf"),
        include_str!("../../../fixtures/for_f5_query/apm.conf"),
        include_str!("../../../fixtures/for_f5_query/sysadmin/lab_localhost.conf"),
        include_str!("../../../fixtures/for_f5_query/sysadmin/lab_platform.conf"),
        include_str!("../../../fixtures/for_f5_query/multitier/tier1-ltm-ha.conf"),
        include_str!("../../../fixtures/for_f5_query/multitier/tier3-reaggregator.conf"),
        include_str!("../../../crates/f5q-query/tests/fixtures/report-device-01.conf"),
        include_str!("../../../fixtures/for_f5_query/multitier/tier2-c05-ltm-ha.conf"),
        include_str!("../../../../bigip-conf-rs/crates/bigip-conf/tests/fixtures/graph_pilot.conf"),
    ];

    /// Kinds of the catalogue that a committed configuration has and that a
    /// query cannot name. Adding one is a decision.
    const UNPROJECTED: &[&str] = &[
        "analytics global-settings",
        "apm aaa localdb",
        "apm epsec epsec-package",
        "apm policy customization-group",
        "apm profile access",
        "apm profile connectivity",
        "apm resource leasepool",
        "apm resource network-access",
        "apm resource webtop",
        "asm policy",
        "asm predefined-policy",
        "auth apm-auth",
        "auth partition",
        "auth password-policy",
        "auth radius",
        "auth radius-server",
        "auth remote-user",
        "auth source",
        "auth user",
        "ilx global-settings",
        "ltm auth radius-server",
        "ltm classification auto-update settings",
        "ltm default-node-monitor",
        "net ipsec ike-daemon",
        "net self-allow",
        "pem global-settings analytics",
        "pem global-settings gx",
        "pem global-settings policy",
        "security bot-defense profile",
        "security dos ipv6-ext-hdr",
        "security dos profile",
        "security dos udp-portlist",
        "security firewall config-change-log",
        "security protocol-inspection compliance-map",
        "security protocol-inspection compliance-objects",
        "security scrubber profile",
        "sys diags ihealth",
        "sys ecm cloud-provider",
        "sys management-ovsdb",
        "sys software update",
        "wom endpoint-discovery",
    ];

    /// Projected kinds that no committed configuration has.
    const UNCOVERED: &[&str] = &[
        "apm ephemeral-auth ssh-security-config",
        "apm oauth db-instance",
        "gtm listener",
        "security nat destination-translation",
        "security nat policy",
        "security nat source-translation",
    ];

    #[test]
    fn every_kind_of_the_fixtures_is_projected_or_listed() {
        let schema = bigip_adaptor::schema();
        let mut covered: BTreeSet<&str> = BTreeSet::new();
        let mut unprojected: BTreeSet<String> = BTreeSet::new();
        for source in FIXTURES {
            covered.extend(
                Objects::from_text(source, "Common")
                    .found
                    .iter()
                    .map(|found| found.kind),
            );
            for input in read_objects(source, "/Common", schema).inputs {
                if projected(input.kind.as_str()).is_none() && schema.get(&input.kind).is_some() {
                    unprojected.insert(input.kind.to_string());
                }
            }
        }
        assert_eq!(Vec::from_iter(unprojected), UNPROJECTED);
        let uncovered: Vec<&str> = kinds().filter(|kind| !covered.contains(kind)).collect();
        assert_eq!(
            BTreeSet::from_iter(uncovered),
            UNCOVERED.iter().copied().collect()
        );
    }

    /// Labels are the DSL's identifiers, so they must be unique within a
    /// module; kinds are `PathRef` targets, so they must be unique outright.
    #[test]
    fn kinds_and_labels_are_unambiguous() {
        let mut kinds = BTreeSet::new();
        for (kind, _) in documented_kind_labels() {
            assert!(kinds.insert(kind), "duplicate kind {kind:?}");
        }
        let mut module_labels = BTreeSet::new();
        for (kind, label) in documented_kind_labels() {
            let module = kind.split(' ').next().unwrap_or_default();
            assert!(
                module_labels.insert((module, label)),
                "duplicate label {label:?} in module {module:?}"
            );
        }
    }
}
