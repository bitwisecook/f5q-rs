// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! Worked examples rendered by `f5 query --help-examples`.
//!
//! The `EXAMPLES` cookbook table plus `format_examples()`. Each entry is a
//! `(title, query, comment)` triple; the formatter lays them out as a
//! numbered list with the invocation and a one-line gloss.

/// One cookbook entry: a worked query with its title and explanation.
struct Example {
    title: &'static str,
    query: &'static str,
    comment: &'static str,
}

/// The cookbook, in the display order `format_examples` renders.
const EXAMPLES: &[Example] = &[
    Example {
        title: "List the default pool of every virtual server",
        query: ".ltm.virtual[] | .pool",
        comment: "Reads each virtual server and shows the path of its pool.",
    },
    Example {
        title: "Names of the virtual servers with a path that starts with ``vs_prod_``",
        query: ".ltm.virtual[\"~/vs_prod_\"] | .name",
        comment: "The text after `~` is a regular expression. It selects by path, and the query shows the names.",
    },
    Example {
        title: "Virtual servers that use one iRule",
        query: ".ltm.virtual[] | select(contains(.rules, \"/Common/log_rule\")) | .name",
        comment: "`contains` finds an entry of a list. It also finds a part of a text.",
    },
    Example {
        title: "Virtual servers with a pool member in 10.0.0.0/8",
        query: ".ltm.virtual[] | select(any(.pool.members[].address | in_cidr(., \"10.0.0.0/8\"))) | .name",
        comment: "Follows the link from the virtual server to its pool, and then to the members. `in_cidr` compares each address with the network. `any` keeps the virtual server if one member is in it.",
    },
    Example {
        title: "Move every virtual server into 192.168.9.0/24 and keep the host part",
        query: ".ltm.virtual[] | .destination |= ip(\"192.168.9.0/24\", .)",
        comment: "`|=` gives the old value to the function as `.` and stores the result. The command shows the difference only. Use --write to print the new configuration.",
    },
    Example {
        title: "Rename a pool in every place",
        query: ".ltm.pool[\"/Common/old_pool\"].name = \"/Common/new_pool\"",
        comment: "A change of the name also changes each object that uses the pool: virtual servers, iRules and data groups.",
    },
    Example {
        title: "Add ``/Common/log_rule`` to every virtual server that does not have it",
        query: ".ltm.virtual[] | select(not contains(.rules, \"/Common/log_rule\")) | .rules += \"/Common/log_rule\"",
        comment: "`select` keeps the virtual servers without the iRule. `+=` adds one entry to the end of the list.",
    },
    Example {
        title: "Find every iRule that names a removed pool",
        query: ".ltm.rule[] | select(contains(.refs.pools, \"/Common/old_pool\")) | .name",
        comment: "F5Q reads the code of each iRule and lists the pools that it names.",
    },
    Example {
        title: "Remove the ``/Common/`` partition from the pool of every virtual server",
        query: ".ltm.virtual[].pool |= basename(.)",
        comment: "`basename` gives the last part of the path. `|=` stores it in the same field.",
    },
    Example {
        title: "Rename one object in every place",
        query: "rename(\"/Common/old_pool\", \"/Common/new_pool\")",
        comment: "Does the same work as `f5 rename`. If the object is not there, nothing changes and the result is 0.",
    },
    Example {
        title: "Move every object from /Tenant_A/ to /Tenant_B/",
        query: "rename_partition(\"Tenant_A\", \"Tenant_B\")",
        comment: "Changes the name of each object and each use of it: destinations, pool members and names in iRules. It also renames the partition. F5Q refuses this for `/Common`, because every partition can see the objects in it.",
    },
    Example {
        title: "Move every pool out of /Common/ and leave the other objects",
        query: ".ltm.pool[\"~^/Common/\"] | .name |= with_partition(., \"Tenant_A\")",
        comment: "Changes only the pools and the places that name them. Virtual servers and iRules stay in their partition.",
    },
    Example {
        title: "Set the route domain of every destination",
        query: ".ltm.virtual[] | .destination |= with_route_domain(., 7)",
        comment: "Sets or replaces the route domain. The partition and the port stay the same.",
    },
    Example {
        title: "Move to a new network and keep the route domain",
        query: ".ltm.virtual[] | .destination |= ip(\"192.168.9.0/24\", .)",
        comment: "`ip` changes only the network part of the address. The host part, the route domain and the port stay the same.",
    },
    Example {
        title: "Count the virtual servers of each partition",
        query: "[.ltm.virtual[]] | group_by(partition(.\"full-path\")) | map({partition: (.[0].\"full-path\" | partition(.)), count: length})",
        comment: "`group_by` puts the virtual servers of one partition in one list. `map` shows the partition and the length of each list. ``[.ltm.virtual[].\"full-path\" | partition(.)] | unique`` shows only the partitions.",
    },
    Example {
        title: "Set port 0 on every development virtual server",
        query: ".ltm.virtual[] | select(contains(.name, \"_dev_\")) | .destination |= sub(., \":[0-9]+$\", \":0\")",
        comment: "`sub` replaces the text that fits the regular expression. Use `--in-place` to change the file.",
    },
    Example {
        title: "Read LTM and GTM files in one query",
        query: "$ltm.ltm.virtual[].name",
        comment: "Give more than one file to the command. Each file gets the name of its file without the suffix, for example `$ltm`. Use `--name N=PATH` to choose another name.",
    },
    Example {
        title: "Change one of two files",
        query: "$ltm.ltm.virtual[\"/Common/vs_app\"].destination = \"/Common/192.168.1.1:443\"",
        comment: "Only `ltm.conf` changes, because the query starts at `$ltm`. Use `--in-place` to change the file.",
    },
    Example {
        title: "Follow links from one file to another with --merge",
        query: ".ltm.pool[] | referenced_by(.)",
        comment: "With `--merge` all files are one configuration. A link in one file can then end in another file. F5Q refuses this if two files have an object with the same kind and path.",
    },
    Example {
        title: "Pools that more than one virtual server uses",
        query: "[.ltm.virtual[].pool] | dupes",
        comment: "``dupes`` gives the values that are in the list more than one time, in order. ``unique`` gives each value one time.",
    },
    Example {
        title: "Virtual servers in order of the number of pool members",
        query: "[.ltm.virtual[]] | sort_by(.pool.members | length) | map(.name)",
        comment: "``sort_by`` puts the list in the order of the value in the brackets. ``map`` then shows only the name.",
    },
    Example {
        title: "The pool with the most members",
        query: "[.ltm.pool[]] | max_by(.members | length)",
        comment: "``max_by`` gives the entry with the largest value. ``min_by`` gives the smallest, and ``min_max`` gives both.",
    },
    Example {
        title: "Change every text of a virtual server to lower case",
        query: ".ltm.virtual.web_vs | walk(if type == \"string\" then ascii_downcase else . end)",
        comment: "``walk`` goes to each value of the object, from the inside to the outside. The condition changes only the texts.",
    },
    Example {
        title: "Make an index of the virtual servers by name",
        query: "[.ltm.virtual[]] | INDEX(.name)",
        comment: "``INDEX`` gives an object with the name as the key. The function takes a list, so the brackets collect the virtual servers first.",
    },
];

/// Render the cookbook as a single string.
#[must_use]
pub fn format_examples() -> String {
    use std::fmt::Write as _;

    let mut out = String::from("F5 QUERY DSL — COOKBOOK\n\n");
    for (index, ex) in EXAMPLES.iter().enumerate() {
        let n = index + 1;
        let _ = writeln!(out, "  {n}. {}", ex.title);
        let _ = writeln!(out, "     $ f5 query '{}' bigip.conf", ex.query);
        let _ = writeln!(out, "     -- {}", ex.comment);
        out.push('\n');
    }
    out.push_str("More: see docs/kcs/features/kcs-feature-bigip-query.md\n");
    out.push_str("      and docs/references/f5_query/dsl.md\n");
    out
}

#[cfg(test)]
mod tests {
    use super::format_examples;

    #[test]
    fn examples_are_non_empty_with_expected_header() {
        let e = format_examples();
        assert!(!e.is_empty(), "cookbook must not be empty");
        assert!(
            e.starts_with("F5 QUERY DSL — COOKBOOK"),
            "cookbook must start with the expected header, got: {:?}",
            &e[..e.len().min(40)]
        );
        assert!(e.ends_with('\n'), "cookbook must end with a newline");
    }
}
