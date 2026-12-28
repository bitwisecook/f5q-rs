// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! Graph-backed reference builtins (`category="graph"`).
//!
//! `refs(obj)` returns the objects an object references (forward edges);
//! `referenced_by(obj)` returns the objects that reference it (reverse edges);
//! `references_to(path)` is the path-keyed reverse query; and
//! `check_partition_visibility()` audits every reference against the F5
//! partition-visibility rules. All four walk the same BIG-IP reference graph
//! `f5 grep` uses: the links of an [`ObjectGraph`](crate::view::ObjectGraph).
//!
//! These are registered as [`Builtin::Ctx`](super::Builtin::Ctx) because they
//! need the parsed config(s) to walk: the evaluator hands them
//! `&mut EvalContext`, from which they resolve the relevant [`Root`] (the
//! object's originating config in non-merge mode).

use std::collections::BTreeSet;
use std::rc::Rc;

use bigip_conf_tree::value::ObjectPath;
use bigip_object::Object;

use crate::errors::QueryError;
use crate::eval::{EvalContext, Root};
use crate::projection;
use crate::value::Value;
use crate::view::{Direction, ObjectGraph};

use super::{BuiltinSpec, as_str, type_name};

/// Resolve the [`Root`] that owns `config_uri`: the active root if its uri
/// matches, else a named root.
/// Used to validate that an object came from a config and to pick the graph
/// to walk. The root serves a namespace-wide graph under `--merge` and a
/// source-scoped one otherwise, so callers do not branch on merge mode.
fn root_for_uri(ctx: &EvalContext, config_uri: &str) -> Result<Rc<Root>, QueryError> {
    if config_uri.is_empty() {
        return Err(QueryError::builtin(
            "graph builtins require an object loaded from a config",
        ));
    }
    if ctx.root.uri == config_uri {
        return Ok(Rc::clone(&ctx.root));
    }
    if let Some(root) = ctx.named_roots.get(config_uri) {
        return Ok(Rc::clone(root));
    }
    // Under `--merge` the object may originate from a sibling source that is
    // only part of the merged namespace (not bound as a `$name`); accept it.
    if let Some(root) = ctx.merged_roots().into_iter().find(|r| r.uri == config_uri) {
        return Ok(root);
    }
    Err(QueryError::builtin(
        "graph builtins called outside an active query context",
    ))
}

/// Shared body for `refs` / `referenced_by`: the object-relative graph walk.
fn object_relative_refs(
    name: &str,
    args: &[Value],
    ctx: &EvalContext,
    direction: Direction,
) -> Result<Value, QueryError> {
    let Value::ObjectRef(obj) = &args[0] else {
        return Err(QueryError::builtin(format!(
            "{name}: argument 1 must be an object, got {}",
            type_name(&args[0])
        )));
    };
    let root = root_for_uri(ctx, &obj.config_uri)?;
    let graph = whole_graph(&root);
    let related = graph.neighbours(&obj.full_path, direction);
    let out: Vec<Value> = related
        .into_iter()
        .filter_map(Object::name)
        .filter(|name| *name != obj.full_path)
        .map(|name| Value::Str(name.to_owned()))
        .collect();
    Ok(Value::List(out))
}

/// The graph of the root, for a walk that can end at any kind.
fn whole_graph(root: &Root) -> Rc<ObjectGraph> {
    graph_of(root, projection::kinds())
}

/// The graph of the root, for a walk that ends at these kinds in any source of
/// the namespace.
fn graph_of<'k>(root: &Root, kinds: impl Iterator<Item = &'k str> + Clone) -> Rc<ObjectGraph> {
    match root.merged_view.borrow().as_ref() {
        Some(view) => view
            .roots()
            .iter()
            .for_each(|root| root.touch(kinds.clone(), false)),
        None => root.touch(kinds, false),
    }
    root.graph()
}

/// `refs(obj)` — forward edges (the objects `obj` references).
fn bi_refs(args: &[Value], ctx: &mut EvalContext) -> Result<Value, QueryError> {
    object_relative_refs("refs", args, ctx, Direction::Forward)
}

/// `referenced_by(obj)` — reverse edges (the objects that reference `obj`).
fn bi_referenced_by(args: &[Value], ctx: &mut EvalContext) -> Result<Value, QueryError> {
    object_relative_refs("referenced_by", args, ctx, Direction::Reverse)
}

/// `references_to(path)` — reverse query keyed by a literal full-path string.
/// Identity-shaped (exact seed), de-duplicated, in graph order.
fn bi_references_to(args: &[Value], ctx: &mut EvalContext) -> Result<Value, QueryError> {
    let target = as_str(&args[0], "references_to", 1)?;
    let target = target.trim();
    if target.is_empty() {
        return Ok(Value::List(Vec::new()));
    }
    let graph = whole_graph(&ctx.root);
    let related = graph.neighbours(target, Direction::Reverse);
    let mut seen: Vec<String> = Vec::new();
    for name in related.into_iter().filter_map(Object::name) {
        if name != target && !seen.iter().any(|s| s == name) {
            seen.push(name.to_owned());
        }
    }
    Ok(Value::List(seen.into_iter().map(Value::Str).collect()))
}

/// `check_partition_visibility()` — every reference whose referrer partition
/// can't see the target partition, as sorted `"<referrer> -> <target>"`
/// strings. It follows the links of every object that is not part of another.
fn bi_check_partition_visibility(
    _args: &[Value],
    ctx: &mut EvalContext,
) -> Result<Value, QueryError> {
    let root = &ctx.root;
    let graph = whole_graph(root);

    let mut violations: BTreeSet<String> = BTreeSet::new();
    for referrer_path in graph.names() {
        let Some(referrer) = ObjectPath::try_parse(referrer_path) else {
            continue;
        };
        let targets = graph.neighbours(referrer_path, Direction::Forward);
        for name in targets.into_iter().filter_map(Object::name) {
            if name == referrer_path {
                continue;
            }
            let Some(target) = ObjectPath::try_parse(name) else {
                continue;
            };
            if referrer.partition().can_see(target.partition()) {
                continue;
            }
            violations.insert(format!("{referrer_path} -> {name}"));
        }
    }
    Ok(Value::List(
        violations.into_iter().map(Value::Str).collect(),
    ))
}

/// Compute a rule's forward references (`max_depth=1`) classified into
/// `(pools, persists, data_groups)`.
/// Each bucket is de-duplicated and sorted.
#[must_use]
pub(crate) fn extract_rule_refs(
    full_path: &str,
    root: &Rc<Root>,
) -> (Vec<String>, Vec<String>, Vec<String>) {
    let kinds = ["ltm pool", "ltm persistence", "ltm data-group"];
    let graph = graph_of(root, kinds.into_iter());
    let related = graph.neighbours(full_path, Direction::Forward);
    let mut pools: BTreeSet<String> = BTreeSet::new();
    let mut persists: BTreeSet<String> = BTreeSet::new();
    let mut data_groups: BTreeSet<String> = BTreeSet::new();
    for object in related {
        let Some(name) = object.name().filter(|name| *name != full_path) else {
            continue;
        };
        let Some((_, object_type)) = object.kind().as_str().split_once(' ') else {
            continue;
        };
        let bucket = if object.kind().as_str() == "ltm pool" {
            &mut pools
        } else if object.kind().as_str().starts_with("ltm persistence") {
            &mut persists
        } else if object_type.starts_with("data-group") {
            &mut data_groups
        } else {
            continue;
        };
        bucket.insert(name.to_owned());
    }
    (
        pools.into_iter().collect(),
        persists.into_iter().collect(),
        data_groups.into_iter().collect(),
    )
}

/// Distinct reverse-referrer full-paths of `target` over the root graph — a
/// one-hop reverse, exact-match walk (the same the `rename` builtin uses). The
/// seed (`target` itself) is excluded.
#[must_use]
pub(crate) fn reverse_referrers(target: &str, root: &Rc<Root>) -> Vec<String> {
    let graph = whole_graph(root);
    let mut out: Vec<String> = Vec::new();
    let users = graph.neighbours(target, Direction::Reverse);
    for name in users.into_iter().filter_map(Object::name) {
        if name != target && !out.iter().any(|s| s == name) {
            out.push(name.to_owned());
        }
    }
    out
}

/// Registry entries for the graph builtins (all [`Builtin::Ctx`]).
pub(crate) fn registrations() -> Vec<(&'static str, BuiltinSpec)> {
    vec![
        super::ctx_broadcast("refs", "graph", 1, Some(1), bi_refs),
        super::ctx_broadcast("referenced_by", "graph", 1, Some(1), bi_referenced_by),
        super::ctx("references_to", "graph", 1, Some(1), bi_references_to),
        super::ctx(
            "check_partition_visibility",
            "graph",
            0,
            Some(0),
            bi_check_partition_visibility,
        ),
    ]
}
