# F5 CLI architecture

> **Audience:** Developer / Maintainer
> **Type:** Architecture

F5Q builds and publishes the native `f5-query` binary (crate `crates/f5q-cli`), a
separate top-level binary from the `tcl` binary. It is a pure-Rust,
`unsafe`-free binary, built around three layers:

1. **Verb registry** (`crates/f5q-cli/src/cli.rs`,
   `crates/f5q-cli/src/lib.rs`) — a `clap` derive command tree with no
   auto-discovery.  Every verb is a variant of the `Command` enum in
   `cli.rs` (kebab-cased variant names become verb names,
   `#[command(visible_alias = …)]` supplies the aliases), and the
   `irule` verb group is a nested `IruleCommand` sub-enum.  Shared
   surfaces — the `--format` scf/tmsh/tmsh-delta flag, UCS passphrase
   handling, and the `f5mku` master-key flags — are reusable
   `#[derive(Args)]` structs flattened into each verb.  `lib.rs::dispatch`
   matches on the parsed `Command` and calls the matching handler in
   `crates/f5q-cli/src/commands/` (one module per verb, e.g.
   `commands/grep.rs`, `commands/query.rs`, `commands/irule.rs`); a new
   verb is wired in by adding an enum variant, a `commands/` module, and a
   `dispatch` arm.  `main.rs` is a thin `f5q_cli::run(std::env::args_os())`
   entry point (same thin-main-over-lib shape as `tcl-cli` /
   `tcl-lsp-server`).

2. **Core analysis** ([bigip-conf-rs](https://github.com/bitwisecook/bigip-conf-rs)) — the BIG-IP object model and
   config parser crate: a parser (`src/parser/`), a typed object model
   (`src/model/`, whose schema is reused from `tcl_registry::bigip`), a
   reference graph (`src/graph.rs` plus the reference extractors in
   `src/links.rs` / `src/refs.rs`), a lint / validation registry
   (`src/lint.rs`, `src/validator.rs`), emitters (canonical SCF via
   `src/canonical.rs`, `tmsh` script via `src/tmsh_emit.rs`, SCF→AS3 via
   `src/convert.rs`), secret/IP redaction (`src/redact.rs`,
   `src/secrets.rs`), PCAP remapping (`src/pcap_remap.rs` with the parsed
   F5 HSB trailer in `src/f5_trailer.rs`), object statistics
   (`src/stats.rs`), and the graph-driven analyses `src/cleanup.rs` /
   `src/grep.rs`.  The `f5 query` DSL lives in its own crate,
   `crates/f5q-query` (see
   [`f5-query-dsl.md`](../../references/f5_query/dsl.md) for grammar, value
   model, edit pipeline, and jq-compatibility notes, and
   [`f5-query-dsl-builtins.md`](../../references/f5_query/builtins.md) for the
   hand-maintained per-function reference).  The verb handlers in
   `crates/f5q-cli/src/commands/` are thin shells over these two crates —
   they do file I/O and argument shaping, then hand the parsed
   `BigipConfig` to the engine (`diff`, `explain`, and the rest all build
   on `bigip-conf`).

3. **Networking** ([bigip-rs](https://github.com/bitwisecook/bigip-rs) and `crates/f5q-cli/src/commands/remote/`)
   — `bigip-conf-io` is the pure-Rust input layer: UCS archive extraction
   (`src/ucs.rs`, gzip-tar via `flate2` + `tar`, with encrypted UCS
   handled as an OpenPGP-symmetric message in `src/openpgp.rs` /
   `src/aes_cfb.rs` using the RustCrypto `aes` stack — no shelling out to
   `gpg`) and the `read_path` / `load_paths` resolver (`src/paths.rs`).
   The shared `bigip-conf-rest` library owns iControl REST, SSH/SFTP and tmsh transport,
   resource addressing, transaction protocol and checked object updates.
   The CLI's `remote/` modules provide credential resolution with XDG
   config, command payload shaping and the in-process SSH transport
   (`russh` and `russh-sftp`). With `--transport auto`, fetch uses SSH only
   when the REST port does not answer.
   [Shared REST workspace sync](bigip-rest-workspace-sync.md)

## Verb taxonomy

The verbs cover the operator workflow end-to-end:

```
acquire ─→ analyse ─→ transform ─→ round-trip
fetch       stats         rename                pull
extract     graph         redact / unredact     push
            explain       pcap-remap
            explain-flow  split / merge
            diff          convert (UCS↔SCF / SCF→AS3)
            grep          tmsh (SCF→tmsh script)
            cleanup       query (DSL-driven property edits)
            query         encrypt-secrets / decrypt-secrets
            validate      enrich-pcapng / enrich-wireshark
            registry-dump
            irule …
```

`query` straddles the analyse + transform columns — it is both a
read-only filter / projector (replacing some `grep` / `stats`
patterns when the predicate is property-shaped) and a write-back
engine that covers any DSL-expressible identity or property edit.
`f5 rename` is a thin shell that constructs a `rename(OLD, NEW)`
expression and runs it through the query engine, so the two verbs share
one rewrite path.

`irule` is a sub-command group rather than a top-level verb: the
`IruleCommand` sub-enum in `crates/f5q-cli/src/cli.rs` hosts its sub-verbs
(`event-order`, `event-info`, `lint`, `trace`, `extract`,
`format`, `minify`, `context`), dispatched by
[`commands::irule::run_irule`](../../../crates/f5q-cli/src/commands/irule.rs);
new sub-groups follow the same nested-`Subcommand` shape. `pgo`
(profile-guided branch-reorder suggestions) is deliberately not a
sub-verb here — the module doc on `commands::irule` says why.

`explain-flow` picks candidate events from capture observations and the
virtual server's profiles, then orders the selected events through
`EventRegistry::order_events`. Pool monitor linting, transitive iRule context
and AS3 conversion parse LTM pool and member rules with `MonitorExpression`.
AS3 conversion emits the monitor list and threshold together and reports a
warning when either cannot be represented.

## Query DSL

`crates/f5q-query` is the largest single core-analysis crate.  It
exposes a small jq-flavoured language that surfaces the parsed
`BigipConfig` as a navigable tree (`.ltm.virtual[]`,
`.ltm.pool["/Common/x"]`, …), supports stream / list / scalar
values, and routes mutating expressions through the same
token-bounded rewrite engine `f5 rename` uses.  Identity-field
writes (`.<kind>[X].name = Y`) are kind-scoped so a pool and a
virtual sharing a full-path don't collide.

Internal layering:

- `lexer.rs`, `ast.rs`, `parser.rs` — recursive-descent parser
  producing a small AST.
- `value.rs`, `projection.rs` — runtime value model (Stream,
  PathRef, ObjectRef, FieldSlot) and the BigipConfig → tree
  projection that backs path navigation.
- `eval.rs` — walks the AST, collecting `EditOp`s into an
  `EditPlan` rather than mutating in place.
- `edit_plan.rs` — routes identity writes through
  `rewrite.rs`'s `rename_object` with kind-scoping, materialises or
  extends compound list blocks (`rules`, `profiles`, `persist`,
  `policies`, `members`) on `+=` / `=`, reconstructs field edits
  from source spans in ascending order, and
  rejects overlapping edits.
- `builtins/` — the function library (`ip`, `partition`,
  `rename`, `rename_partition`, …), split into per-category modules
  (`net.rs`, `string.rs`, `rename.rs`, `graph.rs`, …). The registry's
  `BuiltinSpec` metadata feeds runtime dispatch and `f5 query
  --help-builtins [NAME]`, which renders category, arity, dispatch flags, and
  any registered note; it does not render the per-function prose. The prose
  in `docs/references/f5_query/builtins.md` is authored by hand. An xtask
  checks only that its builtin heading names match the registry.
- `grammar.rs`, `examples.rs`, `manual.rs` — terminal-friendly grammar
  reference and the worked-example cookbook surfaced by
  `--help-dsl` / `--help-examples` / `--help-manual`.
- `runner.rs` — `;`-separated statements evaluate in order
  against the evolving source, so multi-step migrations
  (e.g. `rename_partition(...) ; .X[].destination |= ip(...)`)
  compose naturally.

## Reference graph

Every verb that walks references uses one builder in
[`rust/bigip-conf/src/graph.rs`](https://github.com/bitwisecook/bigip-conf-tree-rs/blob/main/crates/bigip-conf-tree/src/graph.rs).
It returns nodes-by-URI plus edges covering both
configuration-property references (a virtual's `pool`, a pool member's
`monitor`, etc.) and iRule body references (`pool`,
`class match … <data-group>`, `persist`, `snatpool`, `virtual`,
`node`, `LSN::pool`, `STATS::*`, `ifile`, etc.); the reference
extractors live alongside in `src/links.rs` / `src/refs.rs`.  `f5
cleanup`, `f5 grep`, `f5 graph`, `f5 explain`, and `f5 stats` all consume
the same graph.  Lint rules in `rust/bigip-conf/src/lint.rs` see a
*merged* `BigipConfig` so cross-file refs aren't reported as orphans.

## IP-redaction model

`rust/bigip-conf/src/redact.rs` defines a stable, reversible IP map:

- Source CIDRs are inferred from the data: every public IPv4 literal
  is grouped by its enclosing `/24` (or `/64` for IPv6).  Operators
  can override with `--source-cidr CIDR` (repeatable).
- Each unique source CIDR is assigned a same-prefix-length target
  CIDR out of a configurable pool (default RFC1918 plus `fd00::/8`).
  Allocation is greedy by first-seen order so the same input always
  produces the same map.
- Within each CIDR, host bits map either **direct** (identity, default)
  or **shuffle** (a deterministic Fisher-Yates permutation seeded by a
  per-CIDR key derived from `--seed`).  Shuffle is capped at 20 host bits
  (1,048,576 permutation entries); wider host widths fall back to
  direct silently.
- The full assignment + IP cache lives in a TOML sidecar
  (`<output>.redact.toml` by default).  `f5 redact --map-file PATH`
  also accepts the file as input — when supplied, every prior
  assignment is reused so successive redactions stay consistent
  (essential when iterating with F5 support across many redacted
  artefacts).
- `f5 unredact` reads the sidecar and walks the map in reverse over
  any text (configs, support emails, log snippets).
- `f5 pcap-remap` (`rust/bigip-conf/src/pcap_remap.rs`) applies the same
  map to a PCAP capture: rewrites IPv4/IPv6 src/dst at the IP layer,
  recomputes header + TCP/UDP/ICMP checksums, and sweeps the F5 HSB
  trailer (parsed via `src/f5_trailer.rs`) for any byte sequence matching
  a known real address.  Replacements are length-preserving so the
  trailer's TLV structure stays valid.  L4 payload bytes are never
  scanned.

## tmsh emission

`rust/bigip-conf/src/tmsh_emit.rs` walks `BigipConfig` in dependency order
(partitions → nodes → monitors → data-groups → profiles → snat-pools /
persistence → pools → iRules → virtuals) and renders each object as a
single `tmsh create` (or `--modify`) command.  Properties not modelled
by `BigipConfig` are recovered from the original SCF stanza text via the
canonical block emitter in
[`rust/bigip-conf/src/canonical.rs`](https://github.com/bitwisecook/bigip-conf-tree-rs/blob/main/crates/bigip-conf-tree/src/canonical.rs),
so iRule bodies, monitor send/recv strings, and similar arbitrary
content survive the round-trip verbatim.

## File layout

```
crates/f5q-cli/                          ← the `f5-query` binary crate
├── src/main.rs                       ← thin f5q_cli::run(args) entry point
├── src/cli.rs                        ← clap Command / IruleCommand tree
├── src/lib.rs                        ← run + dispatch (verb registry)
├── src/f5mku.rs                      ← f5mku master-key crypto helpers
└── src/commands/                     ← one module per verb
    ├── cleanup.rs grep.rs …            (graph-driven analyses)
    ├── query.rs                        (query-DSL front end)
    ├── irule.rs                        (irule sub-command group)
    └── remote/                        ← network/auth
        ├── auth.rs                     credential resolution + XDG
        ├── rest.rs                     iControl REST client (ureq+rustls)
        ├── ssh.rs                      in-process SSH/SFTP client (russh)
        ├── json_compat.rs              iControl JSON shape helpers
        └── object_io.rs                single-object pull/push

rust/bigip-conf/src/                   ← BIG-IP object model + parser
├── parser/                           ← SCF tokeniser + block extractor
├── model/                            ← BigipConfig typed object family
├── graph.rs links.rs refs.rs         ← reference graph + extractors
├── cleanup.rs grep.rs                ← graph-based analyses
├── stats.rs                          ← object statistics
├── lint.rs validator.rs              ← lint rule registry
├── canonical.rs                      ← canonical SCF block emitter
├── redact.rs secrets.rs              ← stable IP map + secret redaction
├── pcap_remap.rs f5_trailer.rs       ← PCAP read/write/checksum + trailer
├── tmsh_emit.rs                      ← SCF → tmsh script
└── convert.rs                        ← SCF → AS3 declaration

bigip-rs/rust/bigip-conf-io/src/       ← input layer
├── ucs.rs                            ← UCS archive handling (gzip-tar)
├── openpgp.rs                        ← encrypted-UCS OpenPGP-symmetric
└── paths.rs                          ← read_path / load_paths resolver

crates/f5q-query/src/             ← the f5 query DSL engine
```

## Adding a new verb

1. Add a variant to the `Command` enum in `crates/f5q-cli/src/cli.rs` (the
   kebab-cased variant name becomes the verb; add
   `#[command(visible_alias = …)]` for aliases and flatten any shared
   `Args` structs).
2. Add a `dispatch` arm in `crates/f5q-cli/src/lib.rs` calling the handler.
3. Create `crates/f5q-cli/src/commands/<name>.rs` with the handler and
   register the module in `commands/mod.rs`.  Put any non-trivial logic
   in `rust/bigip-conf` (or `crates/f5q-query`) so it can be tested
   independently of `clap`.
4. Add a CLI integration test under `crates/f5q-cli/tests/` and (for logic)
   a unit test in the owning crate.
5. Document the new verb in `docs/kcs/features/kcs-feature-f5q-cli.md`
   and `README.md`.

The `auto` transport permits the existing SSH fallback after a confirmed
pre-send REST connection failure, such as a DNS failure, TCP refusal or
connect timeout. An overall deadline or a response-body failure leaves
delivery uncertain and does not qualify for fallback.
