# Upgrading the BIG-IP dependency pins

This is the plan for moving F5Q from `bigip-deps-v1` to the current BIG-IP libraries. Nothing here has been applied. The pins stay until the migration is released.

## State on 2026-12-22

| Repository | F5Q builds with | Current main | Tag on main |
| --- | --- | --- | --- |
| bigip-archive-rs | `53438af` (`v0.1.1`) | `e91d7b5` | `bigip-connections-v1.1` |
| bigip-conf-tree-rs | `d537105` (`bigip-tree-v1`) | `0bb9549` | `bigip-shared-object-v1` |
| bigip-conf-rs | `dd7d6a0` (`bigip-deps-v1`) | `8da148a` | None |
| bigip-control-rs | `47800e6` (`bigip-deps-v1`) | `08839d1f`, 438 commits later | None |

`bigip-conf-rs.rev` and `bigip-control-rs.rev` are the only pins in F5Q. `sync-bigip-dependencies.sh` takes the archive and tree revisions from bigip-conf-rs, and ignores the ones that bigip-control-rs names. All repositories are siblings on disk, so there is one copy of each. The F5Q pins therefore move together, after bigip-conf-rs names the same archive and tree tags as bigip-control-rs.

## What a trial build showed

The trial used scratch clones at the main revisions above, with the control path changed to `crates/control`.

- bigip-conf-rs main passes its own tests with `bigip-connections-v1.1` and `bigip-shared-object-v1`. It needs new pins and a new `Cargo.lock`, and no source change.
- `f5q-query` fails to compile with 9 errors. All come from the older reference graph, which bigip-conf-tree-rs removed.
- With an empty stand-in for that graph, `f5q-query` compiles. Six graph tests then fail, as expected. In the field inventory, only the `refs` of iRules change, and those come from the graph. Every other field of the nine configurations stays the same.
- `f5q-cli` then fails with 18 errors, in the ten files below.

| Files in `crates/f5q-cli/src/commands` | Uses | Replacement on main |
| --- | --- | --- |
| `cleanup.rs`, `graph.rs`, `grep.rs`, `stats.rs` | `bigip_conf::graph::{GraphContext, build_bigip_object_graph}` | `bigip_conf_tree::objects::read_view` gives the view that the `bigip_conf` tools now take. `export_graph` also takes the files. |
| `remote/rest.rs`, `profile.rs`, `fetch.rs` | `managed::{NativeAppliance, BasicConnection}`, `api::Error` | `blocking::Adaptor` and `Device` over `driver::rest`, with the one `Error` |
| `fetch.rs`, `remote/ssh.rs` | `appliance::UcsName`, `UcsCollectionError`, `managed::{collect_ssh_configuration, allows_ssh_fallback}` | `files::ssh_collection::fetch`, which also deletes the files it made. The REST save goes through the artefact API of `files`. The fallback rule has no direct replacement. |
| `remote/object_io.rs` | `objects::{object_kind_names, object_to_scf_stanza}`, `pull_object`, `push_object` | Read with `Device::load`, and write with a transaction. The design gives the stanza text to `bigip-conf`. |
| `tmsh_read.rs` | `managed::{ReadDriver, TmshDriver}`, `lifecycle::{Kind, ObjectId}` | `driver::tmsh` through `Device::load` |
| `estate_plan.rs` | `archive::ArchiveDriver`, `lifecycle`, `observe::ObservationSource` | `driver::archive`, `estate`, and `ObservationSource` at the crate root |

The compiler stops at unresolved names, so more errors can follow in these files. `application_preview`, `invoke_bytes` and `MAX_REQUEST_BYTES` still exist in `bigip-control-protocol`. All repositories use the same `tcl-lsp` tag, `bigip-integration-v1`, so that pin does not move.

## Order

1. **bigip-conf-rs.** Set `bigip-archive-rs.rev` to `bigip-connections-v1.1` and `bigip-conf-tree-rs.rev` to `bigip-shared-object-v1`. Update the lock file, run the tests from a clean checkout, publish, and tag the commit.
2. **bigip-control-rs.** Tag the revision that passes the acceptance gate. Check that its archive and tree pins equal those of step 1.
3. **f5q-rs, one commit.** Set both `.rev` files to the new tags and the control path to `../bigip-control-rs/crates/control`. Port the graph users and the files above in the same commit, because no smaller step compiles.
4. **f5q-rs, migration.** Move projections onto adaptor views, then add REST and tmsh as query sources.
5. **bigip-report.** Move its F5Q pin last. It builds F5Q for WebAssembly, so check that target too.

Step 3 should keep `text.json`, `tmsh-list.json` and `field-inventory.json` unchanged. The graph change can reorder or add links, so review any difference in `refs` and `referenced_by`. `rest-pull.json` and `tmsh-read.json` record gaps that step 4 closes, and they should change there.

## Decisions for the migration

- **Absent and unknown fields.** Text queries return `""` for both today, and the adaptor separates them. Existing filters such as `select(.monitor == "")` depend on the current value.
- **Defaults.** REST states defaults that text omits. Parity needs a rule for which one a query sees.
- **`pull` and `push`.** The replacement for a write is a transaction with a journal, which changes the command.
- **`fetch --transport auto`.** The old fallback test is gone. Decide when SSH is tried.

## Checks for each step

```sh
bash scripts/dev/sync-bigip-dependencies.sh
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings -A clippy::assert_is_empty
cargo test --locked --workspace --all-features
cargo test --locked -p f5q-query --no-default-features --features x509 --test x509_only
cargo clippy --locked -p f5q-cli --no-default-features --lib -- -D warnings
CC_wasm32_unknown_unknown=clang cargo check --locked -p f5q-query --no-default-features --features x509 --target wasm32-unknown-unknown
```
