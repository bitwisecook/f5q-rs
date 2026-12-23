# Upgrading the BIG-IP dependency pins

F5Q is ported to the current BIG-IP libraries. `bigip-conf-rs.rev` names the tag for the port. `bigip-control-rs.rev` still names `bigip-deps-v1`, because the control SDK has no newer tag. A build that starts with `sync-bigip-dependencies.sh`, as CI does, therefore fails until that pin moves.

## State on 2026-12-23

| Repository | The pins on main give | The port was built with | Tag to pin |
| --- | --- | --- | --- |
| bigip-archive-rs | `53438af` (`v0.1.1`) | `e91d7b5` | `bigip-connections-v1.1`, through bigip-conf-rs |
| bigip-conf-tree-rs | `d537105` (`bigip-tree-v1`) | `bigip-shared-object-v2` | `bigip-shared-object-v2`, through bigip-conf-rs |
| bigip-conf-rs | `dd7d6a0` (`bigip-deps-v1`) | `9c34dec` | `bigip-shared-object-v2`. This branch pins it. |
| bigip-control-rs | `47800e6` (`bigip-deps-v1`) | `429b83df` | **None yet.** It follows the acceptance gate. |

`bigip-conf-rs.rev` and `bigip-control-rs.rev` are the only pins in F5Q. `sync-bigip-dependencies.sh` takes the archive and tree revisions from bigip-conf-rs, and ignores the ones that bigip-control-rs names. At the revisions above, both name the same archive and tree tags.

## Order

1. **bigip-conf-rs.** Done: `bigip-shared-object-v2` is `9c34dec`.
2. **bigip-control-rs.** Tag the revision that passes the acceptance gate.
3. **f5q-rs.** Set `bigip-control-rs.rev` to the new tag, run the checks below from clean siblings, and merge the port.
4. **bigip-report.** Move its F5Q pin last. It builds F5Q for WebAssembly, so check that target too.

## What changed for a user

- **Links.** `bigip_conf_tree::objects::read_view` replaces the older reference graph. `referenced_by` now finds the link from an LTM policy to a pool.
- **`grep --direction both`.** The answer is what the match uses and what uses the match. It no longer has the other users of a shared object, so it is shorter. Node ids in the JSON output are `file:line:column:kind:name`, and a range starts at the header of the stanza.
- **`fetch`.** `auto` tries SSH only if the REST port does not answer. The SSH transport deletes its files from the device.
- **`push`.** A live write is still refused with the same message, now before it connects. A write needs a transaction with a journal, and a raw payload does not give one.
- **Defaults and absent fields.** Both read as an empty value, as before. The new function `field_state` tells them apart, and `provenance` gives the source, archive file and revision. See [What each source gives a query](f5-query-sources.md).
- **Quoted values.** A query gives a value without its quotes and backslashes. Before, a description kept its backslashes, and the subject of a certificate kept its quotes. An edit writes them again.
- **Full names.** An address or link without a folder gets one, such as `/Common/10.0.2.100` in a SNAT pool.
- **HA groups.** They are at `.sys["ha-group"]`, because the tmsh type is `sys ha-group`. Before, they were at `.cm["ha-group"]`, which matched nothing on a BIG-IP. `state` replaces `enabled-state`.
- **`none`.** A field with `none` is empty.
- **Edits after other characters.** An edit of a pool member, or of a stanza, is in the right place in a file with characters outside ASCII.

## What still reads text

- **Edits.** An edit changes the text of the source at the position of the field.
- **`pull`.** It writes one REST object as a stanza.
- **Two gaps in the views.** The adaptor does not read the text of `apm report default-report`, so F5Q reads its stanza. The adaptor seals secrets, so F5Q takes the value of a secret in a file from the text.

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
