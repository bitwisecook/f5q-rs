# What each source gives a query

This page records how F5Q reads an archive, iControl REST and tmsh at `a2860d3`, before queries move to adaptor views. The named tests and golden files hold these results. A migration should change a golden file only where someone has reviewed the difference.

F5Q evaluates a query over configuration text only. REST and tmsh reach a query after another command turns them into text.

| Source | Command | Reaches a query? | Evidence |
| --- | --- | --- | --- |
| SCF or `bigip.conf`, file or stdin | `query` | Yes | `text.json` |
| UCS or QKView, file or stdin | `query` | Yes, with the same answers as the SCF | `text.json` |
| Encrypted UCS | `query` with `F5_UCS_PASSPHRASE` | Yes | `an_encrypted_ucs_answers_like_the_plain_one` |
| tmsh, whole configuration over SSH | `fetch --transport ssh`, then `query` | Yes, with the same answers as the SCF, for each `--format` | `text.json` |
| tmsh, `tmsh list` output | `query` on stdin | Yes, as text | `tmsh-list.json` |
| tmsh, named fields over SSH or REST | `tmsh-read` | No. It prints one observation. | `tmsh-read.json` |
| REST, one object | `pull`, then `query` | Partly. See [REST](#rest). | `rest-pull.json` |
| REST, whole configuration | `fetch --transport rest` | **Missing.** The pinned client refuses the UCS save before it connects. | `rest_cannot_fetch_a_whole_configuration` |

The golden files are in `crates/f5q-cli/tests/fixtures/sources`.

## Fields

`crates/f5q-query/tests/fixtures/field-inventory.json` lists every field of the 54 projected kinds. Its `absent` part gives the value of each field that the text does not state. Its `stated` part gives the fields that nine committed configurations do state.

Text queries behave as follows.

| Case | Result |
| --- | --- |
| A field that the text does not state | `""`, `[]`, `false` or `0`, by field. A query cannot tell it from a stated empty value, and gets no default. |
| A field name that the kind does not have | Error, `no field`, exit 2 |
| An object or kind that is not there | Error, `no entry`, exit 2 |
| A module without projected kinds, such as `asm` | An empty container, exit 0 |
| A link to a missing object | `.pool.name` gives `null`, and `refs` omits the target |
| A pool member named `web1:8443` | `port` is `0`, because only a stated `port` is read |
| A quoted description | The text keeps its backslashes |
| A name without a partition | `/Common`, also in the file of another partition of a UCS. `--partition` overrides it. |
| `source_file` | The URI of the input, or `stdin://input`. The archive member is lost. |
| An edit with `--write` | Changes the named value or name, and keeps all other text |
| An edit with `--in-place` on a UCS | Refused, and the archive is unchanged |

`tmsh-read` does separate its states. It gives `present`, `unknown` or an error, with a revision hash. One field that it cannot project makes the whole observation `unknown`.

## REST

`pull` accepts seven kinds: `data-group-internal`, `monitor-http`, `monitor-tcp`, `node`, `pool`, `rule` and `virtual`. It renders four of them as stanzas with a few fields each.

| Kind | Fields in the stanza | Lost against the same object in text |
| --- | --- | --- |
| `virtual` | destination, pool, rules | profiles, policies, mask, source, protocol, state, VLANs |
| `pool` | monitor, load balancing mode, and members if the reply has them | members, description |
| `node` | address | description, monitor |
| `rule` | body | Nothing in this fixture |
| Monitors and data groups | None. The stanza is a comment. | The whole object |

`pull` does not ask for `expandSubcollections`, so the fixture server returns only a link for the pool members, and the query finds none. REST also states device defaults. `load-balancing-mode` is `round-robin` where the text gives `""`.

`fetch` uses `auto` unless told otherwise. If the REST port answers, `auto` reads the version, meets the refused save, and stops with exit 2. It does not try SSH. Use `--transport ssh` until the REST save is available.

## Tests that already cover the language

These suites run on text and do not depend on the source.

| Behaviour | Tests |
| --- | --- |
| Lexer, parser, evaluator, builtins and output modes | `crates/f5q-query/tests/integration` |
| Links, reverse links, merged sources and partition checks | `integration/graph.rs`, `query_merge.rs` |
| Edits and renames | `integration/edit_plan.rs`, `query_mutation.rs` |
| Forensic archive files and certificates | `integration/files.rs`, and the unit tests in `commands/query.rs` |

## Updating the golden files

```sh
F5Q_BLESS=1 cargo test --locked -p f5q-cli --all-features --test sources
F5Q_BLESS=1 cargo test --locked -p f5q-query --all-features --test integration field_inventory
git diff --stat
```

## To verify on a BIG-IP

The loopback replies are synthetic apart from one `tmsh list` excerpt. These checks need a device.

| Check | Setup | Expected |
| --- | --- | --- |
| `pull pool` for a pool with members | Any guest, read-only account with REST access, one pool with two members | The reply has `membersReference` with a link and no `items`, and the stanza has no members |
| `tmsh-read` over SSH and over REST for a virtual server, pool and iRule | Any guest, an account that can run tmsh on both carriers | Both give the same value and revision. A missing name gives exit 2 and code `01020036`. |
| `fetch --transport ssh --format both`, then the queries in `sources.rs` on `config.scf` and `config.ucs` | Any guest, administrator, permission to save an SCF and a UCS. This writes files under `/var/local`, and the pinned client does not delete them. Remove `f5_fetch_*` afterwards. | The two files give the same answers for the objects in both |
| `fetch` with the default transport | Any guest with REST and SSH | Exit 2 with `live iControl REST mutation is disabled`, no UCS on the device |
| One application captured as SCF, UCS, REST objects and `tmsh list` | One guest, a scratch partition with the objects in `checkout.conf` | Replaces `checkout.json` and the synthetic tmsh replies with recorded ones |
| `query` on a real QKView | A QKView from any guest | The same answers as the SCF for the configuration in both |
