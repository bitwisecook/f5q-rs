# What each source gives a query

This page records what a query gets from an archive, iControl REST and tmsh. The named tests and golden files hold these results. A change should alter a golden file only where someone has reviewed the difference.

The engine reads configuration text. The control SDK reads a device into an adaptor view, and F5Q writes that view as stanzas for the engine.

| Source | Command | Reaches a query? | Evidence |
| --- | --- | --- | --- |
| SCF or `bigip.conf`, file or stdin | `query` | Yes | `text.json` |
| UCS or QKView, file or stdin | `query` | Yes, with the same answers as the SCF | `text.json` |
| Encrypted UCS | `query` with `F5_UCS_PASSPHRASE` | Yes | `an_encrypted_ucs_answers_like_the_plain_one` |
| Device over REST | `query` with `rest://HOST` | Yes. See [Devices](#devices). | `device.json` |
| Device over tmsh and SSH | `query` with `tmsh://HOST` | Yes. See [Devices](#devices). | `device.json` |
| tmsh, whole configuration over SSH | `fetch --transport ssh`, then `query` | Yes, with the same answers as the SCF, for each `--format` | `text.json` |
| tmsh, `tmsh list` output | `query` on stdin | Yes, as text | `tmsh-list.json` |
| tmsh, named fields over SSH or REST | `tmsh-read` | No. It prints one observation. | `tmsh-read.json` |
| REST, one object | `pull`, then `query` | Yes, for seven kinds | `rest-pull.json` |
| REST, whole configuration | `fetch --transport rest` | **Missing.** The UCS save is refused before it connects. | `rest_cannot_fetch_a_whole_configuration` |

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
| A name without a partition | The partition in the `partition` lines of such objects, if they all agree. Otherwise `/Common`, also in the file of another partition of a UCS. `--partition` overrides both. |
| `source_file` | The URI of the input, or `stdin://input`. The archive member is lost. |
| An edit with `--write` | Changes the named value or name, and keeps all other text |
| An edit with `--in-place` on a UCS | Refused, and the archive is unchanged |

`tmsh-read` does separate its states. It gives `present`, `unknown` or an error, with a revision hash. An object that is not there is an error with exit 2.

## Devices

```sh
export F5_PASSWORD
f5 query '.ltm.virtual[] | tsv(.name, .pool.name)' rest://admin@bigip.example
f5 query '.ltm.pool[] | .members[].name' tmsh://admin@bigip.example:22
```

`F5_USER` and `F5_PASSWORD` work as they do for `fetch`. An address with a password is refused, because other users of the computer can see the command line. REST checks the certificate of the device unless `--insecure` is given. `fetch`, `pull` and `profile` do not check it by default. The SSH user must be able to run `tmsh`.

- **Kinds.** F5Q reads only the kinds that the query looks at. `refs`, `referenced_by` and the other graph functions need every projected kind, and each tmsh read is a new SSH login. For such queries use `fetch --transport ssh` and query the file.
- **Edits.** A device is read-only. An assignment or `--in-place` ends with exit 2 before a change is sent.
- **What is missing.** A kind that the device does not have gives an empty container and a warning. A field that F5Q cannot write as text gives a warning that names it. `cm ha-group` is not in the control catalogue, so it is always missing.
- **Defaults.** A value that equals the default in the catalogue is left out, so `select(.monitor == "")` works as it does on text. REST also states values for which the catalogue has no default, such as `auto-lasthop default` and `connection-limit 0`. A query sees those.
- **Escapes.** A quoted text value can have other backslashes than the SCF has. The value is the same, but the text that `raw` output shows is not.

### Lists that REST loses

The adaptor drops a JSON list if the catalogue describes the field as text. The view then looks the same as an empty field. This affects eight list fields:

`cm device unicast-address`, `cm trust-domain ca-devices`, `ltm policy controls`, `ltm policy requires`, `sys dns name-servers`, `sys dns search`, `sys ntp servers` and `sys snmp agent-addresses`.

F5Q warns about each one that has no value. The adaptor also refuses a kind without a name, such as `sys dns`, over REST. A query for it ends with exit 2. Use `tmsh://` for these.

### Relative names

`tmsh list` leaves out the folder of a name in the current folder. LAB-41 shows such names together with a `partition` line. F5Q completes the name of the object, and a link without a folder, with that partition. If the output mixes partitions, give `--partition` or list one partition at a time.

`list` from `/` gives names such as `Shop/web`. F5Q completes these for `tmsh://`, where it knows the current folder. It does not do so for text on stdin. Only `query` uses the `partition` line. `grep`, `stats`, `graph` and `cleanup` do not.

## pull and fetch

`pull` accepts seven kinds: `data-group-internal`, `monitor-http`, `monitor-tcp`, `node`, `pool`, `rule` and `virtual`. Pool members are in the stanza, because the adaptor asks for the subcollections. `--json` prints the reply of the device without a change.

`fetch` uses `auto` unless told otherwise. If the REST port answers, `auto` stops with exit 2, because a UCS save over REST is a change that no lab record qualifies. It tries SSH only if the REST port does not answer. Use `--transport ssh`. That transport deletes its files from the device after the copy.

The SSH client offers `ecdh-sha2-nistp256` and `ecdh-sha2-nistp384`, which are the only key exchanges of a guest in FIPS mode. `a_fips_device_answers_over_ssh` checks this against a server with only those two.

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
| `tmsh-read` over SSH and over REST for a virtual server, pool and iRule | A guest in FIPS mode, an account that can run tmsh on both carriers | SSH connects. Both give the same value and revision. A missing name gives exit 2 and code `01020036`. |
| `fetch --transport ssh --format both`, then the queries in `sources.rs` on `config.scf` and `config.ucs` | A guest in FIPS mode, administrator, permission to save an SCF and a UCS | The two files give the same answers for the objects in both. No `f5_fetch_*` file stays under `/var/local`. |
| `pull pool` for a pool with members | Any guest, read-only account with REST access, one pool with two members and a description | The stanza has both members with their addresses, and the description |
| The queries in `sources.rs` on `rest://`, `tmsh://` and the SCF of one guest | Any guest, a scratch partition with the objects in `checkout.conf` | The same answers, apart from the values without a default that [Devices](#devices) names |
| `.ltm.monitor[]` and `.ltm.profile[]` on `tmsh://` | A guest with only LTM provisioned | The answers match the SCF. A kind that the version does not have gives a warning and exit 0. |
| `tmsh list ltm virtual all-properties` from `/Common` and from another partition, to `query` on stdin | Any guest, a virtual server in each partition | Names and pool links have the right partition |
| `query` on a real QKView | A QKView from any guest | The same answers as the SCF for the configuration in both |
