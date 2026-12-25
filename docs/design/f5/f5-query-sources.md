# What each source gives a query

This page records what a query gets from an archive, iControl REST and tmsh. The named tests and golden files hold these results. A change should alter a golden file only where someone has reviewed the difference.

The adaptor of the control SDK reads every source into a view, and the projections read the fields of that view. A file or archive goes through the archive reader of the adaptor, and a device through its REST or tmsh driver. The text of a file is still there for edits, and gives their positions.

| Source | Command | Reaches a query? | Evidence |
| --- | --- | --- | --- |
| SCF or `bigip.conf`, file or stdin | `query` | Yes | `text.json` |
| UCS or QKView, file or stdin | `query` | Yes, with the same answers as the SCF. A QKView does not give the mask of an IPv6 virtual server | `text.json`, `an_archive_and_a_device_give_the_same_projection` |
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
| A field that the text does not state | `""`, `[]`, `false` or `0`, by field, and no default. `field_state` gives the reason. See [Field states](#field-states). |
| A field with `none` | Empty, as a field that is not there |
| A field name that the kind does not have | Error, `no field`, exit 2 |
| An object or kind that is not there | Error, `no entry`, exit 2 |
| A module without projected kinds, such as `asm` | An empty container, exit 0 |
| A link to a missing object | `.pool.name` gives `null`, and `refs` omits the target |
| A pool member named `web1:8443` | `port` is `0`, because only a stated `port` is read |
| A quoted value | The value without its quotes and backslashes. An edit writes them again. |
| A name without a partition | The partition in the `partition` lines of such objects, if they all agree. Otherwise that of the file in a UCS, or `/Common`. `--partition` overrides all of them. |
| An address or a list entry without a folder | The full name, as REST gives it, such as `/Common/10.0.2.100` in a SNAT pool |
| `source_file` | The URI of the input, or `stdin://input` |
| `provenance` | The source, the file in the archive, the revision, and whether the read was complete |
| An object that is there more than once | One object, merged as BIG-IP does it. Where the rule is not known, such as for two bodies of an iRule, the first definition and a warning. An edit of a field is refused. |
| An edit with `--write` | Changes the named value or name, and keeps all other text |
| An edit with `--in-place` on a UCS | Refused, and the archive is unchanged |

### Field states

An empty value does not tell why it is empty, so `field_state(., "monitor")` does.

| State | Meaning |
| --- | --- |
| `stated` | The source states the value. |
| `default` | The field has the default of the catalogue. A file leaves it out, and a device states it. Both give `default`. |
| `unset` | The source proves that the field has no value. |
| `unknown` | The source does not give the field. Examples are a field that only the device sets, in a file, and a field that a QKView leaves out. |
| `absent` | The source does not state the field, and the catalogue does not describe it. |
| `unstructured` | REST gave the field, and the view has its words but not their structure. F5Q also warns about it. |

`an_archive_and_a_device_give_the_same_projection` compares the value and the state of each field of the virtual servers, pools, members, nodes, iRules and monitors of one configuration. A UCS and tmsh give the same for all of them. REST differs in `ltm virtual translate-address`. BIG-IP takes its value from the destination, so the catalogue has no default. If the archive leaves it out, the state is `unset`, and REST gives `stated`.

`tmsh-read` also separates its states. It gives `present`, `unknown` or an error, with a revision hash. `unknown` means that the answer does not prove the value. A field that `tmsh-read` cannot read, such as the description of a pool, is an error with exit 2. An object that is not there is an error with exit 2.

## Devices

```sh
# Type the password. The command line does not show it.
read -rs F5_PASSWORD && export F5_PASSWORD

# Read the virtual servers and the pools over iControl REST.
f5 query '.ltm.virtual[] | tsv(.name, .pool.name)' rest://admin@bigip.example

# Read the pool members with tmsh, over SSH.
f5 query '.ltm.pool[] | .members[].name' tmsh://admin@bigip.example:22
```

[How the F5 tools name and open their sources](f5-sources.md) describes estates and credentials. `F5_USER` and `F5_PASSWORD` work as they do for `fetch`. An address with a password is refused, because other users of the computer can see the command line. REST checks the certificate of the device unless `--insecure` is given. `fetch`, `pull` and `profile` do not check it by default. The SSH user must be able to run `tmsh`.

- **Kinds.** F5Q reads only the kinds that the query looks at. `refs`, `referenced_by` and the other graph functions need every projected kind. For such queries use `fetch --transport ssh` and query the file.
- **Edits.** A device is read-only. An assignment or `--in-place` ends with exit 2 before a change is sent.
- **What is missing.** A kind that the device does not have gives an empty container and a warning. A field that the view holds without its structure gives a warning that names it.
- **Repeated definitions.** BIG-IP merges two definitions of one object in a file. F5Q does not do that yet: it uses the values of the first one and gives a warning. The links of all of them count, so `cleanup` keeps what a later definition uses.
- **Defaults.** A value that equals the default in the catalogue is left out, so `select(.monitor == "")` works as it does on text. REST also states values for which the catalogue has no default. A query sees those. See [Field states](#field-states).

### Queries that walk the links

`refs(.)`, `referenced_by(.)` and `references_to(...)` can end at any kind, so they read all of them: about 290 requests. Over `tmsh://` the requests share a login for up to 60 seconds. A saved configuration is much faster for such a query.

A name in a field that the catalogue does not describe, such as `profiles` of a virtual server, can fit two objects. A device has a profile and a monitor `/Common/http`. The registry then tells which one the field can name.

### Lists over REST

The catalogue describes some list fields as text. The adaptor gives the JSON of such a list as it is, and F5Q reads it as the list that tmsh writes. A query on REST then gives the same answer as one on text. This applies to eight fields:

`cm device unicast-address`, `cm trust-domain ca-devices`, `ltm policy controls`, `ltm policy requires`, `sys dns name-servers`, `sys dns search`, `sys ntp servers` and `sys snmp agent-addresses`.

A kind without a name, such as `sys dns`, has one object with an empty name.
### Kinds that a device refuses

F5Q separates two cases and names every kind of each in a warning:

- **The device does not have the kind**, because of its version or its modules. REST answers 404, or 400 with `Found unexpected URI` or `must be licensed/provisioned`. tmsh does not know the word: `"mssql" unexpected argument`. The answer is complete, with exit 0, also with `--strict`.
- **The kind was not read**, for example because of a server error, a REST service that still starts, or the role of the user. If the query names the kind, it ends with exit 2. If a walk of the links can end there, as for `refs(.)` or `.ltm.rule[].refs`, or if it is one member of a family such as `ltm persistence`, the query gives what it has. The warning then says that objects or links can be missing. With `--strict`, such a query ends with exit 2.

A device also gives `unexpected argument` for a kind that the role of the user cannot see. F5Q then reads the role. For an administrator of all partitions, the device does not have the kind. For any other user, and for one that a remote server authenticates, the kind counts as not read.

A query of a family, such as `.ltm.profile[]`, leaves out `ltm persistence persist-records`, `ltm profile ramcache` and `ltm profile wa-cache`. The SDK refuses them before a request, because they hold records of the running system and no configuration.

A script that depends on a complete answer needs `--strict`. A login that fails, or a device that stops answering, ends every query.

A path without `[]`, such as `.sys.dns`, names the container and reads nothing from the device. `.sys.dns[]` reads it. The members of a family are in one container: `.ltm["data-group"][]`, with no `internal` or `external` below it.

### Relative names

`tmsh list` leaves out the folder of a name in the current folder. LAB-41 shows such names together with a `partition` line. F5Q completes the name of the object, and a link without a folder, with that partition. If the output mixes partitions, give `--partition` or list one partition at a time.

`list` from `/` gives names such as `Shop/web`. F5Q completes these for `tmsh://`, where it knows the current folder. It does not do so for text on stdin. `query`, `grep`, `stats`, `graph` and `cleanup` use the `partition` line.

## pull and fetch

`pull` accepts seven kinds: `data-group-internal`, `monitor-http`, `monitor-tcp`, `node`, `pool`, `rule` and `virtual`. Pool members are in the stanza, because the adaptor asks for the subcollections. `--json` prints the reply of the device without a change.

`fetch` uses `auto` unless told otherwise. If the REST port answers, `auto` stops with exit 2, because a UCS save over REST is a change that no lab record qualifies. It tries SSH only if the REST port does not answer. Use `--transport ssh`. That transport deletes its files from the device after the copy.

`--format ucs` and `--format both` change the device. F5Q sends only `save sys ucs`, but BIG-IP then saves its running configuration before it makes the archive. Changes that nobody saved become permanent, and a restart no longer removes them. F5 documents no option to prevent this. Use `--format scf`, the default, if such changes must stay unsaved: it writes only a separate file.

A passphrase is supported for a UCS, and not for an SCF. A device with `security.configexport` set to `false`, which is the default on 21.1, permits no export without one, and `fetch` then ends with exit 2. Name an environment variable that has the passphrase:

```bash
read -rs UCS_PASSPHRASE && export UCS_PASSPHRASE
f5 fetch --transport ssh --format ucs --passphrase-env UCS_PASSPHRASE -o bundle --host bigip.example --user admin
F5_UCS_PASSPHRASE=$UCS_PASSPHRASE f5 query '.ltm.pool[].name' bundle/config.ucs
```

`config.ucs` is encrypted. `config.scf` next to it is not: `fetch` writes the text of the configuration for each format. Only their owner can read the files. The passphrase goes to the input of tmsh, and is not in a command or in an error. The login shell of the account can be bash or tmsh.

A device in FIPS mode or Common Criteria mode gives no UCS or SCF without encryption: `fetch` ends with exit 2 before a save. `--permit-unencrypted-export` permits it, also for `security.configexport`, and `fetch` then prints a warning. The files can have private keys, so prefer an encrypted UCS.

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
| The queries in `sources.rs` on `rest://`, `tmsh://` and the SCF of one guest | Any guest, a scratch partition with the objects in `checkout.conf` | The same answers, apart from the three fields that [Field states](#field-states) names |
| `.ltm.monitor[]` and `.ltm.profile[]` on `tmsh://` | A guest with only LTM provisioned | The answers match the SCF. A kind that the version does not have gives a warning and exit 0. |
| `tmsh list ltm virtual all-properties` from `/Common` and from another partition, to `query` on stdin | Any guest, a virtual server in each partition | Names and pool links have the right partition |
| `query` on a real QKView | A QKView from any guest | The same answers as the SCF for the configuration in both |
