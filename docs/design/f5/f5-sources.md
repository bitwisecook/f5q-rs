# How the F5 tools name and open their sources

F5Q and bigip-report read files, archives, devices and estates through one library, `crates/f5q-source`. A tool passes the text that the user typed to `f5q_source::open` or `f5q_source::configuration::configurations`. It gets configurations back and does not know which driver read them.

Every source is read-only.

## Inputs

| Input | What it opens |
| --- | --- |
| `bigip.conf`, `site.ucs`, `support.qkview`, `-` | A file or the standard input. An encrypted UCS needs its passphrase. |
| `bigip://[USER@]HOST[:PORT]` | One device. The adaptor asks iControl REST first, and tmsh over SSH for what REST does not give. The port is the one of REST. |
| `rest://[USER@]HOST[:PORT]` | One device, only over iControl REST |
| `tmsh://[USER@]HOST[:PORT]` | One device, only with tmsh over SSH |
| `estate:FILE` | Each BIG-IP of an estate |
| `estate:FILE#NAME` | One device of an estate, for a command that reads one configuration |

## Estate files

The file is the text form of an estate in the control SDK.

```tcl
# Two sites share one file. Each device gets the labels of its site.
estate shops

# The devices of this site use a read-only account.
site london -labels {user reader}

# F5Q reads this device over REST, and uses tmsh where REST has no answer.
device lb-a -site london -address 192.0.2.1

# This device answers only over SSH.
device lb-b -site london -address 192.0.2.2 -labels {connect tmsh}

# This device is an archive. The path starts at the directory of this file.
device lb-c -labels {archive backup/lb-c.ucs}
```

| Label | Value |
| --- | --- |
| `connect` | `rest`, `tmsh`, or both in the order to ask them. The default is `rest tmsh`. |
| `user` | The account |
| `port`, `ssh-port` | The ports of REST and SSH |
| `archive` | The path of a file to read in place of the device |

A device with another `-kind` than `bigip` is left out.

## Credentials

The user name comes from the address or the label `user`, then `F5_USER`, then `~/.config/f5/hosts.toml`, then a prompt. The password comes from `F5_PASSWORD`, then `hosts.toml`, then a prompt. `--no-prompt` turns the prompts off.

Give devices different passwords in `hosts.toml`. The key is the address or the name of the device in its estate. `F5_USER` and `F5_PASSWORD` win over this file, so leave them out in that case.

```toml
# The device lb-a of an estate
[hosts.lb-a]
user = "reader"
password = "…"

# A device by its address. An address needs quotes, because it has dots.
[hosts."192.0.2.2"]
user = "admin"
password = "…"
```

An address with a password is refused, because other users of the computer can see the command line. An estate file has no place for a password. No answer, report or message contains one.

The value of a secret, such as a password or the name of an SNMP community, is `<REDACTED>` in an answer. `--show-secrets` gives the values of a file. The SDK does not give those of a device. A command that writes a configuration to load, such as `split`, `rename` or `query --write`, keeps them. The names are in `bigip_conf::hide`.

The certificate and the SSH host key of a device must verify, unless `--insecure` is given.

## Answers

- **Files are one configuration, and each device is one by itself.** Two devices can give one name to different objects, so their objects are never mixed. `query --merge` still joins sources when the user asks for it.
- **Each answer names its device.** A device of an estate has the URI `bigip://NAME`. In a query, `source_file(.)` and `provenance(.)` give it for each object.
- **A device that cannot be read is named.** The other devices still answer. There is a warning on the standard error, and the output has the URI with the reason. In JSON this is an `error` field. The exit code is 0, or 2 with `query --strict`. If no device answers, or if the only input is a device that does not, the command fails.
- **A kind that cannot be read is named.** A warning lists it. `cleanup` gives no answer for a device if an unread kind could use an object that it would delete.
- **A device gives the kinds that F5Q knows.** A UCS has the text of every kind, for example 2,601 `security bot-defense signature` objects on one lab device. `graph` and `stats` then have more entries for the archive than for the device. `diff` compares only the kinds that F5Q reads from a device, and a warning names the others.
- **`diff` compares every setting.** The SDK reads both sides into the same typed form, so another way to write a value is not a difference.
- **A default is not a difference.** A device states each default and lists F5's own objects, and a saved configuration leaves them out. A profile or monitor without a value has the value of its parent. For other objects F5Q uses the defaults of the SDK. If F5Q does not know the default, a warning and the list `uncertain` in the JSON name the setting, and it does not count as a difference. The status of a node or a pool member is ignored. If only the device has one of F5's own objects, `diff` does not show it.
- **`diff` names a secret and never shows its value.** Between two files it tells which secret is not the same. A device hides its secrets, so a warning tells how many were not compared.
- **`cleanup` never proposes an object of F5.** This is also so with `--no-keep-common`.
- **`cleanup` keeps what AS3 and FAST own.** It keeps the data groups that they store in `/Common`, the tenants of AS3, `/Common/Shared`, and what these use. A warning names the tenants. AS3 writes its name into the description of a partition, so a file without its `auth partition` stanzas does not show which partition is a tenant. A warning tells this.
- **Supplied objects.** A device also returns the objects that BIG-IP supplies, such as `/Common/tcp`. A saved configuration leaves them out, so the commands that work on text do too. A query shows them. `f5q_query::supplied::is_supplied` makes the decision.

## Reports

bigip-report reads the same inputs. A device that cannot be read gets a banner, and a kind that cannot be read gets a finding on its device.

The report is a page without a connection to any device. Its console queries the configuration as it was when the report was made, and says so with the time.

## How a device is read

`live.rs` has the only code that makes a connection. The adaptor of the control SDK chooses the driver for each kind. F5Q loads one kind at a time, because one kind that the device refuses would fail a larger load.

`Live::views` gives the objects for queries. `Live::saved_text` gives configuration text for the commands that need it, without defaults and supplied objects.
