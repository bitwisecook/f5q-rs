# One configuration from each source

These files feed the source tests in `crates/f5q-cli/tests/sources.rs` and the field inventory in `crates/f5q-query`. [What each source gives](../../docs/design/f5/f5-query-sources.md) explains the results.

| File | Contents | Origin |
| --- | --- | --- |
| `checkout.conf` | A checkout application as configuration text | `fixtures/objects/checkout.conf` in bigip-control-rs at `47800e6` (`bigip-deps-v1`). The file is the same on its main at `08839d1f`. |
| `checkout.json` | The same application as iControl REST objects, with expanded subcollections | `fixtures/objects/checkout.json`, same revisions |
| `tmsh-list-virtual.txt` | `tmsh list ltm virtual` on BIG-IP 21 | `fixtures/tmsh-virtual.txt` at `47800e6`, without the marker line that follows the stanza. The control fixtures README names the device record. |
| `absent.conf` | One empty stanza for each kind that F5Q projects | Written for these tests |

Only `tmsh-list-virtual.txt` came from a device. The loopback servers in the tests imitate the envelopes, errors and subcollection rules of a device.
