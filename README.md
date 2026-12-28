# F5Q

F5Q is a jq-style query language for BIG-IP. This repository maintains its
engine, source readers and language APIs. The
[f5-cli releases](https://github.com/bitwisecook/f5-cli/releases) provide the
`f5q` executable and the `f5 query` command.

- [Query manual](docs/references/f5_query/manual.md)
- [Language grammar](docs/references/f5_query/dsl.md)
- [Builtins](docs/references/f5_query/builtins.md)

```sh
f5q --raw '.ltm.pool[]."full-path"' bigip.conf
f5 query --raw '.ltm.pool[]."full-path"' bigip.conf
```

## Use F5Q in a browser

Download the browser binding and `SHA256SUMS` from the same
[F5Q release](https://github.com/bitwisecook/f5q-rs/releases). Verify the archive
with `sha256sum -c SHA256SUMS` and extract it. Serve its JavaScript and
WebAssembly files from the same directory.

```javascript
import init, { run_query } from "./f5q_browser.js";

await init();
const sources = JSON.stringify([["saved.conf", configText]]);
const pools = run_query('.ltm.pool[] | ."full-path"', sources, "raw", false);
```

The binding reads the supplied configuration in memory. It returns an error
if the query produces configuration edits.

## Query a pinned SDK view

An application that already has an SDK view can share it with F5Q. Pass
`snapshot.snapshot().view()` for an SDK projected inventory snapshot,
or pass the view returned by an SDK load.

```rust
let session = f5q_query::ReadOnlySession::from_view("edge", view);
let links = session.query(r#".ltm.virtual[] | refs(.)"#)?;
```

The session walks the supplied view's graph and resolves object queries by
catalogue kind and full path. The graph keeps the view's observed scope
and generations. A reference outside that scope can remain unresolved.
Queries run on the supplied data without a device connection. Start a
new session when the SDK captures a new view.

## Build from source

Use Git with SHA-256 repository support and the Rust toolchain selected by
`rust-toolchain.toml`. The dependency script checks out the revisions in the
two `.rev` files in sibling directories.

```sh
# Get the BIG-IP libraries. The script puts them beside this directory.
bash scripts/dev/sync-bigip-dependencies.sh

# Build the query engine and source reader.
cargo build --locked -p f5q-query -p f5q-source

# Run the tests. They use a simulated device, so they need no BIG-IP.
cargo test --locked --workspace --all-features
```

## Rust packages

| Package | Purpose | Dependencies |
| --- | --- | --- |
| `f5q-source` | Open a file, an archive, a device or an estate for a tool. [How the F5 tools name and open their sources](docs/design/f5/f5-sources.md) describes the inputs. | [bigip-control-rs](https://github.com/bitwisecook/bigip-control-rs) for devices and estates. |
| `f5q-fixture` | Give tests a loopback BIG-IP over REST and SSH, and archives of the same configuration. | None |
| `f5q-query` | Parse and evaluate F5Q. Disable default features for editor or WASM hosts. Enable `x509` for offline certificate inspection. | [bigip-conf-rs](https://github.com/bitwisecook/bigip-conf-rs) for configuration and [tcl-lsp](https://github.com/bitwisecook/tcl-lsp) for Tcl semantics. |
| `f5q-browser` | Run read-only queries in JavaScript over saved configuration. | The F5Q engine with its default features disabled and `wasm-bindgen`. |
| `f5q-cli` | Legacy command regression tests and the offline flow explanation API used by Tcl tooling. | [bigip-control-rs](https://github.com/bitwisecook/bigip-control-rs) for managed appliance operations, config libraries for files and archives, and Tcl libraries for iRules analysis. |

[tcl-lsp](https://github.com/bitwisecook/tcl-lsp) embeds the query engine
for editor queries and the offline flow explanation API in its MCP server.
[bigip-report](https://github.com/bitwisecook/bigip-report) embeds the query
engine for reporting and the browser query console.

Older `f5-query` packages remain available in the
[historical releases](https://github.com/bitwisecook/f5q-rs/releases).

F5Q sources use the [MIT licence](LICENSE). Linked Tcl libraries keep their
AGPL-3.0-or-later licence.
