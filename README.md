# F5Q

F5Q is a jq-style query language and the `f5-query` CLI for BIG-IP. Use it
to query configuration files and archives, lint iRules, or work with a
BIG-IP through the managed appliance adapter.

- [Query manual](docs/references/f5_query/manual.md)
- [Language grammar](docs/references/f5_query/dsl.md)
- [Builtins](docs/references/f5_query/builtins.md)
- [Download for Linux, macOS or Windows](https://github.com/bitwisecook/f5q-rs/releases)

Download the asset for your target triple and verify it against the
release's `SHA256SUMS` and its keyless Cosign bundle. The signing identity
is `https://github.com/bitwisecook/f5q-rs/.github/workflows/release.yml@refs/tags/<tag>`
and the OIDC issuer is `https://token.actions.githubusercontent.com`.
Install it on your PATH as `f5-query` (or
`f5-query.exe` on Windows). You can also install it as `f5` for the short
invocations used in the manual.

```sh
f5-query query '.ltm.pool | keys' bigip.conf
f5-query irule lint example.irule
```

## Build from source

Use Git with SHA-256 repository support and the Rust toolchain selected by
`rust-toolchain.toml`. The dependency script checks out the revisions in the
two `.rev` files in sibling directories.

```sh
bash scripts/dev/sync-bigip-dependencies.sh
cargo build --locked --release -p f5-cli
cargo test --locked --workspace --all-features
```

## Rust packages

| Package | Purpose | Dependencies |
| --- | --- | --- |
| `tcl-bigip-query` | Parse and evaluate F5Q. Disable default features for editor or WASM hosts. Enable `x509` for offline certificate inspection. | [bigip-conf-rs](https://github.com/bitwisecook/bigip-conf-rs) for configuration and [tcl-lsp](https://github.com/bitwisecook/tcl-lsp) for Tcl semantics. |
| `f5-cli` | The `f5-query` executable. Disable default features to embed the offline flow explanation API. | [bigip-control-rs](https://github.com/bitwisecook/bigip-control-rs) for managed appliance operations, config libraries for files and archives, and Tcl libraries for iRules analysis. |

[tcl-lsp](https://github.com/bitwisecook/tcl-lsp) embeds the query engine
for editor queries and the offline flow explanation API in its MCP server.
[bigip-report](https://github.com/bitwisecook/bigip-report) embeds the query
engine for reporting and the browser query console.

F5Q builds and publishes its own CLI release assets from `v*` tags. The
release workflow can also build and check the same matrix without publishing
from a branch.

F5Q sources use the [MIT licence](LICENSE). Linked Tcl libraries keep their
AGPL-3.0-or-later licence.
