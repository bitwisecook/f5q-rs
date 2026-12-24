# F5Q

F5Q is a jq-style query language and the `f5-query` CLI for BIG-IP. Use it
to query configuration files and archives, lint iRules, or work with a
BIG-IP through the managed appliance adapter.

- [Query manual](docs/references/f5_query/manual.md)
- [Language grammar](docs/references/f5_query/dsl.md)
- [Builtins](docs/references/f5_query/builtins.md)
- [Download for Linux, macOS or Windows](https://github.com/bitwisecook/f5q-rs/releases)

## Install

On macOS or Linux, the installer downloads the release for your platform,
verifies it against the release's `SHA256SUMS` (and its Cosign bundle when
`cosign` is installed), and installs it as `f5`:

```sh
# Download the newest release and install it. The script asks before each step.
curl -fsSL https://github.com/bitwisecook/f5q-rs/releases/latest/download/install.sh | sh
```

It asks where to install, offers the optional tools some verbs use (`ssh`,
`sshpass`, `tshark`) and shell completion, and updates an existing `f5` in
place. Run `sh install.sh --help` on a downloaded copy for the environment
overrides, such as `F5Q_PREFIX`, `F5Q_VERSION` and `F5Q_ASSUME_YES=1`.

To install by hand, download the asset for your target triple and verify it
against the release's `SHA256SUMS` and its keyless Cosign bundle. The
signing identity is
`https://github.com/bitwisecook/f5q-rs/.github/workflows/release.yml@refs/tags/<tag>`
and the OIDC issuer is `https://token.actions.githubusercontent.com`.
Install it on your PATH as `f5-query` (or `f5-query.exe` on Windows). You can
also install it as `f5` for the short invocations used in the manual.

```sh
# Show the path of every pool in a saved configuration.
f5-query query --raw '.ltm.pool[]."full-path"' bigip.conf

# Do the same on a device. F5Q asks for the password, and it only reads.
f5-query query --raw '.ltm.pool[]."full-path"' bigip://admin@192.0.2.1

# Find problems in an iRule. The file does not change.
f5-query irule lint example.irule
```

## Build from source

Use Git with SHA-256 repository support and the Rust toolchain selected by
`rust-toolchain.toml`. The dependency script checks out the revisions in the
two `.rev` files in sibling directories.

```sh
# Get the BIG-IP libraries. The script puts them beside this directory.
bash scripts/dev/sync-bigip-dependencies.sh

# Build the command. The result is target/release/f5-query.
cargo build --locked --release -p f5q-cli

# Run the tests. They use a simulated device, so they need no BIG-IP.
cargo test --locked --workspace --all-features
```

## Rust packages

| Package | Purpose | Dependencies |
| --- | --- | --- |
| `f5q-source` | Open a file, an archive, a device or an estate for a tool. [How the F5 tools name and open their sources](docs/design/f5/f5-sources.md) describes the inputs. | [bigip-control-rs](https://github.com/bitwisecook/bigip-control-rs) for devices and estates. |
| `f5q-fixture` | Give tests a loopback BIG-IP over REST and SSH, and archives of the same configuration. | None |
| `f5q-query` | Parse and evaluate F5Q. Disable default features for editor or WASM hosts. Enable `x509` for offline certificate inspection. | [bigip-conf-rs](https://github.com/bitwisecook/bigip-conf-rs) for configuration and [tcl-lsp](https://github.com/bitwisecook/tcl-lsp) for Tcl semantics. |
| `f5q-cli` | The `f5-query` executable. Disable default features to embed the offline flow explanation API. | [bigip-control-rs](https://github.com/bitwisecook/bigip-control-rs) for managed appliance operations, config libraries for files and archives, and Tcl libraries for iRules analysis. |

[tcl-lsp](https://github.com/bitwisecook/tcl-lsp) embeds the query engine
for editor queries and the offline flow explanation API in its MCP server.
[bigip-report](https://github.com/bitwisecook/bigip-report) embeds the query
engine for reporting and the browser query console.

F5Q builds and publishes its own CLI release assets from `v*` tags. The
release workflow can also build and check the same matrix without publishing
from a branch.

F5Q sources use the [MIT licence](LICENSE). Linked Tcl libraries keep their
AGPL-3.0-or-later licence.
