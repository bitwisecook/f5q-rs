#!/usr/bin/env bash
# Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
# SPDX-License-Identifier: MIT

set -euo pipefail
target=$1

case "$target" in
    riscv64gc-unknown-linux-gnu)
        apt-get update
        apt-get install -y --no-install-recommends \
            ca-certificates cmake gcc libc6-dev gcc-riscv64-linux-gnu git \
            libc6-dev-riscv64-cross make perl pkg-config qemu-user
        export CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_GNU_LINKER=riscv64-linux-gnu-gcc
        runner=(qemu-riscv64 -L /usr/riscv64-linux-gnu)
        ;;
    *-unknown-linux-gnu)
        microdnf install -y binutils cmake gcc gcc-c++ git make perl pkgconf-pkg-config
        runner=()
        ;;
    *)
        runner=()
        ;;
esac

rustup target add "$target"
cargo build --locked --release -p f5q-cli --target "$target"

case "$target" in
    *-windows-msvc) extension=.exe ;;
    *) extension= ;;
esac

binary="target/$target/release/f5-query$extension"
case "$target" in
    riscv64gc-unknown-linux-gnu) bash scripts/verify-glibc-baseline.sh 2.35 "$binary" ;;
    *-unknown-linux-gnu) bash scripts/verify-glibc-baseline.sh 2.28 "$binary" ;;
esac
# macOS bash 3.2 treats an empty "${runner[@]}" as unset under `set -u`.
reported=$(${runner[@]+"${runner[@]}"} "$binary" --version)
if [[ -n "${F5Q_RELEASE_TAG:-}" && "$reported" != "f5-query ${F5Q_RELEASE_TAG#v}" ]]; then
    printf 'Release tag %s does not match the binary version %s\n' "$F5Q_RELEASE_TAG" "$reported" >&2
    exit 1
fi

mkdir -p dist
cp "$binary" "dist/f5-query-$target$extension"
