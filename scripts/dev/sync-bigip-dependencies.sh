#!/usr/bin/env bash
# Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
# SPDX-License-Identifier: MIT

set -euo pipefail

if (( $# != 0 )); then
    echo "Usage: bash scripts/dev/sync-bigip-dependencies.sh" >&2
    exit 2
fi

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)

fetch_pinned_dependency() (
    name=$1
    destination="$root/../$name"
    upstream="https://github.com/bitwisecook/$name.git"
    revision=$(<"$root/$name.rev")
    if [[ ! "$revision" =~ ^[0-9a-f]{64}$ ]]; then
        echo "Expected a full SHA-256 commit ID in $name.rev" >&2
        exit 1
    fi

    if [[ -e "$destination" || -L "$destination" ]]; then
        if [[ -L "$destination" || ! -d "$destination/.git" ]] ||
            [[ "$(git -C "$destination" config --local --get remote.origin.url)" != "$upstream" ]]; then
            echo "Move the existing path before fetching $name: $destination" >&2
            exit 1
        fi
        changes=$(git -C "$destination" status --porcelain)
        if [[ -n "$changes" ]]; then
            echo "Preserve your changes in $destination before switching to the pinned revision" >&2
            exit 1
        fi
        if [[ "$(git -C "$destination" rev-parse HEAD)" == "$revision" ]]; then
            return 0
        fi
        if ! git -C "$destination" cat-file -e "$revision^{commit}" 2>/dev/null; then
            git -C "$destination" fetch --quiet origin "$revision"
        fi
        git -C "$destination" -c advice.detachedHead=false checkout --quiet --detach "$revision"
    else
        mkdir -p "$(dirname "$destination")"
        scratch=$(mktemp -d "$root/../$name.XXXXXX")
        trap 'rm -rf "$scratch"' EXIT
        git clone --quiet --no-checkout "$upstream" "$scratch"
        git -C "$scratch" -c advice.detachedHead=false checkout --quiet --detach "$revision"
        mv "$scratch" "$destination"
    fi
)

fetch_pinned_dependency bigip-conf-rs
bash "$root/../bigip-conf-rs/scripts/dev/sync-bigip-conf-tree-rs.sh"
fetch_pinned_dependency bigip-control-rs
