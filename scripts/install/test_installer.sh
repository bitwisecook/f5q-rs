#!/usr/bin/env bash
# Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
# SPDX-License-Identifier: MIT

# Deterministic coverage for install.sh's platform, verification, ownership
# and UI decisions. No network access or package installation is performed.

set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
test_root="$(mktemp -d "${TMPDIR:-/tmp}/f5q-installer-test.XXXXXX")"
trap 'rm -rf -- "$test_root"' EXIT

export HOME="$test_root/home"
export XDG_CONFIG_HOME="$HOME/.config"
mkdir -p "$HOME" "$test_root/work" "$test_root/path-old" "$test_root/path-new" "$test_root/release"
export PATH="$test_root/path-new:$test_root/path-old:/usr/bin:/bin"
export F5Q_PREFIX="$test_root/path-new"
export F5Q_INSTALLER_SOURCE_ONLY=1

# shellcheck source=install.sh
source "$repo_root/scripts/install/install.sh"
WORKDIR="$test_root/work"

pass_count=0
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
pass() { pass_count=$((pass_count + 1)); printf 'ok %d - %s\n' "$pass_count" "$*"; }
assert_eq() { [ "$1" = "$2" ] || fail "$3 (got '$1', expected '$2')"; }

assert_eq "$(host_triple_for Darwin arm64)" "aarch64-apple-darwin" "Darwin Arm64 mapping"
assert_eq "$(host_triple_for Darwin x86_64)" "x86_64-apple-darwin" "Darwin x86-64 mapping"
assert_eq "$(host_triple_for Linux x86_64)" "x86_64-unknown-linux-gnu" "Linux x86-64 mapping"
assert_eq "$(host_triple_for Linux aarch64)" "aarch64-unknown-linux-gnu" "Linux Arm64 mapping"
assert_eq "$(host_triple_for Linux riscv64)" "riscv64gc-unknown-linux-gnu" "Linux RISC-V mapping"
assert_eq "$(host_triple_for MINGW64_NT x86_64)" "x86_64-pc-windows-msvc" "Windows x86-64 mapping"
if host_triple_for FreeBSD amd64 >/dev/null 2>&1; then fail "FreeBSD unexpectedly has a release mapping"; fi
if host_triple_for Linux ppc64le >/dev/null 2>&1; then fail "Linux ppc64le unexpectedly has a release mapping"; fi
pass "published and unsupported platform mappings"

assert_eq "$(select_release_version '' v2.2.8)" v2.2.8 "stamped release selection"
assert_eq "$(select_release_version v2.2.7 v2.2.8)" v2.2.7 "explicit release override"
assert_eq "$(select_release_version '' dev)" latest "checkout default channel"
pass "release-stamped version selection"

platform_error="$(
    (
        host_triple() { return 1; }
        preflight_native_platform
    ) 2>&1
)" && fail "unsupported native platform preflight unexpectedly succeeded"
case "$platform_error" in
    *"no prebuilt f5-query binaries"*"#build-from-source"*) : ;;
    *) fail "unsupported platform error omitted the reason or source-build guide" ;;
esac
pass "unsupported platform fails with source-build guidance"

for tool in fzf dialog whiptail; do
    printf '#!/bin/sh\nexit 0\n' > "$test_root/path-new/$tool"
    chmod +x "$test_root/path-new/$tool"
done
TTY_PROBED=1; TTY_IN=stdin; TTY_OUT=stderr; F5Q_UI=auto
detect_ui_backend
assert_eq "$UI_BACKEND" fzf "auto UI preference"
rm -f "$test_root/path-new/fzf"
detect_ui_backend
assert_eq "$UI_BACKEND" dialog "dialog UI fallback"
rm -f "$test_root/path-new/dialog" "$test_root/path-new/whiptail"
TTY_IN=none
detect_ui_backend
assert_eq "$UI_BACKEND" plain "headless UI fallback"
pass "optional installer UI selection"

# Only an executable named f5 carrying the f5-query banner is ours.
printf '#!/bin/sh\n# Inspect, transform, and query F5 BIG-IP configs\n' > "$test_root/path-old/f5"
printf '#!/bin/sh\necho unrelated\n' > "$test_root/path-new/f5"
printf '#!/bin/sh\n# Inspect, transform, and query F5 BIG-IP configs\n' > "$test_root/path-new/other"
chmod +x "$test_root/path-old/f5" "$test_root/path-new/f5" "$test_root/path-new/other"
INSTALL_SUFFIX=""
looks_like_ours "$test_root/path-old/f5" || fail "the f5-query binary was not recognised"
if looks_like_ours "$test_root/path-new/f5"; then fail "an unrelated f5 was claimed"; fi
if looks_like_ours "$test_root/path-new/other"; then fail "a differently named file was claimed"; fi
rm -f "$test_root/path-new/f5" "$test_root/path-new/other"
pass "ownership recognition"

# An existing f5 on PATH is offered for an in-place update.
update_prefix="$(
    PREFIX_EXPLICIT=0; F5Q_ASSUME_YES=1
    propose_update >/dev/null 2>&1
    printf '%s:%s' "$PREFIX" "$PREFIX_FROM_UPDATE"
)"
assert_eq "$update_prefix" "$test_root/path-old:1" "in-place update prefix"
pass "existing installation updates in place"

# The release binary installs as f5, verified against SHA256SUMS.
release_root="$test_root/release"
printf '#!/bin/sh\necho "f5-query 2.2.8"\n' > "$release_root/f5-query-x86_64-unknown-linux-gnu"
(cd "$release_root" && sha256sum f5-query-x86_64-unknown-linux-gnu > SHA256SUMS)
install_prefix="$test_root/install"
if ! (
    PREFIX="$install_prefix"; INSTALL_SUFFIX=""; RESOLVED_TAG=v2.2.8
    host_triple() { printf 'x86_64-unknown-linux-gnu\n'; }
    have() { [ "$1" != cosign ] && command -v "$1" >/dev/null 2>&1; }
    fetch() {
        case "$1" in
            https://github.com/bitwisecook/f5q-rs/releases/download/v2.2.8/*)
                cp "$release_root/${1##*/}" "$2" ;;
            *) printf 'unexpected download: %s\n' "$1" >&2; return 1 ;;
        esac
    }
    download() { fetch "$@"; }
    try_download() { fetch "$@"; }
    install_f5
) >/dev/null 2>&1; then
    fail "f5 was not installed from the verified release"
fi
assert_eq "$("$install_prefix/f5")" "f5-query 2.2.8" "installed binary"
pass "release binary installs as f5 after verification"

rm -f "$WORKDIR"/SHA256SUMS*
if (
    PREFIX="$test_root/tampered"; INSTALL_SUFFIX=""; RESOLVED_TAG=v2.2.8
    host_triple() { printf 'x86_64-unknown-linux-gnu\n'; }
    have() { [ "$1" != cosign ] && command -v "$1" >/dev/null 2>&1; }
    download() { printf 'tampered\n' > "$2"; }
    try_download() { cp "$release_root/${1##*/}" "$2"; }
    install_f5
) >/dev/null 2>&1; then
    fail "a tampered binary was installed"
fi
[ ! -e "$test_root/tampered/f5" ] || fail "a tampered binary was written"
pass "checksum mismatch aborts before writing"

rm -f "$WORKDIR"/SHA256SUMS*
missing_sums="$(
    (
        RESOLVED_TAG=v2.2.8
        try_download() { return 1; }
        ensure_sums
    ) 2>&1
)" && fail "a release without SHA256SUMS was accepted"
case "$missing_sums" in
    *"has no SHA256SUMS"*"F5Q_NO_VERIFY=1"*) : ;;
    *) fail "missing SHA256SUMS error omitted the override" ;;
esac
pass "missing SHA256SUMS refuses to install"

root_error="$(
    (
        id() { printf '1000\n'; }
        VERSION=v2.2.8
        need_root "write to /usr/local/bin" "pick a writable directory"
        require_root_or_die
    ) 2>&1
)" && fail "root requirement was not enforced"
case "$root_error" in
    *"releases/download/v2.2.8/install.sh"*"F5Q_VERSION=v2.2.8"*) : ;;
    *) fail "root re-run instructions did not pin the release" ;;
esac
pass "root re-run instructions pin the release installer"

assert_eq "$(INSTALL_SUFFIX=-q; F5Q_ASSUME_YES=1; plan_completion >/dev/null; printf '%s' "$WANT_COMP")" 0 "suffixed completion"
assert_eq "$(INSTALL_SUFFIX=""; SHELL_NAME=bash; F5Q_ASSUME_YES=1; plan_completion 2>/dev/null; printf '%s' "$WANT_COMP")" 1 "default completion"
pass "shell completion is skipped for a renamed binary"

printf '1..%d\n' "$pass_count"
