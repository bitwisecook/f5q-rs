#!/bin/sh
# Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
# SPDX-License-Identifier: MIT

# Installer for the released `f5-query` CLI (installed as `f5`).
#
# Detects the host OS (macOS, Debian/Ubuntu, RHEL/CentOS/Fedora, Arch,
# Alpine), prompts for an install directory (scanning $PATH for writable
# candidates), offers the optional tools `f5` shells out to, and optionally
# writes shell completion.
#
# Before prompting, looks for an existing `f5` on $PATH and offers to
# update it in place. Does NOT use sudo: if a step needs root (installing
# OS packages, writing to /usr/local/bin, ...) the script stops and prints
# how to re-run as root, or how to avoid needing it.
#
# All prompts run up front, before any download or install action — so
# you can answer the questions and then walk away.
#
# The binary is verified against the release's SHA256SUMS file (and, if
# `cosign` is installed, the SHA256SUMS.cosign.bundle). A missing SUMS file
# aborts the install — set F5Q_NO_VERIFY=1 to install unverified (only do
# this when the network path is trustworthy end-to-end).
#
# Usage:
#   curl -fsSL https://github.com/bitwisecook/f5q-rs/releases/latest/download/install.sh | sh
#
# Environment overrides:
#   F5Q_VERSION              - release tag (default: installer's stamped tag, or latest in a checkout)
#   F5Q_PREFIX               - install dir (default: prompt; non-interactive: ~/.local/bin)
#   F5Q_REPO                 - GitHub owner/repo (default: bitwisecook/f5q-rs)
#   F5Q_OS                   - bypass /etc/os-release: debian|rhel|fedora|arch|alpine|macos
#   F5Q_NO_DEPS              - 1 to skip OS-package install (curl, ssh, sshpass, tshark)
#   F5Q_NO_PATH              - 1 to skip PATH/rc modification
#   F5Q_NO_COMP              - 1 to skip shell completion
#   F5Q_NO_VERIFY            - 1 to install without SHA256SUMS verification
#   F5Q_REQUIRE_COSIGN       - 1 to fail when cosign signature is missing/invalid
#   F5Q_ALLOW_INSECURE_WGET  - 1 to allow wget without --https-only (DANGEROUS)
#   F5Q_ALLOW_TLS12          - 1 to skip the TLS 1.3 + HTTP/2 attempt and go
#                              straight to TLS 1.2 + HTTP/1.1 (e.g. behind a
#                              proxy that doesn't negotiate TLS 1.3)
#   F5Q_ASSUME_YES           - 1 to answer "yes" non-interactively
#   F5Q_ASSUME_NO            - 1 to answer "no" non-interactively
#   F5Q_QUIET                - 1 to suppress the per-prompt stderr breadcrumb
#   F5Q_TRACE                - 1 to print extra trace lines for downloads etc.
#   F5Q_SUFFIX               - suffix for the installed binary (e.g. "-q"; default: empty)
#   F5Q_UI                   - auto|plain|fzf|dialog|whiptail (default: auto)
#
# Proxy: curl and wget both honour the standard http_proxy / https_proxy /
# no_proxy environment variables. On macOS, the system proxy (System
# Settings > Network > Proxies) is NOT auto-discovered — export the env
# vars manually if you need the proxy.
#
# Every interactive prompt prints a `ask: [kind] question -> answer`
# breadcrumb to stderr so an aborted run leaves a visible record in
# the user's scrollback. Set F5Q_QUIET=1 to suppress.

set -eu
# IFS=\n only — defence against a poisoned caller IFS. Loops that need
# whitespace splitting save and restore locally.
IFS='
'

# Stamped at release time by the release workflow when it uploads
# install.sh as a release asset. Unstamped copies report as "dev".
INSTALLER_VERSION_TAG="@@INSTALLER_VERSION_TAG@@"
INSTALLER_VERSION_SHA="@@INSTALLER_VERSION_SHA@@"
case "$INSTALLER_VERSION_TAG" in
    @@*) INSTALLER_VERSION_TAG="dev"; INSTALLER_VERSION_SHA="(unstamped)" ;;
esac
INSTALLER_VERSION="${INSTALLER_VERSION_TAG} ${INSTALLER_VERSION_SHA}"

DEFAULT_REPO="bitwisecook/f5q-rs"
REPO="${F5Q_REPO:-$DEFAULT_REPO}"

select_release_version() {
    requested="$1"
    stamped="$2"
    if [ -n "$requested" ]; then
        printf '%s\n' "$requested"
    elif [ "$stamped" != dev ]; then
        # A release asset is stamped with its own tag, so it installs the
        # release it was downloaded from.
        printf '%s\n' "$stamped"
    else
        printf '%s\n' latest
    fi
}

VERSION="$(select_release_version "${F5Q_VERSION:-}" "$INSTALLER_VERSION_TAG")"
SOURCE_BUILD_GUIDE="https://github.com/${REPO}#build-from-source"

GREEN=''; YELLOW=''; RED=''; BOLD=''; RESET=''
if [ -t 1 ] && command -v tput >/dev/null 2>&1; then
    GREEN="$(tput setaf 2 2>/dev/null || true)"
    YELLOW="$(tput setaf 3 2>/dev/null || true)"
    RED="$(tput setaf 1 2>/dev/null || true)"
    BOLD="$(tput bold 2>/dev/null || true)"
    RESET="$(tput sgr0 2>/dev/null || true)"
fi

log()  { printf '%s==>%s %s\n'  "$GREEN" "$RESET" "$*"; }
warn() { printf '%swarn:%s %s\n' "$YELLOW" "$RESET" "$*" >&2; }
die()  { printf '%serror:%s %s\n' "$RED"   "$RESET" "$*" >&2; exit 1; }

# Stderr breadcrumb for every interactive prompt, so a question + answer
# pair stays visible in scrollback. F5Q_QUIET=1 silences these.
prompt_record() {
    # prompt_record <KIND> <QUESTION> <ANSWER>
    [ "${F5Q_QUIET:-0}" = "1" ] && return 0
    printf '%sask:%s [%s] %s -> %s\n' \
           "$YELLOW" "$RESET" "$1" "$2" "$3" >&2
}

# No-op shim for download() / future call sites that want to leave a
# breadcrumb without forcing a stderr line.  Kept as a function so a
# future F5Q_TRACE=1 mode can light it up without further edits.
record() {
    [ "${F5Q_TRACE:-0}" = "1" ] || return 0
    printf '%strace:%s %s\n' "$YELLOW" "$RESET" "$*" >&2
}

TTY_IN=""               # stdin | /dev/tty | none (set by detect_tty)
TTY_OUT=""              # stderr | /dev/tty | none
TTY_PROBED=0
UI_BACKEND="plain"       # plain | fzf | dialog | whiptail

# Probe once; `curl | sh` pipes stdin but /dev/tty is usually reachable.
detect_tty() {
    if [ -t 0 ]; then TTY_IN=stdin
    elif (exec 3</dev/tty) 2>/dev/null; then TTY_IN=/dev/tty
    else TTY_IN=none
    fi
    if [ -t 2 ]; then TTY_OUT=stderr
    elif (exec 3>/dev/tty) 2>/dev/null; then TTY_OUT=/dev/tty
    else TTY_OUT=none
    fi
}

tty_available() {
    [ "$TTY_PROBED" = 1 ] || { detect_tty; TTY_PROBED=1; }
    [ "$TTY_IN" != none ] && [ "$TTY_OUT" != none ]
}

print_prompt() {
    tty_available || return 1
    if [ "$TTY_OUT" = stderr ]; then printf '%s ' "$1" >&2
    else printf '%s ' "$1" >/dev/tty
    fi
}

# Terminating-newline sibling for prompts that span multiple lines.
print_line() {
    tty_available || return 1
    if [ "$TTY_OUT" = stderr ]; then printf '%s\n' "$1" >&2
    else printf '%s\n' "$1" >/dev/tty
    fi
}

read_user_line() {
    tty_available || return 1
    if [ "$TTY_IN" = stdin ]; then IFS= read -r reply
    else IFS= read -r reply </dev/tty
    fi
}

detect_ui_backend() {
    requested="${F5Q_UI:-auto}"
    case "$requested" in
        auto|plain|fzf|dialog|whiptail) : ;;
        *) die "F5Q_UI must be auto|plain|fzf|dialog|whiptail (got: $requested)" ;;
    esac
    if [ "$requested" = plain ] || ! tty_available; then
        UI_BACKEND=plain
        return
    fi
    if [ "$requested" != auto ]; then
        have "$requested" || die "F5Q_UI=$requested requested, but '$requested' is not on PATH"
        UI_BACKEND="$requested"
        return
    fi
    for candidate in fzf dialog whiptail; do
        if have "$candidate"; then
            UI_BACKEND="$candidate"
            return
        fi
    done
    UI_BACKEND=plain
}

# Select one value from VALUE LABEL pairs.  The chosen value is printed to
# stdout; UI chrome stays on the controlling terminal.  Callers fall back to
# their default when this returns non-zero (cancel/Escape).
ui_menu() {
    title="$1"; default_value="$2"; shift 2
    case "$UI_BACKEND" in
        fzf)
            rows=""
            menu_pairs="$(while [ "$#" -gt 0 ]; do
                printf '%s|%s\n' "$1" "$2"
                shift 2
            done)"
            OLD_IFS="$IFS"; IFS='
'
            for row in $menu_pairs; do
                value="${row%%|*}"
                [ "$value" = "$default_value" ] && rows="${rows}${rows:+
}${row}"
            done
            for row in $menu_pairs; do
                value="${row%%|*}"
                [ "$value" != "$default_value" ] && rows="${rows}${rows:+
}${row}"
            done
            IFS="$OLD_IFS"
            chosen="$(printf '%s\n' "$rows" | sed 's/|/  /' \
                | fzf --height=~40% --layout=reverse --border \
                      --prompt="$title > " --header='Enter: select  Esc: cancel' \
                      2>/dev/tty)" || return 1
            printf '%s\n' "${chosen%%  *}"
            ;;
        dialog|whiptail)
            tool="$UI_BACKEND"
            if [ "$tool" = dialog ]; then
                "$tool" --stdout --title "f5q installer" \
                    --default-item "$default_value" --menu "$title" 20 78 12 "$@" \
                    </dev/tty 2>/dev/tty
            else
                "$tool" --output-fd 1 --title "f5q installer" \
                    --default-item "$default_value" --menu "$title" 20 78 12 "$@" \
                    </dev/tty 2>/dev/tty
            fi
            ;;
        *) return 1 ;;
    esac
}

ui_yesno() {
    question="$1"; default="$2"
    case "$UI_BACKEND" in
        fzf)
            if [ "$default" = yes ]; then
                set -- yes Yes no No
            else
                set -- no No yes Yes
            fi
            choice="$(ui_menu "$question" "$default" "$@")" || return 2
            [ "$choice" = yes ]
            ;;
        dialog)
            default_flag=""; [ "$default" = no ] && default_flag="--defaultno"
            # shellcheck disable=SC2086
            dialog --title "f5q installer" $default_flag --yesno "$question" 9 72 \
                </dev/tty 2>/dev/tty
            ;;
        whiptail)
            default_flag=""; [ "$default" = no ] && default_flag="--defaultno"
            # shellcheck disable=SC2086
            whiptail --title "f5q installer" $default_flag --yesno "$question" 9 72 \
                </dev/tty 2>/dev/tty
            ;;
        *) return 2 ;;
    esac
}

# --help prints the leading comment block as documentation.
usage() {
    awk 'NR > 1 && /^[^#]/ {exit} NR > 1 {sub(/^# ?/, ""); print}' "$0"
    exit 0
}

for arg in "$@"; do
    case "$arg" in
        -h|--help)    usage ;;
        -V|--version) printf 'f5q installer %s\n' "$INSTALLER_VERSION"; exit 0 ;;
        --) break ;;
        -*) die "unknown flag: $arg (try --help)" ;;
    esac
done

case "$REPO" in
    */*) : ;;
    *)   die "F5Q_REPO must be in 'owner/repo' form: $REPO" ;;
esac
case "$REPO" in
    *[!A-Za-z0-9._/-]*) die "F5Q_REPO contains invalid characters: $REPO" ;;
esac
if [ "$REPO" != "$DEFAULT_REPO" ]; then
    warn "Using non-default release source: github.com/$REPO"
    warn "(default is github.com/$DEFAULT_REPO)"
fi

_ask_yesno_text() {
    # Text-mode yes/no. $1 = prompt, $2 = default (yes/no).
    default="$2"
    print_prompt "$1"
    read_user_line || { prompt_record yesno "$1" "read-failed"; return 1; }
    case "$reply" in
        y|Y|yes|YES|Yes)        prompt_record yesno "$1" "yes ($reply)";       return 0 ;;
        n|N|no|NO|No)           prompt_record yesno "$1" "no ($reply)";        return 1 ;;
        '')
            if [ "$default" = yes ]; then
                prompt_record yesno "$1" "yes (default)";    return 0
            else
                prompt_record yesno "$1" "no (default)";     return 1
            fi ;;
        *)
            if [ "$default" = yes ]; then
                prompt_record yesno "$1" "yes ($reply)";     return 0
            else
                prompt_record yesno "$1" "no ($reply)";      return 1
            fi ;;
    esac
}

_ask_yesno() {
    question="$1"; default="$2"; kind="$3"
    if [ "$UI_BACKEND" != plain ]; then
        set +e
        ui_yesno "$question" "$default"
        answer=$?
        set -e
        case "$answer" in
            0) prompt_record "$kind" "$question" "yes ($UI_BACKEND)"; return 0 ;;
            1) prompt_record "$kind" "$question" "no ($UI_BACKEND)"; return 1 ;;
            *)
                prompt_record "$kind" "$question" "$default ($UI_BACKEND cancelled)"
                [ "$default" = yes ]
                return
                ;;
        esac
    fi
    _ask_yesno_text "$question" "$default"
}

# Opt-in prompt — default no when headless.
ask() {
    if [ "${F5Q_ASSUME_YES:-0}" = "1" ]; then prompt_record ask "$1" "yes (F5Q_ASSUME_YES)"; return 0; fi
    if [ "${F5Q_ASSUME_NO:-0}"  = "1" ]; then prompt_record ask "$1" "no (F5Q_ASSUME_NO)"; return 1; fi
    tty_available || { prompt_record ask "$1" "no (no-tty, default-no)"; return 1; }
    _ask_yesno "$1" yes ask
}

# Opt-out prompt — default yes when headless (upstream signal was the opt-in).
ask_optout() {
    if [ "${F5Q_ASSUME_NO:-0}" = "1" ]; then prompt_record ask-optout "$1" "no (F5Q_ASSUME_NO)"; return 1; fi
    if [ "${F5Q_ASSUME_YES:-0}" = "1" ]; then prompt_record ask-optout "$1" "yes (F5Q_ASSUME_YES)"; return 0; fi
    tty_available || { prompt_record ask-optout "$1" "yes (no-tty, default-yes)"; return 0; }
    _ask_yesno "$1" yes ask-optout
}

# Strict default-NO — destructive / privileged choices. Empty input, headless
# run, anything other than y/yes counts as no.
ask_default_no() {
    if [ "${F5Q_ASSUME_YES:-0}" = "1" ]; then prompt_record ask-no "$1" "yes (F5Q_ASSUME_YES)"; return 0; fi
    if [ "${F5Q_ASSUME_NO:-0}" = "1" ]; then prompt_record ask-no "$1" "no (F5Q_ASSUME_NO)"; return 1; fi
    tty_available || { prompt_record ask-no "$1" "no (no-tty, default-no)"; return 1; }
    if [ "$UI_BACKEND" != plain ]; then
        _ask_yesno "$1" no ask-no
        return
    fi
    print_prompt "$1"
    read_user_line || { prompt_record ask-no "$1" "read-failed"; return 1; }
    case "$reply" in
        y|Y|yes|YES|Yes) prompt_record ask-no "$1" "yes ($reply)"; return 0 ;;
        *)               prompt_record ask-no "$1" "no (${reply:-default})"; return 1 ;;
    esac
}

# Root-requirement accumulator. Each entry: "<what>|<how to avoid>".
# require_root_or_die() is called once in phase 2.5; if non-empty and the
# script isn't already running as root, we print the full report and exit.
ROOT_REASONS=""
need_root() {
    # need_root <what> <how-to-avoid>
    ROOT_REASONS="${ROOT_REASONS}${ROOT_REASONS:+
}$1|$2"
}

require_root_or_die() {
    [ -z "$ROOT_REASONS" ] && return 0
    [ "$(id -u)" = 0 ] && return 0
    msg="this install needs root for the following steps:
"
    OLD_IFS="$IFS"; IFS='
'
    for line in $ROOT_REASONS; do
        what="${line%%|*}"
        avoid="${line#*|}"
        msg="${msg}  - ${what}
      avoid by: ${avoid}
"
    done
    IFS="$OLD_IFS"
    case "$VERSION" in
        latest) installer_url="https://github.com/${REPO}/releases/latest/download/install.sh" ;;
        *)      installer_url="https://github.com/${REPO}/releases/download/${VERSION}/install.sh" ;;
    esac
    msg="${msg}
Re-run as root with the two-step pattern (safer than \`curl | sudo sh\` —
you can inspect the script first):
  curl -fsSLo /tmp/f5q-install.sh \\
       ${installer_url}
  sudo F5Q_VERSION=${VERSION} sh /tmp/f5q-install.sh"
    die "$msg"
}

# Validate + assign $PREFIX. Rejects values that would escape the
# rc-file `export PATH="…:$PATH"` quoting or aren't absolute.
set_prefix() {
    p="$1"
    case "$p" in
        '')
            die "install location cannot be empty" ;;
        [!/]*)
            die "install location must be an absolute path: $p" ;;
        *[!A-Za-z0-9._/+~-]*)
            die "install location contains unsupported characters: $p
Allowed: A-Z a-z 0-9 . _ / + ~ - (no quotes, colons, spaces, dollars, newlines)" ;;
    esac
    PREFIX="$p"
}

# Tri-state $PREFIX: env wins; otherwise picker may overwrite.
if [ -n "${F5Q_PREFIX:-}" ]; then
    set_prefix "$F5Q_PREFIX"
    PREFIX_EXPLICIT=1
else
    set_prefix "$HOME/.local/bin"
    PREFIX_EXPLICIT=0
fi

# Read /etc/os-release (uid-0, not world-writable) and set $ID/$ID_LIKE.
read_os_release_safe() {
    f=/etc/os-release
    [ -e "$f" ] || return 1
    # `ls -ldnL` is POSIX. The `-L` follows symlinks so we check the
    # ownership/mode of the *target* file — on every modern Linux
    # distro /etc/os-release is a symlink into /usr/lib/, and the
    # symlink itself is world-writable (777) by definition. The
    # subsequent read also follows the symlink, so this is consistent.
    lsout=$(ls -ldnL "$f" 2>/dev/null)
    if [ -z "$lsout" ]; then
        die "cannot stat $f.
Re-run with F5Q_OS=<debian|rhel|fedora|arch|alpine|macos> to bypass detection."
    fi
    _osr_mode=$(printf '%s' "$lsout" | awk '{print $1}')
    _osr_uid=$(printf '%s' "$lsout" | awk '{print $3}')
    # Mode string: type + 9 perm chars. Position 9 is the others-write bit.
    case "$_osr_mode" in
        ????????w*) _osr_world_writable=1 ;;
        *)          _osr_world_writable=0 ;;
    esac
    if [ "$_osr_uid" != 0 ] || [ "$_osr_world_writable" = 1 ]; then
        die "$f is not root-owned or is world-writable — refusing to read it.
Re-run with F5Q_OS=<debian|rhel|fedora|arch|alpine|macos> to bypass detection."
    fi
    ID=""
    ID_LIKE=""
    while IFS='=' read -r _osr_key _osr_val; do
        case "$_osr_key" in
            ID|ID_LIKE) : ;;
            *) continue ;;
        esac
        case "$_osr_val" in
            \"*\") _osr_val="${_osr_val#\"}"; _osr_val="${_osr_val%\"}" ;;
        esac
        case "$_osr_key" in
            ID)      ID="$_osr_val" ;;
            ID_LIKE) ID_LIKE="$_osr_val" ;;
        esac
    done <"$f"
    unset _osr_key _osr_val
    return 0
}

detect_os() {
    UNAME="$(uname -s 2>/dev/null || echo unknown)"
    if [ -n "${F5Q_OS:-}" ]; then
        OS="$F5Q_OS"
        log "OS override (F5Q_OS): $OS"
        return
    fi
    case "$UNAME" in
        Darwin) OS=macos ;;
        MINGW*|MSYS*|CYGWIN*)
            die "prebuilt Windows binaries are published, but this shell installer supports macOS and Linux only.
Download the matching Windows release asset from https://github.com/$REPO/releases." ;;
        Linux)
            if read_os_release_safe; then
                case "${ID:-}:${ID_LIKE:-}" in
                    debian:*|ubuntu:*|*:*debian*|*:*ubuntu*) OS=debian ;;
                    fedora:*|*:*fedora*)                     OS=fedora ;;
                    rhel:*|centos:*|rocky:*|almalinux:*|*:*rhel*|*:*centos*) OS=rhel ;;
                    arch:*|manjaro:*|*:*arch*)               OS=arch ;;
                    alpine:*|*:*alpine*)                     OS=alpine ;;
                    *) OS=linux ;;
                esac
            else
                OS=linux
            fi
            ;;
        *) die "no prebuilt f5-query binaries are published for $(uname -sm 2>/dev/null || echo "$UNAME").
Supported installer platforms: macOS (x86_64, arm64) and Linux (x86_64, arm64, riscv64).
Build and install from source: $SOURCE_BUILD_GUIDE" ;;
    esac
    log "detected OS: $OS"
}

# $SHELL is the login shell — not necessarily what's running us.
# Trusted for rc-file path resolution.
detect_shell() {
    SHELL_NAME=""
    case "${SHELL:-}" in
        */zsh)  SHELL_NAME=zsh ;;
        */bash) SHELL_NAME=bash ;;
        */fish) SHELL_NAME=fish ;;
        */ksh)  SHELL_NAME=ksh ;;
        */dash) SHELL_NAME=dash ;;
        *) SHELL_NAME="$(basename "${SHELL:-sh}")" ;;
    esac

    case "$SHELL_NAME" in
        zsh)  RC="${ZDOTDIR:-$HOME}/.zshrc" ;;
        bash)
            if [ "$OS" = macos ]; then
                RC="$HOME/.bash_profile"
            else
                RC="$HOME/.bashrc"
            fi
            ;;
        fish) RC="${XDG_CONFIG_HOME:-$HOME/.config}/fish/config.fish" ;;
        *)    RC="$HOME/.profile" ;;
    esac
    log "detected shell: $SHELL_NAME (rc: $RC)"
}

have() { command -v "$1" >/dev/null 2>&1; }

# Echo a command before running it; do not suppress its stdout/stderr.
run_cmd() {
    log "+ $*"
    "$@"
}

run_as_root() {
    # Run a command that requires root. Caller must have already gone
    # through need_root + require_root_or_die, so by the time we get here
    # we're either uid 0 (just run it) or something has gone wrong.
    log "+ $*"
    if [ "$(id -u)" = 0 ]; then
        "$@"
    else
        die "internal: tried to run as root without escalation gate: $*"
    fi
}

# Phase 1: pick a downloader, recording an install need if both are missing.
CURL_INSTALL_PLANNED=0
plan_downloader() {
    if have curl; then DOWNLOADER="curl"; return; fi
    if have wget; then DOWNLOADER="wget"; return; fi
    if [ "${F5Q_NO_DEPS:-0}" = "1" ]; then
        die "Neither curl nor wget found and F5Q_NO_DEPS=1 — install one and retry."
    fi
    case "$OS" in
        macos) die "curl missing on macOS — install Xcode Command Line Tools and retry." ;;
        debian|rhel|fedora|arch|alpine)
            need_root "install curl via $(pkg_manager_label)" \
                      "install curl or wget manually, then re-run" ;;
        *) die "Need curl or wget to download release artefacts." ;;
    esac
    CURL_INSTALL_PLANNED=1
    DOWNLOADER="curl"
}

install_downloader() {
    [ "$CURL_INSTALL_PLANNED" = 1 ] || return 0
    log "installing curl via package manager"
    case "$OS" in
        debian)        apt_get_update_once
                       run_as_root apt-get install -y curl ;;
        rhel|fedora)   if have dnf; then run_as_root dnf install -y curl
                       else run_as_root yum install -y curl; fi ;;
        arch)          run_as_root pacman -Sy --noconfirm curl ;;
        alpine)        run_as_root apk add --no-cache curl ;;
    esac
    have curl || die "curl install failed."
}

# apt-get install -y on a minimal image fails when /var/lib/apt/lists is
# empty. Run apt-get update once per session before the first install.
APT_UPDATED=0
apt_get_update_once() {
    [ "$APT_UPDATED" = 1 ] && return 0
    run_as_root apt-get update
    APT_UPDATED=1
}

pkg_name_for() {
    # OS-package name for CMD on OS. Empty = no equivalent on this OS.
    os="$1"; cmd="$2"
    case "$os:$cmd" in
        # OpenSSH client (ships scp alongside ssh)
        debian:ssh)                    printf 'openssh-client' ;;
        rhel:ssh|fedora:ssh)           printf 'openssh-clients' ;;
        arch:ssh)                      printf 'openssh' ;;
        alpine:ssh)                    printf 'openssh-client' ;;
        macos:ssh)                     printf '' ;;

        # tshark — packaged as wireshark-cli on RPM-style distros
        rhel:tshark|fedora:tshark)     printf 'wireshark-cli' ;;
        arch:tshark)                   printf 'wireshark-cli' ;;
        macos:tshark)                  printf 'wireshark' ;;

        # default — package name = command name
        *:*)                           printf '%s' "$cmd" ;;
    esac
}

install_pkg() {
    # install_pkg CMD — best-effort install of the OS package providing CMD.
    # Caller must have passed require_root_or_die already.
    cmd="$1"
    pkg="$(pkg_name_for "$OS" "$cmd")"
    if [ -z "$pkg" ]; then
        warn "no $cmd package mapping for $OS — install manually"
        return 1
    fi
    case "$OS" in
        macos)
            if ! have brew; then
                warn "brew not found — install $pkg manually"
                return 1
            fi
            run_cmd brew install "$pkg" \
                || { warn "brew install $pkg failed"; return 1; }
            log "installed $cmd via brew"
            ;;
        debian)
            apt_get_update_once
            run_as_root apt-get install -y "$pkg" \
                || { warn "apt install $pkg failed"; return 1; }
            log "installed $cmd via apt-get"
            ;;
        rhel|fedora)
            PM="yum"; have dnf && PM="dnf"
            run_as_root "$PM" install -y "$pkg" \
                || { warn "$PM install $pkg failed"; return 1; }
            log "installed $cmd via $PM"
            ;;
        arch)
            run_as_root pacman -Sy --noconfirm "$pkg" \
                || { warn "pacman install $pkg failed"; return 1; }
            log "installed $cmd via pacman"
            ;;
        alpine)
            run_as_root apk add --no-cache "$pkg" \
                || { warn "apk install $pkg failed"; return 1; }
            log "installed $cmd via apk"
            ;;
        *)
            warn "no package manager known for $OS — install $pkg manually"
            return 1 ;;
    esac
}

pkg_manager_label() {
    # Human-readable package-manager identifier for the host.
    case "$OS" in
        macos)        printf 'brew' ;;
        debian)       printf 'apt-get' ;;
        rhel|fedora)  if have dnf; then printf 'dnf'; else printf 'yum'; fi ;;
        arch)         printf 'pacman' ;;
        alpine)       printf 'apk' ;;
        *)            printf 'unknown' ;;
    esac
}

pkg_manager_install_cmd() {
    # The exact install invocation a user would type by hand.
    case "$OS" in
        macos)        printf 'brew install' ;;
        debian)       printf 'sudo apt-get install -y' ;;
        rhel|fedora)  if have dnf; then printf 'sudo dnf install -y'; else printf 'sudo yum install -y'; fi ;;
        arch)         printf 'sudo pacman -Sy --noconfirm' ;;
        alpine)       printf 'sudo apk add --no-cache' ;;
        *)            printf '<unknown package manager>' ;;
    esac
}

# Ask the user about a single optional/required dep. $1=tool $2=required
# (REQUIRED|optional) $3=description. Returns 0 if user accepted (and
# updates DEPS_PLAN_<TOOL>); the package name is also accumulated for the
# "needs root" report.
_plan_one_dep() {
    tool="$1"; status="$2"; description="$3"
    pkg="$(pkg_name_for "$OS" "$tool")"
    pm_label="$(pkg_manager_label)"
    print_line ""
    print_line "${BOLD}${tool}${RESET} — ${status}"
    print_line "  ${description}"
    if [ -n "$pkg" ]; then
        print_line "  package: ${pkg} (via ${pm_label})"
    else
        print_line "  package: <no mapping for $OS — install manually>"
        return 1
    fi
    if [ "$status" = "REQUIRED" ]; then
        if ask "Install ${tool}? [Y/n]"; then
            PLANNED_PKGS="${PLANNED_PKGS} ${pkg}"
            return 0
        fi
        warn "skipped ${tool}: ${description}"
        return 1
    fi
    if ask_default_no "Install ${tool}? [y/N]"; then
        PLANNED_PKGS="${PLANNED_PKGS} ${pkg}"
        return 0
    fi
    return 1
}

# Front-loaded plan (set in the question phase); read by
# install_cli_runtime_dependencies in the execute phase, after
# require_root_or_die has cleared.
DEPS_PLAN_SSH=0
DEPS_PLAN_SSHPASS=0
DEPS_PLAN_TSHARK=0

plan_cli_runtime_dependencies() {
    # Survey the external tools `f5` may shell out to, asking about each
    # missing one individually. The install itself runs in phase 3.
    [ "${F5Q_NO_DEPS:-0}" = "1" ] && return

    needs_ssh=0
    needs_sshpass=0
    needs_tshark=0
    have ssh     || needs_ssh=1
    have sshpass || needs_sshpass=1
    have tshark  || needs_tshark=1

    total=$((needs_ssh + needs_sshpass + needs_tshark))
    [ "$total" = 0 ] && return

    log "CLI runtime dependencies missing (${total})"
    PLANNED_PKGS=""

    if [ "$needs_ssh" = 1 ]; then
        _plan_one_dep ssh "REQUIRED" \
            "f5 fetch downloads BIG-IP configs over SSH; without this, fetch will fail." \
            && DEPS_PLAN_SSH=1
    fi
    if [ "$needs_sshpass" = 1 ]; then
        _plan_one_dep sshpass "optional" \
            "fallback password auth for 'f5 fetch'; not needed if you use SSH keys." \
            && DEPS_PLAN_SSHPASS=1
    fi
    if [ "$needs_tshark" = 1 ]; then
        _plan_one_dep tshark "optional" \
            "Wireshark CLI; powers 'f5 explain-flow --tshark', 'enrich-pcapng', and 'pcap-remap'." \
            && DEPS_PLAN_TSHARK=1
    fi

    PLANNED_PKGS="${PLANNED_PKGS# }"
    [ -z "$PLANNED_PKGS" ] && return

    log "will install: $(pkg_manager_install_cmd) $PLANNED_PKGS"

    # macOS brew runs as the user; everything else needs root.
    if [ "$OS" != "macos" ]; then
        need_root "install $PLANNED_PKGS via $(pkg_manager_label)" \
                  "decline the prompts above, or set F5Q_NO_DEPS=1 (you'll lose the listed features)"
    fi
}

install_cli_runtime_dependencies() {
    # Phase 3 — execute the plan recorded by plan_cli_runtime_dependencies.
    [ "$DEPS_PLAN_SSH"     = 1 ] && install_pkg ssh
    [ "$DEPS_PLAN_SSHPASS" = 1 ] && install_pkg sshpass
    [ "$DEPS_PLAN_TSHARK"  = 1 ] && install_pkg tshark
    return 0
}

WGET_HAS_HTTPS_ONLY=""

require_wget_https_only() {
    # Aborts when wget lacks --https-only; F5Q_ALLOW_INSECURE_WGET=1 to bypass.
    case "$WGET_HAS_HTTPS_ONLY" in
        1) return 0 ;;
        0) return 1 ;;
    esac
    if wget --help 2>&1 | grep -q -- --https-only; then
        WGET_HAS_HTTPS_ONLY=1
        return 0
    fi
    WGET_HAS_HTTPS_ONLY=0
    if [ "${F5Q_ALLOW_INSECURE_WGET:-0}" = "1" ]; then
        warn "wget here does not support --https-only — HTTPS redirect pinning OFF"
        warn "(F5Q_ALLOW_INSECURE_WGET=1 set, proceeding anyway)"
        return 1
    fi
    die "wget on this host does not support --https-only.
A MITM that redirected an HTTPS request to http:// could replace
the downloaded artefact AND the SHA256SUMS file in the same response.
Options:
  - install curl (\`apt-get install curl\` / \`brew install curl\` / etc.) and re-run
  - upgrade wget to >= 1.14
  - set F5Q_ALLOW_INSECURE_WGET=1 to bypass (do NOT do this on an
    untrusted network)"
}

detect_proxy() {
    h="${https_proxy:-${HTTPS_PROXY:-}}"
    p="${http_proxy:-${HTTP_PROXY:-}}"
    n="${no_proxy:-${NO_PROXY:-}}"

    if [ -n "$h" ] || [ -n "$p" ]; then
        log "proxy: https_proxy=${h:-(unset)} http_proxy=${p:-(unset)}${n:+ no_proxy=$n}"
        return
    fi

    if [ "$OS" = macos ] && have scutil; then
        if scutil --proxy 2>/dev/null | grep -qE '^[[:space:]]*HTTP(S)?Enable[[:space:]]*:[[:space:]]*1'; then
            warn "macOS system proxy is configured but http_proxy / https_proxy are unset."
            warn "curl/wget read only environment variables — the system proxy will be bypassed."
            warn "If you need the proxy, export https_proxy=http://host:port before re-running."
        fi
    fi
}

TLS_FALLBACK=0
if [ "${F5Q_ALLOW_TLS12:-0}" = "1" ]; then
    TLS_FALLBACK=1
fi

WGET_HAS_TLS13=""
wget_supports_tls13() {
    case "$WGET_HAS_TLS13" in
        1) return 0 ;;
        0) return 1 ;;
    esac
    if wget --help 2>&1 | grep -q -- '--secure-protocol'; then
        WGET_HAS_TLS13=1
        return 0
    fi
    WGET_HAS_TLS13=0
    return 1
}

curl_probe_setopt() {
    # Probe whether `curl <flag>` is accepted at setopt time. Drives a
    # fast-failing request against a refused local socket. Exit 4 means
    # the option was compiled out; anything else means it was accepted.
    rc=0
    curl "$1" --connect-timeout 1 -sS -o /dev/null \
        "https://127.0.0.1:1" >/dev/null 2>&1 || rc=$?
    [ "$rc" != 4 ]
}

curl_probe_capabilities() {
    [ -n "$CURL_HAS_HTTP2" ] && return 0
    # The first parenthesised token after "libcurl/<version>" in curl -V
    # is the active TLS backend. SecureTransport (Apple's stock curl on
    # macOS) parses --tlsv1.3 fine but raises CURLE_NOT_BUILT_IN during
    # the real TLS handshake, so treat it as TLS-1.3-incapable up front.
    cv=$(curl -V 2>/dev/null || true)
    backend=$(printf '%s\n' "$cv" | awk '
        /^curl / {
            for (i=1; i<=NF; i++) {
                if ($i ~ /^libcurl\//) {
                    gsub(/[()]/, "", $(i+1))
                    print $(i+1)
                    exit
                }
            }
        }')
    if curl_probe_setopt --http2; then CURL_HAS_HTTP2=1; else CURL_HAS_HTTP2=0; fi
    tls13_by_backend=0
    case "$backend" in
        SecureTransport) CURL_HAS_TLS13=0; tls13_by_backend=1 ;;
        *)
            if curl_probe_setopt --tlsv1.3; then CURL_HAS_TLS13=1; else CURL_HAS_TLS13=0; fi
            ;;
    esac
    missing=""
    [ "$CURL_HAS_TLS13" = 0 ] && [ "$tls13_by_backend" = 0 ] && missing="${missing} TLS 1.3"
    [ "$CURL_HAS_HTTP2" = 0 ] && missing="${missing} HTTP/2"
    if [ -n "$missing" ]; then
        warn "curl (${backend:-unknown}) missing support for:${missing} — falling back automatically."
    fi
}

CURL_HAS_HTTP2=
CURL_HAS_TLS13=

curl_invoke() {
    # curl with the current transport-strictness, plus the caller's args.
    # Capabilities are probed once on first use because not every libcurl
    # build supports --http2 or --tlsv1.3 (e.g. Apple's stock curl).
    curl_probe_capabilities
    set -- --proto '=https' --proto-redir '=https' "$@"
    if [ "$TLS_FALLBACK" = 1 ]; then
        set -- --tlsv1.2 --http1.1 "$@"
    else
        if [ "$CURL_HAS_TLS13" = 1 ]; then
            set -- --tlsv1.3 "$@"
        else
            set -- --tlsv1.2 "$@"
        fi
        if [ "$CURL_HAS_HTTP2" = 1 ]; then
            set -- --http2 "$@"
        else
            set -- --http1.1 "$@"
        fi
    fi
    curl "$@"
}

wget_invoke() {
    # wget with the current transport-strictness, plus the caller's args.
    # HTTP/2 isn't supported by wget(1), so we only switch TLS levels.
    https_arg=
    require_wget_https_only && https_arg=--https-only
    if [ "$TLS_FALLBACK" = 1 ] || ! wget_supports_tls13; then
        if [ -n "$https_arg" ]; then
            wget "$https_arg" "$@"
        else
            wget "$@"
        fi
    else
        if [ -n "$https_arg" ]; then
            wget "$https_arg" --secure-protocol=TLSv1_3 "$@"
        else
            wget --secure-protocol=TLSv1_3 "$@"
        fi
    fi
}

maybe_fallback_tls() {
    # Prompt once per run for TLS 1.2 + HTTP/1.1 fallback. Dies on decline.
    [ "$TLS_FALLBACK" = 1 ] && return 1
    warn "TLS 1.3 / HTTP/2 negotiation failed (corporate proxy or older intermediary?)"
    if ! ask_default_no "Fall back to TLS 1.2 + HTTP/1.1 for this and subsequent downloads? [y/N]"; then
        die "aborted: TLS 1.3 + HTTP/2 download failed and fallback declined.
Set F5Q_ALLOW_TLS12=1 to opt in non-interactively, or investigate
why TLS 1.3 / HTTP/2 isn't reachable from your network."
    fi
    TLS_FALLBACK=1
    return 0
}

# Did the curl exit code suggest a transport/TLS problem worth retrying
# under TLS 1.2 fallback? 22 (HTTP error response) and 6 (couldn't
# resolve host) and 7 (couldn't connect) won't be fixed by lowering TLS.
_curl_rc_implies_tls_retry() {
    case "$1" in
        22|6|7|18|23) return 1 ;;
        *) return 0 ;;
    esac
}

LAST_DOWNLOAD_ERR=""

# Returns 0 on success, non-zero on terminal failure. Captures the
# downloader's stderr summary into LAST_DOWNLOAD_ERR. Used by both the
# default `download()` (which dies) and the optional `try_download()`
# (which lets the caller decide).
_download_run() {
    url="$1"; out="$2"
    log "fetching $(basename "$out")"
    record "DOWNLOAD start url=$url"
    err_file="$WORKDIR/.dl.err"
    LAST_DOWNLOAD_ERR=""
    : >"$err_file" 2>/dev/null || true

    rc=0
    if [ "$DOWNLOADER" = "wget" ]; then
        if wget_invoke -qO "$out" "$url" 2>"$err_file"; then
            record "DOWNLOAD ok url=$url"
            rm -f "$err_file" 2>/dev/null
            return 0
        else
            rc=$?
        fi
    else
        if curl_invoke -fsSL -o "$out" "$url" 2>"$err_file"; then
            record "DOWNLOAD ok url=$url"
            rm -f "$err_file" 2>/dev/null
            return 0
        else
            rc=$?
        fi
    fi

    err_summary=""
    if [ -s "$err_file" ]; then
        err_summary="$(tr '\n' ' ' <"$err_file" 2>/dev/null | sed 's/  */ /g')"
        record "DOWNLOAD stderr: $err_summary"
        warn "$(basename "$out") download failed ($DOWNLOADER rc=$rc): $(head -n 1 "$err_file")"
    else
        warn "$(basename "$out") download failed ($DOWNLOADER rc=$rc, no stderr captured)"
    fi
    rm -f "$err_file" 2>/dev/null
    LAST_DOWNLOAD_ERR="$err_summary"

    # Skip TLS fallback for errors that won't be fixed by lowering TLS.
    if [ "$DOWNLOADER" = "curl" ] && ! _curl_rc_implies_tls_retry "$rc"; then
        return 1
    fi
    if maybe_fallback_tls; then
        : >"$err_file" 2>/dev/null || true
        if [ "$DOWNLOADER" = "wget" ]; then
            if wget_invoke -qO "$out" "$url" 2>"$err_file"; then
                rm -f "$err_file" 2>/dev/null
                LAST_DOWNLOAD_ERR=""
                return 0
            fi
        else
            if curl_invoke -fsSL -o "$out" "$url" 2>"$err_file"; then
                rm -f "$err_file" 2>/dev/null
                LAST_DOWNLOAD_ERR=""
                return 0
            fi
        fi
        if [ -s "$err_file" ]; then
            LAST_DOWNLOAD_ERR="$(tr '\n' ' ' <"$err_file" 2>/dev/null | sed 's/  */ /g')"
        fi
        rm -f "$err_file" 2>/dev/null
    fi
    return 1
}

# download URL OUTPUT — dies on failure with the URL + captured error.
# Use for mandatory artefacts (native binaries, SHA256SUMS). For files
# that may legitimately be absent on a release, use try_download.
download() {
    _download_run "$@" && return 0
    die "download failed: $1${LAST_DOWNLOAD_ERR:+
${LAST_DOWNLOAD_ERR}}"
}

# try_download URL OUTPUT — returns 0 on success, 1 on failure.
# Caller is responsible for surfacing whatever error message makes
# sense in context. LAST_DOWNLOAD_ERR holds the captured stderr.
try_download() {
    _download_run "$@"
}

resolve_latest_tag() {
    # Resolve via the /releases/latest HTML redirect (no API rate-limit).
    redirect_url="https://github.com/$REPO/releases/latest"
    final_url=""
    if [ "$DOWNLOADER" = "wget" ]; then
        final_url="$(wget_invoke -qS --max-redirect=10 -O /dev/null "$redirect_url" 2>&1 \
            | awk '/^  Location:/ {loc=$2} END {print loc}' | tr -d '\r')"
        if [ -z "$final_url" ] && maybe_fallback_tls; then
            final_url="$(wget_invoke -qS --max-redirect=10 -O /dev/null "$redirect_url" 2>&1 \
                | awk '/^  Location:/ {loc=$2} END {print loc}' | tr -d '\r')"
        fi
    else
        final_url="$(curl_invoke -fsSLI -o /dev/null -w '%{url_effective}' "$redirect_url")"
        if [ -z "$final_url" ] && maybe_fallback_tls; then
            final_url="$(curl_invoke -fsSLI -o /dev/null -w '%{url_effective}' "$redirect_url")"
        fi
    fi
    case "$final_url" in
        *"/releases/tag/"*) printf '%s\n' "${final_url##*/tag/}" ;;
        *) return 1 ;;
    esac
}

RESOLVED_TAG=""
ensure_tag() {
    # Lazy + memoised. Sets RESOLVED_TAG.
    if [ -n "$RESOLVED_TAG" ]; then return; fi
    if [ "$VERSION" = "latest" ]; then
        RESOLVED_TAG="$(resolve_latest_tag)" \
            || die "could not resolve latest release tag from https://github.com/$REPO/releases/latest. Set F5Q_VERSION=vX.Y.Z to bypass."
    else
        RESOLVED_TAG="$VERSION"
    fi
}

asset_url() {
    ensure_tag
    printf 'https://github.com/%s/releases/download/%s/%s\n' \
        "$REPO" "$RESOLVED_TAG" "$1"
}

WORKDIR=""
init_workdir() {
    WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/f5q-install.XXXXXX")"
    # Cleanup runs unconditionally on exit. Signals additionally `exit` so
    # Ctrl+C stops the install rather than only cleaning the workdir.
    trap 'rm -rf -- "$WORKDIR"' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    trap 'exit 129' HUP
}

SUMS_PATH=""
ensure_sums() {
    # Download SHA256SUMS once. Missing SUMS aborts the install by default;
    # set F5Q_NO_VERIFY=1 to install without integrity checks (only do this
    # if you trust the network path end-to-end).
    [ "${F5Q_NO_VERIFY:-0}" = "1" ] && return 1
    ensure_tag
    SUMS_PATH="$WORKDIR/SHA256SUMS"
    [ -s "$SUMS_PATH" ] && return 0
    if try_download "$(asset_url SHA256SUMS)" "$SUMS_PATH"; then
        if ! verify_sums_signature "$SUMS_PATH"; then
            rm -f -- "$SUMS_PATH"
            die "cosign verification of SHA256SUMS failed"
        fi
        return 0
    fi
    die "release $RESOLVED_TAG has no SHA256SUMS — refusing to install unverified artefacts.
URL: $(asset_url SHA256SUMS)
${LAST_DOWNLOAD_ERR:+Last error: $LAST_DOWNLOAD_ERR}
Options:
  - install a newer release with checksums published, or
  - set F5Q_NO_VERIFY=1 to install without integrity verification
    (only do this if you trust the network path end-to-end)."
}

verify_sums_signature() {
    # Verify SUMS against the release's cosign keyless signature.
    # F5Q_REQUIRE_COSIGN=1 makes a missing cosign or bundle fatal.
    sums="$1"
    if ! have cosign; then
        if [ "${F5Q_REQUIRE_COSIGN:-0}" = "1" ]; then
            die "cosign not installed but F5Q_REQUIRE_COSIGN=1.
Install cosign (\`brew install cosign\` / \`apt-get install cosign\` / etc.) and retry."
        fi
        return 0
    fi
    bundle="$sums.cosign.bundle"
    if ! try_download "$(asset_url SHA256SUMS.cosign.bundle)" "$bundle"; then
        if [ "${F5Q_REQUIRE_COSIGN:-0}" = "1" ]; then
            die "SHA256SUMS.cosign.bundle not published for $RESOLVED_TAG
and F5Q_REQUIRE_COSIGN=1. Refusing to proceed with hash-only verification."
        fi
        return 0
    fi
    if cosign verify-blob \
        --bundle "$bundle" \
        --certificate-identity-regexp "^https://github.com/$REPO/\\.github/workflows/.+@refs/tags/" \
        --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
        "$sums" >/dev/null 2>&1; then
        log "SHA256SUMS cosign signature verified"
        return 0
    fi
    return 1
}

verify_artefact() {
    # verify_artefact ASSET_NAME LOCAL_PATH
    # No-op when SUMS unavailable and not required (warning was already emitted).
    asset="$1"; local="$2"
    ensure_sums || return 0
    # Match `<hash> NAME` or `<hash> *NAME` (binary mode). Assumes no whitespace in NAME.
    expected="$(awk -v a="$asset" '$2 == a || $2 == "*"a {print $1; exit}' "$SUMS_PATH")"
    [ -n "$expected" ] || die "no SHA256 entry for $asset in SHA256SUMS"
    if have sha256sum; then
        actual="$(sha256sum "$local" | awk '{print $1}')"
    elif have shasum; then
        actual="$(shasum -a 256 "$local" | awk '{print $1}')"
    else
        warn "neither sha256sum nor shasum available — skipping verify for $asset"
        return 0
    fi
    [ "$expected" = "$actual" ] \
        || die "checksum mismatch for $asset
expected: $expected
actual:   $actual"
    log "verified $asset (sha256)"
}

path_contains() {
    case ":${PATH}:" in
        *":$1:"*) return 0 ;;
        *) return 1 ;;
    esac
}

dir_writable() {
    # 0 if $1 is writable (or its deepest existing ancestor is). Decorative.
    d="$1"
    while [ -n "$d" ] && [ "$d" != "/" ]; do
        if [ -d "$d" ]; then
            [ -w "$d" ]
            return $?
        fi
        d="$(dirname "$d")"
    done
    return 1
}

annotate_candidate() {
    d="$1"
    on_path="not on PATH"
    if path_contains "$d"; then on_path="on PATH"; fi
    if dir_writable "$d"; then
        if [ -d "$d" ]; then perms="writable"; else perms="will create"; fi
    else
        perms="not writable (needs root)"
    fi
    printf '(%s, %s)' "$on_path" "$perms"
}

collect_install_candidates() {
    # Emit one candidate install dir per line.
    seen=""
    emit() {
        case "$seen" in *":$1:"*) return ;; esac
        seen="$seen:$1:"
        printf '%s\n' "$1"
    }
    OLD_IFS="$IFS"
    IFS=:
    # shellcheck disable=SC2086
    for d in $PATH; do
        IFS="$OLD_IFS"
        case "$d" in
            # Literal-prefix match — `${HOME}/` (with trailing slash)
            # cannot be glob-confused even if $HOME has metachars.
            "${HOME}/"*)
                case "$d" in
                    */.*) IFS=:; continue ;;
                esac
                emit "$d"
                ;;
        esac
        IFS=:
    done
    IFS="$OLD_IFS"
    emit "$HOME/.local/bin"
    emit "$HOME/bin"
    for d in /usr/local/bin /opt/homebrew/bin /opt/local/bin; do
        [ -d "$d" ] && emit "$d"
    done
    return 0
}

find_on_path() {
    # Print the first executable named $1 found on $PATH.
    name="$1"
    OLD_IFS="$IFS"; IFS=:
    # shellcheck disable=SC2086
    for d in $PATH; do
        if [ -x "$d/$name" ] && [ -f "$d/$name" ]; then
            IFS="$OLD_IFS"
            printf '%s\n' "$d/$name"
            return 0
        fi
    done
    IFS="$OLD_IFS"
    return 1
}

# Match both the installer-owned name and the product's clap banner, so a
# random executable named `f5` is never treated as ours.
looks_like_ours() {
    f="$1"
    [ -f "$f" ] && [ -x "$f" ] || return 1
    case "$(basename "$f")" in
        "f5${INSTALL_SUFFIX}" | "f5${INSTALL_SUFFIX}.exe")
            LC_ALL=C grep -aq 'query F5 BIG-IP configs' "$f" ;;
        *) return 1 ;;
    esac
}

propose_update() {
    # Offer to update an existing `f5` in place.
    [ "$PREFIX_EXPLICIT" = "1" ] && return
    path="$(find_on_path "f5${INSTALL_SUFFIX}")" || return 0
    if ! looks_like_ours "$path"; then
        warn "found 'f5${INSTALL_SUFFIX}' at $path but it is not a recognised f5-query installation"
        warn "picker will run as usual; the unrelated command will not be overwritten"
        return
    fi
    log "found existing f5 at $path"
    if ! ask_optout "Update existing f5 at $path (in place)? [Y/n]"; then
        log "leaving $path alone; will pick a fresh install location"
        return
    fi
    set_prefix "$(dirname "$path")"
    log "updating in place: $PREFIX"
    PREFIX_EXPLICIT=1
    PREFIX_FROM_UPDATE=1
}

# Suffix applied to the binary (e.g. "-q"). Set by detect_conflicts when the
# user picks "rename" or via the F5Q_SUFFIX env override.
INSTALL_SUFFIX="${F5Q_SUFFIX:-}"

alias_in_rc() {
    # Cheap, best-effort grep for an alias/abbr that would shadow $1.
    # Catches the common forms; doesn't follow source/sourced rc fragments.
    n="$1"
    for rc in "$RC" "$HOME/.profile" "$HOME/.bashrc" "$HOME/.bash_profile" "$HOME/.zshrc" "${XDG_CONFIG_HOME:-$HOME/.config}/fish/config.fish"; do
        [ -f "$rc" ] || continue
        if grep -qE "^[[:space:]]*(alias[[:space:]]+|abbr([[:space:]]+--add)?[[:space:]]+)${n}[[:space:]=]" "$rc" 2>/dev/null; then
            printf '%s\n' "$rc"
            return 0
        fi
    done
    return 1
}

count_conflicts() {
    # Count PATH entries and aliases that would shadow the installed `f5`.
    conflicts=0
    n="f5${INSTALL_SUFFIX}"
    if other="$(find_on_path "$n")" && [ "$other" != "$PREFIX/$n" ]; then
        if looks_like_ours "$other"; then
            warn "another f5-query '$n' is already at $other (will shadow $PREFIX/$n)"
        else
            warn "an unrelated '$n' exists at $other (will shadow $PREFIX/$n)"
        fi
        conflicts=$((conflicts + 1))
    fi
    if rc_with_alias="$(alias_in_rc "$n")"; then
        warn "shell alias for '$n' in $rc_with_alias may shadow our install"
        conflicts=$((conflicts + 1))
    fi
}

detect_conflicts() {
    # Warn on PATH/alias shadows and offer keep / rename / abort.
    [ "${PREFIX_FROM_UPDATE:-0}" = "1" ] && return
    count_conflicts
    [ "$conflicts" = 0 ] && return

    if [ -n "$INSTALL_SUFFIX" ]; then
        log "applying F5Q_SUFFIX: the binary will install as f5${INSTALL_SUFFIX}"
        return
    fi
    if ! tty_available; then
        warn "(set F5Q_SUFFIX=-q to install as f5-q and avoid the shadow)"
        return
    fi

    if [ "$UI_BACKEND" != plain ]; then
        reply="$(ui_menu "A command-name conflict is already on PATH" 1 \
            1 "keep — install as f5" \
            2 "rename — install as f5-q" \
            3 "abort")" || reply=1
    else
        print_prompt "$(printf '\nHow to proceed?\n  1) keep (install as f5; existing shadow remains)\n  2) rename (install as f5-q)\n  3) abort\n  selection [1]: ')"
        read_user_line || reply=1
    fi
    case "${reply:-1}" in
        1|keep)   sel=keep ;;
        2|rename) sel=rename ;;
        3|abort)  sel=abort ;;
        *) die "invalid selection: $reply (expected 1, 2, or 3)" ;;
    esac
    case "$sel" in
        rename)
            INSTALL_SUFFIX="-q"
            log "the binary will install as f5-q"
            ;;
        abort)
            die "aborted: naming conflict not resolved"
            ;;
        keep|*)
            log "keeping the original name — be aware existing shadows remain in effect"
            ;;
    esac
}

choose_prefix() {
    if [ "$PREFIX_EXPLICIT" = "1" ]; then
        if [ "${PREFIX_FROM_UPDATE:-0}" != "1" ]; then
            log "install location (F5Q_PREFIX): $PREFIX"
        fi
        return
    fi
    if ! tty_available; then
        log "install location (default): $PREFIX"
        return
    fi
    if [ "${F5Q_ASSUME_YES:-0}" = "1" ] || [ "${F5Q_ASSUME_NO:-0}" = "1" ]; then
        log "install location (default): $PREFIX"
        return
    fi

    cands="$(collect_install_candidates)"

    print_line ""
    print_line "${BOLD}Choose install location:${RESET}"
    i=0
    OLD_IFS="$IFS"; IFS='
'
    for c in $cands; do
        i=$((i + 1))
        annot="$(annotate_candidate "$c")"
        marker=" "
        [ "$c" = "$PREFIX" ] && marker="*"
        print_line "$(printf '  %s %d) %-32s %s' "$marker" "$i" "$c" "$annot")"
    done
    IFS="$OLD_IFS"
    other_idx=$((i + 1))
    print_line "$(printf '    %d) Other (enter a path)' "$other_idx")"
    print_prompt "$(printf '\nSelection [%s]:' "$PREFIX")"
    read_user_line || reply=""
    ans="$reply"

    if [ -z "$ans" ]; then
        log "install location: $PREFIX"
        return
    fi
    case "$ans" in
        *[!0-9]*)
            set_prefix "$ans"
            ;;
        *)
            if [ "$ans" = "$other_idx" ]; then
                print_prompt 'Path:'
                read_user_line || reply=""
                custom="$reply"
                if [ -n "$custom" ]; then set_prefix "$custom"; fi
            else
                i=0
                IFS='
'
                for c in $cands; do
                    i=$((i + 1))
                    if [ "$i" = "$ans" ]; then set_prefix "$c"; break; fi
                done
                IFS="$OLD_IFS"
            fi
            ;;
    esac
    log "install location: $PREFIX"
}

OVERWRITE_OK=""

plan_overwrite_check() {
    # Front-loaded: if a file that is not ours already exists at the target,
    # ask now whether to overwrite. Record the decision so phase 3 doesn't
    # have to ask again.
    dst="$1"
    [ -e "$dst" ] || return 0
    # An in-place update must not trip the "unrelated file" prompt (which
    # aborts non-interactive upgrades).
    looks_like_ours "$dst" && return 0
    warn "$dst already exists and is not a recognised f5-query binary"
    if ! ask_default_no "Overwrite $dst anyway? [y/N]"; then
        die "aborted: existing $dst is unrelated and overwrite declined.
Re-run with F5Q_PREFIX=/other/dir, or remove $dst first."
    fi
    OVERWRITE_OK="${OVERWRITE_OK} ${dst}"
}

write_target() {
    # Atomic install of SRC to DST. Phase 2 already settled writability
    # and overwrite consent (OVERWRITE_OK lists paths the user explicitly
    # approved overwriting); phase 3 catches anything that appeared
    # between phases.
    src="$1"; dst="$2"
    if [ -e "$dst" ] && ! looks_like_ours "$dst"; then
        case " $OVERWRITE_OK " in
            *" $dst "*) : ;;
            *) die "internal: $dst exists and was not pre-approved for overwrite (created between phase 2 and 3?)" ;;
        esac
    fi
    target_dir="$(dirname "$dst")"
    if dir_writable "$target_dir"; then
        mkdir -p "$target_dir"
        install -m 0755 "$src" "$dst"
    else
        run_as_root mkdir -p "$target_dir"
        run_as_root install -m 0755 "$src" "$dst"
    fi
}

install_f5() {
    # Install the native `f5-query-<triple>` release binary as `f5`.
    final_name="f5${INSTALL_SUFFIX}"
    ensure_tag
    triple="$(host_triple)" || die "no native f5-query binary for \
$(uname -sm 2>/dev/null) — this platform has no published build."
    asset="f5-query-${triple}"
    log "resolved f5 -> $asset (tag $RESOLVED_TAG)"

    tmpfile="$WORKDIR/$asset"
    download "$(asset_url "$asset")" "$tmpfile"
    # Verify against SHA256SUMS when the asset is listed (fatal on mismatch);
    # otherwise install unverified with a warning.
    if ensure_sums && awk -v a="$asset" '$2==a || $2=="*"a {f=1} END{exit !f}' "$SUMS_PATH" 2>/dev/null; then
        verify_artefact "$asset" "$tmpfile"
    else
        warn "no checksum entry for $asset — installing unverified"
    fi
    write_target "$tmpfile" "$PREFIX/$final_name"
    log "installed f5 -> $PREFIX/$final_name"
}

PATH_MARKER='# Added by f5q installer'
WANT_PATH_UPDATE=0

plan_path_update() {
    if path_contains "$PREFIX"; then return; fi
    if [ "${F5Q_NO_PATH:-0}" = "1" ]; then
        warn "$PREFIX is not on PATH — F5Q_NO_PATH=1, skipping rc update."
        return
    fi
    if [ -f "$RC" ] && grep -qF "$PATH_MARKER" "$RC" 2>/dev/null; then
        log "PATH entry already present in $RC"
        return
    fi
    if ask "Add $PREFIX to PATH in $RC? [Y/n]"; then
        WANT_PATH_UPDATE=1
    else
        warn "Skipped PATH update. Add this to $RC manually:"
        warn "  export PATH=\"$PREFIX:\$PATH\""
    fi
}

apply_path_update() {
    [ "$WANT_PATH_UPDATE" = 1 ] || return 0
    mkdir -p "$(dirname "$RC")"
    case "$SHELL_NAME" in
        fish)
            printf '\n%s\nfish_add_path %s\n' "$PATH_MARKER" "$PREFIX" >> "$RC"
            ;;
        *)
            # shellcheck disable=SC2016  # $PATH must be written verbatim
            printf '\n%s\nexport PATH="%s:$PATH"\n' "$PATH_MARKER" "$PREFIX" >> "$RC"
            ;;
    esac
    log "appended PATH entry to $RC"
}

WANT_COMP=0
plan_completion() {
    # Front-loaded decision: install shell completion.
    [ "${F5Q_NO_COMP:-0}" = "1" ] && return
    [ -n "$INSTALL_SUFFIX" ] && {
        log "shell completion: skipped (binary installs as f5${INSTALL_SUFFIX})"
        return
    }
    if ask "Install f5 shell completion for $SHELL_NAME? [Y/n]"; then
        WANT_COMP=1
    fi
}

install_completion() {
    [ "$WANT_COMP" = 1 ] || return 0
    bin="$PREFIX/f5"
    case "$SHELL_NAME" in
        bash)
            dir="$HOME/.local/share/bash-completion/completions"
            comp_install "$bin" "$dir/f5" bash
            log "bash completion -> $dir/f5"
            ;;
        zsh)
            dir="${ZDOTDIR:-$HOME}/.zsh/completions"
            comp_install "$bin" "$dir/_f5" zsh
            log "zsh completion -> $dir/_f5"
            log "ensure your .zshrc has: fpath=($dir \$fpath) && autoload -Uz compinit && compinit"
            ;;
        fish)
            dir="${XDG_CONFIG_HOME:-$HOME/.config}/fish/completions"
            comp_install "$bin" "$dir/f5.fish" fish
            log "fish completion -> $dir/f5.fish"
            ;;
        *)
            warn "no completion template for $SHELL_NAME — skipping"
            ;;
    esac
}

comp_install() {
    cbin="$1"; cout="$2"; cshell="$3"
    mkdir -p "$(dirname "$cout")"
    "$cbin" completion "$cshell" > "$cout" \
        || warn "$(basename "$cbin") completion failed"
}

# Map the host OS/arch to the Rust target triple used in the per-triple native
# release asset name (`f5-query-<triple>`; see .github/workflows/release.yml).
# Prints the triple, or returns 1 for a platform without a published binary.
host_triple_for() {
    _os="$1"
    _arch="$2"
    case "$_os" in
        Linux)
            case "$_arch" in
                x86_64 | amd64)  echo "x86_64-unknown-linux-gnu" ;;
                aarch64 | arm64) echo "aarch64-unknown-linux-gnu" ;;
                riscv64)         echo "riscv64gc-unknown-linux-gnu" ;;
                *) return 1 ;;
            esac ;;
        Darwin)
            case "$_arch" in
                arm64 | aarch64) echo "aarch64-apple-darwin" ;;
                x86_64)          echo "x86_64-apple-darwin" ;;
                *) return 1 ;;
            esac ;;
        MINGW*|MSYS*|CYGWIN*|Windows_NT)
            case "$_arch" in
                arm64 | aarch64) echo "aarch64-pc-windows-msvc" ;;
                x86_64 | amd64)  echo "x86_64-pc-windows-msvc" ;;
                *) return 1 ;;
            esac ;;
        *) return 1 ;;
    esac
}

host_triple() {
    host_triple_for \
        "$(uname -s 2>/dev/null || echo unknown)" \
        "$(uname -m 2>/dev/null || echo unknown)"
}

preflight_native_platform() {
    if ! triple="$(host_triple)"; then
        die "no prebuilt f5-query binaries are published for $(uname -sm 2>/dev/null || echo unknown).
Supported installer platforms: macOS (x86_64, arm64) and Linux (x86_64, arm64, riscv64).
Build and install from source: $SOURCE_BUILD_GUIDE"
    fi
    log "native release platform: $triple"
}

execute_install_plan() {
    install_downloader || return 1
    install_f5 || return 1
    install_cli_runtime_dependencies || return 1
    apply_path_update || return 1
    install_completion || return 1
}

main() {
    init_workdir
    log "f5q installer $INSTALLER_VERSION"

    # === PHASE 1: detect environment (no prompts, no installs) ===
    detect_os
    detect_shell
    detect_proxy
    plan_downloader              # record curl-install need if missing
    detect_ui_backend
    [ "$UI_BACKEND" = plain ] || log "interactive UI: $UI_BACKEND"

    # === PHASE 2: gather every decision the user needs to make ===
    preflight_native_platform
    propose_update
    choose_prefix
    detect_conflicts
    plan_cli_runtime_dependencies
    plan_path_update
    plan_completion
    if ! dir_writable "$PREFIX"; then
        need_root "write to ${PREFIX}" \
                  "pick a writable directory (e.g. F5Q_PREFIX=\$HOME/.local/bin)"
    fi
    plan_overwrite_check "$PREFIX/f5${INSTALL_SUFFIX}"

    # === PHASE 2.5: pre-flight — abort with consolidated root message ===
    require_root_or_die

    # === PHASE 3: execute the plan (no more questions) ===
    execute_install_plan

    printf '\n%sInstall complete.%s\n' "$BOLD" "$RESET"
    if ! path_contains "$PREFIX"; then
        # shellcheck disable=SC2016  # instruction text shown to user
        printf 'Open a new shell, or run:  %sexport PATH="%s:$PATH"%s\n' \
               "$BOLD" "$PREFIX" "$RESET"
    fi
    printf 'Verify:  %sf5%s --help%s\n' "$BOLD" "$INSTALL_SUFFIX" "$RESET"
}

if [ "${F5Q_INSTALLER_SOURCE_ONLY:-0}" != "1" ]; then
    main "$@"
fi
