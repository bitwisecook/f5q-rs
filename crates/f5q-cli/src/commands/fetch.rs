// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! `f5 fetch` — pull SCF/UCS from a live BIG-IP device.
//!
//! The SSH transport saves the configuration on the device with `tmsh`, copies
//! it over SFTP and deletes it from the device. The REST transport is refused,
//! because it can only make a UCS, and that saves the running configuration.
//! `auto` (the default) uses SSH when the REST port does not answer.

use std::path::{Path, PathBuf};

use jiff::Timestamp;

use super::private;
use super::remote::auth::{Credentials, ResolveOptions, resolve_credentials, xdg_cache_dir};
use super::remote::{rest, ssh};
use bigip_control::files::ssh_collection::Collect;
use bigip_control::secret::SecretValue;
use bigip_control::{Call, Class, Delivery};

/// Parameters for [`run_fetch`].
#[expect(clippy::struct_excessive_bools, reason = "each is an option")]
pub struct FetchArgs<'a> {
    pub host: Option<&'a str>,
    pub user: Option<&'a str>,
    pub password: Option<&'a str>,
    pub port: Option<u16>,
    pub ssh_port: Option<u16>,
    pub transport: &'a str,
    pub fmt: &'a str,
    pub passphrase_env: Option<&'a str>,
    pub permit_unencrypted_export: bool,
    pub insecure: bool,
    pub timeout: Option<f64>,
    pub output: Option<&'a str>,
    pub no_prompt: bool,
    pub print_path: bool,
}

/// A fetched config bundle + provenance.
struct FetchResult {
    host: String,
    transport: String,
    fmt: String,
    fetched_at: Timestamp,
    scf: String,
    ucs: Option<Vec<u8>>,
}

/// Run `f5 fetch`, returning the process exit code (0 / 2).
#[must_use]
pub fn run_fetch(args: &FetchArgs) -> u8 {
    let passphrase = match passphrase(args) {
        Ok(passphrase) => passphrase,
        Err(e) => {
            eprintln!("error: {e}");
            return 2;
        }
    };
    let creds = match resolve_credentials(&ResolveOptions {
        host: args.host,
        name: None,
        user: args.user,
        password: args.password,
        port: args.port,
        ssh_port: args.ssh_port,
        interactive: !args.no_prompt,
    }) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            return 2;
        }
    };

    let result = match fetch_scf(&creds, args, passphrase.as_ref()) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("error: fetch failed: {e}");
            return 2;
        }
    };

    if args.output == Some("-") {
        print!("{}", result.scf);
        return 0;
    }

    let out_dir = match resolve_output_dir(args.output, &result) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("error: fetch failed: {e}");
            return 2;
        }
    };
    if let Err(e) = write_result(&result, &out_dir) {
        eprintln!("error: fetch failed: {e}");
        return 2;
    }
    if args.print_path {
        println!("{}", out_dir.display());
    } else {
        eprintln!(
            "fetched {} from {} via {} -> {}",
            result.fmt,
            result.host,
            result.transport,
            out_dir.display()
        );
    }
    0
}

/// The passphrase for the UCS, before a login.
fn passphrase(args: &FetchArgs) -> Result<Option<SecretValue>, String> {
    let Some(name) = args.passphrase_env else {
        return Ok(None);
    };
    if args.fmt != "ucs" {
        return Err("--passphrase-env is only for --format ucs".to_owned());
    }
    match std::env::var(name) {
        Ok(text) if !text.is_empty() => Ok(Some(SecretValue::from(text))),
        _ => Err(format!("{name} has no passphrase")),
    }
}

/// Why REST gives no configuration.
const REST_REFUSED: &str = "live iControl REST mutation is disabled: it would save \
    the running configuration to make a UCS. Use --transport ssh.";

/// The limit of one request, in seconds.
const REST_TIMEOUT: f64 = 120.0;

/// The limit of the save and the copy together. A UCS with the packages of AS3
/// and FAST has 274 MB, and 120 seconds were not enough for it.
const SSH_TIMEOUT: f64 = 1800.0;

/// Dispatch the transport. `auto` uses SSH only when the REST port did not
/// answer, so a refusal of the device is not hidden by a second login.
fn fetch_scf(
    creds: &Credentials,
    args: &FetchArgs,
    passphrase: Option<&SecretValue>,
) -> Result<FetchResult, String> {
    match args.transport {
        "ssh" => via_ssh(creds, args, passphrase),
        "auto" if !rest_answers(creds, args)? => via_ssh(creds, args, passphrase),
        _ => Err(REST_REFUSED.to_owned()),
    }
}

/// Whether the REST port of the device answers, from a read of the version.
fn rest_answers(creds: &Credentials, args: &FetchArgs) -> Result<bool, String> {
    let driver = rest::driver(creds, args.insecure, args.timeout.unwrap_or(REST_TIMEOUT))?;
    match driver.get(&Call::new(), "/mgmt/tm/sys/version") {
        Ok(_) => Ok(true),
        Err(problem)
            if problem.delivery == Delivery::NotSent && problem.class == Class::Unavailable =>
        {
            Ok(false)
        }
        Err(problem) => Err(problem.to_string()),
    }
}

/// Build the remote artefact name for a fetch started at `fetched_at`.
///
/// Millisecond (not second) resolution plus the calling process's PID: two
/// fetches against the same device — each `f5-query` invocation is its own
/// process — started within the same millisecond would otherwise still
/// derive the identical remote filename and one save/download could clobber
/// or read the other's artefact.
fn fetch_artefact_name(fetched_at: Timestamp) -> String {
    format!(
        "f5_fetch_{}_{}",
        fetched_at.as_millisecond(),
        std::process::id()
    )
}

/// The SSH flow. A UCS-only fetch takes the SCF from the archive.
fn via_ssh(
    creds: &Credentials,
    args: &FetchArgs,
    passphrase: Option<&SecretValue>,
) -> Result<FetchResult, String> {
    let fetched_at = Timestamp::now();
    let name = fetch_artefact_name(fetched_at);
    let collect = match args.fmt {
        "ucs" => Collect::Ucs,
        "both" => Collect::Both,
        _ => Collect::Scf,
    };
    let timeout = args.timeout.unwrap_or(SSH_TIMEOUT);
    let permit = args.permit_unencrypted_export;
    let collected = ssh::fetch(creds, collect, passphrase, timeout, &name, permit)?;
    if collected.unencrypted_export {
        eprintln!(
            "warning: the files are not encrypted, and the device does not permit this without \
             --permit-unencrypted-export"
        );
    }
    Ok(FetchResult {
        host: creds.host.clone(),
        transport: "ssh".to_owned(),
        fmt: args.fmt.to_owned(),
        fetched_at,
        scf: collected.scf,
        ucs: collected.ucs,
    })
}

/// Resolve the artefact output directory. An explicit `-o DIR` is created
/// verbatim; otherwise the XDG cache layout
/// (`<cache>/<safe-host>/<UTC-timestamp>/`) is used, with a `latest` symlink.
fn resolve_output_dir(explicit: Option<&str>, result: &FetchResult) -> Result<PathBuf, String> {
    if let Some(explicit) = explicit {
        let out = PathBuf::from(explicit);
        std::fs::create_dir_all(&out).map_err(|e| e.to_string())?;
        return Ok(out);
    }
    let timestamp = result.fetched_at.strftime("%Y%m%dT%H%M%SZ").to_string();
    let base = xdg_cache_dir().join(safe_host_dir(&result.host));
    let out = base.join(&timestamp);
    std::fs::create_dir_all(&out).map_err(|e| e.to_string())?;
    update_latest_symlink(&base.join("latest"), &out);
    Ok(out)
}

/// Sanitise a host into a directory-safe component.
fn safe_host_dir(host: &str) -> String {
    host.chars()
        .map(|c| {
            if c.is_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// Point `link` at `target` (by basename). Silently skips on filesystems
/// without symlink support.
fn update_latest_symlink(link: &Path, target: &Path) {
    let Some(name) = target.file_name() else {
        return;
    };
    if link.is_symlink() || link.exists() {
        let _ = std::fs::remove_file(link);
    }
    #[cfg(unix)]
    let _ = std::os::unix::fs::symlink(name, link);
    #[cfg(not(unix))]
    let _ = name;
}

fn format_fetch_timestamp(timestamp: Timestamp) -> String {
    let nanos = timestamp.subsec_nanosecond();
    let precision = if nanos == 0 {
        0
    } else if nanos % 1_000_000 == 0 {
        3
    } else if nanos % 1_000 == 0 {
        6
    } else {
        9
    };
    jiff::fmt::temporal::DateTimePrinter::new()
        .precision(Some(precision))
        .timestamp_to_string(&timestamp)
}

/// Write `config.scf`, optionally `config.ucs`, and `fetch.meta` into `out_dir`.
fn write_result(result: &FetchResult, out_dir: &Path) -> Result<(), String> {
    private::write(&out_dir.join("config.scf"), result.scf.as_bytes())
        .map_err(|e| e.to_string())?;
    if let Some(ucs) = &result.ucs {
        private::write(&out_dir.join("config.ucs"), ucs).map_err(|e| e.to_string())?;
    }
    let meta = format!(
        "host = {}\ntransport = {}\nformat = {}\nfetched_at = {}\n",
        result.host,
        result.transport,
        result.fmt,
        format_fetch_timestamp(result.fetched_at),
    );
    private::write(&out_dir.join("fetch.meta"), meta.as_bytes()).map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fetch_timestamp_keeps_rfc3339_fractional_precision() {
        for (nanos, expected) in [
            (0, "1970-01-01T00:00:00Z"),
            (100_000_000, "1970-01-01T00:00:00.100Z"),
            (100_100_000, "1970-01-01T00:00:00.100100Z"),
            (100_100_001, "1970-01-01T00:00:00.100100001Z"),
        ] {
            assert_eq!(
                format_fetch_timestamp(Timestamp::new(0, nanos).unwrap()),
                expected
            );
        }
    }

    #[test]
    fn fetch_artefact_name_differs_within_the_same_second() {
        let base = Timestamp::now();
        let a = fetch_artefact_name(base);
        let b = fetch_artefact_name(
            base.checked_add(jiff::SignedDuration::from_millis(1))
                .unwrap(),
        );
        assert_ne!(
            a, b,
            "two fetches within the same second must not derive the same remote artefact name"
        );
    }

    #[test]
    fn fetch_artefact_name_is_stable_for_the_same_instant() {
        let at = Timestamp::now();
        assert_eq!(fetch_artefact_name(at), fetch_artefact_name(at));
    }

    #[test]
    fn fetch_artefact_name_embeds_the_process_id() {
        // Distinguishes concurrent `f5-query` invocations (separate
        // processes) that land in the same millisecond, e.g. a fast batch
        // launch of several fetches.
        let name = fetch_artefact_name(Timestamp::now());
        assert!(name.ends_with(&format!("_{}", std::process::id())));
    }
}
