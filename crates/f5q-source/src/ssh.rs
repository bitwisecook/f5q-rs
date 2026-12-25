// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! CLI connection options for the shared SSH transport.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use bigip_control::Call;
use bigip_control::credential::CredentialSlot;
use bigip_control::files::ssh_collection::{self, Collect, Collected, UcsName};
use bigip_control::secret::SecretValue;
use bigip_control::transport::ssh::{Ssh, SshConnection, SshError};

use super::auth::{Credentials, xdg_config_dir};
use super::rest::authority;

/// The carrier of tmsh reads. They share one login, which costs more than a
/// read, and a walk of the links has about 300 reads.
pub fn reads(credentials: &Credentials) -> Result<Ssh, String> {
    let authority = authority(&credentials.host, credentials.ssh_port);
    let password = credentials.password.clone();
    let given = move |_: &Call, _: &str, _: &str| Ok(password.as_str().into());
    let slot = CredentialSlot::with(Arc::new(given));
    Ssh::new(&authority, &credentials.user, known_hosts(), slot).map_err(|error| error.to_string())
}

fn known_hosts() -> PathBuf {
    xdg_config_dir().join("known_hosts")
}

fn connection(credentials: &Credentials) -> SshConnection {
    SshConnection {
        host: credentials.host.clone(),
        port: credentials.ssh_port,
        username: credentials.user.clone(),
        password: credentials.password.clone(),
        known_hosts: known_hosts(),
    }
}

/// Saves the configuration on the device, copies it, and deletes the files
/// that the save made. `timeout` is in seconds. Zero is no limit.
///
/// A device in FIPS mode or Common Criteria mode gives no file without encryption,
/// unless `unencrypted` permits it. [`Collected::unencrypted_export`] then says so.
pub fn fetch(
    credentials: &Credentials,
    collect: Collect,
    passphrase: Option<&SecretValue>,
    timeout: f64,
    name: &str,
    unencrypted: bool,
) -> Result<Collected, String> {
    let name: UcsName = name.parse().map_err(|error| format!("{error}"))?;
    let limit = (timeout > 0.0)
        .then(|| Duration::try_from_secs_f64(timeout))
        .transpose()
        .map_err(|error| error.to_string())?;
    let from = connection(credentials);
    ssh_collection::fetch_with(&from, collect, &name, passphrase, limit, unencrypted).map_err(
        |error| {
            let report = bigip_control::Report::new(&error);
            match error {
                SshError::ExportForbidden => {
                    format!(
                        "{report}: use --format ucs and --passphrase-env, or \
                         --permit-unencrypted-export"
                    )
                }
                SshError::Unencrypted(why) => format!(
                    "{why}: use --format ucs and --passphrase-env, or --permit-unencrypted-export"
                ),
                SshError::Timeout(_) => format!("{report}: use --timeout for more time"),
                _ => report.to_string(),
            }
        },
    )
}
