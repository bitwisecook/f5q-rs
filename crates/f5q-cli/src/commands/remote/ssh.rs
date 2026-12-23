// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! CLI connection options for the shared SSH transport.

use std::time::Duration;

use bigip_control::files::ssh_collection::{self, Collect, Collected, UcsName};
use bigip_control::transport::ssh::SshConnection;

use super::auth::{Credentials, xdg_config_dir};

pub(in crate::commands) fn connection(credentials: &Credentials) -> SshConnection {
    SshConnection {
        host: credentials.host.clone(),
        port: credentials.ssh_port,
        username: credentials.user.clone(),
        password: credentials.password.clone(),
        known_hosts: xdg_config_dir().join("known_hosts"),
    }
}

/// Saves the configuration on the device, copies it, and deletes the files
/// that the save made. `timeout` is in seconds. Zero is no limit.
pub fn fetch(
    credentials: &Credentials,
    collect: Collect,
    timeout: f64,
    name: &str,
) -> Result<Collected, String> {
    let name: UcsName = name.parse().map_err(|error| format!("{error}"))?;
    let limit = (timeout > 0.0)
        .then(|| Duration::try_from_secs_f64(timeout))
        .transpose()
        .map_err(|error| error.to_string())?;
    ssh_collection::fetch(&connection(credentials), collect, &name, limit)
        .map_err(|error| bigip_control::Report::new(&error).to_string())
}
