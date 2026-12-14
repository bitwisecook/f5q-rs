// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

use tcl_bigip_rest::{managed::collect_ssh_configuration, ssh::SshConnection};

use super::auth::{Credentials, xdg_config_dir};

pub(in crate::commands) fn connection(credentials: &Credentials) -> SshConnection<'_> {
    SshConnection {
        host: &credentials.host,
        port: credentials.ssh_port,
        user: &credentials.user,
        password: &credentials.password,
        known_hosts: xdg_config_dir().join("known_hosts"),
    }
}

pub fn fetch(
    credentials: &Credentials,
    fmt: &str,
    timeout: f64,
    name: &str,
) -> Result<(String, Option<Vec<u8>>), String> {
    collect_ssh_configuration(&connection(credentials), fmt, timeout, name)
}
