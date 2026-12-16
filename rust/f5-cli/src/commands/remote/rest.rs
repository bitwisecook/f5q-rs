// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! CLI connection options for the shared iControl REST client.

use bigip_control::api::Error;
use bigip_control::managed::{BasicConnection, NativeAppliance};

use super::auth::Credentials;

pub(in crate::commands) fn appliance(
    credentials: &Credentials,
    insecure: bool,
    timeout: f64,
) -> Result<NativeAppliance, Error> {
    NativeAppliance::basic(&BasicConnection {
        host: &credentials.host,
        port: credentials.port,
        username: &credentials.user,
        password: &credentials.password,
        verify_tls: !insecure,
        timeout_seconds: timeout,
    })
}
