// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! CLI connection options for the shared iControl REST driver.

use std::time::Duration;

use bigip_control::Problem;
use bigip_control::driver::rest::{Credentials as Login, RestDriver, Session};
use bigip_control::transport::https::{Https, Options};

use super::auth::Credentials;

/// An exchange that sends the account with each request, so that a read-only
/// account needs no login token.
pub(in crate::commands) type Exchange = Session<Https>;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const RESPONSE_LIMIT: u64 = 256 * 1024 * 1024;

/// The management authority, with an IPv6 address in brackets.
#[must_use]
pub fn authority(credentials: &Credentials) -> String {
    let (host, port) = (&credentials.host, credentials.port);
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// `timeout` is in seconds for one exchange. Zero is no limit.
pub(in crate::commands) fn exchange(
    credentials: &Credentials,
    insecure: bool,
    timeout: f64,
) -> Result<Exchange, String> {
    let timeout = (timeout > 0.0)
        .then(|| Duration::try_from_secs_f64(timeout))
        .transpose()
        .map_err(|error| error.to_string())?;
    let options = Options {
        verify_tls: !insecure,
        timeout,
        connect_timeout: timeout.map_or(CONNECT_TIMEOUT, |limit| limit.min(CONNECT_TIMEOUT)),
        response_limit: RESPONSE_LIMIT,
        ..Options::default()
    };
    let https = Https::new(&authority(credentials), &options).map_err(|error| error.to_string())?;
    Ok(Session::new(
        https,
        Login::Basic {
            user: credentials.user.clone(),
            password: credentials.password.clone(),
        },
    ))
}

pub(in crate::commands) fn driver(
    credentials: &Credentials,
    insecure: bool,
    timeout: f64,
) -> Result<RestDriver<Exchange>, String> {
    exchange(credentials, insecure, timeout).map(RestDriver::new)
}

/// The problem with what the device said, which `Display` leaves out.
#[must_use]
pub fn describe(problem: &Problem) -> String {
    match &problem.native.text {
        Some(text) if !text.is_empty() => format!("{problem}: {}", text.trim_end()),
        _ => problem.to_string(),
    }
}
