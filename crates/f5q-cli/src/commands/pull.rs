// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! `f5 pull` — fetch one object from a live device as an SCF stanza.
//!
//! Handles credential resolution and arg shaping; the live GET is implemented
//! but exercised only against a live device. With `--json` the raw iControl
//! JSON is emitted as 2-space-indented JSON; otherwise the object is rendered
//! to an SCF stanza and passed through `render_config`.

use bigip_conf::hide::{hide_in_json, hide_secrets};

use super::emit::render_config;
use super::remote::auth::{ResolveOptions, resolve_credentials};
use super::remote::json_compat::dumps_indent2;
use super::remote::object_io::{pull_object, pull_text};

/// Parameters for [`run_pull`].
// Each bool is a distinct user-facing CLI flag, not a state machine.
#[allow(clippy::struct_excessive_bools)]
pub struct PullArgs<'a> {
    pub kind: &'a str,
    pub full_path: &'a str,
    pub host: Option<&'a str>,
    pub user: Option<&'a str>,
    pub password: Option<&'a str>,
    pub port: Option<u16>,
    pub no_prompt: bool,
    pub insecure: bool,
    pub json: bool,
    pub show_secrets: bool,
    pub timeout: f64,
    pub format: &'a str,
    pub transaction: bool,
}

/// Run `f5 pull`, returning the process exit code (0 / 2).
#[must_use]
pub fn run_pull(args: &PullArgs) -> u8 {
    let creds = match resolve_credentials(&ResolveOptions {
        host: args.host,
        name: None,
        user: args.user,
        password: args.password,
        port: args.port,
        ssh_port: None,
        interactive: !args.no_prompt,
    }) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            return 2;
        }
    };

    let (kind, path) = (args.kind, args.full_path);
    let output = if args.json {
        pull_object(&creds, kind, path, args.insecure, args.timeout).map(|mut object| {
            if !args.show_secrets {
                hide_in_json(kind, &mut object);
            }
            dumps_indent2(&object) + "\n"
        })
    } else {
        pull_text(&creds, kind, path, args.insecure, args.timeout)
            .map(|text| {
                if args.show_secrets {
                    text
                } else {
                    hide_secrets(&text).0
                }
            })
            .map(|text| render_config(&text, args.format, "create", args.transaction, ""))
    };
    match output {
        Ok(output) => {
            print!("{output}");
            0
        }
        Err(error) => {
            eprintln!("error: pull failed: {error}");
            2
        }
    }
}
