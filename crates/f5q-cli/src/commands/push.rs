// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! `f5 push` — send one object to a live device via iControl REST.
//!
//! The `--dry-run` surface (request summary on stderr + the 2-space-indented
//! JSON body on stdout) is emitted *before* any credential resolution. A live
//! write is refused before it connects.

use serde_json::Value;

use super::remote::auth::{ResolveOptions, resolve_credentials};
use super::remote::json_compat::dumps_indent2;
use super::remote::object_io::{dry_run_plan, parse_payload};
use super::remote::os_error_string;

/// Parameters for [`run_push`].
// Each bool is a distinct user-facing CLI flag, not a state machine.
#[allow(clippy::struct_excessive_bools)]
pub struct PushArgs<'a> {
    pub kind: &'a str,
    pub payload: &'a str,
    pub host: Option<&'a str>,
    pub user: Option<&'a str>,
    pub password: Option<&'a str>,
    pub port: Option<u16>,
    pub no_prompt: bool,
    pub create: bool,
    pub dry_run: bool,
}

/// Run `f5 push`, returning the process exit code (0 success / 2 error). All
/// errors are printed to stderr as `error: …`.
#[must_use]
pub fn run_push(args: &PushArgs) -> u8 {
    let raw = if args.payload == "-" {
        let mut buf = String::new();
        if let Err(e) = std::io::Read::read_to_string(&mut std::io::stdin(), &mut buf) {
            eprintln!("error: {e}");
            return 2;
        }
        buf
    } else {
        match std::fs::read(args.payload) {
            Ok(bytes) => match String::from_utf8(bytes) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("error: {e}");
                    return 2;
                }
            },
            Err(e) => {
                eprintln!("error: {}", os_error_string(&e, args.payload));
                return 2;
            }
        }
    };

    let payload: Value = match parse_payload(&raw) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: {e}");
            return 2;
        }
    };

    if args.dry_run {
        let plan = dry_run_plan(&payload, args.create);
        eprintln!("would {} {} {}", plan.verb_label, args.kind, plan.target);
        println!("{}", dumps_indent2(&payload));
        return 0;
    }

    if let Err(e) = resolve_credentials(&ResolveOptions {
        host: args.host,
        name: None,
        user: args.user,
        password: args.password,
        port: args.port,
        ssh_port: None,
        interactive: !args.no_prompt,
    }) {
        eprintln!("error: {e}");
        return 2;
    }

    // A live write needs a journalled transaction, which a raw payload does not give.
    eprintln!("error: push failed: live iControl REST mutation is disabled");
    2
}
