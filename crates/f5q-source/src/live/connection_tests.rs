// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! B14-CONN-001: the connection and account contract before a query or report.

use std::path::{Path, PathBuf};
use std::process::Command;

use f5q_fixture::{PASSWORD, USER, checkout_ucs, closed_port, https, ssh};
use serde_json::json;

use super::*;
use crate::Source;

const CHILD_DIR: &str = "B14_CONNECTION_FIXTURE_DIR";

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The SSH connection records host keys. Give the fixture process its own
/// configuration directory so it cannot change the caller's known hosts.
#[test]
fn b14_conn_001() {
    if let Some(directory) = std::env::var_os(CHILD_DIR) {
        cases(Path::new(&directory));
        return;
    }
    let scratch =
        Scratch(std::env::temp_dir().join(format!("f5q-connection-{}", std::process::id())));
    std::fs::create_dir(&scratch.0).unwrap();
    let result = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "live::connection_tests::b14_conn_001",
            "--nocapture",
        ])
        .env(CHILD_DIR, &scratch.0)
        .env("HOME", &scratch.0)
        .env("XDG_CONFIG_HOME", &scratch.0)
        .env("XDG_CACHE_HOME", &scratch.0)
        .env("F5_PASSWORD", PASSWORD)
        .env("NO_PROXY", "127.0.0.1,localhost")
        .env("no_proxy", "127.0.0.1,localhost")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&result.stdout);
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(result.status.success(), "{stdout}\n{stderr}");
    assert!(stdout.contains("1 passed"), "{stdout}");
}

fn credentials(port: u16, ssh_port: u16) -> Credentials {
    Credentials {
        host: "127.0.0.1".to_owned(),
        user: USER.to_owned(),
        password: PASSWORD.to_owned(),
        port,
        ssh_port,
    }
}

fn rest_account(role: &str) -> https::Endpoint {
    let replies = json!({
        "auth/user": [{"name": USER, "fullPath": USER,
            "partitionAccess": [{"name": "all-partitions", "role": role}],
            "shell": "none"}]
    });
    https::Endpoint::start(&replies.to_string())
}

fn access(carriers: &[Carrier], credentials: &Credentials) -> bool {
    let (_device, administrator) =
        prepare_drivers("fixture-member", carriers, credentials, true).unwrap();
    *LazyCell::force(&administrator)
}

fn rest_read(endpoint: &https::Endpoint) {
    // The fixture only accepts authentication for USER. Also check the name
    // in the read, so authenticating as USER and reading another account fails.
    assert_eq!(
        endpoint.requests(),
        [format!("GET /mgmt/tm/auth/user/{USER}")]
    );
}

fn tmsh_read(endpoint: &ssh::Endpoint) {
    // The pinned SSH transport probes the exec channel before issuing tmsh.
    assert_eq!(
        endpoint.commands(),
        [
            "true".to_owned(),
            format!("tmsh -q -c 'cd / ; list auth user {USER} partition-access shell'"),
        ],
    );
    assert!(endpoint.saved().is_empty());
    assert!(endpoint.inputs().is_empty());
}

fn cases(directory: &Path) {
    let both = [Carrier::Rest, Carrier::Tmsh];
    let reversed = [Carrier::Tmsh, Carrier::Rest];

    // An unavailable first carrier does not establish access. F5Q reads the
    // same account through the next carrier. The adaptor's first eligible
    // account reader at the reviewed control revision is a different contract.
    let tmsh = ssh::Endpoint::start();
    assert!(access(&both, &credentials(closed_port(), tmsh.port)));
    tmsh_read(&tmsh);
    let rest = rest_account("admin");
    assert!(access(&reversed, &credentials(rest.port, closed_port())));
    rest_read(&rest);

    // A successful guest read is an answer. Do not retry on another carrier
    // to obtain a more permissive role, even if that carrier gives admin.
    let rest = rest_account("guest");
    let tmsh = ssh::Endpoint::start();
    assert!(!access(&both, &credentials(rest.port, tmsh.port)));
    rest_read(&rest);
    assert!(tmsh.commands().is_empty());
    let rest = rest_account("admin");
    let tmsh = ssh::Endpoint::start_strict();
    assert!(!access(&reversed, &credentials(rest.port, tmsh.port)));
    tmsh_read(&tmsh);
    assert!(rest.requests().is_empty());

    // Each carrier uses the same resolved account, not the estate member name.
    let rest = rest_account("admin");
    let tmsh = ssh::Endpoint::start();
    let given = credentials(rest.port, tmsh.port);
    assert!(access(&[Carrier::Rest], &given));
    assert!(access(&[Carrier::Tmsh], &given));
    rest_read(&rest);
    tmsh_read(&tmsh);

    // If neither carrier answers, F5Q cannot establish administrator access.
    assert!(!access(&both, &credentials(closed_port(), closed_port())));

    // Open the sources only. Keep the definition order, including an archive
    // and a member with an invalid connection, without loading object views.
    let rest = rest_account("admin");
    let tmsh = ssh::Endpoint::start();
    std::fs::write(directory.join("saved.ucs"), checkout_ucs()).unwrap();
    let estate = directory.join("shops.tcl");
    let definition = format!(
        "estate shops\nsite east -labels {{user {USER} connect rest}} {{\n\
         device z-rest -address 127.0.0.1 -labels {{port {}}}\n}}\n\
         device a-archive -labels {{archive saved.ucs}}\n\
         device m-fault -address 127.0.0.1 -labels {{connect invalid}}\n\
         device b-tmsh -address 127.0.0.1 -labels {{user {USER} connect tmsh ssh-port {}}}\n",
        rest.port, tmsh.port,
    );
    std::fs::write(&estate, definition).unwrap();
    let options = Options {
        insecure: true,
        no_prompt: true,
        ..Options::default()
    };
    let input = format!("estate:{}", estate.display());
    let opened = crate::open(&input, false, &options).unwrap();
    let names: Vec<_> = opened
        .iter()
        .map(|one| one.name.as_deref().unwrap())
        .collect();
    assert_eq!(names, ["z-rest", "a-archive", "m-fault", "b-tmsh"]);
    for (one, name) in opened.iter().zip(names) {
        assert_eq!(one.uri, format!("bigip://{name}"));
    }
    assert!(matches!(opened[1].source, Source::File(_)));
    assert!(matches!(opened[2].source, Source::Fault(_)));
    for index in [0, 3] {
        let Source::Device(device) = &opened[index].source else {
            panic!("expected a live source");
        };
        assert!(device.views().is_empty());
    }
    let selected = crate::open(&format!("{input}#b-tmsh"), false, &options).unwrap();
    assert_eq!(selected.len(), 1);
    assert_eq!(selected[0].name.as_deref(), Some("b-tmsh"));
    assert!(matches!(selected[0].source, Source::Device(_)));
    assert!(rest.requests().is_empty());
    assert!(tmsh.commands().is_empty());
}
