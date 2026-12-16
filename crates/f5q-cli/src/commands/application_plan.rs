// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! Offline release and traffic allocation preview.

use std::{
    fs::File,
    io::{self, BufReader, Write},
    path::Path,
};

use anyhow::Context;
use bigip_control::application::Release;
use bigip_control_protocol::application_preview;

pub(crate) fn run(path: &Path) -> anyhow::Result<u8> {
    let file = File::open(path)
        .with_context(|| format!("opening application manifest {}", path.display()))?;
    let release: Release =
        serde_json::from_reader(BufReader::new(file)).context("decoding application manifest")?;
    let mut stdout = io::stdout().lock();
    serde_json::to_writer_pretty(&mut stdout, &application_preview(release)?)?;
    writeln!(stdout)?;
    Ok(0)
}
