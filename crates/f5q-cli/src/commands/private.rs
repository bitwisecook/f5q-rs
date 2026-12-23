// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! Files with secrets, which only their owner can read.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

/// Writes a file with mode 0600 from creation. It replaces an old file, because
/// a write into one would keep its mode. A device or a named pipe gets the bytes.
pub(super) fn write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    // `/dev/stdout` can lead to a regular file, which the shell has open.
    let stream = path.starts_with("/dev") || path.starts_with("/proc");
    if stream || fs::metadata(path).is_ok_and(|old| !old.is_file()) {
        return fs::write(path, bytes);
    }
    // A symbolic link stays, and its target is replaced.
    let path = fs::canonicalize(path).unwrap_or_else(|_| path.to_owned());
    let mut staging = path.clone().into_os_string();
    staging.push(format!(".{}.partial", std::process::id()));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(&staging)?;
    let written = file
        .write_all(bytes)
        .and_then(|()| fs::rename(&staging, &path));
    if written.is_err() {
        let _ = fs::remove_file(&staging);
    }
    written
}
