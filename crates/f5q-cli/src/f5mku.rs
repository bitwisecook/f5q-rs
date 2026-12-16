// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! F5 master-key (`f5mku`) secret encryption / decryption.
//!
//! The implementation lives in the standalone, wasm-friendly [`bigip_f5mku`]
//! crate (so the in-browser BIG-IP report generator can decrypt secrets too);
//! this module re-exports it to keep the `f5q_cli::f5mku` path stable for the
//! `encrypt-secrets` / `decrypt-secrets` verbs.

pub use bigip_f5mku::{F5MkuError, decrypt, encrypt, extract_salt, is_ciphertext};
