// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// This file incorporates work covered by the following copyright and
// permission notice:
//
//   Copyright (c) Mullvad VPN AB. All rights reserved.
//   Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
//
// SPDX-License-Identifier: MPL-2.0

//! ChaCha20-Poly1305 AEAD backend, selected at compile time by the
//! `aws-lc-rs`, `ring` and `rustcrypto` Cargo features. `aws-lc-rs` is
//! the default and takes precedence, then `ring`, then `rustcrypto`. At
//! least one feature must be enabled.
//!
//! `rustcrypto` is pure Rust. It is meant for targets where neither C
//! backend builds, such as browser WebAssembly (`wasm32-unknown-unknown`).
//!
//! Enabling more than one backend compiles and links the unused ones for
//! nothing. Disable default features if you plan on using `ring` or
//! `rustcrypto`.
#![no_std]
#![forbid(unsafe_code)]
// Warn on missing docs when running `cargo doc`
#![cfg_attr(doc, warn(missing_docs))]
// Enables this nightly only feature for the documentation build on docs.rs.
// To test this locally, build the docs with:
// `RUSTDOCFLAGS="--cfg docsrs" cargo +nightly doc --all-features`
#![cfg_attr(docsrs, feature(doc_cfg))]

#[cfg(not(any(feature = "ring", feature = "aws-lc-rs", feature = "rustcrypto")))]
compile_error!(
    "gotatun requires at least one of the `aws-lc-rs`, `ring` or `rustcrypto` Cargo features to be enabled"
);

#[cfg(feature = "aws-lc-rs")]
pub use aws_lc_rs::{aead, error};

#[cfg(all(feature = "ring", not(feature = "aws-lc-rs")))]
pub use ring::{aead, error};

#[cfg(all(
    feature = "rustcrypto",
    not(any(feature = "ring", feature = "aws-lc-rs"))
))]
pub use rustcrypto::{aead, error};

/// The pure-Rust backend. Public so that tests and benchmarks can compare
/// it with a C backend in the same build.
#[cfg(feature = "rustcrypto")]
pub mod rustcrypto;

pub mod x25519;

#[cfg(test)]
mod tests;
