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

//! A library implementation of [WireGuard](https://www.wireguard.com/).

// Warn on missing docs when running `cargo doc`
#![cfg_attr(doc, warn(missing_docs))]
// Enables this nightly only feature for the documentation build on docs.rs.
// To test this locally, build the docs with:
// `RUSTDOCFLAGS="--cfg docsrs" cargo +nightly doc --all-features`
#![cfg_attr(docsrs, feature(doc_cfg))]

/// The receive-side queue bound (CoDel with ECN, D397); see the module docs.
#[cfg_attr(not(feature = "device"), allow(dead_code))]
pub(crate) mod aqm;
#[cfg(feature = "device")]
pub mod device;
#[cfg(feature = "device")]
mod diag;
#[cfg_attr(not(feature = "device"), allow(dead_code))]
pub(crate) mod packet_hash;
/// Idle-gated spin before a runtime worker parks, for lower idle-tunnel latency (#260); see
/// the module docs.
#[cfg(target_os = "linux")]
pub mod park_spin;
#[cfg(feature = "device")]
mod priority;
pub mod tun;
pub mod udp;

mod task;

#[cfg(feature = "device")]
pub(crate) mod serialization;
#[cfg_attr(not(feature = "device"), allow(dead_code))]
pub(crate) mod side_port;

/// Re-export `gotatun-packet` types
pub use gotatun_packet as packet;

/// Re-export of the x25519 types
pub use gotatun_crypto::x25519;

/// Re-export `gotatun-noise` protocol.
pub use gotatun_noise as noise;
