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

//! Decode the text formats accepted by the control API.

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
};

use zeroize::Zeroizing;

/// The bytes of a public or private key used by the control API.
pub struct KeyBytes(pub [u8; 32]);

impl std::str::FromStr for KeyBytes {
    type Err = &'static str;

    /// Can parse a secret key from a hex or base64 encoded string.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut internal = [0u8; 32];

        decode_key(s, &mut internal)?;
        Ok(KeyBytes(internal))
    }
}

/// Decode a hex or base64 key into the caller's buffer. Errors can leave partial
/// bytes in the buffer, so callers decoding secrets must use zeroizing storage.
pub(crate) fn decode_key(s: &str, output: &mut [u8; 32]) -> Result<(), &'static str> {
    match s.len() {
        64 => {
            for (i, byte) in output.iter_mut().enumerate() {
                let pair = s.get(i * 2..i * 2 + 2).ok_or("Illegal character in key")?;
                *byte = u8::from_str_radix(pair, 16).map_err(|_| "Illegal character in key")?;
            }
        }
        43 | 44 => {
            // Use space for a complete 44-character input even when its size
            // is wrong. The scratch bytes are wiped on both success and error.
            let mut decoded = Zeroizing::new([0u8; 33]);
            let engine = if s.len() == 43 {
                STANDARD_NO_PAD
            } else {
                STANDARD
            };
            let len = engine
                .decode_slice(s, &mut decoded[..])
                .map_err(|_| "Illegal character in key")?;
            if len != output.len() {
                return Err("Illegal character in key");
            }
            output.copy_from_slice(&decoded[..len]);
        }
        _ => return Err("Illegal key size"),
    }
    Ok(())
}

impl std::fmt::Debug for KeyBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("KeyBytes").field(&..).finish()
    }
}

impl From<[u8; 32]> for KeyBytes {
    fn from(bytes: [u8; 32]) -> Self {
        KeyBytes(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::KeyBytes;

    const KEY: [u8; 32] = [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
        25, 26, 27, 28, 29, 30, 31,
    ];

    #[test]
    fn parse_padded_and_unpadded_base64_keys() {
        for encoded in [
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
        ] {
            assert_eq!(encoded.parse::<KeyBytes>().unwrap().0, KEY);
        }
    }

    #[test]
    fn reject_invalid_base64_keys() {
        for invalid in ["!".repeat(43), "!".repeat(44), "A".repeat(44)] {
            assert!(invalid.parse::<KeyBytes>().is_err());
        }
    }
}
