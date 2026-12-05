// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// SPDX-License-Identifier: MPL-2.0

//! AEAD checks that every backend must pass.
//!
//! Run them once per backend:
//! `cargo test -p gotatun-crypto` (aws-lc-rs),
//! `cargo test -p gotatun-crypto --no-default-features --features ring`,
//! `cargo test -p gotatun-crypto --no-default-features --features rustcrypto`.
//! With `rustcrypto` and a C backend enabled together, the pure-Rust
//! backend is also compared with the C one on many random messages.

use crate::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};

/// The RFC 8439 section 2.8.2 key.
const RFC_KEY: [u8; 32] = [
    0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
    0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f,
];
/// The RFC 8439 section 2.8.2 nonce.
const RFC_NONCE: [u8; 12] = [
    0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
];
/// The RFC 8439 section 2.8.2 associated data.
const RFC_AAD: [u8; 12] = [
    0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
];
/// The RFC 8439 section 2.8.2 plaintext.
const RFC_PLAINTEXT: &[u8] = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
/// The RFC 8439 section 2.8.2 ciphertext.
const RFC_CIPHERTEXT: [u8; 114] = [
    0xd3, 0x1a, 0x8d, 0x34, 0x64, 0x8e, 0x60, 0xdb, 0x7b, 0x86, 0xaf, 0xbc, 0x53, 0xef, 0x7e, 0xc2,
    0xa4, 0xad, 0xed, 0x51, 0x29, 0x6e, 0x08, 0xfe, 0xa9, 0xe2, 0xb5, 0xa7, 0x36, 0xee, 0x62, 0xd6,
    0x3d, 0xbe, 0xa4, 0x5e, 0x8c, 0xa9, 0x67, 0x12, 0x82, 0xfa, 0xfb, 0x69, 0xda, 0x92, 0x72, 0x8b,
    0x1a, 0x71, 0xde, 0x0a, 0x9e, 0x06, 0x0b, 0x29, 0x05, 0xd6, 0xa5, 0xb6, 0x7e, 0xcd, 0x3b, 0x36,
    0x92, 0xdd, 0xbd, 0x7f, 0x2d, 0x77, 0x8b, 0x8c, 0x98, 0x03, 0xae, 0xe3, 0x28, 0x09, 0x1b, 0x58,
    0xfa, 0xb3, 0x24, 0xe4, 0xfa, 0xd6, 0x75, 0x94, 0x55, 0x85, 0x80, 0x8b, 0x48, 0x31, 0xd7, 0xbc,
    0x3f, 0xf4, 0xde, 0xf0, 0x8e, 0x4b, 0x7a, 0x9d, 0xe5, 0x76, 0xd2, 0x65, 0x86, 0xce, 0xc6, 0x4b,
    0x61, 0x16,
];
/// The RFC 8439 section 2.8.2 tag.
const RFC_TAG: [u8; 16] = [
    0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a, 0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60, 0x06, 0x91,
];

/// A sealing and opening key for `bytes`.
fn key(bytes: &[u8]) -> LessSafeKey {
    LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, bytes).unwrap())
}

/// The selected backend seals the RFC 8439 message to the published bytes.
#[test]
fn seal_matches_rfc_8439() {
    let mut buffer = RFC_PLAINTEXT.to_vec();
    let tag = key(&RFC_KEY)
        .seal_in_place_separate_tag(
            Nonce::assume_unique_for_key(RFC_NONCE),
            Aad::from(&RFC_AAD),
            &mut buffer,
        )
        .unwrap();
    assert_eq!(buffer, RFC_CIPHERTEXT);
    assert_eq!(tag.as_ref(), RFC_TAG);
}

/// The selected backend opens the RFC 8439 ciphertext to the plaintext.
#[test]
fn open_matches_rfc_8439() {
    let mut buffer = [RFC_CIPHERTEXT.as_slice(), RFC_TAG.as_slice()].concat();
    let plaintext = key(&RFC_KEY)
        .open_in_place(
            Nonce::assume_unique_for_key(RFC_NONCE),
            Aad::from(&RFC_AAD),
            &mut buffer,
        )
        .unwrap();
    assert_eq!(plaintext, RFC_PLAINTEXT);
}

/// A changed ciphertext byte, tag byte, nonce or associated data is
/// refused, as is a buffer shorter than a tag. An empty message with only
/// a tag opens to nothing.
#[test]
fn open_refuses_forgeries() {
    let sealed = [RFC_CIPHERTEXT.as_slice(), RFC_TAG.as_slice()].concat();
    let open = |buffer: &mut [u8], nonce: [u8; 12], aad: &[u8]| {
        key(&RFC_KEY)
            .open_in_place(Nonce::assume_unique_for_key(nonce), Aad::from(aad), buffer)
            .map(|plaintext| plaintext.len())
    };
    for at in [0, 57, 113, 114, 129] {
        let mut forged = sealed.clone();
        forged[at] ^= 0x01;
        assert!(open(&mut forged, RFC_NONCE, &RFC_AAD).is_err(), "byte {at}");
    }
    let mut other_nonce = RFC_NONCE;
    other_nonce[11] ^= 1;
    assert!(open(&mut sealed.clone(), other_nonce, &RFC_AAD).is_err());
    assert!(open(&mut sealed.clone(), RFC_NONCE, &RFC_AAD[..11]).is_err());
    assert!(open(&mut sealed[..15].to_vec(), RFC_NONCE, &RFC_AAD).is_err());

    let mut tag_only = [0u8; 16];
    let tag = key(&RFC_KEY)
        .seal_in_place_separate_tag(
            Nonce::assume_unique_for_key(RFC_NONCE),
            Aad::from(&[]),
            &mut [],
        )
        .unwrap();
    tag_only.copy_from_slice(tag.as_ref());
    assert_eq!(open(&mut tag_only, RFC_NONCE, &[]), Ok(0));
}

/// Keys of any length but 32 bytes are refused.
#[test]
fn keys_must_be_32_bytes() {
    assert!(UnboundKey::new(&CHACHA20_POLY1305, &[0u8; 31]).is_err());
    assert!(UnboundKey::new(&CHACHA20_POLY1305, &[0u8; 33]).is_err());
    assert!(UnboundKey::new(&CHACHA20_POLY1305, &[]).is_err());
}

/// With a C backend selected, the pure-Rust backend seals every message to
/// the same bytes and tag, and each opens what the other sealed. Lengths
/// cover the empty message, block edges and full-size packets.
#[cfg(all(feature = "rustcrypto", any(feature = "ring", feature = "aws-lc-rs")))]
#[test]
fn rustcrypto_agrees_with_the_c_backend() {
    // The crate is `no_std`; this test needs `vec!` from `alloc`.
    extern crate alloc;
    use crate::rustcrypto::aead as rc;
    use alloc::vec;
    use rand10::{TryRng as _, rngs::SysRng};

    let fill = |bytes: &mut [u8]| SysRng.try_fill_bytes(bytes).unwrap();
    for len in [0usize, 1, 15, 16, 17, 63, 64, 65, 255, 1280, 1420, 8192] {
        for _ in 0..8 {
            let mut key_bytes = [0u8; 32];
            let mut nonce = [0u8; 12];
            let mut aad = vec![0u8; len % 40];
            let mut message = vec![0u8; len];
            fill(&mut key_bytes);
            fill(&mut nonce);
            fill(&mut aad);
            fill(&mut message);

            let mut ours = message.clone();
            let our_tag = rc::LessSafeKey::new(
                rc::UnboundKey::new(&rc::CHACHA20_POLY1305, &key_bytes).unwrap(),
            )
            .seal_in_place_separate_tag(
                rc::Nonce::assume_unique_for_key(nonce),
                rc::Aad::from(&aad),
                &mut ours,
            )
            .unwrap();
            let mut theirs = message.clone();
            let their_tag = key(&key_bytes)
                .seal_in_place_separate_tag(
                    Nonce::assume_unique_for_key(nonce),
                    Aad::from(&aad),
                    &mut theirs,
                )
                .unwrap();
            assert_eq!(ours, theirs, "ciphertext, length {len}");
            assert_eq!(our_tag.as_ref(), their_tag.as_ref(), "tag, length {len}");

            let mut sealed = [theirs.as_slice(), their_tag.as_ref()].concat();
            let opened = rc::LessSafeKey::new(
                rc::UnboundKey::new(&rc::CHACHA20_POLY1305, &key_bytes).unwrap(),
            )
            .open_in_place(
                rc::Nonce::assume_unique_for_key(nonce),
                rc::Aad::from(&aad),
                &mut sealed,
            )
            .unwrap();
            assert_eq!(opened, message.as_slice());
            let mut sealed = [ours.as_slice(), our_tag.as_ref()].concat();
            let opened = key(&key_bytes)
                .open_in_place(
                    Nonce::assume_unique_for_key(nonce),
                    Aad::from(&aad),
                    &mut sealed,
                )
                .unwrap();
            assert_eq!(opened, message.as_slice());
        }
    }
}
