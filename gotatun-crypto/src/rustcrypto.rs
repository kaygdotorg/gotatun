// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// SPDX-License-Identifier: MPL-2.0

//! Pure-Rust ChaCha20-Poly1305 backend, for targets where neither C
//! backend builds, such as browser WebAssembly (`wasm32-unknown-unknown`).
//!
//! It wraps the RustCrypto [`chacha20poly1305`] crate behind the same
//! small API that the `ring` and `aws-lc-rs` backends expose through
//! [`crate::aead`] and [`crate::error`], so callers compile unchanged
//! whichever backend is selected. Only the parts GotaTun uses exist here:
//! one algorithm, a key, a nonce, associated data, sealing with a separate
//! tag, and opening in place.
//!
//! The behaviour matches the C backends byte for byte (RFC 8439):
//! `open_in_place` checks the tag before it returns any plaintext, and a
//! buffer shorter than a tag is refused. Key material is wiped when the
//! key is dropped (the `zeroize` feature of `chacha20poly1305`).

/// The error type of this backend: an operation failed, with no detail,
/// so a caller cannot learn why a forged packet was refused.
pub mod error {
    /// An AEAD operation failed. It carries no detail on purpose.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Unspecified;

    impl core::fmt::Display for Unspecified {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("Unspecified")
        }
    }

    impl core::error::Error for Unspecified {}
}

/// ChaCha20-Poly1305 sealing and opening with the C backends' API shape.
pub mod aead {
    use super::error::Unspecified;
    use chacha20poly1305::aead::{AeadInOut as _, KeyInit as _, inout::InOutBuf};

    /// Length of a ChaCha20-Poly1305 key in bytes.
    const KEY_LEN: usize = 32;

    /// Length of a Poly1305 tag in bytes.
    pub const MAX_TAG_LEN: usize = 16;

    /// Length of a ChaCha20-Poly1305 nonce in bytes.
    pub const NONCE_LEN: usize = 12;

    /// An AEAD algorithm. This backend has exactly one: [`CHACHA20_POLY1305`].
    #[derive(Debug, PartialEq, Eq)]
    pub struct Algorithm(());

    /// ChaCha20-Poly1305 as RFC 8439 defines it: 256-bit key, 96-bit nonce,
    /// 128-bit tag.
    pub static CHACHA20_POLY1305: Algorithm = Algorithm(());

    /// A key not yet bound to its use. Turn it into a [`LessSafeKey`].
    pub struct UnboundKey(chacha20poly1305::ChaCha20Poly1305);

    impl UnboundKey {
        /// Imports `key_bytes` for `algorithm`. Fails unless the key is
        /// exactly 32 bytes long.
        pub fn new(algorithm: &'static Algorithm, key_bytes: &[u8]) -> Result<Self, Unspecified> {
            let _ = algorithm;
            if key_bytes.len() != KEY_LEN {
                return Err(Unspecified);
            }
            chacha20poly1305::ChaCha20Poly1305::new_from_slice(key_bytes)
                .map(Self)
                .map_err(|_| Unspecified)
        }
    }

    impl core::fmt::Debug for UnboundKey {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("UnboundKey { algorithm: CHACHA20_POLY1305 }")
        }
    }

    /// A key that seals and opens with nonces the caller promises are
    /// unique. WireGuard makes each nonce from a per-session counter that
    /// never repeats.
    pub struct LessSafeKey(chacha20poly1305::ChaCha20Poly1305);

    impl LessSafeKey {
        /// Binds `key` for sealing and opening.
        pub fn new(key: UnboundKey) -> Self {
            Self(key.0)
        }

        /// The algorithm of this key.
        pub fn algorithm(&self) -> &'static Algorithm {
            &CHACHA20_POLY1305
        }

        /// Encrypts `in_out` in place and returns the tag separately.
        ///
        /// Fails only when the message is longer than ChaCha20 allows
        /// (256 GiB), which no packet is.
        pub fn seal_in_place_separate_tag<A: AsRef<[u8]>>(
            &self,
            nonce: Nonce,
            aad: Aad<A>,
            in_out: &mut [u8],
        ) -> Result<Tag, Unspecified> {
            let nonce = chacha20poly1305::Nonce::from(nonce.0);
            self.0
                .encrypt_inout_detached(&nonce, aad.0.as_ref(), InOutBuf::from(in_out))
                .map(|tag| {
                    let mut bytes = [0u8; MAX_TAG_LEN];
                    bytes.copy_from_slice(&tag);
                    Tag(bytes)
                })
                .map_err(|_| Unspecified)
        }

        /// Checks and decrypts `in_out` (ciphertext followed by its tag) in
        /// place and returns the plaintext part.
        ///
        /// The tag is checked in constant time before anything is
        /// decrypted. A buffer shorter than a tag, or a wrong tag, fails,
        /// and then the buffer holds no plaintext.
        pub fn open_in_place<'in_out, A: AsRef<[u8]>>(
            &self,
            nonce: Nonce,
            aad: Aad<A>,
            in_out: &'in_out mut [u8],
        ) -> Result<&'in_out mut [u8], Unspecified> {
            let plaintext_len = in_out.len().checked_sub(MAX_TAG_LEN).ok_or(Unspecified)?;
            let (ciphertext, tag) = in_out.split_at_mut(plaintext_len);
            let tag = chacha20poly1305::Tag::try_from(&*tag).map_err(|_| Unspecified)?;
            let nonce = chacha20poly1305::Nonce::from(nonce.0);
            self.0
                .decrypt_inout_detached(
                    &nonce,
                    aad.0.as_ref(),
                    InOutBuf::from(&mut *ciphertext),
                    &tag,
                )
                .map_err(|_| Unspecified)?;
            Ok(ciphertext)
        }
    }

    impl core::fmt::Debug for LessSafeKey {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("LessSafeKey { algorithm: CHACHA20_POLY1305 }")
        }
    }

    /// A 96-bit nonce. The caller guarantees it is never reused with one key.
    #[derive(Clone, Copy, Debug)]
    pub struct Nonce([u8; NONCE_LEN]);

    impl Nonce {
        /// Wraps `nonce`, which the caller promises is unique for its key.
        pub fn assume_unique_for_key(nonce: [u8; NONCE_LEN]) -> Self {
            Self(nonce)
        }
    }

    /// Associated data: authenticated but not encrypted.
    #[derive(Clone, Copy, Debug)]
    pub struct Aad<A>(A);

    impl<A: AsRef<[u8]>> Aad<A> {
        /// Uses `aad` as associated data. An inherent `from`, not the
        /// `From` trait, so call sites read the same for every backend.
        #[allow(clippy::should_implement_trait)]
        pub fn from(aad: A) -> Self {
            Self(aad)
        }
    }

    impl Aad<[u8; 0]> {
        /// No associated data.
        pub fn empty() -> Self {
            Self([])
        }
    }

    /// A Poly1305 authentication tag.
    #[derive(Clone, Copy, Debug)]
    pub struct Tag([u8; MAX_TAG_LEN]);

    impl AsRef<[u8]> for Tag {
        fn as_ref(&self) -> &[u8] {
            &self.0
        }
    }
}
