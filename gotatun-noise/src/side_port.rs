// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// SPDX-License-Identifier: MPL-2.0

//! The side-socket mark on the wire (#260, J1159): which data datagrams may carry it, and how it
//! is set, read and cleared.
//!
//! The policy (when a device uses its side socket, and why) lives in `gotatun`'s `side_port`
//! module. Only the byte-level part is here, because the session code in this crate sets the mark
//! before encryption and reads it before decryption.

/// Index of the reserved header byte that carries the mark (the first byte after the type).
pub const MARK_OFFSET: usize = 1;

/// The mark value. Any non-zero value would do; a stock sender always writes zero.
pub const MARK: u8 = 0x01;

/// WireGuard's data message type, the only one ever marked.
const DATA_TYPE: u8 = 4;

/// Encrypted length of a keepalive (16 B header + 16 B tag, no payload): never marked.
const KEEPALIVE_LEN: usize = 32;

/// Largest encrypted datagram that may leave from the side socket. It equals the device's
/// `priority::REPLY_MAX` (a test in `gotatun` checks), so the side socket carries a subset of what
/// replies-first's `tx` lane carries; it is repeated here because this crate knows nothing of the
/// device.
pub const MAX_LEN: usize = 256;

/// Whether an encrypted datagram may leave from the side socket: a data message with a payload
/// (not a keepalive) of at most [`MAX_LEN`] bytes.
pub fn eligible(datagram: &[u8]) -> bool {
    datagram.first() == Some(&DATA_TYPE)
        && datagram.len() > KEEPALIVE_LEN
        && datagram.len() <= MAX_LEN
}

/// Whether `datagram` carries the side mark.
#[inline]
pub fn is_marked(datagram: &[u8]) -> bool {
    datagram.get(MARK_OFFSET) == Some(&MARK)
}

/// Set the side mark on an eligible datagram (see [`eligible`]); others are left alone.
#[inline]
pub fn mark(datagram: &mut [u8]) {
    if eligible(datagram) {
        datagram[MARK_OFFSET] = MARK;
    }
}

/// Clear the side mark, so a datagram that leaves through the main socket roams as usual.
#[inline]
pub fn clear(datagram: &mut [u8]) {
    if let Some(byte) = datagram.get_mut(MARK_OFFSET) {
        *byte = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn data(len: usize) -> Vec<u8> {
        let mut d = vec![0u8; len];
        d[0] = DATA_TYPE;
        d
    }
    #[test]
    fn only_small_data_with_a_payload_is_eligible() {
        assert!(!eligible(&data(32)), "keepalive stays on the main socket");
        assert!(eligible(&data(48)), "smallest data with a payload");
        assert!(eligible(&data(MAX_LEN)));
        assert!(!eligible(&data(MAX_LEN + 1)), "bulk");
        let mut init = vec![0u8; 148];
        init[0] = 1;
        assert!(!eligible(&init), "handshake initiation");
        let mut cookie = vec![0u8; 64];
        cookie[0] = 3;
        assert!(!eligible(&cookie), "cookie reply");
        assert!(!eligible(&[]));
    }

    #[test]
    fn mark_and_clear_touch_only_the_reserved_byte() {
        let mut d = data(80);
        d[2] = 0xaa;
        mark(&mut d);
        assert!(is_marked(&d));
        assert_eq!((d[0], d[2]), (DATA_TYPE, 0xaa));
        clear(&mut d);
        assert!(!is_marked(&d));
        assert_eq!(d, {
            let mut e = data(80);
            e[2] = 0xaa;
            e
        });

        let mut keepalive = data(32);
        mark(&mut keepalive);
        assert!(
            !is_marked(&keepalive),
            "an ineligible datagram is never marked"
        );
    }
}
