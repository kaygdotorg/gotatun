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

//! Noise protocol implementation for WireGuard cryptographic handshakes and sessions.
//!
//! Pick a crypto backend by enabling either the `aws-lc-rs` or `ring` feature. None is enabled by
//! default.

/// Error types for WireGuard protocol operations.
pub mod errors;
/// WireGuard handshake implementation using the Noise protocol.
pub mod handshake;
/// A table of locally unique session IDs.
pub mod index_table;
/// Rate limiting for handshake initiation packets.
pub mod rate_limiter;

/// Preshared key wrapper type.
mod psk;
/// Wrapper-type for keeping secret keys and zeroizing them on drop.
mod secret;
mod session;
/// The side-socket mark on the wire, shared with the device (#260, J1159).
#[doc(hidden)]
pub mod side_port;
#[cfg(not(feature = "mock_instant"))]
pub mod sleepyinstant;
mod timers;

/// Prepared transport work, public so the device's ordered crypto pipeline in `gotatun` can use it.
#[doc(hidden)]
pub use session::{PreparedDecryption, PreparedEncryption, VerifiedDecryption};

use rand10::rand_core::UnwrapErr;
use rand10::rngs::{StdRng, SysRng};
use rand10::{Rng, SeedableRng};
use zerocopy::IntoBytes;

use crate::errors::WireGuardError;
use crate::handshake::Handshake;
use crate::index_table::IndexTable;
use crate::rate_limiter::RateLimiter;
use crate::timers::{TimerName, Timers};

use gotatun_crypto::x25519;
use gotatun_packet::{Packet, WgCookieReply, WgData, WgHandshakeInit, WgHandshakeResp, WgKind};

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

pub use psk::PresharedKey;
pub use timers::TimerParams;
#[doc(hidden)]
pub use timers::{TIMER_TICK, TimerHook};

const MAX_QUEUE_DEPTH: usize = 256;
/// number of sessions in the ring, better keep a PoT.
const N_SESSIONS: usize = 8;

/// Result of processing a WireGuard packet through the [`Tunn`].
#[derive(Debug)]
pub enum TunnResult {
    /// Operation completed successfully with no further action needed.
    Done,
    /// An error occurred during processing.
    Err(WireGuardError),
    /// A packet should be written to the network (UDP).
    WriteToNetwork(WgKind),
    /// A decrypted packet should be written to the tunnel (TUN).
    WriteToTunnel(Packet),
}

/// Packet work split between serial tunnel state and worker AEAD operations.
#[doc(hidden)]
pub enum PreparedOutgoing {
    /// A packet with its sequence counter reserved for worker encryption.
    Encrypt(PreparedEncryption),
    /// A control packet that does not use the transport AEAD.
    Ready(WgKind),
}

impl PreparedOutgoing {
    /// Apply encryption when preserving the synchronous public tunnel API.
    fn encrypt(self) -> WgKind {
        match self {
            Self::Encrypt(packet) => packet.encrypt(),
            Self::Ready(packet) => packet,
        }
    }
}

/// Packet work split between serial tunnel state and worker AEAD operations.
#[doc(hidden)]
pub enum PreparedIncoming {
    /// A non-data packet, or a data packet that could not select a session.
    Immediate(TunnResult),
    /// A data packet with the receiving session and replay counter work retained.
    Decrypt { packet: PreparedDecryption },
}

impl From<WireGuardError> for TunnResult {
    fn from(err: WireGuardError) -> TunnResult {
        TunnResult::Err(err)
    }
}

/// Tunnel represents a point-to-point WireGuard connection.
pub struct Tunn<R: Rng + Send = StdRng> {
    /// The handshake currently in progress.
    handshake: handshake::Handshake,
    /// The [`N_SESSIONS`] most recent sessions, allocated after the first handshake.
    sessions: Option<Box<[Option<Arc<session::Session>>; N_SESSIONS]>>,
    /// Index of the most recently used session.
    current: usize,
    /// Counter for slot selection when inserting new sessions.
    /// Used to find the next index in `sessions` with `session_counter % N_SESSIONS`.
    session_counter: usize,
    /// Queue to store blocked packets.
    packet_queue: VecDeque<Packet>,
    /// Packets dropped because `packet_queue` was full, since this tunnel was created.
    queue_drops: u64,

    /// Keeps tabs on the expiring timers.
    timers: timers::Timers,
    tx_bytes: usize,
    rx_bytes: usize,
    rate_limiter: Arc<RateLimiter>,
    /// RNG used for handshake retry jitter.
    jitter_rng: R,
    /// Whether small data packets get the side mark, so they may leave from the device's side
    /// socket (#260, J1159, [`crate::side_port`]). Off unless the peer opted in.
    side_port: bool,
}

impl Tunn<StdRng> {
    /// Create a new tunnel using own private key and the peer public key.
    pub fn new(
        static_private: x25519::StaticSecret,
        peer_static_public: x25519::PublicKey,
        preshared_key: Option<PresharedKey>,
        persistent_keepalive: Option<u16>,
        index_table: IndexTable,
        rate_limiter: Arc<RateLimiter>,
    ) -> Self {
        Self::new_with_rng(
            static_private,
            peer_static_public,
            preshared_key,
            persistent_keepalive,
            index_table,
            rate_limiter,
            StdRng::from_rng(&mut UnwrapErr(SysRng)),
        )
    }
}

impl<R: Rng + Send> Tunn<R> {
    /// Create a new tunnel using own private key and the peer public key.
    pub fn new_with_rng(
        static_private: x25519::StaticSecret,
        peer_static_public: x25519::PublicKey,
        preshared_key: Option<PresharedKey>,
        persistent_keepalive: Option<u16>,
        index_table: IndexTable,
        rate_limiter: Arc<RateLimiter>,
        jitter_rng: R,
    ) -> Self {
        let static_public = x25519::PublicKey::from(&static_private);

        Tunn {
            handshake: Handshake::new(
                static_private,
                static_public,
                peer_static_public,
                index_table,
                preshared_key,
            ),
            sessions: None,
            current: Default::default(),
            session_counter: Default::default(),
            tx_bytes: Default::default(),
            rx_bytes: Default::default(),

            packet_queue: VecDeque::new(),
            queue_drops: 0,
            timers: Timers::new(persistent_keepalive),

            rate_limiter,
            jitter_rng,
            side_port: false,
        }
    }

    /// Let small data packets to this peer carry the side mark (#260, J1159): they may then
    /// leave from the device's side socket. Only for a peer that understands the mark (see
    /// [`crate::side_port`]); stock WireGuard drops marked packets.
    #[doc(hidden)]
    pub fn set_side_port(&mut self, on: bool) {
        self.side_port = on;
    }

    /// Whether small data datagrams to this peer are marked for the side socket.
    #[doc(hidden)]
    pub fn side_port(&self) -> bool {
        self.side_port
    }

    /// Check if the tunnel handshake has expired.
    pub fn is_expired(&self) -> bool {
        self.handshake.is_expired()
    }

    /// Drop all sessions and reset the handshake and timing state.
    ///
    /// After this, the tunnel behaves as if freshly created: the next outgoing
    /// packet (or persistent keepalive) initiates a new handshake. Used when
    /// resuming a suspended device to avoid reusing a stale session.
    pub fn reset(&mut self) {
        self.clear_all();
        self.handshake.reset();
        // A configured persistent keepalive is owed at once again (#260, J1111).
        self.reschedule_timers(Duration::ZERO);
    }

    /// Update the private key and clear existing sessions.
    pub fn set_static_private(
        &mut self,
        static_private: x25519::StaticSecret,
        static_public: x25519::PublicKey,
        rate_limiter: Arc<RateLimiter>,
    ) {
        self.rate_limiter = rate_limiter;
        self.handshake
            .set_static_private(static_private, static_public);
        self.sessions = None;
    }

    /// Update the preshared key used for future handshakes.
    ///
    /// The new key is only mixed in by subsequent handshakes. The current
    /// session will therefore keep working until it is rekeyed, so changing
    /// the key does not interrupt traffic.
    // Not invalidating current sessions matches the Linux kernel, which updates
    // the key in place and never tears down the session on a configuration change.
    pub fn set_preshared_key(&mut self, preshared_key: Option<PresharedKey>) {
        self.handshake.set_preshared_key(preshared_key);
    }

    /// Get the current preshared key.
    pub fn preshared_key(&self) -> Option<&PresharedKey> {
        self.handshake.preshared_key()
    }

    /// Encapsulate a single packet.
    ///
    /// If there's an active session, return the encapsulated packet. Otherwise, if needed, return
    /// a handshake initiation. `None` is returned if a handshake is already in progress. In that
    /// case, the packet is added to a queue.
    ///
    /// `packet` will be padded with `0`s to a multiple of 16 bytes, clamped to not exceed MTU.
    ///
    /// # Spec compliance
    /// See section 5.4.6 of the [whitepaper](https://www.wireguard.com/papers/wireguard.pdf).
    #[inline(always)]
    pub fn handle_outgoing_packet(
        &mut self,
        packet: Packet,
        tun_mtu: impl FnMut() -> u16,
    ) -> Option<WgKind> {
        self.refresh_timer_clock();
        let packet = pad_to_x16(packet, tun_mtu);
        self.dangerously_handle_outgoing_packet(packet)
    }

    /// Encapsulate a single packet without padding it.
    ///
    /// If there's an active session, return the encapsulated packet. Otherwise, if needed, return
    /// a handshake initiation. `None` is returned if a handshake is already in progress. In that
    /// case, the packet is added to a queue.
    ///
    /// `packet` will not automatically be padded correctly according to section 5.4.6 of the
    /// [whitepaper](https://www.wireguard.com/papers/wireguard.pdf), [`Self::handle_outgoing_packet`] and [`pad_to_x16`].
    fn dangerously_handle_outgoing_packet(&mut self, packet: Packet) -> Option<WgKind> {
        self.prepare_outgoing_packet_inner(packet)
            .map(PreparedOutgoing::encrypt)
    }

    /// Reserve the packet counter and prepare one outgoing packet without running AEAD.
    ///
    /// The caller serializes this method per peer, then gives any `Encrypt` result to the bounded
    /// worker pool. Packets waiting for a handshake remain in the existing bounded queue.
    #[doc(hidden)]
    pub fn prepare_outgoing_packet(
        &mut self,
        packet: Packet,
        tun_mtu: impl FnMut() -> u16,
    ) -> Option<PreparedOutgoing> {
        let packet = pad_to_x16(packet, tun_mtu);

        self.prepare_outgoing_packet_inner(packet)
    }

    /// Prepare a packet removed from the already-padded handshake queue.
    ///
    /// Queued packets passed through `prepare_outgoing_packet` before they were stored, so this
    /// path must not apply MTU padding a second time.
    #[doc(hidden)]
    pub fn prepare_queued_packet(&mut self, packet: Packet) -> Option<PreparedOutgoing> {
        let session = self
            .sessions
            .as_ref()
            .and_then(|sessions| sessions[self.current % N_SESSIONS].as_ref())
            .cloned();
        match session {
            Some(session) => match session.prepare_packet_data(packet) {
                Ok(mut prepared) => {
                    if self.side_port {
                        prepared.mark_side_port();
                    }
                    let packet_len = prepared.packet_len();
                    let keepalive = prepared.is_keepalive();
                    self.record_outgoing_packet(packet_len, keepalive);
                    Some(PreparedOutgoing::Encrypt(prepared))
                }
                Err(packet) => self.queue_packet_front_and_start_handshake(packet),
            },
            None => self.queue_packet_front_and_start_handshake(packet),
        }
    }

    /// Pad and retain a packet while a completed handshake queue is being drained.
    #[doc(hidden)]
    pub fn queue_outgoing_packet(&mut self, packet: Packet, tun_mtu: impl FnMut() -> u16) {
        let packet = pad_to_x16(packet, tun_mtu);
        self.queue_packet(packet);
    }

    /// Reserve the session counter for one prepared packet or queue it until a session is ready.
    fn prepare_outgoing_packet_inner(&mut self, packet: Packet) -> Option<PreparedOutgoing> {
        let session = self
            .sessions
            .as_ref()
            .and_then(|sessions| sessions[self.current % N_SESSIONS].as_ref())
            .cloned();
        match session {
            Some(session) => match session.prepare_packet_data(packet) {
                Ok(mut prepared) => {
                    if self.side_port {
                        prepared.mark_side_port();
                    }
                    let packet_len = prepared.packet_len();
                    let keepalive = prepared.is_keepalive();
                    self.timer_tick(TimerName::TimeLastPacketSent);
                    if !keepalive {
                        self.timer_tick(TimerName::TimeLastDataPacketSent);
                    }
                    self.tx_bytes += packet_len;
                    Some(PreparedOutgoing::Encrypt(prepared))
                }
                Err(packet) => self.queue_packet_and_start_handshake(packet),
            },
            None => self.queue_packet_and_start_handshake(packet),
        }
    }

    /// Queue a packet for the next session and advance an in-flight retry when data first waits.
    fn queue_packet_and_start_handshake(&mut self, packet: Packet) -> Option<PreparedOutgoing> {
        let first_data = self.handshake.is_in_progress()
            && !packet.is_empty()
            && !self.packet_queue.iter().any(|queued| !queued.is_empty());
        self.queue_packet(packet);
        if first_data {
            // The active deadline is earlier. Keep the attempt count so another data packet
            // cannot rearm the first-retry interval for an initiation already retransmitted.
            self.reschedule_timers(Duration::ZERO);
        }
        // Initiate a new handshake if none is in progress.
        self.format_handshake_initiation(false)
            .map(|packet| PreparedOutgoing::Ready(packet.into()))
    }

    /// Return a removed queued packet to the front if its session is no longer usable.
    fn queue_packet_front_and_start_handshake(
        &mut self,
        packet: Packet,
    ) -> Option<PreparedOutgoing> {
        self.packet_queue.push_front(packet);
        self.format_handshake_initiation(false)
            .map(|packet| PreparedOutgoing::Ready(packet.into()))
    }

    fn record_outgoing_packet(&mut self, packet_len: usize, keepalive: bool) {
        self.timer_tick(TimerName::TimeLastPacketSent);
        if !keepalive {
            self.timer_tick(TimerName::TimeLastDataPacketSent);
        }
        self.tx_bytes += packet_len;
    }

    /// Remove the oldest packet waiting for a completed handshake.
    #[doc(hidden)]
    pub fn take_queued_packet(&mut self) -> Option<Packet> {
        self.dequeue_packet()
    }

    /// Whether a current session exists that queued packets could be encrypted with.
    ///
    /// The session may still refuse a packet (for example, past its message limit). In that case
    /// [`Tunn::prepare_queued_packet`] puts the packet back and starts a handshake.
    #[doc(hidden)]
    pub fn has_current_session(&self) -> bool {
        self.sessions
            .as_ref()
            .is_some_and(|sessions| sessions[self.current % N_SESSIONS].is_some())
    }

    /// Whether any session remains after a timer pass. A previous session can still receive
    /// packets while a replacement handshake is in progress.
    #[doc(hidden)]
    pub fn has_session(&self) -> bool {
        self.sessions
            .as_ref()
            .is_some_and(|sessions| sessions.iter().any(Option::is_some))
    }

    /// Whether packets remain queued after the most recent bounded flush chunk.
    #[doc(hidden)]
    pub fn has_queued_packets(&self) -> bool {
        !self.packet_queue.is_empty()
    }

    /// Return the queue length while peer state is locked, before reserving packet sequence slots.
    #[doc(hidden)]
    pub fn queued_packet_count(&self) -> usize {
        self.packet_queue.len()
    }

    /// Select a receive session without running AEAD or mutating replay state.
    ///
    /// The caller sends `Decrypt` work to a worker and commits its replay counter only when its
    /// peer-local ordered completion slot is released.
    #[doc(hidden)]
    pub fn prepare_incoming_packet(&mut self, packet: WgKind) -> PreparedIncoming {
        let WgKind::Data(packet) = packet else {
            return PreparedIncoming::Immediate(self.handle_incoming_packet(packet));
        };

        let receiver_idx = packet.header.receiver_idx.get();
        let Some(sessions) = self.sessions.as_ref() else {
            return PreparedIncoming::Immediate(WireGuardError::NoCurrentSession.into());
        };
        let Some((session_slot, session)) = sessions
            .iter()
            .enumerate()
            .filter_map(|(slot, session)| session.as_ref().map(|session| (slot, session)))
            .find(|(_, session)| session.receiving_index.value() == receiver_idx)
        else {
            return PreparedIncoming::Immediate(WireGuardError::NoCurrentSession.into());
        };

        PreparedIncoming::Decrypt {
            packet: session.prepare_receive_packet(packet, session_slot),
        }
    }

    /// Commit replay state and tunnel receive counters after an ordered worker completion.
    #[doc(hidden)]
    pub fn complete_incoming_packet(
        &mut self,
        result: Result<VerifiedDecryption, WireGuardError>,
    ) -> TunnResult {
        let completed = match result.and_then(VerifiedDecryption::complete) {
            Ok(packet) => packet,
            Err(error) => return TunnResult::Err(error),
        };
        let session_slot = completed.session_slot();
        let session_is_current = self
            .sessions
            .as_ref()
            .and_then(|sessions| sessions[session_slot].as_ref())
            .is_some_and(|session| completed.belongs_to(session));
        if session_is_current {
            self.set_current_session(session_slot);
        }
        let decapsulated_packet = completed.into_packet();

        if !decapsulated_packet.is_empty() {
            self.timer_tick(TimerName::TimeLastDataPacketReceived);
        }
        self.timer_tick(TimerName::TimeLastPacketReceived);
        self.rx_bytes += decapsulated_packet.as_bytes().len();
        TunnResult::WriteToTunnel(decapsulated_packet)
    }

    /// Encapsulate a single packet into a [`WgData`].
    ///
    /// Returns `Err(original_packet)` if there is no active session, or if the active session's
    /// sending counter has reached `REJECT_AFTER_MESSAGES`.
    pub fn encapsulate_with_session(&mut self, packet: Packet) -> Result<Packet<WgData>, Packet> {
        self.refresh_timer_clock();
        let current = self.current;
        if let Some(session) = self
            .sessions
            .as_ref()
            .and_then(|sessions| sessions[current % N_SESSIONS].as_ref())
        {
            // Send the packet using an established session
            let packet = session.format_packet_data(packet)?;
            let packet_len = packet.as_bytes().len();
            let keepalive = packet.is_keepalive();
            self.record_outgoing_packet(packet_len, keepalive);
            Ok(packet)
        } else {
            Err(packet)
        }
    }

    /// Process an incoming WireGuard packet from the network.
    ///
    /// This dispatches to the appropriate handler based on packet type.
    pub fn handle_incoming_packet(&mut self, packet: WgKind) -> TunnResult {
        self.handle_incoming_packet_validated(packet, None)
    }

    /// Process an incoming packet, reusing the validated first half of an initiation.
    ///
    /// `validated` comes from [`handshake::parse_handshake_anon_validated`] on this same packet
    /// (#260, J1851 experiment 3). It is used only for a handshake initiation whose fields and
    /// responder key match it, and ignored otherwise; see [`handshake::ValidatedInit`].
    pub fn handle_incoming_packet_validated(
        &mut self,
        packet: WgKind,
        validated: Option<&handshake::ValidatedInit>,
    ) -> TunnResult {
        self.refresh_timer_clock();
        match packet {
            WgKind::HandshakeInit(p) => self.handle_handshake_init(p, validated),
            WgKind::HandshakeResp(p) => self.handle_handshake_response(p),
            WgKind::CookieReply(p) => self.handle_cookie_reply(&p),
            WgKind::Data(p) => self.handle_data(p),
        }
        .unwrap_or_else(TunnResult::from)
    }

    fn handle_handshake_init(
        &mut self,
        p: Packet<WgHandshakeInit>,
        validated: Option<&handshake::ValidatedInit>,
    ) -> Result<TunnResult, WireGuardError> {
        tracing::debug!("Received handshake_initiation: {}", p.sender_idx);

        let n_bytes = p.as_bytes().len();
        let (packet, session) = self
            .handshake
            .receive_handshake_initialization_validated(p, validated)?;
        self.rx_bytes += n_bytes;

        // Store new session in next slot
        let slot = self.next_session_slot();
        self.put_session(slot, session);

        self.timer_tick(TimerName::TimeLastPacketReceived);
        self.timer_tick(TimerName::TimeLastPacketSent);
        self.timer_tick_session_established(false, slot); // New session established, we are not the initiator

        self.tx_bytes += packet.as_bytes().len();

        Ok(TunnResult::WriteToNetwork(packet.into()))
    }

    fn handle_handshake_response(
        &mut self,
        p: Packet<WgHandshakeResp>,
    ) -> Result<TunnResult, WireGuardError> {
        tracing::debug!(
            "Received handshake_response: {} {}",
            p.receiver_idx,
            p.sender_idx,
        );

        let session = self.handshake.receive_handshake_response(&p)?;
        self.rx_bytes += p.as_bytes().len();

        let mut p = p.into_bytes();
        p.truncate(0);

        let keepalive_packet = session
            .format_packet_data(p)
            .expect("a freshly established session's counter cannot be exhausted");
        // Store new session in next slot
        let slot = self.next_session_slot();
        self.put_session(slot, session);

        self.timer_tick(TimerName::TimeLastPacketReceived);
        self.timer_tick_session_established(true, slot); // New session established, we are the initiator
        self.set_current_session(slot);

        tracing::debug!("Sending keepalive");
        self.tx_bytes += keepalive_packet.as_bytes().len();

        Ok(TunnResult::WriteToNetwork(keepalive_packet.into())) // Send a keepalive as a response
    }

    fn handle_cookie_reply(&mut self, p: &WgCookieReply) -> Result<TunnResult, WireGuardError> {
        tracing::debug!("Received cookie_reply: {}", p.receiver_idx);

        self.handshake.receive_cookie_reply(p)?;
        self.timer_tick(TimerName::TimeCookieReceived);

        Ok(TunnResult::Done)
    }

    /// Update the slot index of the currently used session, if needed.
    fn set_current_session(&mut self, new_slot: usize) {
        let cur_slot = self.current;
        if cur_slot == new_slot {
            // There is nothing to do, already using this session, this is the common case
            return;
        }
        if self
            .sessions
            .as_ref()
            .is_none_or(|sessions| sessions[cur_slot % N_SESSIONS].is_none())
            || self.timers.session_timers[new_slot % N_SESSIONS]
                >= self.timers.session_timers[cur_slot % N_SESSIONS]
        {
            self.current = new_slot;
            tracing::trace!("New session slot: {new_slot}");
        }
    }

    /// Get the next round-robin session slot index.
    fn next_session_slot(&mut self) -> usize {
        let slot = self.session_counter % N_SESSIONS;
        self.session_counter = self.session_counter.wrapping_add(1);
        slot
    }

    /// Place a session into the given slot.
    ///
    /// If the slot was occupied, the old session (and its [`Index`](index_table::Index)) is dropped,
    /// which automatically frees the index from the shared table.
    fn put_session(&mut self, slot: usize, session: session::Session) {
        let sessions = self
            .sessions
            .get_or_insert_with(|| Box::new(std::array::from_fn(|_| None)));
        sessions[slot % N_SESSIONS] = Some(Arc::new(session));
    }

    /// Decrypt a data packet, and return a [`TunnResult::WriteToTunnel`] (`Ipv4` or `Ipv6`) if
    /// successful.
    fn handle_data(&mut self, packet: Packet<WgData>) -> Result<TunnResult, WireGuardError> {
        let decapsulated_packet = self.decapsulate_with_session(packet)?;

        if !decapsulated_packet.is_empty() {
            self.timer_tick(TimerName::TimeLastDataPacketReceived);
        }

        Ok(TunnResult::WriteToTunnel(decapsulated_packet))
    }

    /// Decrypt a WireGuard data packet using the current session.
    ///
    /// # Errors
    ///
    /// Returns an error if decryption fails or no valid session exists.
    pub fn decapsulate_with_session(
        &mut self,
        packet: Packet<WgData>,
    ) -> Result<Packet, WireGuardError> {
        self.refresh_timer_clock();
        let r_idx = packet.header.receiver_idx.get();

        // Search for the matching session. Almost always self.current, but older
        // sessions may still receive packets during a key transition.
        let Some(sessions) = self.sessions.as_ref() else {
            tracing::trace!("No session available: {r_idx}");
            return Err(WireGuardError::NoCurrentSession);
        };
        let (slot, session) = sessions
            .iter()
            .enumerate()
            .filter_map(|(i, s)| s.as_ref().map(|s| (i, s)))
            .find(|(_, s)| s.receiving_index.value() == r_idx)
            .ok_or_else(|| {
                tracing::trace!("No session available: {r_idx}");
                WireGuardError::NoCurrentSession
            })?;

        let decapsulated_packet = session.receive_packet_data(packet)?;

        self.set_current_session(slot);

        self.timer_tick(TimerName::TimeLastPacketReceived);
        self.rx_bytes += decapsulated_packet.as_bytes().len();

        Ok(decapsulated_packet)
    }

    /// Return a new handshake if appropriate, or `None` otherwise.
    ///
    /// If `force_resend` is true will send a new handshake, even if a handshake
    /// is already in progress (for example when a handshake times out).
    pub fn format_handshake_initiation(
        &mut self,
        force_resend: bool,
    ) -> Option<Packet<WgHandshakeInit>> {
        self.refresh_timer_clock();
        if self.handshake.is_in_progress() && !force_resend {
            return None;
        }

        if self.handshake.is_expired() {
            self.timers.clear();
        }

        let starting_new_handshake = !self.handshake.is_in_progress();

        let packet = self.handshake.format_handshake_initiation();
        tracing::debug!("Sending handshake_initiation");

        if starting_new_handshake {
            self.timer_tick(TimerName::TimeLastHandshakeStarted);
        }
        self.timer_tick(TimerName::TimeLastPacketSent);
        self.update_rekey_timeout();
        self.timers.unanswered_retries = 0;
        // The retry and give-up deadlines start now (#260, J1111).
        self.reschedule_timers(Duration::ZERO);

        self.tx_bytes += packet.as_bytes().len();

        Some(packet)
    }

    /// Sample a new deadline for the handshake initiation retry timer.
    fn update_rekey_timeout(&mut self) {
        self.timers.rekey_timeout = self.sample_timer(|p| &p.rekey_timeout);
    }

    /// Encapsulate and return all queued packets.
    pub fn get_queued_packets(
        &mut self,
        mut tun_mtu: impl FnMut() -> u16,
    ) -> impl Iterator<Item = WgKind> {
        std::iter::from_fn(move || {
            self.dequeue_packet()
                .and_then(|packet| self.handle_outgoing_packet(packet, &mut tun_mtu))
        })
    }

    /// Push packet to the back of the queue.
    /// Push a packet to the back of the bounded queue, dropping it if the queue is full.
    fn queue_packet(&mut self, packet: Packet) {
        if self.packet_queue.len() < MAX_QUEUE_DEPTH {
            self.packet_queue.push_back(packet);
        } else {
            // Drop when the queue is full, and say so: a full queue during a handshake means the
            // sender outran the handshake, which used to happen silently (#260 round 2).
            self.queue_drops += 1;
            if self.queue_drops.is_power_of_two() {
                tracing::warn!(
                    "handshake queue full: dropped {} packets so far",
                    self.queue_drops
                );
            }
        }
    }

    /// Packets dropped because the handshake queue was full, since this tunnel was created.
    ///
    /// Read only by the device's rekey-under-flood test. That test lives in the `gotatun` crate,
    /// where this crate's `cfg(test)` is not set, so the method is always compiled.
    #[doc(hidden)]
    pub fn queue_drops(&self) -> u64 {
        self.queue_drops
    }

    fn dequeue_packet(&mut self) -> Option<Packet> {
        self.packet_queue.pop_front()
    }

    fn estimate_loss(&self) -> f32 {
        let session_idx = self.current;

        let mut weight = 9.0;
        let mut cur_avg = 0.0;
        let mut total_weight = 0.0;

        let Some(sessions) = self.sessions.as_ref() else {
            return 0.0;
        };

        for i in 0..N_SESSIONS {
            if let Some(ref session) = sessions[session_idx.wrapping_sub(i) % N_SESSIONS] {
                let (expected, received) = session.current_packet_cnt();

                let loss = if expected == 0 {
                    0.0
                } else {
                    1.0 - received as f32 / expected as f32
                };

                cur_avg += loss * weight;
                total_weight += weight;
                weight /= 3.0;
            }
        }

        if total_weight == 0.0 {
            0.0
        } else {
            cur_avg / total_weight
        }
    }

    /// Return stats from the tunnel:
    /// * Time since last handshake in seconds
    /// * Data bytes sent
    /// * Data bytes received
    pub fn stats(&self) -> (Option<Duration>, usize, usize, f32, Option<u32>) {
        let time = self.time_since_last_handshake();
        let tx_bytes = self.tx_bytes;
        let rx_bytes = self.rx_bytes;
        let loss = self.estimate_loss();
        let rtt = self.handshake.last_rtt;

        (time, tx_bytes, rx_bytes, loss, rtt)
    }
}

/// Try to pad `packet` with `0`s such that `packet.len().is_multiple_of(16)`.
///
/// The padding is clamped to not exceed `tun_mtu`.
///
/// # Spec compliance
/// The WireGuard whitepaper says that the "UDP packet" size must not exceed MTU after padding.
/// A literal interpretation would imply keeping track of the route MTU for each peer.
/// Using the MTU from the TUN device instead is a simpler, more reasonable, approach.
/// `wireguard-go` uses this same method.
fn pad_to_x16(mut packet: Packet, tun_mtu: impl FnOnce() -> u16) -> Packet {
    if packet.len().is_multiple_of(16) {
        return packet;
    }

    let padded_packet_len = {
        let mtu = usize::from(tun_mtu());

        if cfg!(debug_assertions) && packet.len() > mtu {
            tracing::debug!("Packet length exceeded MTU: {} > {mtu}", packet.len());
        }

        // Checking the mtu is inherently racey, so we need to be tolerant if packet.len() > mtu.
        packet.len().next_multiple_of(16).min(mtu).max(packet.len())
    };

    debug_assert!(padded_packet_len >= packet.len());
    packet.resize(padded_packet_len, 0);

    packet
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "mock_instant")]
    use std::convert::Infallible;
    use std::net::{Ipv4Addr, SocketAddr};

    #[test]
    fn tunnel_does_not_embed_the_session_ring() {
        let tunnel_size = std::mem::size_of::<Tunn>();
        let session_ring_size = std::mem::size_of::<[Option<session::Session>; N_SESSIONS]>();
        assert!(
            tunnel_size < session_ring_size,
            "empty tunnels should not embed {session_ring_size} bytes of session state (tunnel is {tunnel_size} bytes)"
        );
    }

    #[cfg(feature = "mock_instant")]
    use crate::timers::{MAX_JITTER, REKEY_AFTER_TIME, REKEY_TIMEOUT, TimerName};
    use gotatun_packet::Ipv4;

    /// The test limiters' backlog limit: waiting handshakes at which they are under load.
    const HANDSHAKE_RATE_LIMIT: u64 = 100;

    use super::*;
    use bytes::BytesMut;
    use gotatun_crypto::x25519::{PublicKey, StaticSecret};
    #[cfg(feature = "mock_instant")]
    use mock_instant::thread_local::MockClock;
    use rand10::rand_core::UnwrapErr;
    use rand10::rngs::SysRng;

    fn create_two_tuns() -> (Tunn, Tunn) {
        create_two_tuns_with_keepalive(None)
    }

    fn create_two_tuns_with_keepalive(persistent_keepalive: Option<u16>) -> (Tunn, Tunn) {
        let my_secret_key = StaticSecret::random_from_rng(&mut UnwrapErr(SysRng));
        let my_public_key = PublicKey::from(&my_secret_key);

        let their_secret_key = StaticSecret::random_from_rng(&mut UnwrapErr(SysRng));
        let their_public_key = PublicKey::from(&their_secret_key);

        let rate_limiter = Arc::new(RateLimiter::new(&my_public_key, HANDSHAKE_RATE_LIMIT));
        let my_tun = Tunn::new(
            my_secret_key,
            their_public_key,
            None,
            persistent_keepalive,
            IndexTable::from_os_rng(),
            rate_limiter,
        );

        let rate_limiter = Arc::new(RateLimiter::new(&their_public_key, HANDSHAKE_RATE_LIMIT));
        let their_tun = Tunn::new(
            their_secret_key,
            my_public_key,
            None,
            None,
            IndexTable::from_os_rng(),
            rate_limiter,
        );

        (my_tun, their_tun)
    }

    /// An initiator and a responder, plus the responder's key pair for the anonymous parse.
    fn initiator_responder_with_key() -> (Tunn, Tunn, StaticSecret, PublicKey) {
        let initiator_secret = StaticSecret::random_from_rng(&mut UnwrapErr(SysRng));
        let initiator_public = PublicKey::from(&initiator_secret);
        let responder_secret = StaticSecret::random_from_rng(&mut UnwrapErr(SysRng));
        let responder_public = PublicKey::from(&responder_secret);
        let initiator = Tunn::new(
            initiator_secret,
            responder_public,
            None,
            None,
            IndexTable::from_os_rng(),
            Arc::new(RateLimiter::new(&initiator_public, HANDSHAKE_RATE_LIMIT)),
        );
        let responder = Tunn::new(
            responder_secret.clone(),
            initiator_public,
            None,
            None,
            IndexTable::from_os_rng(),
            Arc::new(RateLimiter::new(&responder_public, HANDSHAKE_RATE_LIMIT)),
        );
        (initiator, responder, responder_secret, responder_public)
    }

    /// The validated first half of an initiation lets the responder answer it, and the
    /// initiator accepts that answer (J1851 experiment 3).
    #[test]
    fn validated_initiation_completes_the_handshake() {
        let (mut initiator, mut responder, secret, public) = initiator_responder_with_key();
        let init = create_handshake_init(&mut initiator);
        let validated = handshake::parse_handshake_anon_validated(&secret, &public, &init).unwrap();
        let response = responder
            .handle_incoming_packet_validated(WgKind::HandshakeInit(init), Some(&*validated));
        let TunnResult::WriteToNetwork(response) = response else {
            panic!("expected a handshake response, got {response:?}");
        };
        assert!(matches!(
            initiator.handle_incoming_packet(response),
            TunnResult::WriteToNetwork(_)
        ));
    }

    /// State validated for one initiation is not used for another: the responder recomputes,
    /// and the answer is still the right one for the packet it got.
    #[test]
    fn validated_state_of_another_initiation_is_not_used() {
        let (mut initiator, mut responder, secret, public) = initiator_responder_with_key();
        let first = create_handshake_init(&mut initiator);
        let stale = handshake::parse_handshake_anon_validated(&secret, &public, &first).unwrap();
        // A forced resend: a new initiation with a new ephemeral key.
        let second = initiator
            .format_handshake_initiation(true)
            .expect("a forced resend is always formatted");
        let response = responder
            .handle_incoming_packet_validated(WgKind::HandshakeInit(second), Some(&*stale));
        let TunnResult::WriteToNetwork(response) = response else {
            panic!("expected a handshake response, got {response:?}");
        };
        assert!(matches!(
            initiator.handle_incoming_packet(response),
            TunnResult::WriteToNetwork(_)
        ));
    }

    /// A replayed initiation is refused even when its validated first half is handed along:
    /// the timestamp check still runs.
    #[test]
    fn replayed_initiation_is_refused_with_validated_state() {
        let (mut initiator, mut responder, secret, public) = initiator_responder_with_key();
        let init = create_handshake_init(&mut initiator);
        let replay = init.clone();
        let validated = handshake::parse_handshake_anon_validated(&secret, &public, &init).unwrap();
        assert!(matches!(
            responder
                .handle_incoming_packet_validated(WgKind::HandshakeInit(init), Some(&*validated)),
            TunnResult::WriteToNetwork(_)
        ));
        let validated =
            handshake::parse_handshake_anon_validated(&secret, &public, &replay).unwrap();
        assert!(matches!(
            responder
                .handle_incoming_packet_validated(WgKind::HandshakeInit(replay), Some(&*validated)),
            TunnResult::Err(WireGuardError::WrongTai64nTimestamp)
        ));
    }

    /// State made under another responder key, or for other packet fields, does not match,
    /// so the consume step recomputes (as after a key change between parse and consume).
    #[test]
    fn validated_state_matches_only_its_packet_and_responder_key() {
        let (mut initiator, _, secret, public) = initiator_responder_with_key();
        let init = create_handshake_init(&mut initiator);
        let other = initiator
            .format_handshake_initiation(true)
            .expect("a forced resend is always formatted");
        let validated = handshake::parse_handshake_anon_validated(&secret, &public, &init).unwrap();
        let other_key = PublicKey::from(&StaticSecret::random_from_rng(&mut UnwrapErr(SysRng)));
        assert!(validated.matches(&public, &init));
        assert!(!validated.matches(&other_key, &init));
        assert!(!validated.matches(&public, &other));
    }

    /// State validated under the responder's old key is not used after the responder changes
    /// its key between the parse and the consume step (J1880 review of J1851 experiment 3).
    ///
    /// The receive task reads the device key once, so a key change can land between the two
    /// steps. The initiation was made for the old key, so the responder must refuse it.
    ///
    /// Two independent checks refuse it: `ValidatedInit::matches` sees the new responder key
    /// and recomputes (the static key no longer opens), and even reused state would fail at the
    /// timestamp, whose key comes from `static_shared`, which `set_static_private` recomputes
    /// with the new key. So this test guards the outcome, not the binding alone: with the
    /// responder-key half of `matches` removed it still passes (J1880 mutation M2).
    /// `validated_state_matches_only_its_packet_and_responder_key` guards the binding itself.
    #[test]
    fn validated_state_from_before_a_key_change_is_not_used() {
        let (mut initiator, mut responder, secret, public) = initiator_responder_with_key();
        let init = create_handshake_init(&mut initiator);
        let validated = handshake::parse_handshake_anon_validated(&secret, &public, &init).unwrap();
        let new_secret = StaticSecret::random_from_rng(&mut UnwrapErr(SysRng));
        let new_public = PublicKey::from(&new_secret);
        responder.set_static_private(
            new_secret,
            new_public,
            Arc::new(RateLimiter::new(&new_public, HANDSHAKE_RATE_LIMIT)),
        );
        let result = responder
            .handle_incoming_packet_validated(WgKind::HandshakeInit(init), Some(&*validated));
        assert!(
            matches!(result, TunnResult::Err(_)),
            "an initiation for the old key must be refused, got {result:?}"
        );
    }

    /// The first half runs once to make a validated state and not again when the consume step
    /// is handed that state; a state that does not match is recomputed (J1880c, invariant I8 at
    /// the noise level). The counters are per responder key, so parallel tests do not mix.
    #[test]
    fn handed_state_saves_exactly_one_first_half() {
        let (mut initiator, mut responder, secret, public) = initiator_responder_with_key();
        let key = *public.as_bytes();
        let init = create_handshake_init(&mut initiator);
        let validated = handshake::parse_handshake_anon_validated(&secret, &public, &init).unwrap();
        assert_eq!(handshake::test_counters::first_halves(&key), 1);
        let result = responder
            .handle_incoming_packet_validated(WgKind::HandshakeInit(init), Some(&*validated));
        assert!(matches!(result, TunnResult::WriteToNetwork(_)));
        assert_eq!(
            handshake::test_counters::first_halves(&key),
            1,
            "the matching handed state must replace the consume step's first half"
        );
        // A stale state (another initiation) is not used: one more first half.
        let other = initiator
            .format_handshake_initiation(true)
            .expect("a forced resend is always formatted");
        let result = responder
            .handle_incoming_packet_validated(WgKind::HandshakeInit(other), Some(&*validated));
        assert!(matches!(result, TunnResult::WriteToNetwork(_)));
        assert_eq!(handshake::test_counters::first_halves(&key), 2);
        assert_eq!(handshake::test_counters::live_validated(&key), 1);
        drop(validated);
        assert_eq!(handshake::test_counters::live_validated(&key), 0);
    }

    /// A pair whose public half is not the private half's is a caller bug; debug builds stop
    /// on it instead of binding the state to a key that did not decrypt it (J1880c, review
    /// finding 4).
    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "the responder's static key pair does not match")]
    fn a_mismatched_static_pair_is_refused_in_debug_builds() {
        let (mut initiator, _, secret, _) = initiator_responder_with_key();
        let init = create_handshake_init(&mut initiator);
        let wrong = PublicKey::from(&StaticSecret::random_from_rng(&mut UnwrapErr(SysRng)));
        let _ = handshake::parse_handshake_anon_validated(&secret, &wrong, &init);
    }

    fn create_handshake_init(tun: &mut Tunn) -> Packet<WgHandshakeInit> {
        tun.format_handshake_initiation(false)
            .expect("expected handshake init")
    }

    fn create_handshake_response(
        tun: &mut Tunn,
        handshake_init: Packet<WgHandshakeInit>,
    ) -> Packet<WgHandshakeResp> {
        let handshake_resp = tun.handle_incoming_packet(WgKind::HandshakeInit(handshake_init));
        assert!(
            matches!(handshake_resp, TunnResult::WriteToNetwork(_)),
            "expected WriteToNetwork, {handshake_resp:?}"
        );

        let TunnResult::WriteToNetwork(handshake_resp) = handshake_resp else {
            unreachable!("expected WriteToNetwork");
        };

        let WgKind::HandshakeResp(handshake_resp) = handshake_resp else {
            unreachable!("expected WgHandshakeResp, got {handshake_resp:?}");
        };

        handshake_resp
    }

    fn parse_keepalive(tun: &mut Tunn, keepalive: Packet<WgData>) {
        let result = tun.handle_incoming_packet(WgKind::Data(keepalive));
        assert!(matches!(result, TunnResult::WriteToTunnel(p) if p.is_empty()));
    }

    fn create_two_tuns_and_handshake() -> (Tunn, Tunn) {
        let (mut my_tun, mut their_tun) = create_two_tuns();
        complete_handshake(&mut my_tun, &mut their_tun);
        (my_tun, their_tun)
    }

    fn complete_handshake(my_tun: &mut Tunn, their_tun: &mut Tunn) {
        let result = try_handshake(my_tun, their_tun);
        let TunnResult::WriteToNetwork(WgKind::Data(keepalive)) = result else {
            panic!("expected a keepalive packet after the handshake, got {result:?}");
        };
        parse_keepalive(their_tun, keepalive);
    }

    /// Drive a handshake up to the point where the initiator processes the
    /// response, returning that result so callers can assert success or failure.
    fn try_handshake(my_tun: &mut Tunn, their_tun: &mut Tunn) -> TunnResult {
        let init = create_handshake_init(my_tun);
        let resp = create_handshake_response(their_tun, init);
        my_tun.handle_incoming_packet(WgKind::HandshakeResp(resp))
    }

    fn create_ipv4_udp_packet() -> Packet<Ipv4> {
        let header =
            etherparse::PacketBuilder::ipv4([192, 168, 1, 2], [192, 168, 1, 3], 5).udp(5678, 23);
        let payload = [0, 1, 2, 3];
        let mut packet = Vec::<u8>::with_capacity(header.size(payload.len()));
        header.write(&mut packet, &payload).unwrap();
        let packet = Packet::from_bytes(BytesMut::from(&packet[..]));

        packet.try_into_ipvx().unwrap().unwrap_left()
    }

    fn update_timer_results_in_handshake(tun: &mut Tunn) {
        let packet = tun
            .update_timers()
            .expect("update_timers should succeed")
            .unwrap();
        assert!(matches!(packet, WgKind::HandshakeInit(..)));
    }

    #[test]
    fn create_two_tunnels_linked_to_eachother() {
        let (_my_tun, _their_tun) = create_two_tuns();
    }

    #[test]
    fn handshake_init() {
        let (mut my_tun, _their_tun) = create_two_tuns();
        let _init = create_handshake_init(&mut my_tun);
    }

    #[test]
    fn configured_persistent_keepalive_remains_immediate_after_reset_and_update() {
        let (mut my_tun, _their_tun) = create_two_tuns_with_keepalive(Some(25));

        update_timer_results_in_handshake(&mut my_tun);
        assert!(matches!(my_tun.update_timers(), Ok(None)));
        my_tun.reset();
        my_tun.set_persistent_keepalive(Some(30));
        update_timer_results_in_handshake(&mut my_tun);
    }

    #[test]
    #[cfg(feature = "mock_instant")]
    fn persistent_keepalive_uses_configured_interval_after_initial_send() {
        const INTERVAL: Duration = Duration::from_secs(25);

        MockClock::set_time(Duration::ZERO);
        let (mut my_tun, _their_tun) = create_two_tuns_and_handshake();
        my_tun.set_persistent_keepalive(Some(25));
        assert!(matches!(
            my_tun.update_timers(),
            Ok(Some(WgKind::Data(packet))) if packet.is_keepalive()
        ));

        MockClock::advance(INTERVAL - Duration::from_millis(1));
        assert!(matches!(my_tun.update_timers(), Ok(None)));
        MockClock::advance(Duration::from_millis(1));
        assert!(matches!(
            my_tun.update_timers(),
            Ok(Some(WgKind::Data(packet))) if packet.is_keepalive()
        ));
    }

    /// A requested keepalive needs a current session; without one it sends nothing at all
    /// (infraternal #483, J633 P1). A handshake per idle peer per local address change would
    /// flood a 1,000-peer mesh.
    #[test]
    fn requested_keepalive_without_a_session_sends_nothing() {
        let (mut my_tun, _their_tun) = create_two_tuns();
        assert!(!my_tun.request_keepalive());
        assert!(matches!(my_tun.update_timers(), Ok(None)));
    }

    /// An initiation already sent by a rekey might have left from the old underlay address.
    /// Announce the new address on the live session before any rekey response or retry.
    #[test]
    fn requested_keepalive_uses_live_session_during_rekey() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        let _unanswered = create_handshake_init(&mut my_tun);
        assert!(my_tun.request_keepalive());
        let packet = my_tun.update_timers().expect("timers run");
        let Some(WgKind::Data(keepalive)) = packet else {
            panic!("expected an immediate keepalive on the live session, got {packet:?}");
        };
        parse_keepalive(&mut their_tun, keepalive);
        assert!(matches!(my_tun.update_timers(), Ok(None)));
    }

    /// An exhausted key cannot announce. The request must neither queue a packet nor start a
    /// handshake on its own, even if the expired counter still has a slot in the session ring.
    #[test]
    fn requested_keepalive_does_not_rekey_an_exhausted_session() {
        let (mut my_tun, _their_tun) = create_two_tuns_and_handshake();
        let slot = my_tun.current % N_SESSIONS;
        my_tun.sessions.as_ref().unwrap()[slot]
            .as_ref()
            .unwrap()
            .set_sending_key_counter(session::REJECT_AFTER_MESSAGES);
        let _ = my_tun.request_keepalive();
        let packet = my_tun.update_timers().expect("timers run");
        assert!(packet.is_none(), "the request started a rekey: {packet:?}");
        assert!(my_tun.packet_queue.is_empty());
    }

    /// An outstanding request dies with an expired handshake. Otherwise it fires on whichever
    /// session comes next, long after the address change it was meant to announce.
    #[test]
    #[cfg(feature = "mock_instant")]
    fn requested_keepalive_does_not_outlive_an_expired_handshake() {
        MockClock::set_time(Duration::ZERO);
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        let _rekey = create_handshake_init(&mut my_tun);
        assert!(my_tun.request_keepalive());
        // The next timer pass sees an already-expired rekey before servicing the request.
        MockClock::advance(Duration::from_secs(100));
        assert!(matches!(
            my_tun.update_timers(),
            Err(WireGuardError::ConnectionExpired)
        ));
        complete_handshake(&mut my_tun, &mut their_tun);
        assert!(
            matches!(my_tun.update_timers(), Ok(None)),
            "a keepalive requested before the expiry fired on the next session"
        );
    }

    #[test]
    // Verify that a valid handshake is accepted by two linked peers when rate limiting is not
    // applied.
    fn verify_handshake() {
        let (mut my_tun, mut their_tun) = create_two_tuns();
        let init = create_handshake_init(&mut my_tun);
        let resp = create_handshake_response(&mut their_tun, init.clone());

        their_tun
            .rate_limiter
            .verify_handshake(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 12345), init)
            .expect("Handshake init to be valid");

        my_tun
            .rate_limiter
            .verify_handshake(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 12345), resp)
            .expect("Handshake response to be valid");
    }

    #[test]
    #[cfg(feature = "mock_instant")]
    /// Verify that cookie reply is sent when the device is under load.
    /// And that handshakes are accepted under load with a valid mac2.
    fn verify_cookie_reply() {
        let forced_handshake_init = |tun: &mut Tunn| {
            tun.format_handshake_initiation(true)
                .expect("expected handshake init")
        };

        let (mut my_tun, their_tun) = create_two_tuns();

        // Many handshakes from one address are no load by themselves (#260, J1112).
        for _ in 0..10 * HANDSHAKE_RATE_LIMIT {
            let init = forced_handshake_init(&mut my_tun);
            their_tun
                .rate_limiter
                .verify_handshake(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 12345), init)
                .expect("Handshake init to be valid");

            MockClock::advance(Duration::from_micros(1));
        }

        // A backlog at the limit is.
        their_tun
            .rate_limiter
            .note_handshake_backlog(HANDSHAKE_RATE_LIMIT as usize);

        // Next handshake should trigger rate limiting
        let init = forced_handshake_init(&mut my_tun);
        let Err(TunnResult::WriteToNetwork(WgKind::CookieReply(cookie_resp))) = their_tun
            .rate_limiter
            .verify_handshake(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 12345), init)
        else {
            panic!("expected cookie reply due to rate limiting");
        };

        // Verify that cookie reply can be processed
        // And that the peer accepts our handshake after that
        my_tun
            .handle_cookie_reply(&cookie_resp)
            .expect("expected cookie reply to be valid");

        let init = forced_handshake_init(&mut my_tun);
        their_tun
            .rate_limiter
            .verify_handshake(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 12345), init)
            .expect("should accept handshake with cookie");
    }

    #[test]
    // Verify that an invalid handshake is rejected by both linked peers.
    fn reject_handshake() {
        let (mut my_tun, mut their_tun) = create_two_tuns();
        let mut init = create_handshake_init(&mut my_tun);
        let mut resp = create_handshake_response(&mut their_tun, init.clone());

        // Mess with the mac of both the handshake init & handshake response packets.
        std::mem::swap(&mut init.mac1, &mut resp.mac1);

        their_tun
            .rate_limiter
            .verify_handshake(
                SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 12345),
                init.clone(),
            )
            .map(|packet| packet.mac1)
            .expect_err("Handshake init to be invalid");

        my_tun
            .rate_limiter
            .verify_handshake(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 12345), resp)
            .map(|packet| packet.mac1)
            .expect_err("Handshake response to be invalid");
    }

    #[test]
    fn handshake_init_and_response() {
        let (mut my_tun, mut their_tun) = create_two_tuns();
        let init = create_handshake_init(&mut my_tun);
        let _resp = create_handshake_response(&mut their_tun, init);
    }

    #[test]
    fn full_handshake() {
        let (mut my_tun, mut their_tun) = create_two_tuns();
        let result = try_handshake(&mut my_tun, &mut their_tun);
        assert!(
            matches!(result, TunnResult::WriteToNetwork(WgKind::Data(_))),
            "expected a keepalive after the handshake, got {result:?}"
        );
    }

    #[test]
    fn full_handshake_plus_timers() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        // Time has not yet advanced so their is nothing to do
        assert!(matches!(my_tun.update_timers(), Ok(None)));
        assert!(matches!(their_tun.update_timers(), Ok(None)));
    }

    #[test]
    #[cfg(feature = "mock_instant")]
    fn new_handshake_after_two_mins() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();

        // Advance time 1 second and "send" 1 packet so that we send a handshake
        // after the timeout
        MockClock::advance(Duration::from_secs(1));
        assert!(matches!(their_tun.update_timers(), Ok(None)));
        assert!(matches!(my_tun.update_timers(), Ok(None)));
        let sent_packet_buf = create_ipv4_udp_packet();
        let _data = my_tun
            .dangerously_handle_outgoing_packet(sent_packet_buf.into_bytes())
            .expect("expected encapsulated packet");

        //Advance to timeout
        MockClock::advance(REKEY_AFTER_TIME);
        assert!(matches!(their_tun.update_timers(), Ok(None)));
        update_timer_results_in_handshake(&mut my_tun);
    }

    #[test]
    #[cfg(feature = "mock_instant")]
    fn handshake_no_resp_rekey_timeout() {
        let (mut my_tun, _their_tun) = create_two_tuns();

        let _init = create_handshake_init(&mut my_tun);

        // Jitter is now set inside format_handshake_initiation (0-333 ms).
        // Advance past REKEY_TIMEOUT + max possible jitter to guarantee the retry fires.
        MockClock::advance(REKEY_TIMEOUT + MAX_JITTER + Duration::from_millis(1));
        update_timer_results_in_handshake(&mut my_tun)
    }

    /// The send path must use the last in-limit counter (REJECT_AFTER_MESSAGES - 1) but then
    /// refuse to encapsulate any more data (which would reuse an AEAD nonce), beginning a fresh
    /// handshake instead.
    #[test]
    fn outgoing_packet_refused_after_message_limit() {
        let (mut my_tun, _their_tun) = create_two_tuns_and_handshake();

        // Fast-forward the established session to its last usable counter value.
        let slot = my_tun.current % N_SESSIONS;
        my_tun
            .sessions
            .as_ref()
            .expect("session ring allocated after handshake")[slot]
            .as_ref()
            .expect("session established after handshake")
            .set_sending_key_counter(session::REJECT_AFTER_MESSAGES - 1);

        // The last in-limit packet is still encapsulated and sent.
        let last = my_tun.dangerously_handle_outgoing_packet(create_ipv4_udp_packet().into_bytes());
        assert!(
            matches!(last, Some(WgKind::Data(_))),
            "expected the last in-limit packet to be sent, got {last:?}"
        );

        // The next packet hits the limit: no data is sent, a new handshake begins instead.
        let over = my_tun.dangerously_handle_outgoing_packet(create_ipv4_udp_packet().into_bytes());
        assert!(
            matches!(over, Some(WgKind::HandshakeInit(_))),
            "expected a new handshake instead of an encapsulated data packet, got {over:?}"
        );
    }

    #[test]
    fn one_ip_packet() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        assert_packet_roundtrip(&mut my_tun, &mut their_tun);
    }

    /// Changing the preshared key only affects the next session, never the
    /// current one. The PSK is not part of the established session's transport
    /// keys, so traffic keeps flowing even though `their_tun` never learned the
    /// new key. The next handshake does mix it in, so a one-sided change makes
    /// the rekey fail to authenticate.
    #[test]
    fn set_preshared_key_only_affects_next_session() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();

        // Only one side adopts a new key.
        my_tun.set_preshared_key(Some([7; 32].into()));

        // The established session is unaffected and keeps working.
        assert_packet_roundtrip(&mut my_tun, &mut their_tun);

        // A second handshake needs a strictly newer timestamp than the first.
        #[cfg(feature = "mock_instant")]
        MockClock::advance(Duration::from_micros(1));

        // The next handshake mixes in the new key, so the diverged PSK breaks it.
        let result = try_handshake(&mut my_tun, &mut their_tun);
        assert!(
            matches!(result, TunnResult::Err(WireGuardError::InvalidAeadTag)),
            "expected the rekey to fail on the diverged PSK, got {result:?}"
        );

        // A failed rekey does not discard the established transport session.
        assert_packet_roundtrip(&mut my_tun, &mut their_tun);
    }

    /// Send one IP packet over the established session and assert it round-trips.
    fn assert_packet_roundtrip(from: &mut Tunn, to: &mut Tunn) {
        let sent = create_ipv4_udp_packet();
        let data = from
            .dangerously_handle_outgoing_packet(sent.clone().into_bytes())
            .expect("session should encrypt the packet");
        let TunnResult::WriteToTunnel(received) = to.handle_incoming_packet(data) else {
            panic!("session should decrypt the packet");
        };
        assert_eq!(sent.as_bytes(), received.as_bytes());
    }

    /// A handshake completes when both sides set the same preshared key.
    #[test]
    fn handshake_completes_with_matching_preshared_key() {
        let (mut my_tun, mut their_tun) = create_two_tuns();
        my_tun.set_preshared_key(Some([7; 32].into()));
        their_tun.set_preshared_key(Some([7; 32].into()));
        complete_handshake(&mut my_tun, &mut their_tun);
    }

    /// A handshake fails to authenticate when only one side set a preshared key.
    #[test]
    fn handshake_fails_with_one_sided_preshared_key() {
        let (mut my_tun, mut their_tun) = create_two_tuns();
        my_tun.set_preshared_key(Some([7; 32].into()));
        let result = try_handshake(&mut my_tun, &mut their_tun);
        assert!(
            matches!(result, TunnResult::Err(WireGuardError::InvalidAeadTag)),
            "expected the handshake to fail on the one-sided PSK, got {result:?}"
        );
    }

    /// A handshake fails to authenticate when each side set a different preshared key.
    #[test]
    fn handshake_fails_with_different_preshared_key() {
        let (mut my_tun, mut their_tun) = create_two_tuns();
        my_tun.set_preshared_key(Some([7; 32].into()));
        their_tun.set_preshared_key(Some([4; 32].into()));
        let result = try_handshake(&mut my_tun, &mut their_tun);
        assert!(
            matches!(result, TunnResult::Err(WireGuardError::InvalidAeadTag)),
            "expected the handshake to fail on the one-sided PSK, got {result:?}"
        );
    }

    /// Test that [`Tunn::update_timers`] does not panic if clock jumps back.
    #[test]
    #[cfg(feature = "mock_instant")]
    fn update_timers_handles_backward_time_jump() {
        const PRESENT: Duration = Duration::from_secs(10);
        const PAST: Duration = Duration::from_secs(5);

        MockClock::set_time(Duration::ZERO);

        let (mut my_tun, mut _their_tun) = create_two_tuns_and_handshake();

        // Advance time and update timers
        MockClock::advance(PRESENT);
        my_tun.update_timers().unwrap();

        let time_current_before = my_tun.timers[TimerName::TimeCurrent];
        assert_eq!(time_current_before, PRESENT);
        // Jump back in time
        MockClock::set_time(PAST);

        my_tun.update_timers().unwrap();

        // TimeCurrent timer should never decrease
        let time_current_after = my_tun.timers[TimerName::TimeCurrent];
        assert_eq!(
            time_current_after, PRESENT,
            "TimeCurrent should never decrease"
        );
    }

    /// Test that [`Tunn::time_since_last_handshake`] never decreases if clock jumps back.
    #[test]
    #[cfg(feature = "mock_instant")]
    fn time_since_last_handshake_doesnt_decrease_on_backward_jump() {
        const PRESENT: Duration = Duration::from_secs(60);

        MockClock::set_time(Duration::ZERO);

        let (mut my_tun, mut _their_tun) = create_two_tuns_and_handshake();

        MockClock::advance(PRESENT);
        my_tun.update_timers().unwrap();

        // Verify we have a valid time_since_last_handshake
        let time_since = my_tun.time_since_last_handshake().expect("have handshake");
        assert!(time_since >= PRESENT);
        assert!(time_since > Duration::ZERO);

        // Verify that `time_since_last_handshake` doesn't decrease
        MockClock::set_time(Duration::ZERO);
        my_tun.update_timers().unwrap();

        let time_since_after_jump = my_tun.time_since_last_handshake();
        assert_eq!(
            time_since_after_jump,
            Some(PRESENT),
            "time_since_last_handshake should never decrease"
        );
    }

    /// Verify that jitter is applied to the handshake retry timeout.
    ///
    /// The retry must not fire before `REKEY_TIMEOUT + jitter` but must fire after.
    #[test]
    #[cfg(feature = "mock_instant")]
    fn handshake_jitter_applied() {
        // A deterministic RNG that always returns the same value.
        struct FixedRng(u32);

        impl rand10::TryRng for FixedRng {
            // TODO: swap for `!` once msrv is set to 1.100
            type Error = Infallible;

            fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
                Ok(self.0)
            }

            fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
                Ok(u64::from(self.0))
            }

            fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
                dest.fill(0);
                Ok(())
            }
        }

        MockClock::set_time(Duration::ZERO);

        let my_secret_key = StaticSecret::random_from_rng(&mut UnwrapErr(SysRng));
        let my_public_key = PublicKey::from(&my_secret_key);
        let their_secret_key = StaticSecret::random_from_rng(&mut UnwrapErr(SysRng));
        let their_public_key = PublicKey::from(&their_secret_key);

        let rate_limiter = Arc::new(RateLimiter::new(&my_public_key, HANDSHAKE_RATE_LIMIT));
        let mut my_tun = Tunn::new_with_rng(
            my_secret_key,
            their_public_key,
            None,
            None,
            IndexTable::from_os_rng(),
            rate_limiter,
            // Use a predictable RNG for the jitter
            FixedRng(200),
        );

        // The FixedRng makes this draw identical to the one made when the handshake is sent.
        let expected_deadline = my_tun.sample_timer(|p| &p.rekey_timeout);
        assert!(expected_deadline >= REKEY_TIMEOUT);
        assert!(expected_deadline <= REKEY_TIMEOUT + MAX_JITTER);

        // Trigger the initial handshake via handle_outgoing_packet, which samples the deadline.
        let packet = create_ipv4_udp_packet();
        let _ = my_tun.dangerously_handle_outgoing_packet(packet.into_bytes());

        // Just before REKEY_TIMEOUT + jitter: no retry yet.
        MockClock::advance(expected_deadline - Duration::from_millis(1));
        assert!(
            matches!(my_tun.update_timers(), Ok(None)),
            "retry should not fire before REKEY_TIMEOUT + jitter"
        );

        // At REKEY_TIMEOUT + jitter: retry fires.
        MockClock::advance(Duration::from_millis(1));
        assert!(
            matches!(my_tun.update_timers(), Ok(Some(WgKind::HandshakeInit(..)))),
            "retry should fire at REKEY_TIMEOUT + jitter"
        );
    }

    /// Verify that custom [`TimerParams`] move the rekey-after-time and passive keepalive
    /// deadlines.
    #[test]
    #[cfg(feature = "mock_instant")]
    fn custom_timer_params_applied() {
        const REKEY_AFTER: Duration = Duration::from_secs(100);
        const KEEPALIVE: Duration = Duration::from_secs(8);
        // Far enough away to never interfere with the deadlines under test.
        const NEW_HANDSHAKE: Duration = Duration::from_secs(1000);
        const MS: Duration = Duration::from_millis(1);

        MockClock::set_time(Duration::ZERO);

        let (mut my_tun, mut their_tun) = create_two_tuns();
        my_tun.dangerously_set_timer_params(TimerParams {
            keepalive_timeout: KEEPALIVE..=KEEPALIVE,
            new_handshake_timeout: NEW_HANDSHAKE..=NEW_HANDSHAKE,
            rekey_after_time: REKEY_AFTER..=REKEY_AFTER,
            ..TimerParams::default()
        });

        complete_handshake(&mut my_tun, &mut their_tun);

        // Receive a data packet at t = 1 s without answering. The passive keepalive
        // should fire KEEPALIVE (rather than the default 10 s) after the data arrived.
        MockClock::advance(Duration::from_secs(1));
        assert!(matches!(my_tun.update_timers(), Ok(None)));

        let sent_packet_buf = create_ipv4_udp_packet();
        let data = their_tun
            .dangerously_handle_outgoing_packet(sent_packet_buf.into_bytes())
            .expect("expected encapsulated packet");
        let _ = my_tun.handle_incoming_packet(data);

        MockClock::advance(KEEPALIVE - MS);
        assert!(
            matches!(my_tun.update_timers(), Ok(None)),
            "keepalive should not fire before the custom timeout"
        );
        MockClock::advance(MS);
        assert!(
            matches!(my_tun.update_timers(), Ok(Some(WgKind::Data(p))) if p.is_keepalive()),
            "keepalive should fire at the custom timeout"
        );

        // Send a data packet on the aging session (t = 1 s + KEEPALIVE). As the initiator,
        // we should start a new handshake REKEY_AFTER (rather than the default 120 s) after
        // session establishment (t = 0).
        let sent_packet_buf = create_ipv4_udp_packet();
        let _ = my_tun
            .dangerously_handle_outgoing_packet(sent_packet_buf.into_bytes())
            .expect("expected encapsulated packet");

        MockClock::advance(REKEY_AFTER - KEEPALIVE - Duration::from_secs(1) - MS);
        assert!(
            matches!(my_tun.update_timers(), Ok(None)),
            "rekey should not fire before the custom rekey-after-time"
        );
        MockClock::advance(MS);
        update_timer_results_in_handshake(&mut my_tun);
    }

    /// Verify that a received keepalive is not answered with a passive keepalive.
    ///
    /// Only *data* packets must arm the passive keepalive timer. If keepalives counted as
    /// received data, two idle peers would exchange keepalives indefinitely.
    #[test]
    #[cfg(feature = "mock_instant")]
    fn keepalive_is_not_answered_with_keepalive() {
        const KEEPALIVE: Duration = Duration::from_secs(10); // KEEPALIVE_TIMEOUT

        MockClock::set_time(Duration::ZERO);
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();

        MockClock::advance(Duration::from_secs(1));
        assert!(matches!(my_tun.update_timers(), Ok(None)));
        assert!(matches!(their_tun.update_timers(), Ok(None)));

        // Send a data packet at t = 1 s, leaving it unanswered.
        let data = my_tun
            .dangerously_handle_outgoing_packet(create_ipv4_udp_packet().into_bytes())
            .expect("expected encapsulated packet");
        let result = their_tun.handle_incoming_packet(data);
        assert!(matches!(result, TunnResult::WriteToTunnel(..)));

        MockClock::advance(KEEPALIVE - Duration::from_millis(1));
        let nothing = their_tun
            .update_timers()
            .expect("update_timers should succeed");
        assert!(nothing.is_none(), "expect no packet or keepalive yet");

        // The peer answers with a passive keepalive KEEPALIVE after the data arrived.
        MockClock::advance(Duration::from_millis(1));
        let packet = their_tun
            .update_timers()
            .expect("update_timers should succeed")
            .expect("expected some timer packet");
        assert!(
            matches!(&packet, WgKind::Data(p) if p.is_keepalive()),
            "expected keepalive packet, got {packet:?}"
        );

        assert!(matches!(my_tun.update_timers(), Ok(None)));
        let result = my_tun.handle_incoming_packet(packet);
        assert!(matches!(result, TunnResult::WriteToTunnel(p) if p.is_empty()));

        // The received keepalive must not be answered with another keepalive, no matter
        // how long we wait.
        for _ in 0..30 {
            MockClock::advance(Duration::from_secs(1));
            assert!(
                matches!(my_tun.update_timers(), Ok(None)),
                "keepalive must not be answered with a keepalive"
            );
        }
    }

    /// "Under load" is the device's state, decided by its handshake backlog (#260, J1112): a
    /// backlog one below the limit is no load, at the limit every source needs a cookie, and the
    /// load ends one second after the backlog last reached the limit.
    #[test]
    #[cfg(feature = "mock_instant")]
    fn under_load_follows_the_backlog_for_every_source() {
        let (mut my_tun, their_tun) = create_two_tuns();
        const PORT: u16 = 51820;
        let first = SocketAddr::new(Ipv4Addr::new(10, 0, 0, 1).into(), PORT);
        let second = SocketAddr::new(Ipv4Addr::new(10, 0, 0, 2).into(), PORT);
        let mut verdict = |source| {
            let init = my_tun
                .format_handshake_initiation(true)
                .expect("expected handshake init");
            their_tun.rate_limiter.verify_handshake(source, init)
        };
        let is_cookie = |result: &Result<_, TunnResult>| {
            matches!(
                result,
                Err(TunnResult::WriteToNetwork(WgKind::CookieReply(_)))
            )
        };

        their_tun
            .rate_limiter
            .note_handshake_backlog(HANDSHAKE_RATE_LIMIT as usize - 1);
        assert!(verdict(first).is_ok(), "below the limit is no load");

        their_tun
            .rate_limiter
            .note_handshake_backlog(HANDSHAKE_RATE_LIMIT as usize);
        assert!(is_cookie(&verdict(first)));
        assert!(is_cookie(&verdict(second)), "load is not per source");

        MockClock::advance(Duration::from_millis(999));
        assert!(is_cookie(&verdict(second)), "the load holds for a second");
        MockClock::advance(Duration::from_millis(2));
        assert!(verdict(second).is_ok(), "and then ends");
    }

    /// Test that timers "freeze" if clock jumps back.
    #[test]
    #[cfg(feature = "mock_instant")]
    fn timers_freeze_during_backward_jump() {
        const INITIAL_TIME: Duration = Duration::from_secs(100);
        const JUMPED_BACK_TIME: Duration = Duration::from_secs(95);
        const RESUMED_TIME: Duration = Duration::from_secs(105);

        MockClock::set_time(Duration::ZERO);

        let (mut my_tun, mut _their_tun) = create_two_tuns_and_handshake();

        MockClock::set_time(INITIAL_TIME);
        my_tun.update_timers().unwrap();
        assert_eq!(my_tun.timers[TimerName::TimeCurrent], INITIAL_TIME);

        // Jump backward
        MockClock::set_time(JUMPED_BACK_TIME);
        my_tun.update_timers().unwrap();
        // Time should be frozen at `INITIAL_TIME`
        assert_eq!(my_tun.timers[TimerName::TimeCurrent], INITIAL_TIME);

        // Time should resume after `INITIAL_TIME`
        MockClock::set_time(RESUMED_TIME);
        my_tun.update_timers().unwrap();
        assert_eq!(my_tun.timers[TimerName::TimeCurrent], RESUMED_TIME);
    }
}
