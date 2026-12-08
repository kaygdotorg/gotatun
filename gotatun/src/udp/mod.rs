// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// This file incorporates work covered by the following copyright and
// permission notice:
//
//   Copyright (c) Mullvad VPN AB. All rights reserved.
//
// SPDX-License-Identifier: MPL-2.0

//! Trait abstractions for UDP sockets.
//!
//! - [`socket`] contains implementation for actual UDP sockets.
//! - [`channel`] contains implementation for tokio-based channels.
#![cfg_attr(not(feature = "socket"), expect(rustdoc::broken_intra_doc_links))]

use std::{
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
};

use crate::packet::{Packet, PacketBufPool};

#[cfg(feature = "device")]
pub(crate) mod buffer;
pub mod channel;
#[cfg(feature = "device")]
pub(crate) mod side_recv;
#[cfg(feature = "socket")]
pub mod socket;

/// An abstraction of `UdpSocket::bind`.
///
/// See [`UdpSend`] and [`UdpRecv`].
pub trait UdpTransportFactory: Send + Sync + 'static {
    /// The [`UdpSend`] returned by [`UdpTransportFactory::bind`].
    type Send: UdpSend + 'static;

    /// The [`UdpRecv`] returned by [`UdpTransportFactory::bind`].
    type Recv: UdpRecv + 'static;

    /// Bind a socket for sending and receiving UDP.
    fn bind(
        &mut self,
        params: &UdpTransportFactoryParams,
    ) -> impl Future<Output = io::Result<(Self::Send, Self::Recv)>> + Send;

    /// Bind the device's second ("side") socket pair (#260, J1211), or return `None` where the
    /// transport has none (the default).
    ///
    /// `main` is the send half [`bind`](Self::bind) returned and `params` the arguments it got.
    /// The side socket has its own ephemeral port on the same address family set-up (and
    /// fwmark), so the sending host's flow-fair qdisc gives the small datagrams that leave from
    /// it their own flow (see `side_port` in the crate source). The receive half is polled by
    /// the same receive task as the main one: a peer that reaches the side port anyway (a
    /// roaming mistake, a NAT rebinding) is still heard. Implementations that filter received
    /// datagrams (an admission guard, say) must give the side receiver the same filter.
    fn bind_side(
        &mut self,
        main: &Self::Send,
        params: &UdpTransportFactoryParams,
    ) -> impl Future<Output = io::Result<Option<(Self::Send, Self::Recv)>>> + Send {
        let _ = (main, params);
        std::future::ready(Ok(None))
    }
}

/// Arguments to [`UdpTransportFactory::bind`].
#[derive(Clone, Debug)]
pub struct UdpTransportFactoryParams {
    /// The [`IpAddr`] to bind the UDP socket to.
    /// If `None`, attempt to bind a dual-stack IPv4/IPv6 socket to `::`.
    pub addr: Option<IpAddr>,

    /// The port to bind the UDP socket to.
    pub port: u16,

    /// If `Some`, set `fwmark` on the socket.
    #[cfg(target_os = "linux")]
    pub fwmark: Option<u32>,
}

/// Whether a UDP receive error means the socket is gone, so receiving must stop.
///
/// Everything else is one bad datagram or a passing condition (a truncated or malformed GRO
/// batch, an ICMP error surfaced on the socket, ...): the receiver drops it and keeps going.
/// Treating those as fatal let a single bad datagram stop a whole direction of traffic (#260).
#[cfg_attr(not(feature = "device"), allow(dead_code))]
pub(crate) fn is_fatal_udp_error(err: &io::Error) -> bool {
    // ENODEV means the interface the socket is bound to is gone, so every later call fails too.
    // A send to a scoped IPv6 peer whose interface vanished can also return it (J466 P3-B); that
    // stays fatal because a remote peer cannot choose our scope ids.
    #[cfg(unix)]
    if matches!(
        err.raw_os_error(),
        Some(libc::EBADF) | Some(libc::ENOTSOCK) | Some(libc::ENODEV)
    ) {
        return true;
    }
    matches!(
        err.kind(),
        io::ErrorKind::UnexpectedEof | io::ErrorKind::BrokenPipe | io::ErrorKind::NotConnected
    )
}

/// An abstraction of `recv_from` for a UDP socket.
///
/// This allows us to, for example, swap out UDP sockets with a channel.
pub trait UdpRecv: Send + Sync {
    /// Receive a single UDP packet.
    fn recv_from(
        &mut self,
        pool: &mut PacketBufPool,
    ) -> impl Future<Output = io::Result<(Packet, SocketAddr)>> + Send;

    /// The buffer type that is passed to [`UdpRecv::recv_many_from`].
    type RecvManyBuf: Default + Send;

    /// Receive up to multiple packets at once.
    ///
    /// # Arguments
    /// - `recv_buf` - Internal buffer. Should be reused between calls. Create with [`Default`].
    /// - `pool` - A pool that allocates packet buffers.
    /// - `packets` - Output. UDP datagrams and source addresses will be appended to this vector.
    ///
    /// The default implementation always reads 1 packet.
    fn recv_many_from(
        &mut self,
        recv_buf: &mut Self::RecvManyBuf,
        pool: &mut PacketBufPool,
        packets: &mut Vec<(Packet, SocketAddr)>,
    ) -> impl Future<Output = io::Result<()>> + Send {
        let _ = recv_buf;
        async move {
            let (packet, source_addr) = self.recv_from(pool).await?;
            packets.push((packet, source_addr));
            Ok(())
        }
    }

    /// The kernel receive time, in `CLOCK_REALTIME` nanoseconds, of the datagram that became
    /// `packets[index]` in the last [`UdpRecv::recv_many_from`] call, or 0 if unknown.
    ///
    /// Only the Linux socket records it, and only while the receive-side queue bound is on (see
    /// `crate::aqm`); every other receiver keeps this default.
    fn rx_timestamp_ns(recv_buf: &Self::RecvManyBuf, index: usize) -> u64 {
        let _ = (recv_buf, index);
        0
    }

    /// Take the validated first half of the initiation that became `packets[index]` in the last
    /// [`UdpRecv::recv_many_from`] call, if this receiver already computed it (#260, J1880c).
    ///
    /// A receiver that decrypts initiations before the device sees them (an admission check,
    /// say) can hand its work over here, so the device does not run the same X25519 exchange
    /// and static-key decryption again. The device trusts nothing it is handed: it uses the
    /// state only if [`ValidatedInit::matches`] its own static key and this exact packet, and
    /// recomputes otherwise; every later check runs as without it.
    ///
    /// Contract: each state is given out at most once. A second call for the same index, an
    /// index past the batch, or an index that holds no initiation returns `None`. A receiver
    /// that hands states must drop (and so wipe) the ones nobody takes no later than its next
    /// `recv_many_from` call, when that call is cancelled, and in
    /// [`UdpRecv::release_recv_buf`]. The default hands nothing, so the device behaves exactly
    /// as without this method.
    ///
    /// [`ValidatedInit::matches`]: crate::noise::handshake::ValidatedInit::matches
    fn take_validated_init(
        recv_buf: &mut Self::RecvManyBuf,
        index: usize,
    ) -> Option<Box<crate::noise::handshake::ValidatedInit>> {
        let _ = (recv_buf, index);
        None
    }

    /// Give the memory behind an idle `recv_buf` back to the OS while keeping it usable.
    ///
    /// The device calls this after the link has been idle, never while a
    /// [`UdpRecv::recv_many_from`] call is using the buffer. The default does nothing.
    fn release_recv_buf(&self, recv_buf: &mut Self::RecvManyBuf) {
        let _ = recv_buf;
    }

    /// Enable UDP GRO, if available
    fn enable_udp_gro(&self) -> io::Result<()> {
        Ok(())
    }
}

/// An abstraction of `send_to` for a UDP socket.
///
/// This allows us to, for example, swap out UDP sockets with a channel.
pub trait UdpSend: Send + Sync + Clone {
    /// The implementations of [`UdpSend::send_many_to`] typically require a buffer of some kind.
    /// This buffer should be created by the caller (using `::default()`), and reused between calls.
    type SendManyBuf: Default + Send + Sync;

    /// Send a single UDP packet to `destination`.
    fn send_to(
        &self,
        packet: Packet,
        destination: SocketAddr,
    ) -> impl Future<Output = io::Result<()>> + Send;

    // --- Optional Methods ---

    /// The maximum number of packets that can be passed to [`UdpSend::send_many_to`].
    fn max_number_of_packets_to_send(&self) -> usize {
        1
    }

    /// Send up to [`UdpSend::max_number_of_packets_to_send`] UDP packets to the destination.
    ///
    /// # Arguments
    /// - `send_buf` - Internal buffer. Should be reused between calls. Create with [`Default`].
    /// - `packets` - Input. Packets to send. Packets are removed from this vector when sent.
    ///
    /// May error if [`SocketAddr::V4`]s and [`SocketAddr::V6`]s are mixed.
    /// May error if number of `packets.len() > max_number_of_packets_to_send`.
    ///
    /// If successful, `packets` will be empty.
    /// If unsuccessful any number of packets may have been sent, and `packets` may not be empty.
    ///
    /// # Cancel safety
    /// This method is not cancel safe, but cancellations must never result in a panic,
    /// or an error on a subsequent call.
    fn send_many_to(
        &self,
        send_buf: &mut Self::SendManyBuf,
        packets: &mut Vec<(Packet, SocketAddr)>,
    ) -> impl Future<Output = io::Result<()>> + Send {
        let _ = send_buf;
        generic_send_many_to(self, packets)
    }

    /// Get the port in use, if any.
    ///
    /// This is applicable to UDP sockets, i.e. [`tokio::net::UdpSocket`].
    #[cfg_attr(
        not(any(feature = "socket", feature = "tun")),
        expect(rustdoc::broken_intra_doc_links)
    )]
    fn local_addr(&self) -> io::Result<Option<SocketAddr>> {
        Ok(None)
    }

    /// Bind a second socket for small data datagrams (#260, J1159), or `None` where there is
    /// none.
    ///
    /// The side socket has its own ephemeral port on the same address and family set-up (and
    /// fwmark) as this one, so the sending host's flow-fair qdisc gives the datagrams it sends
    /// their own flow. The device also listens on it (see [`UdpTransportFactory::bind_side`]), but
    /// nothing is sent to it in normal operation. See `side_port` in the crate source for
    /// which datagrams use it and why the peer does not roam to it. The default has none, so
    /// channels and other transports keep one path.
    fn bind_side(&self) -> io::Result<Option<Self>> {
        Ok(None)
    }

    /// Set `fwmark`.
    ///
    /// This is applicable to UDP sockets, i.e. [`tokio::net::UdpSocket`].
    #[cfg(target_os = "linux")]
    #[cfg_attr(
        not(any(feature = "socket", feature = "tun")),
        expect(rustdoc::broken_intra_doc_links)
    )]
    fn set_fwmark(&self, _mark: u32) -> io::Result<()> {
        Ok(())
    }
}

async fn generic_send_many_to<U: UdpSend>(
    transport: &U,
    packets: &mut Vec<(Packet, SocketAddr)>,
) -> io::Result<()> {
    for (packet, target) in packets.drain(..) {
        transport.send_to(packet, target).await?;
    }
    Ok(())
}
