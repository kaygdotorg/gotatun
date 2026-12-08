// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The device's use of validated initiations handed over by its receiver (#260, J1880c).
//!
//! A receiver that already decrypted an initiation's static key (an admission check) hands the
//! validated first half to the device through `UdpRecv::take_validated_init`. These tests drive a
//! real responder device through a scripted receiver that delivers exact batches, each datagram
//! with the state the test chooses: its own, another packet's, one made under another key, none.
//! The initiators are plain `Tunn`s, so the test sees every byte the device sends back.
//!
//! What they pin (the J1880b design note and its security review):
//! - a matching state replaces the device's own first half: one X25519 + static-key decryption
//!   per initiation in total (I8);
//! - a state that does not match its packet or the device's key is never used; the device
//!   recomputes and answers correctly (I2);
//! - every later check still runs: replay, wrong preshared key, an unconfigured key, cookies
//!   under load, a key change (I3, I7);
//! - every state is dropped, whatever the path: answered, refused, cookie, full queue, peer
//!   removed or preshared key changed while it waited, device stopped (I5, I11, I12).
//!
//! The counters are per responder key (`noise::handshake::test_counters`), so these tests can
//! run next to each other.

use std::{
    io,
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use gotatun_crypto::x25519::{PublicKey, StaticSecret};
use ipnetwork::Ipv4Network;
use tokio::sync::{Mutex, OwnedMutexGuard, mpsc};
use zerocopy::IntoBytes;

use super::mock;
use crate::{
    device::{Device, DeviceBuilder, Peer},
    noise::{
        PresharedKey, Tunn, TunnResult,
        handshake::{ValidatedInit, parse_handshake_anon_validated, test_counters},
        index_table::IndexTable,
        rate_limiter::RateLimiter,
    },
    packet::{Packet, PacketBufPool, WgHandshakeInit},
    udp::{UdpRecv, UdpSend, UdpTransportFactory, UdpTransportFactoryParams},
};

/// One scripted datagram: its bytes, its source and the state handed with it.
type Datagram = (Vec<u8>, SocketAddr, Option<Box<ValidatedInit>>);

/// A UDP transport whose receive half delivers exactly the batches a test sends it, each
/// datagram with the validated state the test chose, and whose send half reports every datagram
/// the device sends.
struct Scripted {
    batches: Arc<Mutex<mpsc::UnboundedReceiver<Vec<Datagram>>>>,
    sent: mpsc::UnboundedSender<(Vec<u8>, SocketAddr)>,
}

/// The receive half of [`Scripted`]. It holds the script for as long as the device keeps it, so
/// a rebind (after a key change) waits for the old one to be dropped.
struct ScriptedRx {
    batches: OwnedMutexGuard<mpsc::UnboundedReceiver<Vec<Datagram>>>,
}

/// The states of the last batch, by index, as a receiver that hands states keeps them.
#[derive(Default)]
struct ScriptedBuf {
    states: Vec<Option<Box<ValidatedInit>>>,
}

/// The send half of [`Scripted`].
#[derive(Clone)]
struct ScriptedTx {
    sent: mpsc::UnboundedSender<(Vec<u8>, SocketAddr)>,
}

impl UdpTransportFactory for Scripted {
    type Send = ScriptedTx;
    type Recv = ScriptedRx;

    async fn bind(
        &mut self,
        _params: &UdpTransportFactoryParams,
    ) -> io::Result<(Self::Send, Self::Recv)> {
        Ok((
            ScriptedTx {
                sent: self.sent.clone(),
            },
            ScriptedRx {
                batches: Arc::clone(&self.batches).lock_owned().await,
            },
        ))
    }
}

impl UdpSend for ScriptedTx {
    type SendManyBuf = ();

    async fn send_to(&self, packet: Packet, destination: SocketAddr) -> io::Result<()> {
        let _ = self.sent.send((packet.to_vec(), destination));
        Ok(())
    }

    fn local_addr(&self) -> io::Result<Option<SocketAddr>> {
        Ok(Some((Ipv4Addr::LOCALHOST, 51820).into()))
    }
}

impl UdpRecv for ScriptedRx {
    type RecvManyBuf = ScriptedBuf;

    async fn recv_from(&mut self, _pool: &mut PacketBufPool) -> io::Result<(Packet, SocketAddr)> {
        // The device uses the batch path only.
        std::future::pending().await
    }

    async fn recv_many_from(
        &mut self,
        recv_buf: &mut ScriptedBuf,
        pool: &mut PacketBufPool,
        packets: &mut Vec<(Packet, SocketAddr)>,
    ) -> io::Result<()> {
        let Some(batch) = self.batches.recv().await else {
            return std::future::pending().await;
        };
        // Untaken states of the last batch are dropped here, as the trait's contract asks.
        recv_buf.states.truncate(packets.len());
        recv_buf.states.resize_with(packets.len(), || None);
        for (bytes, source, state) in batch {
            let mut packet = pool.get();
            packet.buf_mut().clear();
            packet.buf_mut().extend_from_slice(&bytes);
            packets.push((packet, source));
            recv_buf.states.push(state);
        }
        Ok(())
    }

    fn take_validated_init(recv_buf: &mut ScriptedBuf, index: usize) -> Option<Box<ValidatedInit>> {
        recv_buf.states.get_mut(index).and_then(Option::take)
    }

    fn release_recv_buf(&self, recv_buf: &mut ScriptedBuf) {
        recv_buf.states.clear();
    }
}

/// A responder device behind a [`Scripted`] transport, and the ends the test drives.
struct Responder {
    device: Device<(Scripted, mock::MockTun, mock::MockTun)>,
    secret: StaticSecret,
    public: PublicKey,
    batches: mpsc::UnboundedSender<Vec<Datagram>>,
    sent: mpsc::UnboundedReceiver<(Vec<u8>, SocketAddr)>,
    _app: (mock::MockAppTx, mock::MockAppRx),
}

impl Responder {
    /// A responder with key `secret` that knows `peers` (public key and optional preshared
    /// key).
    async fn new(secret: StaticSecret, peers: &[(PublicKey, Option<[u8; 32]>)]) -> Self {
        let (tun, app_tx, app_rx) = mock::mock_tun();
        let (batches, script) = mpsc::unbounded_channel();
        let (sent_tx, sent) = mpsc::unbounded_channel();
        let public = PublicKey::from(&secret);
        let mut builder = DeviceBuilder::new()
            .with_private_key(secret.clone())
            .with_ip(tun)
            .with_udp(Scripted {
                batches: Arc::new(Mutex::new(script)),
                sent: sent_tx,
            });
        for (index, (key, psk)) in peers.iter().enumerate() {
            let allowed =
                Ipv4Network::new(Ipv4Addr::new(10, 9, 0, u8::try_from(index).unwrap()), 32)
                    .unwrap();
            let mut peer = Peer::new(*key).with_allowed_ip(allowed.into());
            if let Some(psk) = psk {
                peer = peer.with_preshared_key(PresharedKey::new(*psk));
            }
            builder = builder.with_peer(peer);
        }
        let device = builder.build().await.unwrap();
        Self {
            device,
            secret,
            public,
            batches,
            sent,
            _app: (app_tx, app_rx),
        }
    }

    /// This responder's key, as the counters know it.
    fn key(&self) -> [u8; 32] {
        *self.public.as_bytes()
    }

    /// The validated first half of `init`, made under this responder's key, as a receiver
    /// would compute it (counted as one first half).
    fn validate(&self, init: &Packet<WgHandshakeInit>) -> Box<ValidatedInit> {
        parse_handshake_anon_validated(&self.secret, &self.public, init).unwrap()
    }

    /// Deliver one batch.
    fn deliver(&self, batch: Vec<Datagram>) {
        self.batches.send(batch).unwrap();
    }

    /// The datagrams the device sends within `wait`, collected until it is quiet that long.
    async fn replies(&mut self, wait: Duration) -> Vec<(Vec<u8>, SocketAddr)> {
        let mut replies = Vec::new();
        while let Ok(Some(reply)) = tokio::time::timeout(wait, self.sent.recv()).await {
            replies.push(reply);
        }
        replies
    }

    /// The datagrams the device sends until one goes to `last`, then until it is quiet for
    /// [`QUIET`]. For batches whose earlier packets keep the device busy but silent.
    async fn replies_through(&mut self, last: SocketAddr) -> Vec<(Vec<u8>, SocketAddr)> {
        let mut replies = Vec::new();
        tokio::time::timeout(Duration::from_secs(30), async {
            while !replies.iter().any(|(_, to)| *to == last) {
                replies.push(self.sent.recv().await.expect("the device is running"));
            }
        })
        .await
        .expect("the last initiation of the batch is answered");
        replies.extend(self.replies(QUIET).await);
        replies
    }

    /// Wait until every state made under this responder's key has been dropped.
    async fn all_states_dropped(&self) {
        let key = self.key();
        tokio::time::timeout(Duration::from_secs(10), async {
            while test_counters::live_validated(&key) != 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "{} validated states were never dropped",
                test_counters::live_validated(&key)
            )
        });
    }
}

/// An initiator: a bare tunnel to the responder, and its address.
struct Initiator {
    tunn: Tunn,
    public: PublicKey,
    addr: SocketAddr,
}

impl Initiator {
    fn new(responder: &PublicKey, psk: Option<[u8; 32]>, port: u16) -> Self {
        let secret = StaticSecret::random();
        let public = PublicKey::from(&secret);
        Self {
            tunn: Tunn::new(
                secret,
                *responder,
                psk.map(PresharedKey::new),
                None,
                IndexTable::from_os_rng(),
                Arc::new(RateLimiter::new(&public, 0)),
            ),
            public,
            addr: (Ipv4Addr::new(192, 0, 2, 1), port).into(),
        }
    }

    /// A fresh initiation (a new ephemeral key and timestamp each time).
    fn initiation(&mut self) -> Packet<WgHandshakeInit> {
        self.tunn
            .format_handshake_initiation(true)
            .expect("a forced initiation")
    }

    /// Whether `reply` completes this initiator's handshake.
    fn accepts(&mut self, reply: &[u8]) -> bool {
        let Ok(message) = Packet::copy_from(reply).try_into_wg() else {
            return false;
        };
        matches!(
            self.tunn.handle_incoming_packet(message),
            TunnResult::WriteToNetwork(_)
        )
    }
}

/// The first byte of a handshake response and of a cookie reply.
const RESPONSE: u8 = 2;
const COOKIE: u8 = 3;

/// How long the device may stay quiet before a test decides it sent everything.
const QUIET: Duration = Duration::from_millis(300);

fn datagram(
    init: &Packet<WgHandshakeInit>,
    from: SocketAddr,
    state: Option<Box<ValidatedInit>>,
) -> Datagram {
    (init.as_bytes().to_vec(), from, state)
}

/// A responder key and its public half, made first so initiators can target it.
fn responder_key() -> (StaticSecret, PublicKey) {
    let secret = StaticSecret::random();
    let public = PublicKey::from(&secret);
    (secret, public)
}

/// A matching handed state replaces the device's own first half: one initiation costs exactly
/// one first half in total, the one its receiver ran, and the handshake completes (I8).
#[tokio::test]
async fn a_matching_state_saves_the_devices_first_half() {
    let (secret, public) = responder_key();
    let mut a = Initiator::new(&public, None, 1);
    let mut responder = Responder::new(secret, &[(a.public, None)]).await;

    let init = a.initiation();
    let state = responder.validate(&init);
    responder.deliver(vec![datagram(&init, a.addr, Some(state))]);
    let replies = responder.replies(QUIET).await;
    assert_eq!(replies.len(), 1, "one response");
    assert_eq!(replies[0].0[0], RESPONSE);
    assert!(
        a.accepts(&replies[0].0),
        "the initiator accepts the response"
    );
    assert_eq!(
        test_counters::first_halves(&responder.key()),
        1,
        "the device must use the handed state instead of recomputing"
    );
    responder.all_states_dropped().await;
    responder.device.stop().await;
}

/// A state that does not belong to its packet is never used, wherever the mismatch comes
/// from: another initiation's state, a state made under another responder key, or states
/// swapped between two packets of one batch (a receiver that lost track of its indices). The
/// device recomputes each and answers every initiation correctly (I2).
#[tokio::test]
async fn a_state_that_does_not_match_is_recomputed() {
    let (secret, public) = responder_key();
    let mut a = Initiator::new(&public, None, 1);
    let mut b = Initiator::new(&public, None, 2);
    let mut responder = Responder::new(secret, &[(a.public, None), (b.public, None)]).await;
    let key = responder.key();

    // (a) another initiation's state.
    let stale = a.initiation();
    let stale_state = responder.validate(&stale);
    let init = a.initiation();
    responder.deliver(vec![datagram(&init, a.addr, Some(stale_state))]);
    let replies = responder.replies(QUIET).await;
    assert_eq!(replies.len(), 1);
    assert!(a.accepts(&replies[0].0), "(a) answered correctly");
    assert_eq!(test_counters::first_halves(&key), 2, "(a) recomputed once");

    // (b) a state made under another responder key, for an initiation to that key.
    let (other_secret, other_public) = responder_key();
    let mut to_other = Initiator::new(&other_public, None, 3);
    let other_init = to_other.initiation();
    let other_state =
        parse_handshake_anon_validated(&other_secret, &other_public, &other_init).unwrap();
    let init = b.initiation();
    responder.deliver(vec![datagram(&init, b.addr, Some(other_state))]);
    let replies = responder.replies(QUIET).await;
    assert_eq!(replies.len(), 1);
    assert!(b.accepts(&replies[0].0), "(b) answered correctly");
    assert_eq!(test_counters::first_halves(&key), 3, "(b) recomputed once");

    // (c) two packets of one batch with their states swapped.
    let init_a = a.initiation();
    let init_b = b.initiation();
    let state_a = responder.validate(&init_a);
    let state_b = responder.validate(&init_b);
    responder.deliver(vec![
        datagram(&init_a, a.addr, Some(state_b)),
        datagram(&init_b, b.addr, Some(state_a)),
    ]);
    let replies = responder.replies(QUIET).await;
    assert_eq!(replies.len(), 2);
    for (reply, to) in &replies {
        let accepted = if *to == a.addr {
            a.accepts(reply)
        } else {
            b.accepts(reply)
        };
        assert!(accepted, "(c) each initiator gets its own answer");
    }
    assert_eq!(
        test_counters::first_halves(&key),
        3 + 2 + 2,
        "(c) two made, two recomputed"
    );
    responder.all_states_dropped().await;
    assert_eq!(test_counters::live_validated(other_public.as_bytes()), 0);
    responder.device.stop().await;
}

/// Every check after the first half still runs with a perfect handed state (I3, I7):
/// a replayed initiation is refused at its timestamp, an initiation from a key the device does
/// not have gets nothing, and a wrong preshared key yields a response the initiator rejects.
#[tokio::test]
async fn a_handed_state_skips_no_later_check() {
    let (secret, public) = responder_key();
    let mut a = Initiator::new(&public, None, 1);
    let mut stranger = Initiator::new(&public, None, 2);
    let mut wrong_psk = Initiator::new(&public, Some([7; 32]), 3);
    let mut responder = Responder::new(
        secret,
        &[(a.public, None), (wrong_psk.public, Some([8; 32]))],
    )
    .await;

    // Replay.
    let init = a.initiation();
    let state = responder.validate(&init);
    responder.deliver(vec![datagram(&init, a.addr, Some(state))]);
    assert_eq!(
        responder.replies(QUIET).await.len(),
        1,
        "the original is answered"
    );
    let state = responder.validate(&init);
    responder.deliver(vec![datagram(&init, a.addr, Some(state))]);
    assert!(
        responder.replies(QUIET).await.is_empty(),
        "a replay must be refused even with its validated state"
    );

    // A key the device does not have (the guard and the device disagree).
    let init = stranger.initiation();
    let state = responder.validate(&init);
    responder.deliver(vec![datagram(&init, stranger.addr, Some(state))]);
    assert!(
        responder.replies(QUIET).await.is_empty(),
        "an unconfigured key gets no response"
    );

    // A preshared key that differs.
    let init = wrong_psk.initiation();
    let state = responder.validate(&init);
    responder.deliver(vec![datagram(&init, wrong_psk.addr, Some(state))]);
    let replies = responder.replies(QUIET).await;
    assert_eq!(replies.len(), 1);
    assert!(
        !wrong_psk.accepts(&replies[0].0),
        "a response under another preshared key must not complete the handshake"
    );
    assert_eq!(
        test_counters::first_halves(&responder.key()),
        4,
        "four states made, none recomputed"
    );
    responder.all_states_dropped().await;
    responder.device.stop().await;
}

/// Under load the device answers initiations without MAC2 with cookies, handed state or not,
/// and a full queue drops the excess; every state is dropped either way (I3, I5).
///
/// One batch larger than the queue: the first serve sees a backlog far past the load
/// threshold, so every queued initiation draws a cookie, and the last ones find the queue full.
#[tokio::test]
async fn under_load_states_go_with_cookies_and_a_full_queue() {
    let (secret, public) = responder_key();
    let mut a = Initiator::new(&public, None, 1);
    let mut responder = Responder::new(secret, &[(a.public, None)]).await;
    let count = crate::device::handshake_backlog::HANDSHAKE_BACKLOG_CAPACITY + 50;
    let batch = (0..count)
        .map(|_| {
            let init = a.initiation();
            let state = responder.validate(&init);
            datagram(&init, a.addr, Some(state))
        })
        .collect();
    responder.deliver(batch);
    let replies = responder.replies(Duration::from_secs(2)).await;
    assert!(!replies.is_empty());
    assert!(
        replies.iter().all(|(reply, _)| reply[0] == COOKIE),
        "under load every initiation without MAC2 gets a cookie"
    );
    assert!(
        replies.len() <= crate::device::handshake_backlog::HANDSHAKE_BACKLOG_CAPACITY,
        "the full queue dropped the excess"
    );
    responder.all_states_dropped().await;
    responder.device.stop().await;
}

/// Initiations made for a key the device no longer has are refused, even with states made
/// under that old key (I7 case c, a key change between the receiver and the device).
#[tokio::test]
async fn states_from_before_a_key_change_are_not_used() {
    let (secret, public) = responder_key();
    let (new_secret, new_public) = responder_key();
    let mut a = Initiator::new(&public, None, 1);
    // The control initiates to the new key once the device has it.
    let mut control = Initiator::new(&new_public, None, 2);
    let mut responder = Responder::new(secret, &[(a.public, None), (control.public, None)]).await;
    let init = a.initiation();
    let state = responder.validate(&init);
    responder
        .device
        .set_private_key(new_secret.clone())
        .await
        .unwrap();
    responder.deliver(vec![datagram(&init, a.addr, Some(state))]);
    assert!(
        responder.replies(QUIET).await.is_empty(),
        "an initiation for the old key must be refused"
    );
    let init = control.initiation();
    let state = parse_handshake_anon_validated(&new_secret, &new_public, &init).unwrap();
    responder.deliver(vec![datagram(&init, control.addr, Some(state))]);
    let replies = responder.replies(QUIET).await;
    assert_eq!(replies.len(), 1, "the device answers under its new key");
    assert!(control.accepts(&replies[0].0));
    responder.all_states_dropped().await;
    assert_eq!(test_counters::live_validated(new_public.as_bytes()), 0);
    responder.device.stop().await;
}

/// Initiations that are slow to serve, so a later one waits in the queue for a while: each
/// comes without a state, so the device runs a full first half for every one.
fn slow_fillers(to: &PublicKey, count: u16) -> Vec<Datagram> {
    (0..count)
        .map(|port| {
            let mut stranger = Initiator::new(to, None, 1000 + port);
            let init = stranger.initiation();
            datagram(&init, stranger.addr, None)
        })
        .collect()
}

/// How many slow initiations go before the one under test: below the load threshold, so no
/// cookie, but enough work that the test's change lands while the last one still waits.
const FILLERS: u16 = 100;

/// A peer removed while its initiation waits in the queue gets no response, and the waiting
/// state is dropped (I12).
#[tokio::test]
async fn a_peer_removed_while_its_initiation_waits_gets_nothing() {
    let (secret, public) = responder_key();
    let mut a = Initiator::new(&public, None, 1);
    let mut b = Initiator::new(&public, None, 2);
    let mut responder = Responder::new(secret, &[(a.public, None), (b.public, None)]).await;
    let init = a.initiation();
    let state = responder.validate(&init);
    let mut batch = slow_fillers(&public, FILLERS);
    batch.push(datagram(&init, a.addr, Some(state)));
    // A control queued after A: its answer shows that A was served too.
    let control = b.initiation();
    let control_state = responder.validate(&control);
    batch.push(datagram(&control, b.addr, Some(control_state)));
    responder.deliver(batch);
    assert!(responder.device.remove_peer(&a.public).await.unwrap());
    let replies = responder.replies_through(b.addr).await;
    assert!(
        replies.iter().all(|(_, to)| *to != a.addr),
        "the removed peer must get no response"
    );
    responder.all_states_dropped().await;
    responder.device.stop().await;
}

/// A preshared key changed while an initiation waits in the queue applies to that initiation's
/// response: the initiator, still on the old key, cannot complete the handshake (I12, D434).
#[tokio::test]
async fn a_preshared_key_changed_while_an_initiation_waits_applies_to_it() {
    let (secret, public) = responder_key();
    let mut a = Initiator::new(&public, Some([1; 32]), 1);
    let mut b = Initiator::new(&public, None, 2);
    let mut responder =
        Responder::new(secret, &[(a.public, Some([1; 32])), (b.public, None)]).await;
    let init = a.initiation();
    let state = responder.validate(&init);
    let mut batch = slow_fillers(&public, FILLERS);
    batch.push(datagram(&init, a.addr, Some(state)));
    let control = b.initiation();
    let control_state = responder.validate(&control);
    batch.push(datagram(&control, b.addr, Some(control_state)));
    responder.deliver(batch);
    responder
        .device
        .modify_peer(&a.public, |peer| {
            peer.set_preshared_key(Some(PresharedKey::new([2; 32])));
        })
        .await
        .unwrap();
    let replies = responder.replies_through(b.addr).await;
    let to_a: Vec<_> = replies.iter().filter(|(_, to)| *to == a.addr).collect();
    assert_eq!(to_a.len(), 1, "the initiation is still answered");
    assert!(
        !a.accepts(&to_a[0].0),
        "the answer must use the new preshared key"
    );
    responder.all_states_dropped().await;
    responder.device.stop().await;
}

/// Stopping the device with states still waiting in its queue drops every one (I11).
#[tokio::test]
async fn stopping_with_a_full_queue_drops_every_state() {
    let (secret, public) = responder_key();
    let mut a = Initiator::new(&public, None, 1);
    let responder = Responder::new(secret, &[(a.public, None)]).await;
    let key = responder.key();
    let batch: Vec<_> = (0..500)
        .map(|_| {
            let init = a.initiation();
            let state = responder.validate(&init);
            datagram(&init, a.addr, Some(state))
        })
        .collect();
    responder.deliver(batch);
    // Stop as soon as the device has taken some states, while most still wait.
    tokio::time::timeout(Duration::from_secs(10), async {
        while test_counters::live_validated(&key) == 500 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the device starts serving");
    let waiting = test_counters::live_validated(&key);
    let Responder {
        device, batches, ..
    } = responder;
    device.stop().await;
    drop(batches);
    tokio::time::timeout(Duration::from_secs(10), async {
        while test_counters::live_validated(&key) != 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "{} of {waiting} waiting states survived the stop",
            test_counters::live_validated(&key)
        )
    });
    eprintln!("J1880c stop: {waiting} states were waiting when the device stopped");
}
