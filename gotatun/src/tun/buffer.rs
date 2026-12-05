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

//! Generic buffered IP send and receive implementations.

use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use crate::{
    packet::{Ip, Packet, PacketBufPool},
    task::Task,
    tun::{IpRecv, IpSend, MtuWatcher, is_fatal_tun_error},
};
use futures::{FutureExt as _, future::BoxFuture};
use tokio::{
    sync::{Mutex, Notify, OwnedMutexGuard, OwnedSemaphorePermit, Semaphore, mpsc},
    time::timeout,
};
use tokio_util::sync::CancellationToken;

/// Identifies buffered TUN runs only when GOTATUN_DIAG_SEND_QUEUE is enabled.
static NEXT_DIAGNOSTIC_RUN_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Create a pair of [`BufferedIpSend`] and [`BufferedIpRecv`] with `capacity`.
///
/// This takes an `Arc<Mutex<S>>` and `Arc<Mutex<R>>` because the inner `S` and `R` will be re-used
/// after [BufferedIpSend] or [BufferedIpRecv] is dropped. We will take the mutex lock when this
/// function is called, and hold onto it for the lifetime of the sender or receiver.
///
/// # Panics
/// Panics if one of the locks is already taken.
pub async fn channel<S: IpSend, R: IpRecv>(
    capacity: usize,
    recv_capacity: usize,
    pool: PacketBufPool,
    send: Arc<Mutex<S>>,
    recv: Arc<Mutex<R>>,
) -> (BufferedIpSend, BufferedIpRecv<R>) {
    let token = CancellationToken::new();
    let buffer_send = BufferedIpSend::new(capacity, send, token.clone());
    let buffer_recv = BufferedIpRecv::new(recv_capacity, pool, recv, token).await;
    (buffer_send, buffer_recv)
}

/// An [`IpSend`] that wraps another [`IpSend`] to provide buffering.
///
/// Packets sent on this [`IpSend::send`] will be buffered on a channel, and asynchronously
/// processed on another task. This means [`IpSend::send`] won't block unless the channel is full.
#[derive(Clone)]
pub struct BufferedIpSend {
    tx: mpsc::Sender<BufferedIpMessage>,
    /// Bounds queued and in-service packets when one channel message carries a run.
    packet_slots: Arc<Semaphore>,
    packet_capacity: usize,
    /// Writes one packet straight to the device when nothing is queued (see [`DirectSend`]).
    direct: DirectSend,
    _task: Arc<Task>,
}

/// Direct TUN delivery for one packet when the buffer is empty (#260, J1851 experiment 4).
///
/// A lone packet sent through the channel waits for the writer task to wake, often on another
/// runtime thread, before its `write`. When no packet is queued or being written, the caller can
/// write it itself and skip that handoff. The closure returns the write future only if it took
/// the device lock without waiting; otherwise it hands the packet back for the channel.
///
/// The sender polls that write once. A write that cannot finish at once (the device is
/// backpressured) moves, still holding the device lock, to a task of its own, so the sender
/// never waits on the device: a full TUN still stalls only TUN writes, never the receive task.
/// Later packets queue for the writer task, which takes the device lock only after that write.
/// (Handing the write to the writer task through the channel instead could deadlock: a packet
/// queued ahead of it would make the writer wait for a lock that only the queued write frees.)
///
/// Order is kept: the caller checks that every packet slot is free (nothing queued, nothing in
/// service) and then takes the device lock, which the writer task holds for each write. A packet
/// queued by another sender while a direct write runs is written after it, as it would be had
/// the direct packet gone through the channel first. Runs ([`IpSend::send_many`]) always use
/// the channel, so bursts keep their merged GSO writes.
type DirectSend =
    Arc<dyn Fn(Packet<Ip>) -> Result<BoxFuture<'static, io::Result<()>>, Packet<Ip>> + Send + Sync>;

/// A single packet or an ordered run crossing the buffered TUN boundary.
/// A batch id is present only for opt-in send-queue diagnostics.
enum BufferedIpMessage {
    Single(Packet<Ip>, OwnedSemaphorePermit),
    Batch(Vec<Packet<Ip>>, OwnedSemaphorePermit, Option<u64>),
}

impl BufferedIpSend {
    /// Create a [`BufferedIpSend`] with `capacity`.
    ///
    /// This takes an `Arc<Mutex<I>>` because the inner `I` will be re-used after [Self] is
    /// dropped. We will take the mutex lock when this function is called, and hold onto it for the
    /// lifetime of [Self].
    ///
    /// # Panics
    /// Panics if the lock is already taken.
    fn new<I: IpSend>(capacity: usize, inner: Arc<Mutex<I>>, token: CancellationToken) -> Self {
        let (tx, mut rx) = mpsc::channel::<BufferedIpMessage>(capacity);
        let packet_slots = Arc::new(Semaphore::new(capacity));

        let drop_guard = token.clone().drop_guard();

        // The device, once the writer task holds it for its lifetime. Each write (by the task or
        // a direct sender) takes this inner lock, so the two never write at the same time.
        let device: Arc<Mutex<Option<OwnedMutexGuard<I>>>> = Arc::new(Mutex::new(None));
        let refused = Arc::new(AtomicU64::new(0));
        let direct: DirectSend = {
            let device = Arc::clone(&device);
            let refused = Arc::clone(&refused);
            Arc::new(move |packet| {
                let Ok(mut held) = Arc::clone(&device).try_lock_owned() else {
                    return Err(packet);
                };
                if held.is_none() {
                    return Err(packet);
                }
                let refused = Arc::clone(&refused);
                Ok(async move {
                    let inner = held
                        .as_mut()
                        .expect("checked above, while holding the lock");
                    let result = inner.send(packet).await;
                    note_refused(result, &refused, 1)
                }
                .boxed())
            })
        };

        let task = async move {
            let owned = timeout(Duration::from_secs(5), inner.lock_owned())
                .await
                .expect("Deadlock on IpSend. There must be no more than one IpSend active at any given time.");
            *device.lock().await = Some(owned);

            // A message taken off the channel while merging that could not join the run.
            let mut held: Option<BufferedIpMessage> = None;
            loop {
                let message = match held.take() {
                    Some(message) => message,
                    None => match rx.recv().await {
                        Some(message) => message,
                        None => break,
                    },
                };
                let diagnostic = crate::diag::PIPELINE.on();
                let message = if diagnostic {
                    message
                } else {
                    merge_queued(message, &mut rx, &mut held)
                };
                let mut held_device = device.lock().await;
                let inner = held_device
                    .as_mut()
                    .expect("the writer task stored the device before its first message");
                let (result, refused_packets) = match message {
                    BufferedIpMessage::Single(packet, _permit) => {
                        if diagnostic {
                            eprintln!("pipeline stage=tun_buffer_dequeue mode=single packets=1");
                        }
                        (inner.send(packet).await, 1)
                    }
                    BufferedIpMessage::Batch(mut packets, _permit, sequence) => {
                        let batch_len = packets.len() as u64;
                        if let Some(sequence) = sequence {
                            eprintln!(
                                "send_many dequeue direction=tun sequence={sequence} packets={batch_len}"
                            );
                        }
                        if diagnostic {
                            eprintln!(
                                "pipeline stage=tun_buffer_dequeue mode=batch packets={batch_len}"
                            );
                        }
                        let result = inner.send_many(&mut packets).await;
                        if let Some(sequence) = sequence {
                            eprintln!(
                                "send_many complete direction=tun sequence={sequence} packets={batch_len} success={}",
                                result.is_ok()
                            );
                        }
                        (result, batch_len)
                    }
                };
                if diagnostic {
                    eprintln!(
                        "pipeline stage=tun_device_write packets={refused_packets} success={}",
                        result.is_ok()
                    );
                }
                drop(held_device);
                if note_refused(result, &refused, refused_packets).is_err() {
                    break;
                }
            }

            drop(drop_guard);
        };

        let task = Task::spawn("buffered IP send", async move {
            token.run_until_cancelled_owned(task).await;
        });

        Self {
            tx,
            packet_slots,
            packet_capacity: capacity,
            direct,
            _task: Arc::new(task),
        }
    }
}

/// Count a refused TUN write and warn on powers of two; pass a fatal error (device gone) on.
///
/// A refused packet or run is dropped and the next write may succeed, so it is not an error
/// for the sender.
fn note_refused(result: io::Result<()>, refused: &AtomicU64, packets: u64) -> io::Result<()> {
    let Err(e) = result else {
        return Ok(());
    };
    if is_fatal_tun_error(&e) {
        tracing::error!("TUN device was deleted: {e}");
        return Err(e);
    }
    let total = refused
        .fetch_add(packets, Ordering::Relaxed)
        .saturating_add(packets);
    if total.is_power_of_two() {
        tracing::warn!("Dropped IP packet(s) the TUN device refused ({total} so far): {e}");
    }
    Ok(())
}

/// Most packets one merged TUN write run may hold. Several of the adapter's largest frames
/// (64 segments), so merging is never the limit on frame size, while the permits of a merged
/// run are held for at most this many packets' writes.
const MERGE_MAX_PACKETS: usize = 256;

/// Join the runs and packets already waiting in the channel behind `message` into one run, in
/// their order, without waiting for any (#260, J1129).
///
/// The TUN adapter merges consecutive segments of a flow into one GSO frame only within a run,
/// so a run cut at a decryption batch boundary would end a frame early: every queued run handed
/// over separately cost a TUN write (J1120: 8.3k writes per Gbit against 5.1k). Merging takes
/// only what is queued already, so it adds no delay; a message with a diagnostic sequence id
/// ends the run and waits in `held`, so the send-queue diagnostic still sees each of its runs.
fn merge_queued(
    message: BufferedIpMessage,
    rx: &mut mpsc::Receiver<BufferedIpMessage>,
    held: &mut Option<BufferedIpMessage>,
) -> BufferedIpMessage {
    let (mut packets, mut permit) = match message {
        BufferedIpMessage::Batch(packets, permit, None) => (packets, permit),
        BufferedIpMessage::Single(packet, permit) => {
            // A lone packet with nothing behind it goes out as it came, without a run.
            match rx.try_recv() {
                Ok(next) => {
                    *held = Some(next);
                    (vec![packet], permit)
                }
                Err(_) => return BufferedIpMessage::Single(packet, permit),
            }
        }
        message @ BufferedIpMessage::Batch(_, _, Some(_)) => return message,
    };
    while packets.len() < MERGE_MAX_PACKETS {
        let next = match held.take() {
            Some(next) => next,
            None => match rx.try_recv() {
                Ok(next) => next,
                Err(_) => break,
            },
        };
        match next {
            BufferedIpMessage::Batch(more, more_permit, None) => {
                packets.extend(more);
                permit.merge(more_permit);
            }
            BufferedIpMessage::Single(packet, more_permit) => {
                packets.push(packet);
                permit.merge(more_permit);
            }
            next @ BufferedIpMessage::Batch(_, _, Some(_)) => {
                *held = Some(next);
                break;
            }
        }
    }
    BufferedIpMessage::Batch(packets, permit, None)
}

impl BufferedIpSend {
    /// Bench diagnostic (#260, J687): packets waiting to be written to the TUN device.
    pub(crate) fn depth_probe(&self) -> crate::diag::DepthProbe {
        let tx = self.tx.downgrade();
        let slots = Arc::clone(&self.packet_slots);
        let capacity = self.packet_capacity;
        Box::new(move || {
            tx.upgrade()?;
            Some(capacity - slots.available_permits())
        })
    }
}

impl IpSend for BufferedIpSend {
    async fn send(&mut self, packet: Packet<Ip>) -> io::Result<()> {
        let diagnostic = crate::diag::PIPELINE.on();
        // Nothing queued and nothing being written: write it here (see `DirectSend`).
        let packet = if !diagnostic
            && !crate::diag::NO_DIRECT_TUN.on()
            && self.packet_slots.available_permits() == self.packet_capacity
        {
            match (self.direct)(packet) {
                Ok(mut write) => {
                    if let Some(result) = (&mut write).now_or_never() {
                        return result;
                    }
                    // Backpressured: finish it on its own task (see `DirectSend`). It holds
                    // one queue slot meanwhile, so the buffer's packet bound stays exact. All
                    // slots were free a moment ago; if a racing sender took the last one, the
                    // write goes on without a slot. A fatal error there also ends the writer
                    // task's next write.
                    let slot = Arc::clone(&self.packet_slots).try_acquire_owned().ok();
                    tokio::spawn(async move {
                        let _ = write.await;
                        drop(slot);
                    });
                    return Ok(());
                }
                Err(packet) => packet,
            }
        } else {
            packet
        };
        if diagnostic {
            eprintln!(
                "pipeline stage=tun_buffer_permit_wait packets=1 available={} mode=single",
                self.packet_slots.available_permits()
            );
        }
        let permit = Arc::clone(&self.packet_slots)
            .acquire_owned()
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e))?;
        if diagnostic {
            eprintln!("pipeline stage=tun_buffer_permit_acquired packets=1 mode=single");
        }
        self.tx
            .send(BufferedIpMessage::Single(packet, permit))
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e))?;
        if diagnostic {
            eprintln!("pipeline stage=tun_buffer_channel_sent packets=1 mode=single");
        }
        Ok(())
    }

    async fn send_many(&mut self, packets: &mut Vec<Packet<Ip>>) -> io::Result<()> {
        if crate::diag::TUN_SINGLE_SENDS.on() {
            for packet in std::mem::take(packets) {
                self.send(packet).await?;
            }
            return Ok(());
        }

        while !packets.is_empty() {
            let count = packets.len().min(self.packet_capacity);
            let sequence_diagnostic = crate::diag::SEND_QUEUE.on();
            let sequence = sequence_diagnostic
                .then(|| NEXT_DIAGNOSTIC_RUN_SEQUENCE.fetch_add(1, Ordering::Relaxed));
            if let Some(sequence) = sequence {
                eprintln!(
                    "send_many enqueue_wait direction=tun sequence={sequence} packets={count} available={}",
                    self.packet_slots.available_permits()
                );
            }
            let diagnostic = crate::diag::PIPELINE.on();
            if diagnostic {
                eprintln!(
                    "pipeline stage=tun_buffer_permit_wait packets={count} available={} mode=batch",
                    self.packet_slots.available_permits()
                );
            }
            let permit_count = u32::try_from(count).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("TUN run is too large: {e}"),
                )
            })?;
            let permit = Arc::clone(&self.packet_slots)
                .acquire_many_owned(permit_count)
                .await
                .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e))?;
            if let Some(sequence) = sequence {
                eprintln!(
                    "send_many permit_acquired direction=tun sequence={sequence} packets={count}"
                );
            }
            if diagnostic {
                eprintln!("pipeline stage=tun_buffer_permit_acquired packets={count} mode=batch");
            }
            let batch = if count == packets.len() {
                std::mem::take(packets)
            } else {
                packets.drain(..count).collect()
            };
            if let Err(error) = self
                .tx
                .send(BufferedIpMessage::Batch(batch, permit, sequence))
                .await
            {
                let mut unsent = match error.0 {
                    BufferedIpMessage::Batch(batch, _, _) => batch,
                    BufferedIpMessage::Single(..) => unreachable!("send_many queues a batch"),
                };
                if let Some(sequence) = sequence {
                    eprintln!(
                        "send_many enqueue_failed direction=tun sequence={sequence} packets={count}"
                    );
                }
                unsent.append(packets);
                *packets = unsent;
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "TUN send task stopped",
                ));
            }
            if let Some(sequence) = sequence {
                eprintln!("send_many enqueued direction=tun sequence={sequence} packets={count}");
            }
            if diagnostic {
                eprintln!("pipeline stage=tun_buffer_channel_sent packets={count} mode=batch");
            }
        }
        Ok(())
    }
}

/// An [`IpRecv`] that wraps another [`IpRecv`] to provide buffering.
///
/// This will spawn a background task that continuously calls [`IpRecv::recv`] until the buffer is
/// full. Any call to [`IpRecv::recv`] on _this_ object will not block unless the buffer is empty.
pub struct BufferedIpRecv<I> {
    rx: mpsc::Receiver<Packet<Ip>>,
    /// Bench diagnostic handle on the read-ahead channel (#260, J687); never keeps it open.
    depth_tx: mpsc::WeakSender<Packet<Ip>>,
    rx_packet_buf: Vec<Packet<Ip>>,
    _task: Arc<Task>,
    _phantom: std::marker::PhantomData<I>,
    mtu: MtuWatcher,
    /// Move replies ahead of bulk data in each batch (#260, J720; see [`crate::priority`]).
    replies_first: bool,
    /// Shared with the read-ahead task for the lone-packet hand-over (#260, J1851 step a).
    handover: Arc<Handover>,
}

/// State the consumer shares with the read-ahead task for the lone-packet hand-over
/// (#260, J1851 step a).
///
/// When the consumer is parked on an empty channel, it is idle: a lone packet should be
/// encrypted and sent before the read-ahead task spends a read that only reports "would
/// block". So the read-ahead task, after forwarding into a parked consumer, waits for `taken`.
/// When the consumer is busy (under load) the read-ahead task never waits, so reading and
/// consuming stay pipelined.
#[derive(Default)]
struct Handover {
    /// Signalled on every take. Never skipped, so a waiting read-ahead task cannot stall; a
    /// stale permit only ends a later wait early.
    taken: Notify,
    /// The consumer is waiting on an empty channel right now.
    parked: AtomicBool,
}

/// Marks the consumer parked while it waits on an empty channel. A drop clears the mark, so
/// a cancelled receive does not leave it set.
struct Parked<'a>(&'a AtomicBool);

impl<'a> Parked<'a> {
    fn new(flag: &'a AtomicBool) -> Self {
        flag.store(true, Ordering::Release);
        Self(flag)
    }
}

impl Drop for Parked<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl<I: IpRecv> BufferedIpRecv<I> {
    /// Create a new [`BufferedIpRecv`] with `capacity`.
    ///
    /// This takes an `Arc<Mutex<I>>` because the inner `I` will be re-used after [Self] is
    /// dropped. We will take the mutex lock when this function is called, and hold onto it for the
    /// lifetime of [Self]. Will panic if the lock is already taken.
    async fn new(
        capacity: usize,
        mut pool: PacketBufPool,
        inner: Arc<Mutex<I>>,
        token: CancellationToken,
    ) -> Self {
        let (tx, rx) = mpsc::channel::<Packet<Ip>>(capacity);
        let depth_tx = tx.downgrade();

        // We use a timeout instead of a try_lock().expect() because there may still be an old
        // BufferedIpRecv that is in the process of being dropped. Otherwise, there would be a
        // race condition between the old `task` dropping, and us taking the lock again.
        let mut inner = timeout(Duration::from_secs(5), inner.lock_owned())
            .await
            .expect("Deadlock on IpRecv. There must be no more than one IpRecv active at any given time.");

        let mtu = inner.mtu();

        let drop_guard = token.clone().drop_guard();

        let handover = !crate::diag::NO_TUN_HANDOVER.on();
        let handover_state = Arc::new(Handover::default());
        let shared = Arc::clone(&handover_state);
        let task = async move {
            let mut dropped: u64 = 0;
            loop {
                match inner.recv(&mut pool).await {
                    Ok(packets) => {
                        // Deliver before draining (#260, J1851 step a; see `Handover`). If the
                        // consumer is parked, wait until it has taken these packets. Its
                        // wake-up of this task lands in the worker's free next-task slot, so
                        // this task runs right after the consumer and no other worker is woken.
                        // Two rejected variants were measured in J1851: a plain yield wakes a
                        // parked worker per packet, and waiting whenever the channel was empty
                        // also waits under load (the consumer empties it on every take), which
                        // serialised reading and consuming and cut throughput by 13-17 %.
                        let consumer_parked = handover && shared.parked.load(Ordering::Acquire);
                        for packet in packets {
                            if tx.send(packet).await.is_err() {
                                return;
                            }
                        }
                        if consumer_parked {
                            shared.taken.notified().await;
                        }
                    }
                    Err(e) => {
                        if is_fatal_tun_error(&e) {
                            tracing::error!("TUN device was deleted: {e}");
                            break;
                        }
                        // One frame we could not decode: drop it and read the next. Yield so
                        // a device that keeps failing cannot spin this worker.
                        dropped += 1;
                        if dropped.is_power_of_two() {
                            tracing::warn!("Dropped undecodable IP packet ({dropped} so far): {e}");
                        }
                        tokio::task::yield_now().await;
                    }
                }
            }
            drop(drop_guard);
        };
        let task = Task::spawn("buffered IP recv", async move {
            token.run_until_cancelled_owned(task).await;
        });

        Self {
            rx,
            depth_tx,
            rx_packet_buf: vec![],
            _task: Arc::new(task),
            _phantom: std::marker::PhantomData,
            mtu,
            replies_first: crate::priority::mode().tun,
            handover: handover_state,
        }
    }
}

impl<I> BufferedIpRecv<I> {
    /// Bench diagnostic (#260, J687): packets read from the TUN device and not yet taken by
    /// the outgoing packet task.
    pub(crate) fn depth_probe(&self) -> crate::diag::DepthProbe {
        let tx = self.depth_tx.clone();
        Box::new(move || {
            let tx = tx.upgrade()?;
            Some(tx.max_capacity() - tx.capacity())
        })
    }
}

impl<I: IpRecv> IpRecv for BufferedIpRecv<I> {
    async fn recv<'a>(
        &'a mut self,
        _pool: &mut PacketBufPool,
    ) -> io::Result<impl Iterator<Item = Packet<Ip>> + 'a> {
        let max_n = self.rx.max_capacity();
        let parked = self
            .rx
            .is_empty()
            .then(|| Parked::new(&self.handover.parked));
        let n = self.rx.recv_many(&mut self.rx_packet_buf, max_n).await;
        drop(parked);
        self.handover.taken.notify_one();
        if n == 0 {
            // Channel is closed
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "channel closed",
            ));
        }
        if self.replies_first {
            crate::priority::replies_first(&mut self.rx_packet_buf, |packet| {
                crate::priority::ip_is_reply(zerocopy::IntoBytes::as_bytes(&**packet))
            });
        }
        Ok(self.rx_packet_buf.drain(..n))
    }

    fn mtu(&self) -> MtuWatcher {
        self.mtu.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::{BufferedIpRecv, BufferedIpSend};
    use crate::{
        packet::{Ip, Packet, PacketBufPool},
        tun::{IpRecv, IpSend, MtuWatcher},
    };
    use bytes::BytesMut;
    use std::{
        collections::VecDeque,
        io,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };
    use tokio::sync::{Mutex, mpsc};
    use tokio_util::sync::CancellationToken;
    use zerocopy::IntoBytes;

    /// Hands out scripted receive results, then waits forever.
    struct Script(VecDeque<io::Result<Vec<Packet<Ip>>>>);

    impl IpRecv for Script {
        async fn recv<'a>(
            &'a mut self,
            _pool: &mut PacketBufPool,
        ) -> io::Result<impl Iterator<Item = Packet<Ip>> + Send + 'a> {
            match self.0.pop_front() {
                Some(result) => result.map(Vec::into_iter),
                None => std::future::pending().await,
            }
        }

        fn mtu(&self) -> MtuWatcher {
            MtuWatcher::new(1420)
        }
    }

    /// An IP packet of `len` bytes, identified by `id` in bytes 4..6 (the IPv4 identification).
    fn packet(len: usize, id: u16) -> Packet<Ip> {
        let mut bytes = BytesMut::zeroed(len);
        bytes[0] = 0x45;
        bytes[4..6].copy_from_slice(&id.to_be_bytes());
        Packet::from_bytes(bytes).try_into_ip().unwrap()
    }

    /// Records whether the buffered sender forwards a whole run across its task boundary.
    struct RecordingIpSend {
        singles: mpsc::UnboundedSender<u16>,
        batches: mpsc::UnboundedSender<Vec<u16>>,
    }

    impl IpSend for RecordingIpSend {
        async fn send(&mut self, packet: Packet<Ip>) -> io::Result<()> {
            self.singles
                .send(packet_id(&packet))
                .expect("the test receiver remains open");
            Ok(())
        }

        async fn send_many(&mut self, packets: &mut Vec<Packet<Ip>>) -> io::Result<()> {
            let ids = packets.iter().map(packet_id).collect();
            self.batches
                .send(ids)
                .expect("the test receiver remains open");
            packets.clear();
            Ok(())
        }
    }

    fn packet_id(packet: &Packet<Ip>) -> u16 {
        let bytes = packet.as_bytes();
        u16::from_be_bytes([bytes[4], bytes[5]])
    }

    /// Send completed packets as one run instead of one task handoff per packet.
    #[tokio::test]
    async fn buffered_send_many_forwards_one_batch() {
        let (single_tx, mut single_rx) = mpsc::unbounded_channel();
        let (batch_tx, mut batch_rx) = mpsc::unbounded_channel();
        let inner = Arc::new(Mutex::new(RecordingIpSend {
            singles: single_tx,
            batches: batch_tx,
        }));
        let mut send = BufferedIpSend::new(3, inner, CancellationToken::new());
        let mut packets = vec![packet(64, 1), packet(64, 2), packet(64, 3)];

        send.send_many(&mut packets).await.unwrap();
        assert!(packets.is_empty());
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), batch_rx.recv())
                .await
                .expect("the batch must cross the buffered sender")
                .expect("the send task remains open"),
            [1, 2, 3]
        );
        assert!(single_rx.try_recv().is_err());
    }

    /// A run larger than the packet budget is split without waiting for impossible permits.
    #[tokio::test]
    async fn send_many_splits_runs_larger_than_the_packet_budget() {
        let (single_tx, mut single_rx) = mpsc::unbounded_channel();
        let (batch_tx, mut batch_rx) = mpsc::unbounded_channel();
        let inner = Arc::new(Mutex::new(RecordingIpSend {
            singles: single_tx,
            batches: batch_tx,
        }));
        let mut send = BufferedIpSend::new(1, inner, CancellationToken::new());
        let mut packets = vec![packet(64, 1), packet(64, 2), packet(64, 3)];

        tokio::time::timeout(Duration::from_secs(1), send.send_many(&mut packets))
            .await
            .expect("a run larger than capacity must not wait for impossible permits")
            .expect("the buffered sender must accept every run chunk");
        assert!(packets.is_empty());

        for expected in [[1], [2], [3]] {
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(1), batch_rx.recv())
                    .await
                    .expect("each run chunk must cross the buffered sender")
                    .expect("the send task remains open"),
                expected
            );
        }
        assert!(single_rx.try_recv().is_err());
    }

    /// Records runs like [`RecordingIpSend`], but each write first waits for a permit of
    /// `gate`, and says on `started` that it began, so a test can queue runs behind it.
    struct GatedIpSend {
        gate: Arc<tokio::sync::Semaphore>,
        started: mpsc::UnboundedSender<()>,
        writes: mpsc::UnboundedSender<Vec<u16>>,
    }

    impl GatedIpSend {
        async fn record(&mut self, ids: Vec<u16>) {
            self.started
                .send(())
                .expect("the test receiver remains open");
            self.gate.acquire().await.expect("open gate").forget();
            self.writes
                .send(ids)
                .expect("the test receiver remains open");
        }
    }

    impl IpSend for GatedIpSend {
        async fn send(&mut self, packet: Packet<Ip>) -> io::Result<()> {
            self.record(vec![packet_id(&packet)]).await;
            Ok(())
        }

        async fn send_many(&mut self, packets: &mut Vec<Packet<Ip>>) -> io::Result<()> {
            let ids = packets.iter().map(packet_id).collect();
            packets.clear();
            self.record(ids).await;
            Ok(())
        }
    }

    /// Runs and packets that queue up while the TUN write is busy go to the next write as one
    /// run, in their order, so the adapter can merge across them (#260, J1129). A lone packet
    /// with nothing queued behind it is still sent alone.
    #[tokio::test]
    async fn runs_queued_behind_a_busy_write_merge_in_order() {
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let (started_tx, mut started_rx) = mpsc::unbounded_channel();
        let (writes_tx, mut writes_rx) = mpsc::unbounded_channel();
        let inner = Arc::new(Mutex::new(GatedIpSend {
            gate: Arc::clone(&gate),
            started: started_tx,
            writes: writes_tx,
        }));
        let mut send = BufferedIpSend::new(16, inner, CancellationToken::new());
        let wait = Duration::from_secs(1);

        send.send_many(&mut vec![packet(64, 1)]).await.unwrap();
        tokio::time::timeout(wait, started_rx.recv()).await.unwrap();
        send.send_many(&mut vec![packet(64, 2), packet(64, 3)])
            .await
            .unwrap();
        send.send(packet(64, 4)).await.unwrap();
        send.send_many(&mut vec![packet(64, 5)]).await.unwrap();
        gate.add_permits(2);
        for expected in [vec![1], vec![2, 3, 4, 5]] {
            let ids = tokio::time::timeout(wait, writes_rx.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(ids, expected);
        }

        tokio::time::timeout(wait, started_rx.recv()).await.unwrap();
        // With nothing queued, the lone packet is written by the caller itself (J1851
        // experiment 4), so its send waits for the gated write.
        let mut lone = send.clone();
        let lone = tokio::spawn(async move { lone.send(packet(64, 6)).await });
        tokio::time::timeout(wait, started_rx.recv()).await.unwrap();
        gate.add_permits(1);
        let ids = tokio::time::timeout(wait, writes_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ids, [6], "a lone packet goes alone");
        lone.await.unwrap().unwrap();
    }

    /// A lone packet with nothing queued is written by the sender, without the writer task
    /// (J1851 experiment 4). When that write cannot finish at once, the sender returns at once
    /// and the write keeps one queue slot; a packet sent meanwhile goes through the channel and
    /// is written after it, so order holds.
    #[tokio::test]
    async fn lone_packet_is_written_directly_and_keeps_order() {
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let (started_tx, mut started_rx) = mpsc::unbounded_channel();
        let (writes_tx, mut writes_rx) = mpsc::unbounded_channel();
        let inner = Arc::new(Mutex::new(GatedIpSend {
            gate: Arc::clone(&gate),
            started: started_tx,
            writes: writes_tx,
        }));
        let send = BufferedIpSend::new(16, inner, CancellationToken::new());
        let wait = Duration::from_secs(1);
        // Let the writer task take the device before the first direct attempt. A ready probe's
        // write future is dropped unpolled, so it writes nothing and frees the device again.
        while send.direct.as_ref()(packet(64, 0)).is_err() {
            tokio::task::yield_now().await;
        }

        let mut first = send.clone();
        let first = tokio::spawn(async move { first.send(packet(64, 1)).await });
        tokio::time::timeout(wait, started_rx.recv()).await.unwrap();
        assert_eq!(
            send.packet_slots.available_permits(),
            15,
            "the backpressured direct write holds one queue slot"
        );
        let mut second = send.clone();
        second.send(packet(64, 2)).await.unwrap();
        gate.add_permits(2);
        for expected in [[1], [2]] {
            let ids = tokio::time::timeout(wait, writes_rx.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(ids, expected);
        }
        first.await.unwrap().unwrap();
    }

    /// A [`Script`] that counts how often the device is read.
    struct Counted {
        script: Script,
        reads: Arc<AtomicUsize>,
    }

    impl IpRecv for Counted {
        async fn recv<'a>(
            &'a mut self,
            pool: &mut PacketBufPool,
        ) -> io::Result<impl Iterator<Item = Packet<Ip>> + Send + 'a> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            self.script.recv(pool).await
        }

        fn mtu(&self) -> MtuWatcher {
            self.script.mtu()
        }
    }

    /// A lone packet reaches the consumer before the read-ahead task reads the device again
    /// (#260, J1851 step a): the read that would only report "would block" comes after the
    /// hand-over, not before it. The test runtime has one thread, so the order is exact.
    #[tokio::test]
    async fn lone_packet_is_handed_over_before_the_next_read() {
        let reads = Arc::new(AtomicUsize::new(0));
        let inner = Arc::new(Mutex::new(Counted {
            script: Script(VecDeque::from(vec![Ok(vec![packet(64, 1)])])),
            reads: Arc::clone(&reads),
        }));
        let mut recv =
            BufferedIpRecv::new(64, PacketBufPool::new(1), inner, CancellationToken::new()).await;
        let mut pool = PacketBufPool::new(1);
        let ids: Vec<u16> = tokio::time::timeout(Duration::from_secs(1), recv.recv(&mut pool))
            .await
            .expect("the lone packet must arrive")
            .expect("the read-ahead task remains open")
            .map(|packet| packet_id(&packet))
            .collect();
        assert_eq!(ids, [1]);
        assert_eq!(
            reads.load(Ordering::SeqCst),
            1,
            "the device must not be read again before the consumer has the packet"
        );
    }

    /// While the consumer is busy (not parked on the channel) the read-ahead task never waits
    /// for it, so reading stays pipelined under load (#260, J1851 step a).
    #[tokio::test]
    async fn read_ahead_does_not_wait_for_a_busy_consumer() {
        let reads = Arc::new(AtomicUsize::new(0));
        let inner = Arc::new(Mutex::new(Counted {
            script: Script(VecDeque::from(vec![
                Ok(vec![packet(64, 1)]),
                Ok(vec![packet(64, 2)]),
            ])),
            reads: Arc::clone(&reads),
        }));
        let mut recv =
            BufferedIpRecv::new(64, PacketBufPool::new(1), inner, CancellationToken::new()).await;
        // The consumer does not ask yet: both packets are read ahead, and the third read
        // (which waits forever in the script) has started.
        for _ in 0..100 {
            if reads.load(Ordering::SeqCst) == 3 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(reads.load(Ordering::SeqCst), 3);
        let mut pool = PacketBufPool::new(1);
        let ids: Vec<u16> = recv
            .recv(&mut pool)
            .await
            .unwrap()
            .map(|p| packet_id(&p))
            .collect();
        assert_eq!(ids, [1, 2]);
    }

    /// After a hand-over the read-ahead task keeps reading: the next packet arrives without
    /// a stall (#260, J1851 step a).
    #[tokio::test]
    async fn read_ahead_resumes_after_a_hand_over() {
        let reads = Arc::new(AtomicUsize::new(0));
        let inner = Arc::new(Mutex::new(Counted {
            script: Script(VecDeque::from(vec![
                Ok(vec![packet(64, 1)]),
                Ok(vec![packet(64, 2)]),
            ])),
            reads: Arc::clone(&reads),
        }));
        let mut recv =
            BufferedIpRecv::new(64, PacketBufPool::new(1), inner, CancellationToken::new()).await;
        let mut pool = PacketBufPool::new(1);
        for expected in [1, 2] {
            let ids: Vec<u16> = tokio::time::timeout(Duration::from_secs(1), recv.recv(&mut pool))
                .await
                .expect("each packet must arrive without a stall")
                .expect("the read-ahead task remains open")
                .map(|packet| packet_id(&packet))
                .collect();
            assert_eq!(ids, [expected]);
        }
        assert!(reads.load(Ordering::SeqCst) >= 2);
    }

    async fn scripted_recv(script: Vec<io::Result<Vec<Packet<Ip>>>>) -> BufferedIpRecv<Script> {
        let inner = Arc::new(Mutex::new(Script(VecDeque::from(script))));
        BufferedIpRecv::new(64, PacketBufPool::new(1), inner, CancellationToken::new()).await
    }

    /// An IPv4 pure ACK (no payload), identified like [`packet`].
    fn ack(id: u16) -> Packet<Ip> {
        let mut bytes = BytesMut::zeroed(52);
        bytes[0] = 0x45;
        bytes[2..4].copy_from_slice(&52u16.to_be_bytes());
        bytes[4..6].copy_from_slice(&id.to_be_bytes());
        bytes[9] = 6;
        bytes[20 + 12] = 8 << 4;
        bytes[20 + 13] = 0x10;
        Packet::from_bytes(bytes).try_into_ip().unwrap()
    }

    /// Bulk TCP data of `len` bytes, identified like [`packet`].
    fn data(len: u16, id: u16) -> Packet<Ip> {
        let mut bytes = BytesMut::zeroed(usize::from(len));
        bytes[0] = 0x45;
        bytes[2..4].copy_from_slice(&len.to_be_bytes());
        bytes[4..6].copy_from_slice(&id.to_be_bytes());
        bytes[9] = 6;
        bytes[20 + 12] = 8 << 4;
        bytes[20 + 13] = 0x10;
        Packet::from_bytes(bytes).try_into_ip().unwrap()
    }

    /// With replies first on, a pure ACK read behind bulk data leaves the read-ahead first, and
    /// each class keeps its order (#260, J720). Off, the batch is a FIFO.
    #[tokio::test]
    async fn replies_leave_the_read_ahead_before_bulk_data() {
        let batch = || vec![data(1400, 1), data(1400, 2), ack(3), data(1400, 4), ack(5)];
        for (on, expected) in [(false, [1, 2, 3, 4, 5]), (true, [3, 5, 1, 2, 4])] {
            let mut recv = scripted_recv(vec![Ok(batch())]).await;
            recv.replies_first = on;
            let mut pool = PacketBufPool::new(1);
            // The reader task forwards packet by packet; wait until all five are queued.
            for _ in 0..100 {
                if recv.rx.len() == 5 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let ids: Vec<u16> = recv
                .recv(&mut pool)
                .await
                .expect("the scripted batch")
                .map(|p| packet_id(&p))
                .collect();
            assert_eq!(ids, expected, "replies_first={on}");
        }
    }

    /// One frame the TUN reader refuses (malformed headers) is dropped; the next frame still
    /// reaches encryption. Before #260 it was taken for a deleted device and stopped the whole
    /// outbound direction.
    #[tokio::test]
    async fn bad_frame_is_dropped_and_the_next_one_passes() {
        let mut recv = scripted_recv(vec![
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid IPv6 extension length",
            )),
            Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "bad virtio header",
            )),
            Ok(vec![packet(1400, 7)]),
        ])
        .await;
        let mut pool = PacketBufPool::new(1);

        let ids: Vec<u16> = tokio::time::timeout(Duration::from_secs(5), recv.recv(&mut pool))
            .await
            .expect("the valid frame must arrive")
            .expect("a bad frame must not stop the reader")
            .map(|p| {
                let bytes = p.as_bytes();
                u16::from_be_bytes([bytes[4], bytes[5]])
            })
            .collect();
        assert_eq!(ids, [7]);
    }

    /// A gone device still ends the reader, so the device can report it.
    #[tokio::test]
    async fn device_gone_still_stops_the_reader() {
        let mut recv = scripted_recv(vec![Err(io::Error::from_raw_os_error(libc::EBADF))]).await;
        let mut pool = PacketBufPool::new(1);

        let result = tokio::time::timeout(Duration::from_secs(5), recv.recv(&mut pool))
            .await
            .expect("the reader must stop promptly");
        assert_eq!(
            result.err().map(|e| e.kind()),
            Some(io::ErrorKind::UnexpectedEof)
        );
    }
}
