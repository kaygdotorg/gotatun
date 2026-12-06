// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// SPDX-License-Identifier: MPL-2.0

//! An idle-gated spin before a runtime worker thread parks, for lower latency on an idle
//! tunnel (#260).
//!
//! Why: on an idle tunnel each echo crosses between the engine and the local application
//! several times. When the engine's worker has just parked, the application's next write
//! wakes it, and the kernel puts the woken thread on an idle sibling CPU. On a virtual
//! machine a wake to an idle vCPU costs about 7 µs to 25 µs, and an idle echo takes about
//! three to five of them. If the worker keeps running for a short time instead, the next
//! packet finds a thread that is already running. No wake happens, and the receive work
//! stays on the CPU where the packet arrived. Measured on #260 (J1851 e2): idle round trip
//! about 23 µs shorter, no change under load, no new wakes at true idle.
//!
//! The gate: a worker spins only before the first park after a packet woke it from a
//! quiet sleep (at least `idle` long, with a registered descriptor readable at the wake).
//! - Under load the sleeps are short, so nothing spins and no readiness check runs.
//! - At true idle the wakes are timers with no readable descriptor, so nothing spins.
//! - What is left: up to one `budget` of CPU per packet that arrives after a quiet gap.
//!
//! The back-off (#260, J1910): a one-way sparse stream (no reply) never ends a spin with work,
//! so every packet would cost a full budget on both endpoints, up to about 19 % of a core
//! near 780 packets per second. So after [`BACKOFF_AFTER`] spins in a row that ran out of
//! budget, no new spin is armed. A spin that ends with work re-arms it, and so does a sleep
//! of at least [`BACKOFF_REARM`]. While backed off, one probe spin may run per
//! [`BACKOFF_REARM`], so that echo traffic that starts during a one-way stream re-arms it.
//! An echo ends its spins with work (the reply), so it never backs off.
//!
//! How to use:
//! 1. Build the runtime with [`ParkSpin::install`]. Without it nothing spins, and the rest
//!    of this module costs one registry entry per descriptor.
//! 2. Register every descriptor whose readiness should end a spin with a [`Registration`].
//!    The UDP socket and the TUN device of this crate register themselves. An embedder with
//!    its own TUN registers that descriptor.
//! 3. The parallel crypto workers record finished runs, so a spin also stops for them.
//!
//! Invariants:
//! - The spin never consumes an event. It only checks readiness with a zero-timeout
//!   `poll(2)` and then returns, so the runtime's own park still sees every event.
//! - At most one thread in the process spins at a time. Another thread that wants to park
//!   parks at once, so the CPU cost is bounded by one thread times the budget.
//! - Spinning delays a due timer by at most the budget, which is capped at 1 ms.
//! - The registry and the spin state are process-wide. Several runtimes may install the
//!   spin; they share one spinner and one descriptor set.

use std::cell::Cell;
use std::os::fd::{AsRawFd, BorrowedFd, RawFd};
use std::sync::OnceLock;
use std::sync::RwLock;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Most descriptors one spin checks. A device has one UDP socket per address family and
/// one TUN device, so eight leaves room for a rebind while the old socket still exists.
/// Descriptors past the eighth are still registered but not checked.
const MAX_FDS: usize = 8;

/// Largest accepted spin budget, so that a bad value cannot hold off timers for long.
pub const MAX_BUDGET: Duration = Duration::from_millis(1);

/// Largest accepted quiet threshold for the idle gate.
pub const MAX_IDLE: Duration = Duration::from_secs(1);

/// Descriptors whose readiness ends a spin.
static FDS: RwLock<Vec<RawFd>> = RwLock::new(Vec::new());

/// Set once any runtime installs the spin. Until then [`note_work`] does no shared write.
static ENABLED: AtomicBool = AtomicBool::new(false);

/// Counts finished crypto runs while the spin is installed. A change during a spin means a
/// result is waiting.
static WORK: AtomicU64 = AtomicU64::new(0);

/// Set while one thread spins.
static SPINNER: AtomicBool = AtomicBool::new(false);

/// Spins in a row that ran out of budget after which the spin backs off.
pub const BACKOFF_AFTER: u32 = 8;

/// A sleep at least this long re-arms a backed-off spin; while backed off, one probe spin may
/// run per this interval.
pub const BACKOFF_REARM: Duration = Duration::from_secs(1);

/// The process-wide back-off state, shared like the spinner.
static BACKOFF: Backoff = Backoff::new();

/// Number of spins that actually ran (won [`SPINNER`]), for tests.
#[cfg(test)]
static SPINS: AtomicU64 = AtomicU64::new(0);

/// Tests only: when set, spins and readiness checks look only at these descriptors and
/// ignore the crypto work counter, so that sockets and crypto workers of other tests running
/// in the same process cannot change a test's outcome.
#[cfg(test)]
static ISOLATE: RwLock<Option<Vec<RawFd>>> = RwLock::new(None);

/// Monotonic nanoseconds since the first call in this process, as a plain number that fits
/// an atomic.
fn now_ns() -> u64 {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    u64::try_from(EPOCH.get_or_init(Instant::now).elapsed().as_nanos()).unwrap_or(u64::MAX)
}

/// Counts spins that ran out of budget in a row, and when the last spin ran, to decide
/// whether a packet that woke a quiet runtime may arm a spin (see the module docs).
///
/// Relaxed atomics are enough: only one thread spins at a time, and a stale read only shifts
/// the back-off by one spin.
struct Backoff {
    /// Spins in a row that ran out of budget, capped at [`BACKOFF_AFTER`].
    wasted: AtomicU32,
    /// [`now_ns`] when the last spin ended.
    last_spin: AtomicU64,
}

impl Backoff {
    const fn new() -> Self {
        Self {
            wasted: AtomicU32::new(0),
            last_spin: AtomicU64::new(0),
        }
    }

    /// Whether a wake at `now` (ns) after a sleep of `slept` may arm a spin. A sleep of at
    /// least [`BACKOFF_REARM`] resets the back-off.
    fn allow(&self, now: u64, slept: Duration) -> bool {
        if slept >= BACKOFF_REARM {
            self.wasted.store(0, Ordering::Relaxed);
            return true;
        }
        if self.wasted.load(Ordering::Relaxed) < BACKOFF_AFTER {
            return true;
        }
        let since = now.saturating_sub(self.last_spin.load(Ordering::Relaxed));
        since >= BACKOFF_REARM.as_nanos() as u64
    }

    /// Record how a spin that ended at `now` (ns) went: `woke` when work arrived.
    fn record(&self, now: u64, woke: bool) {
        self.last_spin.store(now, Ordering::Relaxed);
        if woke {
            self.wasted.store(0, Ordering::Relaxed);
        } else {
            let wasted = self.wasted.load(Ordering::Relaxed);
            self.wasted
                .store((wasted + 1).min(BACKOFF_AFTER), Ordering::Relaxed);
        }
    }
}

std::thread_local! {
    /// When this worker last entered its park, after any spin.
    static PARK_START: Cell<Option<Instant>> = const { Cell::new(None) };
    /// Whether this worker's next park spins (set by the idle gate on unpark).
    static ARMED: Cell<bool> = const { Cell::new(false) };
}

/// Settings for the idle-gated spin: how long a worker may spin, and how long a sleep must
/// be before a packet that ends it arms a spin.
///
/// Create it with [`ParkSpin::new`] and pass it to [`ParkSpin::install`] while you build the
/// tokio runtime. The library reads no environment variables; the embedder picks the values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParkSpin {
    budget: Duration,
    idle: Duration,
}

impl ParkSpin {
    /// Make the settings. `budget` is the longest one spin runs, capped at [`MAX_BUDGET`];
    /// zero turns the spin off. `idle` is the shortest sleep after which a packet arms a
    /// spin, capped at [`MAX_IDLE`]. The values #260 measured are 250 µs and 1 ms.
    pub fn new(budget: Duration, idle: Duration) -> Self {
        Self {
            budget: budget.min(MAX_BUDGET),
            idle: idle.min(MAX_IDLE),
        }
    }

    /// The spin budget after the cap.
    pub fn budget(&self) -> Duration {
        self.budget
    }

    /// The quiet threshold after the cap.
    pub fn idle(&self) -> Duration {
        self.idle
    }

    /// Install the spin on a runtime that is being built.
    ///
    /// This sets the builder's `on_thread_park` and `on_thread_unpark` hooks and replaces any
    /// hooks set before. With a zero budget it does nothing. Install it only on a runtime with
    /// at least two workers: with one, the spin runs on the only CPU that the local
    /// application may need to answer.
    pub fn install(self, builder: &mut tokio::runtime::Builder) {
        if self.budget.is_zero() {
            return;
        }
        ENABLED.store(true, Ordering::Relaxed);
        builder.on_thread_park(move || before_park(self));
        builder.on_thread_unpark(move || after_unpark(self));
    }
}

/// Keeps one descriptor in the set that ends a spin, for as long as it lives.
///
/// Hold it next to the object that owns the descriptor and drop it before the descriptor
/// closes (declare it first in the struct; fields drop in declaration order). If a
/// registration outlives its descriptor anyway, nothing unsafe happens: a spin only polls the
/// number for readiness and never reads from it, so a reused number can at worst end one spin
/// early. That is why [`Registration::new`] is safe.
#[derive(Debug)]
pub struct Registration(RawFd);

impl Registration {
    /// Add `fd` to the set. Keep the descriptor open while the registration lives.
    pub fn new(fd: BorrowedFd<'_>) -> Self {
        let fd = fd.as_raw_fd();
        FDS.write().unwrap_or_else(|e| e.into_inner()).push(fd);
        Self(fd)
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        let mut fds = FDS.write().unwrap_or_else(|e| e.into_inner());
        if let Some(i) = fds.iter().position(|&fd| fd == self.0) {
            fds.swap_remove(i);
        }
    }
}

/// Record that a crypto run finished, so that a spinning worker stops and handles it. Call it
/// after the result is sent. Without an installed spin it only reads one flag.
#[cfg(feature = "device")]
#[inline]
pub(crate) fn note_work() {
    if ENABLED.load(Ordering::Relaxed) {
        WORK.fetch_add(1, Ordering::Release);
    }
}

/// The `on_thread_park` hook: spin if the idle gate armed this park, then note when the park
/// starts, for the gate in [`after_unpark`].
fn before_park(config: ParkSpin) {
    if ARMED.with(|armed| armed.replace(false)) {
        spin(config.budget);
    }
    PARK_START.with(|start| start.set(Some(Instant::now())));
}

/// The `on_thread_unpark` hook: arm the next park's spin when the sleep lasted at least
/// `idle` and a registered descriptor is readable, that is, a packet woke a quiet runtime.
fn after_unpark(config: ParkSpin) {
    let Some(start) = PARK_START.with(|start| start.take()) else {
        return;
    };
    let slept = start.elapsed();
    if slept >= config.idle && any_ready() && BACKOFF.allow(now_ns(), slept) {
        ARMED.with(|armed| armed.set(true));
    }
}

/// Take a snapshot of the registered descriptors for `poll(2)`. Returns the array and the
/// number of entries in use.
fn snapshot() -> ([libc::pollfd; MAX_FDS], usize) {
    let mut pollfds = [libc::pollfd {
        fd: -1,
        events: 0,
        revents: 0,
    }; MAX_FDS];
    #[cfg(test)]
    if let Some(only) = ISOLATE.read().unwrap_or_else(|e| e.into_inner()).as_ref() {
        for (slot, &fd) in pollfds.iter_mut().zip(only.iter()) {
            *slot = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
        }
        return (pollfds, only.len().min(MAX_FDS));
    }
    let fds = FDS.read().unwrap_or_else(|e| e.into_inner());
    for (slot, &fd) in pollfds.iter_mut().zip(fds.iter()) {
        *slot = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
    }
    (pollfds, fds.len().min(MAX_FDS))
}

/// Check once, without waiting, whether any entry of `pollfds` is ready.
fn poll_ready(pollfds: &mut [libc::pollfd; MAX_FDS], count: usize) -> bool {
    // SAFETY: `pollfds` is a valid array of at least `count` entries that lives for the
    // whole call, and a zero timeout makes the call return at once. A descriptor that
    // closed since the snapshot only reports POLLNVAL, which counts as ready.
    unsafe { libc::poll(pollfds.as_mut_ptr(), count as libc::nfds_t, 0) > 0 }
}

/// Whether any registered descriptor is readable right now.
fn any_ready() -> bool {
    let (mut pollfds, count) = snapshot();
    poll_ready(&mut pollfds, count)
}

/// The spin itself. Returns true when it stopped because work arrived, false when the
/// budget ran out or another thread was spinning.
fn spin(budget: Duration) -> bool {
    if SPINNER.swap(true, Ordering::Acquire) {
        return false;
    }
    #[cfg(test)]
    SPINS.fetch_add(1, Ordering::Relaxed);
    let (mut pollfds, count) = snapshot();
    #[cfg(test)]
    let isolated = AtomicU64::new(0);
    #[cfg(test)]
    let work = if ISOLATE.read().unwrap_or_else(|e| e.into_inner()).is_some() {
        &isolated
    } else {
        &WORK
    };
    #[cfg(not(test))]
    let work = &WORK;
    let woke = spin_on(budget, &mut pollfds, count, work);
    BACKOFF.record(now_ns(), woke);
    SPINNER.store(false, Ordering::Release);
    woke
}

/// Spin on the first `count` entries of `pollfds` until one is ready, `work` changes (a
/// crypto run finished), or `budget` runs out. Returns true when work arrived. Split from
/// [`spin`] so tests can pass their own descriptors and counter instead of the process-wide
/// ones, which other tests running at the same time also touch.
fn spin_on(
    budget: Duration,
    pollfds: &mut [libc::pollfd; MAX_FDS],
    count: usize,
    work: &AtomicU64,
) -> bool {
    let seen = work.load(Ordering::Acquire);
    let start = Instant::now();
    loop {
        if poll_ready(pollfds, count) || work.load(Ordering::Acquire) != seen {
            return true;
        }
        if start.elapsed() >= budget {
            return false;
        }
        std::hint::spin_loop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::UdpSocket;
    use std::os::fd::AsFd;
    use std::sync::Mutex;

    /// The spin state is process-wide, so tests that use it run one at a time.
    static SERIAL: Mutex<()> = Mutex::new(());

    #[test]
    fn new_caps_both_values() {
        let config = ParkSpin::new(Duration::from_secs(5), Duration::from_secs(60));
        assert_eq!(config.budget(), MAX_BUDGET);
        assert_eq!(config.idle(), MAX_IDLE);
        let config = ParkSpin::new(Duration::from_micros(250), Duration::from_millis(1));
        assert_eq!(config.budget(), Duration::from_micros(250));
        assert_eq!(config.idle(), Duration::from_millis(1));
    }

    /// A poll set that holds only `fd`, so a test does not depend on other tests' sockets in
    /// the process-wide registry.
    fn only(fd: &UdpSocket) -> [libc::pollfd; MAX_FDS] {
        let mut pollfds = [libc::pollfd {
            fd: -1,
            events: 0,
            revents: 0,
        }; MAX_FDS];
        pollfds[0] = libc::pollfd {
            fd: fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        pollfds
    }

    #[test]
    fn idle_spin_runs_out_of_budget() {
        let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        let start = Instant::now();
        let work = AtomicU64::new(0);
        assert!(!spin_on(
            Duration::from_micros(300),
            &mut only(&rx),
            1,
            &work
        ));
        assert!(start.elapsed() >= Duration::from_micros(300));
    }

    #[test]
    fn ready_socket_ends_spin_without_consuming() {
        let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        tx.send_to(b"x", rx.local_addr().unwrap()).unwrap();
        let work = AtomicU64::new(0);
        let start = Instant::now();
        while !spin_on(MAX_BUDGET, &mut only(&rx), 1, &work) {
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "datagram never became ready"
            );
        }
        let mut buf = [0u8; 4];
        rx.set_nonblocking(true).unwrap();
        assert_eq!(
            rx.recv(&mut buf).unwrap(),
            1,
            "the spin must not consume the datagram"
        );
    }

    #[test]
    fn registration_lives_as_long_as_its_value() {
        let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        let registration = Registration::new(rx.as_fd());
        assert!(FDS.read().unwrap().contains(&rx.as_raw_fd()));
        drop(registration);
        assert!(!FDS.read().unwrap().contains(&rx.as_raw_fd()));
    }

    #[test]
    fn finished_crypto_run_ends_spin() {
        let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        let work = std::sync::Arc::new(AtomicU64::new(0));
        let done = std::sync::Arc::new(AtomicBool::new(false));
        // The waker keeps finishing "runs" until the spinner has seen one: a single
        // increment could land between two spins and never be seen.
        let waker = std::thread::spawn({
            let (work, done) = (work.clone(), done.clone());
            move || {
                while !done.load(Ordering::Acquire) {
                    // sleep: spaces the runs so that most land inside a spin.
                    std::thread::sleep(Duration::from_micros(200));
                    work.fetch_add(1, Ordering::Release);
                }
            }
        });
        let start = Instant::now();
        let mut woke = false;
        while !woke && start.elapsed() < Duration::from_secs(5) {
            woke = spin_on(MAX_BUDGET, &mut only(&rx), 1, &work);
        }
        done.store(true, Ordering::Release);
        waker.join().unwrap();
        assert!(woke);
    }

    #[test]
    fn readiness_check_sees_a_waiting_datagram() {
        let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        tx.send_to(b"x", rx.local_addr().unwrap()).unwrap();
        let start = Instant::now();
        while !poll_ready(&mut only(&rx), 1) {
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "datagram never became ready"
            );
        }
    }

    #[test]
    fn second_spinner_returns_at_once() {
        let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        SPINNER.store(true, Ordering::SeqCst);
        let start = Instant::now();
        assert!(!spin(MAX_BUDGET));
        assert!(start.elapsed() < MAX_BUDGET);
        SPINNER.store(false, Ordering::SeqCst);
    }

    /// Wait until `SPINS` has not changed for `quiet`, so a test starts from a still runtime.
    fn settle(quiet: Duration) -> u64 {
        let mut last = SPINS.load(Ordering::SeqCst);
        loop {
            // sleep: the runtime must stay still for `quiet` before the count is trusted.
            std::thread::sleep(quiet);
            let now = SPINS.load(Ordering::SeqCst);
            if now == last {
                return now;
            }
            last = now;
        }
    }

    /// A two-worker runtime with the spin installed (250 µs, 1 ms) and a task that reads one
    /// registered UDP socket. Spins look only at that socket (see [`ISOLATE`]), and the
    /// back-off starts clear. Holds [`SERIAL`] for its whole life.
    struct Fixture {
        runtime: Option<tokio::runtime::Runtime>,
        tx: UdpSocket,
        target: std::net::SocketAddr,
        received: std::sync::mpsc::Receiver<usize>,
        _registration: Registration,
        _serial: std::sync::MutexGuard<'static, ()>,
    }

    impl Fixture {
        fn new() -> Self {
            let serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
            let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
            let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
            let target = rx.local_addr().unwrap();
            rx.set_nonblocking(true).unwrap();
            *ISOLATE.write().unwrap() = Some(vec![rx.as_raw_fd()]);
            BACKOFF.wasted.store(0, Ordering::SeqCst);
            BACKOFF.last_spin.store(0, Ordering::SeqCst);
            let registration = Registration::new(rx.as_fd());
            let mut builder = tokio::runtime::Builder::new_multi_thread();
            builder.worker_threads(2).enable_all();
            ParkSpin::new(Duration::from_micros(250), Duration::from_millis(1))
                .install(&mut builder);
            let runtime = builder.build().unwrap();
            let (got, received) = std::sync::mpsc::channel::<usize>();
            runtime.spawn(async move {
                let rx = tokio::net::UdpSocket::from_std(rx).unwrap();
                let mut buf = [0u8; 64];
                loop {
                    let n = rx.recv(&mut buf).await.unwrap();
                    if got.send(n).is_err() {
                        return;
                    }
                }
            });
            Self {
                runtime: Some(runtime),
                tx,
                target,
                received,
                _registration: registration,
                _serial: serial,
            }
        }

        /// Send one datagram and wait until the runtime task has read it.
        fn packet(&self) {
            self.tx.send_to(b"x", self.target).unwrap();
            self.received.recv_timeout(Duration::from_secs(5)).unwrap();
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            drop(self.runtime.take());
            *ISOLATE.write().unwrap_or_else(|e| e.into_inner()) = None;
        }
    }

    /// On a two-worker runtime with the spin installed, one datagram that ends a quiet sleep
    /// arms exactly one spin, and a back-to-back burst that follows right after arms none
    /// beyond the burst's own first packet.
    #[test]
    fn one_packet_after_idle_arms_exactly_one_spin() {
        let fixture = Fixture::new();
        let before = settle(Duration::from_millis(50));
        fixture.packet();
        let after = settle(Duration::from_millis(50));
        assert_eq!(after - before, 1, "one packet after idle must arm one spin");

        for _ in 0..64 {
            fixture.tx.send_to(b"burst", fixture.target).unwrap();
        }
        for _ in 0..64 {
            fixture
                .received
                .recv_timeout(Duration::from_secs(5))
                .unwrap();
        }
        let burst = settle(Duration::from_millis(50)) - after;
        assert!(burst <= 1, "a burst armed {burst} spins");
    }

    /// A one-way stream with gaps longer than the idle threshold (nothing ends a spin with
    /// work) runs exactly [`BACKOFF_AFTER`] spins, then none. A packet after a sleep of
    /// [`BACKOFF_REARM`] spins again.
    #[test]
    fn one_way_stream_backs_off() {
        let fixture = Fixture::new();
        let before = settle(Duration::from_millis(50));
        for _ in 0..3 * BACKOFF_AFTER {
            fixture.packet();
            // sleep: a gap of more than the 1 ms idle threshold, so every packet could arm.
            std::thread::sleep(Duration::from_millis(5));
        }
        let streamed = settle(Duration::from_millis(50)) - before;
        assert_eq!(
            streamed,
            u64::from(BACKOFF_AFTER),
            "spins before the back-off"
        );

        // sleep: a real idle period re-arms the spin.
        std::thread::sleep(BACKOFF_REARM + Duration::from_millis(100));
        fixture.packet();
        let rearmed = settle(Duration::from_millis(50)) - before - streamed;
        assert_eq!(rearmed, 1, "a packet after a long sleep must spin again");
    }

    const MS: u64 = 1_000_000;
    const SHORT: Duration = Duration::from_millis(5);

    #[test]
    fn backoff_blocks_after_wasted_spins_and_work_rearms() {
        let backoff = Backoff::new();
        let mut now = 10 * MS;
        for _ in 0..BACKOFF_AFTER {
            assert!(backoff.allow(now, SHORT));
            backoff.record(now, false);
            now += 5 * MS;
        }
        assert!(
            !backoff.allow(now, SHORT),
            "backed off after the wasted spins"
        );
        // A probe after the re-arm interval may run; it wastes again, so the next is blocked.
        now += BACKOFF_REARM.as_nanos() as u64;
        assert!(backoff.allow(now, SHORT), "one probe per interval");
        backoff.record(now, false);
        assert!(!backoff.allow(now + 5 * MS, SHORT));
        // A probe that ends with work re-arms fully.
        now += BACKOFF_REARM.as_nanos() as u64;
        assert!(backoff.allow(now, SHORT));
        backoff.record(now, true);
        assert!(backoff.allow(now + 5 * MS, SHORT));
    }

    #[test]
    fn backoff_mixed_spins_never_block() {
        let backoff = Backoff::new();
        let mut now = 10 * MS;
        for i in 0..10 * BACKOFF_AFTER {
            assert!(backoff.allow(now, SHORT), "spin {i} must be allowed");
            // An echo with stray pure acknowledgements: every other spin finds work.
            backoff.record(now, i % 2 == 0);
            now += 5 * MS;
        }
    }

    #[test]
    fn backoff_long_sleep_rearms() {
        let backoff = Backoff::new();
        let now = 10 * MS;
        for _ in 0..BACKOFF_AFTER {
            backoff.record(now, false);
        }
        assert!(!backoff.allow(now + MS, SHORT));
        assert!(backoff.allow(now + 2 * MS, BACKOFF_REARM));
        assert!(
            backoff.allow(now + 3 * MS, SHORT),
            "the long sleep cleared the count"
        );
    }
}
