//! Lock-free pacing feedback shared between the engine and Titanium.
//!
//! The engine timer is this feed's only writer: once per tick it publishes the
//! raw per-peer awgtun counters into [`PacingFeed`], and every consumer reads
//! them back without taking a lock, without a syscall, and without a
//! serialization round trip. That matters because this feed is the control
//! loop of the pacer: routing it through the loopback ConnectRPC endpoint (as
//! an earlier revision did) added HTTP framing, a protobuf encode/decode pair,
//! a request task and two socket wakeups per peer per tick - latency that the
//! pacing decision was then blamed for. The engine and Titanium already run in
//! one process (one address space, one runtime), so the natural medium for
//! this feedback is plain shared memory: `AtomicU64`/`AtomicU32` slots, not a
//! network protocol.
//!
//! The feed is a single-producer/multi-reader snapshot buffer with one fixed
//! slot per peer. Each slot is a seqlock over atomics: the writer bumps the
//! slot to an odd sequence number, writes the fields, then bumps it back to
//! even; a reader that observes an odd sequence number, or one that changed
//! while it was reading, skips that slot for this round. Readers therefore
//! never block, and the writer never takes a lock either, which is what keeps
//! the timer tick from serializing against packet sends.
//!
//! `SessionService.GetPeerPacingStats` still exists, but purely as the
//! *external* API for the Android UI: the ConnectRPC listener is read-only,
//! loopback-only and consumes the same feed from another task. It is no longer
//! part of Titanium's control loop. Each consumer also owns its own
//! [`DeltaTracker`], so Titanium's sampling cadence and the UI's polling can
//! never shorten each other's delivery window - under the RPC-derived feed
//! they shared one baseline, and whichever side polled second saw a window
//! that had already been consumed.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{fence, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// One slot per peer; configurations with more peers than this still work,
/// but only the first [`FEED_CAPACITY`] peers are published to the feed (the
/// engine's pacing sample list is built in peer order).
pub(crate) const FEED_CAPACITY: usize = 64;

/// `rtt_ms` sentinel for "no handshake RTT yet": a real RTT of 49.7 days is
/// not a case this engine needs to represent.
const NO_RTT: u32 = u32::MAX;

/// One raw per-peer counter sample, exactly as reported by awgtun's
/// `Tunn::stats()` on an engine timer tick.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct RawPacingSample {
    pub(crate) public_key: [u8; 32],
    pub(crate) endpoint: SocketAddr,
    pub(crate) rx_bytes: u64,
    pub(crate) loss: f32,
    pub(crate) rtt_ms: Option<u32>,
}

/// One seqlock-protected peer slot. Every field is an atomic so the whole
/// structure stays lock-free and allocation-free after construction.
struct Slot {
    sequence: AtomicU64,
    key: [AtomicU64; 4],
    address_hi: AtomicU64,
    address_lo: AtomicU64,
    // The packed address alone cannot distinguish an IPv4 endpoint from a
    // genuine IPv6 endpoint in the IPv4-mapped range (`::ffff:a.b.c.d`), so
    // the family travels with it: consumers key per-endpoint state (the
    // Titanium controller, the RPC view) by the exact `SocketAddr`, and a
    // family flip would orphan the feedback for a peer.
    address_is_ipv4: AtomicU32,
    port: AtomicU32,
    rx_bytes: AtomicU64,
    loss: AtomicU32,
    rtt_ms: AtomicU32,
}

impl Slot {
    fn new() -> Self {
        Self {
            sequence: AtomicU64::new(0),
            key: std::array::from_fn(|_| AtomicU64::new(0)),
            address_hi: AtomicU64::new(0),
            address_lo: AtomicU64::new(0),
            address_is_ipv4: AtomicU32::new(0),
            port: AtomicU32::new(0),
            rx_bytes: AtomicU64::new(0),
            loss: AtomicU32::new(0),
            rtt_ms: AtomicU32::new(NO_RTT),
        }
    }

    /// Overwrite this slot with `sample` (single writer).
    ///
    /// The odd/even sequence dance is the writer half of the seqlock; the
    /// fences keep the field writes inside it, so a reader can tell a torn
    /// read from a complete one without ever waiting for the writer.
    fn write(&self, sample: &RawPacingSample) {
        let sequence = self.sequence.load(Ordering::Relaxed);
        self.sequence
            .store(sequence.wrapping_add(1), Ordering::Relaxed);
        fence(Ordering::Release);

        let key = pack_key(&sample.public_key);
        for (slot, value) in self.key.iter().zip(key) {
            slot.store(value, Ordering::Relaxed);
        }
        let (address_hi, address_lo, address_is_ipv4) = pack_address(sample.endpoint.ip());
        self.address_hi.store(address_hi, Ordering::Relaxed);
        self.address_lo.store(address_lo, Ordering::Relaxed);
        self.address_is_ipv4
            .store(u32::from(address_is_ipv4), Ordering::Relaxed);
        self.port
            .store(u32::from(sample.endpoint.port()), Ordering::Relaxed);
        self.rx_bytes.store(sample.rx_bytes, Ordering::Relaxed);
        self.loss
            .store(sample.loss.to_bits(), Ordering::Relaxed);
        self.rtt_ms
            .store(sample.rtt_ms.unwrap_or(NO_RTT), Ordering::Relaxed);

        fence(Ordering::Release);
        self.sequence
            .store(sequence.wrapping_add(2), Ordering::Relaxed);
    }

    /// Read this slot, or `None` if the writer touched it while we looked.
    fn read(&self) -> Option<RawPacingSample> {
        let sequence = self.sequence.load(Ordering::Acquire);
        if sequence % 2 != 0 {
            return None;
        }

        let key = [
            self.key[0].load(Ordering::Relaxed),
            self.key[1].load(Ordering::Relaxed),
            self.key[2].load(Ordering::Relaxed),
            self.key[3].load(Ordering::Relaxed),
        ];
        let address_hi = self.address_hi.load(Ordering::Relaxed);
        let address_lo = self.address_lo.load(Ordering::Relaxed);
        let address_is_ipv4 = self.address_is_ipv4.load(Ordering::Relaxed);
        let port = self.port.load(Ordering::Relaxed);
        let rx_bytes = self.rx_bytes.load(Ordering::Relaxed);
        let loss = self.loss.load(Ordering::Relaxed);
        let rtt_ms = self.rtt_ms.load(Ordering::Relaxed);

        // Everything above is a plain relaxed read; this fence plus the
        // second sequence read is what makes the set of values a coherent
        // snapshot (Linux's `read_seqcount_retry` in reverse).
        fence(Ordering::Acquire);
        if self.sequence.load(Ordering::Relaxed) != sequence {
            return None;
        }

        Some(RawPacingSample {
            public_key: unpack_key(key),
            endpoint: SocketAddr::new(
                unpack_address(address_hi, address_lo, address_is_ipv4 != 0),
                port as u16,
            ),
            rx_bytes,
            loss: f32::from_bits(loss),
            rtt_ms: (rtt_ms != NO_RTT).then_some(rtt_ms),
        })
    }
}

/// The lock-free feedback buffer backing both Titanium and the external
/// pacing-stats RPC.
pub(crate) struct PacingFeed {
    slots: [Slot; FEED_CAPACITY],
    published: AtomicUsize,
}

impl PacingFeed {
    pub(crate) fn new() -> Self {
        Self {
            slots: std::array::from_fn(|_| Slot::new()),
            published: AtomicUsize::new(0),
        }
    }

    /// Replace the published snapshot. Called by the engine timer task, which
    /// is the feed's single writer.
    pub(crate) fn publish(&self, samples: &[RawPacingSample]) {
        let count = samples.len().min(FEED_CAPACITY);
        for (slot, sample) in self.slots.iter().zip(samples.iter()).take(count) {
            slot.write(sample);
        }
        // Publish the length last: a reader that observes it also observes
        // the slot writes that preceded it (their slots were left stable).
        self.published.store(count, Ordering::Release);
    }

    /// Visit every currently published sample without allocating. Slots that
    /// are being rewritten right now are skipped; they will be picked up on
    /// the next tick.
    pub(crate) fn for_each(&self, mut visit: impl FnMut(RawPacingSample)) {
        let count = self
            .published
            .load(Ordering::Acquire)
            .min(FEED_CAPACITY);
        for slot in &self.slots[..count] {
            if let Some(sample) = slot.read() {
                visit(sample);
            }
        }
    }

    /// Copy the currently published samples into a `Vec`.
    pub(crate) fn samples(&self) -> Vec<RawPacingSample> {
        let mut samples = Vec::with_capacity(FEED_CAPACITY);
        self.for_each(|sample| samples.push(sample));
        samples
    }
}

/// A delivery window derived from two consecutive observations of one peer's
/// cumulative counter.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct PacingDelta {
    pub(crate) endpoint: SocketAddr,
    /// Cumulative received bytes reported by awgtun.
    pub(crate) rx_bytes: u64,
    /// Bytes delivered since the previous observation for this peer.
    pub(crate) delivered_bytes: u64,
    /// Time since the previous observation (zero on the first one).
    pub(crate) elapsed: Duration,
    pub(crate) loss: f32,
    pub(crate) rtt: Option<Duration>,
}

/// Per-consumer delivered/elapsed baseline over the feed.
///
/// Owning one of these per consumer is deliberate: a shared baseline means the
/// fastest poller defines the window everyone else sees, which is exactly the
/// coupling this module removes.
#[derive(Default)]
pub(crate) struct DeltaTracker {
    previous: HashMap<[u8; 32], (u64, Instant)>,
}

impl DeltaTracker {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Derive one peer's window for `now` and advance the baseline to the
    /// counters being observed.
    pub(crate) fn observe(&mut self, sample: &RawPacingSample, now: Instant) -> PacingDelta {
        let (delivered_bytes, elapsed) = match self.previous.get(&sample.public_key) {
            Some(&(previous_rx, previous_at)) => (
                sample.rx_bytes.saturating_sub(previous_rx),
                now.saturating_duration_since(previous_at),
            ),
            None => (0, Duration::ZERO),
        };
        self.previous.insert(sample.public_key, (sample.rx_bytes, now));
        PacingDelta {
            endpoint: sample.endpoint,
            rx_bytes: sample.rx_bytes,
            delivered_bytes,
            elapsed,
            loss: sample.loss,
            rtt: sample.rtt_ms.map(|millis| Duration::from_millis(u64::from(millis))),
        }
    }

    /// Forget peers that are no longer present, so roaming or a replacement
    /// configuration cannot grow the baseline map without bound.
    pub(crate) fn retain(&mut self, active: &HashSet<[u8; 32]>) {
        self.previous.retain(|key, _| active.contains(key));
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.previous.len()
    }
}

fn pack_key(key: &[u8; 32]) -> [u64; 4] {
    std::array::from_fn(|index| {
        let mut chunk = [0u8; 8];
        chunk.copy_from_slice(&key[index * 8..index * 8 + 8]);
        u64::from_le_bytes(chunk)
    })
}

fn unpack_key(key: [u64; 4]) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    for (index, value) in key.iter().enumerate() {
        bytes[index * 8..index * 8 + 8].copy_from_slice(&value.to_le_bytes());
    }
    bytes
}

/// Pack an IP address into two atomics in one canonical 16-byte form: IPv4
/// endpoints are stored IPv4-mapped, so a single pair of fields covers both
/// families and a roaming peer keeps its identity when the family changes.
/// The family is returned alongside: the packed bytes alone cannot tell an
/// IPv4 endpoint from a genuine IPv6 endpoint in the IPv4-mapped range, and
/// unpacking those as IPv4 would change the `SocketAddr` consumers key on.
fn pack_address(address: IpAddr) -> (u64, u64, bool) {
    let (octets, is_ipv4) = match address {
        IpAddr::V4(address) => (address.to_ipv6_mapped().octets(), true),
        IpAddr::V6(address) => (address.octets(), false),
    };
    let mut hi = [0u8; 8];
    hi.copy_from_slice(&octets[..8]);
    let mut lo = [0u8; 8];
    lo.copy_from_slice(&octets[8..]);
    (u64::from_le_bytes(hi), u64::from_le_bytes(lo), is_ipv4)
}

fn unpack_address(hi: u64, lo: u64, is_ipv4: bool) -> IpAddr {
    let mut octets = [0u8; 16];
    octets[..8].copy_from_slice(&hi.to_le_bytes());
    octets[8..].copy_from_slice(&lo.to_le_bytes());
    if is_ipv4 {
        let mut address = [0u8; 4];
        address.copy_from_slice(&octets[12..]);
        IpAddr::V4(Ipv4Addr::from(address))
    } else {
        IpAddr::V6(Ipv6Addr::from(octets))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(key: u8, rx_bytes: u64, rtt_ms: Option<u32>) -> RawPacingSample {
        RawPacingSample {
            public_key: [key; 32],
            endpoint: SocketAddr::new(IpAddr::V6("2001:db8::1".parse().unwrap()), 51820),
            rx_bytes,
            loss: 0.125,
            rtt_ms,
        }
    }

    #[test]
    fn feed_round_trips_samples_without_locking() {
        let feed = PacingFeed::new();
        let samples = [sample(1, 1_000, Some(20)), sample(2, 2_000, None)];
        feed.publish(&samples);

        let published = feed.samples();
        assert_eq!(published.len(), 2);
        assert_eq!(published[0], samples[0]);
        assert_eq!(published[1], samples[1]);
        // An unknown RTT survives the sentinel encoding as `None`.
        assert_eq!(published[1].rtt_ms, None);
    }

    #[test]
    fn ipv4_endpoints_survive_the_packed_address() {
        let feed = PacingFeed::new();
        let sample = RawPacingSample {
            public_key: [7; 32],
            endpoint: "192.0.2.10:1234".parse().unwrap(),
            rx_bytes: 42,
            loss: 0.0,
            rtt_ms: Some(7),
        };
        feed.publish(&[sample]);

        let published = feed.samples();
        assert_eq!(published.len(), 1);
        assert_eq!(published[0].endpoint, sample.endpoint);
        assert!(published[0].endpoint.is_ipv4());
    }

    #[test]
    fn ipv4_mapped_ipv6_endpoints_keep_their_family() {
        // A genuine IPv6 endpoint in the IPv4-mapped range packs to the
        // same bytes as the IPv4 endpoint. Without the family tag it would
        // unpack as IPv4, and the `SocketAddr` Titanium keys its per-peer
        // controller on would no longer match the peer's real endpoint.
        let feed = PacingFeed::new();
        let sample = RawPacingSample {
            public_key: [7; 32],
            endpoint: "[::ffff:192.0.2.10]:1234".parse().unwrap(),
            rx_bytes: 42,
            loss: 0.0,
            rtt_ms: Some(7),
        };
        feed.publish(&[sample]);

        let published = feed.samples();
        assert_eq!(published.len(), 1);
        assert_eq!(published[0].endpoint, sample.endpoint);
        assert!(published[0].endpoint.is_ipv6());
    }

    #[test]
    fn publishing_a_shorter_list_hides_the_old_tail() {
        let feed = PacingFeed::new();
        feed.publish(&[sample(1, 1, None), sample(2, 2, None)]);
        feed.publish(&[sample(3, 3, None)]);

        let published = feed.samples();
        assert_eq!(published.len(), 1);
        assert_eq!(published[0].public_key, [3; 32]);
    }

    #[test]
    fn publishing_more_peers_than_capacity_truncates() {
        let feed = PacingFeed::new();
        let samples: Vec<_> = (0..FEED_CAPACITY as u16 + 8)
            .map(|index| sample(index as u8, u64::from(index), None))
            .collect();
        feed.publish(&samples);

        assert_eq!(feed.samples().len(), FEED_CAPACITY);
    }

    #[test]
    fn delta_tracker_reports_the_window_since_its_own_previous_call() {
        let feed = PacingFeed::new();
        let mut first = DeltaTracker::new();
        let mut second = DeltaTracker::new();
        let t0 = Instant::now();
        feed.publish(&[sample(1, 1_000, Some(20))]);

        let initial = first.observe(&feed.samples()[0], t0);
        // The first observation only establishes the baseline.
        assert_eq!(initial.delivered_bytes, 0);
        assert_eq!(initial.elapsed, Duration::ZERO);
        assert_eq!(initial.rx_bytes, 1_000);
        assert_eq!(initial.rtt, Some(Duration::from_millis(20)));
        assert_eq!(initial.loss, 0.125);

        feed.publish(&[sample(1, 3_000, Some(20))]);
        let sample = feed.samples()[0];

        // Two consumers of the same feed keep independent baselines: the
        // slower one still sees the whole window, which is what makes the UI
        // poller unable to shorten Titanium's sample.
        let fast = first.observe(&sample, t0 + Duration::from_millis(100));
        assert_eq!(fast.delivered_bytes, 2_000);
        assert_eq!(fast.elapsed, Duration::from_millis(100));

        let slow = second.observe(&sample, t0 + Duration::from_millis(900));
        assert_eq!(slow.delivered_bytes, 0);
        assert_eq!(slow.elapsed, Duration::ZERO);
    }

    #[test]
    fn delta_tracker_forgets_peers_that_are_gone() {
        let feed = PacingFeed::new();
        let mut tracker = DeltaTracker::new();
        let t0 = Instant::now();
        feed.publish(&[sample(1, 1, None), sample(2, 2, None)]);
        for entry in feed.samples() {
            let _ = tracker.observe(&entry, t0);
        }
        assert_eq!(tracker.len(), 2);

        let mut active = HashSet::new();
        active.insert([1u8; 32]);
        tracker.retain(&active);
        assert_eq!(tracker.len(), 1);
    }
}
