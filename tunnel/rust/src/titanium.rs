//! Titanium: per-endpoint, BBR-inspired pacing for the UDP send path.
//!
//! No ACK clock exists here, so the model is fed by delivery samples, RTT
//! (handshake + opportunistic inbound pairing) and loss from
//! [`crate::pacing::PacingFeed`]. Rates use integer gains; the bandwidth
//! filter is a monotonic-queue windowed max, so the hot paths — `reserve`
//! per packet, `tick`/`pump` per timer tick — do no scanning and at most
//! one u64 division.

use crate::pacing::{DeltaTracker, PacingFeed};
use parking_lot::Mutex;
use std::collections::{HashSet, VecDeque};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

const INITIAL_BANDWIDTH_BPS: u64 = 20_000_000;
const MIN_BANDWIDTH_BPS: u64 = 1_000_000;
const MAX_BANDWIDTH_BPS: u64 = 1_000_000_000;
const INITIAL_CWND_BYTES: u64 = 128 * 1024;
const MIN_CWND_BYTES: u64 = 4 * 1280;
const MAX_CWND_BYTES: u64 = 4 * 1024 * 1024;
const NS_PER_SEC: u64 = 1_000_000_000;
const ROUND_DURATION: Duration = Duration::from_millis(100);
const MAX_ROUND_DURATION: Duration = Duration::from_secs(1);
const BW_FILTER_WINDOW: Duration = Duration::from_secs(10);
const MIN_RTT_WINDOW: Duration = Duration::from_secs(10);
const PROBE_RTT_DURATION: Duration = Duration::from_millis(200);
const QUEUEING_RTT_MARGIN: Duration = Duration::from_millis(10);
const PEER_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const MIN_DELIVERY_SAMPLE_BYTES: u64 = 8 * 1024;
const INBOUND_RTT_HORIZON: Duration = Duration::from_secs(1);
const MIN_INBOUND_RTT_SAMPLE: Duration = Duration::from_micros(500);
const INBOUND_RTT_QUIET_FLOOR: Duration = Duration::from_millis(100);
const INBOUND_RTT_CONFIRMATIONS: u32 = 3;
const STARTUP_QUEUE_ROUNDS: u32 = 2;
const STARTUP_MAX_DURATION: Duration = Duration::from_secs(2);
const LOSS_THRESHOLD: f64 = 0.02;
const PACING_QUANTUM_TIME: Duration = Duration::from_millis(5);
const PACING_MAX_BURST_BYTES: u64 = 128 * 1024;

// Integer gain ratios (num, den). Startup pacing 2.77 ≈ 4·ln2 (BBRv3),
// startup cwnd 2.89 ≈ 2/ln2, ProbeBW cycle 1.25/0.75 then 1.0 (BBR shape).
const STARTUP_PACING_GAIN: (u64, u64) = (277, 100);
const STARTUP_CWND_GAIN: (u64, u64) = (289, 100);
const PROBE_GAINS: [(u64, u64); 8] = [
    (5, 4),
    (3, 4),
    (1, 1),
    (1, 1),
    (1, 1),
    (1, 1),
    (1, 1),
    (1, 1),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TitaniumState {
    Startup,
    Drain,
    ProbeBw,
    ProbeRtt,
}

pub(crate) struct TitaniumController {
    state: TitaniumState,
    bottleneck_bps: u64,
    pacing_bps: u64,
    cwnd_bytes: u64,
    quantum: Duration,
    min_rtt: Option<Duration>,
    min_rtt_updated: Instant,
    last_rtt: Option<Duration>,
    /// Monotonic decreasing queue of `(instant, bps)`; the front is the
    /// windowed max. Insert/prune are amortised O(1), no rescans.
    bw_max: VecDeque<(Instant, u64)>,
    probe_rtt_min_rtt: Option<Duration>,
    last_backoff_at: Option<Instant>,
    last_round: Instant,
    last_round_rate: u64,
    startup_low_rounds: u32,
    probe_cycle: usize,
    probe_rtt_until: Option<Instant>,
    next_send: Option<Instant>,
    outbound_at: Option<Instant>,
    last_inbound_at: Option<Instant>,
    low_rtt_samples: u32,
    startup_queue_rounds: u32,
    startup_started: Instant,
}

impl TitaniumController {
    pub(crate) fn new(now: Instant) -> Self {
        let mut bw_max = VecDeque::with_capacity(16);
        bw_max.push_back((now, INITIAL_BANDWIDTH_BPS));
        let mut controller = Self {
            state: TitaniumState::Startup,
            bottleneck_bps: INITIAL_BANDWIDTH_BPS,
            pacing_bps: INITIAL_BANDWIDTH_BPS,
            cwnd_bytes: INITIAL_CWND_BYTES,
            quantum: Duration::ZERO,
            min_rtt: None,
            min_rtt_updated: now,
            last_rtt: None,
            bw_max,
            probe_rtt_min_rtt: None,
            last_backoff_at: None,
            last_round: now,
            last_round_rate: INITIAL_BANDWIDTH_BPS,
            startup_low_rounds: 0,
            probe_cycle: 0,
            probe_rtt_until: None,
            next_send: None,
            outbound_at: None,
            last_inbound_at: None,
            low_rtt_samples: 0,
            startup_queue_rounds: 0,
            startup_started: now,
        };
        controller.update_rates();
        controller
    }

    pub(crate) fn on_delivery(
        &mut self,
        delivered_bytes: u64,
        elapsed: Duration,
        rtt: Option<Duration>,
        now: Instant,
    ) {
        if delivered_bytes == 0 || elapsed.is_zero() {
            return;
        }
        let sample_bps = ((delivered_bytes as u128)
            .saturating_mul(8)
            .saturating_mul(NS_PER_SEC as u128)
            / elapsed.as_nanos().max(1))
        .min(MAX_BANDWIDTH_BPS as u128) as u64;

        if delivered_bytes >= MIN_DELIVERY_SAMPLE_BYTES {
            self.prune_bw(now);
            while self.bw_max.back().is_some_and(|&(_, bps)| bps <= sample_bps) {
                self.bw_max.pop_back();
            }
            self.bw_max.push_back((now, sample_bps));
            self.recompute_bottleneck();
        }
        if let Some(rtt) = rtt {
            self.on_rtt(rtt, now);
        }
        self.update_rates();
    }

    pub(crate) fn on_rtt(&mut self, rtt: Duration, now: Instant) {
        if rtt.is_zero() {
            return;
        }
        let is_new_sample = self.last_rtt != Some(rtt);
        self.last_rtt = Some(rtt);

        if self.state == TitaniumState::ProbeRtt {
            self.probe_rtt_min_rtt = Some(match self.probe_rtt_min_rtt {
                Some(minimum) => minimum.min(rtt),
                None => rtt,
            });
        }
        // Only a lower sample refreshes min_rtt (and its expiry stamp);
        // expiry itself is handled by tick entering ProbeRtt.
        if self.min_rtt.is_none_or(|minimum| rtt < minimum) {
            self.min_rtt = Some(rtt);
            self.min_rtt_updated = now;
        }
        if is_new_sample {
            if let Some(minimum) = self.min_rtt {
                // Queueing: rtt > 2*min + margin, at most once per round.
                let queued = rtt.as_nanos() > minimum.as_nanos() * 2 + QUEUEING_RTT_MARGIN.as_nanos();
                if queued && self.backoff_allowed(now) {
                    self.scale_bottleneck(900, now);
                    self.last_backoff_at = Some(now);
                }
            }
        }
        self.update_rates();
    }

    pub(crate) fn on_send(&mut self, now: Instant) {
        if self.outbound_at.is_some() {
            return;
        }
        let quiet = self
            .last_inbound_at
            .is_none_or(|at| now.saturating_duration_since(at) >= self.quiet_interval());
        if quiet {
            self.outbound_at = Some(now);
        }
    }

    fn quiet_interval(&self) -> Duration {
        self.min_rtt
            .unwrap_or(INBOUND_RTT_QUIET_FLOOR)
            .max(INBOUND_RTT_QUIET_FLOOR)
    }

    pub(crate) fn on_inbound(&mut self, now: Instant) {
        let sent_at = self.outbound_at.take();
        self.last_inbound_at = Some(now);
        let Some(sent_at) = sent_at else { return };
        let sample = now.saturating_duration_since(sent_at);
        if sample < MIN_INBOUND_RTT_SAMPLE || sample > INBOUND_RTT_HORIZON {
            return;
        }
        // Plausible iff sample >= min_rtt/2 (integer compare).
        let plausible = self
            .min_rtt
            .is_none_or(|minimum| sample.as_nanos() * 2 >= minimum.as_nanos());
        if plausible {
            self.low_rtt_samples = 0;
            self.on_rtt(sample, now);
            return;
        }
        self.low_rtt_samples = self.low_rtt_samples.saturating_add(1);
        if self.low_rtt_samples >= INBOUND_RTT_CONFIRMATIONS {
            self.low_rtt_samples = 0;
            self.on_rtt(sample, now);
        }
    }

    pub(crate) fn on_loss(&mut self, loss: f32, now: Instant) {
        if !loss.is_finite() {
            return;
        }
        let loss = loss.clamp(0.0, 1.0) as f64;
        if loss <= LOSS_THRESHOLD || !self.backoff_allowed(now) {
            return;
        }
        let permille = (((1.0 - loss) * 1000.0).round() as u32).clamp(500, 1000);
        self.scale_bottleneck(permille, now);
        self.last_backoff_at = Some(now);
        if self.state == TitaniumState::Startup {
            self.state = TitaniumState::Drain;
        }
        self.update_rates();
    }

    pub(crate) fn tick(&mut self, now: Instant) {
        let pruned = self.prune_bw(now);
        if pruned {
            self.recompute_bottleneck();
        }

        if self.state == TitaniumState::ProbeRtt {
            if self.probe_rtt_until.is_some_and(|until| now >= until) {
                self.state = TitaniumState::ProbeBw;
                self.probe_rtt_until = None;
                self.probe_cycle = 0;
                if let Some(drained) = self.probe_rtt_min_rtt.take() {
                    self.min_rtt = Some(drained);
                    self.min_rtt_updated = now;
                }
                self.last_round = now;
                self.update_rates();
                return;
            } else {
                if pruned {
                    self.update_rates();
                }
                return;
            }
        } else if self.min_rtt.is_some()
            && now.saturating_duration_since(self.min_rtt_updated) >= MIN_RTT_WINDOW
        {
            self.state = TitaniumState::ProbeRtt;
            self.probe_rtt_until = Some(now + PROBE_RTT_DURATION);
            self.probe_rtt_min_rtt = None;
            self.update_rates();
            return;
        }

        if now.saturating_duration_since(self.last_round) < self.round_duration() {
            if pruned {
                self.update_rates();
            }
            return;
        }

        match self.state {
            TitaniumState::Startup => {
                let grew = self.bottleneck_bps >= self.last_round_rate.saturating_mul(5) / 4;
                self.startup_low_rounds = if grew {
                    0
                } else {
                    self.startup_low_rounds.saturating_add(1)
                };
                // Queueing exit: rtt >= 1.25*min_rtt for 2 consecutive rounds.
                let queueing = match (self.last_rtt, self.min_rtt) {
                    (Some(rtt), Some(minimum)) => {
                        rtt.as_nanos() * 4 >= minimum.as_nanos() * 5
                    }
                    _ => false,
                };
                self.startup_queue_rounds = if queueing {
                    self.startup_queue_rounds.saturating_add(1)
                } else {
                    0
                };
                let expired =
                    now.saturating_duration_since(self.startup_started) >= STARTUP_MAX_DURATION;
                if self.startup_low_rounds >= 3
                    || self.startup_queue_rounds >= STARTUP_QUEUE_ROUNDS
                    || expired
                {
                    self.state = TitaniumState::Drain;
                }
            }
            TitaniumState::Drain => {
                self.state = TitaniumState::ProbeBw;
                self.probe_cycle = 0;
            }
            TitaniumState::ProbeBw => {
                self.probe_cycle = (self.probe_cycle + 1) % PROBE_GAINS.len();
            }
            TitaniumState::ProbeRtt => {}
        }
        self.last_round_rate = self.bottleneck_bps;
        self.last_round = now;
        self.update_rates();
    }

    /// Reserve a sending slot; returns how long the caller should sleep.
    /// `tick` is a cheap no-op between rounds (one front-promotion check),
    /// so this stays O(1) per packet.
    pub(crate) fn reserve(&mut self, bytes: usize, now: Instant) -> Duration {
        self.tick(now);
        let interval = duration_for_bytes(bytes.max(1) as u64, self.pacing_bps);
        let start = match self.next_send {
            Some(next) if next > now => next,
            _ => now,
        };
        self.next_send = Some(start + interval);
        let delay = start.saturating_duration_since(now);
        if delay <= self.quantum {
            Duration::ZERO
        } else {
            delay
        }
    }

    fn round_duration(&self) -> Duration {
        self.min_rtt.map_or(ROUND_DURATION, |rtt| {
            rtt.max(ROUND_DURATION).min(MAX_ROUND_DURATION)
        })
    }

    fn backoff_allowed(&self, now: Instant) -> bool {
        self.last_backoff_at.is_none_or(|at| {
            now.saturating_duration_since(at) >= self.round_duration()
        })
    }

    /// Drop expired samples from the front; true if the front (the max)
    /// changed.
    fn prune_bw(&mut self, now: Instant) -> bool {
        let mut pruned = false;
        while self
            .bw_max
            .front()
            .is_some_and(|(at, _)| now.saturating_duration_since(*at) >= BW_FILTER_WINDOW)
        {
            self.bw_max.pop_front();
            pruned = true;
        }
        pruned
    }

    fn recompute_bottleneck(&mut self) {
        if let Some(&(_, max)) = self.bw_max.front() {
            self.bottleneck_bps = max.max(MIN_BANDWIDTH_BPS);
        }
    }

    /// Scale all retained samples by `permille`/1000 (rare, ≤1/round).
    fn scale_bottleneck(&mut self, permille: u32, now: Instant) {
        self.prune_bw(now);
        if self.bw_max.is_empty() {
            let scaled =
                ((self.bottleneck_bps as u64 * permille as u64) / 1000).max(MIN_BANDWIDTH_BPS);
            self.bw_max.push_back((now, scaled));
        } else {
            for (_, bps) in &mut self.bw_max {
                *bps = *bps * permille as u64 / 1000;
            }
        }
        self.recompute_bottleneck();
    }

    fn update_rates(&mut self) {
        let rtt_ns = self
            .min_rtt
            .map_or(100_000_000u64, |d| d.as_nanos().min(u64::MAX as u128) as u64)
            .max(1);
        let (pacing_gain, cwnd_gain) = match self.state {
            TitaniumState::Startup => (STARTUP_PACING_GAIN, STARTUP_CWND_GAIN),
            TitaniumState::Drain => ((1, 2), (2, 1)),
            TitaniumState::ProbeBw => (PROBE_GAINS[self.probe_cycle], (2, 1)),
            TitaniumState::ProbeRtt => ((1, 1), (1, 2)),
        };
        let bw = self.bottleneck_bps as u128;
        let rtt = rtt_ns as u128;
        let cwnd = bw * rtt * cwnd_gain.0 as u128 / (8 * NS_PER_SEC as u128 * cwnd_gain.1 as u128);
        self.cwnd_bytes = cwnd.clamp(MIN_CWND_BYTES as u128, MAX_CWND_BYTES as u128) as u64;

        let by_gain = bw * pacing_gain.0 as u128 / pacing_gain.1 as u128;
        let by_cwnd = self.cwnd_bytes as u128 * 8 * NS_PER_SEC as u128 / rtt;
        let pacing = by_gain
            .clamp(MIN_BANDWIDTH_BPS as u128, MAX_BANDWIDTH_BPS as u128)
            .min(by_cwnd.clamp(MIN_BANDWIDTH_BPS as u128, MAX_BANDWIDTH_BPS as u128))
            .max(MIN_BANDWIDTH_BPS as u128);
        self.pacing_bps = pacing as u64;
        self.quantum = PACING_QUANTUM_TIME.min(duration_for_bytes(
            PACING_MAX_BURST_BYTES,
            self.pacing_bps,
        ));
    }
}

#[inline]
fn duration_for_bytes(bytes: u64, rate_bps: u64) -> Duration {
    let rate = rate_bps.max(1);
    // Fast path: bytes*8e9 fits u64 for any realistic datagram.
    let nanos = match bytes.checked_mul(8 * NS_PER_SEC) {
        Some(numerator) => (numerator / rate).max(1),
        None => {
            ((bytes as u128 * 8 * NS_PER_SEC as u128 / rate as u128).clamp(1, u64::MAX as u128))
                as u64
        }
    };
    Duration::from_nanos(nanos)
}

struct TitaniumPeer {
    controller: TitaniumController,
    last_observation: Instant,
    last_loss: f32,
}

impl TitaniumPeer {
    fn new(now: Instant) -> Self {
        Self {
            controller: TitaniumController::new(now),
            last_observation: now,
            last_loss: 0.0,
        }
    }

    fn observe(
        &mut self,
        delivered_bytes: u64,
        elapsed: Duration,
        loss: f32,
        rtt: Option<Duration>,
        now: Instant,
    ) {
        self.last_observation = now;
        if delivered_bytes > 0 && !elapsed.is_zero() {
            self.controller.on_delivery(delivered_bytes, elapsed, rtt, now);
        } else if let Some(rtt) = rtt {
            self.controller.on_rtt(rtt, now);
        }
        let loss = if loss.is_finite() { loss.clamp(0.0, 1.0) } else { 0.0 };
        if loss > self.last_loss + 0.01 {
            self.controller.on_loss(loss, now);
        }
        self.last_loss = loss;
    }
}

/// Peer table as a small Vec with a hot index: configured peers are few
/// (usually one), so a linear scan past the hot slot beats hashing
/// `SocketAddr` on every packet.
struct PeerList {
    slots: Vec<PeerSlot>,
    hot: usize,
}

struct PeerSlot {
    endpoint: SocketAddr,
    peer: TitaniumPeer,
}

impl PeerList {
    fn new() -> Self {
        Self { slots: Vec::new(), hot: 0 }
    }

    fn get_mut(
        &mut self,
        endpoint: SocketAddr,
        now: Instant,
        create: bool,
    ) -> Option<&mut TitaniumPeer> {
        if self.hot < self.slots.len() && self.slots[self.hot].endpoint == endpoint {
            return Some(&mut self.slots[self.hot].peer);
        }
        if let Some(pos) = self.slots.iter().position(|slot| slot.endpoint == endpoint) {
            self.hot = pos;
            return Some(&mut self.slots[pos].peer);
        }
        if create {
            self.slots.push(PeerSlot {
                endpoint,
                peer: TitaniumPeer::new(now),
            });
            self.hot = self.slots.len() - 1;
            Some(&mut self.slots[self.hot].peer)
        } else {
            None
        }
    }

    fn retain_active(&mut self, now: Instant) {
        self.slots.retain(|slot| {
            let reserved = slot
                .peer
                .controller
                .next_send
                .is_some_and(|next| next > now);
            reserved || now.saturating_duration_since(slot.peer.last_observation) < PEER_IDLE_TIMEOUT
        });
        if self.hot >= self.slots.len() {
            self.hot = 0;
        }
    }
}

/// Pump-side feed state. `active`/`current` are reused buffers; the
/// HashSet for DeltaTracker::retain is built only when the peer set
/// actually changes, not on every tick.
#[derive(Default)]
struct Pump {
    tracker: DeltaTracker,
    active: Vec<[u8; 32]>,
    current: Vec<[u8; 32]>,
}

pub(crate) struct TitaniumPacer {
    peers: Mutex<PeerList>,
    pump: Mutex<Pump>,
}

impl TitaniumPacer {
    pub(crate) fn new() -> Self {
        Self {
            peers: Mutex::new(PeerList::new()),
            pump: Mutex::new(Pump::default()),
        }
    }

    pub(crate) fn reserve(&self, endpoint: SocketAddr, bytes: usize, now: Instant) -> Duration {
        let mut peers = self.peers.lock();
        let peer = peers
            .get_mut(endpoint, now, true)
            .expect("create=true always yields a peer");
        peer.last_observation = now;
        peer.controller.reserve(bytes, now)
    }

    pub(crate) fn on_send(&self, endpoint: SocketAddr, now: Instant) {
        let mut peers = self.peers.lock();
        if let Some(peer) = peers.get_mut(endpoint, now, false) {
            peer.controller.on_send(now);
            peer.last_observation = now;
        }
    }

    /// Opportunistic RTT sampling: never block the receive path on the lock.
    pub(crate) fn on_inbound(&self, endpoint: SocketAddr, now: Instant) {
        if let Some(mut peers) = self.peers.try_lock() {
            if let Some(peer) = peers.get_mut(endpoint, now, false) {
                peer.controller.on_inbound(now);
            }
        }
    }

    pub(crate) fn tick(&self, now: Instant) {
        let mut peers = self.peers.lock();
        peers.retain_active(now);
        for slot in &mut peers.slots {
            slot.peer.controller.tick(now);
        }
    }

    pub(crate) fn on_send_error(&self, endpoint: SocketAddr) {
        let mut peers = self.peers.lock();
        if let Some(peer) = peers.get_mut(endpoint, Instant::now(), false) {
            peer.controller.on_loss(0.1, Instant::now());
        }
    }

    #[allow(dead_code)] // retained RPC-shaped entry point; pump folds samples inline
    pub(crate) fn observe_sample(
        &self,
        endpoint: SocketAddr,
        delivered_bytes: u64,
        elapsed: Duration,
        loss: f32,
        rtt_ms: Option<u32>,
        now: Instant,
    ) {
        let rtt = rtt_ms.map(|millis| Duration::from_millis(millis as u64));
        let mut peers = self.peers.lock();
        if let Some(peer) = peers.get_mut(endpoint, now, true) {
            peer.observe(delivered_bytes, elapsed, loss, rtt, now);
        }
    }

    /// Fold one feed snapshot into all controllers under one lock pass.
    pub(crate) fn pump(&self, feed: &PacingFeed, now: Instant) {
        let mut pump_guard = self.pump.lock();
        let mut peers = self.peers.lock();
        let Pump {
            tracker,
            active,
            current,
        } = &mut *pump_guard;
        current.clear();
        feed.for_each(|sample| {
            current.push(sample.public_key);
            let delta = tracker.observe(&sample, now);
            if let Some(peer) = peers.get_mut(delta.endpoint, now, true) {
                peer.observe(
                    delta.delivered_bytes,
                    delta.elapsed,
                    delta.loss,
                    delta.rtt,
                    now,
                );
            }
        });
        let changed = active.len() != current.len()
            || current.iter().any(|key| !active.contains(key));
        if changed {
            let active_set: HashSet<[u8; 32]> = current.iter().copied().collect();
            tracker.retain(&active_set);
            active.clear();
            active.extend_from_slice(current);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pacing::RawPacingSample;

    fn ctl(pacer: &TitaniumPacer, endpoint: &SocketAddr) -> (u64, Option<Duration>) {
        let peers = pacer.peers.lock();
        let slot = peers
            .slots
            .iter()
            .find(|slot| slot.endpoint == *endpoint)
            .expect("peer exists");
        (slot.peer.controller.pacing_bps, slot.peer.controller.min_rtt)
    }

    fn peer_count(pacer: &TitaniumPacer) -> usize {
        pacer.peers.lock().slots.len()
    }

    #[test]
    fn reservations_allow_only_a_bounded_quantum_burst() {
        let now = Instant::now();
        let mut controller = TitaniumController::new(now);
        assert_eq!(controller.reserve(1200, now), Duration::ZERO);
        let mut immediate = 1u64;
        let mut delayed = Duration::ZERO;
        for _ in 0..10_000 {
            let delay = controller.reserve(1200, now);
            if delay.is_zero() {
                immediate += 1;
            } else {
                delayed = delay;
                break;
            }
        }
        assert!(immediate > 1, "the quantum should absorb timer granularity");
        assert!(immediate * 1200 <= PACING_MAX_BURST_BYTES + 1200);
        assert!(delayed > Duration::ZERO);
        assert!(delayed > PACING_QUANTUM_TIME);
    }

    #[test]
    fn delivery_and_rtt_feedback_update_the_model() {
        let now = Instant::now();
        let mut controller = TitaniumController::new(now);
        let initial = controller.pacing_bps;
        controller.on_delivery(4_000_000, Duration::from_secs(1), Some(Duration::from_millis(20)), now);
        assert!(controller.pacing_bps > initial);
        assert_eq!(controller.min_rtt, Some(Duration::from_millis(20)));
    }

    #[test]
    fn startup_and_probe_gains_reach_the_pacer() {
        let now = Instant::now();
        let mut controller = TitaniumController::new(now);
        controller.bottleneck_bps = 100_000_000;
        controller.min_rtt = Some(Duration::from_millis(20));
        controller.update_rates();
        assert!(controller.pacing_bps > 250_000_000);

        controller.state = TitaniumState::ProbeBw;
        controller.probe_cycle = 0;
        controller.update_rates();
        assert!((120_000_000..=130_000_000).contains(&controller.pacing_bps), "got {}", controller.pacing_bps);

        controller.probe_cycle = 1;
        controller.update_rates();
        assert!((70_000_000..=80_000_000).contains(&controller.pacing_bps), "got {}", controller.pacing_bps);
    }

    #[test]
    fn loss_backs_off_without_manual_configuration() {
        let now = Instant::now();
        let mut controller = TitaniumController::new(now);
        let initial = controller.pacing_bps;
        controller.on_loss(0.5, now);
        assert!(controller.pacing_bps < initial);
        assert_eq!(controller.state, TitaniumState::Drain);
    }

    #[test]
    fn loss_below_threshold_is_ignored_and_backoff_is_gated_per_round() {
        let now = Instant::now();
        let mut controller = TitaniumController::new(now);
        let before = controller.bottleneck_bps;
        controller.on_loss(0.01, now);
        assert_eq!(controller.bottleneck_bps, before);
        controller.on_loss(0.5, now);
        let after_first = controller.bottleneck_bps;
        assert!(after_first < before);
        controller.on_loss(0.5, now);
        assert_eq!(controller.bottleneck_bps, after_first);
        controller.on_loss(0.5, now + ROUND_DURATION);
        assert!(controller.bottleneck_bps < after_first);
    }

    #[test]
    fn queueing_backoff_is_applied_once_per_round() {
        let now = Instant::now();
        let mut controller = TitaniumController::new(now);
        controller.on_rtt(Duration::from_millis(20), now);
        controller.on_rtt(Duration::from_millis(100), now);
        let after_first = controller.bottleneck_bps;
        assert!(after_first < INITIAL_BANDWIDTH_BPS);
        controller.on_rtt(Duration::from_millis(101), now + Duration::from_millis(1));
        assert_eq!(controller.bottleneck_bps, after_first);
        controller.on_rtt(Duration::from_millis(102), now + ROUND_DURATION);
        assert!(controller.bottleneck_bps < after_first);
    }

    #[test]
    fn bw_filter_expires_samples_individually_not_by_cliff() {
        let t0 = Instant::now();
        let mut controller = TitaniumController::new(t0);
        controller.on_delivery(12_500_000, Duration::from_secs(1), None, t0);
        assert_eq!(controller.bottleneck_bps, 100_000_000);
        controller.on_delivery(6_250_000, Duration::from_secs(1), None, t0 + Duration::from_secs(9));
        assert_eq!(controller.bottleneck_bps, 100_000_000);
        controller.on_delivery(1_250_000, Duration::from_secs(1), None, t0 + Duration::from_secs(11));
        assert_eq!(controller.bottleneck_bps, 50_000_000);
    }

    #[test]
    fn app_limited_samples_do_not_lower_the_estimate() {
        let t0 = Instant::now();
        let mut controller = TitaniumController::new(t0);
        controller.on_delivery(12_500_000, Duration::from_secs(1), None, t0);
        controller.on_delivery(100, Duration::from_secs(1), None, t0 + Duration::from_secs(1));
        assert_eq!(controller.bottleneck_bps, 100_000_000);
    }

    #[test]
    fn round_duration_scales_with_rtt_with_floor_and_cap() {
        let now = Instant::now();
        let mut controller = TitaniumController::new(now);
        assert_eq!(controller.round_duration(), ROUND_DURATION);
        controller.min_rtt = Some(Duration::from_millis(20));
        assert_eq!(controller.round_duration(), ROUND_DURATION);
        controller.min_rtt = Some(Duration::from_millis(500));
        assert_eq!(controller.round_duration(), Duration::from_millis(500));
        controller.min_rtt = Some(Duration::from_secs(5));
        assert_eq!(controller.round_duration(), MAX_ROUND_DURATION);
    }

    #[test]
    fn probe_rtt_is_time_bounded() {
        let now = Instant::now();
        let mut controller = TitaniumController::new(now);
        controller.on_rtt(Duration::from_millis(20), now);
        controller.tick(now + MIN_RTT_WINDOW + Duration::from_millis(1));
        assert_eq!(controller.state, TitaniumState::ProbeRtt);
        controller.tick(now + MIN_RTT_WINDOW + PROBE_RTT_DURATION + Duration::from_millis(1));
        assert_eq!(controller.state, TitaniumState::ProbeBw);
    }

    #[test]
    fn min_rtt_expiry_is_not_refreshed_by_an_inflated_sample() {
        let now = Instant::now();
        let mut controller = TitaniumController::new(now);
        controller.on_rtt(Duration::from_millis(20), now);
        controller.on_rtt(Duration::from_millis(90), now + MIN_RTT_WINDOW + Duration::from_secs(1));
        assert_eq!(controller.min_rtt, Some(Duration::from_millis(20)));
        controller.tick(now + MIN_RTT_WINDOW + Duration::from_secs(1));
        assert_eq!(controller.state, TitaniumState::ProbeRtt);
    }

    #[test]
    fn probe_rtt_exit_adopts_the_minimum_measured_during_the_drain() {
        let now = Instant::now();
        let mut controller = TitaniumController::new(now);
        controller.on_rtt(Duration::from_millis(20), now);
        let entry = now + MIN_RTT_WINDOW + Duration::from_millis(1);
        controller.tick(entry);
        assert_eq!(controller.state, TitaniumState::ProbeRtt);
        controller.on_rtt(Duration::from_millis(25), entry + Duration::from_millis(10));
        controller.tick(entry + PROBE_RTT_DURATION);
        assert_eq!(controller.state, TitaniumState::ProbeBw);
        assert_eq!(controller.min_rtt, Some(Duration::from_millis(25)));
    }

    #[test]
    fn probe_rtt_exit_without_a_drain_sample_keeps_the_previous_min_rtt() {
        let now = Instant::now();
        let mut controller = TitaniumController::new(now);
        controller.on_rtt(Duration::from_millis(20), now);
        let entry = now + MIN_RTT_WINDOW + Duration::from_millis(1);
        controller.tick(entry);
        assert_eq!(controller.state, TitaniumState::ProbeRtt);
        controller.tick(entry + PROBE_RTT_DURATION);
        assert_eq!(controller.state, TitaniumState::ProbeBw);
        assert_eq!(controller.min_rtt, Some(Duration::from_millis(20)));
    }

    #[test]
    fn probe_rtt_paces_at_half_the_estimated_bdp() {
        let now = Instant::now();
        let mut controller = TitaniumController::new(now);
        controller.bottleneck_bps = 100_000_000;
        controller.min_rtt = Some(Duration::from_millis(20));
        controller.state = TitaniumState::ProbeRtt;
        controller.update_rates();
        assert!((49_000_000..=51_000_000).contains(&controller.pacing_bps), "got {}", controller.pacing_bps);
    }

    #[test]
    fn idle_peer_context_is_reclaimed() {
        let now = Instant::now();
        let pacer = TitaniumPacer::new();
        let endpoint = "192.0.2.1:51820".parse().unwrap();
        pacer.observe_sample(endpoint, 0, Duration::ZERO, 0.0, None, now);
        assert_eq!(peer_count(&pacer), 1);
        pacer.tick(now + PEER_IDLE_TIMEOUT + Duration::from_secs(1));
        assert_eq!(peer_count(&pacer), 0);
    }

    #[test]
    fn rpc_sample_drives_the_peer_controller() {
        let now = Instant::now();
        let pacer = TitaniumPacer::new();
        let endpoint = "192.0.2.1:51820".parse().unwrap();
        pacer.observe_sample(endpoint, 0, Duration::ZERO, 0.0, None, now);
        let (initial, _) = ctl(&pacer, &endpoint);
        pacer.observe_sample(endpoint, 4_000_000, Duration::from_secs(1), 0.0, Some(20), now);
        let (pacing, min_rtt) = ctl(&pacer, &endpoint);
        assert!(pacing > initial);
        assert_eq!(min_rtt, Some(Duration::from_millis(20)));
    }

    #[test]
    fn the_lock_free_feed_drives_the_peer_controller() {
        let now = Instant::now();
        let endpoint: SocketAddr = "192.0.2.1:51820".parse().unwrap();
        let pacer = TitaniumPacer::new();
        let feed = PacingFeed::new();
        let sample = RawPacingSample {
            public_key: [1; 32],
            endpoint,
            rx_bytes: 1_000,
            loss: 0.0,
            rtt_ms: Some(20),
        };
        feed.publish(&[sample]);
        pacer.pump(&feed, now);
        let (initial, _) = ctl(&pacer, &endpoint);
        feed.publish(&[RawPacingSample { rx_bytes: 5_000_000, ..sample }]);
        pacer.pump(&feed, now + Duration::from_secs(1));
        let (pacing, min_rtt) = ctl(&pacer, &endpoint);
        assert!(pacing > initial);
        assert_eq!(min_rtt, Some(Duration::from_millis(20)));
    }

    #[test]
    fn inbound_traffic_supplies_rtt_samples() {
        let now = Instant::now();
        let mut controller = TitaniumController::new(now);
        assert_eq!(controller.min_rtt, None);
        controller.on_send(now);
        controller.on_inbound(now + Duration::from_millis(35));
        assert_eq!(controller.min_rtt, Some(Duration::from_millis(35)));
        controller.on_inbound(now + Duration::from_millis(36));
        assert_eq!(controller.min_rtt, Some(Duration::from_millis(35)));
    }

    #[test]
    fn inbound_samples_beyond_the_horizon_are_ignored() {
        let now = Instant::now();
        let mut controller = TitaniumController::new(now);
        controller.on_send(now);
        controller.on_inbound(now + INBOUND_RTT_HORIZON + Duration::from_millis(1));
        assert_eq!(controller.min_rtt, None);
    }

    #[test]
    fn an_implausibly_low_inbound_sample_needs_confirmation() {
        let now = Instant::now();
        let mut controller = TitaniumController::new(now);
        controller.on_rtt(Duration::from_millis(100), now);
        let mut at = now;
        for _ in 0..INBOUND_RTT_CONFIRMATIONS - 1 {
            at += Duration::from_millis(200);
            controller.on_send(at);
            controller.on_inbound(at + Duration::from_millis(2));
            assert_eq!(controller.min_rtt, Some(Duration::from_millis(100)));
        }
        at += Duration::from_millis(200);
        controller.on_send(at);
        controller.on_inbound(at + Duration::from_millis(2));
        assert_eq!(controller.min_rtt, Some(Duration::from_millis(2)));
    }

    #[test]
    fn busy_two_way_traffic_produces_no_inbound_rtt_samples() {
        let now = Instant::now();
        let mut controller = TitaniumController::new(now);
        controller.on_rtt(Duration::from_millis(50), now);
        let mut at = now;
        for _ in 0..20 {
            controller.on_send(at);
            at += Duration::from_millis(1);
            controller.on_inbound(at);
            at += Duration::from_millis(1);
        }
        assert_eq!(controller.min_rtt, Some(Duration::from_millis(50)));
        assert!(controller.low_rtt_samples <= 1);
    }

    #[test]
    fn a_confirmed_low_sample_only_lowers_min_rtt_once_per_confirmation() {
        let now = Instant::now();
        let mut controller = TitaniumController::new(now);
        controller.on_rtt(Duration::from_millis(100), now);
        let mut at = now;
        for _ in 0..INBOUND_RTT_CONFIRMATIONS {
            at += Duration::from_millis(200);
            controller.on_send(at);
            controller.on_inbound(at + Duration::from_millis(2));
        }
        assert_eq!(controller.min_rtt, Some(Duration::from_millis(2)));
        at += Duration::from_millis(200);
        controller.on_send(at);
        controller.on_inbound(at + Duration::from_millis(60));
        assert_eq!(controller.min_rtt, Some(Duration::from_millis(2)));
        assert_eq!(controller.last_rtt, Some(Duration::from_millis(60)));
    }

    #[test]
    fn startup_leaves_early_when_its_own_queue_becomes_visible() {
        let now = Instant::now();
        let mut controller = TitaniumController::new(now);
        controller.min_rtt = Some(Duration::from_millis(20));
        controller.last_rtt = Some(Duration::from_millis(30));
        controller.tick(now + ROUND_DURATION);
        assert_eq!(controller.state, TitaniumState::Startup);
        controller.tick(now + 2 * ROUND_DURATION);
        assert_eq!(controller.state, TitaniumState::Drain);
    }

    #[test]
    fn startup_without_queue_keeps_ramping() {
        let now = Instant::now();
        let mut controller = TitaniumController::new(now);
        controller.min_rtt = Some(Duration::from_millis(20));
        controller.last_rtt = Some(Duration::from_millis(20));
        controller.bottleneck_bps = 100_000_000;
        controller.tick(now + ROUND_DURATION);
        controller.tick(now + 2 * ROUND_DURATION);
        assert_eq!(controller.state, TitaniumState::Startup);
        assert_eq!(controller.startup_queue_rounds, 0);
    }

    #[test]
    fn startup_is_capped_in_time_even_without_a_plateau() {
        let now = Instant::now();
        let mut controller = TitaniumController::new(now);
        controller.tick(now + STARTUP_MAX_DURATION + Duration::from_millis(1));
        assert_eq!(controller.state, TitaniumState::Drain);
    }

    #[test]
    fn pacing_interval_uses_bits_not_bytes() {
        assert_eq!(duration_for_bytes(1000, 8_000_000_000), Duration::from_micros(1));
    }
}
