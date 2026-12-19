use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

const INITIAL_BANDWIDTH_BPS: u64 = 10_000_000;
const MIN_BANDWIDTH_BPS: u64 = 1_000_000;
const MAX_BANDWIDTH_BPS: u64 = 1_000_000_000;
const INITIAL_CWND_BYTES: u64 = 128 * 1024;
const MIN_CWND_BYTES: u64 = 4 * 1280;
const MAX_CWND_BYTES: u64 = 4 * 1024 * 1024;
const ROUND_DURATION: Duration = Duration::from_millis(100);
const RATE_WINDOW: Duration = Duration::from_secs(10);
const MIN_RTT_WINDOW: Duration = Duration::from_secs(10);
const PROBE_RTT_DURATION: Duration = Duration::from_millis(200);
const QUEUEING_RTT_MARGIN: Duration = Duration::from_millis(10);
const PEER_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const PROBE_GAINS: [f64; 8] = [1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0];
// Uniform per-reservation jitter applied to every pacing interval. A paced
// flow that emits a perfectly periodic packet train is trivially
// recognizable as a tunnel; ±15% (mean-preserving, so the long-run rate is
// unchanged) breaks the metronome without meaningfully hurting queueing.
const PACING_JITTER: f64 = 0.15;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CongestionState {
    Startup,
    Drain,
    ProbeBw,
    ProbeRtt,
}

/// A small, self-contained BBR-inspired controller.
///
/// BBR's TCP implementation is driven by ACK clocking. AmneziaWG runs over
/// UDP and does not expose per-packet ACKs through this engine, so this type
/// uses the feedback available from awgtun: received-byte delivery samples,
/// downstream loss, and handshake RTT. It deliberately does not claim to be
/// the kernel TCP BBR algorithm.
pub(crate) struct BbrLikeController {
    state: CongestionState,
    bottleneck_bps: u64,
    pacing_bps: u64,
    cwnd_bytes: u64,
    min_rtt: Option<Duration>,
    min_rtt_updated: Instant,
    last_rtt: Option<Duration>,
    rate_window_started: Instant,
    last_round: Instant,
    last_round_rate: u64,
    startup_low_rounds: u32,
    probe_cycle: usize,
    probe_rtt_until: Option<Instant>,
    next_send: Option<Instant>,
    // Seeded xorshift64* state for the pacing jitter. An in-process PRNG
    // avoids an entropy syscall per reservation at packet rates.
    jitter_rng: u64,
}

impl BbrLikeController {
    pub(crate) fn new(now: Instant) -> Self {
        let mut controller = Self {
            state: CongestionState::Startup,
            bottleneck_bps: INITIAL_BANDWIDTH_BPS,
            pacing_bps: INITIAL_BANDWIDTH_BPS,
            cwnd_bytes: INITIAL_CWND_BYTES,
            min_rtt: None,
            min_rtt_updated: now,
            last_rtt: None,
            rate_window_started: now,
            last_round: now,
            last_round_rate: INITIAL_BANDWIDTH_BPS,
            startup_low_rounds: 0,
            probe_cycle: 0,
            probe_rtt_until: None,
            next_send: None,
            jitter_rng: seed_jitter_rng(),
        };
        controller.update_rates();
        controller
    }

    /// Record a delivery sample. The byte count and elapsed time are supplied
    /// by the caller so the controller remains deterministic and testable.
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

        // bytes * 8 * 1e9 / nanoseconds = bits per second. Do the
        // calculation in u128 so a busy peer cannot overflow the estimate.
        let sample_bps = ((delivered_bytes as u128)
            .saturating_mul(8)
            .saturating_mul(1_000_000_000)
            / elapsed.as_nanos().max(1))
        .min(MAX_BANDWIDTH_BPS as u128) as u64;

        if now.saturating_duration_since(self.rate_window_started) >= RATE_WINDOW {
            // A windowed maximum lets the model recover after a temporary
            // slow period instead of treating every old sample as permanent.
            self.bottleneck_bps = sample_bps.max(MIN_BANDWIDTH_BPS);
            self.rate_window_started = now;
        } else {
            self.bottleneck_bps = self.bottleneck_bps.max(sample_bps);
        }

        if let Some(rtt) = rtt {
            self.on_rtt(rtt, now);
        }
        self.update_rates();
    }

    /// Incorporate a new handshake RTT sample. Repeated observations of the
    /// same awgtun value are idempotent, which matters because timers run at
    /// a fixed cadence while a handshake RTT remains valid.
    pub(crate) fn on_rtt(&mut self, rtt: Duration, now: Instant) {
        if rtt.is_zero() {
            return;
        }
        let is_new_sample = self.last_rtt != Some(rtt);
        self.last_rtt = Some(rtt);

        let refresh_min = self.min_rtt.is_none_or(|minimum| {
            rtt < minimum
                || now.saturating_duration_since(self.min_rtt_updated) >= MIN_RTT_WINDOW
        });
        if refresh_min {
            self.min_rtt = Some(rtt);
            self.min_rtt_updated = now;
        }

        if is_new_sample {
            if let Some(minimum) = self.min_rtt {
                // A sustained RTT increase is a queueing signal. Back off
                // conservatively instead of waiting for packet loss.
                if rtt > minimum * 2 + QUEUEING_RTT_MARGIN {
                    self.bottleneck_bps = ((self.bottleneck_bps as u128 * 9 / 10) as u64)
                        .max(MIN_BANDWIDTH_BPS);
                }
            }
        }
        self.update_rates();
    }

    /// Apply an autonomous loss response. The UDP adapter calls this only
    /// when the observed loss increases, avoiding repeated backoff for a
    /// constant loss level on every timer tick.
    pub(crate) fn on_loss(&mut self, loss: f32) {
        if !loss.is_finite() || loss <= 0.0 {
            return;
        }
        let loss = loss.clamp(0.0, 1.0) as f64;
        let factor = (1.0 - loss).max(0.5);
        self.bottleneck_bps = ((self.bottleneck_bps as f64 * factor) as u64)
            .max(MIN_BANDWIDTH_BPS);
        if self.state == CongestionState::Startup {
            self.state = CongestionState::ProbeBw;
            self.probe_cycle = 0;
        }
        self.update_rates();
    }

    /// Advance the autonomous Startup/Drain/ProbeBW/ProbeRTT state machine.
    pub(crate) fn tick(&mut self, now: Instant) {
        if self.state == CongestionState::ProbeRtt {
            if self
                .probe_rtt_until
                .is_some_and(|until| now >= until)
            {
                self.state = CongestionState::ProbeBw;
                self.probe_rtt_until = None;
                self.probe_cycle = 0;
                self.min_rtt = None;
                self.min_rtt_updated = now;
                self.last_round = now;
                self.update_rates();
                return;
            }
        } else if now.saturating_duration_since(self.min_rtt_updated) >= MIN_RTT_WINDOW
            && self.min_rtt.is_some()
        {
            self.state = CongestionState::ProbeRtt;
            self.probe_rtt_until = Some(now + PROBE_RTT_DURATION);
            self.cwnd_bytes = MIN_CWND_BYTES;
            self.update_rates();
            return;
        }

        if now.saturating_duration_since(self.last_round) < ROUND_DURATION {
            self.update_rates();
            return;
        }

        match self.state {
            CongestionState::Startup => {
                let grew_by_quarter = self.bottleneck_bps
                    >= self.last_round_rate.saturating_mul(5) / 4;
                if grew_by_quarter {
                    self.startup_low_rounds = 0;
                } else {
                    self.startup_low_rounds = self.startup_low_rounds.saturating_add(1);
                }
                if self.startup_low_rounds >= 3 {
                    self.state = CongestionState::Drain;
                }
            }
            CongestionState::Drain => {
                self.state = CongestionState::ProbeBw;
                self.probe_cycle = 0;
            }
            CongestionState::ProbeBw => {
                self.probe_cycle = (self.probe_cycle + 1) % PROBE_GAINS.len();
            }
            CongestionState::ProbeRtt => {}
        }
        self.last_round_rate = self.bottleneck_bps;
        self.last_round = now;
        self.update_rates();
    }

    /// Reserve a future sending slot and return how long the caller should
    /// sleep. Reservations are made while holding the adapter lock, so
    /// concurrent tasks cannot all sleep for the same interval and burst.
    pub(crate) fn reserve(&mut self, bytes: usize, now: Instant) -> Duration {
        self.tick(now);
        let interval =
            duration_for_bytes(bytes.max(1) as u64, self.pacing_bps).mul_f64(self.next_jitter());
        let start = match self.next_send {
            Some(next) if next > now => next,
            _ => now,
        };
        self.next_send = Some(start + interval);
        start.saturating_duration_since(now)
    }

    /// One sample from the uniform [1 − PACING_JITTER, 1 + PACING_JITTER]
    /// distribution. The mean is exactly 1.0, so jittering every reservation
    /// changes the spacing between packets but not the average rate the
    /// controller commits to.
    fn next_jitter(&mut self) -> f64 {
        let mut state = self.jitter_rng;
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        self.jitter_rng = state;
        // xorshift64* mixed down to a 53-bit uniform in [0, 1).
        let uniform = (state.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 11) as f64
            * (1.0 / ((1u64 << 53) as f64));
        1.0 + (uniform * 2.0 - 1.0) * PACING_JITTER
    }

    fn update_rates(&mut self) {
        let rtt = self
            .min_rtt
            .unwrap_or(Duration::from_millis(100))
            .as_secs_f64();
        let cwnd_gain = if self.state == CongestionState::ProbeRtt {
            0.0
        } else {
            2.0
        };
        let cwnd = (self.bottleneck_bps as f64 * rtt * cwnd_gain / 8.0)
            .round()
            .clamp(MIN_CWND_BYTES as f64, MAX_CWND_BYTES as f64) as u64;
        self.cwnd_bytes = cwnd;

        let gain = match self.state {
            CongestionState::Startup => 2.0,
            CongestionState::Drain => 0.5,
            CongestionState::ProbeBw => PROBE_GAINS[self.probe_cycle],
            CongestionState::ProbeRtt => 1.0,
        };
        let pacing = (self.bottleneck_bps as f64 * gain)
            .round()
            .clamp(MIN_BANDWIDTH_BPS as f64, MAX_BANDWIDTH_BPS as f64) as u64;
        // cwnd / RTprop is the other BBR control dimension. Applying it as a
        // cap makes the congestion window effective during ProbeRTT too,
        // rather than keeping it as unused bookkeeping.
        let cwnd_rate = if rtt > 0.0 {
            (self.cwnd_bytes as f64 * 8.0 / rtt)
                .round()
                .clamp(MIN_BANDWIDTH_BPS as f64, MAX_BANDWIDTH_BPS as f64) as u64
        } else {
            MAX_BANDWIDTH_BPS
        };
        self.pacing_bps = pacing.min(cwnd_rate).max(MIN_BANDWIDTH_BPS);
    }
}

fn seed_jitter_rng() -> u64 {
    let seed = (u64::from(getrandom::u32().unwrap_or(0x2545_F491)) << 32)
        | u64::from(getrandom::u32().unwrap_or(0x4F6C_DD1D));
    // xorshift must never run with an all-zero state.
    if seed == 0 {
        0x9E37_79B9_7F4A_7C15
    } else {
        seed
    }
}

fn duration_for_bytes(bytes: u64, rate_bps: u64) -> Duration {
    let nanos = (bytes as u128)
        .saturating_mul(8)
        .saturating_mul(1_000_000_000)
        / rate_bps.max(1) as u128;
    Duration::from_nanos(nanos.clamp(1, u64::MAX as u128) as u64)
}

struct PeerPacer {
    controller: BbrLikeController,
    last_rx_bytes: Option<usize>,
    last_observation: Instant,
    last_loss: f32,
}

impl PeerPacer {
    fn new(now: Instant) -> Self {
        Self {
            controller: BbrLikeController::new(now),
            last_rx_bytes: None,
            last_observation: now,
            last_loss: 0.0,
        }
    }

    fn observe(
        &mut self,
        rx_bytes: usize,
        loss: f32,
        rtt_ms: Option<u32>,
        now: Instant,
    ) {
        let rtt = rtt_ms.map(|millis| Duration::from_millis(millis as u64));
        if let Some(rtt) = rtt {
            self.controller.on_rtt(rtt, now);
        }

        let previous_rx = self.last_rx_bytes.replace(rx_bytes);
        let elapsed = now.saturating_duration_since(self.last_observation);
        self.last_observation = now;
        if let Some(previous_rx) = previous_rx {
            let delivered = rx_bytes.saturating_sub(previous_rx) as u64;
            if delivered > 0 && !elapsed.is_zero() {
                self.controller.on_delivery(delivered, elapsed, rtt, now);
            }
        }

        let loss = if loss.is_finite() {
            loss.clamp(0.0, 1.0)
        } else {
            0.0
        };
        if loss > self.last_loss + 0.01 {
            self.controller.on_loss(loss);
        }
        self.last_loss = loss;
    }
}

/// Per-endpoint asynchronous pacing shared by all engine tasks.
pub(crate) struct UdpPacer {
    peers: Mutex<HashMap<SocketAddr, PeerPacer>>,
}

impl UdpPacer {
    pub(crate) fn new() -> Self {
        Self {
            peers: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) async fn wait(&self, endpoint: SocketAddr, bytes: usize) {
        let delay = {
            let now = Instant::now();
            let mut peers = self.peers.lock();
            peers
                .entry(endpoint)
                .or_insert_with(|| PeerPacer::new(now))
                .controller
                .reserve(bytes, now)
        };
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
    }

    pub(crate) fn tick(&self, now: Instant) {
        let mut peers = self.peers.lock();
        // Endpoint roaming must not grow this map forever. Current peers are
        // observed on every engine timer tick, so idle entries are safe to
        // discard and will be recreated if the endpoint becomes active again.
        peers.retain(|_, peer| {
            let has_reserved_send = peer
                .controller
                .next_send
                .is_some_and(|next| next > now);
            has_reserved_send
                || now.saturating_duration_since(peer.last_observation) < PEER_IDLE_TIMEOUT
        });
        for peer in peers.values_mut() {
            peer.controller.tick(now);
        }
    }

    pub(crate) fn on_send_error(&self, endpoint: SocketAddr) {
        if let Some(peer) = self.peers.lock().get_mut(&endpoint) {
            // A local UDP error is not proof of network loss, but it is a
            // useful conservative backoff signal for an autonomous controller.
            peer.controller.on_loss(0.1);
        }
    }

    pub(crate) fn observe_peer(
        &self,
        endpoint: SocketAddr,
        rx_bytes: usize,
        loss: f32,
        rtt_ms: Option<u32>,
        now: Instant,
    ) {
        self.peers
            .lock()
            .entry(endpoint)
            .or_insert_with(|| PeerPacer::new(now))
            .observe(rx_bytes, loss, rtt_ms, now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reservations_do_not_allow_an_immediate_burst() {
        let now = Instant::now();
        let mut controller = BbrLikeController::new(now);
        assert_eq!(controller.reserve(1200, now), Duration::ZERO);
        assert!(controller.reserve(1200, now) > Duration::ZERO);
    }

    #[test]
    fn delivery_and_rtt_feedback_update_the_model() {
        let now = Instant::now();
        let mut controller = BbrLikeController::new(now);
        let initial = controller.pacing_bps;
        controller.on_delivery(
            2_000_000,
            Duration::from_secs(1),
            Some(Duration::from_millis(20)),
            now,
        );
        assert!(controller.pacing_bps > initial);
        assert_eq!(controller.min_rtt, Some(Duration::from_millis(20)));
    }

    #[test]
    fn loss_backs_off_without_manual_configuration() {
        let now = Instant::now();
        let mut controller = BbrLikeController::new(now);
        let initial = controller.pacing_bps;
        controller.on_loss(0.5);
        assert!(controller.pacing_bps < initial);
    }

    #[test]
    fn probe_rtt_is_time_bounded() {
        let now = Instant::now();
        let mut controller = BbrLikeController::new(now);
        controller.on_rtt(Duration::from_millis(20), now);
        controller.tick(now + MIN_RTT_WINDOW + Duration::from_millis(1));
        assert_eq!(controller.state, CongestionState::ProbeRtt);
        controller.tick(now + MIN_RTT_WINDOW + PROBE_RTT_DURATION + Duration::from_millis(1));
        assert_eq!(controller.state, CongestionState::ProbeBw);
    }

    #[test]
    fn idle_peer_context_is_reclaimed() {
        let now = Instant::now();
        let pacer = UdpPacer::new();
        let endpoint = "192.0.2.1:51820".parse().unwrap();
        pacer.observe_peer(endpoint, 0, 0.0, None, now);
        assert_eq!(pacer.peers.lock().len(), 1);
        pacer.tick(now + PEER_IDLE_TIMEOUT + Duration::from_secs(1));
        assert_eq!(pacer.peers.lock().len(), 0);
    }

    #[test]
    fn pacing_interval_uses_bits_not_bytes() {
        assert_eq!(
            duration_for_bytes(1000, 8_000_000_000),
            Duration::from_micros(1)
        );
    }

    #[test]
    fn pacing_reservations_are_jittered_but_bounded_and_mean_preserving() {
        let now = Instant::now();
        let mut controller = BbrLikeController::new(now);
        // The first reservation always lands at `now`; every later one is a
        // jittered interval stacked on the previous send time.
        assert_eq!(controller.reserve(1200, now), Duration::ZERO);
        let base = duration_for_bytes(1200, controller.pacing_bps);
        let lower = base.mul_f64(1.0 - PACING_JITTER);
        let upper = base.mul_f64(1.0 + PACING_JITTER);

        const SAMPLES: u32 = 512;
        let mut previous = Duration::ZERO;
        let mut total = Duration::ZERO;
        for _ in 0..SAMPLES {
            let cumulative = controller.reserve(1200, now);
            let sample = cumulative - previous;
            previous = cumulative;
            assert!(sample >= lower && sample <= upper);
            total += sample;
        }
        let mean = total / SAMPLES;
        assert!(mean >= base.mul_f64(0.97) && mean <= base.mul_f64(1.03));
    }
}
