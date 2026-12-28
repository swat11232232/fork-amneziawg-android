//! Titanium: the userspace engine's autonomous, BBR-inspired UDP pacer.
//!
//! Every peer endpoint gets its own Titanium controller: a bandwidth/RTT
//! model plus a Startup/Drain/ProbeBW/ProbeRTT state machine that together
//! drive a pacing rate and a congestion window. Titanium is BBR-*inspired*,
//! not BBR: the kernel's TCP BBR is clocked by per-packet ACKs, while
//! AmneziaWG runs over UDP and this engine has no ACK channel. Titanium
//! therefore feeds its model from what awgtun already exposes - received-byte
//! delivery samples, the downstream loss estimate, and the handshake RTT -
//! and it never rewrites packet bytes, invents UDP ACKs, or needs sysctl or
//! root-level tuning.

use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

const INITIAL_BANDWIDTH_BPS: u64 = 20_000_000;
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

// Titanium uses a faster BBR-style exponential startup than a 2.0 gain.
// The cwnd gain is slightly higher so its derived rate cap does not cancel
// the more aggressive pacing gain. The wider ProbeBW up/down cycle is
// symmetric: its average gain remains 1.0 while probing more aggressively.
const STARTUP_PACING_GAIN: f64 = 4.0 * std::f64::consts::LN_2;
const STARTUP_CWND_GAIN: f64 = 2.0 / std::f64::consts::LN_2;
const PROBE_GAINS: [f64; 8] = [1.5, 0.5, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TitaniumState {
    Startup,
    Drain,
    ProbeBw,
    ProbeRtt,
}

impl TitaniumState {
    /// Numeric code used on the ConnectRPC wire (`TitaniumPeerState.state`
    /// in `session.proto`). Kept next to the state machine so the mapping
    /// cannot drift away from the variants.
    pub(crate) fn rpc_code(self) -> u32 {
        match self {
            TitaniumState::Startup => 1,
            TitaniumState::Drain => 2,
            TitaniumState::ProbeBw => 3,
            TitaniumState::ProbeRtt => 4,
        }
    }
}

/// Point-in-time view of one endpoint's Titanium controller. This is the
/// internal representation handed to the session RPC; it deliberately does
/// not depend on the generated Protobuf types.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TitaniumPeerSnapshot {
    pub(crate) endpoint: SocketAddr,
    pub(crate) state: TitaniumState,
    pub(crate) pacing_bps: u64,
    pub(crate) bottleneck_bps: u64,
    pub(crate) cwnd_bytes: u64,
    pub(crate) min_rtt: Option<Duration>,
    pub(crate) last_rtt: Option<Duration>,
    pub(crate) loss_ppm: u32,
    pub(crate) probe_cycle: u32,
}

/// Titanium's per-endpoint controller: the bandwidth/RTT model, the
/// gain schedule, and the pacing/cwnd reservation state.
///
/// BBR's TCP implementation is driven by ACK clocking. AmneziaWG runs over
/// UDP and does not expose per-packet ACKs through this engine, so this type
/// uses the feedback available from awgtun: received-byte delivery samples,
/// downstream loss, and handshake RTT. It deliberately does not claim to be
/// the kernel TCP BBR algorithm; "Titanium" is the name this engine gives to
/// its own approximation.
pub(crate) struct TitaniumController {
    state: TitaniumState,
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
}

impl TitaniumController {
    pub(crate) fn new(now: Instant) -> Self {
        let mut controller = Self {
            state: TitaniumState::Startup,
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
        if self.state == TitaniumState::Startup {
            self.state = TitaniumState::ProbeBw;
            self.probe_cycle = 0;
        }
        self.update_rates();
    }

    /// Advance the autonomous Startup/Drain/ProbeBW/ProbeRTT state machine.
    pub(crate) fn tick(&mut self, now: Instant) {
        if self.state == TitaniumState::ProbeRtt {
            if self
                .probe_rtt_until
                .is_some_and(|until| now >= until)
            {
                self.state = TitaniumState::ProbeBw;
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
            self.state = TitaniumState::ProbeRtt;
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
            TitaniumState::Startup => {
                let grew_by_quarter = self.bottleneck_bps
                    >= self.last_round_rate.saturating_mul(5) / 4;
                if grew_by_quarter {
                    self.startup_low_rounds = 0;
                } else {
                    self.startup_low_rounds = self.startup_low_rounds.saturating_add(1);
                }
                if self.startup_low_rounds >= 3 {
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

    /// Reserve a future sending slot and return how long the caller should
    /// sleep. Reservations are made while holding the adapter lock, so
    /// concurrent tasks cannot all sleep for the same interval and burst.
    pub(crate) fn reserve(&mut self, bytes: usize, now: Instant) -> Duration {
        self.tick(now);
        let interval = duration_for_bytes(bytes.max(1) as u64, self.pacing_bps);
        let start = match self.next_send {
            Some(next) if next > now => next,
            _ => now,
        };
        self.next_send = Some(start + interval);
        start.saturating_duration_since(now)
    }

    fn update_rates(&mut self) {
        let rtt = self
            .min_rtt
            .unwrap_or(Duration::from_millis(100))
            .as_secs_f64();
        let cwnd_gain = match self.state {
            TitaniumState::ProbeRtt => 0.0,
            TitaniumState::Startup => STARTUP_CWND_GAIN,
            TitaniumState::Drain | TitaniumState::ProbeBw => 2.0,
        };
        let cwnd = (self.bottleneck_bps as f64 * rtt * cwnd_gain / 8.0)
            .round()
            .clamp(MIN_CWND_BYTES as f64, MAX_CWND_BYTES as f64) as u64;
        self.cwnd_bytes = cwnd;

        let gain = match self.state {
            TitaniumState::Startup => STARTUP_PACING_GAIN,
            TitaniumState::Drain => 0.5,
            TitaniumState::ProbeBw => PROBE_GAINS[self.probe_cycle],
            TitaniumState::ProbeRtt => 1.0,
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

fn duration_for_bytes(bytes: u64, rate_bps: u64) -> Duration {
    let nanos = (bytes as u128)
        .saturating_mul(8)
        .saturating_mul(1_000_000_000)
        / rate_bps.max(1) as u128;
    Duration::from_nanos(nanos.clamp(1, u64::MAX as u128) as u64)
}

struct TitaniumPeer {
    controller: TitaniumController,
    last_rx_bytes: Option<usize>,
    last_observation: Instant,
    last_loss: f32,
}

impl TitaniumPeer {
    fn new(now: Instant) -> Self {
        Self {
            controller: TitaniumController::new(now),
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

    /// Fold one externally reported pacing sample into the controller. This
    /// mirrors [`TitaniumPeer::observe`] field for field; the only
    /// difference is that delivery is reported as a byte count over an
    /// elapsed interval instead of being derived from cumulative counters.
    fn report(
        &mut self,
        delivered_bytes: u64,
        elapsed: Duration,
        rtt: Option<Duration>,
        loss_ppm: u32,
        now: Instant,
    ) {
        if let Some(rtt) = rtt {
            self.controller.on_rtt(rtt, now);
        }
        if delivered_bytes > 0 && !elapsed.is_zero() {
            self.controller.on_delivery(delivered_bytes, elapsed, rtt, now);
        }

        let loss = loss_ppm.min(1_000_000) as f32 / 1_000_000.0;
        if loss > self.last_loss + 0.01 {
            self.controller.on_loss(loss);
        }
        self.last_loss = loss;
        self.last_observation = now;
    }

    fn snapshot(&self, endpoint: SocketAddr) -> TitaniumPeerSnapshot {
        let loss_ppm = if self.last_loss.is_finite() {
            (self.last_loss.clamp(0.0, 1.0) * 1_000_000.0).round() as u32
        } else {
            0
        };
        TitaniumPeerSnapshot {
            endpoint,
            state: self.controller.state,
            pacing_bps: self.controller.pacing_bps,
            bottleneck_bps: self.controller.bottleneck_bps,
            cwnd_bytes: self.controller.cwnd_bytes,
            min_rtt: self.controller.min_rtt,
            last_rtt: self.controller.last_rtt,
            loss_ppm,
            probe_cycle: self.controller.probe_cycle as u32,
        }
    }
}

/// Titanium's shared entry point: per-endpoint asynchronous pacing used by
/// all engine tasks. Handshake and cookie control datagrams stay outside it.
pub(crate) struct TitaniumPacer {
    peers: Mutex<HashMap<SocketAddr, TitaniumPeer>>,
}

impl TitaniumPacer {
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
                .or_insert_with(|| TitaniumPeer::new(now))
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
            .or_insert_with(|| TitaniumPeer::new(now))
            .observe(rx_bytes, loss, rtt_ms, now);
    }

    /// Snapshot every known endpoint, sorted by endpoint text so RPC
    /// responses are deterministic. Controllers are ticked at `now` first,
    /// mirroring the engine timer path, so the snapshot reflects the state
    /// machine as of the read rather than as of the last timer tick.
    pub(crate) fn snapshot(&self, now: Instant) -> Vec<TitaniumPeerSnapshot> {
        let mut peers = self.peers.lock();
        for peer in peers.values_mut() {
            peer.controller.tick(now);
        }
        let mut snapshots: Vec<TitaniumPeerSnapshot> = peers
            .iter()
            .map(|(endpoint, peer)| peer.snapshot(*endpoint))
            .collect();
        snapshots.sort_by_cached_key(|snapshot| snapshot.endpoint.to_string());
        snapshots
    }

    /// Feed one pacing feedback sample into the controller for `endpoint`
    /// (creating it on first use) and return the updated snapshot.
    pub(crate) fn report_sample(
        &self,
        endpoint: SocketAddr,
        delivered_bytes: u64,
        elapsed: Duration,
        rtt: Option<Duration>,
        loss_ppm: u32,
        now: Instant,
    ) -> TitaniumPeerSnapshot {
        let mut peers = self.peers.lock();
        let peer = peers
            .entry(endpoint)
            .or_insert_with(|| TitaniumPeer::new(now));
        peer.report(delivered_bytes, elapsed, rtt, loss_ppm, now);
        peer.snapshot(endpoint)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reservations_do_not_allow_an_immediate_burst() {
        let now = Instant::now();
        let mut controller = TitaniumController::new(now);
        assert_eq!(controller.reserve(1200, now), Duration::ZERO);
        assert!(controller.reserve(1200, now) > Duration::ZERO);
    }

    #[test]
    fn delivery_and_rtt_feedback_update_the_model() {
        let now = Instant::now();
        let mut controller = TitaniumController::new(now);
        let initial = controller.pacing_bps;
        controller.on_delivery(
            4_000_000,
            Duration::from_secs(1),
            Some(Duration::from_millis(20)),
            now,
        );
        assert!(controller.pacing_bps > initial);
        assert_eq!(controller.min_rtt, Some(Duration::from_millis(20)));
    }

    #[test]
    fn aggressive_startup_and_probe_gains_reach_the_pacer() {
        let now = Instant::now();
        let mut controller = TitaniumController::new(now);
        controller.bottleneck_bps = 100_000_000;
        controller.min_rtt = Some(Duration::from_millis(20));

        controller.update_rates();
        assert!(controller.pacing_bps > 250_000_000);

        controller.state = TitaniumState::ProbeBw;
        controller.probe_cycle = 0;
        controller.update_rates();
        assert!(controller.pacing_bps >= 150_000_000);

        controller.probe_cycle = 1;
        controller.update_rates();
        assert!(controller.pacing_bps <= 50_000_000);
    }

    #[test]
    fn loss_backs_off_without_manual_configuration() {
        let now = Instant::now();
        let mut controller = TitaniumController::new(now);
        let initial = controller.pacing_bps;
        controller.on_loss(0.5);
        assert!(controller.pacing_bps < initial);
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
    fn idle_peer_context_is_reclaimed() {
        let now = Instant::now();
        let pacer = TitaniumPacer::new();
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
    fn state_rpc_codes_are_stable() {
        assert_eq!(TitaniumState::Startup.rpc_code(), 1);
        assert_eq!(TitaniumState::Drain.rpc_code(), 2);
        assert_eq!(TitaniumState::ProbeBw.rpc_code(), 3);
        assert_eq!(TitaniumState::ProbeRtt.rpc_code(), 4);
    }

    #[test]
    fn reported_sample_is_fed_to_the_controller_and_snapshotted() {
        let now = Instant::now();
        let pacer = TitaniumPacer::new();
        let endpoint: SocketAddr = "192.0.2.1:51820".parse().unwrap();

        let snapshot = pacer.report_sample(
            endpoint,
            4_000_000,
            Duration::from_secs(1),
            Some(Duration::from_millis(20)),
            500_000,
            now,
        );
        assert_eq!(snapshot.endpoint, endpoint);
        assert!(snapshot.pacing_bps > 0);
        assert_eq!(snapshot.min_rtt, Some(Duration::from_millis(20)));
        assert_eq!(snapshot.last_rtt, Some(Duration::from_millis(20)));
        assert_eq!(snapshot.loss_ppm, 500_000);

        // The same endpoint is still reported on the next snapshot read.
        let snapshots = pacer.snapshot(now);
        assert_eq!(snapshots.len(), 1);
        assert_eq!(snapshots[0].endpoint, endpoint);
    }

    #[test]
    fn snapshot_is_empty_before_any_peer_is_known() {
        let pacer = TitaniumPacer::new();
        assert!(pacer.snapshot(Instant::now()).is_empty());
    }
}
