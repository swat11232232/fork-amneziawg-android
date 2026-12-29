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
//!
//! The feedback reaches Titanium over the loopback ConnectRPC service
//! (`SessionService.GetPeerPacingStats`): the engine timer publishes raw
//! awgtun counters into the RPC feed, and [`TitaniumPacer::poll_rpc`]
//! consumes the per-peer delivered bytes, elapsed time, RTT, and loss the
//! RPC endpoint derives from them. Titanium no longer reads `Tunn::stats()`
//! directly.
//!
//! Model details follow the kernel BBR / draft-ietf-ccwg-bbr (BBRv3) shape
//! where the UDP feedback permits: the bottleneck bandwidth is a
//! *windowed-max filter* over recent delivery-rate samples rather than a
//! periodic reset to the latest sample, state-machine rounds are scaled by
//! the measured RTT (a round is one feedback delay, not a fixed 100 ms),
//! `min_rtt` is only refreshed by a lower sample so the 10 s expiry actually
//! reaches ProbeRTT (which then supplies the next `min_rtt` from the minimum
//! observed during the drain), multiplicative decreases from queueing or
//! loss are applied at most once per round, and the pacer allows a bounded
//! pacing quantum ahead of schedule so sub-millisecond pacing intervals are
//! not destroyed by timer wakeup granularity (~1 ms for `tokio::sleep`).

use crate::proto::awg::session::v1::{GetPeerPacingStatsRequest, SessionServiceClient};
use connectrpc::client::HttpClient;
use parking_lot::Mutex;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

const INITIAL_BANDWIDTH_BPS: u64 = 20_000_000;
const MIN_BANDWIDTH_BPS: u64 = 1_000_000;
const MAX_BANDWIDTH_BPS: u64 = 1_000_000_000;
const INITIAL_CWND_BYTES: u64 = 128 * 1024;
const MIN_CWND_BYTES: u64 = 4 * 1280;
const MAX_CWND_BYTES: u64 = 4 * 1024 * 1024;
const ROUND_DURATION: Duration = Duration::from_millis(100);
/// Upper bound for an RTT-scaled round: pathological handshake RTTs must not
/// stretch Startup/ProbeBW phases to multi-second lengths.
const MAX_ROUND_DURATION: Duration = Duration::from_secs(1);
/// Window of the bottleneck-bandwidth max filter, in delivery samples.
const BW_FILTER_WINDOW: Duration = Duration::from_secs(10);
const MIN_RTT_WINDOW: Duration = Duration::from_secs(10);
const PROBE_RTT_DURATION: Duration = Duration::from_millis(200);
const QUEUEING_RTT_MARGIN: Duration = Duration::from_millis(10);
const PEER_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Delivery samples smaller than this are treated as application-limited
/// (keepalives, a handful of packets between RPC polls): like BBR's
/// app-limited filtering, they must not drag the bandwidth estimate down.
const MIN_DELIVERY_SAMPLE_BYTES: u64 = 8 * 1024;
/// BBRv3 tolerates up to 2% loss per round before treating loss as a
/// congestion signal worth a multiplicative decrease.
const LOSS_THRESHOLD: f64 = 0.02;
/// A reservation may run this far ahead of its schedule and still send
/// immediately. Timer wakeups are ~1 ms granular, so pacing every packet
/// at its exact (often sub-millisecond) interval would cap throughput at
/// roughly one packet per wakeup; a bounded quantum absorbs that, the
/// same trade-off kernel/fast pacing makes with per-millisecond bursts.
const PACING_QUANTUM_TIME: Duration = Duration::from_millis(5);
const PACING_MAX_BURST_BYTES: u64 = 128 * 1024;

// Titanium uses a faster BBR-style exponential startup than a 2.0 gain.
// The cwnd gain is slightly higher so its derived rate cap does not cancel
// the more aggressive pacing gain. The ProbeBW up/down probe is the gentler
// symmetric 1.25/0.75 pair (average gain 1.0): BBRv3 likewise narrowed the
// old ProbeBW extremes (up 1.25, down 0.9) to stop probing from building
// queues and then draining half the link for a round.
const STARTUP_PACING_GAIN: f64 = 4.0 * std::f64::consts::LN_2;
const STARTUP_CWND_GAIN: f64 = 2.0 / std::f64::consts::LN_2;
const PROBE_GAINS: [f64; 8] = [1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TitaniumState {
    Startup,
    Drain,
    ProbeBw,
    ProbeRtt,
}

/// Titanium's per-endpoint controller: the bandwidth/RTT model, the
/// gain schedule, and the pacing/cwnd reservation state.
///
/// BBR's TCP implementation is driven by ACK clocking. AmneziaWG runs over
/// UDP and does not expose per-packet ACKs through this engine, so this type
/// uses the feedback available from awgtun (delivered over the loopback
/// `GetPeerPacingStats` RPC): received-byte delivery samples, downstream
/// loss, and handshake RTT. It deliberately does not claim to be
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
    /// Recent delivery-rate samples `(instant, bps)` feeding the windowed
    /// max filter behind `bottleneck_bps`.
    bw_samples: VecDeque<(Instant, u64)>,
    /// Minimum RTT observed during the current ProbeRTT drain; on exit it
    /// becomes the new `min_rtt`, so a single queued sample taken right
    /// after the drain cannot inflate the estimate.
    probe_rtt_min_rtt: Option<Duration>,
    /// Last multiplicative bottleneck decrease (queueing or loss), so
    /// repeated signals within one round cause one decrease, not a
    /// compounding collapse.
    last_backoff_at: Option<Instant>,
    last_round: Instant,
    last_round_rate: u64,
    startup_low_rounds: u32,
    probe_cycle: usize,
    probe_rtt_until: Option<Instant>,
    next_send: Option<Instant>,
}

impl TitaniumController {
    pub(crate) fn new(now: Instant) -> Self {
        let mut bw_samples = VecDeque::new();
        bw_samples.push_back((now, INITIAL_BANDWIDTH_BPS));
        let mut controller = Self {
            state: TitaniumState::Startup,
            bottleneck_bps: INITIAL_BANDWIDTH_BPS,
            pacing_bps: INITIAL_BANDWIDTH_BPS,
            cwnd_bytes: INITIAL_CWND_BYTES,
            min_rtt: None,
            min_rtt_updated: now,
            last_rtt: None,
            bw_samples,
            probe_rtt_min_rtt: None,
            last_backoff_at: None,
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

        // Windowed-max filter (kernel BBR's `bottleneck_bw`): the estimate
        // is the maximum delivery rate sampled within the filter window,
        // with samples expiring one by one. This replaces the old periodic
        // reset, where the first sample after the window replaced the whole
        // estimate with whatever the (possibly idle or self-paced) sender
        // happened to deliver in that one interval. Application-limited
        // samples (few bytes per poll interval) never enter the filter.
        if delivered_bytes >= MIN_DELIVERY_SAMPLE_BYTES {
            self.prune_bw_samples(now);
            self.bw_samples.push_back((now, sample_bps));
            self.recompute_bottleneck();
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

        if self.state == TitaniumState::ProbeRtt {
            self.probe_rtt_min_rtt = Some(match self.probe_rtt_min_rtt {
                Some(minimum) => minimum.min(rtt),
                None => rtt,
            });
        }

        // Only a lower sample refreshes `min_rtt`. Refreshing it with the
        // first sample seen after the filter window expires would (a) let
        // a queue-inflated sample become the new minimum before ProbeRTT
        // has drained anything - the premature `min_rtt` inflation the
        // BBR draft discusses - and (b) restart the expiry stamp on every
        // poll, which made ProbeRTT unreachable in steady state. Expiry is
        // handled by `tick` entering ProbeRTT; the drain supplies the next
        // minimum via `probe_rtt_min_rtt`.
        let refresh_min = self.min_rtt.is_none_or(|minimum| rtt < minimum);
        if refresh_min {
            self.min_rtt = Some(rtt);
            self.min_rtt_updated = now;
        }

        if is_new_sample {
            if let Some(minimum) = self.min_rtt {
                // A sustained RTT increase is a queueing signal. Back off
                // conservatively instead of waiting for packet loss, but at
                // most once per round: RTT samples arrive every timer tick
                // and each distinct value is "new", so an ungated cut would
                // compound to the rate floor under a persistent queue.
                if rtt > minimum * 2 + QUEUEING_RTT_MARGIN && self.backoff_allowed(now) {
                    self.scale_bottleneck(0.9, now);
                    self.last_backoff_at = Some(now);
                }
            }
        }
        self.update_rates();
    }

    /// Apply an autonomous loss response. Loss at or below the BBRv3
    /// tolerance (2% per round) is treated as noise/interference, not
    /// congestion. Above it, the estimate is scaled by `(1 - loss)` at
    /// most once per round - the observer already calls this only when
    /// the reported loss increases, and the round gate additionally stops
    /// bursts of send errors from compounding into a collapse to the
    /// rate floor. The UDP adapter's send-error path feeds the same gate.
    pub(crate) fn on_loss(&mut self, loss: f32, now: Instant) {
        if !loss.is_finite() {
            return;
        }
        let loss = loss.clamp(0.0, 1.0) as f64;
        if loss <= LOSS_THRESHOLD || !self.backoff_allowed(now) {
            return;
        }
        let factor = (1.0 - loss).clamp(0.5, 1.0);
        self.scale_bottleneck(factor, now);
        self.last_backoff_at = Some(now);
        if self.state == TitaniumState::Startup {
            // Loss during ramp-up means the queue built by Startup is
            // already overflowing: drain it before probing, as BBR does.
            self.state = TitaniumState::Drain;
        }
        self.update_rates();
    }

    /// Advance the autonomous Startup/Drain/ProbeBW/ProbeRTT state machine.
    pub(crate) fn tick(&mut self, now: Instant) {
        if self.prune_bw_samples(now) {
            self.recompute_bottleneck();
        }
        if self.state == TitaniumState::ProbeRtt {
            if self
                .probe_rtt_until
                .is_some_and(|until| now >= until)
            {
                self.state = TitaniumState::ProbeBw;
                self.probe_rtt_until = None;
                self.probe_cycle = 0;
                // The drain measured the path at its emptiest: adopt its
                // minimum instead of discarding the estimate and accepting
                // the next (possibly re-queued) sample as the new minimum.
                self.min_rtt = self.probe_rtt_min_rtt.take();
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
            self.probe_rtt_min_rtt = None;
            self.update_rates();
            return;
        }

        if now.saturating_duration_since(self.last_round) < self.round_duration() {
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
    ///
    /// A slot scheduled at most one pacing quantum (5 ms of traffic, capped
    /// at 128 KiB) ahead of `now` is released immediately: `tokio::sleep`
    /// wakeups are ~1 ms granular, so exact per-packet intervals below that
    /// would otherwise serialize a sequential sender to about one packet
    /// per wakeup regardless of the pacing rate. The schedule still
    /// advances by the packet's interval, so the *average* rate (and the
    /// bound on how far the schedule can run ahead of the clock) is
    /// unchanged - only the sub-quantum jitter is traded for throughput.
    pub(crate) fn reserve(&mut self, bytes: usize, now: Instant) -> Duration {
        self.tick(now);
        let interval = duration_for_bytes(bytes.max(1) as u64, self.pacing_bps);
        let start = match self.next_send {
            Some(next) if next > now => next,
            _ => now,
        };
        self.next_send = Some(start + interval);
        let delay = start.saturating_duration_since(now);
        let quantum_window = PACING_QUANTUM_TIME
            .min(duration_for_bytes(PACING_MAX_BURST_BYTES, self.pacing_bps));
        if delay <= quantum_window {
            Duration::ZERO
        } else {
            delay
        }
    }

    /// One feedback round. BBR rounds are ACK-clocked; here rounds are
    /// time-based, so a round must last at least one RTT - otherwise
    /// Startup can exit (3 rounds) and ProbeBW can cycle through its
    /// gains before any feedback about the current rate has had time to
    /// arrive on a long-RTT path. Floored at the poll cadence scale,
    /// capped for pathological RTTs.
    fn round_duration(&self) -> Duration {
        self.min_rtt.map_or(ROUND_DURATION, |rtt| {
            rtt.max(ROUND_DURATION).min(MAX_ROUND_DURATION)
        })
    }

    /// Whether a multiplicative decrease may be applied at `now` (no
    /// decrease within the current round yet).
    fn backoff_allowed(&self, now: Instant) -> bool {
        self.last_backoff_at.is_none_or(|at| {
            now.saturating_duration_since(at) >= self.round_duration()
        })
    }

    /// Drop samples older than the filter window; returns whether the
    /// retained set changed (so callers can skip a max recomputation on
    /// the per-packet `tick` path when nothing expired).
    fn prune_bw_samples(&mut self, now: Instant) -> bool {
        let mut pruned = false;
        while self
            .bw_samples
            .front()
            .is_some_and(|(at, _)| now.saturating_duration_since(*at) >= BW_FILTER_WINDOW)
        {
            self.bw_samples.pop_front();
            pruned = true;
        }
        pruned
    }

    /// `bottleneck_bps` is the windowed maximum of the retained samples.
    /// With no retained sample (idle past the window) the last estimate is
    /// frozen rather than reset - an idle sender has measured nothing.
    fn recompute_bottleneck(&mut self) {
        if let Some(max) = self.bw_samples.iter().map(|(_, bps)| *bps).max() {
            self.bottleneck_bps = max.max(MIN_BANDWIDTH_BPS);
        }
    }

    /// Scale every retained sample (and, if the filter is empty, the
    /// frozen estimate) by `factor`, so a congestion backoff applies to
    /// the filter instead of being overwritten by the next recompute.
    fn scale_bottleneck(&mut self, factor: f64, now: Instant) {
        self.prune_bw_samples(now);
        if self.bw_samples.is_empty() {
            self.bw_samples.push_back((
                now,
                ((self.bottleneck_bps as f64 * factor) as u64).max(MIN_BANDWIDTH_BPS),
            ));
        } else {
            for (_, bps) in &mut self.bw_samples {
                *bps = (*bps as f64 * factor) as u64;
            }
        }
        self.recompute_bottleneck();
    }

    fn update_rates(&mut self) {
        let rtt = self
            .min_rtt
            .unwrap_or(Duration::from_millis(100))
            .as_secs_f64();
        let cwnd_gain = match self.state {
            // BBRv3 cuts ProbeRTT inflight only to ~0.5 x BDP instead of
            // BBRv1's 4 packets: enough to drain the queue this pacer can
            // build, without a near-total throughput dip every 10 s.
            TitaniumState::ProbeRtt => 0.5,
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

    /// Incorporate one RPC pacing sample: the delivered bytes and elapsed
    /// window are derived by the `GetPeerPacingStats` endpoint, so this
    /// only forwards them (plus RTT and loss) to the controller.
    fn observe(
        &mut self,
        delivered_bytes: u64,
        elapsed: Duration,
        loss: f32,
        rtt: Option<Duration>,
        now: Instant,
    ) {
        if let Some(rtt) = rtt {
            self.controller.on_rtt(rtt, now);
        }
        self.last_observation = now;
        if delivered_bytes > 0 && !elapsed.is_zero() {
            self.controller
                .on_delivery(delivered_bytes, elapsed, rtt, now);
        }

        let loss = if loss.is_finite() {
            loss.clamp(0.0, 1.0)
        } else {
            0.0
        };
        if loss > self.last_loss + 0.01 {
            self.controller.on_loss(loss, now);
        }
        self.last_loss = loss;
    }
}

/// Reassemble a peer endpoint from the textual IP and port carried by an RPC
/// pacing sample. Constructing the address (rather than parsing a joined
/// string) keeps IPv6 endpoints unambiguous.
fn endpoint_from_rpc(ip: &str, port: u32) -> Option<SocketAddr> {
    let ip: IpAddr = ip.parse().ok()?;
    let port = u16::try_from(port).ok()?;
    Some(SocketAddr::new(ip, port))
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
            // `on_loss` gates it to one decrease per round, so a burst of
            // failing sends backs off once instead of collapsing the rate.
            peer.controller.on_loss(0.1, Instant::now());
        }
    }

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
        self.peers
            .lock()
            .entry(endpoint)
            .or_insert_with(|| TitaniumPeer::new(now))
            .observe(delivered_bytes, elapsed, loss, rtt, now);
    }

    /// Fetch per-peer pacing feedback through the loopback
    /// `SessionService.GetPeerPacingStats` RPC and fold every sample into
    /// its endpoint's controller. A failed call (e.g. the listener is
    /// momentarily busy) simply skips this round: the last computed pacing
    /// rate stays in effect and the next poll retries.
    pub(crate) async fn poll_rpc(&self, client: &SessionServiceClient<HttpClient>) {
        let Ok(response) = client
            .get_peer_pacing_stats(GetPeerPacingStatsRequest {
                ..Default::default()
            })
            .await
        else {
            return;
        };
        let now = Instant::now();
        for peer in response.into_owned().peers {
            let Some(endpoint) = endpoint_from_rpc(&peer.endpoint_ip, peer.endpoint_port) else {
                continue;
            };
            self.observe_sample(
                endpoint,
                peer.delivered_bytes,
                Duration::from_millis(peer.elapsed_ms),
                peer.loss,
                peer.rtt_ms,
                now,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reservations_allow_only_a_bounded_quantum_burst() {
        let now = Instant::now();
        let mut controller = TitaniumController::new(now);
        assert_eq!(controller.reserve(1200, now), Duration::ZERO);

        // Timer wakeups are ~1 ms granular, so a bounded quantum of
        // packets may leave immediately; beyond it, pacing delay appears.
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
        assert!(
            (120_000_000..=130_000_000).contains(&controller.pacing_bps),
            "probe-up gain 1.25, got {}",
            controller.pacing_bps
        );

        controller.probe_cycle = 1;
        controller.update_rates();
        assert!(
            (70_000_000..=80_000_000).contains(&controller.pacing_bps),
            "probe-down gain 0.75, got {}",
            controller.pacing_bps
        );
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

        // BBRv3-style tolerance: 1% loss is noise, not congestion.
        controller.on_loss(0.01, now);
        assert_eq!(controller.bottleneck_bps, before);

        controller.on_loss(0.5, now);
        let after_first = controller.bottleneck_bps;
        assert!(after_first < before);

        // A second loss signal in the same round must not compound.
        controller.on_loss(0.5, now);
        assert_eq!(controller.bottleneck_bps, after_first);

        // After one round (100 ms floor with no RTT sample yet) it may.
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

        // Distinct inflated RTT values keep arriving every tick; none of
        // them within the same round may cut the estimate again.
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

        controller.on_delivery(
            6_250_000,
            Duration::from_secs(1),
            None,
            t0 + Duration::from_secs(9),
        );
        assert_eq!(controller.bottleneck_bps, 100_000_000);

        // The 100 Mbps sample expires, but the 50 Mbps sample is still in
        // the window: the estimate falls to 50, not to this sample's 10.
        controller.on_delivery(
            1_250_000,
            Duration::from_secs(1),
            None,
            t0 + Duration::from_secs(11),
        );
        assert_eq!(controller.bottleneck_bps, 50_000_000);
    }

    #[test]
    fn app_limited_samples_do_not_lower_the_estimate() {
        let t0 = Instant::now();
        let mut controller = TitaniumController::new(t0);
        controller.on_delivery(12_500_000, Duration::from_secs(1), None, t0);
        assert_eq!(controller.bottleneck_bps, 100_000_000);

        // Keepalive-sized deliveries between polls carry no rate signal.
        controller.on_delivery(
            100,
            Duration::from_secs(1),
            None,
            t0 + Duration::from_secs(1),
        );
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
        assert_eq!(
            controller.round_duration(),
            Duration::from_millis(500)
        );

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

        // First sample after the 10 s filter window, arriving queued.
        // It must neither become the minimum nor restart the expiry
        // stamp, or ProbeRTT would never be entered in steady state.
        controller.on_rtt(
            Duration::from_millis(90),
            now + MIN_RTT_WINDOW + Duration::from_secs(1),
        );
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

        // Higher than the expired minimum, but measured while drained:
        // this is the path's current propagation delay.
        controller.on_rtt(
            Duration::from_millis(25),
            entry + Duration::from_millis(10),
        );
        controller.tick(entry + PROBE_RTT_DURATION);
        assert_eq!(controller.state, TitaniumState::ProbeBw);
        assert_eq!(controller.min_rtt, Some(Duration::from_millis(25)));
    }

    #[test]
    fn probe_rtt_paces_at_half_the_estimated_bdp() {
        let now = Instant::now();
        let mut controller = TitaniumController::new(now);
        controller.bottleneck_bps = 100_000_000;
        controller.min_rtt = Some(Duration::from_millis(20));
        controller.state = TitaniumState::ProbeRtt;
        controller.update_rates();
        assert!(
            (49_000_000..=51_000_000).contains(&controller.pacing_bps),
            "got {}",
            controller.pacing_bps
        );
    }

    #[test]
    fn idle_peer_context_is_reclaimed() {
        let now = Instant::now();
        let pacer = TitaniumPacer::new();
        let endpoint = "192.0.2.1:51820".parse().unwrap();
        pacer.observe_sample(endpoint, 0, Duration::ZERO, 0.0, None, now);
        assert_eq!(pacer.peers.lock().len(), 1);
        pacer.tick(now + PEER_IDLE_TIMEOUT + Duration::from_secs(1));
        assert_eq!(pacer.peers.lock().len(), 0);
    }

    #[test]
    fn rpc_sample_drives_the_peer_controller() {
        let now = Instant::now();
        let pacer = TitaniumPacer::new();
        let endpoint = "192.0.2.1:51820".parse().unwrap();
        pacer.observe_sample(endpoint, 0, Duration::ZERO, 0.0, None, now);
        let initial = pacer.peers.lock()[&endpoint].controller.pacing_bps;

        // A delivered/elapsed/RTT sample as returned by GetPeerPacingStats.
        pacer.observe_sample(
            endpoint,
            4_000_000,
            Duration::from_secs(1),
            0.0,
            Some(20),
            now,
        );
        let peers = pacer.peers.lock();
        assert!(peers[&endpoint].controller.pacing_bps > initial);
        assert_eq!(
            peers[&endpoint].controller.min_rtt,
            Some(Duration::from_millis(20))
        );
    }

    #[test]
    fn rpc_endpoints_parse_for_both_families_and_reject_garbage() {
        assert_eq!(
            endpoint_from_rpc("192.0.2.1", 51820),
            Some("192.0.2.1:51820".parse().unwrap())
        );
        assert_eq!(
            endpoint_from_rpc("2001:db8::1", 51820),
            Some("[2001:db8::1]:51820".parse().unwrap())
        );
        assert_eq!(endpoint_from_rpc("not-an-ip", 51820), None);
        assert_eq!(endpoint_from_rpc("192.0.2.1", 70_000), None);
    }

    #[test]
    fn pacing_interval_uses_bits_not_bytes() {
        assert_eq!(
            duration_for_bytes(1000, 8_000_000_000),
            Duration::from_micros(1)
        );
    }
}
