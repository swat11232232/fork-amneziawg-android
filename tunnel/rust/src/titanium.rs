//! Titanium: the userspace engine's autonomous, BBR-inspired UDP pacer.
//!
//! Every peer endpoint gets its own Titanium controller: a bandwidth/RTT
//! model plus a Startup/Drain/ProbeBW/ProbeRTT state machine that together
//! drive a pacing rate and a congestion window. Titanium is BBR-*inspired*,
//! not BBR: the kernel's TCP BBR is clocked by per-packet ACKs, while
//! AmneziaWG runs over UDP and this engine has no ACK channel. Titanium
//! therefore feeds its model from what awgtun already exposes - received-byte
//! delivery samples, the downstream loss estimate, and RTT samples - and it
//! never rewrites packet bytes, invents UDP ACKs, or needs sysctl or
//! root-level tuning.
//!
//! ## Feedback path: shared memory, not RPC
//!
//! The engine timer publishes the raw awgtun counters into a lock-free feed
//! (`crate::pacing::PacingFeed`: one seqlock slot of `AtomicU64`/`AtomicU32`
//! per peer), and [`TitaniumPacer::pump`] reads that snapshot in-process.
//! `SessionService.GetPeerPacingStats` still exists, but it is now only the
//! *external* API for the Android UI. Nothing in Titanium's control loop
//! serializes a protobuf, opens a socket, or waits for a task to be woken:
//! those costs (HTTP framing plus two loopback wakeups per peer per tick) were
//! pure latency added to the pacing decision that the decision was then blamed
//! for. Each consumer also keeps its own delivered/elapsed baseline, so a
//! UI polling faster than the timer cannot shorten the window Titanium sees.
//!
//! ## RTT: inbound traffic, not only the handshake
//!
//! The handshake RTT awgtun reports is refreshed only when a handshake runs -
//! every couple of minutes on a healthy tunnel - which is far too slow for a
//! controller whose rounds are RTT-scaled and whose `min_rtt` filter expires
//! after 10 s. Titanium therefore also samples RTT from inbound traffic:
//! [`TitaniumController::on_send`] remembers when the first datagram of a
//! *quiet* period left for an endpoint, and
//! [`TitaniumController::on_inbound`] turns the next authenticated datagram
//! from that endpoint into a sample of `now - last_send`. The quiet-period
//! rule matters: under sustained two-way traffic the datagram that comes back
//! answers something much older than our latest send, so pairing it with that
//! send would fabricate a sub-millisecond RTT and collapse the BDP estimate -
//! such traffic simply yields no samples. What remains is an *upper* bound on
//! the round trip, which is what a min filter wants: the minimum over many
//! opportunities approaches the propagation delay, and anything inflated is
//! either absorbed by the filter or becomes the queueing signal. Samples far
//! *below* the current estimate are treated as suspects and need several
//! confirmations before they may lower `min_rtt`, following the same
//! plausibility reasoning as QUIC's use of `min_rtt` to reject implausible
//! samples. Only the first datagram back consumes an opportunity, so a burst
//! of returns cannot flood the queueing detector.
//!
//! ## Startup fairness
//!
//! Startup's exponential gain is what makes the pacer useful, and it is also
//! the phase that damages co-flows: it deliberately builds a standing queue,
//! which loss-based competitors see as congestion. Titanium keeps the gain
//! (a timid gain mostly starves this flow, and the literature says the flow
//! that grabs more during Startup keeps it), and instead bounds the *time*
//! spent in that state:
//!
//! - the plateau test (three rounds without a 25% bandwidth gain, counted
//!   only in rounds that carried a real delivery sample - an
//!   application-limited round measures our send rate, not the path),
//! - loss above the BBRv3 tolerance, which leaves Startup for Drain,
//! - a queueing test: two consecutive rounds with `latest_rtt` at least
//!   `1.25x min_rtt` exit to Drain early. This is the Hystart++-like early
//!   exit that real-time BBR variants propose, made cheaper here by the round
//!   gate: one round is one RTT, not one timer tick,
//! - a hard 2 s cap, so a path that never plateaus (or that hides growth
//!   behind progressive queueing) cannot ramp forever.
//!
//! Leaving Startup early is cheap: the next ProbeBW cycle starts with the
//! 1.25 up-probe anyway, so a spurious exit costs a round and does not lock
//! the pacer into a low rate.
//!
//! ## One quantum, one send
//!
//! Pacing and transmission are separated on purpose. The pacer answers "how
//! long may the caller wait" ([`TitaniumPacer::reserve`]) and the engine's UDP
//! adapter sleeps for that delay before sending each datagram, so the pacing
//! quantum bounds how often a peer is fed. The batching-free adapter does not
//! depend on Titanium being in any particular state: a run where nothing is
//! ever delayed still paces each datagram the same way, and control datagrams
//! (handshakes, cookies) always bypass the pacer.
//!
//! ## Model details
//!
//! The model follows the kernel BBR / draft-ietf-ccwg-bbr (BBRv3) shape
//! where the UDP feedback permits: the bottleneck bandwidth is a *windowed-max
//! filter* over recent delivery-rate samples rather than a periodic reset to
//! the latest sample, state-machine rounds are scaled by the measured RTT (a
//! round is one feedback delay, not a fixed 100 ms), `min_rtt` is only
//! refreshed by a lower sample so the 10 s expiry actually reaches ProbeRTT
//! (which then supplies the next `min_rtt` from the minimum observed during the
//! drain), multiplicative decreases from queueing or loss are applied at most
//! once per round, and the pacer allows a bounded pacing quantum ahead of
//! schedule so sub-millisecond pacing intervals are not destroyed by timer
//! wakeup granularity (~1 ms for `tokio::sleep`).
//!
//! ## L4S mode (RFC 9330/9331)
//!
//! With L4S enabled per endpoint, Titanium runs the scalable-congestion
//! regime the L4S architecture expects of senders that tag packets
//! ECT(1): the network marks CE at a very shallow queue (about a
//! millisecond) instead of dropping, and the sender answers each CE
//! fraction with an immediate, proportional, smoothed yield rather than
//! a loss-style collapse. Concretely, in L4S mode:
//!
//! - delivered-byte CE fractions feed a DCTCP-style alpha EMA and the
//!   bottleneck estimate is cut by `alpha / 2` at most once per round
//!   (the shared backoff gate), so the average recovery time stays at
//!   half a round whatever the flow rate - the scalability invariant;
//! - CE during Startup leaves for Drain, like loss does;
//! - queueing thresholds tighten to L4S-shallow depths (queueing RTT
//!   backoff and the Startup queueing exit trigger at a few percent of
//!   RTT inflation instead of 1.25x-2x), because an L4S flow must not
//!   build the standing queue a Classic flow tolerates;
//! - packet loss keeps the Classic (Reno-friendly) response, as RFC
//!   9331 requires of scalable congestion controls beside Classic ones.
//!
//! CE arrives as exact per-datagram counts from the engine's recvmsg
//! ancillary data, not the one-bit-per-RTT feedback Classic ECN was
//! designed around. And because a Classic ECN AQM sharing a queue marks
//! at deep-queue thresholds, RFC 9331 also requires monitoring for
//! exactly that: CE observed while the RTT sits far above the
//! propagation floor latches L4S off for the endpoint (three strikes),
//! after which the Classic law and thresholds apply unchanged. The
//! socket-level ECT(1) tagging itself is the engine's job (it owns the
//! sockets); Titanium decides whether the endpoints it paces run the
//! L4S law, and a Classic replacement stays one constructor flag away,
//! as the RFC requires.

use crate::pacing::{DeltaTracker, PacingFeed};
use parking_lot::Mutex;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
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
/// (keepalives, a handful of packets between feed samples): like BBR's
/// app-limited filtering, they must not drag the bandwidth estimate down.
const MIN_DELIVERY_SAMPLE_BYTES: u64 = 8 * 1024;
/// A pending send older than this can no longer tell us anything useful about
/// the round trip (the path was idle, or the peer is answering something much
/// older), so it produces no inbound RTT sample.
const INBOUND_RTT_HORIZON: Duration = Duration::from_secs(1);
/// Samples below this are indistinguishable from timer and syscall noise.
const MIN_INBOUND_RTT_SAMPLE: Duration = Duration::from_micros(500);
/// Minimum quiet period on the inbound path before a send may be paired with
/// the next datagram from that peer. Under continuous two-way traffic the
/// datagram that arrives was almost certainly generated long before (or
/// answers a much older datagram of ours), so pairing it with the *latest*
/// send would fabricate a tiny RTT and collapse the BDP estimate. Requiring
/// the path to have been silent for a round-trip interval keeps sampling to
/// the request/response pattern it can actually read.
const INBOUND_RTT_QUIET_FLOOR: Duration = Duration::from_millis(100);
/// An inbound sample below this fraction of the current `min_rtt` is not
/// trusted on its own: it is either a genuinely shorter path (handover, route
/// change) or a datagram that happened to arrive right after ours.
const INBOUND_RTT_PLAUSIBLE_FRACTION: f64 = 0.5;
/// Consecutive plausible-but-suspiciously-low samples needed before one may
/// lower `min_rtt`. Three independent round trips is enough to distinguish a
/// new path from a coincidence.
const INBOUND_RTT_CONFIRMATIONS: u32 = 3;
/// Startup fairness: leave Startup when the queue this pacer built is visible
/// as a standing RTT increase for this many consecutive rounds. BBRv3's own
/// Startup exit waits for a bandwidth plateau, which on a shared bottleneck
/// means up to three rounds of queue for every co-flow; the real-time BBR
/// variants instead add a delay-based exit (Hystart++-like), which is what
/// this threshold implements.
const STARTUP_QUEUEING_RTT_FACTOR: f64 = 1.25;
const STARTUP_QUEUE_ROUNDS: u32 = 2;
/// Drain oversight: the latest RTT at or below this multiple of `min_rtt`
/// means the queue Startup built has drained to the propagation floor, so
/// Drain can hand over to ProbeBW without burning a full round at the
/// drain gain. BBR leaves Drain when inflight falls to one BDP; with no
/// per-packet ACK clocking, "RTT back at the floor" is the same
/// queue-empty observation.
const DRAIN_RTT_FACTOR: f64 = 1.05;
/// L4S (RFC 9330/9331): DCTCP-style smoothing gain for the CE fraction.
/// `ecn_alpha` is an EMA of the marked fraction, updated per observation
/// window; the rate yield per round is `alpha / 2`, which keeps the
/// average recovery time at half a round regardless of flow rate - the
/// scalability invariant Prague/DCTCP are built on.
const L4S_ALPHA_GAIN: f64 = 1.0 / 16.0;
/// Datagrams accumulated before an ECN window is applied even mid-round;
/// the window is also applied at every round rollover, so slow flows
/// still react within one round.
const L4S_ECN_FLUSH_DATAGRAMS: u32 = 128;
/// Queueing headroom in L4S mode: an L4S AQM marks at about a
/// millisecond of queue, so RTT inflation past this factor plus margin
/// is already queue an L4S flow must not build.
const L4S_QUEUEING_RTT_FACTOR: f64 = 1.05;
const L4S_QUEUEING_RTT_MARGIN: Duration = Duration::from_millis(1);
/// Startup queueing-exit factor in L4S mode (Classic uses 1.25x).
const L4S_STARTUP_QUEUEING_RTT_FACTOR: f64 = 1.05;
/// Classic-AQM detection (RFC 9331): CE marks arriving while the RTT
/// sits above this factor plus margin over the propagation floor come
/// from a deep-queue Classic ECN AQM in a shared queue, not an L4S
/// shallow queue. This many consecutive such windows latch L4S off.
const L4S_CLASSIC_AQM_RTT_FACTOR: f64 = 1.25;
const L4S_CLASSIC_AQM_RTT_MARGIN: Duration = Duration::from_millis(5);
const L4S_CLASSIC_AQM_STRIKES: u32 = 3;
/// Hard fairness cap on how long any single path may stay in Startup: a path
/// that never plateaus, or that hides growth behind progressive queueing,
/// must not ramp forever.
const STARTUP_MAX_DURATION: Duration = Duration::from_secs(2);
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
    /// Whether a delivery sample carrying a rate signal arrived during
    /// the current round. BBR counts a Startup plateau only "without
    /// application limits": rounds with nothing to measure must not push
    /// Startup toward Drain.
    round_had_delivery: bool,
    probe_cycle: usize,
    probe_rtt_until: Option<Instant>,
    next_send: Option<Instant>,
    /// When the first data datagram of a quiet period was handed to the
    /// socket. Consumed by the next inbound datagram to produce an RTT sample.
    outbound_at: Option<Instant>,
    /// When the last authenticated inbound datagram arrived, used to decide
    /// whether the path is quiet enough to pair a send with a response.
    last_inbound_at: Option<Instant>,
    /// Consecutive inbound samples far below `min_rtt`, awaiting confirmation.
    low_rtt_samples: u32,
    /// Consecutive Startup rounds that observed a queueing-level RTT.
    startup_queue_rounds: u32,
    /// L4S mode (RFC 9330/9331): run the CE-responsive scalable law
    /// instead of the Classic thresholds. Set by the pacer at peer
    /// creation; off in the bare controller so unit tests construct
    /// Classic behaviour by default.
    l4s_enabled: bool,
    /// Latched when CE marks arrive at Classic-AQM queueing depths:
    /// this endpoint's path is not L4S, so the Classic law applies
    /// permanently (RFC 9331 monitoring requirement).
    l4s_fallback: bool,
    /// DCTCP-style EMA of the CE-marked fraction.
    ecn_alpha: f64,
    /// CE-marked / total authenticated datagrams accumulated since the
    /// last applied ECN window.
    ecn_ce_window: u32,
    ecn_total_window: u32,
    /// Consecutive CE windows observed at Classic-AQM queueing depths.
    ecn_classic_strikes: u32,
    /// When the controller entered Startup, for the fairness duration cap.
    startup_started: Instant,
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
            round_had_delivery: false,
            probe_cycle: 0,
            probe_rtt_until: None,
            next_send: None,
            outbound_at: None,
            last_inbound_at: None,
            low_rtt_samples: 0,
            startup_queue_rounds: 0,
            l4s_enabled: false,
            l4s_fallback: false,
            ecn_alpha: 0.0,
            ecn_ce_window: 0,
            ecn_total_window: 0,
            ecn_classic_strikes: 0,
            startup_started: now,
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
            self.round_had_delivery = true;
            self.prune_bw_samples(now);
            self.bw_samples.push_back((now, sample_bps));
            self.recompute_bottleneck();
        }

        if let Some(rtt) = rtt {
            self.on_rtt(rtt, now);
        }
        self.update_rates();
    }

    /// Incorporate a new RTT sample, whether it came from a handshake or from
    /// an inbound datagram. Repeated observations of the same awgtun value are
    /// idempotent, which matters because timers run at a fixed cadence while a
    /// handshake RTT remains valid.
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
                let queueing_threshold = if self.l4s_active() {
                    // L4S queues are shallow by design (about a
                    // millisecond): RTT inflation of a few percent is
                    // already queue this flow must not build.
                    minimum.mul_f64(L4S_QUEUEING_RTT_FACTOR) + L4S_QUEUEING_RTT_MARGIN
                } else {
                    minimum * 2 + QUEUEING_RTT_MARGIN
                };
                if rtt > queueing_threshold && self.backoff_allowed(now) {
                    self.scale_bottleneck(0.9, now);
                    self.last_backoff_at = Some(now);
                }
            }
        }
        self.update_rates();
    }

    /// Record that a data datagram for this endpoint is being handed to the
    /// socket. Only the first send after the inbound path went quiet opens a
    /// sampling opportunity, so a bulk run of sends cannot keep resetting the
    /// timestamp the next inbound datagram is measured against.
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

    /// How long the inbound path must have been silent before a send counts as
    /// a round-trip opportunity.
    fn quiet_interval(&self) -> Duration {
        self.min_rtt
            .unwrap_or(INBOUND_RTT_QUIET_FLOOR)
            .max(INBOUND_RTT_QUIET_FLOOR)
    }

    /// Fold an authenticated inbound datagram from this endpoint into the RTT
    /// model.
    ///
    /// This is opportunistic sampling, not ACK clocking: the peer may be
    /// answering the datagram we sent, an earlier one, or sending traffic of
    /// its own. Two rules keep that honest. Only a send that follows a quiet
    /// inbound period opens an opportunity (see `on_send`), so sustained
    /// two-way traffic produces no samples at all rather than tiny ones; and
    /// the opportunity is consumed by the first datagram back, so a burst of
    /// returns cannot flood the queueing detector. What remains is an *upper*
    /// bound on the round trip, which is what the `min_rtt` filter wants;
    /// samples far *below* the current estimate are held for confirmation
    /// instead of being trusted.
    pub(crate) fn on_inbound(&mut self, now: Instant) {
        let sent_at = self.outbound_at.take();
        self.last_inbound_at = Some(now);
        let Some(sent_at) = sent_at else {
            return;
        };
        let sample = now.saturating_duration_since(sent_at);
        if sample < MIN_INBOUND_RTT_SAMPLE || sample > INBOUND_RTT_HORIZON {
            return;
        }

        let plausible = self.min_rtt.is_none_or(|minimum| {
            sample.as_secs_f64() >= minimum.as_secs_f64() * INBOUND_RTT_PLAUSIBLE_FRACTION
        });
        if plausible {
            self.low_rtt_samples = 0;
            self.on_rtt(sample, now);
            return;
        }

        self.low_rtt_samples = self.low_rtt_samples.saturating_add(1);
        if self.low_rtt_samples >= INBOUND_RTT_CONFIRMATIONS {
            self.low_rtt_samples = 0;
            // `on_rtt` only lowers `min_rtt`, so a confirmed short path
            // replaces the old estimate while a confirmed coincidence that
            // is merely *lower than the last sample* cannot inflate it.
            self.on_rtt(sample, now);
        }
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
                // If the drain produced no sample at all, keep the previous
                // minimum: replacing it with `None` would let the next
                // (possibly queue-inflated) sample become the minimum and
                // would reset RTT-scaled rounds/BDP to the 100 ms default.
                if let Some(measured_minimum) = self.probe_rtt_min_rtt.take() {
                    self.min_rtt = Some(measured_minimum);
                }
                self.min_rtt_updated = now;
                self.last_round = now;
                self.round_had_delivery = false;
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

        // Drain's job is to remove the queue Startup built; once the
        // latest RTT is back at the propagation floor the queue is gone
        // and a full round at the drain gain would only cost throughput.
        if self.state == TitaniumState::Drain && self.queue_drained() {
            self.state = TitaniumState::ProbeBw;
            self.probe_cycle = 0;
            self.last_round = now;
            self.round_had_delivery = false;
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
                } else if self.round_had_delivery {
                    self.startup_low_rounds = self.startup_low_rounds.saturating_add(1);
                }
                // Otherwise the round carried no rate signal
                // (application-limited): the unchanged estimate measures
                // our send rate, not the path, so it is not plateau
                // evidence and the counter is left alone.

                // Fairness: Startup is the phase that hurts co-flows, because
                // the queue it builds is what a loss-based competitor reads as
                // congestion. Two rounds of a standing RTT increase mean the
                // pipe is already full and the rest of the exponential ramp
                // would only deepen that queue.
                let queueing_factor = if self.l4s_active() {
                    L4S_STARTUP_QUEUEING_RTT_FACTOR
                } else {
                    STARTUP_QUEUEING_RTT_FACTOR
                };
                let queueing = match (self.last_rtt, self.min_rtt) {
                    (Some(rtt), Some(minimum)) => {
                        rtt.as_secs_f64() >= minimum.as_secs_f64() * queueing_factor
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
                    // Drain first: the queue this pacer built has to leave
                    // before the first ProbeBW up-probe adds to it. The next
                    // ProbeBW cycle starts with the 1.25 gain, so an early
                    // exit costs one round rather than the whole ramp.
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
        self.apply_ecn_window(now);
        self.last_round_rate = self.bottleneck_bps;
        self.last_round = now;
        self.round_had_delivery = false;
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

    /// Whether the L4S law is in force for this endpoint: enabled by the
    /// pacer and not latched off by Classic-AQM detection.
    fn l4s_active(&self) -> bool {
        self.l4s_enabled && !self.l4s_fallback
    }

    /// Record one authenticated inbound datagram's ECN outcome. Windows
    /// are applied at round rollover (see `tick`) and immediately once
    /// enough datagrams accumulate, bounding the reaction delay on bulk
    /// flows well under a round. Inert unless the L4S law is active.
    pub(crate) fn on_ecn_datagram(&mut self, ce: bool, now: Instant) {
        if !self.l4s_active() {
            return;
        }
        self.ecn_total_window = self.ecn_total_window.saturating_add(1);
        if ce {
            self.ecn_ce_window = self.ecn_ce_window.saturating_add(1);
        }
        if self.ecn_total_window >= L4S_ECN_FLUSH_DATAGRAMS {
            self.apply_ecn_window(now);
        }
    }

    /// Fold one accumulated ECN window into the model: DCTCP-style
    /// alpha smoothing, Classic-AQM fallback detection, the Startup
    /// exit, and at most one proportional rate cut (the shared
    /// once-per-round backoff gate with loss and queueing signals).
    fn apply_ecn_window(&mut self, now: Instant) {
        let ce = std::mem::take(&mut self.ecn_ce_window);
        let total = std::mem::take(&mut self.ecn_total_window);
        if total == 0 || !self.l4s_active() {
            return;
        }
        let fraction = ce as f64 / total as f64;
        self.ecn_alpha =
            (1.0 - L4S_ALPHA_GAIN) * self.ecn_alpha + L4S_ALPHA_GAIN * fraction;

        if ce > 0 {
            // Classic-AQM detection (RFC 9331): CE applied at a queue
            // holding well more than the L4S shallow target is a
            // Classic ECN AQM in a shared queue, not L4S service.
            // Three such windows latch L4S off for this endpoint.
            let classic_depth = match (self.last_rtt, self.min_rtt) {
                (Some(rtt), Some(minimum)) => {
                    rtt.as_secs_f64()
                        > minimum.as_secs_f64() * L4S_CLASSIC_AQM_RTT_FACTOR
                            + L4S_CLASSIC_AQM_RTT_MARGIN.as_secs_f64()
                }
                _ => false,
            };
            if classic_depth {
                self.ecn_classic_strikes = self.ecn_classic_strikes.saturating_add(1);
                if self.ecn_classic_strikes >= L4S_CLASSIC_AQM_STRIKES {
                    self.l4s_fallback = true;
                    self.ecn_alpha = 0.0;
                    self.update_rates();
                    return;
                }
            }
        }

        if self.state == TitaniumState::Startup && ce > 0 {
            // CE during ramp-up means the queue already reaches the
            // marking threshold: drain before probing, as with loss.
            self.state = TitaniumState::Drain;
        }
        // Scalable response: one proportional cut per round at most,
        // sized by the smoothed marked fraction (DCTCP's alpha/2
        // yield). A gated round still updates alpha, so a persistent
        // mark fraction keeps yielding every round.
        if ce > 0 && self.backoff_allowed(now) {
            let factor = (1.0 - self.ecn_alpha / 2.0).clamp(0.5, 1.0);
            self.scale_bottleneck(factor, now);
            self.last_backoff_at = Some(now);
        }
        self.update_rates();
    }

    /// Whether the most recent RTT sample shows the bottleneck queue has
    /// drained back to the propagation floor.
    fn queue_drained(&self) -> bool {
        match (self.last_rtt, self.min_rtt) {
            (Some(rtt), Some(minimum)) => {
                rtt.as_secs_f64() <= minimum.as_secs_f64() * DRAIN_RTT_FACTOR
            }
            _ => false,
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
    fn new(now: Instant, l4s_enabled: bool) -> Self {
        let mut controller = TitaniumController::new(now);
        controller.l4s_enabled = l4s_enabled;
        Self {
            controller,
            last_observation: now,
            last_loss: 0.0,
        }
    }

    /// Incorporate one delivery window from the pacing feed: the delivered
    /// bytes and elapsed time are derived by the consumer's own `DeltaTracker`,
    /// so this only forwards them (plus RTT and loss) to the controller.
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

/// Titanium's shared entry point: per-endpoint pacing used by all engine
/// tasks. Handshake and cookie control datagrams stay outside it.
///
/// The pacer never awaits the network for its feedback: the engine publishes
/// counters into a [`PacingFeed`] and [`TitaniumPacer::pump`] folds that
/// in-process snapshot into the controllers straight from the timer tick.
pub(crate) struct TitaniumPacer {
    peers: Mutex<HashMap<SocketAddr, TitaniumPeer>>,
    /// L4S mode for every controller this pacer creates (RFC 9330/9331).
    /// Socket-level ECT(1) tagging is the engine's job; this selects
    /// the CE-responsive control law inside the controllers.
    l4s_enabled: bool,
    /// Titanium's own delivered/elapsed baseline over the feed. Kept private
    /// so the external RPC view cannot consume the window it sees.
    deltas: Mutex<DeltaTracker>,
}

impl TitaniumPacer {
    pub(crate) fn new() -> Self {
        Self::with_l4s(false)
    }

    /// Pacer whose per-endpoint controllers run the L4S law when
    /// `l4s_enabled` is set (see the module docs). `new()` is the
    /// Classic configuration; the engine picks one for the session.
    pub(crate) fn with_l4s(l4s_enabled: bool) -> Self {
        Self {
            peers: Mutex::new(HashMap::new()),
            deltas: Mutex::new(DeltaTracker::new()),
            l4s_enabled,
        }
    }

    /// Reserve a sending slot and report how long the caller should wait
    /// before handing the datagram to the socket. Returning the delay instead
    /// of sleeping lets the caller pace each datagram by the same quantum.
    pub(crate) fn reserve(&self, endpoint: SocketAddr, bytes: usize, now: Instant) -> Duration {
        let mut peers = self.peers.lock();
        let peer = peers
            .entry(endpoint)
            .or_insert_with(|| TitaniumPeer::new(now, self.l4s_enabled));
        peer.last_observation = now;
        peer.controller.reserve(bytes, now)
    }

    /// Record that a datagram for `endpoint` was accepted by the socket, so the
    /// next inbound datagram can supply an RTT sample.
    pub(crate) fn on_send(&self, endpoint: SocketAddr, now: Instant) {
        if let Some(peer) = self.peers.lock().get_mut(&endpoint) {
            peer.controller.on_send(now);
            peer.last_observation = now;
        }
    }

    /// Fold an authenticated inbound datagram for `endpoint` into its RTT
    /// model. Unknown endpoints are ignored: only a peer that has sent through
    /// this pacer can have an outstanding send to pair the datagram with.
    ///
    /// This runs on the receive path for every authenticated datagram, so it
    /// never waits for the pacer lock: if the send side is inside `reserve` or
    /// the timer is publishing, this datagram simply contributes no sample.
    /// Sampling is opportunistic by construction, so skipping one is free.
    pub(crate) fn on_inbound(&self, endpoint: SocketAddr, now: Instant) {
        if let Some(mut peers) = self.peers.try_lock() {
            if let Some(peer) = peers.get_mut(&endpoint) {
                peer.controller.on_inbound(now);
            }
        }
    }

    /// Record one authenticated inbound datagram's ECN outcome (CE mark
    /// or not) for `endpoint`, from the engine's recvmsg ancillary data.
    /// Same opportunistic try-lock discipline as `on_inbound`: under
    /// contention this datagram simply contributes no mark to the
    /// window, which the alpha smoothing absorbs.
    pub(crate) fn on_ecn_datagram(&self, endpoint: SocketAddr, ce: bool, now: Instant) {
        if let Some(mut peers) = self.peers.try_lock() {
            if let Some(peer) = peers.get_mut(&endpoint) {
                peer.controller.on_ecn_datagram(ce, now);
            }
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
            .or_insert_with(|| TitaniumPeer::new(now, self.l4s_enabled))
            .observe(delivered_bytes, elapsed, loss, rtt, now);
    }

    /// Fold the current lock-free feed snapshot into every controller.
    ///
    /// This replaces the loopback `GetPeerPacingStats` poll an earlier revision
    /// performed: no HTTP request, no protobuf round trip, no task wakeup, and
    /// no shared baseline with the external RPC clients. Slots that the timer
    /// is rewriting right now are simply skipped for this tick.
    pub(crate) fn pump(&self, feed: &PacingFeed, now: Instant) {
        let mut deltas = self.deltas.lock();
        let mut active: HashSet<[u8; 32]> = HashSet::new();
        feed.for_each(|sample| {
            active.insert(sample.public_key);
            let delta = deltas.observe(&sample, now);
            self.observe_sample(
                delta.endpoint,
                delta.delivered_bytes,
                delta.elapsed,
                delta.loss,
                delta.rtt.map(|rtt| rtt.as_millis().min(u128::from(u32::MAX)) as u32),
                now,
            );
        });
        // Peers removed from the configuration or replaced after roaming must
        // not keep a baseline entry forever.
        deltas.retain(&active);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pacing::RawPacingSample;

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
    fn probe_rtt_exit_without_a_measurement_keeps_the_previous_min_rtt() {
        let now = Instant::now();
        let mut controller = TitaniumController::new(now);
        controller.on_rtt(Duration::from_millis(20), now);
        let entry = now + MIN_RTT_WINDOW + Duration::from_millis(1);
        controller.tick(entry);
        assert_eq!(controller.state, TitaniumState::ProbeRtt);

        // No RTT sample arrives during the drain: the previous minimum must
        // survive instead of being replaced by `None`, which would let the
        // next (possibly queued) sample become the minimum and reset
        // RTT-scaled rounds to the 100 ms default.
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
        // The first pump only establishes the delivered/elapsed baseline.
        pacer.pump(&feed, now);
        let initial = pacer.peers.lock()[&endpoint].controller.pacing_bps;

        feed.publish(&[RawPacingSample {
            rx_bytes: 5_000_000,
            ..sample
        }]);
        pacer.pump(&feed, now + Duration::from_secs(1));

        let peers = pacer.peers.lock();
        assert!(peers[&endpoint].controller.pacing_bps > initial);
        assert_eq!(
            peers[&endpoint].controller.min_rtt,
            Some(Duration::from_millis(20))
        );
    }

    #[test]
    fn inbound_traffic_supplies_rtt_samples() {
        let now = Instant::now();
        let mut controller = TitaniumController::new(now);
        assert_eq!(controller.min_rtt, None);

        // One send, one authenticated datagram back: a round-trip opportunity.
        controller.on_send(now);
        controller.on_inbound(now + Duration::from_millis(35));
        assert_eq!(controller.min_rtt, Some(Duration::from_millis(35)));

        // The sample is consumed by that first datagram, so a burst of
        // further inbound traffic does not keep re-arming the estimator.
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

        // A datagram that arrived 2 ms after our send cannot be an answer on a
        // 100 ms path; one such sample must not collapse min_rtt (and with it
        // the BDP window). Each attempt follows a quiet inbound period, so
        // every one of them is a genuine (if implausible) sample.
        let mut at = now;
        for _ in 0..INBOUND_RTT_CONFIRMATIONS - 1 {
            at += Duration::from_millis(200);
            controller.on_send(at);
            controller.on_inbound(at + Duration::from_millis(2));
            assert_eq!(controller.min_rtt, Some(Duration::from_millis(100)));
        }

        // The third independent low sample is a path change, not a
        // coincidence: adopt it.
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

        // Our sends and the peer's datagrams interleave every millisecond: the
        // datagram that comes back was generated before (or answers an older
        // datagram than) the send it would be measured against, so it must not
        // become a sample. At most the very first opportunity - opened before
        // any inbound datagram had ever been seen - may be counted.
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

        // Three low samples, each measured after the path went quiet, confirm
        // a shorter path.
        let mut at = now;
        for _ in 0..INBOUND_RTT_CONFIRMATIONS {
            at += Duration::from_millis(200);
            controller.on_send(at);
            controller.on_inbound(at + Duration::from_millis(2));
        }
        assert_eq!(controller.min_rtt, Some(Duration::from_millis(2)));

        // A later sample that is larger is measured, not adopted as the path
        // minimum.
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

        // One round of a 1.5x standing RTT is not enough (jitter exists).
        controller.tick(now + ROUND_DURATION);
        assert_eq!(controller.state, TitaniumState::Startup);

        // Two consecutive rounds are: stop deepening the queue that co-flows
        // read as congestion.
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
        // A path whose bandwidth estimate keeps growing by a quarter every
        // round would otherwise ramp indefinitely.
        controller.tick(now + STARTUP_MAX_DURATION + Duration::from_millis(1));
        assert_eq!(controller.state, TitaniumState::Drain);
    }

    #[test]
    fn startup_plateau_ignores_application_limited_rounds() {
        let t0 = Instant::now();
        let mut controller = TitaniumController::new(t0);

        // Three rounds pass with no delivery sample at all (idle path,
        // keepalives only): the frozen estimate is our send rate, not the
        // path's, so Startup must not read a plateau into it.
        controller.tick(t0 + ROUND_DURATION);
        controller.tick(t0 + 2 * ROUND_DURATION);
        controller.tick(t0 + 3 * ROUND_DURATION);
        assert_eq!(controller.state, TitaniumState::Startup);
        assert_eq!(controller.startup_low_rounds, 0);

        // Real traffic now arrives at a flat measured rate (100 Mbps). The
        // first sample jumps the estimate (20 -> 100 Mbps), resetting the
        // plateau counter; each following flat round counts once, and the
        // third leaves Startup.
        let flat = |c: &mut TitaniumController, at: Instant| {
            c.on_delivery(1_250_000, Duration::from_millis(100), None, at);
        };
        flat(&mut controller, t0 + 3 * ROUND_DURATION);
        controller.tick(t0 + 4 * ROUND_DURATION);
        assert_eq!(controller.state, TitaniumState::Startup);

        flat(&mut controller, t0 + 4 * ROUND_DURATION);
        controller.tick(t0 + 5 * ROUND_DURATION);
        assert_eq!(controller.state, TitaniumState::Startup);
        assert_eq!(controller.startup_low_rounds, 1);

        flat(&mut controller, t0 + 5 * ROUND_DURATION);
        controller.tick(t0 + 6 * ROUND_DURATION);
        assert_eq!(controller.startup_low_rounds, 2);

        flat(&mut controller, t0 + 6 * ROUND_DURATION);
        controller.tick(t0 + 7 * ROUND_DURATION);
        assert_eq!(controller.state, TitaniumState::Drain);
    }

    #[test]
    fn drain_exits_early_once_the_queue_has_drained() {
        let now = Instant::now();
        let mut controller = TitaniumController::new(now);
        controller.min_rtt = Some(Duration::from_millis(20));
        controller.state = TitaniumState::Drain;

        // The queue Startup built is still standing (2.5x the floor): a
        // tick inside the round must not leave Drain early.
        controller.last_rtt = Some(Duration::from_millis(50));
        controller.tick(now + Duration::from_millis(1));
        assert_eq!(controller.state, TitaniumState::Drain);

        // RTT is back at the propagation floor: the queue is gone, so
        // Drain hands over to ProbeBW immediately instead of spending a
        // full round at the drain gain.
        controller.last_rtt = Some(Duration::from_millis(20));
        controller.tick(now + Duration::from_millis(2));
        assert_eq!(controller.state, TitaniumState::ProbeBw);
        assert_eq!(controller.probe_cycle, 0);
    }

    #[test]
    fn l4s_ce_window_cuts_rate_proportionally_once_per_round() {
        let t0 = Instant::now();
        let mut controller = TitaniumController::new(t0);
        controller.l4s_enabled = true;
        controller.on_delivery(12_500_000, Duration::from_secs(1), None, t0);
        assert_eq!(controller.bottleneck_bps, 100_000_000);

        // A full window of CE marks flushes on the last datagram: alpha
        // reaches 1/16 and the yield is alpha/2 = 1/32 of the estimate -
        // a scalable nudge, not a loss-style collapse. CE during Startup
        // also leaves for Drain, as loss does.
        for _ in 0..L4S_ECN_FLUSH_DATAGRAMS {
            controller.on_ecn_datagram(true, t0);
        }
        assert_eq!(controller.state, TitaniumState::Drain);
        let after_first = controller.bottleneck_bps;
        assert!(
            after_first < 100_000_000 && after_first > 90_000_000,
            "alpha/2 cut, got {after_first}"
        );

        // Same round: alpha keeps smoothing toward the marked fraction
        // but the shared backoff gate refuses a second cut.
        for _ in 0..L4S_ECN_FLUSH_DATAGRAMS {
            controller.on_ecn_datagram(true, t0 + Duration::from_millis(1));
        }
        assert_eq!(controller.bottleneck_bps, after_first);
        assert!(controller.ecn_alpha > 0.1, "alpha {}", controller.ecn_alpha);

        // Next round the yield applies again, now larger with alpha.
        for _ in 0..L4S_ECN_FLUSH_DATAGRAMS {
            controller.on_ecn_datagram(true, t0 + ROUND_DURATION);
        }
        assert!(controller.bottleneck_bps < after_first);
    }

    #[test]
    fn l4s_partial_ce_fraction_yields_less_than_full_marking() {
        let t0 = Instant::now();
        let mut controller = TitaniumController::new(t0);
        controller.l4s_enabled = true;
        controller.on_delivery(12_500_000, Duration::from_secs(1), None, t0);

        // Half the datagrams marked: after one window alpha is 1/32 and
        // the cut is alpha/2 = 1/64 of the estimate.
        for i in 0..L4S_ECN_FLUSH_DATAGRAMS {
            controller.on_ecn_datagram(i % 2 == 0, t0);
        }
        assert!(
            controller.bottleneck_bps < 100_000_000 && controller.bottleneck_bps > 97_000_000,
            "got {}",
            controller.bottleneck_bps
        );
    }

    #[test]
    fn l4s_disabled_ignores_ce_marks() {
        let t0 = Instant::now();
        let mut controller = TitaniumController::new(t0);
        controller.on_delivery(12_500_000, Duration::from_secs(1), None, t0);

        // Classic configuration: ECN outcomes are not a control input.
        for _ in 0..L4S_ECN_FLUSH_DATAGRAMS {
            controller.on_ecn_datagram(true, t0);
        }
        assert_eq!(controller.bottleneck_bps, 100_000_000);
        assert_eq!(controller.state, TitaniumState::Startup);
        assert_eq!(controller.ecn_alpha, 0.0);
    }

    #[test]
    fn l4s_falls_back_when_ce_arrives_at_classic_queue_depth() {
        let t0 = Instant::now();
        let mut controller = TitaniumController::new(t0);
        controller.l4s_enabled = true;
        controller.min_rtt = Some(Duration::from_millis(20));
        // CE is being applied at twice the propagation RTT: a Classic
        // ECN AQM with a deep standing queue, not L4S service.
        controller.last_rtt = Some(Duration::from_millis(40));
        controller.on_delivery(12_500_000, Duration::from_secs(1), None, t0);

        for strike in 0..L4S_CLASSIC_AQM_STRIKES {
            let at = t0 + ROUND_DURATION * strike;
            for _ in 0..L4S_ECN_FLUSH_DATAGRAMS {
                controller.on_ecn_datagram(true, at);
            }
        }
        assert!(controller.l4s_fallback);
        assert_eq!(controller.ecn_alpha, 0.0);

        // Latched off: further CE windows change nothing.
        let frozen = controller.bottleneck_bps;
        for _ in 0..L4S_ECN_FLUSH_DATAGRAMS {
            controller.on_ecn_datagram(true, t0 + 10 * ROUND_DURATION);
        }
        assert_eq!(controller.bottleneck_bps, frozen);
    }

    #[test]
    fn l4s_shallow_queueing_backoff_triggers_where_classic_does_not() {
        let t0 = Instant::now();

        let mut classic = TitaniumController::new(t0);
        classic.on_rtt(Duration::from_millis(20), t0);
        let classic_bw = classic.bottleneck_bps;
        classic.on_rtt(Duration::from_millis(23), t0);
        assert_eq!(classic.bottleneck_bps, classic_bw);

        // Same samples in L4S mode: 23 ms over a 20 ms floor crosses the
        // shallow threshold (1.05x + 1 ms) and yields once.
        let mut l4s = TitaniumController::new(t0);
        l4s.l4s_enabled = true;
        l4s.on_rtt(Duration::from_millis(20), t0);
        l4s.on_rtt(Duration::from_millis(23), t0);
        assert!(l4s.bottleneck_bps < classic_bw);
    }

    #[test]
    fn pacing_interval_uses_bits_not_bytes() {
        assert_eq!(
            duration_for_bytes(1000, 8_000_000_000),
            Duration::from_micros(1)
        );
    }
}
