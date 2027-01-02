//! HYDRA — HTTP/3-style local stream multiplexing for the TUN → network path.
//!
//! The design mirrors QUIC (RFC 9000) streams as used by HTTP/3 (RFC 9114):
//!
//! * **Independent streams, ordered within, unordered across.** Each IP flow
//!   gets its own FIFO queue, so a bulk transfer cannot head-of-line block an
//!   interactive flow queued behind it — the same property QUIC streams give
//!   HTTP/3 requests over UDP.
//! * **Credit-based flow control at two levels**, like QUIC's per-stream
//!   `MAX_STREAM_DATA` and connection-level limits: a per-stream queued-bytes
//!   window and a global queued-bytes window. A packet that does not fit its
//!   stream's window is dropped and counted instead of letting one flow eat
//!   all memory (the TUN reader is the producer; dropping is how a datagram
//!   transport signals backpressure).
//! * **QUIC-shaped stream IDs.** IDs encode their type in the low bits:
//!   `0` is HYDRA's reserved default/control stream (unclassifiable packets
//!   and flows folded in when the stream table is full of backlogged
//!   streams); application streams use the client-initiated bidirectional
//!   stride `4, 8, 12, ...`.
//! * **Prioritization by deficit round-robin.** QUIC leaves prioritization
//!   to the application; HYDRA gives every backlogged stream a byte quantum
//!   per round, so byte share is fair across streams regardless of packet
//!   sizes, while a lone backlogged stream is served work-conservingly.
//!
//! * **Two priority classes, weighted — never strict.** Following the
//!   spirit of RFC 9218's urgency parameter (collapsed from 0..7 to two
//!   local classes), a packet is marked urgent when it is control or
//!   interactive traffic: TCP SYN/FIN/RST and pure ACKs, ICMP, DNS (port
//!   53), and DSCP CS4-or-higher (the EF/AF4x realtime-interactive range).
//!   The urgent class receives a 4:1 byte-weighted share of the quantum —
//!   not strict priority — because, as RFC 9218's fairness discussion
//!   warns, an urgent flood from one flow must not starve normal traffic.
//!   Each stream carries one FIFO per class, so a pure ACK can jump ahead
//!   of the same flow's bulk data while per-class order is preserved.
//! * **Aging promotion bounds normal-class latency.** FQ-CoDel (RFC 8290)
//!   fights bufferbloat by dropping packets that waited too long in queue;
//!   HYDRA instead promotes a normal packet whose head-of-line wait exceeds
//!   25 ms ahead of the urgent budget. Nothing already queued is dropped
//!   for latency reasons — the flow-control windows remain the only drops.
//!   Promotion is charged to the normal class's weighted byte budget and only
//!   runs while urgent traffic competes: once a long-lived session's backlog
//!   makes every normal head "aged", unbudgeted promotion would starve urgent
//!   ACKs/DNS/ICMP forever and stall the tunnel. Rotation and LRU state are
//!   also kept in sync on every dequeue and eviction, so a session with many
//!   short-lived flows cannot leak stale rotation entries or grant one stream
//!   multiple quanta per round.
//!
//! Compatibility contract: HYDRA is a purely local scheduler sitting between
//! the TUN reader and awgtun encryption. It never touches the wire format,
//! the config syntax, or packet contents — the peer still sees ordinary
//! AmneziaWG datagrams, only (possibly) reordered across flows, which IP
//! tolerates and WireGuard's counter/anti-replay design expects. No config
//! field changes; existing configs work unchanged.
//!
//! Activation: the mux starts **bypassed** — every packet is forwarded
//! immediately, exactly as before HYDRA existed. The engine arms it only
//! after the first completed handshake (the same signal the UI reflects as
//! "connected"); from then on packets are queued per stream and released by
//! the fair scheduler. Arming is a one-way latch for the life of the engine
//! run: a rekey does not need it, and a restart creates a fresh mux.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Notify;

/// HYDRA's reserved default/control stream: unclassifiable packets land here,
/// as do new flows when every stream slot is held by a backlogged stream.
const DEFAULT_STREAM_ID: u32 = 0;
/// Application stream IDs stride by 4 (QUIC client-initiated bidirectional).
const STREAM_ID_STEP: u32 = 4;
/// Maximum simultaneously tracked application streams (plus the default).
const MAX_STREAMS: usize = 256;
/// Per-stream flow-control window: queued bytes accepted per stream.
const STREAM_WINDOW_BYTES: usize = 256 * 1024;
/// Connection flow-control window: queued bytes accepted in total.
const CONNECTION_WINDOW_BYTES: usize = 4 * 1024 * 1024;
/// Deficit round-robin quantum (bytes) granted per stream per round.
const QUANTUM_BYTES: usize = 4096;
/// Priority class indexes into the per-class scheduler state.
const NORMAL: usize = 0;
const URGENT: usize = 1;
/// Byte weight of the urgent class relative to normal in each weighted
/// round (urgent gets `URGENT_WEIGHT * QUANTUM_BYTES`, normal `QUANTUM_BYTES`).
/// Weighted, never strict: a normal packet always has a bounded wait even
/// under a continuous urgent flood (and aging promotion caps it further).
const URGENT_WEIGHT: usize = 4;
/// Head-of-line wait after which a normal-class packet is promoted ahead of
/// the urgent budget (FQ-CoDel-style latency bound, without dropping data).
const AGING_THRESHOLD: Duration = Duration::from_millis(25);

/// Outcome of submitting one TUN packet to the mux.
#[derive(Debug, PartialEq, Eq)]
pub enum HydraSubmit {
    /// Bypassed (pre-handshake): forward this packet immediately, untouched.
    EmitNow(Vec<u8>),
    /// Queued on its stream; the forwarder task was notified.
    Queued,
    /// A flow-control window was full; the packet was dropped and counted.
    Dropped,
}

/// Runtime counters, for tests and diagnostics. Note that `emitted` counts
/// both bypassed packets (emitted inline by the producer) and packets handed
/// to the forwarder by the scheduler.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub struct HydraStats {
    pub submitted: u64,
    pub bypassed: u64,
    pub enqueued: u64,
    pub emitted: u64,
    pub dropped_stream_window: u64,
    pub dropped_connection_window: u64,
    pub evicted_streams: u64,
    /// Packets emitted by the scheduler from the urgent class. Bypassed
    /// (pre-handshake) packets are counted only in `emitted`/`bypassed`.
    pub emitted_urgent: u64,
    pub emitted_normal: u64,
    /// Normal-class packets served early by aging promotion.
    pub aged_promotions: u64,
    pub active_streams: usize,
    pub queued_packets: usize,
    pub queued_bytes: usize,
}

/// The flow a packet belongs to. Ports are zero when the packet carries none
/// (non-first IP fragments, ICMP); `marker` then holds the ICMP identifier or
/// the IP identification field, so fragments of one datagram stay together in
/// one FIFO stream. The all-zero key (version 0) is the default stream.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct FlowKey {
    version: u8,
    protocol: u8,
    src: IpAddr,
    dst: IpAddr,
    src_port: u16,
    dst_port: u16,
    marker: u16,
}

impl Default for FlowKey {
    /// The default/control stream's key: version 0 marks it as unclassified.
    /// (`IpAddr` has no `Default`, hence the manual impl.)
    fn default() -> Self {
        Self {
            version: 0,
            protocol: 0,
            src: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            dst: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            src_port: 0,
            dst_port: 0,
            marker: 0,
        }
    }
}

/// One queued packet plus the moment it entered the mux (aging promotion
/// compares dequeue time against this; tests inject a synthetic clock).
#[derive(Debug)]
struct QueuedPacket {
    bytes: Vec<u8>,
    enqueued_at: Instant,
}

#[derive(Debug)]
struct Stream {
    id: u32,
    is_default: bool,
    /// Per-class FIFOs: `[NORMAL, URGENT]`. A stream can be backlogged in
    /// both classes at once, and participates in each class's rotation
    /// independently.
    queues: [VecDeque<QueuedPacket>; 2],
    queued_bytes: usize,
    deficit: [usize; 2],
    in_rotation: [bool; 2],
    /// Last submit or emit time, used for LRU eviction. A wall-clock
    /// `Instant` cannot wrap the way a packet counter does over a long
    /// session, and updating it on dequeue too prevents an actively
    /// drained stream from being mistaken for a stale one.
    last_used: Instant,
}

/// The HYDRA multiplexer state. Owned behind a mutex by the engine: the TUN
/// producer submits, the forwarder task schedules. All operations are short
/// and allocation-light; the only blocking primitive is the `Notify` used to
/// wake the forwarder.
#[derive(Debug)]
pub struct HydraMux {
    enabled: bool,
    streams: HashMap<FlowKey, Stream>,
    /// Per-class DRR state: rotation order and the stream currently being
    /// served, indexed `[NORMAL, URGENT]`.
    rotation: [VecDeque<FlowKey>; 2],
    active: [Option<FlowKey>; 2],
    /// Remaining byte budget of each class in the current weighted round;
    /// refilled together when both classes are backlogged and both expire.
    class_remaining: [usize; 2],
    next_id: u32,
    queued_bytes_total: usize,
    stream_window: usize,
    connection_window: usize,
    quantum: usize,
    max_streams: usize,
    stats: HydraStats,
    notify: Arc<Notify>,
}

impl HydraMux {
    pub fn new() -> Self {
        Self::with_limits(
            STREAM_WINDOW_BYTES,
            CONNECTION_WINDOW_BYTES,
            QUANTUM_BYTES,
            MAX_STREAMS,
        )
    }

    fn with_limits(
        stream_window: usize,
        connection_window: usize,
        quantum: usize,
        max_streams: usize,
    ) -> Self {
        Self {
            enabled: false,
            streams: HashMap::new(),
            rotation: [VecDeque::new(), VecDeque::new()],
            active: [None, None],
            class_remaining: [0, 0],
            next_id: STREAM_ID_STEP,
            queued_bytes_total: 0,
            stream_window,
            connection_window,
            quantum,
            max_streams,
            stats: HydraStats::default(),
            notify: Arc::new(Notify::new()),
        }
    }

    /// Latch the mux from bypass into multiplexing mode. One-way by design:
    /// the engine arms it after the first handshake and never disarms it.
    pub fn enable(&mut self) {
        self.enabled = true;
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// A handle to the wakeup signal the forwarder task waits on. Cloned out
    /// so the waiting future does not borrow the mux itself.
    pub fn notify_handle(&self) -> Arc<Notify> {
        Arc::clone(&self.notify)
    }

    #[allow(dead_code)]
    pub fn stats(&self) -> HydraStats {
        let mut stats = self.stats;
        stats.active_streams = self.streams.len();
        stats.queued_packets = self
            .streams
            .values()
            .map(|s| s.queues[NORMAL].len() + s.queues[URGENT].len())
            .sum();
        stats.queued_bytes = self.queued_bytes_total;
        stats
    }

    /// Submit one TUN packet. In bypass mode the packet round-trips
    /// immediately; when enabled it is classified onto its stream's FIFO for
    /// its priority class and the forwarder is woken, subject to the
    /// flow-control windows.
    pub fn submit(&mut self, packet: Vec<u8>) -> HydraSubmit {
        self.submit_at(packet, Instant::now())
    }

    fn submit_at(&mut self, packet: Vec<u8>, now: Instant) -> HydraSubmit {
        self.stats.submitted += 1;
        if !self.enabled {
            self.stats.bypassed += 1;
            self.stats.emitted += 1;
            return HydraSubmit::EmitNow(packet);
        }

        let (key, class) = classify_with_class(&packet);
        let len = packet.len();
        let effective = self.stream_for(&key, now);

        let stream = self
            .streams
            .get_mut(&effective)
            .expect("stream_for just ensured the stream exists");
        if stream.queued_bytes + len > self.stream_window {
            self.stats.dropped_stream_window += 1;
            return HydraSubmit::Dropped;
        }
        if self.queued_bytes_total + len > self.connection_window {
            self.stats.dropped_connection_window += 1;
            return HydraSubmit::Dropped;
        }

        let was_empty = stream.queues[class].is_empty();
        stream.queues[class].push_back(QueuedPacket {
            bytes: packet,
            enqueued_at: now,
        });
        stream.queued_bytes += len;
        stream.last_used = now;
        self.queued_bytes_total += len;
        self.stats.enqueued += 1;
        if was_empty
            && self.active[class].as_ref() != Some(&effective)
            && !stream.in_rotation[class]
        {
            // `in_rotation` tracks exact rotation membership; on eviction and
            // aging dequeue we unlink stale keys, so the same key can never
            // appear twice (which would hand it multiple quanta per round).
            debug_assert!(!self.rotation[class].contains(&effective));
            stream.in_rotation[class] = true;
            self.rotation[class].push_back(effective);
        }
        self.notify.notify_one();
        HydraSubmit::Queued
    }

    /// Take the next packet to forward. Selection order: budgeted aging
    /// promotion (a normal head-of-queue packet that waited too long), then
    /// the weighted urgent/normal class budget, then deficit round-robin
    /// across backlogged streams within the chosen class. Returns `None`
    /// when every queue is empty.
    pub fn next_packet(&mut self) -> Option<Vec<u8>> {
        self.next_packet_at(Instant::now())
    }

    fn next_packet_at(&mut self, now: Instant) -> Option<Vec<u8>> {
        loop {
            // Aging promotion preempts urgent only while the normal class
            // still has weighted byte budget in this round. Once a long
            // session's backlog makes every normal head older than the
            // threshold, charging the promotion to the normal budget is what
            // preserves urgent's 4:1 share: TCP ACKs, SYN/FIN/RST, DNS and
            // ICMP cannot be starved indefinitely. When urgent is idle there
            // is no reason to promote (normal DRR is already work-conserving)
            // and the O(max_streams) scan is skipped entirely.
            if self.class_backlogged(URGENT) && self.class_remaining[NORMAL] > 0 {
                if let Some(key) = self.aged_normal_head(now) {
                    if let Some(bytes) = self.pop_aged_head(&key, now) {
                        self.class_remaining[NORMAL] = self.class_remaining[NORMAL]
                            .saturating_sub(bytes.len());
                        return Some(bytes);
                    }
                }
            }
            let class = match self.pick_class() {
                Some(class) => class,
                None => return None,
            };
            match self.next_in_class(class, now) {
                Some(queued) => {
                    let len = queued.bytes.len();
                    self.class_remaining[class] = self.class_remaining[class].saturating_sub(len);
                    if class == URGENT {
                        self.stats.emitted_urgent += 1;
                    } else {
                        self.stats.emitted_normal += 1;
                    }
                    return Some(queued.bytes);
                }
                None => {
                    // The class drained between picking and serving:
                    // forfeit its remaining budget for this round and re-pick.
                    self.class_remaining[class] = 0;
                }
            }
        }
    }

    /// Weighted class choice. Work-conserving: a lone backlogged class is
    /// always served. When both are backlogged, each round grants the
    /// urgent class `URGENT_WEIGHT * quantum` bytes and normal `quantum`;
    /// budgets refill together only once both have expired, so neither
    /// class can be starved by the other.
    fn pick_class(&mut self) -> Option<usize> {
        match (self.class_backlogged(URGENT), self.class_backlogged(NORMAL)) {
            (false, false) => None,
            (true, false) => Some(URGENT),
            (false, true) => Some(NORMAL),
            (true, true) => {
                if self.class_remaining[URGENT] > 0 {
                    Some(URGENT)
                } else if self.class_remaining[NORMAL] > 0 {
                    Some(NORMAL)
                } else {
                    self.class_remaining[URGENT] = URGENT_WEIGHT * self.quantum;
                    self.class_remaining[NORMAL] = self.quantum;
                    Some(URGENT)
                }
            }
        }
    }

    fn class_backlogged(&self, class: usize) -> bool {
        self.active[class].is_some() || !self.rotation[class].is_empty()
    }

    /// Deficit round-robin within one class (the v1 scheduler, per class).
    fn next_in_class(&mut self, class: usize, now: Instant) -> Option<QueuedPacket> {
        loop {
            let key = match self.active[class].clone() {
                Some(key) => key,
                None => {
                    let key = self.rotation[class].pop_front()?;
                    if let Some(stream) = self.streams.get_mut(&key) {
                        stream.in_rotation[class] = false;
                        stream.deficit[class] =
                            stream.deficit[class].saturating_add(self.quantum);
                    }
                    self.active[class] = Some(key.clone());
                    key
                }
            };

            let Some(stream) = self.streams.get_mut(&key) else {
                self.active[class] = None;
                continue;
            };
            if stream.queues[class].is_empty() {
                stream.deficit[class] = 0;
                stream.in_rotation[class] = false;
                self.active[class] = None;
                continue;
            }
            let front_len = stream.queues[class]
                .front()
                .map(|q| q.bytes.len())
                .unwrap_or(0);
            if stream.deficit[class] >= front_len {
                let queued = stream.queues[class]
                    .pop_front()
                    .expect("queue checked non-empty");
                stream.queued_bytes -= queued.bytes.len();
                self.queued_bytes_total -= queued.bytes.len();
                stream.deficit[class] -= queued.bytes.len();
                stream.last_used = now;
                self.stats.emitted += 1;
                if stream.queues[class].is_empty() {
                    // Classic DRR: leftover deficit is discarded once a
                    // stream drains, so idle streams cannot bank credit.
                    stream.deficit[class] = 0;
                    self.active[class] = None;
                }
                return Some(queued);
            }

            // Quantum exhausted mid-queue: rotate to the back. The deficit
            // persists, so a jumbo packet larger than one quantum is emitted
            // after a few rounds, interleaved fairly with other streams.
            stream.in_rotation[class] = true;
            self.rotation[class].push_back(key);
            self.active[class] = None;
        }
    }

    /// The normal-class stream whose head packet has waited at least
    /// `AGING_THRESHOLD`, preferring the longest-waiting head. Only stream
    /// heads in the normal rotation (plus its active stream) are checked —
    /// a bounded scan over at most `max_streams` entries.
    fn aged_normal_head(&self, now: Instant) -> Option<FlowKey> {
        fn head_since(streams: &HashMap<FlowKey, Stream>, key: &FlowKey) -> Option<Instant> {
            streams
                .get(key)
                .and_then(|s| s.queues[NORMAL].front())
                .map(|q| q.enqueued_at)
        }
        let mut best: Option<(Instant, FlowKey)> = None;
        let mut consider = |key: &FlowKey| {
            if let Some(since) = head_since(&self.streams, key) {
                // Saturating: a non-monotonic clock reading must never panic
                // the data path (`Instant::duration_since` would).
                if now.saturating_duration_since(since) >= AGING_THRESHOLD
                    && best.as_ref().map_or(true, |(t, _)| since < *t)
                {
                    best = Some((since, key.clone()));
                }
            }
        };
        if let Some(active) = &self.active[NORMAL] {
            consider(active);
        }
        for key in &self.rotation[NORMAL] {
            consider(key);
        }
        best.map(|(_, key)| key)
    }

    /// Pop the aged head packet of `key`'s normal queue, keeping the DRR
    /// bookkeeping consistent. If draining empties the queue, unlink the key
    /// from the rotation immediately: leaving a stale entry behind lets a
    /// later LRU eviction + recreation of the same flow push a duplicate
    /// rotation entry, which over a long session grows without bound and
    /// grants that stream multiple quanta per round.
    fn pop_aged_head(&mut self, key: &FlowKey, now: Instant) -> Option<Vec<u8>> {
        let stream = self.streams.get_mut(key)?;
        let queued = stream.queues[NORMAL].pop_front()?;
        stream.queued_bytes -= queued.bytes.len();
        self.queued_bytes_total -= queued.bytes.len();
        stream.last_used = now;
        self.stats.emitted += 1;
        self.stats.emitted_normal += 1;
        self.stats.aged_promotions += 1;
        if stream.queues[NORMAL].is_empty() {
            stream.deficit[NORMAL] = 0;
            stream.in_rotation[NORMAL] = false;
            self.remove_from_rotation(NORMAL, key);
            if self.active[NORMAL].as_ref() == Some(key) {
                self.active[NORMAL] = None;
            }
        }
        Some(queued.bytes)
    }

    /// Remove `key` from one class's rotation. Bounded by `max_streams + 1`.
    fn remove_from_rotation(&mut self, class: usize, key: &FlowKey) {
        if let Some(index) = self.rotation[class].iter().position(|k| k == key) {
            self.rotation[class].remove(index);
        }
    }

    /// Unlink an evicted stream from every scheduler index before dropping
    /// it from `streams`, so no stale key can survive eviction.
    fn unlink_stream(&mut self, key: &FlowKey) {
        for class in [NORMAL, URGENT] {
            self.remove_from_rotation(class, key);
            if self.active[class].as_ref() == Some(key) {
                self.active[class] = None;
            }
        }
    }

    /// Allocate a QUIC-shaped application stream ID, skipping 0 (reserved)
    /// and any ID still held by a live stream if `next_id` has wrapped.
    fn allocate_id(&mut self) -> u32 {
        for _ in 0..=self.max_streams {
            let id = self.next_id;
            self.next_id = self.next_id.wrapping_add(STREAM_ID_STEP);
            if id != DEFAULT_STREAM_ID && !self.streams.values().any(|s| s.id == id) {
                return id;
            }
        }
        STREAM_ID_STEP
    }

    /// Resolve the stream for `key`, creating it if needed. When the table
    /// is full, the least-recently-used *idle* stream is evicted; if every
    /// tracked stream is backlogged the flow folds into the default stream
    /// instead of being dropped.
    fn stream_for(&mut self, key: &FlowKey, now: Instant) -> FlowKey {
        if let Some(stream) = self.streams.get_mut(key) {
            stream.last_used = now;
            return key.clone();
        }

        let is_default = key.version == 0;
        if !is_default && self.streams.len() >= self.max_streams {
            let victim = self
                .streams
                .iter()
                .filter(|(_, s)| {
                    !s.is_default && s.queues[NORMAL].is_empty() && s.queues[URGENT].is_empty()
                })
                .min_by_key(|(_, s)| s.last_used)
                .map(|(k, _)| k.clone());
            match victim {
                Some(victim) => {
                    self.unlink_stream(&victim);
                    self.streams.remove(&victim);
                    self.stats.evicted_streams += 1;
                }
                None => return self.stream_for(&FlowKey::default(), now),
            }
        }

        let id = if is_default {
            DEFAULT_STREAM_ID
        } else {
            self.allocate_id()
        };
        self.streams.insert(
            key.clone(),
            Stream {
                id,
                is_default,
                queues: [VecDeque::new(), VecDeque::new()],
                queued_bytes: 0,
                deficit: [0, 0],
                in_rotation: [false, false],
                last_used: now,
            },
        );
        key.clone()
    }
}

impl Default for HydraMux {
    fn default() -> Self {
        Self::new()
    }
}

/// Classify a packet into its flow. Anything unparseable lands on the
/// default stream rather than failing — classification must never break the
/// data path.
#[cfg(test)]
fn classify(packet: &[u8]) -> FlowKey {
    classify_with_class(packet).0
}

/// Classify a packet into its flow and priority class (`NORMAL`/`URGENT`).
/// Urgency signals, in the spirit of RFC 9218 collapsed to two classes:
/// DSCP CS4-or-higher, ICMP/ICMPv6, DNS (port 53 either side), and TCP
/// control segments (SYN/FIN/RST, or no payload at all — pure ACKs).
fn classify_with_class(packet: &[u8]) -> (FlowKey, usize) {
    match packet.first() {
        Some(b) if b >> 4 == 4 => {
            classify_v4(packet).unwrap_or_else(|| (FlowKey::default(), NORMAL))
        }
        Some(b) if b >> 4 == 6 => {
            classify_v6(packet).unwrap_or_else(|| (FlowKey::default(), NORMAL))
        }
        _ => (FlowKey::default(), NORMAL),
    }
}

/// True for TCP segments that should not wait behind bulk data: connection
/// control flags (FIN/SYN/RST), or no payload beyond the TCP header (pure
/// ACKs, window probes, keepalives). `l4_total_len` is the IP payload
/// length (everything after the IP header, as bounded by the IP total).
fn tcp_is_control(l4: &[u8], l4_total_len: usize) -> bool {
    if l4.len() < 20 {
        return false;
    }
    let flags = l4[13];
    if flags & 0x07 != 0 {
        return true; // FIN | SYN | RST — judged on the flags byte alone.
    }
    let header_len = ((l4[12] >> 4) as usize) * 4;
    if header_len < 20 {
        return false;
    }
    // No payload beyond the TCP header: pure ACK (or keepalive/window
    // probe). Require the IP length to agree exactly, so a bogus length
    // field cannot mark data segments urgent.
    l4_total_len == header_len
}

fn classify_v4(p: &[u8]) -> Option<(FlowKey, usize)> {
    if p.len() < 20 {
        return None;
    }
    let ihl = ((p[0] & 0x0f) as usize) * 4;
    if ihl < 20 || p.len() < ihl {
        return None;
    }
    let protocol = p[9];
    let frag_field = u16::from_be_bytes([p[6], p[7]]);
    let frag_offset = frag_field & 0x1fff;
    let more_fragments = frag_field & 0x2000 != 0;
    let identification = u16::from_be_bytes([p[4], p[5]]);
    let mut key = FlowKey {
        version: 4,
        protocol,
        src: IpAddr::V4(Ipv4Addr::new(p[12], p[13], p[14], p[15])),
        dst: IpAddr::V4(Ipv4Addr::new(p[16], p[17], p[18], p[19])),
        ..FlowKey::default()
    };

    // Priority class: DSCP CS4-or-higher (32+) is the realtime-interactive
    // range (EF 46, AF41 34, CS5 40); below that, per-protocol signals.
    let total_field = usize::from(u16::from_be_bytes([p[2], p[3]]));
    let total = if total_field >= ihl && total_field <= p.len() {
        total_field
    } else {
        p.len()
    };
    let mut class = NORMAL;
    if p[1] >> 2 >= 32 {
        class = URGENT;
    }

    let l4 = &p[ihl..];
    match protocol {
        1 => {
            // ICMP: group by identifier so ping replies stay in one stream.
            if l4.len() >= 6 {
                key.marker = u16::from_be_bytes([l4[4], l4[5]]);
            }
            class = URGENT;
        }
        6 | 17 if frag_offset == 0 && l4.len() >= 4 => {
            key.src_port = u16::from_be_bytes([l4[0], l4[1]]);
            key.dst_port = u16::from_be_bytes([l4[2], l4[3]]);
            if key.src_port == 53 || key.dst_port == 53 {
                class = URGENT; // DNS
            }
            if protocol == 6 && tcp_is_control(l4, total - ihl) {
                class = URGENT;
            }
        }
        _ => {}
    }
    if key.src_port == 0 && key.dst_port == 0 && (frag_offset > 0 || more_fragments) {
        // Port-less (fragment) traffic: keep fragments of one datagram on
        // one stream via the identification field.
        key.marker = identification;
    }
    Some((key, class))
}

fn classify_v6(p: &[u8]) -> Option<(FlowKey, usize)> {
    if p.len() < 40 {
        return None;
    }
    let mut src = [0u8; 16];
    let mut dst = [0u8; 16];
    src.copy_from_slice(&p[8..24]);
    dst.copy_from_slice(&p[24..40]);
    let mut key = FlowKey {
        version: 6,
        protocol: p[6],
        src: IpAddr::V6(Ipv6Addr::from(src)),
        dst: IpAddr::V6(Ipv6Addr::from(dst)),
        ..FlowKey::default()
    };

    // Walk extension headers to the upper-layer protocol. Bounded hops and
    // bounds; a non-first fragment stops the walk because what follows the
    // fragment header is fragment data, not headers.
    let mut next = p[6];
    let mut off = 40usize;
    let mut frag_offset: u16 = 0;
    let mut frag_id: u16 = 0;
    for _ in 0..8 {
        match next {
            0 | 43 | 60 => {
                // Hop-by-hop / routing / destination options: (len + 1) * 8.
                if off + 2 > p.len() {
                    return None;
                }
                let hlen = ((p[off + 1] as usize) + 1) * 8;
                if off + hlen > p.len() {
                    return None;
                }
                next = p[off];
                off += hlen;
            }
            44 => {
                // Fragment: fixed 8 bytes; offset in units of 8 bytes.
                if off + 8 > p.len() {
                    return None;
                }
                frag_offset = u16::from_be_bytes([p[off + 2], p[off + 3]]) >> 3;
                frag_id = u16::from_be_bytes([p[off + 4], p[off + 5]]);
                next = p[off];
                off += 8;
                if frag_offset > 0 {
                    break;
                }
            }
            51 => {
                // Authentication header: (len + 2) * 4.
                if off + 2 > p.len() {
                    return None;
                }
                let hlen = ((p[off + 1] as usize) + 2) * 4;
                if off + hlen > p.len() {
                    return None;
                }
                next = p[off];
                off += hlen;
            }
            _ => break,
        }
    }
    key.protocol = next;

    // Priority class: same signals as IPv4 (DSCP in the traffic-class byte).
    let mut class = NORMAL;
    if p[1] >> 2 >= 32 {
        class = URGENT;
    }
    let payload_len = usize::from(u16::from_be_bytes([p[4], p[5]]));
    let l4_total = (40 + payload_len)
        .saturating_sub(off)
        .min(p.len() - off.min(p.len()));

    let l4 = &p[off.min(p.len())..];
    match next {
        58 => {
            if l4.len() >= 6 {
                key.marker = u16::from_be_bytes([l4[4], l4[5]]);
            }
            class = URGENT;
        }
        6 | 17 if frag_offset == 0 && l4.len() >= 4 => {
            key.src_port = u16::from_be_bytes([l4[0], l4[1]]);
            key.dst_port = u16::from_be_bytes([l4[2], l4[3]]);
            if key.src_port == 53 || key.dst_port == 53 {
                class = URGENT; // DNS
            }
            if next == 6 && tcp_is_control(l4, l4_total) {
                class = URGENT;
            }
        }
        _ => {}
    }
    if frag_offset > 0 {
        key.marker = frag_id;
    }
    Some((key, class))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// IPv4/UDP packet of `total_len` bytes; payload filled with `tag`.
    fn udp4(src_port: u16, dst_port: u16, tag: u8, total_len: usize) -> Vec<u8> {
        let mut p = vec![tag; total_len];
        p[0] = 0x45;
        // Fragmentation field must be zeroed explicitly: the tag fill would
        // otherwise leave a non-zero fragment offset, and the classifier
        // would (correctly) refuse to read ports from a non-first fragment.
        p[6] = 0;
        p[7] = 0;
        p[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        p[4] = 0x12;
        p[5] = 0x34;
        p[8] = 64;
        p[9] = 17;
        p[12..16].copy_from_slice(&[10, 0, 0, 1]);
        p[16..20].copy_from_slice(&[93, 184, 216, 34]);
        p[20..22].copy_from_slice(&src_port.to_be_bytes());
        p[22..24].copy_from_slice(&dst_port.to_be_bytes());
        p
    }

    fn tcp4(src_port: u16, dst_port: u16, tag: u8, total_len: usize) -> Vec<u8> {
        let mut p = udp4(src_port, dst_port, tag, total_len);
        p[9] = 6;
        p
    }

    /// IPv4/UDP fragment: `offset*8` bytes into the datagram, MF per flag.
    fn udp4_fragment(
        src_port: u16,
        dst_port: u16,
        tag: u8,
        total_len: usize,
        offset_units: u16,
        more_fragments: bool,
    ) -> Vec<u8> {
        let mut p = udp4(src_port, dst_port, tag, total_len);
        let field = (if more_fragments { 0x2000 } else { 0 }) | (offset_units & 0x1fff);
        p[6..8].copy_from_slice(&field.to_be_bytes());
        p
    }

    /// IPv6/UDP packet; payload filled with `tag`. No extension headers.
    fn udp6(src_port: u16, dst_port: u16, tag: u8, total_len: usize) -> Vec<u8> {
        let mut p = vec![tag; total_len];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&(total_len.saturating_sub(40) as u16).to_be_bytes());
        p[6] = 17;
        p[8..24].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
        let remote = Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111);
        p[24..40].copy_from_slice(&remote.octets());
        p[40..42].copy_from_slice(&src_port.to_be_bytes());
        p[42..44].copy_from_slice(&dst_port.to_be_bytes());
        p
    }

    fn tag_of(packet: &[u8]) -> u8 {
        // First payload byte for the builders above (IPv4: 20 + 8; IPv6: 40 + 8).
        let base = if packet[0] >> 4 == 4 { 28 } else { 48 };
        packet[base]
    }

    fn drain_tags(mux: &mut HydraMux, limit: usize) -> Vec<u8> {
        let mut tags = Vec::new();
        for _ in 0..limit {
            match mux.next_packet() {
                Some(pkt) => tags.push(tag_of(&pkt)),
                None => break,
            }
        }
        tags
    }

    fn big_mux() -> HydraMux {
        HydraMux::with_limits(1 << 20, 1 << 22, 4096, 256)
    }

    #[test]
    fn bypass_passes_packets_through_immediately_and_in_order() {
        let mut mux = HydraMux::new();
        assert!(!mux.is_enabled());
        for tag in [1u8, 2, 3] {
            let pkt = udp4(1111, 443, tag, 200);
            assert_eq!(mux.submit(pkt.clone()), HydraSubmit::EmitNow(pkt));
        }
        assert_eq!(mux.next_packet(), None);
        let stats = mux.stats();
        assert_eq!(stats.submitted, 3);
        assert_eq!(stats.bypassed, 3);
        assert_eq!(stats.queued_bytes, 0);
    }

    #[test]
    fn packets_queue_only_after_enable() {
        let mut mux = HydraMux::new();
        let pkt = udp4(1111, 443, 9, 200);
        assert!(matches!(
            mux.submit(pkt.clone()),
            HydraSubmit::EmitNow(_)
        ));
        mux.enable();
        assert!(mux.is_enabled());
        assert_eq!(mux.submit(pkt), HydraSubmit::Queued);
        assert_eq!(mux.next_packet().map(|p| tag_of(&p)), Some(9));
        assert_eq!(mux.next_packet(), None);
    }

    #[test]
    fn bulk_stream_does_not_head_of_line_block_a_small_stream() {
        let mut mux = big_mux();
        mux.enable();
        // Frozen clock: aging promotion must not perturb the DRR order.
        let t0 = Instant::now();
        for _ in 0..20 {
            assert_eq!(
                mux.submit_at(udp4(51820, 443, 1, 1400), t0),
                HydraSubmit::Queued
            );
        }
        // Port 5353 (not 53): this packet is ordinary bulk-class traffic
        // for the DRR assertion; DNS would now classify as urgent.
        assert_eq!(
            mux.submit_at(udp4(4444, 5353, 2, 92), t0),
            HydraSubmit::Queued
        );

        // DRR quantum 4096: two 1400-byte packets from the bulk stream, then
        // the small stream's packet must come out third — not after all 20.
        let mut tags = Vec::new();
        for _ in 0..4 {
            tags.push(tag_of(&mux.next_packet_at(t0).expect("packet")));
        }
        assert_eq!(tags, vec![1, 1, 2, 1]);
    }

    #[test]
    fn per_stream_order_is_fifo_and_rounds_are_byte_fair() {
        let mut mux = big_mux();
        mux.enable();
        // One flow: strict FIFO.
        for tag in 1..=5u8 {
            mux.submit(udp4(1000, 443, tag, 300));
        }
        assert_eq!(drain_tags(&mut mux, 5), vec![1, 2, 3, 4, 5]);

        // Two equal flows of 1500-byte packets: first round is A A B B.
        // Frozen clock: aging promotion must not perturb the DRR order.
        let t0 = Instant::now();
        for _ in 0..10 {
            mux.submit_at(udp4(2000, 443, 10, 1500), t0);
            mux.submit_at(udp4(3000, 443, 20, 1500), t0);
        }
        let mut tags = Vec::new();
        while let Some(pkt) = mux.next_packet_at(t0) {
            tags.push(tag_of(&pkt));
        }
        assert_eq!(tags.len(), 20);
        assert_eq!(&tags[..4], &[10, 10, 20, 20]);
        // No prefix may run away: the two counts stay within a small bound.
        let (mut a, mut b) = (0i32, 0i32);
        for tag in &tags {
            if *tag == 10 {
                a += 1;
            } else {
                b += 1;
            }
            assert!(a.abs_diff(b) <= 4, "unfair prefix: a={a} b={b}");
        }
        assert_eq!((a, b), (10, 10));
    }

    #[test]
    fn stream_window_drops_and_recovers_after_drain() {
        let mut mux = HydraMux::with_limits(3000, 1_000_000, 4096, 256);
        mux.enable();
        assert_eq!(mux.submit(udp4(1111, 443, 1, 1400)), HydraSubmit::Queued);
        assert_eq!(mux.submit(udp4(1111, 443, 1, 1400)), HydraSubmit::Queued);
        // 1400 + 1400 + 1400 > 3000-byte stream window: dropped, not queued.
        assert_eq!(mux.submit(udp4(1111, 443, 1, 1400)), HydraSubmit::Dropped);
        // A different stream is unaffected by the first stream's window.
        assert_eq!(mux.submit(udp4(2222, 443, 2, 1400)), HydraSubmit::Queued);
        assert_eq!(mux.stats().dropped_stream_window, 1);

        assert_eq!(drain_tags(&mut mux, 8), vec![1, 1, 2]);
        // Draining replenished the first stream's credit.
        assert_eq!(mux.submit(udp4(1111, 443, 1, 1400)), HydraSubmit::Queued);
    }

    #[test]
    fn connection_window_caps_total_queued_bytes() {
        let mut mux = HydraMux::with_limits(100_000, 3000, 4096, 256);
        mux.enable();
        assert_eq!(mux.submit(udp4(1111, 443, 1, 1400)), HydraSubmit::Queued);
        assert_eq!(mux.submit(udp4(1111, 443, 1, 1400)), HydraSubmit::Queued);
        // Per-stream window is fine, but the connection window is exhausted.
        assert_eq!(mux.submit(udp4(2222, 443, 2, 1400)), HydraSubmit::Dropped);
        let stats = mux.stats();
        assert_eq!(stats.dropped_connection_window, 1);
        assert_eq!(stats.dropped_stream_window, 0);
        assert!(stats.queued_bytes <= 3000);
    }

    #[test]
    fn idle_streams_are_evicted_lru_first_when_the_table_fills() {
        let mut mux = HydraMux::with_limits(1 << 20, 1 << 22, 4096, 2);
        mux.enable();
        mux.submit(udp4(1001, 443, 1, 100));
        mux.next_packet(); // A drains -> idle, oldest
        mux.submit(udp4(1002, 443, 2, 100));
        mux.next_packet(); // B drains -> idle, newer
        mux.submit(udp4(1003, 443, 3, 100)); // table full: evicts A
        let stats = mux.stats();
        assert_eq!(stats.evicted_streams, 1);
        assert_eq!(stats.active_streams, 2);
        assert!(mux.streams.keys().any(|k| k.src_port == 1003));
        assert!(mux.streams.keys().all(|k| k.src_port != 1001));
        assert!(mux.streams.keys().any(|k| k.src_port == 1002));
    }

    #[test]
    fn backlogged_table_folds_new_flows_into_the_default_stream() {
        let mut mux = HydraMux::with_limits(1 << 20, 1 << 22, 4096, 1);
        mux.enable();
        assert_eq!(mux.submit(udp4(1001, 443, 1, 100)), HydraSubmit::Queued);
        // Sole slot is backlogged: flow B folds into default stream 0.
        assert_eq!(mux.submit(udp4(1002, 443, 2, 100)), HydraSubmit::Queued);
        assert_eq!(drain_tags(&mut mux, 4), vec![1, 2]);
        assert!(mux
            .streams
            .values()
            .any(|s| s.id == DEFAULT_STREAM_ID && s.is_default));
    }

    #[test]
    fn stream_ids_use_the_quic_client_bidi_stride() {
        let mut mux = big_mux();
        mux.enable();
        for port in [1001u16, 1002, 1003] {
            mux.submit(udp4(port, 443, 1, 100));
        }
        let mut ids: Vec<u32> = mux.streams.values().map(|s| s.id).collect();
        ids.sort_unstable();
        assert_eq!(ids, vec![4, 8, 12]);
    }

    #[test]
    fn classifier_reads_ipv4_tcp_and_udp_ports() {
        let udp = classify(&udp4(51820, 443, 0, 28));
        assert_eq!(udp.version, 4);
        assert_eq!(udp.protocol, 17);
        assert_eq!((udp.src_port, udp.dst_port), (51820, 443));
        assert_eq!(udp.src, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));

        let tcp = classify(&tcp4(8080, 80, 0, 48));
        assert_eq!(tcp.protocol, 6);
        assert_eq!((tcp.src_port, tcp.dst_port), (8080, 80));
    }

    #[test]
    fn classifier_groups_fragments_by_identification_without_ports() {
        // First fragment (offset 0, MF set) still exposes the ports.
        let first = classify(&udp4_fragment(1111, 2222, 0, 100, 0, true));
        assert_eq!((first.src_port, first.dst_port), (1111, 2222));
        // Later fragments have no ports; they group among themselves by
        // identification (0x1234 in the builders). They form their own stream
        // (the first fragment carries the ports), and IP reassembly tolerates
        // the resulting cross-stream reorder.
        let later = classify(&udp4_fragment(1111, 2222, 0, 100, 185, false));
        assert_eq!((later.src_port, later.dst_port), (0, 0));
        assert_eq!(later.marker, 0x1234);
        assert_eq!(later.protocol, 17);
    }

    #[test]
    fn classifier_reads_ipv6_and_skips_extension_headers() {
        let plain = classify(&udp6(51820, 443, 0, 76));
        assert_eq!(plain.version, 6);
        assert_eq!(plain.protocol, 17);
        assert_eq!((plain.src_port, plain.dst_port), (51820, 443));

        // Hop-by-hop header (next = UDP, length 0 -> 8 bytes) before UDP.
        let mut with_ext = udp6(1234, 5353, 0, 84);
        with_ext[6] = 0; // next header: hop-by-hop
        with_ext[40] = 17; // ext header's next: UDP
        with_ext[41] = 0; // ext length: (0 + 1) * 8 = 8 bytes
        with_ext[48..50].copy_from_slice(&1234u16.to_be_bytes());
        with_ext[50..52].copy_from_slice(&5353u16.to_be_bytes());
        let ext = classify(&with_ext);
        assert_eq!((ext.src_port, ext.dst_port), (1234, 5353));
    }

    #[test]
    fn classifier_defaults_on_garbage() {
        assert_eq!(classify(&[]).version, 0);
        assert_eq!(classify(&[0x45, 1, 2]).version, 0);
        assert_eq!(classify(&[0x60, 1, 2, 3]).version, 0);
        let mut v4 = udp4(1, 2, 0, 100);
        v4[0] = 0x44; // IHL below the 20-byte minimum
        assert_eq!(classify(&v4).version, 0);
    }

    /// IPv4/TCP packet with a 20-byte TCP header; flags land in byte 33.
    fn tcp4_packet(
        src_port: u16,
        dst_port: u16,
        flags: u8,
        payload_len: usize,
        tag: u8,
    ) -> Vec<u8> {
        let mut p = udp4(src_port, dst_port, tag, 20 + 20 + payload_len);
        p[9] = 6;
        p[32] = 0x50; // data offset: 5 * 4 = 20 bytes
        p[33] = flags;
        p
    }

    fn class_of(packet: &[u8]) -> usize {
        classify_with_class(packet).1
    }

    #[test]
    fn urgency_classification_covers_control_and_interactive_traffic() {
        // TCP pure ACK (no payload), SYN, FIN, RST: urgent.
        assert_eq!(class_of(&tcp4_packet(1111, 443, 0x10, 0, 0)), URGENT);
        assert_eq!(class_of(&tcp4_packet(1111, 443, 0x02, 0, 0)), URGENT);
        assert_eq!(class_of(&tcp4_packet(1111, 443, 0x01, 0, 0)), URGENT);
        assert_eq!(class_of(&tcp4_packet(1111, 443, 0x04, 0, 0)), URGENT);
        // TCP data segment (PSH+ACK with payload): normal.
        assert_eq!(class_of(&tcp4_packet(1111, 443, 0x18, 260, 0)), NORMAL);
        // SYN with payload (odd but legal): still urgent via the SYN flag.
        assert_eq!(class_of(&tcp4_packet(1111, 443, 0x02, 100, 0)), URGENT);

        // DNS either side: urgent. Ordinary UDP: normal.
        assert_eq!(class_of(&udp4(1111, 53, 0, 60)), URGENT);
        assert_eq!(class_of(&udp4(53, 1111, 0, 60)), URGENT);
        assert_eq!(class_of(&udp4(1111, 5353, 0, 60)), NORMAL);

        // ICMP: urgent. DSCP EF (46) / CS4 (32): urgent; CS1 (8): normal.
        let mut icmp = udp4(1, 2, 0, 40);
        icmp[9] = 1;
        assert_eq!(class_of(&icmp), URGENT);
        let mut ef = udp4(1111, 443, 0, 100);
        ef[1] = 46 << 2;
        assert_eq!(class_of(&ef), URGENT);
        let mut cs4 = udp4(1111, 443, 0, 100);
        cs4[1] = 32 << 2;
        assert_eq!(class_of(&cs4), URGENT);
        let mut cs1 = udp4(1111, 443, 0, 100);
        cs1[1] = 8 << 2;
        assert_eq!(class_of(&cs1), NORMAL);

        // IPv6: SYN urgent, DSCP AF41 (34) urgent, plain UDP normal.
        let mut syn6 = udp6(1111, 443, 0, 76);
        syn6[6] = 6; // TCP, not the builder's UDP
        syn6[52] = 0x50;
        syn6[53] = 0x02;
        assert_eq!(class_of(&syn6), URGENT);
        let mut af41 = udp6(1111, 443, 0, 76);
        af41[1] = 34 << 2;
        assert_eq!(class_of(&af41), URGENT);
        assert_eq!(class_of(&udp6(1111, 443, 0, 76)), NORMAL);
    }

    #[test]
    fn urgent_jumps_bulk_but_weighted_share_still_serves_normal() {
        let mut mux = big_mux();
        mux.enable();
        let t0 = Instant::now();
        // Bulk flow A (normal data, tag 1) floods first.
        for _ in 0..30 {
            mux.submit_at(udp4(51820, 443, 1, 1400), t0);
        }
        // One pure ACK from another flow (tag 2) is urgent: it goes first
        // despite arriving after 30 bulk packets.
        mux.submit_at(tcp4_packet(2222, 443, 0x10, 0, 2), t0);
        // DSCP-EF flood (tag 3, urgent by marking) vs a normal trickle
        // (tag 4): weighted rounds must still serve the normal packets
        // promptly instead of starving them behind the whole flood.
        let mut ef = udp4(3333, 443, 3, 1400);
        ef[1] = 46 << 2;
        for _ in 0..20 {
            mux.submit_at(ef.clone(), t0);
        }
        for _ in 0..5 {
            mux.submit_at(udp4(4444, 443, 4, 1400), t0);
        }

        let mut tags = Vec::new();
        while let Some(pkt) = mux.next_packet_at(t0) {
            tags.push(tag_of(&pkt));
        }
        assert_eq!(tags[0], 2, "pure ACK must jump the bulk backlog");
        let first_normal = tags
            .iter()
            .position(|t| *t == 4)
            .expect("normal trickle served");
        assert!(
            first_normal <= 16,
            "normal served too late: index {first_normal}"
        );
        assert_eq!(tags.iter().filter(|t| **t == 4).count(), 5);
        let stats = mux.stats();
        assert_eq!(stats.emitted_urgent, 21); // 1 ACK + 20 EF
        assert_eq!(stats.emitted_normal, 35); // 30 bulk + 5 trickle
        assert_eq!(stats.aged_promotions, 0); // frozen clock: no aging
    }

    #[test]
    fn aging_promotes_a_long_waiting_normal_packet() {
        let mut mux = big_mux();
        mux.enable();
        let t0 = Instant::now();
        // One normal packet, then a small urgent backlog.
        mux.submit_at(udp4(1001, 443, 1, 1400), t0);
        for _ in 0..3 {
            mux.submit_at(tcp4_packet(1002, 443, 0x10, 0, 2), t0);
        }
        // At t0 the urgent ACK wins.
        let first = mux.next_packet_at(t0).expect("packet");
        assert_eq!(tag_of(&first), 2);
        // 30 ms later (past the 25 ms aging threshold) the waiting normal
        // packet is promoted ahead of the remaining urgent backlog.
        let later = t0 + Duration::from_millis(30);
        let second = mux.next_packet_at(later).expect("packet");
        assert_eq!(tag_of(&second), 1);
        assert_eq!(mux.stats().aged_promotions, 1);
        // Then the rest of the urgent queue drains normally.
        assert_eq!(tag_of(&mux.next_packet_at(later).expect("packet")), 2);
    }

    #[test]
    fn pure_acks_jump_the_same_flows_bulk_data() {
        let mut mux = big_mux();
        mux.enable();
        let t0 = Instant::now();
        // One flow: data, pure ACK, data (TCP flags in byte 33). The ACK
        // uses the same stream's urgent FIFO, so it passes the flow's own
        // earlier-queued bulk data; both data packets keep their order.
        mux.submit_at(tcp4_packet(1111, 443, 0x18, 500, 7), t0);
        mux.submit_at(tcp4_packet(1111, 443, 0x10, 0, 7), t0);
        mux.submit_at(tcp4_packet(1111, 443, 0x18, 500, 7), t0);
        let mut flags = Vec::new();
        while let Some(pkt) = mux.next_packet_at(t0) {
            flags.push(pkt[33]);
        }
        assert_eq!(flags, vec![0x10, 0x18, 0x18]);
    }

    #[test]
    fn aging_promotion_respects_the_weighted_budget_under_sustained_load() {
        let mut mux = big_mux();
        mux.enable();
        let t0 = Instant::now();
        // A long-lived session's queue deepens until every normal head is
        // older than the aging threshold: 8 bulk flows, 20 MTU packets each.
        for port in 1001..=1008u16 {
            for _ in 0..20 {
                assert_eq!(
                    mux.submit_at(udp4(port, 443, 1, 1400), t0),
                    HydraSubmit::Queued
                );
            }
        }
        let later = t0 + Duration::from_millis(60);
        // Urgent pure ACKs arrive after the normal backlog has aged.
        for _ in 0..10 {
            assert_eq!(
                mux.submit_at(tcp4_packet(2000, 443, 0x10, 0, 2), later),
                HydraSubmit::Queued
            );
        }

        let mut tags = Vec::new();
        while let Some(pkt) = mux.next_packet_at(later) {
            tags.push(tag_of(&pkt));
        }
        assert_eq!(tags.iter().filter(|t| **t == 2).count(), 10);
        let first_urgent = tags.iter().position(|t| *t == 2).expect("urgent served");
        let last_urgent = tags.iter().rposition(|t| *t == 2).expect("urgent served");
        // Unbudgeted aging would serve all 160 normal packets first; with
        // the budget in place at most one normal quantum (~3 MTU packets)
        // precedes the urgent round.
        assert!(first_urgent <= 4, "urgent starved by aging: {first_urgent}");
        assert!(last_urgent <= 20, "urgent delayed too long: {last_urgent}");
        let stats = mux.stats();
        assert!(stats.aged_promotions <= 4, "aging was not budgeted");
        assert_eq!(stats.emitted_normal, 160);
        assert_eq!(stats.queued_packets, 0);
    }

    #[test]
    fn aging_drain_and_eviction_keep_rotation_membership_exact() {
        let mut mux = HydraMux::with_limits(1 << 20, 1 << 22, 4096, 2);
        mux.enable();
        let t0 = Instant::now();
        let t1 = t0 + Duration::from_millis(1);
        let later = t0 + Duration::from_millis(40);

        let key1 = classify(&udp4(1001, 443, 1, 100));
        let key2 = classify(&udp4(1002, 443, 2, 100));

        assert_eq!(mux.submit_at(udp4(1001, 443, 1, 100), t0), HydraSubmit::Queued);
        assert_eq!(mux.submit_at(udp4(1002, 443, 2, 100), t1), HydraSubmit::Queued);
        assert_eq!(mux.rotation[NORMAL].len(), 2);

        // Drain key1's only packet via the aging path while key1 is still in
        // rotation; it must be unlinked rather than left as a stale entry.
        assert_eq!(tag_of(&mux.pop_aged_head(&key1, later).expect("aged")), 1);
        assert_eq!(mux.rotation[NORMAL].len(), 1);
        assert!(!mux.streams[&key1].in_rotation[NORMAL]);

        // key1 is idle and older than key2: submitting key3 evicts key1.
        assert_eq!(mux.submit_at(udp4(1003, 443, 3, 100), later), HydraSubmit::Queued);
        assert_eq!(mux.stats().evicted_streams, 1);
        assert!(!mux.streams.contains_key(&key1));
        assert!(mux.streams.contains_key(&key2));

        // The recreated key1 folds into the default stream (both live slots
        // are backlogged); no stale or duplicate key may remain in rotation.
        assert_eq!(mux.submit_at(udp4(1001, 443, 4, 100), later), HydraSubmit::Queued);
        for class in [NORMAL, URGENT] {
            assert_eq!(mux.rotation[class].len(), mux.streams.len());
            for key in &mux.rotation[class] {
                assert!(mux.streams.contains_key(key));
                assert_eq!(mux.rotation[class].iter().filter(|k| *k == key).count(), 1);
            }
            for (key, stream) in &mux.streams {
                assert_eq!(stream.in_rotation[class], mux.rotation[class].contains(key));
            }
        }
    }

    #[test]
    fn long_session_churn_keeps_rotation_and_byte_accounting_consistent() {
        let mut mux = HydraMux::with_limits(300_000, 4_000_000, 4096, 16);
        mux.enable();
        let mut now = Instant::now();
        for step in 0..4000usize {
            now += Duration::from_millis(1);
            let port = 1000 + (step % 40) as u16;
            let packet = if step % 17 == 0 {
                tcp4_packet(port, 443, 0x10, 0, 7)
            } else {
                udp4(port, 443, 1, 600)
            };
            let _ = mux.submit_at(packet, now);
            for _ in 0..3 {
                if mux.next_packet_at(now).is_none() {
                    break;
                }
            }

            let summed: usize = mux.streams.values().map(|s| s.queued_bytes).sum();
            assert_eq!(mux.stats().queued_bytes, summed, "bytes at step {step}");
            assert!(mux.streams.len() <= 17, "stream table at step {step}");
            for class in [NORMAL, URGENT] {
                assert!(mux.rotation[class].len() <= mux.streams.len(), "step {step}");
                for key in &mux.rotation[class] {
                    assert!(mux.streams.contains_key(key), "stale key at step {step}");
                    assert_eq!(
                        mux.rotation[class].iter().filter(|k| *k == key).count(),
                        1,
                        "duplicate rotation entry at step {step}"
                    );
                    assert!(mux.streams[key].in_rotation[class], "step {step}");
                }
                for (key, stream) in &mux.streams {
                    assert_eq!(
                        stream.in_rotation[class],
                        mux.rotation[class].contains(key),
                        "in_rotation out of sync at step {step}"
                    );
                    if mux.active[class].as_ref() == Some(key) {
                        assert!(!stream.in_rotation[class], "active in rotation at step {step}");
                    }
                }
            }
        }
    }

    #[test]
    fn aging_handles_a_non_monotonic_clock_without_panicking() {
        let mut mux = big_mux();
        mux.enable();
        let t0 = Instant::now();
        let later = t0 + Duration::from_millis(60);
        mux.submit_at(udp4(1001, 443, 1, 1400), later);
        mux.submit_at(tcp4_packet(1002, 443, 0x10, 0, 2), later);
        // A backwards step in the injected clock must not panic the data path.
        assert_eq!(tag_of(&mux.next_packet_at(t0).expect("urgent")), 2);
        assert_eq!(mux.stats().aged_promotions, 0);
    }
}
