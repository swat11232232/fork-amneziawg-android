//! HYDRA: local per-flow fair queueing between the TUN reader and awgtun.
//!
//! QUIC-shaped streams (per-flow FIFO, byte-fair DRR across streams),
//! two weighted priority classes (urgent = control/interactive, 4:1 over
//! normal, never strict), and aging promotion for long-waiting normal
//! packets. Local only: wire format and packet bytes are untouched.
//! Bypassed until the engine enables it after the first handshake.

use std::collections::{HashMap, VecDeque};
use std::hash::{BuildHasherDefault, Hasher};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Notify;

const DEFAULT_STREAM_ID: u32 = 0;
const STREAM_ID_STEP: u32 = 4;
const MAX_STREAMS: usize = 256;
const STREAM_WINDOW_BYTES: usize = 256 * 1024;
const CONNECTION_WINDOW_BYTES: usize = 4 * 1024 * 1024;
const QUANTUM_BYTES: usize = 4096;
const NORMAL: usize = 0;
const URGENT: usize = 1;
const URGENT_WEIGHT: usize = 4;
const AGING_THRESHOLD: Duration = Duration::from_millis(25);

/// FxHash-style hasher: SipHash is needlessly expensive for short keys on
/// this hot path, and the keys (local flows, configured peers) are not
/// remote-attacker-controlled in a way that needs HashDoS resistance; the
/// stream table is capped at `MAX_STREAMS` regardless.
#[derive(Default)]
struct FastHasher(u64);

impl FastHasher {
    #[inline]
    fn add(&mut self, value: u64) {
        const SEED: u64 = 0x517c_c1b7_2722_0a95;
        self.0 = (self.0.rotate_left(5) ^ value).wrapping_mul(SEED);
    }
}

impl Hasher for FastHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let mut chunks = bytes.chunks_exact(8);
        for chunk in &mut chunks {
            self.add(u64::from_le_bytes(chunk.try_into().unwrap()));
        }
        let rem = chunks.remainder();
        if !rem.is_empty() {
            let mut buf = [0u8; 8];
            buf[..rem.len()].copy_from_slice(rem);
            self.add(u64::from_le_bytes(buf));
        }
    }

    #[inline]
    fn write_u8(&mut self, n: u8) {
        self.add(n as u64);
    }
    #[inline]
    fn write_u16(&mut self, n: u16) {
        self.add(n as u64);
    }
    #[inline]
    fn write_u32(&mut self, n: u32) {
        self.add(n as u64);
    }
    #[inline]
    fn write_u64(&mut self, n: u64) {
        self.add(n);
    }
    #[inline]
    fn write_usize(&mut self, n: usize) {
        self.add(n as u64);
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum HydraSubmit {
    EmitNow(Vec<u8>),
    Queued,
    Dropped,
}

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
    pub emitted_urgent: u64,
    pub emitted_normal: u64,
    pub aged_promotions: u64,
    pub active_streams: usize,
    pub queued_packets: usize,
    pub queued_bytes: usize,
}

/// Flow identity. Ports are 0 for port-less packets (fragments, ICMP);
/// `marker` then holds the ICMP identifier / IP identification field.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FlowKey {
    version: u8,
    protocol: u8,
    src: IpAddr,
    dst: IpAddr,
    src_port: u16,
    dst_port: u16,
    marker: u16,
}

impl FlowKey {
    fn default_stream() -> Self {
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

impl Default for FlowKey {
    fn default() -> Self {
        Self::default_stream()
    }
}

impl std::hash::Hash for FlowKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        // One packed write instead of per-field hashing.
        let mut buf = [0u8; 40];
        buf[0] = self.version;
        buf[1] = self.protocol;
        buf[2..4].copy_from_slice(&self.marker.to_be_bytes());
        buf[4..6].copy_from_slice(&self.src_port.to_be_bytes());
        buf[6..8].copy_from_slice(&self.dst_port.to_be_bytes());
        buf[8..24].copy_from_slice(&ip_octets(self.src));
        buf[24..40].copy_from_slice(&ip_octets(self.dst));
        state.write(&buf);
    }
}

fn ip_octets(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(addr) => addr.to_ipv6_mapped().octets(),
        IpAddr::V6(addr) => addr.octets(),
    }
}

#[derive(Debug)]
struct QueuedPacket {
    bytes: Vec<u8>,
    /// Enqueue time; read only for NORMAL packets (aging). Urgent packets
    /// carry the mux epoch as a dummy so submit can skip the clock read.
    enqueued_at: Instant,
}

#[derive(Debug)]
struct Stream {
    key: FlowKey,
    #[allow(dead_code)] // read by tests/diagnostics; scheduler uses the index
    id: u32,
    is_default: bool,
    queues: [VecDeque<QueuedPacket>; 2],
    queued_bytes: usize,
    deficit: [usize; 2],
    in_rotation: [bool; 2],
    last_used: u64,
}

impl Stream {
    fn new(key: FlowKey, id: u32, is_default: bool, last_used: u64) -> Self {
        Self {
            key,
            id,
            is_default,
            queues: [VecDeque::new(), VecDeque::new()],
            queued_bytes: 0,
            deficit: [0, 0],
            in_rotation: [false, false],
            last_used,
        }
    }

    #[inline]
    fn is_idle(&self) -> bool {
        self.queues[NORMAL].is_empty() && self.queues[URGENT].is_empty()
    }
}

/// HYDRA multiplexer. Streams live in a slab (`Vec<Stream>`) addressed by
/// Copy `u32` indices — the scheduler never clones a `FlowKey` or rehashes
/// to dequeue; the hash map is consulted once per submit.
pub struct HydraMux {
    enabled: bool,
    epoch: Instant,
    streams: Vec<Stream>,
    index: HashMap<FlowKey, u32, BuildHasherDefault<FastHasher>>,
    rotation: [VecDeque<u32>; 2],
    active: [Option<u32>; 2],
    class_remaining: [usize; 2],
    next_id: u32,
    seq: u64,
    queued_bytes_total: usize,
    queued_packets: usize,
    /// Exact minimum head-enqueue time over NORMAL queues, or None =
    /// unknown (rescan on next use). Lets the aging check peek in O(1)
    /// instead of scanning every backlogged stream per dequeue; a rescan
    /// is needed only after the oldest head itself is popped.
    oldest_normal: Option<(Instant, u32)>,
    stream_window: usize,
    connection_window: usize,
    quantum: usize,
    max_streams: usize,
    stats: HydraStats,
    notify: Arc<Notify>,
}

impl HydraMux {
    pub fn new() -> Self {
        Self::with_limits(STREAM_WINDOW_BYTES, CONNECTION_WINDOW_BYTES, QUANTUM_BYTES, MAX_STREAMS)
    }

    fn with_limits(stream_window: usize, connection_window: usize, quantum: usize, max_streams: usize) -> Self {
        let capacity = max_streams.min(64);
        Self {
            enabled: false,
            epoch: Instant::now(),
            streams: Vec::with_capacity(capacity),
            index: HashMap::with_capacity_and_hasher(capacity.max(1), BuildHasherDefault::default()),
            rotation: [VecDeque::new(), VecDeque::new()],
            active: [None, None],
            class_remaining: [0, 0],
            next_id: STREAM_ID_STEP,
            seq: 0,
            queued_bytes_total: 0,
            queued_packets: 0,
            oldest_normal: None,
            stream_window,
            connection_window,
            quantum,
            max_streams,
            stats: HydraStats::default(),
            notify: Arc::new(Notify::new()),
        }
    }

    pub fn enable(&mut self) {
        self.enabled = true;
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn notify_handle(&self) -> Arc<Notify> {
        Arc::clone(&self.notify)
    }

    #[allow(dead_code)]
    pub fn stats(&self) -> HydraStats {
        let mut stats = self.stats;
        stats.active_streams = self.index.len();
        stats.queued_packets = self.queued_packets;
        stats.queued_bytes = self.queued_bytes_total;
        stats
    }

    pub fn submit(&mut self, packet: Vec<u8>) -> HydraSubmit {
        if !self.enabled {
            return self.bypass(packet);
        }
        let (key, class) = classify_with_class(&packet);
        // Only normal packets need a real timestamp (aging); urgent ones
        // never read enqueued_at.
        let now = if class == NORMAL { Instant::now() } else { self.epoch };
        self.submit_classified(packet, key, class, now)
    }

    #[cfg(test)]
    fn submit_at(&mut self, packet: Vec<u8>, now: Instant) -> HydraSubmit {
        if !self.enabled {
            return self.bypass(packet);
        }
        let (key, class) = classify_with_class(&packet);
        self.submit_classified(packet, key, class, now)
    }

    fn bypass(&mut self, packet: Vec<u8>) -> HydraSubmit {
        self.stats.submitted += 1;
        self.stats.bypassed += 1;
        self.stats.emitted += 1;
        HydraSubmit::EmitNow(packet)
    }

    fn submit_classified(&mut self, packet: Vec<u8>, key: FlowKey, class: usize, now: Instant) -> HydraSubmit {
        self.stats.submitted += 1;
        let len = packet.len();
        let idx = self.stream_index_for(&key);
        let i = idx as usize;

        if self.streams[i].queued_bytes + len > self.stream_window {
            self.stats.dropped_stream_window += 1;
            return HydraSubmit::Dropped;
        }
        if self.queued_bytes_total + len > self.connection_window {
            self.stats.dropped_connection_window += 1;
            return HydraSubmit::Dropped;
        }

        let was_empty_class = self.streams[i].queues[class].is_empty();
        let was_empty_total = self.queued_packets == 0;
        if class == NORMAL && was_empty_class {
            if let Some((at, _)) = self.oldest_normal {
                if now < at {
                    self.oldest_normal = Some((now, idx));
                }
            }
        }
        self.streams[i].queues[class].push_back(QueuedPacket { bytes: packet, enqueued_at: now });
        self.streams[i].queued_bytes += len;
        self.queued_bytes_total += len;
        self.queued_packets += 1;
        self.stats.enqueued += 1;

        if was_empty_class && self.active[class] != Some(idx) && !self.streams[i].in_rotation[class] {
            self.streams[i].in_rotation[class] = true;
            self.rotation[class].push_back(idx);
        }
        // The forwarder only parks when the mux is fully drained, so a
        // wakeup is needed only on the empty -> non-empty transition.
        if was_empty_total {
            self.notify.notify_one();
        }
        HydraSubmit::Queued
    }

    pub fn next_packet(&mut self) -> Option<Vec<u8>> {
        self.next_packet_at(Instant::now())
    }

    fn next_packet_at(&mut self, now: Instant) -> Option<Vec<u8>> {
        loop {
            if let Some(bytes) = self.pop_aged(now) {
                return Some(bytes);
            }
            let class = self.pick_class()?;
            match self.next_in_class(class) {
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
                    self.class_remaining[class] = 0;
                }
            }
        }
    }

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

    #[inline]
    fn class_backlogged(&self, class: usize) -> bool {
        self.active[class].is_some() || !self.rotation[class].is_empty()
    }

    fn next_in_class(&mut self, class: usize) -> Option<QueuedPacket> {
        loop {
            let idx = match self.active[class] {
                Some(idx) => idx,
                None => {
                    let idx = self.rotation[class].pop_front()?;
                    if let Some(stream) = self.streams.get_mut(idx as usize) {
                        stream.in_rotation[class] = false;
                        stream.deficit[class] = stream.deficit[class].saturating_add(self.quantum);
                    }
                    self.active[class] = Some(idx);
                    idx
                }
            };
            let i = idx as usize;
            if self.streams.get(i).is_none() {
                self.active[class] = None;
                continue;
            }
            if self.streams[i].queues[class].is_empty() {
                self.streams[i].deficit[class] = 0;
                self.active[class] = None;
                continue;
            }
            let front_len = self.streams[i].queues[class].front().map_or(0, |q| q.bytes.len());
            if self.streams[i].deficit[class] >= front_len {
                let queued = self.detach_head(idx, class)?;
                let len = queued.bytes.len();
                self.streams[i].deficit[class] = self.streams[i].deficit[class].saturating_sub(len);
                self.seq += 1;
                let seq = self.seq;
                self.streams[i].last_used = seq;
                self.stats.emitted += 1;
                if self.streams[i].queues[class].is_empty() {
                    self.streams[i].deficit[class] = 0;
                    if self.active[class] == Some(idx) {
                        self.active[class] = None;
                    }
                }
                return Some(queued);
            }
            // Quantum exhausted mid-queue: rotate; deficit persists.
            self.streams[i].in_rotation[class] = true;
            self.rotation[class].push_back(idx);
            self.active[class] = None;
        }
    }

    /// Pop a stream head and fix the global byte/packet accounting.
    fn detach_head(&mut self, idx: u32, class: usize) -> Option<QueuedPacket> {
        let i = idx as usize;
        let queued = self.streams[i].queues[class].pop_front()?;
        let len = queued.bytes.len();
        self.streams[i].queued_bytes -= len;
        self.queued_bytes_total -= len;
        self.queued_packets -= 1;
        if class == NORMAL {
            self.note_normal_head_popped(idx, queued.enqueued_at);
        }
        Some(queued)
    }

    #[inline]
    fn note_normal_head_popped(&mut self, idx: u32, at: Instant) {
        if self.oldest_normal.is_some_and(|(cached_at, cached_idx)| cached_idx == idx && cached_at == at) {
            self.oldest_normal = None;
        }
    }

    fn pop_aged(&mut self, now: Instant) -> Option<Vec<u8>> {
        let idx = self.aged_candidate(now)?;
        let queued = self.detach_head(idx, NORMAL)?;
        self.stats.emitted += 1;
        self.stats.emitted_normal += 1;
        self.stats.aged_promotions += 1;
        let i = idx as usize;
        if self.streams[i].queues[NORMAL].is_empty() {
            self.streams[i].deficit[NORMAL] = 0;
            if self.active[NORMAL] == Some(idx) {
                self.active[NORMAL] = None;
            }
        }
        Some(queued.bytes)
    }

    fn aged_candidate(&mut self, now: Instant) -> Option<u32> {
        loop {
            match self.oldest_normal {
                Some((at, idx)) => {
                    let valid = self
                        .streams
                        .get(idx as usize)
                        .is_some_and(|s| s.queues[NORMAL].front().is_some_and(|q| q.enqueued_at == at));
                    if !valid {
                        self.oldest_normal = None;
                        continue;
                    }
                    return if now.saturating_duration_since(at) >= AGING_THRESHOLD {
                        Some(idx)
                    } else {
                        None
                    };
                }
                None => {
                    self.refresh_oldest_normal();
                    if self.oldest_normal.is_none() {
                        return None;
                    }
                }
            }
        }
    }

    fn refresh_oldest_normal(&mut self) {
        let mut best: Option<(Instant, u32)> = None;
        for idx in self.active[NORMAL].into_iter().chain(self.rotation[NORMAL].iter().copied()) {
            if let Some(q) = self.streams.get(idx as usize).and_then(|s| s.queues[NORMAL].front()) {
                if best.is_none_or(|(at, _)| q.enqueued_at < at) {
                    best = Some((q.enqueued_at, idx));
                }
            }
        }
        self.oldest_normal = best;
    }

    fn alloc_id(&mut self, is_default: bool) -> u32 {
        if is_default {
            DEFAULT_STREAM_ID
        } else {
            let id = self.next_id;
            self.next_id = self.next_id.wrapping_add(STREAM_ID_STEP);
            id
        }
    }

    /// Resolve (creating if needed) the slab index for `key`. New flows
    /// fold into the default stream when the table is full of backlogged
    /// streams; idle LRU streams are evicted (slot reused, stale rotation
    /// entries scrubbed).
    fn stream_index_for(&mut self, key: &FlowKey) -> u32 {
        self.seq += 1;
        let tick = self.seq;
        if let Some(&idx) = self.index.get(key) {
            self.streams[idx as usize].last_used = tick;
            return idx;
        }

        let is_default = key.version == 0;
        if !is_default && self.index.len() >= self.max_streams {
            let victim = self
                .streams
                .iter()
                .enumerate()
                .filter(|(_, s)| !s.is_default && s.is_idle())
                .min_by_key(|(_, s)| s.last_used)
                .map(|(i, _)| i as u32);
            match victim {
                Some(victim) => {
                    let i = victim as usize;
                    let old_key = self.streams[i].key.clone();
                    self.index.remove(&old_key);
                    for class in 0..2 {
                        self.rotation[class].retain(|&x| x != victim);
                        if self.active[class] == Some(victim) {
                            self.active[class] = None;
                        }
                    }
                    if self.oldest_normal.is_some_and(|(_, cached)| cached == victim) {
                        self.oldest_normal = None;
                    }
                    self.stats.evicted_streams += 1;
                    let id = self.alloc_id(false);
                    self.streams[i] = Stream::new(key.clone(), id, false, tick);
                    self.index.insert(key.clone(), victim);
                    return victim;
                }
                None => return self.stream_index_for(&FlowKey::default_stream()),
            }
        }

        let id = self.alloc_id(is_default);
        let idx = self.streams.len() as u32;
        self.streams.push(Stream::new(key.clone(), id, is_default, tick));
        self.index.insert(key.clone(), idx);
        idx
    }
}

impl Default for HydraMux {
    fn default() -> Self {
        Self::new()
    }
}

/// Classify a packet into its flow (test helper).
#[cfg(test)]
fn classify(packet: &[u8]) -> FlowKey {
    classify_with_class(packet).0
}

/// Classify into (flow, priority class). Anything unparseable lands on the
/// default stream rather than failing the data path.
fn classify_with_class(packet: &[u8]) -> (FlowKey, usize) {
    match packet.first() {
        Some(b) if b >> 4 == 4 => classify_v4(packet).unwrap_or_else(|| (FlowKey::default(), NORMAL)),
        Some(b) if b >> 4 == 6 => classify_v6(packet).unwrap_or_else(|| (FlowKey::default(), NORMAL)),
        _ => (FlowKey::default(), NORMAL),
    }
}

fn tcp_is_control(l4: &[u8], l4_total_len: usize) -> bool {
    if l4.len() < 20 {
        return false;
    }
    if l4[13] & 0x07 != 0 {
        return true; // FIN | SYN | RST
    }
    let header_len = ((l4[12] >> 4) as usize) * 4;
    header_len >= 20 && l4_total_len == header_len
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
        src_port: 0,
        dst_port: 0,
        marker: 0,
    };

    let total_field = usize::from(u16::from_be_bytes([p[2], p[3]]));
    let total = if total_field >= ihl && total_field <= p.len() { total_field } else { p.len() };
    let mut class = if p[1] >> 2 >= 32 { URGENT } else { NORMAL };

    let l4 = &p[ihl..];
    match protocol {
        1 => {
            if l4.len() >= 6 {
                key.marker = u16::from_be_bytes([l4[4], l4[5]]);
            }
            class = URGENT;
        }
        6 | 17 if frag_offset == 0 && l4.len() >= 4 => {
            key.src_port = u16::from_be_bytes([l4[0], l4[1]]);
            key.dst_port = u16::from_be_bytes([l4[2], l4[3]]);
            if key.src_port == 53 || key.dst_port == 53 {
                class = URGENT;
            }
            if protocol == 6 && tcp_is_control(l4, total - ihl) {
                class = URGENT;
            }
        }
        _ => {}
    }
    if key.src_port == 0 && key.dst_port == 0 && (frag_offset > 0 || more_fragments) {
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
        src_port: 0,
        dst_port: 0,
        marker: 0,
    };

    let mut next = p[6];
    let mut off = 40usize;
    let mut frag_offset: u16 = 0;
    let mut frag_id: u16 = 0;
    for _ in 0..8 {
        match next {
            0 | 43 | 60 => {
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

    let mut class = if p[1] >> 2 >= 32 { URGENT } else { NORMAL };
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
                class = URGENT;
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

    fn udp4(src_port: u16, dst_port: u16, tag: u8, total_len: usize) -> Vec<u8> {
        let mut p = vec![tag; total_len];
        p[0] = 0x45;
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

    fn udp4_fragment(src_port: u16, dst_port: u16, tag: u8, total_len: usize, offset_units: u16, more_fragments: bool) -> Vec<u8> {
        let mut p = udp4(src_port, dst_port, tag, total_len);
        let field = (if more_fragments { 0x2000 } else { 0 }) | (offset_units & 0x1fff);
        p[6..8].copy_from_slice(&field.to_be_bytes());
        p
    }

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
        assert_eq!(stats.queued_packets, 0);
    }

    #[test]
    fn packets_queue_only_after_enable() {
        let mut mux = HydraMux::new();
        let pkt = udp4(1111, 443, 9, 200);
        assert!(matches!(mux.submit(pkt.clone()), HydraSubmit::EmitNow(_)));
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
        let t0 = Instant::now();
        for _ in 0..20 {
            assert_eq!(mux.submit_at(udp4(51820, 443, 1, 1400), t0), HydraSubmit::Queued);
        }
        assert_eq!(mux.submit_at(udp4(4444, 5353, 2, 92), t0), HydraSubmit::Queued);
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
        for tag in 1..=5u8 {
            mux.submit(udp4(1000, 443, tag, 300));
        }
        assert_eq!(drain_tags(&mut mux, 5), vec![1, 2, 3, 4, 5]);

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
        let (mut a, mut b) = (0i32, 0i32);
        for tag in &tags {
            if *tag == 10 { a += 1; } else { b += 1; }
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
        assert_eq!(mux.submit(udp4(1111, 443, 1, 1400)), HydraSubmit::Dropped);
        assert_eq!(mux.submit(udp4(2222, 443, 2, 1400)), HydraSubmit::Queued);
        assert_eq!(mux.stats().dropped_stream_window, 1);
        assert_eq!(mux.stats().queued_packets, 3);
        assert_eq!(drain_tags(&mut mux, 8), vec![1, 1, 2]);
        assert_eq!(mux.stats().queued_packets, 0);
        assert_eq!(mux.submit(udp4(1111, 443, 1, 1400)), HydraSubmit::Queued);
    }

    #[test]
    fn connection_window_caps_total_queued_bytes() {
        let mut mux = HydraMux::with_limits(100_000, 3000, 4096, 256);
        mux.enable();
        assert_eq!(mux.submit(udp4(1111, 443, 1, 1400)), HydraSubmit::Queued);
        assert_eq!(mux.submit(udp4(1111, 443, 1, 1400)), HydraSubmit::Queued);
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
        mux.next_packet();
        mux.submit(udp4(1002, 443, 2, 100));
        mux.next_packet();
        mux.submit(udp4(1003, 443, 3, 100));
        let stats = mux.stats();
        assert_eq!(stats.evicted_streams, 1);
        assert_eq!(stats.active_streams, 2);
        assert!(mux.index.keys().any(|k| k.src_port == 1003));
        assert!(mux.index.keys().all(|k| k.src_port != 1001));
        assert!(mux.index.keys().any(|k| k.src_port == 1002));
    }

    #[test]
    fn backlogged_table_folds_new_flows_into_the_default_stream() {
        let mut mux = HydraMux::with_limits(1 << 20, 1 << 22, 4096, 1);
        mux.enable();
        assert_eq!(mux.submit(udp4(1001, 443, 1, 100)), HydraSubmit::Queued);
        assert_eq!(mux.submit(udp4(1002, 443, 2, 100)), HydraSubmit::Queued);
        assert_eq!(drain_tags(&mut mux, 4), vec![1, 2]);
        assert!(mux.streams.iter().any(|s| s.id == DEFAULT_STREAM_ID && s.is_default));
    }

    #[test]
    fn stream_ids_use_the_quic_client_bidi_stride() {
        let mut mux = big_mux();
        mux.enable();
        for port in [1001u16, 1002, 1003] {
            mux.submit(udp4(port, 443, 1, 100));
        }
        let mut ids: Vec<u32> = mux.streams.iter().map(|s| s.id).collect();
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
        let first = classify(&udp4_fragment(1111, 2222, 0, 100, 0, true));
        assert_eq!((first.src_port, first.dst_port), (1111, 2222));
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

        let mut with_ext = udp6(1234, 5353, 0, 84);
        with_ext[6] = 0;
        with_ext[40] = 17;
        with_ext[41] = 0;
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
        v4[0] = 0x44;
        assert_eq!(classify(&v4).version, 0);
    }

    fn tcp4_packet(src_port: u16, dst_port: u16, flags: u8, payload_len: usize, tag: u8) -> Vec<u8> {
        let mut p = udp4(src_port, dst_port, tag, 20 + 20 + payload_len);
        p[9] = 6;
        p[32] = 0x50;
        p[33] = flags;
        p
    }

    fn class_of(packet: &[u8]) -> usize {
        classify_with_class(packet).1
    }

    #[test]
    fn urgency_classification_covers_control_and_interactive_traffic() {
        assert_eq!(class_of(&tcp4_packet(1111, 443, 0x10, 0, 0)), URGENT);
        assert_eq!(class_of(&tcp4_packet(1111, 443, 0x02, 0, 0)), URGENT);
        assert_eq!(class_of(&tcp4_packet(1111, 443, 0x01, 0, 0)), URGENT);
        assert_eq!(class_of(&tcp4_packet(1111, 443, 0x04, 0, 0)), URGENT);
        assert_eq!(class_of(&tcp4_packet(1111, 443, 0x18, 260, 0)), NORMAL);
        assert_eq!(class_of(&tcp4_packet(1111, 443, 0x02, 100, 0)), URGENT);

        assert_eq!(class_of(&udp4(1111, 53, 0, 60)), URGENT);
        assert_eq!(class_of(&udp4(53, 1111, 0, 60)), URGENT);
        assert_eq!(class_of(&udp4(1111, 5353, 0, 60)), NORMAL);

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

        let mut syn6 = udp6(1111, 443, 0, 76);
        syn6[6] = 6;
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
        for _ in 0..30 {
            mux.submit_at(udp4(51820, 443, 1, 1400), t0);
        }
        mux.submit_at(tcp4_packet(2222, 443, 0x10, 0, 2), t0);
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
        let first_normal = tags.iter().position(|t| *t == 4).expect("normal trickle served");
        assert!(first_normal <= 16, "normal served too late: index {first_normal}");
        assert_eq!(tags.iter().filter(|t| **t == 4).count(), 5);
        let stats = mux.stats();
        assert_eq!(stats.emitted_urgent, 21);
        assert_eq!(stats.emitted_normal, 35);
        assert_eq!(stats.aged_promotions, 0);
    }

    #[test]
    fn aging_promotes_a_long_waiting_normal_packet() {
        let mut mux = big_mux();
        mux.enable();
        let t0 = Instant::now();
        mux.submit_at(udp4(1001, 443, 1, 1400), t0);
        for _ in 0..3 {
            mux.submit_at(tcp4_packet(1002, 443, 0x10, 0, 2), t0);
        }
        let first = mux.next_packet_at(t0).expect("packet");
        assert_eq!(tag_of(&first), 2);
        let later = t0 + Duration::from_millis(30);
        let second = mux.next_packet_at(later).expect("packet");
        assert_eq!(tag_of(&second), 1);
        assert_eq!(mux.stats().aged_promotions, 1);
        assert_eq!(tag_of(&mux.next_packet_at(later).expect("packet")), 2);
    }

    #[test]
    fn aging_finds_the_next_oldest_head_after_the_first_is_popped() {
        let mut mux = big_mux();
        mux.enable();
        let t0 = Instant::now();
        mux.submit_at(udp4(1001, 443, 1, 1400), t0);
        mux.submit_at(udp4(1003, 443, 4, 1400), t0);
        for _ in 0..3 {
            mux.submit_at(tcp4_packet(1002, 443, 0x10, 0, 2), t0);
        }
        assert_eq!(tag_of(&mux.next_packet_at(t0).expect("packet")), 2);
        let later = t0 + Duration::from_millis(30);
        let first_aged = tag_of(&mux.next_packet_at(later).expect("packet"));
        let second_aged = tag_of(&mux.next_packet_at(later).expect("packet"));
        let mut aged = vec![first_aged, second_aged];
        aged.sort_unstable();
        assert_eq!(aged, vec![1, 4]);
        assert_eq!(mux.stats().aged_promotions, 2);
    }

    #[test]
    fn pure_acks_jump_the_same_flows_bulk_data() {
        let mut mux = big_mux();
        mux.enable();
        let t0 = Instant::now();
        mux.submit_at(tcp4_packet(1111, 443, 0x18, 500, 7), t0);
        mux.submit_at(tcp4_packet(1111, 443, 0x10, 0, 7), t0);
        mux.submit_at(tcp4_packet(1111, 443, 0x18, 500, 7), t0);
        let mut flags = Vec::new();
        while let Some(pkt) = mux.next_packet_at(t0) {
            flags.push(pkt[33]);
        }
        assert_eq!(flags, vec![0x10, 0x18, 0x18]);
    }
}
