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

#[derive(Debug)]
struct Stream {
    id: u32,
    is_default: bool,
    queue: VecDeque<Vec<u8>>,
    queued_bytes: usize,
    deficit: usize,
    in_rotation: bool,
    last_used: u64,
}

/// The HYDRA multiplexer state. Owned behind a mutex by the engine: the TUN
/// producer submits, the forwarder task schedules. All operations are short
/// and allocation-light; the only blocking primitive is the `Notify` used to
/// wake the forwarder.
#[derive(Debug)]
pub struct HydraMux {
    enabled: bool,
    streams: HashMap<FlowKey, Stream>,
    rotation: VecDeque<FlowKey>,
    active: Option<FlowKey>,
    next_id: u32,
    seq: u64,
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
            rotation: VecDeque::new(),
            active: None,
            next_id: STREAM_ID_STEP,
            seq: 0,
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
        stats.queued_packets = self.streams.values().map(|s| s.queue.len()).sum();
        stats.queued_bytes = self.queued_bytes_total;
        stats
    }

    /// Submit one TUN packet. In bypass mode the packet round-trips
    /// immediately; when enabled it is classified onto its stream's FIFO and
    /// the forwarder is woken, subject to the flow-control windows.
    pub fn submit(&mut self, packet: Vec<u8>) -> HydraSubmit {
        self.stats.submitted += 1;
        if !self.enabled {
            self.stats.bypassed += 1;
            self.stats.emitted += 1;
            return HydraSubmit::EmitNow(packet);
        }

        let key = classify(&packet);
        let len = packet.len();
        let effective = self.stream_for(&key);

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

        let was_empty = stream.queue.is_empty();
        stream.queue.push_back(packet);
        stream.queued_bytes += len;
        self.queued_bytes_total += len;
        self.stats.enqueued += 1;
        if was_empty && self.active.as_ref() != Some(&effective) && !stream.in_rotation {
            stream.in_rotation = true;
            self.rotation.push_back(effective);
        }
        self.notify.notify_one();
        HydraSubmit::Queued
    }

    /// Take the next packet to forward, chosen by deficit round-robin across
    /// backlogged streams. Returns `None` when every queue is empty.
    pub fn next_packet(&mut self) -> Option<Vec<u8>> {
        loop {
            let key = match self.active.clone() {
                Some(key) => key,
                None => {
                    let key = self.rotation.pop_front()?;
                    if let Some(stream) = self.streams.get_mut(&key) {
                        stream.in_rotation = false;
                        stream.deficit = stream.deficit.saturating_add(self.quantum);
                    }
                    self.active = Some(key.clone());
                    key
                }
            };

            let Some(stream) = self.streams.get_mut(&key) else {
                self.active = None;
                continue;
            };
            if stream.queue.is_empty() {
                stream.deficit = 0;
                self.active = None;
                continue;
            }
            let front_len = stream.queue.front().map(Vec::len).unwrap_or(0);
            if stream.deficit >= front_len {
                let packet = stream.queue.pop_front().expect("queue checked non-empty");
                stream.queued_bytes -= packet.len();
                self.queued_bytes_total -= packet.len();
                stream.deficit -= packet.len();
                self.seq += 1;
                stream.last_used = self.seq;
                self.stats.emitted += 1;
                if stream.queue.is_empty() {
                    // Classic DRR: leftover deficit is discarded once a
                    // stream drains, so idle streams cannot bank credit.
                    stream.deficit = 0;
                    self.active = None;
                }
                return Some(packet);
            }

            // Quantum exhausted mid-queue: rotate to the back. The deficit
            // persists, so a jumbo packet larger than one quantum is emitted
            // after a few rounds, interleaved fairly with other streams.
            stream.in_rotation = true;
            self.rotation.push_back(key);
            self.active = None;
        }
    }

    /// Resolve the stream for `key`, creating it if needed. When the table
    /// is full, the least-recently-used *idle* stream is evicted; if every
    /// tracked stream is backlogged the flow folds into the default stream
    /// instead of being dropped.
    fn stream_for(&mut self, key: &FlowKey) -> FlowKey {
        self.seq += 1;
        let tick = self.seq;
        if let Some(stream) = self.streams.get_mut(key) {
            stream.last_used = tick;
            return key.clone();
        }

        let is_default = key.version == 0;
        if !is_default && self.streams.len() >= self.max_streams {
            let victim = self
                .streams
                .iter()
                .filter(|(_, s)| !s.is_default && s.queue.is_empty())
                .min_by_key(|(_, s)| s.last_used)
                .map(|(k, _)| k.clone());
            match victim {
                Some(victim) => {
                    self.streams.remove(&victim);
                    self.stats.evicted_streams += 1;
                }
                None => return self.stream_for(&FlowKey::default()),
            }
        }

        let id = if is_default {
            DEFAULT_STREAM_ID
        } else {
            let id = self.next_id;
            self.next_id = self.next_id.wrapping_add(STREAM_ID_STEP);
            id
        };
        self.streams.insert(
            key.clone(),
            Stream {
                id,
                is_default,
                queue: VecDeque::new(),
                queued_bytes: 0,
                deficit: 0,
                in_rotation: false,
                last_used: tick,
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
fn classify(packet: &[u8]) -> FlowKey {
    match packet.first() {
        Some(b) if b >> 4 == 4 => classify_v4(packet).unwrap_or_default(),
        Some(b) if b >> 4 == 6 => classify_v6(packet).unwrap_or_default(),
        _ => FlowKey::default(),
    }
}

fn classify_v4(p: &[u8]) -> Option<FlowKey> {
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

    let l4 = &p[ihl..];
    match protocol {
        1 => {
            // ICMP: group by identifier so ping replies stay in one stream.
            if l4.len() >= 6 {
                key.marker = u16::from_be_bytes([l4[4], l4[5]]);
            }
        }
        6 | 17 if frag_offset == 0 && l4.len() >= 4 => {
            key.src_port = u16::from_be_bytes([l4[0], l4[1]]);
            key.dst_port = u16::from_be_bytes([l4[2], l4[3]]);
        }
        _ => {}
    }
    if key.src_port == 0 && key.dst_port == 0 && (frag_offset > 0 || more_fragments) {
        // Port-less (fragment) traffic: keep fragments of one datagram on
        // one stream via the identification field.
        key.marker = identification;
    }
    Some(key)
}

fn classify_v6(p: &[u8]) -> Option<FlowKey> {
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

    let l4 = &p[off.min(p.len())..];
    match next {
        58 => {
            if l4.len() >= 6 {
                key.marker = u16::from_be_bytes([l4[4], l4[5]]);
            }
        }
        6 | 17 if frag_offset == 0 && l4.len() >= 4 => {
            key.src_port = u16::from_be_bytes([l4[0], l4[1]]);
            key.dst_port = u16::from_be_bytes([l4[2], l4[3]]);
        }
        _ => {}
    }
    if frag_offset > 0 {
        key.marker = frag_id;
    }
    Some(key)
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
        for _ in 0..20 {
            assert_eq!(
                mux.submit(udp4(51820, 443, 1, 1400)),
                HydraSubmit::Queued
            );
        }
        assert_eq!(mux.submit(udp4(4444, 53, 2, 92)), HydraSubmit::Queued);

        // DRR quantum 4096: two 1400-byte packets from the bulk stream, then
        // the small stream's packet must come out third — not after all 20.
        assert_eq!(drain_tags(&mut mux, 4), vec![1, 1, 2, 1]);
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
        for _ in 0..10 {
            mux.submit(udp4(2000, 443, 10, 1500));
            mux.submit(udp4(3000, 443, 20, 1500));
        }
        let tags = drain_tags(&mut mux, 64);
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
}
