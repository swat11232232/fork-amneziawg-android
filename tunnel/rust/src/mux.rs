//! HTTP/3-inspired inner-flow multiplexer for TUN -> UDP egress inside the
//! AmneziaWG userspace engine.
//!
//! What is borrowed from HTTP/3 and its transport stack:
//! - Stream independence (RFC 9114 section 1/3): competing inner IP flows get
//!   their own bounded FIFO stream queues instead of sharing one FIFO queue in
//!   front of the UDP socket. A flow whose pending-data window is full only has
//!   its own excess packets refused; other flows keep flowing.
//! - Dedicated control stream (RFC 9114 section 2/6.2): handshake, cookie and
//!   keepalive traffic plus AmneziaWG pre-handshake I-packets/junk travel on a
//!   reserved unidirectional control stream (`CONTROL_STREAM_ID`), separate
//!   from data windows and priority bands. Control packets also bypass UDP
//!   pacing in the sender task. Pre-handshake datagrams and their initiation are
//!   pushed as one batch, preserving `awgtun`'s drain-before-init contract and
//!   keeping I-packets/junk/init together as a burst.
//! - Stream IDs (RFC 9000 section 2.1): local stream identifiers use the
//!   client-initiated bidirectional number space (`0, 4, 8, ...`), never reuse
//!   an identifier after its stream retires, and never collide with the
//!   control stream ID (`2`, a client-initiated unidirectional ID).
//! - Extensible priorities (RFC 9218): `Priority { urgency, incremental }` with
//!   RFC 9218 defaults (`u = 3`, `incremental = false`). Smaller `urgency` means
//!   higher precedence (`0..=7`). Incremental streams at the same urgency share
//!   bandwidth round-robin; non-incremental streams are walked in ascending
//!   stream-ID order on a rotating cursor so earlier stream IDs lead without
//!   starving later ones; the two groups also alternate visits. Across urgency
//!   bands, weighted deficit round-robin grants byte quanta proportional to
//!   `8 - urgency` (RFC 9218 section 10 and section 10.1's advice to avoid
//!   starvation and to give tunnels a bounded share of bandwidth). As RFC 9218
//!   section 5 notes, priorities are scheduling hints, never guarantees.
//! - Flow-control windows and stream limits (RFC 9000 sections 4 and 4.6):
//!   `stream_window_*` (per-stream `MAX_STREAM_DATA` local analog) and
//!   `connection_window_*` (connection `MAX_DATA` local analog) bound buffered
//!   bytes and packets; `max_streams` bounds concurrently open flow streams.
//!   Local adaptation: a stock AmneziaWG server does not send `MAX_STREAM_DATA`
//!   or `MAX_DATA` frames, so credit here is local pending-buffer capacity and
//!   is returned when the multiplexer hands a datagram to the sender. Control
//!   streams have their own budget and are not counted against data windows.
//! - Graceful drain (`GOAWAY` analog, RFC 9114 section 5.2): `begin_drain()`
//!   stops admitting brand-new flow streams while letting already-open streams
//!   drain and keeping the control stream open.
//!
//! Why IP flows are not HTTP request/response byte streams:
//! Inner IP packets (and especially TCP/UDP packets inside them) are datagrams
//! on the wire and already carry their own reliability semantics (MASQUE
//! RFC 9297 / RFC 9484 deliberately carries IP packets in unreliable HTTP
//! Datagrams rather than reliable streams, because putting IP datagrams into
//! reliable streams causes head-of-line blocking and double retransmission for
//! inner TCP). Accordingly this module does NOT add retransmission, stream
//! offsets, QPACK, QUIC varints or HTTP/3 frames to any packet. It only decides
//! WHEN already-encapsulated AmneziaWG UDP datagrams are handed to the UDP
//! socket. Wire bytes are unchanged and any standard AmneziaWG server works.
//!
//! Flow lifetime: IP flows have no end-to-end FIN delivered to this tunnel, so
//! flow streams are opened implicitly by traffic and retired when idle (with a
//! shorter timeout after seeing an inner TCP FIN/RST hint on TUN). A flow key
//! seen again after retirement opens a fresh stream with a fresh `StreamId`.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::ops::Bound;
use std::time::{Duration, Instant};

pub(crate) type StreamId = u64;

/// First client-initiated unidirectional stream ID in QUIC numbering
/// (`0x02` direction bit set, initiator bit `0x00` = client). In HTTP/3 the
/// client's first unidirectional stream is the control stream.
pub(crate) const CONTROL_STREAM_ID: StreamId = 2;

/// RFC 9000 stream IDs are 62-bit integers and client-initiated bidirectional
/// stream IDs are multiples of four (`0x00` low bits).
const CLIENT_BIDI_STEP: u64 = 4;
const STREAM_ID_LIMIT_EXCLUSIVE: u64 = 1u64 << 62;
const URGENCY_LEVELS: usize = 8;
const MAX_URGENCY: u8 = 7;

/// Per-turn byte budget base. Weight of urgency `u` is `8 - u`, so band 0 gets
/// 8 units per turn, default urgency 3 gets 5 units, and urgency 7 gets 1 unit.
const QUANTUM_UNIT_BYTES: u64 = 2_048;

/// QUIC/HTTP priority signal shape from RFC 9218.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Priority {
    /// 0 (highest) through 7 (lowest / background). Default is 3.
    pub(crate) urgency: u8,
    /// `true` shares bandwidth round-robin with other incremental streams of
    /// the same urgency; `false` prefers ascending stream-ID order.
    pub(crate) incremental: bool,
}

impl Priority {
    /// RFC 9218 section 4 default: `u = 3`, `i = false`.
    pub(crate) const DEFAULT: Self = Self {
        urgency: 3,
        incremental: false,
    };

    fn level(self) -> usize {
        self.urgency.min(MAX_URGENCY) as usize
    }
}

impl Default for Priority {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Canonical bidirectional inner 5-tuple. Both directions of one conversation
/// map to the same key because the smaller `(ip, port)` endpoint sorts first.
/// On TUN egress only packets leaving the device are queued, and each stream
/// queue preserves their exact arrival order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct FlowKey {
    protocol: u8,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    src_port: u16,
    dst_port: u16,
}

/// Local flow classification of a plaintext IP packet read from TUN.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FlowPacketInfo {
    pub(crate) key: FlowKey,
    /// Inner TCP FIN or RST flag observed (shortens idle retirement only; does
    /// not block subsequent packets such as late ACKs).
    pub(crate) closing: bool,
}

/// Flow stream namespace. `Inner` uses an exact inner 5-tuple; `Drain` is a
/// per-peer stream for non-control datagrams that `awgtun` buffered internally
/// before a session existed and later encrypts during its queue drain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum FlowId {
    Inner(FlowKey),
    Drain,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct FlowSpec {
    pub(crate) peer_index: usize,
    pub(crate) flow: FlowId,
    pub(crate) priority: Priority,
}

impl FlowSpec {
    pub(crate) fn inner(peer_index: usize, key: FlowKey) -> Self {
        Self {
            peer_index,
            flow: FlowId::Inner(key),
            priority: flow_priority(&key),
        }
    }

    pub(crate) fn fallback(peer_index: usize, priority: Priority) -> Self {
        Self {
            peer_index,
            flow: FlowId::Drain,
            priority,
        }
    }
}

/// Local priority heuristic for inner flows. Outer packets stay standard
/// AmneziaWG transport datagrams; only their local scheduling order changes.
pub(crate) fn flow_priority(key: &FlowKey) -> Priority {
    const TCP: u8 = 6;
    const UDP: u8 = 17;
    const ICMP: u8 = 1;
    const ICMPV6: u8 = 58;

    let is_dns_port = |port: u16| port == 53 || port == 853;
    match key.protocol {
        UDP => {
            if is_dns_port(key.src_port) || is_dns_port(key.dst_port) {
                Priority {
                    urgency: 1,
                    incremental: false,
                }
            } else {
                // IP-over-UDP flows are datagram aggregates, so UDP flows share
                // bandwidth incrementally at their urgency level.
                Priority {
                    urgency: 3,
                    incremental: true,
                }
            }
        }
        TCP => {
            if is_dns_port(key.src_port) || is_dns_port(key.dst_port) {
                Priority {
                    urgency: 1,
                    incremental: false,
                }
            } else {
                Priority::DEFAULT
            }
        }
        ICMP | ICMPV6 => Priority {
            urgency: 2,
            incremental: false,
        },
        _ => Priority::DEFAULT,
    }
}

/// Parses an inner IPv4 or IPv6 packet without panicking on truncated, oddly
/// fragmented, or extension-header-carrying input. Returns `None` only when a
/// minimal IPv4/IPv6 base header is not present.
pub(crate) fn inspect_ip_packet(packet: &[u8]) -> Option<FlowPacketInfo> {
    if packet.is_empty() {
        return None;
    }
    match packet[0] >> 4 {
        4 => inspect_ipv4(packet),
        6 => inspect_ipv6(packet),
        _ => None,
    }
}

fn transport_ports_and_flags(
    packet: &[u8],
    offset: usize,
    protocol: u8,
    ports_allowed: bool,
) -> (u16, u16, bool) {
    if !ports_allowed || offset.checked_add(4).is_none_or(|end| end > packet.len()) {
        return (0, 0, false);
    }

    match protocol {
        6 | 17 | 132 => {
            let src_port = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
            let dst_port = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
            // TCP flags live at byte 13 of the TCP header; FIN = 0x01, RST = 0x04.
            let closing = protocol == 6
                && offset
                    .checked_add(14)
                    .is_some_and(|end| end <= packet.len())
                && packet[offset + 13] & 0x05 != 0;
            (src_port, dst_port, closing)
        }
        1 => {
            // ICMP echo request (8) / reply (0): identifier is at bytes 4..6 so
            // concurrent pings to one destination remain distinct flows.
            if packet[offset] == 8 || packet[offset] == 0 {
                if let Some(end) = offset.checked_add(6) {
                    if end <= packet.len() {
                        let id = u16::from_be_bytes([packet[offset + 4], packet[offset + 5]]);
                        return (id, id, false);
                    }
                }
            }
            (0, 0, false)
        }
        58 => {
            // ICMPv6 echo request (128) / echo reply (129).
            if packet[offset] == 128 || packet[offset] == 129 {
                if let Some(end) = offset.checked_add(6) {
                    if end <= packet.len() {
                        let id = u16::from_be_bytes([packet[offset + 4], packet[offset + 5]]);
                        return (id, id, false);
                    }
                }
            }
            (0, 0, false)
        }
        _ => (0, 0, false),
    }
}

fn make_flow_info(
    protocol: u8,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    src_port: u16,
    dst_port: u16,
    closing: bool,
) -> FlowPacketInfo {
    let ((src_ip, src_port), (dst_ip, dst_port)) = if (src_ip, src_port) <= (dst_ip, dst_port) {
        ((src_ip, src_port), (dst_ip, dst_port))
    } else {
        ((dst_ip, dst_port), (src_ip, src_port))
    };
    FlowPacketInfo {
        key: FlowKey {
            protocol,
            src_ip,
            dst_ip,
            src_port,
            dst_port,
        },
        closing,
    }
}

fn inspect_ipv4(packet: &[u8]) -> Option<FlowPacketInfo> {
    if packet.len() < 20 {
        return None;
    }
    let ihl = usize::from(packet[0] & 0x0f) * 4;
    if ihl < 20 || ihl > packet.len() {
        return None;
    }
    let protocol = packet[9];
    let src_ip = IpAddr::V4(Ipv4Addr::new(
        packet[12], packet[13], packet[14], packet[15],
    ));
    let dst_ip = IpAddr::V4(Ipv4Addr::new(
        packet[16], packet[17], packet[18], packet[19],
    ));

    // Flags/fragment offset field (0x3fff masks MF + offset, ignoring DF).
    // For fragmented packets ports may be absent on later fragments, so all
    // fragments share a port-zero key and stay in one FIFO stream.
    let frag = u16::from_be_bytes([packet[6], packet[7]]);
    let fragmented = frag & 0x3fff != 0;
    let (src_port, dst_port, closing) =
        transport_ports_and_flags(packet, ihl, protocol, !fragmented);
    Some(make_flow_info(
        protocol, src_ip, dst_ip, src_port, dst_port, closing,
    ))
}

fn is_ipv6_extension(nh: u8) -> bool {
    matches!(nh, 0 | 43 | 44 | 50 | 51 | 60 | 135)
}

fn inspect_ipv6(packet: &[u8]) -> Option<FlowPacketInfo> {
    if packet.len() < 40 {
        return None;
    }
    let mut src_octets = [0u8; 16];
    let mut dst_octets = [0u8; 16];
    src_octets.copy_from_slice(&packet[8..24]);
    dst_octets.copy_from_slice(&packet[24..40]);
    let src_ip = IpAddr::V6(Ipv6Addr::from(src_octets));
    let dst_ip = IpAddr::V6(Ipv6Addr::from(dst_octets));

    let mut next_header = packet[6];
    let mut offset = 40usize;
    // Bounded walk over standard extension headers; malformed or unknown
    // layouts fall back to protocol + IPs (ports 0) rather than guessing.
    for _ in 0..8 {
        if !is_ipv6_extension(next_header) {
            break;
        }
        if next_header == 50 {
            // ESP payload is encrypted: ports are not readable.
            return Some(make_flow_info(50, src_ip, dst_ip, 0, 0, false));
        }
        if next_header == 44 {
            if offset.checked_add(8).is_none_or(|end| end > packet.len()) {
                return Some(make_flow_info(next_header, src_ip, dst_ip, 0, 0, false));
            }
            let inner_next = packet[offset];
            let frag = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
            // Offset != 0 (`0xfff8`) or More-fragments (`0x0001`): group all
            // non-atomic fragments into one port-zero stream so they stay FIFO.
            if frag & 0xfff9 != 0 {
                return Some(make_flow_info(inner_next, src_ip, dst_ip, 0, 0, false));
            }
            next_header = inner_next;
            offset += 8;
            continue;
        }

        if offset.checked_add(2).is_none_or(|end| end > packet.len()) {
            return Some(make_flow_info(next_header, src_ip, dst_ip, 0, 0, false));
        }
        let hdr_len = if next_header == 51 {
            // Authentication Header length is in 32-bit words minus 2.
            (usize::from(packet[offset + 1]) + 2) * 4
        } else {
            // Hop-by-hop, routing, destination options, mobility: 8-octet units.
            (usize::from(packet[offset + 1]) + 1) * 8
        };
        let next_offset = offset.saturating_add(hdr_len);
        if hdr_len == 0 || next_offset > packet.len() {
            return Some(make_flow_info(next_header, src_ip, dst_ip, 0, 0, false));
        }
        next_header = packet[offset];
        offset = next_offset;
    }

    let (src_port, dst_port, closing) =
        transport_ports_and_flags(packet, offset, next_header, true);
    Some(make_flow_info(
        next_header,
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        closing,
    ))
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct MuxLimits {
    /// Per-stream pending byte budget (`MAX_STREAM_DATA` local analog).
    pub(crate) stream_window_bytes: usize,
    /// Per-stream pending packet budget.
    pub(crate) stream_window_packets: usize,
    /// Connection-wide pending data byte budget (`MAX_DATA` local analog).
    /// Control traffic does not draw from this budget.
    pub(crate) connection_window_bytes: usize,
    /// Connection-wide pending data packet budget.
    pub(crate) connection_window_packets: usize,
    /// Maximum concurrently open flow streams (`initial_max_streams` /
    /// `MAX_STREAMS` local analog).
    pub(crate) max_streams: usize,
    /// Reserved byte budget for the unidirectional control stream.
    pub(crate) control_window_bytes: usize,
    /// Reserved packet budget for the unidirectional control stream.
    pub(crate) control_window_packets: usize,
    /// Idle lifetime of an open flow stream without packets enqueued or dequeued.
    pub(crate) idle_timeout: Duration,
    /// Shorter idle lifetime once a flow saw a local TCP FIN or RST.
    pub(crate) closing_idle_timeout: Duration,
}

impl Default for MuxLimits {
    fn default() -> Self {
        Self {
            stream_window_bytes: 256 * 1024,
            stream_window_packets: 192,
            connection_window_bytes: 6 * 1024 * 1024,
            connection_window_packets: 8_192,
            max_streams: 512,
            control_window_bytes: 4 * 1024 * 1024,
            control_window_packets: 16_384,
            idle_timeout: Duration::from_secs(120),
            closing_idle_timeout: Duration::from_secs(30),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EnqueueResult {
    /// Accepted into the stream identified by the carried `StreamId`.
    Queued(StreamId),
    /// This inner flow's pending-data window is full; other flows are unaffected.
    StreamWindowFull,
    /// All data streams together filled the connection data window. Control
    /// stream still accepts packets via `push_control`.
    ConnectionWindowFull,
    /// `max_streams` concurrent flow streams are open (or IDs exhausted).
    /// Already-open streams continue to accept packets.
    StreamLimit,
    /// `begin_drain()` (`GOAWAY` analog) refused to open a brand-new flow stream.
    Draining,
}

pub(crate) struct MuxDatagram {
    stream_id: StreamId,
    pub(crate) endpoint: SocketAddr,
    pub(crate) bytes: Vec<u8>,
}

impl MuxDatagram {
    pub(crate) fn is_control(&self) -> bool {
        self.stream_id == CONTROL_STREAM_ID
    }
}

struct PendingDatagram {
    endpoint: SocketAddr,
    bytes: Vec<u8>,
}

struct DataStream {
    peer_index: usize,
    flow: FlowId,
    priority: Priority,
    window_bytes: usize,
    queue: VecDeque<PendingDatagram>,
    queued_bytes: usize,
    closing: bool,
    last_active: Instant,
}

#[derive(Clone, Copy)]
enum BandGroup {
    NonIncremental,
    Incremental,
}

struct BandPick {
    stream_id: StreamId,
    group: BandGroup,
}

pub(crate) struct FlowMultiplexer {
    limits: MuxLimits,
    next_stream_id: StreamId,
    streams: HashMap<StreamId, DataStream>,
    by_flow: HashMap<(usize, FlowId), StreamId>,
    non_incr_ready: [BTreeSet<StreamId>; URGENCY_LEVELS],
    incr_ready: [BTreeSet<StreamId>; URGENCY_LEVELS],
    non_incr_cursor: [StreamId; URGENCY_LEVELS],
    last_incr_served: [Option<StreamId>; URGENCY_LEVELS],
    prefer_incr_next: [bool; URGENCY_LEVELS],
    band_turn: Option<usize>,
    turn_remaining: u64,
    band_cursor: usize,
    control_queue: VecDeque<PendingDatagram>,
    control_bytes: usize,
    data_bytes: usize,
    data_packets: usize,
    draining: bool,
}

impl FlowMultiplexer {
    pub(crate) fn new(limits: MuxLimits) -> Self {
        Self {
            limits,
            next_stream_id: 0,
            streams: HashMap::new(),
            by_flow: HashMap::new(),
            non_incr_ready: std::array::from_fn(|_| BTreeSet::new()),
            incr_ready: std::array::from_fn(|_| BTreeSet::new()),
            non_incr_cursor: [0; URGENCY_LEVELS],
            last_incr_served: [None; URGENCY_LEVELS],
            prefer_incr_next: [false; URGENCY_LEVELS],
            band_turn: None,
            turn_remaining: 0,
            band_cursor: 0,
            control_queue: VecDeque::new(),
            control_bytes: 0,
            data_bytes: 0,
            data_packets: 0,
            draining: false,
        }
    }

    /// Enqueues a batch of control-stream datagrams in FIFO order. Producers
    /// push AmneziaWG pre-handshake I-packets and junk followed by the
    /// handshake initiation in ONE call so nothing interleaves between them.
    pub(crate) fn push_control(
        &mut self,
        endpoint: SocketAddr,
        datagrams: impl IntoIterator<Item = Vec<u8>>,
    ) {
        for bytes in datagrams {
            let len = bytes.len();
            if self.control_queue.len() >= self.limits.control_window_packets
                || self.control_bytes.saturating_add(len) > self.limits.control_window_bytes
            {
                // Reserved budget is intentionally generous; if pathological
                // handshake storms fill it, bound memory without blocking TUN.
                continue;
            }
            self.control_bytes += len;
            self.control_queue
                .push_back(PendingDatagram { endpoint, bytes });
        }
    }

    /// Non-blocking admission of one encapsulated TUN packet into its inner
    /// flow's stream. Never drops already-admitted packets to make room
    /// (except retiring/closing lifecycle events): when a window is full the
    /// excess packet of that flow is simply not queued.
    pub(crate) fn push_data(
        &mut self,
        spec: FlowSpec,
        endpoint: SocketAddr,
        bytes: Vec<u8>,
        closing: bool,
        now: Instant,
    ) -> EnqueueResult {
        let key = (spec.peer_index, spec.flow);
        if let Some(&id) = self.by_flow.get(&key) {
            if self.streams.contains_key(&id) {
                return self.admit_to_stream(id, endpoint, bytes, closing, now);
            }
        }

        // GOAWAY analog: existing streams continue; brand-new streams refused.
        if self.draining {
            return EnqueueResult::Draining;
        }
        if self.streams.len() >= self.limits.max_streams
            || self.next_stream_id >= STREAM_ID_LIMIT_EXCLUSIVE
        {
            return EnqueueResult::StreamLimit;
        }

        let id = self.next_stream_id;
        self.next_stream_id = self.next_stream_id.saturating_add(CLIENT_BIDI_STEP);
        let stream = DataStream {
            peer_index: spec.peer_index,
            flow: spec.flow,
            priority: spec.priority,
            window_bytes: self.limits.stream_window_bytes,
            queue: VecDeque::new(),
            queued_bytes: 0,
            closing: false,
            last_active: now,
        };
        self.streams.insert(id, stream);
        self.by_flow.insert(key, id);
        let outcome = self.admit_to_stream(id, endpoint, bytes, closing, now);
        // A brand-new stream has an empty queue, which always admits at least
        // one datagram unless the connection-wide data window is full. Do not
        // leave an empty stream shell behind when admission is refused.
        if !matches!(outcome, EnqueueResult::Queued(_)) {
            self.remove_stream(id);
        }
        outcome
    }

    fn admit_to_stream(
        &mut self,
        id: StreamId,
        endpoint: SocketAddr,
        bytes: Vec<u8>,
        closing: bool,
        now: Instant,
    ) -> EnqueueResult {
        let len = bytes.len();
        // Look up capacity without holding the stream borrow over self fields.
        let (stream_packets, stream_queued_bytes, window_bytes) = {
            let Some(stream) = self.streams.get_mut(&id) else {
                return EnqueueResult::StreamLimit;
            };
            // Flow is actively producing, so its idle clock resets even when
            // its own excess packet is refused at admission.
            stream.last_active = now;
            if closing {
                stream.closing = true;
            }
            (
                stream.queue.len(),
                stream.queued_bytes,
                stream.window_bytes.max(len),
            )
        };

        // Per-stream window: an empty stream always accepts one datagram so a
        // packet larger than `window_bytes` can never permanently self-block.
        if stream_packets > 0
            && (stream_packets >= self.limits.stream_window_packets
                || stream_queued_bytes.saturating_add(len) > window_bytes)
        {
            return EnqueueResult::StreamWindowFull;
        }

        // Connection data window (never applied to the control stream).
        if self.data_packets > 0
            && (self.data_packets >= self.limits.connection_window_packets
                || self.data_bytes.saturating_add(len) > self.limits.connection_window_bytes)
        {
            return EnqueueResult::ConnectionWindowFull;
        }

        if let Some(stream) = self.streams.get_mut(&id) {
            stream.queued_bytes = stream.queued_bytes.saturating_add(len);
            stream.queue.push_back(PendingDatagram { endpoint, bytes });
        }
        self.data_bytes = self.data_bytes.saturating_add(len);
        self.data_packets = self.data_packets.saturating_add(1);
        self.insert_ready(id);
        EnqueueResult::Queued(id)
    }

    fn insert_ready(&mut self, id: StreamId) {
        let Some(stream) = self.streams.get(&id) else {
            return;
        };
        if stream.queue.is_empty() {
            return;
        }
        let level = stream.priority.level();
        if stream.priority.incremental {
            self.incr_ready[level].insert(id);
        } else {
            self.non_incr_ready[level].insert(id);
        }
    }

    fn remove_ready(&mut self, id: StreamId, level: usize) {
        self.non_incr_ready[level].remove(&id);
        self.incr_ready[level].remove(&id);
    }

    fn remove_stream(&mut self, id: StreamId) {
        let Some(stream) = self.streams.remove(&id) else {
            return;
        };
        self.by_flow.remove(&(stream.peer_index, stream.flow));
        self.data_bytes = self.data_bytes.saturating_sub(stream.queued_bytes);
        self.data_packets = self.data_packets.saturating_sub(stream.queue.len());
        let level = stream.priority.level();
        self.remove_ready(id, level);
    }

    fn band_ready(&self, level: usize) -> bool {
        !self.non_incr_ready[level].is_empty() || !self.incr_ready[level].is_empty()
    }

    /// Picks the next stream inside one urgency band without mutating state.
    fn select_in_band(&self, level: usize) -> Option<BandPick> {
        let non_incr = self.non_incr_ready[level]
            .range(self.non_incr_cursor[level]..)
            .next()
            .copied()
            .or_else(|| self.non_incr_ready[level].first().copied());

        let incr = match self.last_incr_served[level] {
            Some(last) => self.incr_ready[level]
                .range((Bound::Excluded(last), Bound::Unbounded))
                .next()
                .copied()
                .or_else(|| self.incr_ready[level].first().copied()),
            None => self.incr_ready[level].first().copied(),
        };

        match (non_incr, incr) {
            (Some(ni), Some(inc)) => {
                let (id, group) = if self.prefer_incr_next[level] {
                    (inc, BandGroup::Incremental)
                } else {
                    (ni, BandGroup::NonIncremental)
                };
                Some(BandPick {
                    stream_id: id,
                    group,
                })
            }
            (Some(ni), None) => Some(BandPick {
                stream_id: ni,
                group: BandGroup::NonIncremental,
            }),
            (None, Some(inc)) => Some(BandPick {
                stream_id: inc,
                group: BandGroup::Incremental,
            }),
            (None, None) => None,
        }
    }

    fn pop_from_pick(&mut self, level: usize, pick: BandPick, now: Instant) -> Option<MuxDatagram> {
        match pick.group {
            BandGroup::NonIncremental => {
                self.non_incr_cursor[level] = pick.stream_id.saturating_add(1);
                self.prefer_incr_next[level] = true;
            }
            BandGroup::Incremental => {
                self.last_incr_served[level] = Some(pick.stream_id);
                self.prefer_incr_next[level] = false;
            }
        }

        let (pkt, still_nonempty, stream_level) = {
            let stream = self.streams.get_mut(&pick.stream_id)?;
            let pkt = stream.queue.pop_front()?;
            stream.last_active = now;
            stream.queued_bytes = stream.queued_bytes.saturating_sub(pkt.bytes.len());
            (pkt, !stream.queue.is_empty(), stream.priority.level())
        };

        let len = pkt.bytes.len();
        self.data_bytes = self.data_bytes.saturating_sub(len);
        self.data_packets = self.data_packets.saturating_sub(1);

        self.remove_ready(pick.stream_id, stream_level);
        if stream_level != level {
            self.remove_ready(pick.stream_id, level);
        }
        if still_nonempty {
            self.insert_ready(pick.stream_id);
        }

        Some(MuxDatagram {
            stream_id: pick.stream_id,
            endpoint: pkt.endpoint,
            bytes: pkt.bytes,
        })
    }

    /// Returns the next datagram to hand to the UDP socket: control stream
    /// first, then data streams scheduled by RFC 9218-style urgency,
    /// incremental sharing and stream-ID order. Lock-free and O(1)/O(log S).
    pub(crate) fn pop_next(&mut self, now: Instant) -> Option<MuxDatagram> {
        if let Some(pkt) = self.control_queue.pop_front() {
            self.control_bytes = self.control_bytes.saturating_sub(pkt.bytes.len());
            return Some(MuxDatagram {
                stream_id: CONTROL_STREAM_ID,
                endpoint: pkt.endpoint,
                bytes: pkt.bytes,
            });
        }

        // Continue an unfinished band's byte turn while its next packet fits.
        if let Some(level) = self.band_turn {
            if self.band_ready(level) {
                if let Some(pick) = self.select_in_band(level) {
                    let size =
                        self.streams
                            .get(&pick.stream_id)
                            .and_then(|s| s.queue.front())
                            .map_or(usize::MAX, |p| p.bytes.len()) as u64;
                    if size <= self.turn_remaining {
                        self.turn_remaining -= size;
                        return self.pop_from_pick(level, pick, now);
                    }
                }
            }
            self.band_turn = None;
        }

        // Rotate to the next non-empty urgency band and start a fresh quantum.
        for _ in 0..URGENCY_LEVELS {
            let level = self.band_cursor;
            self.band_cursor = (level + 1) % URGENCY_LEVELS;
            if !self.band_ready(level) {
                continue;
            }
            self.band_turn = Some(level);
            self.turn_remaining = quantum_for_level(level);
            // First packet of a turn always fits (allows one oversized packet
            // per turn instead of letting a jumbo datagram stall its band).
            if let Some(pick) = self.select_in_band(level) {
                let size = self
                    .streams
                    .get(&pick.stream_id)
                    .and_then(|s| s.queue.front())
                    .map_or(0, |p| p.bytes.len()) as u64;
                self.turn_remaining = self.turn_remaining.saturating_sub(size);
                return self.pop_from_pick(level, pick, now);
            }
            self.band_turn = None;
        }

        None
    }

    /// Maintenance tick: retires idle flow streams (and previously closed
    /// flows whose closing-grace period elapsed). Active streams that have
    /// packets enqueued or dequeued keep refreshing `last_active`.
    pub(crate) fn tick(&mut self, now: Instant) {
        let mut expired = Vec::new();
        for (&id, stream) in &self.streams {
            let timeout = if stream.closing {
                self.limits.closing_idle_timeout
            } else {
                self.limits.idle_timeout
            };
            if now.saturating_duration_since(stream.last_active) >= timeout {
                expired.push(id);
            }
        }
        for id in expired {
            self.remove_stream(id);
        }
    }

    /// Local `GOAWAY` analog: refuse to open brand-new flow streams, while
    /// already-open flow streams and the control stream keep flowing.
    pub(crate) fn begin_drain(&mut self) {
        self.draining = true;
    }
}

fn quantum_for_level(level: usize) -> u64 {
    QUANTUM_UNIT_BYTES * (URGENCY_LEVELS as u64 - level as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ep(port: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], port))
    }

    fn tcp_ipv4(src: [u8; 4], sport: u16, dst: [u8; 4], dport: u16, flags: u8) -> Vec<u8> {
        let mut p = vec![0u8; 40];
        p[0] = 0x45; // IPv4, IHL = 20
        p[2..4].copy_from_slice(&(40u16).to_be_bytes());
        p[8] = 64;
        p[9] = 6;
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        p[20..22].copy_from_slice(&sport.to_be_bytes());
        p[22..24].copy_from_slice(&dport.to_be_bytes());
        p[32] = 5 << 4; // TCP data offset = 20 bytes
        p[33] = flags;
        p
    }

    fn udp_ipv4(src: [u8; 4], sport: u16, dst: [u8; 4], dport: u16) -> Vec<u8> {
        let mut p = vec![0u8; 28];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(28u16).to_be_bytes());
        p[8] = 64;
        p[9] = 17;
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        p[20..22].copy_from_slice(&sport.to_be_bytes());
        p[22..24].copy_from_slice(&dport.to_be_bytes());
        p
    }

    fn tcp_ipv6(src: [u8; 16], sport: u16, dst: [u8; 16], dport: u16) -> Vec<u8> {
        let mut p = vec![0u8; 60];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&(20u16).to_be_bytes());
        p[6] = 6; // TCP directly
        p[7] = 64;
        p[8..24].copy_from_slice(&src);
        p[24..40].copy_from_slice(&dst);
        p[40..42].copy_from_slice(&sport.to_be_bytes());
        p[42..44].copy_from_slice(&dport.to_be_bytes());
        p[52] = 5 << 4;
        p
    }

    fn numbered_packet(seq: u32, total_len: usize) -> Vec<u8> {
        let mut v = vec![0u8; total_len.max(4)];
        v[..4].copy_from_slice(&seq.to_le_bytes());
        v
    }

    fn read_seq(bytes: &[u8]) -> u32 {
        u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
    }

    fn key_for_udp(sport: u16, dport: u16) -> FlowKey {
        let info = inspect_ip_packet(&udp_ipv4([10, 0, 0, 2], sport, [198, 51, 100, 9], dport))
            .expect("valid IPv4 UDP packet");
        info.key
    }

    fn generous_limits() -> MuxLimits {
        MuxLimits {
            stream_window_bytes: 4 * 1024 * 1024,
            stream_window_packets: 20_000,
            connection_window_bytes: 64 * 1024 * 1024,
            connection_window_packets: 500_000,
            max_streams: 1024,
            ..MuxLimits::default()
        }
    }

    fn assert_consistent(mux: &FlowMultiplexer) {
        assert_eq!(
            mux.by_flow.len(),
            mux.streams.len(),
            "by_flow/stream count drift"
        );
        let mut sum_bytes = 0usize;
        let mut sum_packets = 0usize;
        for (&id, s) in &mux.streams {
            assert_eq!(mux.by_flow.get(&(s.peer_index, s.flow)), Some(&id));
            let real_bytes: usize = s.queue.iter().map(|p| p.bytes.len()).sum();
            assert_eq!(real_bytes, s.queued_bytes, "stream queued_bytes drift");
            sum_bytes += real_bytes;
            sum_packets += s.queue.len();

            let level = s.priority.level();
            let in_non_incr = mux.non_incr_ready[level].contains(&id);
            let in_incr = mux.incr_ready[level].contains(&id);
            assert!(!(in_non_incr && in_incr), "stream in both sets at once");
            if s.queue.is_empty() {
                assert!(!in_non_incr && !in_incr, "empty stream still in ready set");
            } else if s.priority.incremental {
                assert!(in_incr && !in_non_incr, "incr stream mis-indexed");
            } else {
                assert!(in_non_incr && !in_incr, "non-incr stream mis-indexed");
            }
        }
        for u in 0..URGENCY_LEVELS {
            for id in &mux.non_incr_ready[u] {
                let s = &mux.streams[id];
                assert!(!s.queue.is_empty());
                assert_eq!(s.priority.level(), u);
                assert!(!s.priority.incremental);
            }
            for id in &mux.incr_ready[u] {
                let s = &mux.streams[id];
                assert!(!s.queue.is_empty());
                assert_eq!(s.priority.level(), u);
                assert!(s.priority.incremental);
            }
        }
        assert_eq!(sum_bytes, mux.data_bytes, "connection data_bytes drift");
        assert_eq!(
            sum_packets, mux.data_packets,
            "connection data_packets drift"
        );
        let real_ctrl_bytes: usize = mux.control_queue.iter().map(|p| p.bytes.len()).sum();
        assert_eq!(real_ctrl_bytes, mux.control_bytes, "control_bytes drift");
        assert!(mux.data_bytes <= mux.limits.connection_window_bytes);
        assert!(mux.control_bytes <= mux.limits.control_window_bytes);
    }

    // --- Flow key and priority classification ---

    #[test]
    fn ipv4_flow_key_is_canonical_and_respects_ihl() {
        let a = inspect_ip_packet(&tcp_ipv4([10, 0, 0, 2], 40000, [203, 0, 113, 5], 443, 0x02))
            .unwrap();
        assert_eq!(a.key.protocol, 6);
        assert_eq!(a.key.src_port, 40000);
        assert_eq!(a.key.dst_port, 443);
        assert!(!a.closing, "SYN must not be treated as closing");

        // Reversed src/dst addresses and ports map to the exact same FlowKey.
        let reversed =
            inspect_ip_packet(&tcp_ipv4([203, 0, 113, 5], 443, [10, 0, 0, 2], 40000, 0x10))
                .unwrap();
        assert_eq!(a.key, reversed.key);

        // Different destination port is a different inner flow.
        let other_port = inspect_ip_packet(&tcp_ipv4(
            [10, 0, 0, 2],
            40000,
            [203, 0, 113, 5],
            8443,
            0x02,
        ))
        .unwrap();
        assert_ne!(a.key, other_port.key);

        // IPv4 options increase IHL from 20 to 28; ports must come after options.
        let mut with_options = vec![0u8; 48];
        with_options[0] = 0x47; // IHL = 7 -> 28 bytes
        with_options[8] = 64;
        with_options[9] = 6;
        with_options[12..16].copy_from_slice(&[10, 0, 0, 2]);
        with_options[16..20].copy_from_slice(&[203, 0, 113, 5]);
        with_options[28..30].copy_from_slice(&12345u16.to_be_bytes());
        with_options[30..32].copy_from_slice(&443u16.to_be_bytes());
        with_options[40] = 5 << 4;
        with_options[41] = 0x04; // RST
        let parsed = inspect_ip_packet(&with_options).unwrap();
        assert_eq!(parsed.key.src_port, 12345);
        assert_eq!(parsed.key.dst_port, 443);
        assert!(parsed.closing, "TCP RST flag is a closing hint");

        let fin = inspect_ip_packet(&tcp_ipv4([10, 0, 0, 2], 1, [10, 0, 0, 3], 2, 0x11)).unwrap();
        assert!(fin.closing, "TCP FIN flag is a closing hint");
    }

    #[test]
    fn fragmented_ipv4_packets_share_port_zero_flow_fifo() {
        let mut f1 = udp_ipv4([10, 0, 0, 2], 1111, [198, 51, 100, 7], 9999);
        f1[6..8].copy_from_slice(&0x2000u16.to_be_bytes()); // More fragments
        let mut f2 = udp_ipv4([10, 0, 0, 2], 0xdead, [198, 51, 100, 7], 0xbeef);
        f2[6..8].copy_from_slice(&0x0045u16.to_be_bytes()); // Offset = 69 * 8, no MF

        let k1 = inspect_ip_packet(&f1).unwrap().key;
        let k2 = inspect_ip_packet(&f2).unwrap().key;
        assert_eq!(k1, k2, "fragments of one IP datagram must share a queue");
        assert_eq!(k1.src_port, 0);
        assert_eq!(k1.dst_port, 0);

        // DF bit alone (0x4000) is not fragmentation.
        let mut df_only = udp_ipv4([10, 0, 0, 2], 1111, [198, 51, 100, 7], 9999);
        df_only[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
        let kdf = inspect_ip_packet(&df_only).unwrap().key;
        assert_eq!(kdf.src_port, 1111);
        assert_eq!(kdf.dst_port, 9999);
        assert_ne!(k1, kdf);
    }

    #[test]
    fn flow_priorities_distinguish_dns_icmp_udp_and_tcp() {
        let dns_udp = inspect_ip_packet(&udp_ipv4([10, 0, 0, 2], 53000, [8, 8, 8, 8], 53))
            .unwrap()
            .key;
        assert_eq!(
            flow_priority(&dns_udp),
            Priority {
                urgency: 1,
                incremental: false
            }
        );

        let dns_tcp = inspect_ip_packet(&tcp_ipv4([10, 0, 0, 2], 53000, [8, 8, 8, 8], 853, 0x02))
            .unwrap()
            .key;
        assert_eq!(flow_priority(&dns_tcp).urgency, 1);

        let bulk_udp = key_for_udp(40000, 443);
        let p_udp = flow_priority(&bulk_udp);
        assert_eq!(p_udp.urgency, 3);
        assert!(p_udp.incremental, "UDP flows share bandwidth incrementally");

        let tcp = inspect_ip_packet(&tcp_ipv4([10, 0, 0, 2], 40000, [8, 8, 8, 8], 443, 0x02))
            .unwrap()
            .key;
        assert_eq!(flow_priority(&tcp), Priority::DEFAULT);

        let mut ping = vec![0u8; 28];
        ping[0] = 0x45;
        ping[9] = 1;
        ping[12..16].copy_from_slice(&[10, 0, 0, 2]);
        ping[16..20].copy_from_slice(&[1, 1, 1, 1]);
        ping[20] = 8; // echo request
        ping[24..26].copy_from_slice(&0x4321u16.to_be_bytes());
        let pi = inspect_ip_packet(&ping).unwrap();
        assert_eq!(pi.key.src_port, 0x4321);
        assert_eq!(pi.key.dst_port, 0x4321);
        assert_eq!(flow_priority(&pi.key).urgency, 2);
    }

    #[test]
    fn ipv6_parses_extension_headers_fragments_and_truncation_safely() {
        let s6 = [0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        let d6 = [0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3];

        let plain = inspect_ip_packet(&tcp_ipv6(s6, 5000, d6, 443)).unwrap();
        assert_eq!(plain.key.protocol, 6);
        assert_eq!(plain.key.src_port, 5000);
        assert_eq!(plain.key.dst_port, 443);

        // Hop-by-Hop (nh=0, 8 bytes total -> hdr_ext_len=0) then TCP.
        let mut clean = vec![0u8; 68];
        clean[0] = 0x60;
        clean[6] = 0; // Hop-by-hop options
        clean[7] = 64;
        clean[8..24].copy_from_slice(&s6);
        clean[24..40].copy_from_slice(&d6);
        clean[40] = 6; // TCP next
        clean[41] = 0; // 8 bytes extension
        clean[48..50].copy_from_slice(&5000u16.to_be_bytes());
        clean[50..52].copy_from_slice(&443u16.to_be_bytes());
        clean[60] = 5 << 4;
        let parsed = inspect_ip_packet(&clean).unwrap();
        assert_eq!(parsed.key.protocol, 6);
        assert_eq!(parsed.key.src_port, 5000);
        assert_eq!(parsed.key.dst_port, 443);
        assert_ne!(plain.key.src_ip, plain.key.dst_ip);

        // Non-atomic IPv6 fragments (M flag set vs offset > 0) share port-zero key.
        let mut fa = vec![0u8; 72];
        fa[0] = 0x60;
        fa[6] = 44;
        fa[8..24].copy_from_slice(&s6);
        fa[24..40].copy_from_slice(&d6);
        fa[40] = 17; // UDP after fragment header
        fa[42..44].copy_from_slice(&1u16.to_be_bytes()); // M flag = 1
        fa[48..52].copy_from_slice(&[0x11, 0x22, 0x33, 0x44]);

        let mut fb = vec![0u8; 72];
        fb[0] = 0x60;
        fb[6] = 44;
        fb[8..24].copy_from_slice(&s6);
        fb[24..40].copy_from_slice(&d6);
        fb[40] = 17;
        fb[42..44].copy_from_slice(&8u16.to_be_bytes()); // fragment offset = 1 * 8
        fb[48..50].copy_from_slice(&7777u16.to_be_bytes()); // bogus payload bytes, not ports

        let ka = inspect_ip_packet(&fa).unwrap().key;
        let kb = inspect_ip_packet(&fb).unwrap().key;
        assert_eq!(ka, kb);
        assert_eq!(ka.protocol, 17);
        assert_eq!(ka.src_port, 0);

        // ESP (50) is opaque ciphertext: ports unknown, protocol 50.
        let mut esp = vec![0u8; 80];
        esp[0] = 0x60;
        esp[6] = 50;
        esp[8..24].copy_from_slice(&s6);
        esp[24..40].copy_from_slice(&d6);
        let esp_info = inspect_ip_packet(&esp).unwrap();
        assert_eq!(esp_info.key.protocol, 50);
        assert_eq!(esp_info.key.src_port, 0);
    }

    #[test]
    fn malformed_and_truncated_inputs_never_panic() {
        let base_v4 = tcp_ipv4([192, 168, 1, 5], 1234, [203, 0, 113, 9], 443, 0x18);
        for len in 0..=base_v4.len() {
            let _ = inspect_ip_packet(&base_v4[..len]);
        }
        // Absurd IHL values (0, 1, 15) with varying buffer lengths.
        for ihl in [0u8, 1, 4, 5, 15, 255] {
            for len in 0..80usize {
                let mut p = vec![0u8; len];
                if len > 0 {
                    p[0] = (ihl << 4) | 4;
                }
                let _ = inspect_ip_packet(&p);
            }
        }

        // Deterministic pseudo-random byte soup of mixed versions and sizes.
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = || {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            state
        };
        for _ in 0..30_000 {
            let len = (next() % 260) as usize;
            let mut buf = vec![0u8; len];
            for b in &mut buf {
                *b = (next() & 0xff) as u8;
            }
            if len > 0 && next() % 2 == 0 {
                buf[0] = if next() % 2 == 0 { 0x45 } else { 0x60 };
            }
            if let Some(info) = inspect_ip_packet(&buf) {
                assert!(flow_priority(&info.key).urgency <= MAX_URGENCY);
            }
        }
    }

    // --- Multiplexing, FIFO, priorities, flow-control windows ---

    #[test]
    fn stream_ids_are_client_bidi_and_never_reused() {
        let mut mux = FlowMultiplexer::new(generous_limits());
        let t0 = Instant::now();
        let mut ids = Vec::new();
        for i in 0..6u16 {
            let key = key_for_udp(1000 + i, 443);
            match mux.push_data(FlowSpec::inner(0, key), ep(51820), vec![1], false, t0) {
                EnqueueResult::Queued(id) => ids.push(id),
                other => panic!("expected Queued, got {other:?}"),
            }
        }
        assert_eq!(ids, vec![0, 4, 8, 12, 16, 20]);
        assert!(ids.iter().all(|id| id % 4 == 0 && *id != CONTROL_STREAM_ID));

        mux.tick(t0 + mux.limits.idle_timeout);
        assert_eq!(mux.streams.len(), 0);
        assert!(mux.pop_next(t0 + mux.limits.idle_timeout).is_none());

        for i in 0..6u16 {
            let key = key_for_udp(1000 + i, 443);
            if let EnqueueResult::Queued(id) =
                mux.push_data(FlowSpec::inner(0, key), ep(51820), vec![2], false, t0)
            {
                assert!(id >= 24, "stream IDs must not be reused: got {id}");
            } else {
                panic!("expected reopen to succeed");
            }
        }
    }

    #[test]
    fn fifo_per_flow_is_preserved_under_mixed_arrival() {
        let mut mux = FlowMultiplexer::new(generous_limits());
        let t0 = Instant::now();
        let key_a = key_for_udp(10001, 443);
        let key_b = key_for_udp(10002, 443);
        let spec_a = FlowSpec::inner(0, key_a);
        let spec_b = FlowSpec::inner(0, key_b);

        for seq in 0..1000u32 {
            let len = 50 + ((seq as usize * 37) % 1800);
            assert!(matches!(
                mux.push_data(spec_a, ep(51820), numbered_packet(seq, len), false, t0),
                EnqueueResult::Queued(_)
            ));
            // Sprinkle flow B in between so streams contend.
            for b_seq in 0..3u32 {
                let tag = seq * 10 + b_seq + 100_000;
                let _ = mux.push_data(spec_b, ep(51820), numbered_packet(tag, 1200), false, t0);
            }
        }
        assert_consistent(&mux);

        let mut got_a = Vec::new();
        let mut got_b = Vec::new();
        while let Some(pkt) = mux.pop_next(t0) {
            assert!(!pkt.is_control());
            assert_eq!(pkt.endpoint, ep(51820));
            let seq = read_seq(&pkt.bytes);
            if pkt.stream_id == 0 {
                got_a.push(seq);
            } else {
                got_b.push(seq);
            }
        }
        assert_eq!(got_a, (0..1000u32).collect::<Vec<_>>());
        assert_eq!(got_b.len(), 3000);
        for pair in got_b.windows(2) {
            assert!(pair[0] < pair[1], "flow B order must also be FIFO");
        }
        assert_consistent(&mux);
    }

    #[test]
    fn full_flow_window_blocks_only_that_flow_and_never_control() {
        let limits = MuxLimits {
            stream_window_bytes: 64 * 1024,
            stream_window_packets: 8,
            connection_window_bytes: 1024 * 1024,
            connection_window_packets: 10_000,
            ..generous_limits()
        };
        let mut mux = FlowMultiplexer::new(limits);
        let t0 = Instant::now();
        let flow_a = FlowSpec {
            peer_index: 0,
            flow: FlowId::Inner(key_for_udp(20001, 443)),
            priority: Priority {
                urgency: 0,
                incremental: false,
            },
        };
        let flow_b = FlowSpec::inner(0, key_for_udp(20002, 443));

        for i in 0..8u32 {
            assert_eq!(
                mux.push_data(flow_a, ep(51820), numbered_packet(i, 1200), false, t0),
                EnqueueResult::Queued(0)
            );
        }
        for i in 8..30u32 {
            assert_eq!(
                mux.push_data(flow_a, ep(51820), numbered_packet(i, 1200), false, t0),
                EnqueueResult::StreamWindowFull,
                "excess packets of flow A must be refused"
            );
        }

        // Flow B still enqueues freely even though it arrived later than A's backlog.
        for i in 0..5u32 {
            assert!(matches!(
                mux.push_data(flow_b, ep(51820), numbered_packet(500 + i, 1200), false, t0),
                EnqueueResult::Queued(_)
            ));
        }

        // Control stream is unaffected by data congestion and leads on output.
        let ctrl_payloads = vec![
            b"pre-handshake-junk-1".to_vec(),
            b"pre-handshake-junk-2".to_vec(),
            b"handshake-init-marker".to_vec(),
        ];
        mux.push_control(ep(51820), ctrl_payloads.clone());
        assert_consistent(&mux);

        for expected in &ctrl_payloads {
            let pkt = mux.pop_next(t0).expect("control packet queued");
            assert!(pkt.is_control());
            assert_eq!(&pkt.bytes, expected);
        }

        // Drain flow A's 8 accepted packets in FIFO order.
        for i in 0..8u32 {
            let pkt = mux.pop_next(t0).unwrap();
            assert_eq!(read_seq(&pkt.bytes), i);
        }
        // Window space was reclaimed by popping, so A can enqueue again.
        assert!(matches!(
            mux.push_data(flow_a, ep(51820), numbered_packet(999, 1200), false, t0),
            EnqueueResult::Queued(_)
        ));
    }

    #[test]
    fn connection_data_window_bounds_all_data_but_not_control() {
        let limits = MuxLimits {
            stream_window_bytes: 64 * 1024,
            stream_window_packets: 100,
            connection_window_bytes: 500,
            connection_window_packets: 100,
            ..MuxLimits::default()
        };
        let mut mux = FlowMultiplexer::new(limits);
        let t0 = Instant::now();
        let fa = FlowSpec::inner(0, key_for_udp(31001, 443));
        let fb = FlowSpec::inner(0, key_for_udp(31002, 443));

        assert!(matches!(
            mux.push_data(fa, ep(51820), vec![1u8; 300], false, t0),
            EnqueueResult::Queued(_)
        ));
        assert_eq!(
            mux.push_data(fb, ep(51820), vec![2u8; 300], false, t0),
            EnqueueResult::ConnectionWindowFull,
            "connection MAX_DATA analog bounds all data flows together"
        );
        assert!(mux.data_bytes <= limits.connection_window_bytes);

        // Control stream ignores connection data budget completely.
        mux.push_control(ep(51820), vec![vec![0x42u8; 900], vec![0x43u8; 900]]);
        let c1 = mux.pop_next(t0).unwrap();
        let c2 = mux.pop_next(t0).unwrap();
        assert!(c1.is_control() && c2.is_control());
        assert_eq!(c1.bytes.len(), 900);

        // Data queues never exceeded budget; once drained, data flows again.
        while mux.pop_next(t0).is_some() {}
        assert!(matches!(
            mux.push_data(fb, ep(51820), vec![3u8; 400], false, t0),
            EnqueueResult::Queued(_)
        ));
    }

    #[test]
    fn packet_larger_than_stream_window_still_progresses_when_drained() {
        let limits = MuxLimits {
            stream_window_bytes: 128,
            stream_window_packets: 64,
            connection_window_bytes: 1024,
            connection_window_packets: 10,
            ..MuxLimits::default()
        };
        let mut mux = FlowMultiplexer::new(limits);
        let t0 = Instant::now();
        let spec = FlowSpec::inner(0, key_for_udp(41000, 443));

        assert!(matches!(
            mux.push_data(spec, ep(51820), vec![7u8; 1400], false, t0),
            EnqueueResult::Queued(_)
        ));
        assert_eq!(
            mux.push_data(spec, ep(51820), vec![8u8; 1400], false, t0),
            EnqueueResult::StreamWindowFull
        );
        let first = mux.pop_next(t0).unwrap();
        assert_eq!(first.bytes.len(), 1400);
        assert!(mux.pop_next(t0).is_none());
        // Same flow keeps making progress once drained.
        assert!(matches!(
            mux.push_data(spec, ep(51820), vec![9u8; 1400], false, t0),
            EnqueueResult::Queued(_)
        ));
    }

    #[test]
    fn max_streams_limit_blocks_only_new_flows_and_recovers_after_idle() {
        let limits = MuxLimits {
            max_streams: 4,
            idle_timeout: Duration::from_secs(10),
            ..generous_limits()
        };
        let mut mux = FlowMultiplexer::new(limits);
        let t0 = Instant::now();
        let mut first_ids = Vec::new();
        for i in 0..4u16 {
            let spec = FlowSpec::inner(0, key_for_udp(42000 + i, 443));
            if let EnqueueResult::Queued(id) =
                mux.push_data(spec, ep(51820), vec![1; 100], false, t0)
            {
                first_ids.push(id);
            }
        }
        let extra = FlowSpec::inner(0, key_for_udp(42999, 443));
        assert_eq!(
            mux.push_data(extra, ep(51820), vec![1; 100], false, t0),
            EnqueueResult::StreamLimit
        );
        // Existing open flow still accepts more packets at its window budget.
        let existing = FlowSpec::inner(0, key_for_udp(42000, 443));
        assert_eq!(
            mux.push_data(existing, ep(51820), vec![2; 100], false, t0),
            EnqueueResult::Queued(first_ids[0])
        );

        mux.tick(t0 + Duration::from_secs(11));
        let after = match mux.push_data(
            extra,
            ep(51820),
            vec![3; 100],
            false,
            t0 + Duration::from_secs(11),
        ) {
            EnqueueResult::Queued(id) => id,
            other => panic!("expected slot to free after idle expiry, got {other:?}"),
        };
        assert!(
            !first_ids.contains(&after),
            "expired stream ID must never be reused"
        );
        assert_consistent(&mux);
    }

    #[test]
    fn higher_urgency_gets_weighted_share_without_starving_low_urgency() {
        let mut mux = FlowMultiplexer::new(generous_limits());
        let t0 = Instant::now();
        let high = FlowSpec {
            peer_index: 0,
            flow: FlowId::Inner(key_for_udp(50001, 443)),
            priority: Priority {
                urgency: 1,
                incremental: false,
            },
        };
        let low = FlowSpec {
            peer_index: 0,
            flow: FlowId::Inner(key_for_udp(50002, 443)),
            priority: Priority {
                urgency: 6,
                incremental: false,
            },
        };
        let mut id_high = None;
        let mut id_low = None;
        for seq in 0..2000u32 {
            if let EnqueueResult::Queued(id) =
                mux.push_data(high, ep(51820), numbered_packet(seq, 1000), false, t0)
            {
                id_high = Some(id);
            }
            if let EnqueueResult::Queued(id) = mux.push_data(
                low,
                ep(51820),
                numbered_packet(seq + 10_000, 1000),
                false,
                t0,
            ) {
                id_low = Some(id);
            }
        }
        let id_high = id_high.unwrap();
        let id_low = id_low.unwrap();

        let mut high_count = 0;
        let mut low_count = 0;
        for _ in 0..600 {
            let pkt = mux.pop_next(t0).unwrap();
            if pkt.stream_id == id_high {
                high_count += 1;
            } else if pkt.stream_id == id_low {
                low_count += 1;
            } else {
                panic!("unexpected stream");
            }
        }
        assert!(
            high_count > low_count * 2,
            "urgency 1 (weight 7) should beat urgency 6 (weight 2): {high_count} vs {low_count}"
        );
        assert!(low_count >= 40, "low urgency must not starve: {low_count}");
        assert_eq!(high_count + low_count, 600);
    }

    #[test]
    fn urgency_zero_precedes_lower_urgency_inserted_earlier_and_all_bands_progress() {
        let mut mux = FlowMultiplexer::new(generous_limits());
        let t0 = Instant::now();
        // Push urgency 7 background flow FIRST to show priority beats arrival FIFO.
        let bg = FlowSpec {
            peer_index: 0,
            flow: FlowId::Inner(key_for_udp(51000, 443)),
            priority: Priority {
                urgency: 7,
                incremental: false,
            },
        };
        let urgent = FlowSpec {
            peer_index: 0,
            flow: FlowId::Inner(key_for_udp(51001, 443)),
            priority: Priority {
                urgency: 0,
                incremental: false,
            },
        };
        let mut urgent_id = 0;
        for seq in 0..500u32 {
            let _ = mux.push_data(bg, ep(51820), numbered_packet(seq, 500), false, t0);
            if let EnqueueResult::Queued(id) = mux.push_data(
                urgent,
                ep(51820),
                numbered_packet(seq + 50_000, 500),
                false,
                t0,
            ) {
                urgent_id = id;
            }
        }
        let first = mux.pop_next(t0).unwrap();
        assert_eq!(
            first.stream_id, urgent_id,
            "urgency 0 goes before urgency 7"
        );

        // Every urgency band 0..=7 must make non-zero progress under load.
        let mut all = FlowMultiplexer::new(generous_limits());
        let mut id_by_u = [0u64; URGENCY_LEVELS];
        for u in 0..URGENCY_LEVELS {
            let spec = FlowSpec {
                peer_index: 0,
                flow: FlowId::Inner(key_for_udp(52000 + u as u16, 443)),
                priority: Priority {
                    urgency: u as u8,
                    incremental: false,
                },
            };
            if let EnqueueResult::Queued(id) =
                all.push_data(spec, ep(51820), numbered_packet(u as u32, 500), false, t0)
            {
                id_by_u[u] = id;
            }
        }
        // Refill loops while popping so every band always has packets queued.
        let mut seen = [0usize; URGENCY_LEVELS];
        let mut seq = 10_000u32;
        for _ in 0..2000 {
            let pkt = all.pop_next(t0).unwrap();
            for u in 0..URGENCY_LEVELS {
                if pkt.stream_id == id_by_u[u] {
                    seen[u] += 1;
                    let spec = FlowSpec {
                        peer_index: 0,
                        flow: FlowId::Inner(key_for_udp(52000 + u as u16, 443)),
                        priority: Priority {
                            urgency: u as u8,
                            incremental: false,
                        },
                    };
                    let _ = all.push_data(spec, ep(51820), numbered_packet(seq, 500), false, t0);
                    seq += 1;
                }
            }
        }
        for u in 0..URGENCY_LEVELS {
            assert!(seen[u] > 0, "urgency band {u} starved: {seen:?}");
        }
    }

    #[test]
    fn incremental_streams_share_round_robin_and_non_incremental_walk_stream_ids() {
        let mut mux = FlowMultiplexer::new(generous_limits());
        let t0 = Instant::now();
        // Two incremental flows at urgency 4.
        let inc_a = FlowSpec {
            peer_index: 0,
            flow: FlowId::Inner(key_for_udp(53001, 443)),
            priority: Priority {
                urgency: 4,
                incremental: true,
            },
        };
        let inc_b = FlowSpec {
            peer_index: 0,
            flow: FlowId::Inner(key_for_udp(53002, 443)),
            priority: Priority {
                urgency: 4,
                incremental: true,
            },
        };
        let EnqueueResult::Queued(ia) = mux.push_data(inc_a, ep(51820), vec![1; 1024], false, t0)
        else {
            panic!("expected queued")
        };
        let EnqueueResult::Queued(ib) = mux.push_data(inc_b, ep(51820), vec![1; 1024], false, t0)
        else {
            panic!("expected queued")
        };
        for _ in 0..200 {
            assert!(matches!(
                mux.push_data(inc_a, ep(51820), vec![1; 1024], false, t0),
                EnqueueResult::Queued(_)
            ));
            assert!(matches!(
                mux.push_data(inc_b, ep(51820), vec![1; 1024], false, t0),
                EnqueueResult::Queued(_)
            ));
        }
        for i in 0..200 {
            let pkt = mux.pop_next(t0).unwrap();
            let expected = if i % 2 == 0 { ia } else { ib };
            assert_eq!(
                pkt.stream_id, expected,
                "incremental flows alternate at {i}"
            );
        }

        // Three non-incremental flows at urgency 3: cyclic ascending stream IDs.
        let mut non_inc = FlowMultiplexer::new(generous_limits());
        let mut ids = Vec::new();
        for i in 0..3u16 {
            let spec = FlowSpec {
                peer_index: 0,
                flow: FlowId::Inner(key_for_udp(54000 + i, 443)),
                priority: Priority {
                    urgency: 3,
                    incremental: false,
                },
            };
            for s in 0..20u32 {
                if let EnqueueResult::Queued(id) =
                    non_inc.push_data(spec, ep(51820), numbered_packet(s, 1024), false, t0)
                {
                    if s == 0 {
                        ids.push(id);
                    }
                }
            }
        }
        assert_eq!(ids, vec![0, 4, 8]);
        for i in 0..30 {
            let pkt = non_inc.pop_next(t0).unwrap();
            assert_eq!(
                pkt.stream_id,
                ids[i % 3],
                "non-incremental stream ID order at {i}"
            );
        }
    }

    #[test]
    fn stream_priority_is_fixed_on_open_and_default_mapping_applies() {
        let mut mux = FlowMultiplexer::new(generous_limits());
        let t0 = Instant::now();
        let flow = FlowId::Inner(key_for_udp(55000, 443));
        let low_prio = FlowSpec {
            peer_index: 0,
            flow,
            priority: Priority {
                urgency: 7,
                incremental: true,
            },
        };
        let EnqueueResult::Queued(id) = mux.push_data(low_prio, ep(51820), vec![1; 100], false, t0)
        else {
            panic!()
        };
        // Same flow key later offered with urgent priority: still same stream.
        let mut urgent_same_flow = low_prio;
        urgent_same_flow.priority = Priority {
            urgency: 0,
            incremental: false,
        };
        assert_eq!(
            mux.push_data(urgent_same_flow, ep(51820), vec![2; 100], false, t0),
            EnqueueResult::Queued(id)
        );
        // Peer index namespaces flows: same inner 5-tuple to another peer is a
        // different stream.
        let other_peer = FlowSpec {
            peer_index: 1,
            ..urgent_same_flow
        };
        match mux.push_data(other_peer, ep(51821), vec![3; 100], false, t0) {
            EnqueueResult::Queued(other_id) => assert_ne!(other_id, id),
            other => panic!("expected other peer stream, got {other:?}"),
        }
    }

    // --- Lifecycle: idle, FIN/RST hint, GOAWAY drain, control budget ---

    #[test]
    fn idle_timeout_evicts_unseen_streams_and_preserves_active_ones() {
        let limits = MuxLimits {
            idle_timeout: Duration::from_secs(30),
            closing_idle_timeout: Duration::from_secs(5),
            ..generous_limits()
        };
        let mut mux = FlowMultiplexer::new(limits);
        let t0 = Instant::now();
        let fa = FlowSpec::inner(0, key_for_udp(56001, 443));
        let fb = FlowSpec::inner(0, key_for_udp(56002, 443));
        let EnqueueResult::Queued(id_a) = mux.push_data(fa, ep(51820), vec![1; 50], false, t0)
        else {
            panic!()
        };
        let EnqueueResult::Queued(id_b) = mux.push_data(fb, ep(51820), vec![2; 50], true, t0)
        else {
            panic!()
        };
        assert_ne!(id_a, id_b);

        // Advance in small steps, popping nothing: A is active via pops/updates below,
        // B stays silent after its closing hint.
        let t1 = t0 + Duration::from_secs(10);
        // Before closing timeout (5s), B was already idle past 5s, so B is expired.
        mux.tick(t1);
        assert!(
            !mux.streams.contains_key(&id_b),
            "closing flow expires faster"
        );
        assert!(
            mux.streams.contains_key(&id_a),
            "normal flow still within 30s"
        );

        // Control stream survives very long ticks regardless of data timeouts.
        mux.push_control(ep(51820), vec![vec![0xaa, 0xbb]]);
        mux.tick(t0 + Duration::from_secs(3600));
        assert!(mux.streams.is_empty(), "all idle streams retired");
        let ctrl = mux.pop_next(t0 + Duration::from_secs(3600)).unwrap();
        assert!(ctrl.is_control());
        assert_eq!(ctrl.bytes, vec![0xaa, 0xbb]);
        assert_consistent(&mux);
    }

    #[test]
    fn fin_closing_hint_does_not_block_subsequent_packets_on_flow() {
        let mut mux = FlowMultiplexer::new(generous_limits());
        let t0 = Instant::now();
        let spec = FlowSpec::inner(0, key_for_udp(57001, 443));
        for seq in 0..10u32 {
            let closing = seq == 2; // one TCP FIN somewhere in the stream
            assert!(matches!(
                mux.push_data(spec, ep(51820), numbered_packet(seq, 200), closing, t0),
                EnqueueResult::Queued(_)
            ));
        }
        // Finishing flow stays on same StreamId and still accepts late packets.
        assert!(matches!(
            mux.push_data(spec, ep(51820), numbered_packet(10, 200), false, t0 + Duration::from_secs(1)),
            EnqueueResult::Queued(id) if id == 0
        ));
        let mut got = Vec::new();
        while let Some(p) = mux.pop_next(t0) {
            got.push(read_seq(&p.bytes));
        }
        assert_eq!(got, (0..=10u32).collect::<Vec<_>>());
    }

    #[test]
    fn goaway_begin_drain_refuses_new_flows_but_serves_existing_and_control() {
        let mut mux = FlowMultiplexer::new(generous_limits());
        let t0 = Instant::now();
        let fa = FlowSpec::inner(0, key_for_udp(58001, 443));
        let fb = FlowSpec::inner(0, key_for_udp(58002, 443));
        let EnqueueResult::Queued(id_a) =
            mux.push_data(fa, ep(51820), numbered_packet(0, 100), false, t0)
        else {
            panic!()
        };

        mux.begin_drain();

        // Brand-new flow streams cannot open.
        assert_eq!(
            mux.push_data(fb, ep(51820), numbered_packet(0, 100), false, t0),
            EnqueueResult::Draining
        );
        // Already-open flow continues to accept and drain in FIFO order.
        for seq in 1..5u32 {
            assert_eq!(
                mux.push_data(fa, ep(51820), numbered_packet(seq, 100), false, t0),
                EnqueueResult::Queued(id_a)
            );
        }
        // Control stream keeps working during graceful drain.
        mux.push_control(ep(51820), vec![b"goaway-like-frame".to_vec()]);

        let c = mux.pop_next(t0).unwrap();
        assert!(c.is_control());
        assert_eq!(c.bytes, b"goaway-like-frame".to_vec());
        for seq in 0..5u32 {
            let p = mux.pop_next(t0).unwrap();
            assert_eq!(read_seq(&p.bytes), seq);
        }
        assert!(mux.pop_next(t0).is_none());
    }

    #[test]
    fn control_window_is_bounded_independently() {
        let limits = MuxLimits {
            control_window_bytes: 10_000,
            control_window_packets: 20,
            ..generous_limits()
        };
        let mut mux = FlowMultiplexer::new(limits);
        for _ in 0..100 {
            mux.push_control(ep(51820), vec![vec![0x55u8; 100]]);
        }
        assert!(mux.control_bytes <= limits.control_window_bytes);
        assert!(mux.control_queue.len() <= limits.control_window_packets);
        assert_consistent(&mux);
    }

    #[test]
    fn fallback_flow_spec_groups_per_peer_and_tracks_endpoint() {
        assert!(inspect_ip_packet(&[]).is_none());
        assert!(inspect_ip_packet(&[0x10, 1, 2, 3]).is_none());
        let mut mux = FlowMultiplexer::new(generous_limits());
        let t0 = Instant::now();
        let spec_a = FlowSpec::fallback(0, Priority::DEFAULT);
        let spec_other = FlowSpec::fallback(1, Priority::DEFAULT);
        let EnqueueResult::Queued(id0) = mux.push_data(spec_a, ep(51820), vec![1, 2], false, t0)
        else {
            panic!()
        };
        assert_eq!(
            mux.push_data(spec_a, ep(51820), vec![3, 4], false, t0),
            EnqueueResult::Queued(id0)
        );
        assert_ne!(
            mux.push_data(spec_other, ep(51821), vec![5], false, t0),
            EnqueueResult::Queued(id0)
        );
        let first = mux.pop_next(t0).unwrap();
        assert_eq!(first.endpoint, ep(51820));
        assert_eq!(first.bytes, vec![1, 2]);
    }

    // --- Randomized invariant stress test ---

    #[test]
    fn randomized_mixed_operations_preserve_all_invariants_and_drain_cleanly() {
        let limits = MuxLimits {
            stream_window_bytes: 10_000,
            stream_window_packets: 64,
            connection_window_bytes: 128 * 1024,
            connection_window_packets: 1024,
            max_streams: 32,
            control_window_bytes: 32 * 1024,
            control_window_packets: 128,
            idle_timeout: Duration::from_secs(20),
            closing_idle_timeout: Duration::from_secs(5),
        };
        assert!(limits.stream_window_bytes >= 4 * 2500);
        assert!(limits.connection_window_bytes >= 4 * 2500);

        for seed in 1..=5u64 {
            let mut mux = FlowMultiplexer::new(limits);
            let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
            let mut next = || {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                (state >> 16) as usize
            };
            let t0 = Instant::now();
            let mut now = t0;
            let mut enqueued = 0usize;
            let mut dequeued = 0usize;
            let mut flow_id_cache: HashMap<(usize, FlowId), StreamId> = HashMap::new();

            for step in 0..30_000 {
                now += Duration::from_millis((next() % 300) as u64);
                let op = next() % 100;
                if op < 45 {
                    let peer = next() % 3;
                    let f_idx = next() % 45;
                    let flow = if f_idx == 44 {
                        FlowId::Drain
                    } else {
                        FlowId::Inner(key_for_udp(30_000 + f_idx as u16, 443))
                    };
                    let prio = Priority {
                        urgency: (next() % 20) as u8, // includes > 7 to test clamping
                        incremental: next() % 2 == 0,
                    };
                    let len = next() % 1500;
                    let mut bytes = vec![0u8; len];
                    let tag = enqueued as u32;
                    if len >= 4 {
                        bytes[..4].copy_from_slice(&tag.to_le_bytes());
                    }
                    let closing = next() % 25 == 0;
                    let spec = FlowSpec {
                        peer_index: peer,
                        flow,
                        priority: prio,
                    };
                    let res = mux.push_data(spec, ep(51820 + peer as u16), bytes, closing, now);
                    if let EnqueueResult::Queued(id) = res {
                        enqueued += 1;
                        if let Some(prev) = flow_id_cache.get(&(peer, flow)) {
                            if mux.by_flow.get(&(peer, flow)) == Some(prev) {
                                assert_eq!(id, *prev);
                            }
                        }
                        flow_id_cache.insert((peer, flow), id);
                    }
                } else if op < 50 {
                    let batch_len = 1 + next() % 3;
                    let batch: Vec<Vec<u8>> = (0..batch_len)
                        .map(|_| numbered_packet(500_000 + (step * 4) as u32, 16 + next() % 64))
                        .collect();
                    mux.push_control(ep(51820), batch);
                    enqueued += batch_len;
                } else if op < 92 {
                    if mux.pop_next(now).is_some() {
                        dequeued += 1;
                    }
                } else {
                    mux.tick(now);
                }

                if step % 97 == 0 {
                    assert_consistent(&mux);
                }
            }

            mux.tick(now + Duration::from_secs(60));
            assert_consistent(&mux);

            // Everything left must be drainable promptly with nothing stranded.
            let mut guard = 0usize;
            while let Some(pkt) = mux.pop_next(now) {
                if !pkt.is_control() {
                    assert!(mux.data_packets < 2_000_000);
                }
                guard += 1;
                assert!(guard < 2_000_000, "mux failed to drain cleanly");
            }
            assert_consistent(&mux);
            assert_eq!(mux.data_packets, 0);
            assert_eq!(mux.data_bytes, 0);
            assert!(mux.control_queue.is_empty());
            // Streams left after draining were either expired by tick above or
            // have zero queued packets; all ready sets must be empty.
            assert!(mux.non_incr_ready.iter().all(|s| s.is_empty()));
            assert!(mux.incr_ready.iter().all(|s| s.is_empty()));
            assert!(enqueued >= dequeued);
        }
    }
}
