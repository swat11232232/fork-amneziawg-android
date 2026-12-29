//! HYDRA — the engine's HTTP/3-inspired inner-flow multiplexer for TUN → UDP
//! egress.
//!
//! HTTP/3 rests on a small set of transport ideas: independent streams
//! multiplexed over one connection so no stream can head-of-line block
//! another (RFC 9114 §1), a reserved unidirectional *control* stream that
//! carries connection-level traffic (RFC 9114 §2), QUIC's 62-bit stream
//! identifiers with per-initiator namespaces (RFC 9000 §2.1), extensible
//! `urgency`/`incremental` priorities (RFC 9218), flow-control windows and
//! stream-count limits (RFC 9000 §4, §4.6), and a `GOAWAY`-style graceful
//! drain (RFC 9114 §5.2). HYDRA applies that shape to the datagrams a
//! WireGuard tunnel pushes through its one UDP socket.
//!
//! ## What is multiplexed
//!
//! A stream per *inner flow*, not per peer: the canonical bidirectional
//! 5-tuple (protocol, addresses, TCP/UDP ports, ICMP echo identifiers) is
//! parsed from the *plaintext* inner IP packet on TUN, before encryption
//! hides it. Even a single-peer configuration therefore multiplexes hundreds
//! of independent conversations, each in its own bounded FIFO with its own
//! `StreamId` in QUIC's client-initiated bidirectional number space
//! (`0, 4, 8, ...`), never reused after retirement. Bulk download of flow A
//! can no longer queue in front of flow B's DNS query, which is exactly the
//! head-of-line property HTTP/3 buys at the transport level.
//!
//! Handshake, cookie and keepalive traffic (plus AmneziaWG's pre-handshake
//! I-packets and junk, which must precede their initiation as one burst) ride
//! the reserved control stream `CONTROL_STREAM_ID`, are popped ahead of every
//! data stream, and bypass the pacer. A bulk backlog can never delay a
//! handshake.
//!
//! ## What is deliberately *not* borrowed
//!
//! Nothing here reaches the wire. The engine still emits one ordinary
//! AmneziaWG UDP datagram per inner packet; stream IDs, priorities, windows
//! and the scheduler are logical structures inside the client, exactly as an
//! earlier revision of this mechanism documented. A stock AmneziaWG server
//! interoperates unchanged. IP packets are datagrams with their own
//! end-to-end reliability semantics, so - per the MASQUE lesson (RFC 9297,
//! RFC 9484) - HYDRA adds no retransmission, no stream offsets, no reliable
//! byte streams, and inbound decrypted packets go straight to TUN in arrival
//! order. Per RFC 9218 §5, priorities are scheduling hints, never guarantees.
//!
//! ## Scheduling
//!
//! Pop order is: the control stream first, then weighted deficit round-robin
//! across urgency *bands* (byte quanta proportional to `8 - urgency`, an
//! unfinished turn continues across pops), and inside a band the incremental
//! streams share round-robin while non-incremental streams walk ascending
//! stream-ID order on a rotating cursor, the two groups alternating visits.
//! Admission is bounded three ways (`MAX_STREAM_DATA`/`MAX_DATA`/
//! `MAX_STREAMS` local analogs): a full per-stream window refuses only that
//! flow's excess packets, a full connection window refuses only new data
//! (control keeps flowing), and `max_streams` caps concurrently open flows.
//! An empty stream always admits one datagram, so a jumbo packet can never
//! permanently self-block. Flows open implicitly on their first packet, idle
//! streams retire (faster once an inner TCP FIN/RST is seen), and a flow key
//! seen again opens a fresh stream with a fresh ID.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::ops::Bound;
use std::time::{Duration, Instant};

pub(crate) type StreamId = u64;

/// First client-initiated unidirectional stream ID in QUIC numbering
/// (`0x02` direction bit set, initiator bit `0x00` = client). In HTTP/3 the
/// client's first unidirectional stream carries the control frames; here it
/// carries every datagram the protocol itself needs delivered.
pub(crate) const CONTROL_STREAM_ID: StreamId = 2;

/// QUIC stream IDs are 62-bit integers and client-initiated bidirectional
/// stream IDs are multiples of four (`0x00` low bits).
const CLIENT_BIDI_STEP: u64 = 4;
const STREAM_ID_LIMIT_EXCLUSIVE: u64 = 1u64 << 62;
const URGENCY_LEVELS: usize = 8;
const MAX_URGENCY: u8 = 7;

/// Per-turn byte budget base. Weight of urgency `u` is `8 - u`, so band 0
/// gets 8 units per turn, the default urgency 3 gets 5, and urgency 7 gets 1.
const QUANTUM_UNIT_BYTES: u64 = 2_048;

/// The RFC 9218 priority signal shape (`urgency`, `incremental`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Priority {
    /// 0 (highest) through 7 (lowest / background). RFC 9218 default is 3.
    pub(crate) urgency: u8,
    /// `true` shares bandwidth round-robin with other incremental streams of
    /// the same urgency; `false` walks ascending stream-ID order.
    pub(crate) incremental: bool,
}

impl Priority {
    /// RFC 9218 §4 default: `u = 3`, `i = false`.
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
/// Only TUN-egress packets are queued, so each stream queue preserves their
/// exact arrival order.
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
    /// Inner TCP FIN or RST observed (shortens idle retirement only; never
    /// blocks subsequent packets such as late ACKs).
    pub(crate) closing: bool,
}

/// Stream namespace. [`FlowId::Inner`] uses an exact inner 5-tuple;
/// [`FlowId::Drain`] groups datagrams that cannot be attributed to an inner
/// flow (unparseable packets, or awgtun's pre-session queue flush).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum FlowId {
    Inner(FlowKey),
    Drain,
}

/// Everything the engine needs to push one datagram into the multiplexer.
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
                // IP-over-UDP flows are datagram aggregates, so they share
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

/// Parses an inner IPv4 or IPv6 packet without panicking on truncated,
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
            // ICMP echo request (8) / reply (0): the identifier sits at bytes
            // 4..6 so concurrent pings to one destination stay distinct flows.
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
        packet[12],
        packet[13],
        packet[14],
        packet[15],
    ));
    let dst_ip = IpAddr::V4(Ipv4Addr::new(
        packet[16],
        packet[17],
        packet[18],
        packet[19],
    ));

    // Flags/fragment offset field (0x3fff masks MF + offset, ignoring DF).
    // Later fragments carry no transport header, so all fragments of one
    // datagram share a port-zero key and stay in one FIFO stream.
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

/// Bounding budgets. The `MAX_STREAM_DATA`/`MAX_DATA`/`MAX_STREAMS` analogs
/// are local pending-buffer capacity, reclaimed as the sender dequeues: a
/// stock AmneziaWG peer never sends credit frames, so admission control is
/// the engine's own defense against a socket or pacer falling behind.
#[derive(Debug, Clone, Copy)]
pub(crate) struct HydraLimits {
    /// Per-stream pending byte budget (`MAX_STREAM_DATA` local analog).
    pub(crate) stream_window_bytes: usize,
    /// Per-stream pending packet budget.
    pub(crate) stream_window_packets: usize,
    /// Connection-wide pending data byte budget (`MAX_DATA` local analog).
    /// Control traffic never draws from this budget.
    pub(crate) connection_window_bytes: usize,
    /// Connection-wide pending data packet budget.
    pub(crate) connection_window_packets: usize,
    /// Maximum concurrently open flow streams (`MAX_STREAMS` local analog).
    pub(crate) max_streams: usize,
    /// Reserved byte budget for the control stream.
    pub(crate) control_window_bytes: usize,
    /// Reserved packet budget for the control stream.
    pub(crate) control_window_packets: usize,
    /// Idle lifetime of an open flow stream with no packet queued or dequeued.
    pub(crate) idle_timeout: Duration,
    /// Shorter idle lifetime once a flow saw a local TCP FIN or RST.
    pub(crate) closing_idle_timeout: Duration,
}

impl Default for HydraLimits {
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

/// Result of admitting one datagram. Only the offending flow's excess packet
/// is ever refused; everything else keeps flowing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Admission {
    /// Accepted into the stream with the carried `StreamId`.
    Queued(StreamId),
    /// This inner flow's pending window is full; other flows are unaffected.
    StreamWindowFull,
    /// All data streams together filled the connection data window. The
    /// control stream still accepts datagrams via [`HydraMux::push_control`].
    ConnectionWindowFull,
    /// [`HydraLimits::max_streams`] flow streams are open (or IDs exhausted).
    /// Already-open streams continue to accept datagrams.
    StreamLimit,
    /// [`HydraMux::begin_drain`] refused to open a brand-new flow stream.
    Draining,
}

/// One datagram the scheduler emits. `stream_id` exposes which stream it came
/// from (`is_control` is what the sender actually needs: control datagrams
/// bypass the pacer).
pub(crate) struct HydraDatagram {
    pub(crate) stream_id: StreamId,
    pub(crate) endpoint: SocketAddr,
    /// The bytes to hand to the UDP socket. On the data path this is whatever
    /// the producer queued; the engine stores WPACK frames here and decodes
    /// them at pop time under its own lock.
    pub(crate) bytes: Vec<u8>,
}

impl HydraDatagram {
    pub(crate) fn is_control(&self) -> bool {
        self.stream_id == CONTROL_STREAM_ID
    }
}

struct PendingDatagram {
    endpoint: SocketAddr,
    bytes: Vec<u8>,
}

struct HydraStream {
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

/// The multiplexer. Single-threaded by construction: the engine wraps it in a
/// mutex shared between producers and the sender task.
pub(crate) struct HydraMux {
    limits: HydraLimits,
    next_stream_id: StreamId,
    streams: HashMap<StreamId, HydraStream>,
    by_flow: HashMap<(usize, FlowId), StreamId>,
    non_incr_ready: [BTreeSet<StreamId>; URGENCY_LEVELS],
    incr_ready: [BTreeSet<StreamId>; URGENCY_LEVELS],
    non_incr_cursor: [StreamId; URGENCY_LEVELS],
    last_incr_served: [Option<StreamId>; URGENCY_LEVELS],
    prefer_incr_next: [bool; URGENCY_LEVELS],
    /// Urgency band holding an unfinished byte-turn, if any.
    band_turn: Option<usize>,
    /// Bytes left in the current band turn.
    turn_remaining: u64,
    /// Next urgency band to start a turn in.
    band_cursor: usize,
    control_queue: VecDeque<PendingDatagram>,
    control_bytes: usize,
    data_bytes: usize,
    data_packets: usize,
    draining: bool,
}

impl HydraMux {
    pub(crate) fn new(limits: HydraLimits) -> Self {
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
    /// handshake initiation in ONE call so nothing can interleave between
    /// them.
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
                // The reserved budget is intentionally generous; if a
                // pathological handshake storm fills it, bound memory instead
                // of ever blocking a producer.
                continue;
            }
            self.control_bytes += len;
            self.control_queue
                .push_back(PendingDatagram { endpoint, bytes });
        }
    }

    /// Non-blocking admission of one encapsulated TUN datagram into its inner
    /// flow's stream. Never drops already-admitted datagrams to make room:
    /// when a window is full the new datagram of that flow is simply refused.
    pub(crate) fn push_data(
        &mut self,
        spec: FlowSpec,
        endpoint: SocketAddr,
        bytes: Vec<u8>,
        closing: bool,
        now: Instant,
    ) -> Admission {
        let key = (spec.peer_index, spec.flow);
        if let Some(&id) = self.by_flow.get(&key) {
            if self.streams.contains_key(&id) {
                return self.admit_to_stream(id, endpoint, bytes, closing, now);
            }
        }

        // GOAWAY analog: existing streams continue; brand-new streams refused.
        if self.draining {
            return Admission::Draining;
        }
        if self.streams.len() >= self.limits.max_streams
            || self.next_stream_id >= STREAM_ID_LIMIT_EXCLUSIVE
        {
            return Admission::StreamLimit;
        }

        let id = self.next_stream_id;
        self.next_stream_id = self.next_stream_id.saturating_add(CLIENT_BIDI_STEP);
        let stream = HydraStream {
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
        if !matches!(outcome, Admission::Queued(_)) {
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
    ) -> Admission {
        let len = bytes.len();
        // Inspect capacity without holding the stream borrow over self fields.
        let (stream_packets, stream_queued_bytes, window_bytes) = {
            let Some(stream) = self.streams.get_mut(&id) else {
                return Admission::StreamLimit;
            };
            // The flow is actively producing, so its idle clock resets even
            // when its own excess datagram is refused at admission.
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
        // datagram larger than `window_bytes` can never permanently self-block.
        if stream_packets > 0
            && (stream_packets >= self.limits.stream_window_packets
                || stream_queued_bytes.saturating_add(len) > window_bytes)
        {
            return Admission::StreamWindowFull;
        }

        // Connection data window (never applied to the control stream).
        if self.data_packets > 0
            && (self.data_packets >= self.limits.connection_window_packets
                || self.data_bytes.saturating_add(len) > self.limits.connection_window_bytes)
        {
            return Admission::ConnectionWindowFull;
        }

        if let Some(stream) = self.streams.get_mut(&id) {
            stream.queued_bytes = stream.queued_bytes.saturating_add(len);
            stream.queue.push_back(PendingDatagram { endpoint, bytes });
        }
        self.data_bytes = self.data_bytes.saturating_add(len);
        self.data_packets = self.data_packets.saturating_add(1);
        self.insert_ready(id);
        Admission::Queued(id)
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

    fn pop_from_pick(&mut self, level: usize, pick: BandPick, now: Instant) -> Option<HydraDatagram> {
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

        Some(HydraDatagram {
            stream_id: pick.stream_id,
            endpoint: pkt.endpoint,
            bytes: pkt.bytes,
        })
    }

    /// Returns the next datagram to hand to the UDP socket: the control
    /// stream first, then data streams scheduled by RFC 9218-style urgency,
    /// incremental sharing and stream-ID order.
    pub(crate) fn pop_next(&mut self, now: Instant) -> Option<HydraDatagram> {
        if let Some(pkt) = self.control_queue.pop_front() {
            self.control_bytes = self.control_bytes.saturating_sub(pkt.bytes.len());
            return Some(HydraDatagram {
                stream_id: CONTROL_STREAM_ID,
                endpoint: pkt.endpoint,
                bytes: pkt.bytes,
            });
        }

        // Continue an unfinished band's byte-turn while the next datagram fits.
        if let Some(level) = self.band_turn {
            if self.band_ready(level) {
                if let Some(pick) = self.select_in_band(level) {
                    let size = self
                        .streams
                        .get(&pick.stream_id)
                        .and_then(|s| s.queue.front())
                        .map_or(u64::MAX, |p| p.bytes.len() as u64);
                    if size <= self.turn_remaining {
                        self.turn_remaining -= size;
                        return self.pop_from_pick(level, pick, now);
                    }
                }
            }
            self.band_turn = None;
        }

        // Rotate to the next non-empty urgency band and start a fresh turn.
        for _ in 0..URGENCY_LEVELS {
            let level = self.band_cursor;
            self.band_cursor = (level + 1) % URGENCY_LEVELS;
            if !self.band_ready(level) {
                continue;
            }
            self.band_turn = Some(level);
            self.turn_remaining = quantum_for_level(level);
            // The first datagram of a turn always fits, so a jumbo datagram
            // advances its band instead of stalling it.
            if let Some(pick) = self.select_in_band(level) {
                let size = self
                    .streams
                    .get(&pick.stream_id)
                    .and_then(|s| s.queue.front())
                    .map_or(0, |p| p.bytes.len() as u64);
                self.turn_remaining = self.turn_remaining.saturating_sub(size);
                return self.pop_from_pick(level, pick, now);
            }
            self.band_turn = None;
        }

        None
    }

    /// Maintenance tick: retires idle flow streams. Active streams refresh
    /// `last_active` on every queue or dequeue, so a busy flow never expires.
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

    /// Local `GOAWAY` analog: refuse to open brand-new flow streams while
    /// already-open flow streams and the control stream keep flowing.
    pub(crate) fn begin_drain(&mut self) {
        self.draining = true;
    }

    /// Bytes currently held by admitted data streams - the number WPACK
    /// compression acts on, so engine tests can prove the stored form is
    /// smaller than what producers handed in.
    #[cfg(test)]
    pub(crate) fn data_pending_bytes(&self) -> usize {
        self.data_bytes
    }

    /// Datagrams currently admitted across all data streams.
    #[cfg(test)]
    pub(crate) fn data_pending_packets(&self) -> usize {
        self.data_packets
    }

    /// Whether nothing is queued anywhere (control or data).
    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.control_queue.is_empty() && self.data_packets == 0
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
        p[53] = 0x10; // ACK
        p
    }

    fn numbered_packet(seq: u32, total_len: usize) -> Vec<u8> {
        let mut p = vec![0u8; total_len];
        p[..4].copy_from_slice(&seq.to_be_bytes());
        p
    }

    fn read_seq(bytes: &[u8]) -> u32 {
        u32::from_be_bytes(bytes[..4].try_into().unwrap())
    }

    fn key_for_udp(sport: u16, dport: u16) -> FlowKey {
        inspect_ip_packet(&udp_ipv4([10, 0, 0, 1], sport, [10, 0, 0, 2], dport))
            .expect("udp packet parses")
            .key
    }

    fn generous_limits() -> HydraLimits {
        HydraLimits {
            stream_window_bytes: 4 * 1024 * 1024,
            stream_window_packets: 4096,
            connection_window_bytes: 64 * 1024 * 1024,
            connection_window_packets: 65_536,
            max_streams: 512,
            control_window_bytes: 4 * 1024 * 1024,
            control_window_packets: 16_384,
            idle_timeout: Duration::from_secs(120),
            closing_idle_timeout: Duration::from_secs(30),
        }
    }

    /// Cross-checks every counter the scheduler maintains against the raw
    /// queue contents. Runs after operations in the stress test.
    fn assert_consistent(mux: &HydraMux) {
        let mut data_bytes = 0usize;
        let mut data_packets = 0usize;
        let mut ready_non_incr: [BTreeSet<StreamId>; URGENCY_LEVELS] =
            std::array::from_fn(|_| BTreeSet::new());
        let mut ready_incr: [BTreeSet<StreamId>; URGENCY_LEVELS] =
            std::array::from_fn(|_| BTreeSet::new());
        for (&id, stream) in &mux.streams {
            data_packets += stream.queue.len();
            data_bytes += stream.queued_bytes;
            let tracked = stream.queue.iter().map(|p| p.bytes.len()).sum::<usize>();
            assert_eq!(stream.queued_bytes, tracked, "stream {id} byte counter");
            if !stream.queue.is_empty() {
                if stream.priority.incremental {
                    ready_incr[stream.priority.level()].insert(id);
                } else {
                    ready_non_incr[stream.priority.level()].insert(id);
                }
            }
            let key = (stream.peer_index, stream.flow);
            assert_eq!(mux.by_flow.get(&key), Some(&id), "flow index for {id}");        }
        assert_eq!(mux.data_packets, data_packets);
        assert_eq!(mux.data_bytes, data_bytes);
        for level in 0..URGENCY_LEVELS {
            assert_eq!(mux.non_incr_ready[level], ready_non_incr[level]);
            assert_eq!(mux.incr_ready[level], ready_incr[level]);
        }
    }

    #[test]
    fn ipv4_flow_key_is_canonical_and_respects_ihl() {
        // The reverse-direction packet maps to the same key.
        let forward = tcp_ipv4([10, 0, 0, 1], 44_000, [10, 0, 0, 2], 443, 0x10);
        let reverse = tcp_ipv4([10, 0, 0, 2], 443, [10, 0, 0, 1], 44_000, 0x10);
        let info = inspect_ip_packet(&forward).expect("parses");
        assert_eq!(inspect_ip_packet(&reverse).expect("parses").key, info.key);
        assert!(!info.closing);

        // An IHL > 5 header (options) still finds the ports.
        let mut with_options = vec![0u8; 60];
        with_options[0] = 0x46; // IHL = 6 (24-byte header)
        with_options[2..4].copy_from_slice(&(60u16).to_be_bytes());
        with_options[8] = 64;
        with_options[9] = 6;
        with_options[12..16].copy_from_slice(&[10, 0, 0, 1]);
        with_options[16..20].copy_from_slice(&[10, 0, 0, 2]);
        with_options[24..26].copy_from_slice(&53u16.to_be_bytes());
        with_options[26..28].copy_from_slice(&5353u16.to_be_bytes());
        let info = inspect_ip_packet(&with_options).expect("parses");
        assert_eq!(info.key.src_port, 53);
        assert_eq!(info.key.dst_port, 5353);

        // TCP FIN sets the closing hint without changing the key.
        let fin = tcp_ipv4([10, 0, 0, 1], 44_000, [10, 0, 0, 2], 443, 0x01);
        assert!(inspect_ip_packet(&fin).expect("parses").closing);
    }

    #[test]
    fn fragmented_ipv4_packets_share_port_zero_flow_fifo() {
        let first = {
            let mut p = udp_ipv4([10, 0, 0, 1], 9000, [10, 0, 0, 2], 9001);
            p[6] = 0x20; // MF set, offset 0
            p
        };
        let second = {
            let mut p = udp_ipv4([10, 0, 0, 1], 0, [10, 0, 0, 2], 0);
            p[6] = 0x00; // offset 8/8
            p[7] = 0x08;
            p
        };
        let first_key = inspect_ip_packet(&first).expect("parses").key;
        let second_key = inspect_ip_packet(&second).expect("parses").key;
        assert_eq!(first_key, second_key);
        assert_eq!(first_key.src_port, 0);
        assert_eq!(first_key.dst_port, 0);
    }

    #[test]
    fn flow_priorities_distinguish_dns_icmp_udp_and_tcp() {
        let dns_udp = inspect_ip_packet(&udp_ipv4([10, 0, 0, 1], 53, [10, 0, 0, 2], 9000))
            .expect("parses");
        assert_eq!(
            flow_priority(&dns_udp.key),
            Priority {
                urgency: 1,
                incremental: false
            }
        );

        let quic = inspect_ip_packet(&udp_ipv4([10, 0, 0, 1], 49_999, [10, 0, 0, 2], 443))
            .expect("parses");
        assert_eq!(
            flow_priority(&quic.key),
            Priority {
                urgency: 3,
                incremental: true
            }
        );

        let ping = {
            let mut p = vec![0u8; 28];
            p[0] = 0x45;
            p[8] = 64;
            p[9] = 1; // ICMP
            p[12..16].copy_from_slice(&[10, 0, 0, 1]);
            p[16..20].copy_from_slice(&[10, 0, 0, 2]);
            p[20] = 8; // echo request
            p
        };
        let icmp = inspect_ip_packet(&ping).expect("parses");
        assert_eq!(
            flow_priority(&icmp.key),
            Priority {
                urgency: 2,
                incremental: false
            }
        );

        let web = inspect_ip_packet(&tcp_ipv4([10, 0, 0, 1], 40_000, [10, 0, 0, 2], 443, 0x10))
            .expect("parses");
        assert_eq!(flow_priority(&web.key), Priority::DEFAULT);
        assert_eq!(Priority::DEFAULT.urgency, 3);
        assert!(!Priority::DEFAULT.incremental);
    }

    #[test]
    fn ipv6_parses_extension_headers_fragments_and_truncation_safely() {
        let src = [0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let dst = [0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];

        // Plain TCP.
        let plain = tcp_ipv6(src, 40_000, dst, 443);
        let info = inspect_ip_packet(&plain).expect("parses");
        assert_eq!(info.key.src_port, 40_000);
        assert_eq!(info.key.dst_port, 443);

        // Routing header (type 43) before TCP.
        let mut routed = vec![0u8; 64];
        routed[0] = 0x60;
        routed[4..6].copy_from_slice(&(24u16).to_be_bytes());
        routed[6] = 43; // routing
        routed[7] = 64;
        routed[8..24].copy_from_slice(&src);
        routed[24..40].copy_from_slice(&dst);
        routed[40] = 6; // next header = TCP
        routed[41] = 2; // length = (2+1)*8 = 24 bytes
        routed[48] = 6; // segments left etc; TCP at offset 64? no - at 64
        // TCP begins right after the routing header (offset 64 would exceed the
        // packet), so ports are unreadable and the fallback keeps IPs only.
        let info = inspect_ip_packet(&routed).expect("parses");
        assert_eq!(info.key.src_port, 0);
        assert_eq!(info.key.dst_port, 0);

        // A fragment header with offset != 0 collapses to a port-zero flow.
        let mut fragment = vec![0u8; 56];
        fragment[0] = 0x60;
        fragment[4..6].copy_from_slice(&(16u16).to_be_bytes());
        fragment[6] = 44; // fragment header
        fragment[7] = 64;
        fragment[8..24].copy_from_slice(&src);
        fragment[24..40].copy_from_slice(&dst);
        fragment[40] = 17;
        fragment[42] = 0x00;
        fragment[43] = 0x08; // offset 8, M=0
        let info = inspect_ip_packet(&fragment).expect("parses");
        assert_eq!(info.key.src_port, 0);

        // ESP is opaque.
        let mut esp = vec![0u8; 48];
        esp[0] = 0x60;
        esp[6] = 50;
        esp[7] = 64;
        esp[8..24].copy_from_slice(&src);
        esp[24..40].copy_from_slice(&dst);
        let info = inspect_ip_packet(&esp).expect("parses");
        assert_eq!(info.key.protocol, 50);

        // Truncated base header: None, never a panic.
        assert!(inspect_ip_packet(&plain[..39]).is_none());
    }

    #[test]
    fn malformed_and_truncated_inputs_never_panic() {
        // Deterministic xorshift so the corpus is stable.
        let mut state = 0x1234_5678_9abc_def0u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };

        for length in [0usize, 1, 19, 20, 21, 27, 39, 40, 41, 52, 60, 80, 200] {
            let mut packet = vec![0u8; length];
            for chunk in packet.chunks_mut(8) {
                let value = next().to_le_bytes();
                chunk.copy_from_slice(&value[..chunk.len()]);
            }
            // Force plausible IP versions so every arm is exercised.
            if !packet.is_empty() {
                packet[0] = match length % 3 {
                    0 => 0x40 | (packet[0] & 0x0f),
                    1 => 0x60,
                    _ => packet[0],
                };
            }
            let _ = inspect_ip_packet(&packet);
        }
    }

    #[test]
    fn stream_ids_are_client_bidi_and_never_reused() {
        let now = Instant::now();
        let mut mux = HydraMux::new(generous_limits());

        let mut ids = Vec::new();
        for index in 0..8u16 {
            let packet = udp_ipv4([10, 0, 0, 1], 5000 + index, [10, 0, 0, 2], 6000);
            let info = inspect_ip_packet(&packet).expect("parses");
            let spec = FlowSpec::inner(0, info.key);
            match mux.push_data(spec, ep(51820), packet, false, now) {
                Admission::Queued(id) => ids.push(id),
                other => panic!("unexpected admission: {other:?}"),
            }
        }

        // 0, 4, 8, ... - and the control stream ID never collides.
        for (position, id) in ids.iter().enumerate() {
            assert_eq!(id, &(position as u64 * CLIENT_BIDI_STEP));
            assert_ne!(*id, CONTROL_STREAM_ID);
        }

        // Retire everything, then the same flow keys get fresh IDs.
        let later = now + generous_limits().idle_timeout + Duration::from_secs(1);
        mux.tick(later);
        assert!(mux.is_empty());

        let packet = udp_ipv4([10, 0, 0, 1], 5000, [10, 0, 0, 2], 6000);
        let info = inspect_ip_packet(&packet).expect("parses");
        let spec = FlowSpec::inner(0, info.key);
        assert_eq!(
            mux.push_data(spec, ep(51820), packet, false, later),
            Admission::Queued(8 * CLIENT_BIDI_STEP)
        );
    }

    #[test]
    fn fifo_per_flow_is_preserved_under_mixed_arrival() {
        let now = Instant::now();
        let mut mux = HydraMux::new(generous_limits());

        let flow_a = key_for_udp(5000, 6000);
        let flow_b = key_for_udp(5001, 6001);

        // Interleave datagrams of two flows of different peers; each stream
        // must keep its own arrival order regardless of the interleaving.
        for seq in 0..6u32 {
            let _ = mux.push_data(
                FlowSpec::inner(0, flow_a),
                ep(51820),
                numbered_packet(seq * 2, 64),
                false,
                now,
            );
            let _ = mux.push_data(
                FlowSpec::inner(1, flow_b),
                ep(51821),
                numbered_packet(seq * 2 + 1, 64),
                false,
                now,
            );
        }
        assert_eq!(mux.data_pending_packets(), 12);
        assert_eq!(mux.data_pending_bytes(), 12 * 64);

        let mut seen_a = Vec::new();
        let mut seen_b = Vec::new();
        while let Some(datagram) = mux.pop_next(now) {
            if datagram.endpoint.port() == 51820 {
                seen_a.push(read_seq(&datagram.bytes));
            } else {
                seen_b.push(read_seq(&datagram.bytes));
            }
        }
        assert_eq!(seen_a, (0..12u32).step_by(2).collect::<Vec<_>>());
        assert_eq!(seen_b, (1..12u32).step_by(2).collect::<Vec<_>>());
        assert_eq!(mux.data_pending_bytes(), 0);
        assert!(mux.is_empty());
    }

    #[test]
    fn full_flow_window_blocks_only_that_flow_and_never_control() {
        let mut limits = generous_limits();
        limits.stream_window_packets = 4;
        limits.stream_window_bytes = 1024 * 1024;
        let now = Instant::now();
        let mut mux = HydraMux::new(limits);

        let flow = key_for_udp(5000, 6000);
        let other = key_for_udp(5001, 6001);

        for seq in 0..4u32 {
            assert_eq!(
                mux.push_data(
                    FlowSpec::inner(0, flow),
                    ep(51820),
                    numbered_packet(seq, 64),
                    false,
                    now
                ),
                Admission::Queued(0)
            );
        }
        // The fifth datagram of the saturated flow is refused...
        assert_eq!(
            mux.push_data(
                FlowSpec::inner(0, flow),
                ep(51820),
                numbered_packet(4, 64),
                false,
                now
            ),
            Admission::StreamWindowFull
        );
        // ...but a different flow, and the control stream, keep flowing.
        assert!(matches!(
            mux.push_data(
                FlowSpec::inner(0, other),
                ep(51820),
                numbered_packet(100, 64),
                false,
                now
            ),
            Admission::Queued(_)
        ));
        mux.push_control(ep(51820), vec![numbered_packet(200, 64)]);

        // Dequeue the flow's backlog; the flow accepts new datagrams again.
        let mut drained = 0;
        while mux.pop_next(now).is_some() {
            drained += 1;
        }
        assert_eq!(drained, 6);
        assert_eq!(
            mux.push_data(
                FlowSpec::inner(0, flow),
                ep(51820),
                numbered_packet(5, 64),
                false,
                now
            ),
            Admission::Queued(0)
        );
    }

    #[test]
    fn connection_data_window_bounds_all_data_but_not_control() {
        let mut limits = generous_limits();
        limits.connection_window_packets = 3;
        let now = Instant::now();
        let mut mux = HydraMux::new(limits);

        for seq in 0..3u32 {
            let flow = key_for_udp(5000 + seq as u16, 6000);
            assert!(matches!(
                mux.push_data(
                    FlowSpec::inner(0, flow),
                    ep(51820),
                    numbered_packet(seq, 64),
                    false,
                    now
                ),
                Admission::Queued(_)
            ));
        }
        for seq in 3..5u32 {
            let flow = key_for_udp(5000 + seq as u16, 6000);
            assert_eq!(
                mux.push_data(
                    FlowSpec::inner(0, flow),
                    ep(51820),
                    numbered_packet(seq, 64),
                    false,
                    now
                ),
                Admission::ConnectionWindowFull
            );
        }
        // Control is never subject to the data window.
        mux.push_control(ep(51820), vec![numbered_packet(99, 64)]);
        assert!(matches!(mux.pop_next(now), Some(d) if d.is_control()));
    }

    #[test]
    fn packet_larger_than_stream_window_still_progresses_when_drained() {
        let mut limits = generous_limits();
        limits.stream_window_bytes = 128;
        let now = Instant::now();
        let mut mux = HydraMux::new(limits);

        let flow = key_for_udp(5000, 6000);
        // An empty stream admits a jumbo datagram once.
        assert!(matches!(
            mux.push_data(
                FlowSpec::inner(0, flow),
                ep(51820),
                numbered_packet(1, 256),
                false,
                now
            ),
            Admission::Queued(_)
        ));
        // While that one is pending, nothing else fits.
        assert_eq!(
            mux.push_data(
                FlowSpec::inner(0, flow),
                ep(51820),
                numbered_packet(2, 256),
                false,
                now
            ),
            Admission::StreamWindowFull
        );
        // After it drains, the stream admits again.
        let datagram = mux.pop_next(now).expect("pending datagram");
        assert_eq!(datagram.bytes.len(), 256);
        assert!(matches!(
            mux.push_data(
                FlowSpec::inner(0, flow),
                ep(51820),
                numbered_packet(2, 256),
                false,
                now
            ),
            Admission::Queued(_)
        ));
    }

    #[test]
    fn max_streams_limit_blocks_only_new_flows_and_recovers_after_idle() {
        let mut limits = generous_limits();
        limits.max_streams = 3;
        limits.idle_timeout = Duration::from_secs(10);
        let now = Instant::now();
        let mut mux = HydraMux::new(limits);

        for seq in 0..3u32 {
            let flow = key_for_udp(5000 + seq as u16, 6000);
            assert!(matches!(
                mux.push_data(
                    FlowSpec::inner(0, flow),
                    ep(51820),
                    numbered_packet(seq, 64),
                    false,
                    now
                ),
                Admission::Queued(_)
            ));
        }
        // A fourth flow cannot open...
        let flow = key_for_udp(5100, 6000);
        assert_eq!(
            mux.push_data(
                FlowSpec::inner(0, flow),
                ep(51820),
                numbered_packet(3, 64),
                false,
                now
            ),
            Admission::StreamLimit
        );
        // ...but existing flows still admit.
        assert!(matches!(
            mux.push_data(
                FlowSpec::inner(0, key_for_udp(5000, 6000)),
                ep(51820),
                numbered_packet(100, 64),
                false,
                now
            ),
            Admission::Queued(_)
        ));

        // Idleness retires all three, and the flow opens then.
        let later = now + Duration::from_secs(11);
        mux.tick(later);
        assert!(matches!(
            mux.push_data(
                FlowSpec::inner(0, flow),
                ep(51820),
                numbered_packet(3, 64),
                false,
                later
            ),
            Admission::Queued(_)
        ));
    }

    #[test]
    fn higher_urgency_gets_weighted_share_without_starving_low_urgency() {
        let now = Instant::now();
        let mut mux = HydraMux::new(generous_limits());

        // One bulk urgency-7 flow and one latency-critical urgency-0 flow,
        // both fed a long backlog.
        let bulk = key_for_udp(5000, 6000);
        let mut spec = FlowSpec::inner(0, bulk);
        spec.priority = Priority {
            urgency: 7,
            incremental: true,
        };
        for seq in 0..200u32 {
            let _ = mux.push_data(spec, ep(51820), numbered_packet(seq, 1400), false, now);
        }
        let critical = key_for_udp(5001, 6001);
        let mut spec = FlowSpec::inner(0, critical);
        spec.priority = Priority {
            urgency: 0,
            incremental: false,
        };
        for seq in 0..200u32 {
            let _ = mux.push_data(spec, ep(51820), numbered_packet(1000 + seq, 1400), false, now);
        }

        let mut critical_count = 0usize;
        let mut bulk_count = 0usize;
        let mut head_critical = 0usize;
        for position in 0..400usize {
            let datagram = mux.pop_next(now).expect("backlog present");
            let critical = read_seq(&datagram.bytes) >= 1000;
            if critical {
                critical_count += 1;
                if position < 22 {
                    head_critical += 1;
                }
            } else {
                bulk_count += 1;
            }
        }

        // Band 0's quantum (8 * 2048 bytes) covers eleven 1400-byte datagrams
        // per turn while band 7's (1 * 2048) covers one, so the head of the
        // schedule is almost entirely urgency-0 traffic - and both flows
        // still drain completely, so nobody starves.
        assert_eq!(critical_count, 200);
        assert_eq!(bulk_count, 200);
        assert!(
            head_critical >= 20,
            "urgency-0 traffic must lead the schedule, head share {head_critical}/22"
        );
    }

    #[test]
    fn urgency_zero_precedes_lower_urgency_inserted_earlier_and_all_bands_progress() {
        let now = Instant::now();
        let mut mux = HydraMux::new(generous_limits());

        let low = key_for_udp(5000, 6000);
        let mut spec = FlowSpec::inner(0, low);
        spec.priority = Priority {
            urgency: 5,
            incremental: false,
        };
        for seq in 0..4u32 {
            let _ = mux.push_data(spec, ep(51820), numbered_packet(seq, 64), false, now);
        }
        // The urgency-0 flow arrives late but must lead the schedule.
        let high = key_for_udp(5001, 6001);
        let mut spec = FlowSpec::inner(0, high);
        spec.priority = Priority {
            urgency: 0,
            incremental: false,
        };
        for seq in 0..4u32 {
            let _ = mux.push_data(spec, ep(51820), numbered_packet(100 + seq, 64), false, now);
        }

        let mut first_low_position = None;
        for position in 0..8usize {
            let datagram = mux.pop_next(now).expect("backlog present");
            let seq = read_seq(&datagram.bytes) as usize;
            if seq < 100 && first_low_position.is_none() {
                first_low_position = Some(position);
            }
        }
        // urgency-0's first turn (8*2048 bytes) covers all of its 64-byte
        // datagrams before band 5 gets its first turn.
        assert!(first_low_position.is_some_and(|position| position >= 4));
    }

    #[test]
    fn incremental_streams_share_round_robin_and_non_incremental_walk_stream_ids() {
        let now = Instant::now();
        let mut mux = HydraMux::new(generous_limits());

        for index in 0..3u16 {
            let flow = key_for_udp(5000 + index, 6000);
            let mut spec = FlowSpec::inner(0, flow);
            spec.priority = Priority {
                urgency: 3,
                incremental: true,
            };
            let _ = mux.push_data(
                spec,
                ep(51820),
                numbered_packet(index as u32, 64),
                false,
                now,
            );
            let _ = mux.push_data(
                spec,
                ep(51820),
                numbered_packet(100 + index as u32, 64),
                false,
                now,
            );
        }
        let non_incremental = key_for_udp(5100, 6000);
        let mut spec = FlowSpec::inner(0, non_incremental);
        spec.priority = Priority {
            urgency: 3,
            incremental: false,
        };
        let _ = mux.push_data(spec, ep(51820), numbered_packet(9, 64), false, now);
        let _ = mux.push_data(spec, ep(51820), numbered_packet(10, 64), false, now);

        // Inside one urgency band the two groups alternate their turns, so
        // no stream hogs the band: every one of the four streams ends up
        // with exactly its two datagrams served.
        let mut served: HashMap<StreamId, usize> = HashMap::new();
        let mut last_stream = None;
        let mut max_consecutive = 0usize;
        let mut consecutive = 0usize;
        while let Some(datagram) = mux.pop_next(now) {
            let visits = served.entry(datagram.stream_id).or_insert(0);
            *visits += 1;
            if last_stream == Some(datagram.stream_id) {
                consecutive += 1;
            } else {
                consecutive = 1;
            }
            max_consecutive = max_consecutive.max(consecutive);
            last_stream = Some(datagram.stream_id);
        }
        let counts: Vec<usize> = served.values().copied().collect();
        assert_eq!(counts.len(), 4, "all four streams served");
        assert!(
            counts.iter().all(|count| *count == 2),
            "fair share per stream, got {counts:?}"
        );
        assert!(
            max_consecutive <= 2,
            "no stream may hog the band, max consecutive {max_consecutive}"
        );
    }

    #[test]
    fn stream_priority_is_fixed_on_open_and_default_mapping_applies() {
        let now = Instant::now();
        let mut mux = HydraMux::new(generous_limits());

        // First datagram is DNS-over-TCP (urgency 1); the flow keeps that
        // priority for later bulk datagrams of the same 5-tuple.
        let dns = tcp_ipv4([10, 0, 0, 1], 40_000, [10, 0, 0, 2], 53, 0x10);
        let info = inspect_ip_packet(&dns).expect("parses");
        assert!(matches!(
            mux.push_data(FlowSpec::inner(0, info.key), ep(51820), dns, false, now),
            Admission::Queued(0)
        ));
        let bulk = tcp_ipv4([10, 0, 0, 1], 40_000, [10, 0, 0, 2], 53, 0x10);
        assert!(matches!(
            mux.push_data(
                FlowSpec::inner(0, info.key),
                ep(51820),
                bulk,
                false,
                now
            ),
            Admission::Queued(0)
        ));
        let stream = mux.streams.get(&0).expect("stream open");
        assert_eq!(stream.priority.urgency, 1);
    }

    #[test]
    fn idle_timeout_evicts_unseen_streams_and_preserves_active_ones() {
        let limits = generous_limits();
        let now = Instant::now();
        let mut mux = HydraMux::new(limits);

        let idle = key_for_udp(5000, 6000);
        let active = key_for_udp(5001, 6001);
        let _ = mux.push_data(
            FlowSpec::inner(0, idle),
            ep(51820),
            numbered_packet(1, 64),
            false,
            now,
        );
        let _ = mux.push_data(
            FlowSpec::inner(0, active),
            ep(51820),
            numbered_packet(2, 64),
            false,
            now,
        );

        // Touch the active flow just before the tick.
        let later = now + limits.idle_timeout - Duration::from_secs(1);
        let _ = mux.push_data(
            FlowSpec::inner(0, active),
            ep(51820),
            numbered_packet(3, 64),
            false,
            later,
        );

        let after = later + Duration::from_secs(2);
        mux.tick(after);
        assert_eq!(mux.streams.len(), 1, "only the touched flow survives");
        assert!(mux.by_flow.get(&(0, FlowId::Inner(idle))).is_none());
        assert!(mux.by_flow.get(&(0, FlowId::Inner(active))).is_some());
    }

    #[test]
    fn fin_closing_hint_does_not_block_subsequent_packets_on_flow() {
        let limits = HydraLimits {
            idle_timeout: Duration::from_secs(60),
            closing_idle_timeout: Duration::from_secs(5),
            ..generous_limits()
        };
        let now = Instant::now();
        let mut mux = HydraMux::new(limits);

        let fin = tcp_ipv4([10, 0, 0, 1], 5000, [10, 0, 0, 2], 6000, 0x01);
        let info = inspect_ip_packet(&fin).expect("parses");
        assert!(info.closing);
        assert!(matches!(
            mux.push_data(FlowSpec::inner(0, info.key), ep(51820), fin, true, now),
            Admission::Queued(0)
        ));
        // A late ACK of the closing flow is still admitted.
        let ack = tcp_ipv4([10, 0, 0, 1], 5000, [10, 0, 0, 2], 6000, 0x10);
        assert!(matches!(
            mux.push_data(
                FlowSpec::inner(0, info.key),
                ep(51820),
                ack,
                false,
                now
            ),
            Admission::Queued(0)
        ));

        // And the stream retires on the shorter closing timeout.
        let later = now + Duration::from_secs(6);
        mux.tick(later);
        assert!(mux.by_flow.get(&(0, FlowId::Inner(info.key))).is_none());
    }

    #[test]
    fn goaway_begin_drain_refuses_new_flows_but_serves_existing_and_control() {
        let now = Instant::now();
        let mut mux = HydraMux::new(generous_limits());

        let existing = key_for_udp(5000, 6000);
        assert!(matches!(
            mux.push_data(
                FlowSpec::inner(0, existing),
                ep(51820),
                numbered_packet(1, 64),
                false,
                now
            ),
            Admission::Queued(_)
        ));
        mux.push_control(ep(51820), vec![numbered_packet(9, 64)]);

        mux.begin_drain();
        let fresh = key_for_udp(5100, 6000);
        assert_eq!(
            mux.push_data(
                FlowSpec::inner(0, fresh),
                ep(51820),
                numbered_packet(2, 64),
                false,
                now
            ),
            Admission::Draining
        );
        // The pre-existing stream still accepts and serves.
        assert!(matches!(
            mux.push_data(
                FlowSpec::inner(0, existing),
                ep(51820),
                numbered_packet(3, 64),
                false,
                now
            ),
            Admission::Queued(_)
        ));

        let mut saw_control = false;
        let mut drained = 0;
        while let Some(datagram) = mux.pop_next(now) {
            drained += 1;
            saw_control |= datagram.is_control();
        }
        assert!(saw_control);
        assert_eq!(drained, 3);
    }

    #[test]
    fn control_window_is_bounded_independently() {
        let mut limits = generous_limits();
        limits.control_window_packets = 2;
        let mut mux = HydraMux::new(limits);

        mux.push_control(ep(51820), (0..4u32).map(|seq| numbered_packet(seq, 64)));
        assert_eq!(mux.control_queue.len(), 2);
    }

    #[test]
    fn fallback_flow_spec_groups_per_peer_and_tracks_endpoint() {
        let now = Instant::now();
        let mut mux = HydraMux::new(generous_limits());

        let spec = FlowSpec::fallback(
            7,
            Priority {
                urgency: 3,
                incremental: true,
            },
        );
        let _ = mux.push_data(spec, ep(51820), numbered_packet(1, 64), false, now);
        let _ = mux.push_data(spec, ep(51821), numbered_packet(2, 64), false, now);

        // Same (peer, Drain) key: one stream, two datagrams, FIFO order, and
        // each datagram keeps its own endpoint.
        assert_eq!(mux.data_pending_packets(), 2);
        let first = mux.pop_next(now).expect("queued");
        let second = mux.pop_next(now).expect("queued");
        assert_eq!(first.endpoint.port(), 51820);
        assert_eq!(second.endpoint.port(), 51821);
        assert_eq!(read_seq(&first.bytes), 1);
        assert_eq!(read_seq(&second.bytes), 2);
        assert!(first.stream_id != CONTROL_STREAM_ID);
        assert_eq!(first.stream_id, second.stream_id);
    }

    /// 150,000 randomized mixed operations with full invariant checks: the
    /// scheduler must drain cleanly whatever the producer interleaving was.
    #[test]
    fn randomized_mixed_operations_preserve_all_invariants_and_drain_cleanly() {
        let mut limits = generous_limits();
        limits.max_streams = 64;
        limits.stream_window_packets = 32;
        limits.connection_window_packets = 512;
        let mut mux = HydraMux::new(limits);

        let mut state = 0xfeed_beef_cafe_f00du64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };

        let mut now = Instant::now();
        let mut drained = 0usize;
        for round in 0..150_000u64 {
            now += Duration::from_millis(next() % 5);
            match next() % 10 {
                0..=6 => {
                    let peer = (next() % 4) as usize;
                    let flow = FlowId::Inner(key_for_udp(
                        5000 + (next() % 32) as u16,
                        6000 + (next() % 32) as u16,
                    ));
                    if next() % 8 == 0 {
                        let spec = FlowSpec::fallback(peer, Priority::DEFAULT);
                        let _ = mux.push_data(
                            spec,
                            ep(51820),
                            numbered_packet(round as u32, 64),
                            false,
                            now,
                        );
                    } else {
                        let spec = FlowSpec {
                            peer_index: peer,
                            flow,
                            priority: Priority {
                                urgency: (next() % 8) as u8,
                                incremental: next() % 2 == 0,
                            },
                        };
                        let _ = mux.push_data(
                            spec,
                            ep(51820),
                            numbered_packet(round as u32, 64),
                            false,
                            now,
                        );
                    }
                }
                7 => {
                    mux.push_control(ep(51820), vec![numbered_packet(round as u32, 64)]);
                }
                8 => {
                    if mux.pop_next(now).is_some() {
                        drained += 1;
                    }
                }
                _ => {
                    if round % 997 == 0 {
                        mux.tick(now);
                    }
                }
            }
            if round % 5_000 == 0 {
                assert_consistent(&mux);
            }
        }
        assert_consistent(&mux);

        // Everything must drain, control first.
        let mut saw_control = false;
        while let Some(datagram) = mux.pop_next(now) {
            if datagram.is_control() {
                saw_control = true;
            }
            drained += 1;
        }
        assert!(saw_control);
        assert_consistent(&mux);
        assert!(mux.is_empty());
        assert!(drained > 0);
    }
}
