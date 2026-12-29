//! HYDRA: HTTP/3-like stream multiplexing over one AmneziaWG peer session.
//!
//! HYDRA is the layer between the plaintext tunnel payload and WireGuard
//! encryption: TUN IP packets (optionally WPACK-compressed, see
//! `crate::wpack`) enter as *messages* on independent *streams*, and HYDRA
//! packs frames from many streams into one datagram that the engine then
//! hands to `Tunn::encapsulate` as a single transport packet. One HYDRA
//! datagram on the wire is therefore one WireGuard transport packet, which
//! coalesces whole bursts of small IP packets behind a single AEAD tag
//! instead of paying the transport header per IP packet. That coalescing is
//! what replaced the old syscall-level UDP batching in `engine.rs`: batching
//! now happens here, before encryption, where it also saves WireGuard
//! overhead, and the socket path is a plain per-datagram `send_to`.
//!
//! ## What is borrowed from HTTP/3 / QUIC, and what is adapted
//!
//! - **Frames** (RFC 9114 §7.2): every frame is `Type (varint), Length
//!   (varint), Payload`. DATA carries stream data; SETTINGS, GOAWAY and
//!   WINDOW_UPDATE are connection control, the HYDRA analogue of frames
//!   HTTP/3 puts on its control stream (§4.2, §7.2.4). Any frame may be
//!   packed into any datagram, from any stream — the analogue of QUIC packet
//!   coalescing (RFC 9000 §12.2).
//! - **Streams** (RFC 9000 §2): independent bytestream-ish channels opened
//!   per flow. HYDRA streams are unidirectional (TUN-originated), so ids
//!   step by 4 from the client-bidi space `0b00`; `0b10`/`0b11` stay
//!   reserved for future unidirectional/control streams. Loss of one
//!   stream's fragment never blocks another stream — the anti-head-of-line
//!   property HTTP/3 exists for (RFC 9114 §1).
//! - **Flow control** (RFC 9000 §4): a connection window plus a per-stream
//!   window, both advertised as absolute credit (`WINDOW_UPDATE` ≈
//!   MAX_DATA, `MAX_STREAM_DATA` ≈ MAX_STREAM_DATA). Senders must not
//!   exceed credit; receivers re-advertise as they consume.
//! - **Varints** (RFC 9000 §16): 2-bit length prefix, 6/14/30/62-bit values.
//!
//! The one deliberate deviation from QUIC is reliability. QUIC streams are
//! reliable and retransmit, so a receiver can wait forever for a hole to
//! fill. HYDRA runs over WireGuard/UDP, which drops whole transport packets
//! and never retransmits data. A HYDRA message is therefore delivered only
//! when every fragment arrived; a lost fragment abandons that one message
//! (the next message on the stream, and every other stream, still flows),
//! which is the unreliable-datagram semantics of RFC 9221 / WebTransport
//! grafted onto stream framing. Upper layers (TCP) already retransmit.
//!
//! ## Datagram header shim
//!
//! The 20-byte HYDRA header is deliberately shaped like a minimal IPv4
//! header (`0x45`, total-length field = datagram length): `awgtun`'s
//! `validate_decapsulated_packet` only releases transport payloads whose
//! first bytes look like an IP packet to the TUN, so a HYDRA datagram
//! starting any other way would be silently dropped by an unmodified
//! `Tunn`. Bytes 12..16 carry the `HYDR` magic instead of a source address
//! and byte 9 carries 253 (experimental) instead of a protocol; the engine
//! ignores the address `Tunn` reports and does its AllowedIPs check on the
//! real IP source after demultiplexing. A stock AmneziaWG peer without
//! HYDRA would hand these bytes to its TUN as protocol-253 packets and drop
//! them, so HYDRA must be enabled on both ends (see `config.rs`).

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// QUIC stream id (RFC 9000 §2.1): the two low bits encode initiator and
/// directionality. HYDRA only allocates the client-initiated bidirectional
/// space (`0b00`), stepping by 4; the values are otherwise opaque here.
pub(crate) type StreamId = u64;

// HTTP/3 frame type registry analogues (RFC 9114 §7.2.1). The numbers are
// kept close to HTTP/3 where a counterpart exists.
const FRAME_DATA: u64 = 0x00;
const FRAME_SETTINGS: u64 = 0x04;
const FRAME_GOAWAY: u64 = 0x07;
const FRAME_WINDOW_UPDATE: u64 = 0x08;
const FRAME_MAX_STREAM_DATA: u64 = 0x09;
const FRAME_PING: u64 = 0x0a;
const FRAME_RESET_STREAM: u64 = 0x0b;

/// DATA frame flag: the fragment carries the last bytes of the message.
const DATA_FLAG_FIN: u64 = 0x1;

// HYDRA SETTINGS identifiers (own registry; cf. RFC 9114 §7.2.4.1).
const SETTINGS_VERSION: u64 = 0x01;
const SETTINGS_MAX_DATAGRAM_SIZE: u64 = 0x02;
const SETTINGS_INITIAL_STREAM_WINDOW: u64 = 0x03;
const SETTINGS_INITIAL_CONNECTION_WINDOW: u64 = 0x04;
const SETTINGS_MAX_STREAMS: u64 = 0x05;
const SETTINGS_WPACK_ENABLED: u64 = 0x06;

pub(crate) const HYDRA_VERSION: u64 = 1;
/// Advertised per-stream credit at connection start (bytes of DATA payload).
pub(crate) const INITIAL_STREAM_WINDOW: u64 = 64 * 1024;
/// Advertised connection-wide credit at connection start.
pub(crate) const INITIAL_CONNECTION_WINDOW: u64 = 256 * 1024;
/// Hard cap on queued (unsent) message bytes per peer. Past this, new
/// messages are dropped rather than queued — TUN traffic is lossy by
/// nature and an unbounded queue would only trade drops for latency.
const MAX_QUEUED_BYTES: usize = 512 * 1024;
/// Hard cap on reassembly buffering at the receiver.
const MAX_REASSEMBLY_BYTES: usize = 1024 * 1024;
/// Concurrent streams tracked per peer before idle ones are evicted.
const MAX_STREAMS: usize = 256;
/// Fixed datagram header size (see the module docs for its IPv4 shape).
pub(crate) const DATAGRAM_HEADER_SIZE: usize = 20;
const PROTOCOL_EXPERIMENTAL: u8 = 253;
const MAGIC: &[u8; 4] = b"HYDR";

/// The 5-tuple-ish key a TUN packet is assigned a stream by. ICMP has no
/// ports; they are zero, which is fine because the type/code are stable
/// enough for stream-affinity purposes (ordering, not routing).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct FlowKey {
    src: IpAddr,
    dst: IpAddr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
}

fn ports_at(packet: &[u8], offset: usize, protocol: u8) -> (u16, u16) {
    if (protocol == 6 || protocol == 17) && packet.len() >= offset + 4 {
        let sport = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
        let dport = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
        (sport, dport)
    } else {
        (0, 0)
    }
}

/// Extract the flow key of a TUN IP packet, or `None` when the packet is
/// not a parseable IPv4/IPv6 packet (the engine then uses a fresh stream).
pub(crate) fn flow_key(packet: &[u8]) -> Option<FlowKey> {
    match packet.first()? >> 4 {
        4 => {
            let ihl = ((*packet.first()? & 0x0f) as usize) * 4;
            if ihl < 20 || packet.len() < ihl {
                return None;
            }
            let protocol = packet[9];
            let (src_port, dst_port) = ports_at(packet, ihl, protocol);
            Some(FlowKey {
                src: IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&packet[12..16]).ok()?)),
                dst: IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&packet[16..20]).ok()?)),
                protocol,
                src_port,
                dst_port,
            })
        }
        6 => {
            if packet.len() < 40 {
                return None;
            }
            // Extension headers are not walked: the next-header byte is a
            // stable-enough affinity key and ports stay zero behind them.
            let protocol = packet[6];
            let (src_port, dst_port) = ports_at(packet, 40, protocol);
            Some(FlowKey {
                src: IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).ok()?)),
                dst: IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).ok()?)),
                protocol,
                src_port,
                dst_port,
            })
        }
        _ => None,
    }
}

/// Scheduling priority of a TUN packet: 0 is most urgent. This is a local
/// heuristic in the spirit of RFC 9218 extensible priorities — latency
/// sensitive control traffic first, bulk data last — and never leaves the
/// machine. Within one priority, streams are served round-robin.
pub(crate) fn packet_priority(packet: &[u8]) -> u8 {
    let Some(key) = flow_key(packet) else {
        return 3;
    };
    match key.protocol {
        1 | 58 => 0,
        17 if key.src_port == 53 || key.dst_port == 53 => 0,
        6 => {
            let l4 = if key.src.is_ipv4() {
                ((packet[0] & 0x0f) as usize) * 4
            } else {
                40
            };
            let flags = packet.get(l4 + 13).copied().unwrap_or(0);
            if flags & 0x02 != 0 && flags & 0x10 == 0 {
                0 // SYN: handshake latency dominates everything else
            } else if flags & 0x10 != 0 && flags & 0x07 == 0 {
                1 // bare ACK: tiny, and the peer is waiting on it
            } else {
                2
            }
        }
        17 if key.src_port == 443 || key.dst_port == 443 => 1,
        17 => 2,
        _ => 3,
    }
}

/// QUIC varint encoding (RFC 9000 §16): the two most significant bits of
/// the first byte select a 1/2/4/8-byte encoding of 6/14/30/62 bits.
pub(crate) fn encode_varint(out: &mut Vec<u8>, value: u64) {
    if value < 64 {
        out.push(value as u8);
    } else if value < 16_384 {
        out.extend_from_slice(&((value as u16 | 0x4000).to_be_bytes()));
    } else if value < (1 << 30) {
        out.extend_from_slice(&((value as u32 | 0x8000_0000).to_be_bytes()));
    } else {
        out.extend_from_slice(&(value | 0xc000_0000_0000_0000).to_be_bytes());
    }
}

fn varint_len(value: u64) -> usize {
    if value < 64 {
        1
    } else if value < 16_384 {
        2
    } else if value < (1 << 30) {
        4
    } else {
        8
    }
}

/// Decode a QUIC varint at `offset`, advancing it past the encoding.
/// Returns `None` on truncation; values are capped at 62 bits by format.
pub(crate) fn decode_varint(input: &[u8], offset: &mut usize) -> Option<u64> {
    let first = *input.get(*offset)?;
    let len = 1usize << (first >> 6);
    if input.len() < *offset + len {
        return None;
    }
    let mut value = u64::from(first & 0x3f);
    for i in 1..len {
        value = (value << 8) | u64::from(input[*offset + i]);
    }
    *offset += len;
    Some(value)
}

/// Length-prefixed frame: type varint, length varint, payload.
fn encode_frame(out: &mut Vec<u8>, frame_type: u64, payload: &[u8]) {
    encode_varint(out, frame_type);
    encode_varint(out, payload.len() as u64);
    out.extend_from_slice(payload);
}

/// RFC 1071 internet checksum over a 20-byte header whose checksum field
/// has been zeroed by the caller.
fn header_checksum(header: &[u8]) -> u16 {
    debug_assert_eq!(header.len(), DATAGRAM_HEADER_SIZE);
    let mut sum: u32 = 0;
    for chunk in header.chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// One fully reassembled message delivered by the demultiplexer.
pub(crate) struct CompletedMessage {
    pub stream_id: StreamId,
    pub msg_seq: u64,
    pub data: Vec<u8>,
}

struct PartialTx {
    msg_seq: u64,
    offset: u64,
    data: Vec<u8>,
}

struct StreamTx {
    priority: u8,
    queue: VecDeque<(u64, Vec<u8>)>,
    partial: Option<PartialTx>,
    next_msg_seq: u64,
    /// Total DATA payload bytes sent on this stream (window accounting).
    send_offset: u64,
    /// Advertised credit: absolute send offset this stream may reach.
    window: u64,
}

impl StreamTx {
    fn new(window: u64) -> Self {
        Self {
            priority: 3,
            queue: VecDeque::new(),
            partial: None,
            next_msg_seq: 0,
            send_offset: 0,
            window,
        }
    }

    fn has_pending(&self) -> bool {
        self.partial.is_some() || !self.queue.is_empty()
    }
}

struct PartialRx {
    chunks: BTreeMap<u64, Vec<u8>>,
    fin_total: Option<u64>,
    buffered: usize,
}

#[derive(Clone, Copy)]
enum OutFrame {
    WindowUpdate(u64),
    MaxStreamData(StreamId, u64),
    Goaway(u64),
    Ping(u64),
}

/// One end of a HYDRA connection to a peer: multiplexer for outbound
/// TUN payload and demultiplexer for inbound transport payload, plus the
/// flow-control state machine between them. Both peers run one instance
/// per WireGuard peer; messages pushed here are already (optionally
/// WPACK-compressed) tunnel payloads, datagrams drained here are fed to
/// `Tunn::encapsulate` verbatim.
pub(crate) struct HydraEndpoint {
    connection_id: u32,
    max_datagram_size: usize,
    wpack_enabled: bool,
    stream_window: u64,
    connection_window: u64,

    // Send side.
    streams: HashMap<StreamId, StreamTx>,
    flow_streams: HashMap<FlowKey, StreamId>,
    next_stream_id: StreamId,
    conn_send_offset: u64,
    conn_window: u64,
    peer_initial_stream_window: u64,
    peer_max_datagram_size: Option<usize>,
    settings_pending: bool,
    goaway_pending: Option<u64>,
    goaway_received: Option<u64>,
    ping_pending: bool,
    ping_counter: u64,
    tx_datagram_seq: u16,
    last_served: Option<StreamId>,
    queued_bytes: usize,

    // Receive side.
    partial_rx: HashMap<(StreamId, u64), PartialRx>,
    rx_buffered_bytes: usize,
    highest_delivered: HashMap<StreamId, u64>,
    rx_conn_consumed: u64,
    rx_conn_advertised: u64,
    rx_stream_consumed: HashMap<StreamId, u64>,
    rx_stream_advertised: HashMap<StreamId, u64>,
    outbox: VecDeque<OutFrame>,

    // Diagnostics surfaced through the engine's logs/tests.
    peer_settings: HashMap<u64, u64>,
    settings_mismatch: bool,
    dropped_messages: u64,
    bad_datagrams: u64,
    delivered_messages: u64,
    datagrams_sent: u64,
}

impl HydraEndpoint {
    pub(crate) fn new(
        connection_id: u32,
        max_datagram_size: usize,
        wpack_enabled: bool,
    ) -> Self {
        Self::with_windows(
            connection_id,
            max_datagram_size,
            wpack_enabled,
            INITIAL_STREAM_WINDOW,
            INITIAL_CONNECTION_WINDOW,
        )
    }

    pub(crate) fn with_windows(
        connection_id: u32,
        max_datagram_size: usize,
        wpack_enabled: bool,
        stream_window: u64,
        connection_window: u64,
    ) -> Self {
        Self {
            connection_id,
            // The total-length field is 16 bits and a frame must always fit.
            max_datagram_size: max_datagram_size.clamp(96, u16::MAX as usize),
            wpack_enabled,
            stream_window,
            connection_window,
            streams: HashMap::new(),
            flow_streams: HashMap::new(),
            next_stream_id: 0,
            conn_send_offset: 0,
            conn_window: connection_window,
            peer_initial_stream_window: stream_window,
            peer_max_datagram_size: None,
            settings_pending: true,
            goaway_pending: None,
            goaway_received: None,
            ping_pending: false,
            ping_counter: 0,
            tx_datagram_seq: 0,
            last_served: None,
            queued_bytes: 0,
            partial_rx: HashMap::new(),
            rx_buffered_bytes: 0,
            highest_delivered: HashMap::new(),
            rx_conn_consumed: 0,
            rx_conn_advertised: connection_window,
            rx_stream_consumed: HashMap::new(),
            rx_stream_advertised: HashMap::new(),
            outbox: VecDeque::new(),
            peer_settings: HashMap::new(),
            settings_mismatch: false,
            dropped_messages: 0,
            bad_datagrams: 0,
            delivered_messages: 0,
            datagrams_sent: 0,
        }
    }

    fn effective_max_datagram(&self) -> usize {
        self.peer_max_datagram_size
            .unwrap_or(self.max_datagram_size)
            .min(self.max_datagram_size)
            .max(DATAGRAM_HEADER_SIZE + 32)
    }

    /// Stream (and scheduling priority) for one TUN packet: packets of one
    /// flow share a stream so their messages stay ordered relative to each
    /// other, while different flows interleave freely.
    pub(crate) fn stream_for_packet(&mut self, packet: &[u8]) -> (StreamId, u8) {
        let priority = packet_priority(packet);
        let stream_id = match flow_key(packet) {
            Some(key) => self.stream_for_flow(key),
            None => self.alloc_stream(),
        };
        if let Some(stream) = self.streams.get_mut(&stream_id) {
            stream.priority = stream.priority.min(priority);
        }
        (stream_id, priority)
    }

    fn stream_for_flow(&mut self, key: FlowKey) -> StreamId {
        if let Some(id) = self.flow_streams.get(&key) {
            return *id;
        }
        if self.flow_streams.len() >= MAX_STREAMS {
            // Evict one idle flow's mapping + stream state (queued data, if
            // any, is for a flow the peer has not sent on for a long time;
            // dropping it is the same loss a full queue would cause).
            let evict = self
                .flow_streams
                .iter()
                .find(|(_, id)| {
                    self.streams
                        .get(id)
                        .is_some_and(|stream| !stream.has_pending())
                })
                .map(|(key, _)| *key);
            if let Some(key) = evict {
                if let Some(id) = self.flow_streams.remove(&key) {
                    self.streams.remove(&id);
                }
            }
        }
        let id = self.next_stream_id;
        self.next_stream_id = id.checked_add(4).unwrap_or(StreamId::MAX - 3);
        self.flow_streams.insert(key, id);
        self.streams
            .entry(id)
            .or_insert_with(|| StreamTx::new(self.peer_initial_stream_window));
        id
    }

    fn alloc_stream(&mut self) -> StreamId {
        let id = self.next_stream_id;
        self.next_stream_id = id.checked_add(4).unwrap_or(StreamId::MAX - 3);
        self.streams
            .entry(id)
            .or_insert_with(|| StreamTx::new(self.peer_initial_stream_window));
        id
    }

    /// Queue one complete message for transmission. Returns `false` when
    /// the message was dropped: past GOAWAY, or over the queue cap.
    pub(crate) fn push_message(&mut self, stream_id: StreamId, data: Vec<u8>) -> bool {
        if self
            .goaway_received
            .is_some_and(|last| stream_id > last && !self.streams.contains_key(&stream_id))
        {
            self.dropped_messages += 1;
            return false;
        }
        if self.queued_bytes + data.len() > MAX_QUEUED_BYTES {
            self.dropped_messages += 1;
            return false;
        }
        let stream = self
            .streams
            .entry(stream_id)
            .or_insert_with(|| StreamTx::new(self.peer_initial_stream_window));
        let seq = stream.next_msg_seq;
        stream.next_msg_seq += 1;
        self.queued_bytes += data.len();
        stream.queue.push_back((seq, data));
        true
    }

    /// Queue a graceful-shutdown GOAWAY (`last_stream_id` is the last stream
    /// the peer will process; streams above it are refused from now on).
    pub(crate) fn goaway(&mut self, last_stream_id: u64) {
        self.goaway_pending = Some(last_stream_id);
    }

    /// Queue a PING control frame for the next drained datagram.
    pub(crate) fn queue_ping(&mut self) {
        self.ping_pending = true;
    }

    pub(crate) fn dropped_messages(&self) -> u64 {
        self.dropped_messages
    }

    pub(crate) fn bad_datagrams(&self) -> u64 {
        self.bad_datagrams
    }

    pub(crate) fn delivered_messages(&self) -> u64 {
        self.delivered_messages
    }

    pub(crate) fn datagrams_sent(&self) -> u64 {
        self.datagrams_sent
    }

    pub(crate) fn settings_mismatch(&self) -> bool {
        self.settings_mismatch
    }

    pub(crate) fn peer_setting(&self, id: u64) -> Option<u64> {
        self.peer_settings.get(&id).copied()
    }

    /// Drain every datagram that can be built right now: each contains a
    /// maximal coalescing of ready frames (control first, then DATA by
    /// strict priority / round-robin within a priority, per-stream and
    /// connection credit permitting). Empty when nothing is queued, no
    /// window is outstanding and no control frame is pending.
    pub(crate) fn drain_datagrams(&mut self) -> Vec<Vec<u8>> {
        let mut datagrams = Vec::new();
        loop {
            let budget = self
                .effective_max_datagram()
                .saturating_sub(DATAGRAM_HEADER_SIZE);
            if budget == 0 {
                break;
            }
            let mut body: Vec<u8> = Vec::new();
            let mut frame_count: u64 = 0;
            let mut priority: u8 = 3;

            if self.settings_pending {
                let frame = self.settings_frame();
                if body.len() + frame.len() <= budget {
                    body.extend_from_slice(&frame);
                    frame_count += 1;
                    self.settings_pending = false;
                }
            }
            while let Some(frame) = self.outbox.front().copied() {
                let encoded = encode_control_frame(frame);
                if frame_count > 0 && body.len() + encoded.len() > budget {
                    break;
                }
                body.extend_from_slice(&encoded);
                self.outbox.pop_front();
                frame_count += 1;
            }
            if let Some(last) = self.goaway_pending {
                let mut payload = Vec::new();
                encode_varint(&mut payload, last);
                let mut frame = Vec::new();
                encode_frame(&mut frame, FRAME_GOAWAY, &payload);
                if frame_count == 0 || body.len() + frame.len() <= budget {
                    body.extend_from_slice(&frame);
                    frame_count += 1;
                    self.goaway_pending = None;
                }
            }
            if self.ping_pending {
                self.ping_pending = false;
                self.ping_counter += 1;
                let mut frame = Vec::new();
                encode_frame(&mut frame, FRAME_PING, &self.ping_counter.to_be_bytes());
                if frame_count == 0 || body.len() + frame.len() <= budget {
                    body.extend_from_slice(&frame);
                    frame_count += 1;
                } else {
                    self.ping_pending = true;
                }
            }

            while body.len() < budget {
                let Some(stream_id) = self.pick_stream() else {
                    break;
                };
                let remaining = budget - body.len();
                let Some((seq, offset, fin, fragment, stream_priority)) =
                    self.next_fragment(stream_id, remaining)
                else {
                    break;
                };
                let _ = stream_priority;
                let mut payload = Vec::new();
                encode_varint(&mut payload, stream_id);
                encode_varint(&mut payload, seq);
                encode_varint(&mut payload, offset);
                encode_varint(&mut payload, if fin { DATA_FLAG_FIN } else { 0 });
                payload.extend_from_slice(&fragment);
                let mut frame = Vec::new();
                encode_frame(&mut frame, FRAME_DATA, &payload);
                debug_assert!(body.len() + frame.len() <= budget);
                priority = priority.min(
                    self.streams
                        .get(&stream_id)
                        .map(|stream| stream.priority)
                        .unwrap_or(3),
                );
                body.extend_from_slice(&frame);
                frame_count += 1;
                self.last_served = Some(stream_id);
            }

            if frame_count == 0 {
                break;
            }
            datagrams.push(self.wrap_datagram(body, frame_count, priority));
            self.datagrams_sent += 1;
        }
        datagrams
    }

    fn settings_frame(&self) -> Vec<u8> {
        let pairs = [
            (SETTINGS_VERSION, HYDRA_VERSION),
            (SETTINGS_MAX_DATAGRAM_SIZE, self.max_datagram_size as u64),
            (SETTINGS_INITIAL_STREAM_WINDOW, self.stream_window),
            (
                SETTINGS_INITIAL_CONNECTION_WINDOW,
                self.connection_window,
            ),
            (SETTINGS_MAX_STREAMS, MAX_STREAMS as u64),
            (SETTINGS_WPACK_ENABLED, u64::from(self.wpack_enabled)),
        ];
        let mut payload = Vec::new();
        encode_varint(&mut payload, pairs.len() as u64);
        for (id, value) in pairs {
            encode_varint(&mut payload, id);
            encode_varint(&mut payload, value);
        }
        let mut frame = Vec::new();
        encode_frame(&mut frame, FRAME_SETTINGS, &payload);
        frame
    }

    /// Strict-priority, round-robin-within-priority stream selection.
    /// Streams whose window is exhausted are skipped (they keep their
    /// queue; a later WINDOW_UPDATE makes them eligible again).
    fn pick_stream(&self) -> Option<StreamId> {
        for priority in 0..=3u8 {
            let mut candidates: Vec<StreamId> = self
                .streams
                .iter()
                .filter(|(_, stream)| {
                    stream.priority == priority
                        && stream.has_pending()
                        && self.stream_sendable(stream)
                })
                .map(|(id, _)| *id)
                .collect();
            if candidates.is_empty() {
                continue;
            }
            candidates.sort_unstable();
            if let Some(last) = self.last_served {
                let pos = candidates.partition_point(|id| *id <= last);
                if pos < candidates.len() {
                    return Some(candidates[pos]);
                }
            }
            return candidates.first().copied();
        }
        None
    }

    fn stream_sendable(&self, stream: &StreamTx) -> bool {
        if self.conn_send_offset >= self.conn_window {
            return false;
        }
        // An already-started empty message still owes its FIN frame.
        let empty_fin = stream
            .partial
            .as_ref()
            .is_some_and(|partial| partial.offset as usize >= partial.data.len());
        empty_fin || stream.send_offset < stream.window
    }

    /// Take the next fragment of `stream_id`'s head message, honouring
    /// `capacity` (bytes left in the datagram body, frame overhead
    /// included) and both flow-control windows.
    fn next_fragment(
        &mut self,
        stream_id: StreamId,
        capacity: usize,
    ) -> Option<(u64, u64, bool, Vec<u8>, u8)> {
        // Scope the stream borrow: compute the fragment, mutate offsets,
        // and only then touch endpoint-wide counters.
        let (seq, offset, fin, fragment, priority, finished_len) = {
            let stream = self.streams.get_mut(&stream_id)?;
            if stream.partial.is_none() {
                let (seq, data) = stream.queue.pop_front()?;
                stream.partial = Some(PartialTx {
                    msg_seq: seq,
                    offset: 0,
                    data,
                });
            }
            let partial = stream.partial.as_ref()?;
            let seq = partial.msg_seq;
            let offset = partial.offset;
            let total = partial.data.len();
            let remaining = total.saturating_sub(offset as usize);
            // Frame overhead: type + length varints and the DATA fields.
            let overhead = varint_len(FRAME_DATA)
                + varint_len(capacity as u64)
                + varint_len(stream_id)
                + varint_len(seq)
                + varint_len(offset)
                + varint_len(0);
            let mut allowed = capacity.saturating_sub(overhead);
            if remaining > 0 {
                allowed = allowed.min(
                    self.conn_window
                        .saturating_sub(self.conn_send_offset) as usize,
                );
                allowed = allowed.min(stream.window.saturating_sub(stream.send_offset) as usize);
                allowed = allowed.min(remaining);
                if allowed == 0 {
                    return None;
                }
            }
            let priority = stream.priority;
            let partial = stream.partial.as_mut()?;
            let fragment =
                partial.data[offset as usize..offset as usize + allowed].to_vec();
            partial.offset += allowed as u64;
            let fin = partial.offset as usize >= partial.data.len();
            let finished_len = if fin {
                let len = partial.data.len();
                stream.partial = None;
                Some(len)
            } else {
                None
            };
            stream.send_offset += allowed as u64;
            (seq, offset, fin, fragment, priority, finished_len)
        };
        if let Some(len) = finished_len {
            self.queued_bytes = self.queued_bytes.saturating_sub(len);
        }
        self.conn_send_offset += fragment.len() as u64;
        Some((seq, offset, fin, fragment, priority))
    }

    fn wrap_datagram(&mut self, body: Vec<u8>, frame_count: u64, priority: u8) -> Vec<u8> {
        let total = DATAGRAM_HEADER_SIZE + body.len();
        let mut header = [0u8; DATAGRAM_HEADER_SIZE];
        header[0] = 0x45;
        header[1] = (HYDRA_VERSION as u8) << 4;
        header[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        header[4..6].copy_from_slice(&self.tx_datagram_seq.to_be_bytes());
        self.tx_datagram_seq = self.tx_datagram_seq.wrapping_add(1);
        header[6..8].copy_from_slice(&(frame_count as u16).to_be_bytes());
        header[8] = priority;
        header[9] = PROTOCOL_EXPERIMENTAL;
        header[12..16].copy_from_slice(MAGIC);
        header[16..20].copy_from_slice(&self.connection_id.to_be_bytes());
        let checksum = header_checksum(&header);
        header[10..12].copy_from_slice(&checksum.to_be_bytes());

        let mut datagram = Vec::with_capacity(total);
        datagram.extend_from_slice(&header);
        datagram.extend_from_slice(&body);
        datagram
    }

    /// Feed one inbound HYDRA datagram (a decrypted transport payload) and
    /// return every message it completed, in completion order. Control
    /// frames take effect immediately; window advertisements earned by
    /// consuming DATA are queued for the next outbound datagram.
    pub(crate) fn feed_datagram(&mut self, datagram: &[u8]) -> Vec<CompletedMessage> {
        let mut completed = Vec::new();
        if !valid_header(datagram) {
            self.bad_datagrams += 1;
            return completed;
        }
        let mut offset = DATAGRAM_HEADER_SIZE;
        while offset < datagram.len() {
            let Some(frame_type) = decode_varint(datagram, &mut offset) else {
                break;
            };
            let Some(frame_len) = decode_varint(datagram, &mut offset) else {
                break;
            };
            let frame_len = frame_len as usize;
            let Some(payload) = datagram.get(offset..offset + frame_len) else {
                break;
            };
            offset += frame_len;
            match frame_type {
                FRAME_DATA => {
                    if let Some(message) = self.handle_data_frame(payload) {
                        completed.push(message);
                    }
                }
                FRAME_SETTINGS => self.handle_settings(payload),
                FRAME_WINDOW_UPDATE => {
                    let mut cursor = 0;
                    if let Some(max_data) = decode_varint(payload, &mut cursor) {
                        self.conn_window = self.conn_window.max(max_data);
                    }
                }
                FRAME_MAX_STREAM_DATA => {
                    let mut cursor = 0;
                    if let (Some(stream_id), Some(max_offset)) = (
                        decode_varint(payload, &mut cursor),
                        decode_varint(payload, &mut cursor),
                    ) {
                        let stream = self
                            .streams
                            .entry(stream_id)
                            .or_insert_with(|| StreamTx::new(self.peer_initial_stream_window));
                        stream.window = stream.window.max(max_offset);
                    }
                }
                FRAME_GOAWAY => {
                    let mut cursor = 0;
                    if let Some(last) = decode_varint(payload, &mut cursor) {
                        self.goaway_received = Some(last);
                        // Queued work for refused streams will never be
                        // processed by the peer; drop it now.
                        let refused: Vec<StreamId> = self
                            .streams
                            .keys()
                            .filter(|id| **id > last)
                            .copied()
                            .collect();
                        for id in refused {
                            if let Some(stream) = self.streams.remove(&id) {
                                let queued: usize =
                                    stream.queue.iter().map(|(_, d)| d.len()).sum();
                                let partial = stream
                                    .partial
                                    .as_ref()
                                    .map(|partial| partial.data.len())
                                    .unwrap_or(0);
                                self.queued_bytes =
                                    self.queued_bytes.saturating_sub(queued + partial);
                            }
                        }
                    }
                }
                FRAME_RESET_STREAM => {
                    let mut cursor = 0;
                    if let (Some(stream_id), Some(msg_seq)) =
                        (decode_varint(payload, &mut cursor), decode_varint(payload, &mut cursor))
                    {
                        self.remove_partial(stream_id, msg_seq);
                        self.dropped_messages += 1;
                    }
                }
                // PING needs no reply (WireGuard keepalive covers liveness)
                // and unknown frame types are extensions: skip them, as
                // RFC 9114 §7.2.1 requires of unrecognised frames.
                _ => {}
            }
        }
        completed
    }

    fn handle_settings(&mut self, payload: &[u8]) {
        let mut cursor = 0;
        let Some(count) = decode_varint(payload, &mut cursor) else {
            return;
        };
        for _ in 0..count {
            let Some(id) = decode_varint(payload, &mut cursor) else {
                return;
            };
            let Some(value) = decode_varint(payload, &mut cursor) else {
                return;
            };
            self.peer_settings.insert(id, value);
            match id {
                SETTINGS_MAX_DATAGRAM_SIZE => {
                    self.peer_max_datagram_size = Some(value as usize);
                }
                SETTINGS_INITIAL_STREAM_WINDOW => {
                    self.peer_initial_stream_window = value;
                }
                SETTINGS_WPACK_ENABLED => {
                    if (value != 0) != self.wpack_enabled {
                        self.settings_mismatch = true;
                    }
                }
                _ => {}
            }
        }
    }

    fn handle_data_frame(&mut self, payload: &[u8]) -> Option<CompletedMessage> {
        let mut cursor = 0;
        let stream_id = decode_varint(payload, &mut cursor)?;
        let msg_seq = decode_varint(payload, &mut cursor)?;
        let msg_offset = decode_varint(payload, &mut cursor)?;
        let flags = decode_varint(payload, &mut cursor)?;
        let fragment = &payload[cursor..];
        self.account_received(stream_id, fragment.len() as u64);
        self.insert_fragment(stream_id, msg_seq, msg_offset, flags, fragment)
    }

    /// Connection + per-stream credit re-advertisement: once half the
    /// outstanding credit has been consumed, offer the same window again
    /// on top of what has been consumed (absolute-offset semantics).
    fn account_received(&mut self, stream_id: StreamId, bytes: u64) {
        self.rx_conn_consumed += bytes;
        if self.rx_conn_consumed + self.connection_window / 2 >= self.rx_conn_advertised {
            self.rx_conn_advertised = self.rx_conn_consumed + self.connection_window;
            self.outbox
                .push_back(OutFrame::WindowUpdate(self.rx_conn_advertised));
        }
        let consumed = self.rx_stream_consumed.entry(stream_id).or_insert(0);
        *consumed += bytes;
        let advertised = self
            .rx_stream_advertised
            .entry(stream_id)
            .or_insert(self.stream_window);
        if *consumed + self.stream_window / 2 >= *advertised {
            *advertised = *consumed + self.stream_window;
            self.outbox
                .push_back(OutFrame::MaxStreamData(stream_id, *advertised));
        }
    }

    fn remove_partial(&mut self, stream_id: StreamId, msg_seq: u64) {
        if let Some(partial) = self.partial_rx.remove(&(stream_id, msg_seq)) {
            self.rx_buffered_bytes = self.rx_buffered_bytes.saturating_sub(partial.buffered);
        }
    }

    fn insert_fragment(
        &mut self,
        stream_id: StreamId,
        msg_seq: u64,
        offset: u64,
        flags: u64,
        fragment: &[u8],
    ) -> Option<CompletedMessage> {
        if self
            .highest_delivered
            .get(&stream_id)
            .is_some_and(|highest| msg_seq < *highest)
        {
            self.dropped_messages += 1;
            return None;
        }
        // Unreliable semantics: a newer message on this stream abandons any
        // incomplete older one instead of blocking behind its lost fragment.
        let abandoned: Vec<u64> = self
            .partial_rx
            .keys()
            .filter(|(stream, seq)| *stream == stream_id && *seq < msg_seq)
            .map(|(_, seq)| *seq)
            .collect();
        for seq in abandoned {
            self.remove_partial(stream_id, seq);
            self.dropped_messages += 1;
        }
        if self.rx_buffered_bytes + fragment.len() > MAX_REASSEMBLY_BYTES {
            self.dropped_messages += 1;
            return None;
        }
        let key = (stream_id, msg_seq);
        let entry = self.partial_rx.entry(key).or_insert(PartialRx {
            chunks: BTreeMap::new(),
            fin_total: None,
            buffered: 0,
        });
        if entry.chunks.contains_key(&offset) {
            return None;
        }
        entry.chunks.insert(offset, fragment.to_vec());
        entry.buffered += fragment.len();
        self.rx_buffered_bytes += fragment.len();
        if flags & DATA_FLAG_FIN != 0 {
            entry.fin_total = Some(offset + fragment.len() as u64);
        }
        let total = entry.fin_total?;
        let mut assembled = Vec::with_capacity(total as usize);
        let mut next: u64 = 0;
        for (chunk_offset, chunk) in &entry.chunks {
            if *chunk_offset != next {
                return None;
            }
            assembled.extend_from_slice(chunk);
            next += chunk.len() as u64;
            if next >= total {
                break;
            }
        }
        if next != total {
            return None;
        }
        self.remove_partial(stream_id, msg_seq);
        self.highest_delivered.insert(stream_id, msg_seq);
        self.delivered_messages += 1;
        Some(CompletedMessage {
            stream_id,
            msg_seq,
            data: assembled,
        })
    }
}

fn encode_control_frame(frame: OutFrame) -> Vec<u8> {
    let mut payload = Vec::new();
    let frame_type = match frame {
        OutFrame::WindowUpdate(max_data) => {
            encode_varint(&mut payload, max_data);
            FRAME_WINDOW_UPDATE
        }
        OutFrame::MaxStreamData(stream_id, max_offset) => {
            encode_varint(&mut payload, stream_id);
            encode_varint(&mut payload, max_offset);
            FRAME_MAX_STREAM_DATA
        }
        OutFrame::Goaway(last) => {
            encode_varint(&mut payload, last);
            FRAME_GOAWAY
        }
        OutFrame::Ping(value) => {
            payload.extend_from_slice(&value.to_be_bytes());
            FRAME_PING
        }
    };
    let mut encoded = Vec::new();
    encode_frame(&mut encoded, frame_type, &payload);
    encoded
}

fn valid_header(datagram: &[u8]) -> bool {
    if datagram.len() < DATAGRAM_HEADER_SIZE || datagram[0] != 0x45 || datagram[9] != PROTOCOL_EXPERIMENTAL {
        return false;
    }
    let total = u16::from_be_bytes([datagram[2], datagram[3]]) as usize;
    if total != datagram.len() {
        return false;
    }
    if &datagram[12..16] != MAGIC.as_slice() {
        return false;
    }
    let stored = u16::from_be_bytes([datagram[10], datagram[11]]);
    let mut header = datagram[..DATAGRAM_HEADER_SIZE].to_vec();
    header[10] = 0;
    header[11] = 0;
    stored == header_checksum(&header)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn varint_bytes(value: u64) -> Vec<u8> {
        let mut out = Vec::new();
        encode_varint(&mut out, value);
        out
    }

    fn roundtrip(value: u64) {
        let bytes = varint_bytes(value);
        let mut offset = 0;
        assert_eq!(decode_varint(&bytes, &mut offset), Some(value));
        assert_eq!(offset, bytes.len());
    }

    #[test]
    fn varint_boundaries_roundtrip() {
        // RFC 9000 §16 length boundaries.
        assert_eq!(varint_bytes(63).len(), 1);
        assert_eq!(varint_bytes(64).len(), 2);
        assert_eq!(varint_bytes(16_383).len(), 2);
        assert_eq!(varint_bytes(16_384).len(), 4);
        assert_eq!(varint_bytes((1 << 30) - 1).len(), 4);
        assert_eq!(varint_bytes(1 << 30).len(), 8);
        for value in [0, 1, 63, 64, 300, 16_383, 16_384, 1_000_000, 1 << 30, u64::MAX >> 2] {
            roundtrip(value);
        }
        assert_eq!(decode_varint(&[0x40], &mut 0), None);
    }

    #[test]
    fn header_is_ipv4_shaped_and_checksummed() {
        // awgtun only releases transport payloads that look like IPv4:
        // version nibble 4 and the total-length field covering the packet.
        let mut a = HydraEndpoint::new(0x1122_3344, 1200, false);
        a.queue_ping();
        let datagrams = a.drain_datagrams();
        assert!(!datagrams.is_empty());
        for datagram in &datagrams {
            assert_eq!(datagram[0] >> 4, 4);
            let total = u16::from_be_bytes([datagram[2], datagram[3]]) as usize;
            assert_eq!(total, datagram.len());
            assert!(valid_header(datagram));
        }
    }

    fn pair(max_datagram: usize) -> (HydraEndpoint, HydraEndpoint) {
        (
            HydraEndpoint::new(0xaaaa_0001, max_datagram, true),
            HydraEndpoint::new(0xbbbb_0002, max_datagram, true),
        )
    }

    #[test]
    fn messages_multiplex_across_streams_and_reassemble_out_of_order() {
        let (mut a, mut b) = pair(220);
        let long = vec![0x5au8; 500];
        assert!(a.push_message(0, b"hello".to_vec()));
        assert!(a.push_message(4, long.clone()));
        assert!(a.push_message(8, b"third".to_vec()));
        let mut datagrams = a.drain_datagrams();
        assert!(datagrams.len() > 1, "500 bytes must fragment at 220");
        for datagram in &datagrams {
            assert!(datagram.len() <= 220);
        }
        // Deliver in reverse order: fragments and streams must not care.
        datagrams.reverse();
        let mut received: Vec<(u64, Vec<u8>)> = Vec::new();
        for datagram in datagrams {
            received.extend(
                b.feed_datagram(&datagram)
                    .into_iter()
                    .map(|m| (m.stream_id, m.data)),
            );
        }
        received.sort_by_key(|(id, _)| *id);
        assert_eq!(
            received,
            vec![
                (0, b"hello".to_vec()),
                (4, long),
                (8, b"third".to_vec())
            ]
        );
        // The first datagram set the stage with SETTINGS.
        assert_eq!(
            b.peer_setting(SETTINGS_WPACK_ENABLED),
            Some(1),
            "SETTINGS must reach the peer"
        );
        assert!(!b.settings_mismatch());
    }

    #[test]
    fn lost_fragment_abandons_only_its_own_message() {
        let (mut a, mut b) = pair(160);

        // Phase 1: a long message whose first datagram is lost in transit.
        assert!(a.push_message(0, vec![1u8; 300]));
        let datagrams = a.drain_datagrams();
        assert!(datagrams.len() > 1, "300 bytes must fragment at 160");
        for datagram in &datagrams[1..] {
            assert!(b.feed_datagram(datagram).is_empty());
        }

        // Phase 2: another stream and the next message on the holed stream
        // both flow; only the holed message is abandoned.
        assert!(a.push_message(4, b"survivor".to_vec()));
        assert!(a.push_message(0, b"next-on-same-stream".to_vec()));
        let mut received = Vec::new();
        for datagram in a.drain_datagrams() {
            received.extend(
                b.feed_datagram(&datagram)
                    .into_iter()
                    .map(|m| (m.stream_id, m.data)),
            );
        }
        assert!(
            received.contains(&(4, b"survivor".to_vec())),
            "other streams must not block behind a hole: {received:?}"
        );
        assert!(
            received.contains(&(0, b"next-on-same-stream".to_vec())),
            "the next message on the holed stream must still flow"
        );
        assert!(b.dropped_messages() >= 1, "the holed message is abandoned");
    }

    #[test]
    fn flow_control_windows_gate_and_reopen_sending() {
        let mut a = HydraEndpoint::with_windows(1, 400, false, 300, 500);
        let mut b = HydraEndpoint::with_windows(2, 400, false, 300, 500);
        assert!(a.push_message(0, vec![7u8; 300]));
        assert!(a.push_message(0, vec![8u8; 300]));
        let first = a.drain_datagrams();
        let sent_bytes: usize = first
            .iter()
            .map(|d| d.len())
            .sum::<usize>()
            .min(500 + 200);
        assert!(
            sent_bytes <= 700,
            "connection window 500 + headers/settings overhead, got {sent_bytes}"
        );
        let total_data = |a: &HydraEndpoint| a.conn_send_offset;
        assert!(total_data(&a) <= 500, "must respect connection credit");
        for datagram in &first {
            b.feed_datagram(datagram);
        }
        // Consuming earns fresh credit; B's control datagram reopens A.
        let updates = b.drain_datagrams();
        assert!(!updates.is_empty(), "receiver must advertise new credit");
        for datagram in &updates {
            a.feed_datagram(datagram);
        }
        let rest = a.drain_datagrams();
        assert!(!rest.is_empty(), "reopened window must let the rest flow");
        let mut received = Vec::new();
        for datagram in &rest {
            received.extend(b.feed_datagram(datagram).into_iter().map(|m| m.data));
        }
        assert_eq!(received, vec![vec![8u8; 300]]);
    }

    #[test]
    fn goaway_refuses_new_streams_past_the_last_id() {
        let (mut a, mut b) = pair(300);
        b.goaway(0);
        for datagram in b.drain_datagrams() {
            a.feed_datagram(&datagram);
        }
        assert!(!a.push_message(4, b"too late".to_vec()));
        assert!(a.push_message(0, b"still open".to_vec()));
    }

    #[test]
    fn corruptions_are_dropped_not_panicked() {
        let (_a, mut b) = pair(300);
        assert!(b.feed_datagram(b"").is_empty());
        assert!(b.feed_datagram(b"\x45\x00garbage").is_empty());
        let mut a = HydraEndpoint::new(9, 300, false);
        a.queue_ping();
        let mut datagrams = a.drain_datagrams();
        datagrams[0][12] = b'X'; // break the magic/checksum
        assert!(b.feed_datagram(&datagrams[0]).is_empty());
        assert!(b.bad_datagrams() >= 3);
    }

    fn ipv4_udp(src_port: u16, dst_port: u16, payload_len: usize) -> Vec<u8> {
        let mut packet = vec![0u8; 28 + payload_len];
        packet[0] = 0x45;
        let total_len = packet.len() as u16;
        packet[2..4].copy_from_slice(&total_len.to_be_bytes());
        packet[8] = 64;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&[10, 0, 0, 2]);
        packet[16..20].copy_from_slice(&[10, 0, 0, 1]);
        packet[20..22].copy_from_slice(&src_port.to_be_bytes());
        packet[22..24].copy_from_slice(&dst_port.to_be_bytes());
        packet[24..26].copy_from_slice(&((8 + payload_len) as u16).to_be_bytes());
        packet
    }

    #[test]
    fn one_flow_one_stream_and_priorities() {
        let mut a = HydraEndpoint::new(3, 300, false);
        let dns = ipv4_udp(53_000, 53, 12);
        let (first, priority) = a.stream_for_packet(&dns);
        assert_eq!(priority, 0, "DNS is latency-sensitive control traffic");
        let (second, _) = a.stream_for_packet(&dns);
        assert_eq!(first, second, "same flow reuses its stream");
        let bulk = ipv4_udp(53_000, 443, 12);
        let (third, _) = a.stream_for_packet(&bulk);
        assert_ne!(first, third);
        assert_eq!(
            packet_priority(&ipv4_udp(4000, 9999, 0)),
            2,
            "ordinary UDP is bulk class"
        );
    }
}
