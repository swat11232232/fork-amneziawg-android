//! HYDRA: HTTP/3-shaped stream multiplexing for the AmneziaWG data path.
//!
//! One AmneziaWG/WireGuard session is a single UDP association that carries
//! every flow of the device. The kernel hands the userspace engine a TUN burst
//! in arrival order, and arrival order is what the engine used to send in: a
//! backlog of one bulk transfer therefore sat in front of a DNS lookup or an
//! interactive keystroke, and one flow's backlog could fill the whole send
//! queue. HYDRA changes the *scheduling*, nothing else.
//!
//! ## The mapping onto HTTP/3, and where it stops
//!
//! QUIC multiplexes independent streams over one connection; HTTP/3 layers
//! requests on it; RFC 9218 gives every stream an *urgency* and an
//! *incremental* flag, and the sender chooses which stream to serve next
//! instead of serving them in creation order. HYDRA applies exactly that shape
//! to the inner IP flows of a tunnel:
//!
//! - a **stream** is one inner flow: peer, transport, address pair, port pair,
//!   and DSCP class. Streams get QUIC-shaped IDs (client-initiated
//!   bidirectional numbering, `0, 4, 8, ...`), so a flow keeps one identity for
//!   as long as the engine remembers it,
//! - an **urgency** (0 most urgent .. 7 least) is derived from the DSCP of the
//!   inner packet, the way RFC 9218 assigns urgency per request,
//! - **flow control** exists at both levels QUIC defines it: a per-stream
//!   window caps one flow's queued bytes and a connection window caps the
//!   tunnel's, so a single flow cannot consume the engine's memory,
//! - the **scheduler** serves urgencies in order, giving each class a byte
//!   share of the round proportional to its weight and handing every class
//!   what the more urgent ones did not use. Round-robin inside a class keeps
//!   equal-class flows fair, and because uncongested classes always get the
//!   leftover budget, no class is ever starved by a busier one.
//!
//! RFC 9218's `incremental` parameter is treated as set for every flow: the
//! RFC says a non-incremental response should be served to completion before
//! the next one of the same urgency, which is right for a request/response
//! exchange and wrong for a tunnel, where "served to completion" for a bulk
//! flow means the life of the connection. A class's share is therefore spread
//! across that class's streams, in stream order, so a same-class flow is
//! delayed by one round rather than by one download.
//!
//! Where the analogy stops is the wire. QUIC streams are framed inside QUIC
//! packets, so HTTP/3 can put several streams in one datagram. AmneziaWG has no
//! framing to extend: its transport datagram is a fixed 16-byte header and an
//! AEAD payload, and a real peer rejects anything else. HYDRA therefore
//! multiplexes *the engine's own send queue* and never touches packet bytes -
//! every inner packet still leaves as exactly one AmneziaWG datagram, and the
//! bytes on the wire are identical to what the previous interrupt-driven path
//! produced. What changes is the order of the datagrams inside one engine
//! wake-up, which flow's backlog gets the pacing quantum first, and how much
//! memory one flow may hold.
//!
//! ## Parked flows and WPACK
//!
//! A stream that goes quiet keeps its state for [`IDLE_TIMEOUT`]; after that
//! the scheduler state is not worth keeping, but the flow's identity and its
//! counters are. HYDRA parks those in a byte-bounded store
//! ([`IDLE_FLOW_BUDGET_BYTES`]) as a WPACK header block
//! ([`crate::wpack`]): the address family and the transport resolve through the
//! static table in one byte each, the peer index costs one dynamic-table entry
//! per peer, and a parked flow costs only its never-indexed addresses, ports and
//! class plus a small lookup.
//! When the same flow speaks again, its block is decoded once, the descriptor
//! is checked against the new packet (a 64-bit flow key is a hash, and a
//! mismatch must never attach a flow to a stranger's identity), and the stream
//! resumes with its original ID and counters.
//!
//! ## Relationship to Titanium
//!
//! HYDRA decides *which* datagram goes next; Titanium
//! ([`crate::titanium`]) decides *when* it may go. They are deliberately
//! separate: the scheduler produces an ordered round, and the pacer's delay is
//! applied to each datagram as it leaves. HYDRA never delays a packet on its
//! own, so a run where nothing is paced behaves exactly like arrival order
//! minus the head-of-line blocking.

use crate::wpack::{Block, DecodeOutcome, Field, Indexing, Wpack};
use bytes::Bytes;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

/// Per-stream flow-control window, QUIC's stream-level window for one flow.
pub(crate) const STREAM_WINDOW_BYTES: usize = 64 * 1024;

/// Connection-level flow-control window for the whole tunnel.
pub(crate) const CONNECTION_WINDOW_BYTES: usize = 256 * 1024;

/// Concurrently scheduled streams. A device with more active flows than this
/// still works: the quietest stream is parked to make room.
pub(crate) const MAX_STREAMS: usize = 128;

/// Bytes one scheduling round may hand to the pacer.
pub(crate) const ROUND_BUDGET_BYTES: usize = 64 * 1024;

/// Datagrams one scheduling round may hand to the pacer.
pub(crate) const ROUND_PACKET_LIMIT: usize = 128;

/// Byte budget of the parked-flow store, which holds WPACK header blocks.
pub(crate) const IDLE_FLOW_BUDGET_BYTES: usize = 32 * 1024;

/// How long a quiet stream keeps its scheduler state before it is parked.
pub(crate) const IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// How long a parked flow is remembered before its header block is dropped.
const FORGET_TIMEOUT: Duration = Duration::from_secs(600);

/// Client-initiated bidirectional stream numbering: `0, 4, 8, ...`.
const STREAM_ID_STEP: u64 = 4;

/// Byte share of a round each urgency class may take before the less urgent
/// classes are served. Index 0 is the most urgent class (RFC 9218 numbering).
const URGENCY_WEIGHT: [u32; 8] = [16, 12, 9, 6, 4, 3, 2, 1];

/// Fixed cost of one parked-flow record on top of its header block: the flow
/// key, the stream ID, the counters and the map slot.
const PARKED_RECORD_OVERHEAD: usize = 32;

/// The identity of one inner flow, which is one HYDRA stream.
///
/// Equality and hashing are exactly "the same flow": the same peer, the same
/// addresses, the same ports and the same transport. DSCP is part of the
/// identity because it decides the stream's urgency, and a flow whose DSCP
/// class changes is treated as a new stream rather than silently re-prioritised
/// half way through a burst.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct FlowDescriptor {
    peer: u32,
    protocol: u8,
    source: IpAddr,
    destination: IpAddr,
    source_port: u16,
    destination_port: u16,
    dscp: u8,
}

impl FlowDescriptor {
    /// Classify one inner IP packet. `peer` is the index of the peer the
    /// routing table selected for its destination.
    ///
    /// Only the bytes the kernel's TUN device can deliver are read: an IPv4
    /// header (honouring IHL), an IPv6 header, and the ports of TCP/UDP. IPv6
    /// extension headers are not walked - a flow behind one is classified by
    /// its addresses and its next-header value, which is a coarser but stable
    /// identity and never a reason to drop the packet.
    pub(crate) fn from_ip_packet(packet: &[u8], peer: u32) -> Option<Self> {
        match packet.first()? >> 4 {
            4 => Self::from_ipv4(packet, peer),
            6 => Self::from_ipv6(packet, peer),
            _ => None,
        }
    }

    fn from_ipv4(packet: &[u8], peer: u32) -> Option<Self> {
        if packet.len() < 20 {
            return None;
        }
        let header_len = usize::from(packet[0] & 0x0f) * 4;
        if header_len < 20 || packet.len() < header_len {
            return None;
        }
        let dscp = packet[1] >> 2;
        let protocol = packet[9];
        let source = IpAddr::V4(Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]));
        let destination = IpAddr::V4(Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]));
        let (source_port, destination_port) = transport_ports(packet, header_len, protocol);
        Some(Self {
            peer,
            protocol,
            source,
            destination,
            source_port,
            destination_port,
            dscp,
        })
    }

    fn from_ipv6(packet: &[u8], peer: u32) -> Option<Self> {
        if packet.len() < 40 {
            return None;
        }
        // The traffic class spans the low nibble of the first byte and the high
        // nibble of the second; DSCP is its top six bits.
        let dscp = ((packet[0] & 0x0f) << 2) | (packet[1] >> 6);
        let protocol = packet[6];
        let source = IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).ok()?));
        let destination = IpAddr::V6(Ipv6Addr::from(
            <[u8; 16]>::try_from(&packet[24..40]).ok()?,
        ));
        let (source_port, destination_port) = transport_ports(packet, 40, protocol);
        Some(Self {
            peer,
            protocol,
            source,
            destination,
            source_port,
            destination_port,
            dscp,
        })
    }

    /// RFC 9218 urgency for this flow, from its DSCP.
    pub(crate) fn urgency(&self) -> u8 {
        urgency_for_dscp(self.dscp)
    }

    /// The header block WPACK compresses for this flow.
    ///
    /// The peer index, the address family and the transport are shared between
    /// flows and therefore indexable; the addresses, ports and DSCP describe
    /// this flow alone and are never-indexed literals, which is also what QPACK
    /// recommends for values no later block will match.
    pub(crate) fn header_fields(&self) -> Vec<(Field, Indexing)> {
        let family: &[u8] = if self.source.is_ipv4() { b"v4" } else { b"v6" };
        let protocol: Vec<u8> = match self.protocol {
            6 => b"tcp".to_vec(),
            17 => b"udp".to_vec(),
            1 => b"icmp".to_vec(),
            other => other.to_string().into_bytes(),
        };
        vec![
            (
                Field::new(b":awg-peer", &self.peer.to_be_bytes()),
                Indexing::Indexable,
            ),
            (Field::new(b":awg-family", family), Indexing::Indexable),
            (Field::new(b":awg-proto", &protocol), Indexing::Indexable),
            (
                Field::new(b":awg-src", &address_bytes(self.source)),
                Indexing::NeverIndexed,
            ),
            (
                Field::new(b":awg-dst", &address_bytes(self.destination)),
                Indexing::NeverIndexed,
            ),
            (
                Field::new(b":awg-sport", &self.source_port.to_be_bytes()),
                Indexing::NeverIndexed,
            ),
            (
                Field::new(b":awg-dport", &self.destination_port.to_be_bytes()),
                Indexing::NeverIndexed,
            ),
            (
                Field::new(b":awg-dscp", &[self.dscp]),
                Indexing::NeverIndexed,
            ),
        ]
    }

    /// Rebuild a descriptor from a decoded header block. Returns `None` if a
    /// required field line is missing or malformed, which is what makes a
    /// parked record safe to trust: a block that does not round-trip is simply
    /// not a flow identity.
    pub(crate) fn from_fields(fields: &[Field]) -> Option<Self> {
        let peer = u32::from_be_bytes(<[u8; 4]>::try_from(field_value(fields, b":awg-peer")?).ok()?);
        let protocol = protocol_number(field_value(fields, b":awg-proto")?)?;
        let source = address_from_bytes(field_value(fields, b":awg-src")?)?;
        let destination = address_from_bytes(field_value(fields, b":awg-dst")?)?;
        let source_port = u16::from_be_bytes(
            <[u8; 2]>::try_from(field_value(fields, b":awg-sport")?).ok()?,
        );
        let destination_port = u16::from_be_bytes(
            <[u8; 2]>::try_from(field_value(fields, b":awg-dport")?).ok()?,
        );
        let dscp = *field_value(fields, b":awg-dscp")?.first()?;
        Some(Self {
            peer,
            protocol,
            source,
            destination,
            source_port,
            destination_port,
            dscp,
        })
    }
}

/// Map a DSCP to an RFC 9218 urgency. The mapping follows the RFC 4594 classes
/// the access network is likely to mark: network control and telephony first,
/// then interactive video, streaming and signalling, interactive, transaction,
/// scavenger, and unclassified best effort as bulk.
pub(crate) fn urgency_for_dscp(dscp: u8) -> u8 {
    match dscp {
        46 | 48 | 56 => 0,
        34 | 36 | 38 | 40 | 44 => 1,
        26 | 28 | 30 | 32 => 2,
        18 | 20 | 22 | 24 => 3,
        10 | 12 | 14 | 16 => 4,
        8 => 5,
        _ => 6,
    }
}

/// One datagram ready for the wire, in the order the scheduler chose.
#[derive(Debug, Clone)]
pub(crate) struct MuxPacket {
    pub(crate) bytes: Bytes,
    pub(crate) endpoint: SocketAddr,
}

/// What happened to a datagram offered to [`Hydra::admit`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Admission {
    /// Queued on the stream with this ID.
    Queued { stream_id: u64 },
    /// The stream's own flow-control window is full.
    StreamFlowControlled { stream_id: u64 },
    /// The tunnel's flow-control window is full.
    ConnectionFlowControlled,
    /// Every stream is busy with queued data, so no new stream can be opened.
    NoStreamAvailable,
}

/// A snapshot of HYDRA and WPACK counters, for diagnostics and tests.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct HydraSnapshot {
    pub(crate) active_streams: usize,
    pub(crate) parked_flows: usize,
    pub(crate) parked_bytes: usize,
    pub(crate) queued_packets: usize,
    pub(crate) queued_bytes: usize,
    pub(crate) admitted_packets: u64,
    pub(crate) scheduled_packets: u64,
    pub(crate) dropped_packets: u64,
    pub(crate) retired_flows: u64,
    pub(crate) resumed_flows: u64,
    pub(crate) stale_flow_keys: u64,
    pub(crate) header_blocks: u64,
    pub(crate) header_block_bytes: u64,
    pub(crate) header_blocks_decoded: u64,
    pub(crate) header_table_bytes: usize,
    pub(crate) header_insert_count: u64,
    pub(crate) header_refused_inserts: u64,
    pub(crate) header_evictions: u64,
}

/// One scheduled stream: a flow with queued datagrams.
struct Stream {
    stream_id: u64,
    /// The flow key, kept so parking costs no re-hash.
    key: u64,
    endpoint: SocketAddr,
    queue: VecDeque<Bytes>,
    queued_bytes: usize,
    /// The WPACK header block, which is this stream's stored identity.
    block: Block,
    last_admit: Instant,
    packets: u64,
    bytes: u64,
}

/// A flow whose scheduler state was dropped but whose identity was kept.
struct ParkedFlow {
    stream_id: u64,
    block: Block,
    last_seen: Instant,
    packets: u64,
    bytes: u64,
}

/// The multiplexer: one per tunnel, owned by the TUN pump task.
pub(crate) struct Hydra {
    streams: HashMap<FlowDescriptor, Stream>,
    parked: HashMap<u64, ParkedFlow>,
    /// Parked flow keys in eviction order. Keys removed from `parked` early are
    /// skipped when they surface here.
    parked_order: VecDeque<u64>,
    parked_bytes: usize,
    wpack: Wpack,
    next_stream_id: u64,
    queued_packets: usize,
    queued_bytes: usize,
    admitted_packets: u64,
    scheduled_packets: u64,
    dropped_packets: u64,
    retired_flows: u64,
    resumed_flows: u64,
    stale_flow_keys: u64,
}

impl Hydra {
    pub(crate) fn new() -> Self {
        Self {
            streams: HashMap::new(),
            parked: HashMap::new(),
            parked_order: VecDeque::new(),
            parked_bytes: 0,
            wpack: Wpack::new(),
            next_stream_id: 0,
            queued_packets: 0,
            queued_bytes: 0,
            admitted_packets: 0,
            scheduled_packets: 0,
            dropped_packets: 0,
            retired_flows: 0,
            resumed_flows: 0,
            stale_flow_keys: 0,
        }
    }

    /// Offer one encapsulated datagram to the scheduler.
    ///
    /// Both flow-control windows are checked here, so the caller learns why a
    /// datagram did not fit. A refused datagram is dropped, exactly as a full
    /// queue would drop it: AmneziaWG is a datagram protocol and there is
    /// nothing to reorder or retransmit.
    pub(crate) fn admit(
        &mut self,
        descriptor: FlowDescriptor,
        bytes: Bytes,
        endpoint: SocketAddr,
        now: Instant,
    ) -> Admission {
        let len = bytes.len();
        if self.queued_bytes.saturating_add(len) > CONNECTION_WINDOW_BYTES {
            self.dropped_packets += 1;
            return Admission::ConnectionFlowControlled;
        }

        if !self.streams.contains_key(&descriptor) {
            let resumed = self.resume(&descriptor, endpoint, now);
            let stream = match resumed {
                Some(stream) => Some(stream),
                None => self.open(&descriptor, endpoint, now),
            };
            match stream {
                Some(stream) => {
                    self.streams.insert(descriptor.clone(), stream);
                }
                None => {
                    self.dropped_packets += 1;
                    return Admission::NoStreamAvailable;
                }
            }
        }

        let stream_id = self
            .streams
            .get(&descriptor)
            .map_or(0, |stream| stream.stream_id);
        let over_stream_window = self
            .streams
            .get(&descriptor)
            .is_some_and(|stream| stream.queued_bytes.saturating_add(len) > STREAM_WINDOW_BYTES);
        if over_stream_window {
            self.dropped_packets += 1;
            return Admission::StreamFlowControlled { stream_id };
        }

        if let Some(stream) = self.streams.get_mut(&descriptor) {
            stream.queue.push_back(bytes);
            stream.queued_bytes += len;
            stream.endpoint = endpoint;
            stream.last_admit = now;
        }
        self.queued_packets += 1;
        self.queued_bytes += len;
        self.admitted_packets += 1;
        Admission::Queued { stream_id }
    }

    /// Produce the next round of datagrams, in the order they must be sent.
    ///
    /// Classes are served from the most urgent to the least. A class may take a
    /// share of the remaining budget proportional to its weight, and whatever
    /// it leaves goes to the classes below it, so urgent traffic preempts while
    /// a bulk class still gets every byte nobody else wants. Inside a class the
    /// streams of that class are served round-robin, one datagram each.
    pub(crate) fn schedule(&mut self, budget: usize, now: Instant) -> Vec<MuxPacket> {
        self.retire(now);

        let mut scheduled: Vec<MuxPacket> = Vec::new();
        if self.queued_packets == 0 {
            return scheduled;
        }

        let mut active: Vec<FlowDescriptor> = self
            .streams
            .iter()
            .filter(|(_, stream)| !stream.queue.is_empty())
            .map(|(descriptor, _)| descriptor.clone())
            .collect();
        if active.is_empty() {
            self.queued_packets = 0;
            return scheduled;
        }
        // Stable order inside a class: the stream that was opened first is
        // served first, which keeps a round reproducible for a given burst.
        let streams = &self.streams;
        active.sort_by_key(|descriptor| {
            let stream_id = streams.get(descriptor).map_or(0, |stream| stream.stream_id);
            (descriptor.urgency(), stream_id)
        });

        let mut pending = [false; 8];
        for descriptor in &active {
            pending[descriptor.urgency() as usize] = true;
        }
        let mut remaining_budget = budget;
        let mut remaining_weight: u32 = (0..8)
            .filter(|class| pending[*class])
            .map(|class| URGENCY_WEIGHT[class])
            .sum();
        if remaining_weight == 0 {
            return scheduled;
        }

        for class in 0..8usize {
            if !pending[class] {
                continue;
            }
            if remaining_budget == 0 || scheduled.len() >= ROUND_PACKET_LIMIT {
                break;
            }
            let weight = URGENCY_WEIGHT[class];
            let share = remaining_budget
                .saturating_mul(weight as usize)
                .checked_div(remaining_weight as usize)
                .unwrap_or(remaining_budget)
                .max(1);

            // Repeated round-robin passes over the class, so one stream with a
            // backlog never waits for a later round while its share is unused.
            let mut taken = 0usize;
            let mut progress = true;
            while progress && taken < share && scheduled.len() < ROUND_PACKET_LIMIT {
                progress = false;
                for descriptor in &active {
                    if taken >= share || scheduled.len() >= ROUND_PACKET_LIMIT {
                        break;
                    }
                    if descriptor.urgency() as usize != class {
                        continue;
                    }
                    // The popped datagram and its destination are moved out
                    // before the counters below are touched, so the stream
                    // borrow ends here and the scheduler's own state can be
                    // updated.
                    let mut popped: Option<(Bytes, usize, SocketAddr)> = None;
                    if let Some(stream) = self.streams.get_mut(descriptor) {
                        if let Some(bytes) = stream.queue.pop_front() {
                            let len = bytes.len();
                            stream.queued_bytes = stream.queued_bytes.saturating_sub(len);
                            stream.packets += 1;
                            stream.bytes += len as u64;
                            popped = Some((bytes, len, stream.endpoint));
                        }
                    }
                    let Some((bytes, len, endpoint)) = popped else {
                        continue;
                    };
                    taken += len;
                    progress = true;
                    self.queued_packets = self.queued_packets.saturating_sub(1);
                    self.queued_bytes = self.queued_bytes.saturating_sub(len);
                    self.scheduled_packets += 1;
                    scheduled.push(MuxPacket { bytes, endpoint });
                }
            }

            remaining_budget = remaining_budget.saturating_sub(taken);
            remaining_weight = remaining_weight.saturating_sub(weight);
        }

        scheduled
    }

    /// Whether any datagram is waiting for the wire.
    pub(crate) fn has_pending(&self) -> bool {
        self.queued_packets > 0
    }

    pub(crate) fn snapshot(&self) -> HydraSnapshot {
        HydraSnapshot {
            active_streams: self.streams.len(),
            parked_flows: self.parked.len(),
            parked_bytes: self.parked_bytes,
            queued_packets: self.queued_packets,
            queued_bytes: self.queued_bytes,
            admitted_packets: self.admitted_packets,
            scheduled_packets: self.scheduled_packets,
            dropped_packets: self.dropped_packets,
            retired_flows: self.retired_flows,
            resumed_flows: self.resumed_flows,
            stale_flow_keys: self.stale_flow_keys,
            header_blocks: self.wpack.blocks_encoded(),
            header_block_bytes: self.wpack.encoded_bytes(),
            header_blocks_decoded: self.wpack.blocks_decoded(),
            header_table_bytes: self.wpack.dynamic_table_size(),
            header_insert_count: self.wpack.insert_count(),
            header_refused_inserts: self.wpack.refused_inserts(),
            header_evictions: self.wpack.evictions(),
        }
    }

    /// Open a stream for a flow HYDRA has not seen, or whose parked record no
    /// longer describes it.
    fn open(
        &mut self,
        descriptor: &FlowDescriptor,
        endpoint: SocketAddr,
        now: Instant,
    ) -> Option<Stream> {
        if self.streams.len() >= MAX_STREAMS && !self.park_quietest(now) {
            return None;
        }
        let header = descriptor.header_fields();
        let mut fields: Vec<Field> = Vec::with_capacity(header.len());
        let mut indexable: Vec<bool> = Vec::with_capacity(header.len());
        for (field, indexing) in header {
            fields.push(field);
            indexable.push(matches!(indexing, Indexing::Indexable));
        }
        let block = self.wpack.encode(&fields, &indexable);
        let stream_id = self.next_stream_id;
        self.next_stream_id = self.next_stream_id.wrapping_add(STREAM_ID_STEP);
        Some(Stream {
            stream_id,
            key: flow_key(descriptor),
            endpoint,
            queue: VecDeque::new(),
            queued_bytes: 0,
            block,
            last_admit: now,
            packets: 0,
            bytes: 0,
        })
    }

    /// Rebuild a stream from its parked header block.
    ///
    /// The decoded descriptor must equal the one the new packet produced. A
    /// mismatch means the 64-bit flow key collided with another flow, and the
    /// record is forgotten rather than reused: attaching a flow to a stranger's
    /// stream ID and counters would be worse than starting a fresh stream.
    fn resume(
        &mut self,
        descriptor: &FlowDescriptor,
        endpoint: SocketAddr,
        now: Instant,
    ) -> Option<Stream> {
        let key = flow_key(descriptor);
        let parked = self.parked.remove(&key)?;
        self.parked_bytes = self
            .parked_bytes
            .saturating_sub(parked_record_size(&parked.block));
        let matches = match self.wpack.decode(&parked.block.bytes) {
            Ok(DecodeOutcome::Fields(fields)) => {
                FlowDescriptor::from_fields(&fields).is_some_and(|decoded| &decoded == descriptor)
            }
            _ => false,
        };
        if !matches {
            self.wpack.release(&parked.block.references);
            self.stale_flow_keys += 1;
            return None;
        }
        self.resumed_flows += 1;
        Some(Stream {
            stream_id: parked.stream_id,
            key,
            endpoint,
            queue: VecDeque::new(),
            queued_bytes: 0,
            block: parked.block,
            last_admit: now,
            packets: parked.packets,
            bytes: parked.bytes,
        })
    }

    /// Move every quiet stream into the parked store.
    fn retire(&mut self, now: Instant) {
        let mut quiet: Vec<FlowDescriptor> = Vec::new();
        for (descriptor, stream) in &self.streams {
            if stream.queue.is_empty()
                && now.saturating_duration_since(stream.last_admit) >= IDLE_TIMEOUT
            {
                quiet.push(descriptor.clone());
            }
        }
        for descriptor in &quiet {
            self.park(descriptor, now);
        }
        self.forget_stale(now);
    }

    /// Forget parked flows nothing has used for [`FORGET_TIMEOUT`]: a flow that
    /// has been silent for ten minutes does not deserve a slot in the store,
    /// and its block's references are what the dynamic table wants back.
    fn forget_stale(&mut self, now: Instant) {
        let stale: Vec<u64> = self
            .parked
            .iter()
            .filter(|(_, flow)| now.saturating_duration_since(flow.last_seen) >= FORGET_TIMEOUT)
            .map(|(key, _)| *key)
            .collect();
        for key in stale {
            if let Some(record) = self.parked.remove(&key) {
                self.parked_bytes = self
                    .parked_bytes
                    .saturating_sub(parked_record_size(&record.block));
                self.wpack.release(&record.block.references);
            }
        }
    }

    /// Park the quietest stream to make room for a new one. Returns false when
    /// every stream still has data queued.
    fn park_quietest(&mut self, now: Instant) -> bool {
        let candidate = self
            .streams
            .iter()
            .filter(|(_, stream)| stream.queue.is_empty())
            .min_by_key(|(_, stream)| stream.last_admit)
            .map(|(descriptor, _)| descriptor.clone());
        match candidate {
            Some(descriptor) => {
                self.park(&descriptor, now);
                true
            }
            None => false,
        }
    }

    /// Drop a stream's scheduler state and keep its identity as a WPACK block.
    fn park(&mut self, descriptor: &FlowDescriptor, now: Instant) {
        let Some(stream) = self.streams.remove(descriptor) else {
            return;
        };
        let size = parked_record_size(&stream.block);
        let record = ParkedFlow {
            stream_id: stream.stream_id,
            block: stream.block,
            last_seen: now,
            packets: stream.packets,
            bytes: stream.bytes,
        };
        if let Some(replaced) = self.parked.insert(stream.key, record) {
            self.parked_bytes = self
                .parked_bytes
                .saturating_sub(parked_record_size(&replaced.block));
            self.wpack.release(&replaced.block.references);
        }
        self.parked_order.push_back(stream.key);
        self.parked_bytes = self.parked_bytes.saturating_add(size);
        self.retired_flows += 1;
        self.enforce_parked_budget();
    }

    /// Keep the parked store inside its byte budget, oldest first. Evicting a
    /// record releases the WPACK references its block held, which is what lets
    /// the dynamic table reuse those entries for the next flows.
    fn enforce_parked_budget(&mut self) {
        while self.parked_bytes > IDLE_FLOW_BUDGET_BYTES {
            let Some(key) = self.parked_order.pop_front() else {
                break;
            };
            let Some(record) = self.parked.remove(&key) else {
                continue;
            };
            self.parked_bytes = self
                .parked_bytes
                .saturating_sub(parked_record_size(&record.block));
            self.wpack.release(&record.block.references);
        }
    }
}

/// Fixed cost of a parked record: the block plus its lookup and counters.
fn parked_record_size(block: &Block) -> usize {
    block.bytes.len() + block.references.len() * 8 + PARKED_RECORD_OVERHEAD
}

/// FNV-1a over the flow's header field lines. The parked store is keyed by
/// this; a collision is detected by decoding the record and comparing the
/// descriptor, never by trusting the hash alone.
fn flow_key(descriptor: &FlowDescriptor) -> u64 {
    const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut hash = FNV_OFFSET;
    for (field, _) in descriptor.header_fields() {
        for byte in field.name {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(FNV_PRIME);
        }
        hash ^= 0xff;
        hash = hash.wrapping_mul(FNV_PRIME);
        for byte in field.value {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(FNV_PRIME);
        }
        hash ^= 0xfe;
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

fn address_bytes(address: IpAddr) -> Vec<u8> {
    match address {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    }
}

fn address_from_bytes(bytes: &[u8]) -> Option<IpAddr> {
    match bytes.len() {
        4 => Some(IpAddr::V4(Ipv4Addr::new(
            bytes[0], bytes[1], bytes[2], bytes[3],
        ))),
        16 => Some(IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(bytes).ok()?))),
        _ => None,
    }
}

fn protocol_number(value: &[u8]) -> Option<u8> {
    if value == b"tcp" {
        return Some(6);
    }
    if value == b"udp" {
        return Some(17);
    }
    if value == b"icmp" {
        return Some(1);
    }
    std::str::from_utf8(value).ok()?.parse::<u8>().ok()
}

fn field_value<'a>(fields: &'a [Field], name: &[u8]) -> Option<&'a [u8]> {
    fields
        .iter()
        .find(|field| field.name.as_slice() == name)
        .map(|field| field.value.as_slice())
}

fn transport_ports(packet: &[u8], offset: usize, protocol: u8) -> (u16, u16) {
    if !matches!(protocol, 6 | 17) {
        return (0, 0);
    }
    let Some(end) = offset.checked_add(4) else {
        return (0, 0);
    };
    let Some(ports) = packet.get(offset..end) else {
        return (0, 0);
    };
    (
        u16::from_be_bytes([ports[0], ports[1]]),
        u16::from_be_bytes([ports[2], ports[3]]),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build an IPv4 UDP datagram with the given addresses, ports and DSCP.
    fn ipv4_udp(dscp: u8, source_port: u16, destination_port: u16, payload: &[u8]) -> Vec<u8> {
        let mut packet = vec![0u8; 28];
        packet[0] = 0x45;
        packet[1] = dscp << 2;
        packet[2] = 0;
        packet[3] = (28 + payload.len()) as u8;
        packet[8] = 64;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&[10, 0, 0, 1]);
        packet[16..20].copy_from_slice(&[10, 0, 0, 2]);
        packet[20..22].copy_from_slice(&source_port.to_be_bytes());
        packet[22..24].copy_from_slice(&destination_port.to_be_bytes());
        packet[24..28].copy_from_slice(&(8u16 + payload.len() as u16).to_be_bytes());
        packet.extend_from_slice(payload);
        packet
    }

    fn descriptor(dscp: u8, destination_port: u16) -> FlowDescriptor {
        FlowDescriptor::from_ip_packet(
            &ipv4_udp(dscp, 40000, destination_port, b"payload"),
            3,
        )
        .expect("classify the inner packet")
    }

    fn endpoint() -> SocketAddr {
        "192.0.2.10:51820".parse().unwrap()
    }

    #[test]
    fn inner_packets_classify_into_flows() {
        let flow = descriptor(46, 443);
        assert_eq!(flow.peer, 3);
        assert_eq!(flow.protocol, 17);
        assert_eq!(flow.source, "10.0.0.1".parse::<IpAddr>().unwrap());
        assert_eq!(flow.destination, "10.0.0.2".parse::<IpAddr>().unwrap());
        assert_eq!(flow.source_port, 40000);
        assert_eq!(flow.destination_port, 443);
        assert_eq!(flow.dscp, 46);
        assert_eq!(flow.urgency(), 0);

        // A truncated header or an unknown IP version is not a flow.
        assert!(FlowDescriptor::from_ip_packet(&[0x45, 0x00], 0).is_none());
        assert!(FlowDescriptor::from_ip_packet(&[0x70; 40], 0).is_none());

        // A /16 header with no ports still classifies by its addresses.
        let mut icmp = ipv4_udp(0, 0, 0, b"");
        icmp[9] = 1;
        let flow = FlowDescriptor::from_ip_packet(&icmp, 1).unwrap();
        assert_eq!(flow.protocol, 1);
        assert_eq!(flow.source_port, 0);
        assert_eq!(flow.urgency(), 6);
    }

    #[test]
    fn urgency_follows_the_dscp_class() {
        assert_eq!(urgency_for_dscp(46), 0, "EF");
        assert_eq!(urgency_for_dscp(48), 0, "CS6");
        assert_eq!(urgency_for_dscp(34), 1, "AF41");
        assert_eq!(urgency_for_dscp(26), 2, "AF31");
        assert_eq!(urgency_for_dscp(18), 3, "AF21");
        assert_eq!(urgency_for_dscp(10), 4, "AF11");
        assert_eq!(urgency_for_dscp(8), 5, "CS1");
        assert_eq!(urgency_for_dscp(0), 6, "best effort");
        assert_eq!(urgency_for_dscp(63), 6, "unclassified");
    }

    #[test]
    fn a_header_block_round_trips_the_flow_identity() {
        let mut wpack = Wpack::new();
        for port in [443u16, 80, 53, 853] {
            let flow = descriptor(0, port);
            let header = flow.header_fields();
            let mut fields = Vec::new();
            let mut indexable = Vec::new();
            for (field, indexing) in header {
                fields.push(field);
                indexable.push(matches!(indexing, Indexing::Indexable));
            }
            let block = wpack.encode(&fields, &indexable);
            match wpack.decode(&block.bytes).unwrap() {
                DecodeOutcome::Fields(decoded) => {
                    assert_eq!(FlowDescriptor::from_fields(&decoded), Some(flow));
                }
                other => panic!("expected fields, got {other:?}"),
            }
            wpack.release(&block.references);
        }
    }

    #[test]
    fn a_flow_key_is_stable_and_sensitive_to_every_field() {
        let base = descriptor(0, 443);
        assert_eq!(flow_key(&base), flow_key(&descriptor(0, 443)));
        assert_ne!(flow_key(&base), flow_key(&descriptor(0, 80)));
        assert_ne!(flow_key(&base), flow_key(&descriptor(46, 443)));
    }

    #[test]
    fn urgent_datagrams_leave_before_bulk_datagrams() {
        let mut hydra = Hydra::new();
        let now = Instant::now();
        let bulk = descriptor(0, 80);
        let urgent = descriptor(46, 443);

        // The bulk flow is offered first, exactly as a burst of a large
        // download would arrive before the interactive packet behind it.
        for _ in 0..4 {
            assert!(matches!(
                hydra.admit(
                    bulk.clone(),
                    Bytes::from_static(b"bulk"),
                    endpoint(),
                    now
                ),
                Admission::Queued { stream_id: 0 }
            ));
        }
        let Admission::Queued { stream_id } =
            hydra.admit(urgent.clone(), Bytes::from_static(b"urgent"), endpoint(), now)
        else {
            panic!("the urgent datagram must be queued");
        };
        assert_eq!(stream_id, STREAM_ID_STEP, "stream IDs advance QUIC-style");

        let round = hydra.schedule(ROUND_BUDGET_BYTES, now);
        assert_eq!(round.len(), 5);
        assert_eq!(&round[0].bytes[..], b"urgent");
        assert!(!hydra.has_pending());
    }

    #[test]
    fn equal_flows_share_a_round_evenly() {
        let mut hydra = Hydra::new();
        let now = Instant::now();
        let first = descriptor(0, 80);
        let second = descriptor(0, 443);
        for _ in 0..4 {
            hydra.admit(first.clone(), Bytes::from_static(b"a"), endpoint(), now);
            hydra.admit(second.clone(), Bytes::from_static(b"b"), endpoint(), now);
        }

        let round = hydra.schedule(ROUND_BUDGET_BYTES, now);
        assert_eq!(round.len(), 8);
        let order: Vec<u8> = round.iter().map(|packet| packet.bytes[0]).collect();
        assert_eq!(order, vec![b'a', b'b', b'a', b'b', b'a', b'b', b'a', b'b']);
    }

    #[test]
    fn a_round_is_bounded_by_its_budget() {
        let mut hydra = Hydra::new();
        let now = Instant::now();
        let flow = descriptor(0, 80);
        let payload = vec![7u8; 1000];
        for _ in 0..16 {
            hydra.admit(
                flow.clone(),
                Bytes::from(payload.clone()),
                endpoint(),
                now,
            );
        }

        let first_round = hydra.schedule(4000, now);
        assert_eq!(first_round.len(), 4, "four 1000-byte datagrams fit");
        assert!(hydra.has_pending(), "the rest waits for the next round");

        let mut drained = first_round.len();
        while hydra.has_pending() {
            let round = hydra.schedule(4000, now);
            assert!(!round.is_empty());
            drained += round.len();
        }
        assert_eq!(drained, 16);
    }

    #[test]
    fn a_single_flow_cannot_fill_the_stream_window() {
        let mut hydra = Hydra::new();
        let now = Instant::now();
        let flow = descriptor(0, 80);
        let payload = vec![3u8; 8192];
        let mut queued = 0;
        loop {
            match hydra.admit(flow.clone(), Bytes::from(payload.clone()), endpoint(), now) {
                Admission::Queued { .. } => queued += 1,
                Admission::StreamFlowControlled { .. } => break,
                other => panic!("unexpected admission: {other:?}"),
            }
            assert!(queued <= STREAM_WINDOW_BYTES / payload.len() + 1);
        }
        assert_eq!(queued, STREAM_WINDOW_BYTES / payload.len());
        assert_eq!(hydra.snapshot().dropped_packets, 1);
        assert_eq!(hydra.snapshot().queued_bytes, queued * payload.len());
    }

    #[test]
    fn the_connection_window_caps_the_whole_tunnel() {
        let mut hydra = Hydra::new();
        let now = Instant::now();
        let payload = vec![3u8; 60 * 1024];
        // Each stream may hold one 60 KiB datagram; the connection window is
        // what stops the fifth.
        for port in 0..(CONNECTION_WINDOW_BYTES / payload.len()) {
            let flow = descriptor(0, 8000 + port as u16);
            match hydra.admit(flow, Bytes::from(payload.clone()), endpoint(), now) {
                Admission::Queued { .. } => {}
                other => panic!("unexpected admission: {other:?}"),
            }
        }
        let flow = descriptor(0, 65535);
        assert_eq!(
            hydra.admit(flow, Bytes::from(payload.clone()), endpoint(), now),
            Admission::ConnectionFlowControlled
        );
    }

    #[test]
    fn quiet_flows_park_into_the_header_store_and_resume_with_their_identity() {
        let mut hydra = Hydra::new();
        let start = Instant::now();
        let flow = descriptor(0, 443);

        let Admission::Queued { stream_id } = hydra.admit(
            flow.clone(),
            Bytes::from_static(b"first"),
            endpoint(),
            start,
        ) else {
            panic!("the first datagram must be queued");
        };
        assert_eq!(hydra.schedule(ROUND_BUDGET_BYTES, start).len(), 1);

        // Nothing happens before the idle timeout.
        let snapshot = hydra.snapshot();
        assert_eq!(snapshot.active_streams, 1);
        assert_eq!(snapshot.parked_flows, 0);

        // Once the flow is quiet for IDLE_TIMEOUT it is parked, and the only
        // thing left of it is a WPACK header block.
        let later = start + IDLE_TIMEOUT;
        assert!(hydra.schedule(ROUND_BUDGET_BYTES, later).is_empty());
        let snapshot = hydra.snapshot();
        assert_eq!(snapshot.active_streams, 0);
        assert_eq!(snapshot.parked_flows, 1);
        assert!(snapshot.parked_bytes > 0);
        assert_eq!(snapshot.header_blocks_decoded, 0);

        // Speaking again decodes the block once and resumes the same stream.
        let Admission::Queued {
            stream_id: resumed_id,
        } = hydra.admit(
            flow.clone(),
            Bytes::from_static(b"second"),
            endpoint(),
            later,
        ) else {
            panic!("the returning datagram must be queued");
        };
        assert_eq!(resumed_id, stream_id);
        let snapshot = hydra.snapshot();
        assert_eq!(snapshot.resumed_flows, 1);
        assert_eq!(snapshot.parked_flows, 0);
        assert_eq!(snapshot.header_blocks_decoded, 1);
        assert_eq!(snapshot.scheduled_packets, 1);
    }

    #[test]
    fn the_parked_store_stays_inside_its_byte_budget() {
        let mut hydra = Hydra::new();
        let start = Instant::now();
        // One flow per destination port, each parked after a single datagram.
        for port in 0..600u16 {
            let flow = FlowDescriptor {
                peer: 0,
                protocol: 17,
                source: "10.0.0.1".parse().unwrap(),
                destination: "10.0.0.2".parse().unwrap(),
                source_port: 40000,
                destination_port: port,
                dscp: 0,
            };
            hydra.admit(flow, Bytes::from_static(b"x"), endpoint(), start);
        }
        let snapshot = hydra.snapshot();
        assert_eq!(snapshot.active_streams, MAX_STREAMS);
        assert!(snapshot.dropped_packets > 0, "the rest did not fit");

        // Drain the queued datagrams, then let the flows go quiet.
        while hydra.has_pending() {
            assert!(!hydra.schedule(ROUND_BUDGET_BYTES, start).is_empty());
        }
        assert!(hydra.schedule(ROUND_BUDGET_BYTES, start + IDLE_TIMEOUT).is_empty());

        let snapshot = hydra.snapshot();
        assert_eq!(snapshot.active_streams, 0);
        assert_eq!(snapshot.parked_flows, MAX_STREAMS);
        assert!(
            snapshot.parked_bytes <= IDLE_FLOW_BUDGET_BYTES,
            "parked store grew past its budget: {}",
            snapshot.parked_bytes
        );
    }
}
