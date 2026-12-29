//! HYDRA: HTTP/3-like multiplexing for the AmneziaWG userspace engine.
//!
//! HYDRA — named for the many-headed serpent: many independent streams over
//! one UDP association — is the engine's internal multiplexing scheduler. It
//! replaces the old `sendmmsg` batching: datagrams are no longer coalesced
//! into one syscall, they are interleaved across independent logical streams
//! and handed to the socket one at a time.
//!
//! The design is borrowed from HTTP/3 over QUIC (RFC 9114 over RFC 9000),
//! adapted to one hard constraint of this engine:
//!
//! ## Wire compatibility invariant
//!
//! The peer speaks AmneziaWG, not QUIC and not HYDRA. HYDRA therefore never
//! adds a header, length prefix, or any other framing to a datagram, and it
//! never splits or merges datagrams: `bytes` entering HYDRA leave it
//! byte-for-byte identical, one `send_to` per datagram. Stream IDs are local
//! scheduler identities only — they exist so that one blocked stream cannot
//! stall the others, exactly the property HTTP/3 gets from QUIC streams
//! (RFC 9114 §2: "Streams are independent of each other, so one stream that
//! is blocked or suffers packet loss does not prevent progress on other
//! streams"), without changing what the peer receives.
//!
//! ## Mapping from QUIC / HTTP/3
//!
//! | QUIC / HTTP/3 (RFC 9000 / RFC 9114) | HYDRA in this engine |
//! |-------------------------------------|----------------------|
//! | Connection identified by connection ID, survives address change (§2) | "Connection" is the peer association keyed by its current UDP endpoint; endpoint roaming creates a fresh connection state |
//! | Stream ID low two bits: initiator + directionality (Table 1, §2) | [`StreamId`] uses the same encoding: local (client) bidirectional data streams `0x…0`, the single local unidirectional control stream `0x…2` |
//! | One critical control stream per connection; SETTINGS must be its first frame (RFC 9114 §6.2.1) | One control stream per connection carrying handshake/cookie datagrams; it bypasses pacing and data credit so a paced backlog can never delay a handshake — but consecutive control selections are bounded ([`HydraConfig::max_control_burst`]) so a control flood cannot starve data forever |
//! | Per-stream + connection flow control: receiver advertises absolute byte limits, sender must not exceed either (RFC 9000 §4) | Per-stream + per-connection credit windows limit how much of one stream/connection may be selected in a round; neither limit is peer-negotiated (see below) |
//! | `MAX_STREAMS`: a bound on concurrently open streams (§2.1, §19.11) | [`HydraConfig::max_data_streams_per_connection`] bounds opened data streams; HTTP/3 expects at least 100 concurrent request streams (RFC 9114 §2.2), HYDRA defaults to 128 |
//! | Extensible Priorities (RFC 9218): urgency 0–7 (default 3) and an incremental flag; non-incremental responses are served whole, serially | [`StreamPriority`] on explicitly opened data streams: lowest urgency first, non-incremental before incremental within an urgency, non-incremental streams drain serially, incremental streams round-robin |
//! | Hierarchical scheduling: a connection's share must not grow merely because it opened more streams | Two-level selection — connections round-robin first, streams within a connection second — so stream count buys no extra share |
//! | Congestion control is connection-wide, shared by all streams (RFC 9114 §2) | Titanium remains the per-connection (per-endpoint) pacer/congestion controller; HYDRA only decides *which stream's* datagram goes next |
//! | Streams are ordered byte streams; data may be split across packets | HYDRA streams carry whole datagrams (the RFC 9221 unreliable-datagram shape, not the RFC 9000 STREAM shape): per-stream order is preserved, datagrams are never fragmented, and credit is charged for the whole datagram |
//!
//! ## Flow control: local credit, not a wire negotiation
//!
//! In QUIC the receiver advertises `MAX_STREAM_DATA` / `MAX_DATA` limits and
//! the sender must not exceed them; an update is typically sent when the
//! available credit falls below half the window. There is no HYDRA receiver
//! on the wire, so HYDRA credit cannot be a peer budget. It is a *local
//! scheduling quantum*: selecting a datagram charges its length against its
//! stream credit and its connection credit. A stream whose credit is
//! exhausted is skipped for the rest of the round — it blocks only itself
//! (and, for connection credit, only its own connection) — while other
//! streams keep flowing. When every non-parked stream is credit-blocked, a
//! new credit round tops the windows back up (the local analogue of
//! `MAX_STREAM_DATA`/`MAX_DATA` arriving), so credit bounds burst
//! interleaving and fairness, never throughput, and no datagram is ever
//! dropped for lack of credit. A single datagram larger than a window is
//! always allowed through (datagrams are atomic; refusing it would deadlock
//! the round refill).
//!
//! ## Scheduling: hierarchy, priorities, bounded control
//!
//! Selection (`next_packet`) is two-level and allocation-free. First,
//! connections are served round-robin; only then is a stream chosen inside
//! the selected connection. A flat stream-level round-robin would let a
//! connection that opened 128 streams take 128x the share of a connection
//! with one stream — the hierarchical form (the same reason HTTP/2 had a
//! priority tree and RFC 9218 replaced it with absolute urgencies) makes
//! stream count irrelevant to a connection's share. Inside a connection,
//! streams are ordered by [`StreamPriority`]: lowest urgency first;
//! within one urgency, non-incremental streams are served serially (kept
//! current until they drain or block — RFC 9218 §4.2's reasoning: a
//! response that cannot be processed incrementally gains nothing from
//! concurrency), incremental streams round-robin. The engine today puts
//! all transport datagrams on the default-priority stream; explicit
//! priorities are the classification hook for per-stream enqueue.
//!
//! The control stream keeps its bypass of pacing and credit, but its
//! strict priority is bounded: after `max_control_burst` consecutive
//! control selections, pending (non-parked) data goes next. Parked or
//! absent data never blocks control — a handshake behind a paced backlog
//! is still served immediately.
//!
//! Windows are deliberately *not* auto-tuned the way QUIC receive windows
//! are. QUIC autotuning grows the window when updates arrive faster than
//! ~2 RTTs, because a window smaller than the bandwidth-delay product caps
//! throughput [quic-go flow control]. HYDRA credit caps nothing: refill at
//! a round boundary is instant and local, so a bigger window would only
//! coarsen fairness granularity, never raise throughput.
//!
//! ## Parking instead of sleeping: why HYDRA exists
//!
//! The old send path processed one wake-up's datagrams strictly in order and
//! coalesced the ready prefix into a `sendmmsg`. If the pacer delayed a
//! datagram for peer A, the sending task slept inline — every datagram
//! queued behind it in that wake-up, including peer B's traffic and
//! handshakes, waited too. That is head-of-line blocking of exactly the kind
//! HTTP/3/QUIC multiplexing exists to remove (RFC 9114 §1: with TCP, "a lost
//! or reordered packet causes all active transactions to experience a
//! stall"; QUIC scopes the stall to the affected streams).
//!
//! HYDRA replaces the inline sleep with parking: when Titanium's `reserve`
//! delays a selected data datagram, the engine calls [`HydraMux::defer`],
//! which parks that stream until the pacing deadline and puts the datagram
//! back at its head. The scheduler then serves any other ready stream —
//! another connection, or the control stream. Only when *every* remaining
//! stream is parked does the engine sleep, until the earliest deadline. A
//! parked datagram carries `pacing_reserved = true` so it is not reserved
//! twice (re-reserving would advance Titanium's schedule on every wake-up
//! and the datagram could be deferred forever).
//!
//! ## Scope
//!
//! The engine builds one `HydraMux` per send wake-up — the same scope the
//! `sendmmsg` batch had — enqueues that wake-up's datagrams, and drains the
//! mux before returning, so pacing backpressure still reaches the TUN/socket
//! tasks that produced the packets. The mux itself is a reusable stateful
//! scheduler: a caller that keeps it across wake-ups gets cross-wake-up
//! fairness for free, which the engine does not need today because its tasks
//! already await delivery.

use bytes::Bytes;
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::time::Instant;

/// Whether a datagram travels on the connection's control stream or on a
/// data stream. This mirrors HTTP/3's split between the dedicated control
/// stream and request streams (RFC 9114 §6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum StreamKind {
    /// Handshake and cookie-reply datagrams. Served first, never paced,
    /// never charged against data credit.
    Control,
    /// Ordinary AmneziaWG transport datagrams: paced by Titanium, charged
    /// against stream/connection credit, round-robin multiplexed.
    Data,
}

/// RFC 9218-style priority of a data stream: an urgency in `0..=7`
/// (0 most urgent, default 3) and an incremental flag. Within one urgency,
/// non-incremental streams are served before incremental ones and drain
/// serially; incremental streams are served round-robin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StreamPriority {
    pub urgency: u8,
    pub incremental: bool,
}

impl StreamPriority {
    /// The RFC 9218 default: urgency 3, non-incremental.
    pub(crate) const DEFAULT: Self = Self::new(3, false);
    /// The control stream's class: most urgent, non-incremental.
    pub(crate) const CONTROL: Self = Self::new(0, false);

    pub(crate) const fn new(urgency: u8, incremental: bool) -> Self {
        Self {
            urgency: if urgency > 7 { 7 } else { urgency },
            incremental,
        }
    }

    /// Ordering class: lower urgency first, non-incremental before
    /// incremental at the same urgency.
    const fn class(self) -> (u8, bool) {
        (self.urgency, self.incremental)
    }
}

impl Default for StreamPriority {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// QUIC-style stream identifier (RFC 9000 §2, Table 1).
///
/// The two low bits encode the initiator and directionality — bit 0 is the
/// initiator (0 = local/"client", 1 = remote/"server"), bit 1 is set for
/// unidirectional streams — and the remaining bits are a per-type sequence
/// number starting at 0 and stepping by 4 in raw value:
///
/// | Raw low bits | Meaning |
/// |--------------|---------|
/// | `0x0` | local-initiated bidirectional (data streams) |
/// | `0x1` | remote-initiated bidirectional (reserved; the AWG peer opens no HYDRA streams) |
/// | `0x2` | local-initiated unidirectional (the control stream) |
/// | `0x3` | remote-initiated unidirectional (reserved) |
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct StreamId(u64);

// The encoding constructors/accessors are the module's reusable API surface;
// the engine itself only needs `CONTROL_STREAM` and
// `client_bidirectional` today, and the rest is exercised by the tests.
#[allow(dead_code)]
impl StreamId {
    /// The single local-initiated unidirectional control stream, raw `0x2`.
    pub(crate) const CONTROL_STREAM: Self = Self::client_unidirectional(0);

    const fn from_parts(server_initiated: bool, unidirectional: bool, sequence: u64) -> Self {
        Self((sequence << 2) | (server_initiated as u64) | ((unidirectional as u64) << 1))
    }

    /// Local-initiated bidirectional stream number `sequence` (`0x0` type).
    pub(crate) const fn client_bidirectional(sequence: u64) -> Self {
        Self::from_parts(false, false, sequence)
    }

    /// Remote-initiated bidirectional stream number `sequence` (`0x1` type).
    pub(crate) const fn server_bidirectional(sequence: u64) -> Self {
        Self::from_parts(true, false, sequence)
    }

    /// Local-initiated unidirectional stream number `sequence` (`0x2` type).
    pub(crate) const fn client_unidirectional(sequence: u64) -> Self {
        Self::from_parts(false, true, sequence)
    }

    /// Remote-initiated unidirectional stream number `sequence` (`0x3` type).
    pub(crate) const fn server_unidirectional(sequence: u64) -> Self {
        Self::from_parts(true, true, sequence)
    }

    pub(crate) const fn raw(self) -> u64 {
        self.0
    }

    /// Per-type sequence number: 0 for the first stream of this type, then
    /// 1, 2, … (raw values step by 4).
    pub(crate) const fn sequence(self) -> u64 {
        self.0 >> 2
    }

    /// True when the local endpoint initiated this stream (QUIC "client").
    pub(crate) const fn initiator_is_local(self) -> bool {
        self.0 & 0x1 == 0
    }

    pub(crate) const fn is_unidirectional(self) -> bool {
        self.0 & 0x2 != 0
    }

    pub(crate) const fn is_bidirectional(self) -> bool {
        self.0 & 0x2 == 0
    }
}

/// Bounds for one [`HydraMux`]. All windows are scheduling quanta (see the
/// module docs), not wire-negotiated limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HydraConfig {
    /// Maximum concurrently open data streams per connection, the analogue
    /// of QUIC `MAX_STREAMS` (RFC 9000 §19.11). HTTP/3 servers are expected
    /// to allow at least 100 concurrent request streams (RFC 9114 §2.2).
    pub max_data_streams_per_connection: usize,
    /// Per-stream credit window in bytes: how much of one stream may be
    /// selected in one credit round before other streams go first.
    pub stream_window_bytes: u64,
    /// Per-connection credit window in bytes, charged across all of the
    /// connection's data streams (the `MAX_DATA` analogue).
    pub connection_window_bytes: u64,
    /// Maximum number of consecutive control-stream selections before
    /// pending data is served next. Bounds control priority so a control
    /// flood cannot starve data indefinitely; parked/absent data still
    /// never delays control.
    pub max_control_burst: usize,
}

impl Default for HydraConfig {
    fn default() -> Self {
        Self {
            max_data_streams_per_connection: 128,
            // 256 KiB / 1 MiB: large enough that ordinary TUN bursts are
            // interleaved only for fairness between streams/connections,
            // small enough that one bulk stream cannot monopolise a round.
            // Credit refills at round boundaries, so these values never cap
            // throughput.
            stream_window_bytes: 256 * 1024,
            connection_window_bytes: 1024 * 1024,
            // Handshakes are one or two datagrams per connection per
            // wake-up in practice; 8 leaves generous headroom while still
            // guaranteeing data its turn after a bounded control run.
            max_control_burst: 8,
        }
    }
}

/// One datagram selected by the mux and handed to the engine for sending.
#[derive(Debug)]
pub(crate) struct QueuedPacket {
    pub endpoint: SocketAddr,
    pub stream_id: StreamId,
    pub kind: StreamKind,
    pub bytes: Bytes,
    /// True when this datagram was already given a Titanium pacing
    /// reservation and then parked via [`HydraMux::defer`]. The engine must
    /// not reserve it a second time: every reservation advances Titanium's
    /// schedule, so re-reserving after the wait would defer it again.
    pub pacing_reserved: bool,
}

/// A datagram waiting in a stream queue. Kept separate from
/// [`QueuedPacket`] so the `pacing_reserved` flag survives parking.
#[derive(Debug)]
struct QueuedDatagram {
    bytes: Bytes,
    pacing_reserved: bool,
}

#[derive(Debug)]
struct StreamState {
    id: StreamId,
    priority: StreamPriority,
    queue: VecDeque<QueuedDatagram>,
    /// Remaining credit in the current round (data streams only; the
    /// control stream is never charged).
    credit: u64,
    window: u64,
    /// Absolute offset of the next byte to select, in the RFC 9000 §4
    /// sense: the sum of datagram lengths selected from this stream and not
    /// deferred back.
    send_offset: u64,
    /// Pacing deadline until which this stream is parked. `None` or a past
    /// instant means the stream is ready.
    parked_until: Option<Instant>,
}

impl StreamState {
    fn new(id: StreamId, window: u64, priority: StreamPriority) -> Self {
        Self {
            id,
            priority,
            queue: VecDeque::new(),
            credit: window,
            window,
            send_offset: 0,
            parked_until: None,
        }
    }

    fn is_parked(&self, now: Instant) -> bool {
        self.parked_until.is_some_and(|until| until > now)
    }

    fn front_len(&self) -> Option<u64> {
        self.queue.front().map(|datagram| datagram.bytes.len() as u64)
    }

    /// Whether the head datagram may be selected at `now`: queue non-empty,
    /// not parked, and both credits cover the whole datagram. A datagram
    /// larger than a window is selectable anyway — datagrams are atomic,
    /// and refusing it would make the credit-refill round spin forever.
    fn is_selectable(
        &self,
        connection_credit: u64,
        connection_window: u64,
        now: Instant,
    ) -> bool {
        match self.front_len() {
            Some(len) if !self.is_parked(now) => {
                let oversized = len > self.window || len > connection_window;
                oversized || (self.credit >= len && connection_credit >= len)
            }
            _ => false,
        }
    }
}

#[derive(Debug)]
struct ConnectionState {
    endpoint: SocketAddr,
    control: StreamState,
    /// Data streams in opening order; index 0 is the default stream the
    /// engine enqueues ordinary transport datagrams on.
    data_streams: Vec<StreamState>,
    next_data_sequence: u64,
    connection_credit: u64,
    connection_window: u64,
    connection_send_offset: u64,
    /// Round-robin cursor over `data_streams` for incremental streams and
    /// for the first selection of a non-incremental one. Stored unreduced;
    /// reduced modulo the stream count on each selection.
    next_stream: usize,
    /// Data stream index of the non-incremental stream currently being
    /// drained serially, if any. Cleared when an incremental stream is
    /// served; a stale index is harmless because selectability and
    /// priority class are rechecked on every selection.
    current_stream: Option<usize>,
}

impl ConnectionState {
    fn new(endpoint: SocketAddr, config: HydraConfig) -> Self {
        Self {
            endpoint,
            control: StreamState::new(
                StreamId::CONTROL_STREAM,
                config.stream_window_bytes,
                StreamPriority::CONTROL,
            ),
            data_streams: Vec::new(),
            next_data_sequence: 0,
            connection_credit: config.connection_window_bytes,
            connection_window: config.connection_window_bytes,
            connection_send_offset: 0,
            next_stream: 0,
            current_stream: None,
        }
    }

    fn open_data_stream(
        &mut self,
        max_streams: usize,
        stream_window: u64,
        priority: StreamPriority,
    ) -> Option<StreamId> {
        if self.data_streams.len() >= max_streams {
            return None;
        }
        let id = StreamId::client_bidirectional(self.next_data_sequence);
        self.next_data_sequence += 1;
        self.data_streams.push(StreamState::new(id, stream_window, priority));
        Some(id)
    }

    fn default_data_stream(&mut self, max_streams: usize, stream_window: u64) -> &mut StreamState {
        if self.data_streams.is_empty() {
            // `HydraMux::new` clamps `max_streams` to at least 1, so opening
            // the first stream cannot fail.
            let _ = self.open_data_stream(max_streams, stream_window, StreamPriority::DEFAULT);
        }
        &mut self.data_streams[0]
    }
}

/// Counters describing what a mux has done since construction, for tests
/// and diagnostics. `selected_*` counts every selection — including a
/// datagram that was selected, deferred (parked), and selected again.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HydraStats {
    pub selected_packets: u64,
    pub selected_bytes: u64,
    pub deferred_packets: u64,
    pub credit_refills: u64,
}

/// The HYDRA multiplexing scheduler: hierarchical selection (connections
/// round-robin first, streams by priority/class within a connection),
/// per-stream and per-connection credit, and a control stream whose
/// strict priority is bounded by `max_control_burst`. Pure scheduling —
/// it performs no I/O and never sleeps; the caller
/// (`engine::send_network_packets`) owns the sockets and the sleeping.
pub(crate) struct HydraMux {
    config: HydraConfig,
    /// Connections in first-seen order, so scheduling order is
    /// deterministic (a `HashMap` alone would make it run-dependent).
    connections: Vec<ConnectionState>,
    connection_index: HashMap<SocketAddr, usize>,
    /// Connection index where the next hierarchical scan starts. Stored
    /// unreduced; reduced modulo the connection count on each selection.
    next_connection: usize,
    /// Consecutive control selections since the last data selection.
    control_burst: usize,
    selected_packets: u64,
    selected_bytes: u64,
    deferred_packets: u64,
    credit_refills: u64,
}

impl HydraMux {
    pub(crate) fn new(mut config: HydraConfig) -> Self {
        // Normalise so the scheduler always makes progress: at least one
        // data stream and non-zero windows. (A connection window smaller
        // than a stream window is legitimate: it is simply the stricter
        // aggregate bound, and the oversized-datagram path in selection
        // still guarantees progress.)
        config.max_data_streams_per_connection = config.max_data_streams_per_connection.max(1);
        config.stream_window_bytes = config.stream_window_bytes.max(1);
        config.connection_window_bytes = config.connection_window_bytes.max(1);
        config.max_control_burst = config.max_control_burst.max(1);
        Self {
            config,
            connections: Vec::new(),
            connection_index: HashMap::new(),
            next_connection: 0,
            control_burst: 0,
            selected_packets: 0,
            selected_bytes: 0,
            deferred_packets: 0,
            credit_refills: 0,
        }
    }

    fn connection_or_insert(&mut self, endpoint: SocketAddr) -> &mut ConnectionState {
        if let Some(&index) = self.connection_index.get(&endpoint) {
            return &mut self.connections[index];
        }
        let index = self.connections.len();
        self.connections.push(ConnectionState::new(endpoint, self.config));
        self.connection_index.insert(endpoint, index);
        &mut self.connections[index]
    }

    fn connection_index_of(&self, endpoint: SocketAddr) -> Option<usize> {
        self.connection_index.get(&endpoint).copied()
    }

    /// Open the next local-initiated bidirectional data stream for
    /// `endpoint`, like a QUIC endpoint opening a stream within the peer's
    /// `MAX_STREAMS` limit. Returns `None` when the connection already has
    /// [`HydraConfig::max_data_streams_per_connection`] data streams.
    // Part of the reusable mux API (per-stream enqueue below builds on
    // opened streams); the engine's default-stream path does not need it
    // yet, and the tests exercise it.
    #[allow(dead_code)]
    pub(crate) fn open_data_stream(&mut self, endpoint: SocketAddr) -> Option<StreamId> {
        self.open_data_stream_with_priority(endpoint, StreamPriority::DEFAULT)
    }

    /// Open a data stream with an explicit RFC 9218-style priority.
    /// Same `MAX_STREAMS`-style limit as [`HydraMux::open_data_stream`].
    /// The engine's default stream uses [`StreamPriority::DEFAULT`]; this
    /// is the classification hook for per-stream enqueue.
    #[allow(dead_code)]
    pub(crate) fn open_data_stream_with_priority(
        &mut self,
        endpoint: SocketAddr,
        priority: StreamPriority,
    ) -> Option<StreamId> {
        let (max_streams, window) = (
            self.config.max_data_streams_per_connection,
            self.config.stream_window_bytes,
        );
        self.connection_or_insert(endpoint)
            .open_data_stream(max_streams, window, priority)
    }

    /// Enqueue a datagram on its default stream: the connection's single
    /// control stream for [`StreamKind::Control`], or its first data stream
    /// for [`StreamKind::Data`] (opened on first use). This is the path the
    /// engine uses; per-stream order is preserved.
    pub(crate) fn enqueue_datagram(
        &mut self,
        endpoint: SocketAddr,
        kind: StreamKind,
        bytes: Bytes,
    ) -> StreamId {
        let (max_streams, window) = (
            self.config.max_data_streams_per_connection,
            self.config.stream_window_bytes,
        );
        let connection = self.connection_or_insert(endpoint);
        match kind {
            StreamKind::Control => {
                connection.control.queue.push_back(QueuedDatagram {
                    bytes,
                    pacing_reserved: false,
                });
                StreamId::CONTROL_STREAM
            }
            StreamKind::Data => {
                let stream = connection.default_data_stream(max_streams, window);
                let id = stream.id;
                stream.queue.push_back(QueuedDatagram {
                    bytes,
                    pacing_reserved: false,
                });
                id
            }
        }
    }

    /// Enqueue a datagram on an explicitly opened stream. Control datagrams
    /// must name [`StreamId::CONTROL_STREAM`]; data datagrams must name a
    /// stream previously returned by [`HydraMux::open_data_stream`] (or the
    /// default stream already in use). Returns `false` — and queues nothing —
    /// when the stream does not exist, so the caller can fall back to
    /// [`HydraMux::enqueue_datagram`] instead of silently losing the packet.
    #[allow(dead_code)]
    pub(crate) fn enqueue(
        &mut self,
        endpoint: SocketAddr,
        kind: StreamKind,
        stream_id: StreamId,
        bytes: Bytes,
    ) -> bool {
        match kind {
            StreamKind::Control => {
                if stream_id != StreamId::CONTROL_STREAM {
                    return false;
                }
                self.connection_or_insert(endpoint)
                    .control
                    .queue
                    .push_back(QueuedDatagram {
                        bytes,
                        pacing_reserved: false,
                    });
                true
            }
            StreamKind::Data => {
                let Some(index) = self.connection_index_of(endpoint) else {
                    return false;
                };
                let Some(stream) = self.connections[index]
                    .data_streams
                    .iter_mut()
                    .find(|stream| stream.id == stream_id)
                else {
                    return false;
                };
                stream.queue.push_back(QueuedDatagram {
                    bytes,
                    pacing_reserved: false,
                });
                true
            }
        }
    }

    /// Select the next datagram to send at `now`.
    ///
    /// Control datagrams are served before data — a handshake must never
    /// wait behind a paced backlog — but the run is bounded: after
    /// `max_control_burst` consecutive control selections, pending
    /// (non-parked) data is served next, so control cannot starve data
    /// indefinitely. Parked or absent data never delays control.
    ///
    /// Data selection is hierarchical: connections round-robin first, then
    /// streams inside the connection by priority class (see
    /// `select_from_connection`), skipping empty, parked, and
    /// credit-blocked streams; when every non-parked stream is
    /// credit-blocked a credit round boundary refills the windows and
    /// selection retries, so credit never deadlocks the mux. Returns
    /// `None` when the mux is empty or every queued stream is parked —
    /// [`HydraMux::earliest_wakeup`] then says when to call again.
    pub(crate) fn next_packet(&mut self, now: Instant) -> Option<QueuedPacket> {
        if self.control_burst < self.config.max_control_burst || !self.has_pending_data(now) {
            if let Some(packet) = self.take_control_packet() {
                self.control_burst += 1;
                self.record_selection(&packet);
                return Some(packet);
            }
        }

        loop {
            if let Some(packet) = self.next_data_packet(now) {
                self.control_burst = 0;
                self.record_selection(&packet);
                return Some(packet);
            }
            if self.credit_blocked_exists(now) {
                self.refill_credit_round();
                continue;
            }
            break;
        }

        // No data is selectable (empty, or every queued stream parked for
        // pacing): control still bypasses, as it always has.
        if let Some(packet) = self.take_control_packet() {
            self.control_burst += 1;
            self.record_selection(&packet);
            return Some(packet);
        }
        None
    }

    fn record_selection(&mut self, packet: &QueuedPacket) {
        self.selected_packets += 1;
        self.selected_bytes += packet.bytes.len() as u64;
    }

    /// Pop the head control datagram of the first connection (in
    /// first-seen order) that has one, charging only the connection
    /// offset — control is never charged against data credit.
    fn take_control_packet(&mut self) -> Option<QueuedPacket> {
        for connection in &mut self.connections {
            if let Some(datagram) = connection.control.queue.pop_front() {
                let len = datagram.bytes.len() as u64;
                connection.control.send_offset += len;
                connection.connection_send_offset += len;
                return Some(QueuedPacket {
                    endpoint: connection.endpoint,
                    stream_id: StreamId::CONTROL_STREAM,
                    kind: StreamKind::Control,
                    bytes: datagram.bytes,
                    pacing_reserved: datagram.pacing_reserved,
                });
            }
        }
        None
    }

    /// Whether any data stream has a queued, non-parked datagram. Credit
    /// state is ignored on purpose: a credit-blocked stream becomes
    /// selectable at the next internal refill round, with no time passing,
    /// so it counts as pending for the control-burst bound.
    fn has_pending_data(&self, now: Instant) -> bool {
        self.connections
            .iter()
            .flat_map(|connection| connection.data_streams.iter())
            .any(|stream| !stream.queue.is_empty() && !stream.is_parked(now))
    }

    /// Hierarchical selection: connections round-robin (fair per
    /// connection, regardless of how many streams each opened), then
    /// `select_from_connection` inside the chosen connection. Cursor
    /// indices only — no per-selection allocation.
    fn next_data_packet(&mut self, now: Instant) -> Option<QueuedPacket> {
        let connection_count = self.connections.len();
        if connection_count == 0 {
            return None;
        }
        for step in 0..connection_count {
            let connection_index = (self.next_connection + step) % connection_count;
            if let Some(packet) = self.select_from_connection(connection_index, now) {
                self.next_connection = connection_index + 1;
                return Some(packet);
            }
        }
        None
    }

    /// Select one datagram inside a connection: the best priority class
    /// among selectable streams wins (lowest urgency; non-incremental
    /// before incremental). A non-incremental stream at the best class is
    /// kept current and drained serially until it empties or blocks;
    /// incremental streams are served round-robin.
    fn select_from_connection(
        &mut self,
        connection_index: usize,
        now: Instant,
    ) -> Option<QueuedPacket> {
        let stream_count = self.connections[connection_index].data_streams.len();
        if stream_count == 0 {
            return None;
        }

        let best = {
            let connection = &self.connections[connection_index];
            connection
                .data_streams
                .iter()
                .filter(|stream| {
                    stream.is_selectable(
                        connection.connection_credit,
                        connection.connection_window,
                        now,
                    )
                })
                .map(|stream| stream.priority.class())
                .min()
        };
        let best = best?;

        // Sticky serial drain for a non-incremental best class; otherwise
        // scan round-robin from the connection cursor for the first
        // selectable stream in the best class.
        let mut chosen: Option<usize> = None;
        {
            let connection = &self.connections[connection_index];
            if !best.1 {
                if let Some(current) = connection.current_stream {
                    if current < stream_count {
                        let stream = &connection.data_streams[current];
                        if stream.priority.class() == best
                            && stream.is_selectable(
                                connection.connection_credit,
                                connection.connection_window,
                                now,
                            )
                        {
                            chosen = Some(current);
                        }
                    }
                }
            }
        }
        if chosen.is_none() {
            let start = self.connections[connection_index].next_stream % stream_count;
            for step in 0..stream_count {
                let stream_index = (start + step) % stream_count;
                let in_best_class = {
                    let connection = &self.connections[connection_index];
                    let stream = &connection.data_streams[stream_index];
                    stream.priority.class() == best
                        && stream.is_selectable(
                            connection.connection_credit,
                            connection.connection_window,
                            now,
                        )
                };
                if in_best_class {
                    chosen = Some(stream_index);
                    break;
                }
            }
        }
        let stream_index = chosen.expect("the best class came from a selectable stream");

        let connection = &mut self.connections[connection_index];
        let stream = &mut connection.data_streams[stream_index];
        let datagram = stream
            .queue
            .pop_front()
            .expect("readiness was just checked for this stream");
        let len = datagram.bytes.len() as u64;
        let stream_id = stream.id;
        let incremental = stream.priority.incremental;
        stream.credit = stream.credit.saturating_sub(len);
        stream.send_offset += len;
        let endpoint = connection.endpoint;
        connection.connection_credit = connection.connection_credit.saturating_sub(len);
        connection.connection_send_offset += len;
        connection.next_stream = stream_index + 1;
        connection.current_stream = if incremental {
            None
        } else {
            Some(stream_index)
        };

        Some(QueuedPacket {
            endpoint,
            stream_id,
            kind: StreamKind::Data,
            bytes: datagram.bytes,
            pacing_reserved: datagram.pacing_reserved,
        })
    }

    /// Whether any stream has a queued datagram that is not parked but
    /// cannot be selected for credit reasons alone. Parked streams do not
    /// count: refilling credit would not unblock them, and their deadline
    /// is the only thing to wait for.
    fn credit_blocked_exists(&self, now: Instant) -> bool {
        self.connections.iter().any(|connection| {
            connection.data_streams.iter().any(|stream| {
                !stream.queue.is_empty()
                    && !stream.is_parked(now)
                    && !stream.is_selectable(
                        connection.connection_credit,
                        connection.connection_window,
                        now,
                    )
            })
        })
    }

    /// Start a new credit round: top every stream and connection window
    /// back up, the local analogue of `MAX_STREAM_DATA`/`MAX_DATA` limits
    /// being re-advertised. Called only when no stream is selectable, so
    /// windows bound burst fairness, never throughput.
    fn refill_credit_round(&mut self) {
        for connection in &mut self.connections {
            connection.connection_credit = connection.connection_window;
            for stream in &mut connection.data_streams {
                stream.credit = stream.window;
            }
        }
        self.credit_refills += 1;
    }

    /// Park the stream `packet` came from until `until` and return the
    /// datagram to the head of its stream queue, ahead of everything that
    /// was queued behind it, so per-stream order survives the wait. The
    /// credit charged when the packet was selected is refunded, and the
    /// packet is marked `pacing_reserved` so the engine sends it without
    /// reserving a second pacing slot (see [`QueuedPacket`]).
    ///
    /// `packet` must come from this mux. Control packets are never parked
    /// by the engine; deferring one puts it back at the head of the control
    /// queue without parking (control has no pacing deadline to wait for).
    pub(crate) fn defer(&mut self, packet: QueuedPacket, until: Instant) {
        let mut parked = false;
        let len = packet.bytes.len() as u64;
        let Some(index) = self.connection_index_of(packet.endpoint) else {
            return;
        };
        let connection = &mut self.connections[index];
        match packet.kind {
            StreamKind::Control => {
                let datagram = QueuedDatagram {
                    bytes: packet.bytes,
                    pacing_reserved: packet.pacing_reserved,
                };
                connection.control.queue.push_front(datagram);
            }
            StreamKind::Data => {
                let Some(stream) = connection
                    .data_streams
                    .iter_mut()
                    .find(|stream| stream.id == packet.stream_id)
                else {
                    return;
                };
                stream.credit = stream.window.min(stream.credit.saturating_add(len));
                stream.send_offset = stream.send_offset.saturating_sub(len);
                stream.parked_until = Some(until);
                stream.queue.push_front(QueuedDatagram {
                    bytes: packet.bytes,
                    pacing_reserved: true,
                });
                connection.connection_credit = connection
                    .connection_window
                    .min(connection.connection_credit.saturating_add(len));
                connection.connection_send_offset =
                    connection.connection_send_offset.saturating_sub(len);
                parked = true;
            }
        }
        if parked {
            self.deferred_packets += 1;
        }
    }

    /// Earliest instant at which a parked stream with queued data becomes
    /// selectable again, or `None` when nothing is parked-and-queued. The
    /// engine sleeps until this instant only when every remaining stream is
    /// parked; serving other streams never waits for it.
    pub(crate) fn earliest_wakeup(&self) -> Option<Instant> {
        self.connections
            .iter()
            .flat_map(|connection| connection.data_streams.iter())
            .filter(|stream| !stream.queue.is_empty())
            .filter_map(|stream| stream.parked_until)
            .min()
    }

    /// Snapshot of this mux's counters since construction.
    #[allow(dead_code)]
    pub(crate) fn stats(&self) -> HydraStats {
        HydraStats {
            selected_packets: self.selected_packets,
            selected_bytes: self.selected_bytes,
            deferred_packets: self.deferred_packets,
            credit_refills: self.credit_refills,
        }
    }

    #[allow(dead_code)]
    pub(crate) fn is_empty(&self) -> bool {
        self.connections.iter().all(|connection| {
            connection.control.queue.is_empty()
                && connection
                    .data_streams
                    .iter()
                    .all(|stream| stream.queue.is_empty())
        })
    }

    #[allow(dead_code)]
    pub(crate) fn queued_packets(&self) -> usize {
        self.connections
            .iter()
            .map(|connection| {
                connection.control.queue.len()
                    + connection
                        .data_streams
                        .iter()
                        .map(|stream| stream.queue.len())
                        .sum::<usize>()
            })
            .sum()
    }

    /// Number of data streams opened for `endpoint` (0 for an unknown
    /// endpoint).
    #[allow(dead_code)]
    pub(crate) fn stream_count(&self, endpoint: SocketAddr) -> usize {
        self.connection_index_of(endpoint)
            .map_or(0, |index| self.connections[index].data_streams.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn endpoint(port: u16) -> SocketAddr {
        SocketAddr::from(([192, 0, 2, 1], port))
    }

    fn datagram(text: &str) -> Bytes {
        Bytes::from(text.to_owned())
    }

    /// A 10-byte datagram carrying `text` as a prefix, for the credit tests
    /// whose windows are sized in tens of bytes.
    fn padded(text: &str) -> Bytes {
        // `String` has no `resize`; pad the byte vector instead.
        let mut label = text.as_bytes().to_vec();
        label.resize(10, b'.');
        Bytes::from(label)
    }

    fn drain(mux: &mut HydraMux, now: Instant) -> Vec<(SocketAddr, StreamId, StreamKind, Bytes)> {
        let mut selected = Vec::new();
        while let Some(packet) = mux.next_packet(now) {
            selected.push((packet.endpoint, packet.stream_id, packet.kind, packet.bytes));
        }
        selected
    }

    #[test]
    fn stream_ids_use_the_quic_low_two_bit_encoding() {
        // RFC 9000 Table 1: 0x0 client bidi, 0x1 server bidi, 0x2 client
        // uni, 0x3 server uni; sequences step the raw value by 4.
        assert_eq!(StreamId::client_bidirectional(0).raw(), 0x0);
        assert_eq!(StreamId::server_bidirectional(0).raw(), 0x1);
        assert_eq!(StreamId::client_unidirectional(0).raw(), 0x2);
        assert_eq!(StreamId::server_unidirectional(0).raw(), 0x3);
        assert_eq!(StreamId::client_bidirectional(1).raw(), 0x4);
        assert_eq!(StreamId::client_unidirectional(1).raw(), 0x6);
        assert_eq!(StreamId::CONTROL_STREAM.raw(), 0x2);
        assert_eq!(StreamId::client_bidirectional(7).sequence(), 7);

        assert!(StreamId::client_bidirectional(0).initiator_is_local());
        assert!(!StreamId::server_bidirectional(0).initiator_is_local());
        assert!(StreamId::CONTROL_STREAM.is_unidirectional());
        assert!(!StreamId::CONTROL_STREAM.is_bidirectional());
        assert!(StreamId::client_bidirectional(3).is_bidirectional());
    }

    #[test]
    fn control_stream_is_served_before_queued_data() {
        let now = Instant::now();
        let peer = endpoint(51820);
        let mut mux = HydraMux::new(HydraConfig::default());

        // Data queued first must not delay the control stream: a handshake
        // cannot wait behind a paced backlog.
        mux.enqueue_datagram(peer, StreamKind::Data, datagram("data-1"));
        mux.enqueue_datagram(peer, StreamKind::Control, datagram("handshake"));
        mux.enqueue_datagram(peer, StreamKind::Data, datagram("data-2"));

        let selected = drain(&mut mux, now);
        let kinds: Vec<StreamKind> = selected.iter().map(|(_, _, kind, _)| *kind).collect();
        assert_eq!(
            kinds,
            vec![StreamKind::Control, StreamKind::Data, StreamKind::Data]
        );
        assert_eq!(selected[0].1, StreamId::CONTROL_STREAM);
        assert_eq!(selected[0].3, datagram("handshake"));
        // Per-stream order of the data stream is preserved around it.
        assert_eq!(selected[1].3, datagram("data-1"));
        assert_eq!(selected[2].3, datagram("data-2"));
    }

    #[test]
    fn data_streams_are_round_robin_across_connections() {
        let now = Instant::now();
        let (first, second) = (endpoint(51820), endpoint(51821));
        let mut mux = HydraMux::new(HydraConfig::default());

        for peer in [first, second] {
            for index in 1..=3 {
                mux.enqueue_datagram(peer, StreamKind::Data, datagram(&format!("{peer}-{index}")));
            }
        }

        let selected = drain(&mut mux, now);
        let texts: Vec<String> = selected
            .iter()
            .map(|(_, _, _, bytes)| String::from_utf8(bytes.to_vec()).unwrap())
            .collect();
        assert_eq!(
            texts,
            vec![
                format!("{first}-1"),
                format!("{second}-1"),
                format!("{first}-2"),
                format!("{second}-2"),
                format!("{first}-3"),
                format!("{second}-3"),
            ]
        );
    }

    #[test]
    fn a_parked_stream_does_not_block_other_connections() {
        let now = Instant::now();
        let (first, second) = (endpoint(51820), endpoint(51821));
        let mut mux = HydraMux::new(HydraConfig::default());

        mux.enqueue_datagram(first, StreamKind::Data, datagram("a1"));
        mux.enqueue_datagram(first, StreamKind::Data, datagram("a2"));
        mux.enqueue_datagram(second, StreamKind::Data, datagram("b1"));

        // The pacer delays A's first datagram: it is parked, not slept on,
        // so B's traffic proceeds immediately (no head-of-line blocking).
        let packet = mux.next_packet(now).unwrap();
        assert_eq!(packet.bytes, datagram("a1"));
        let deadline = now + Duration::from_secs(5);
        mux.defer(packet, deadline);

        let unblocked = mux.next_packet(now).unwrap();
        assert_eq!(unblocked.endpoint, second);
        assert_eq!(unblocked.bytes, datagram("b1"));

        // Nothing else is ready, and the wakeup is A's pacing deadline.
        assert!(mux.next_packet(now).is_none());
        assert_eq!(mux.earliest_wakeup(), Some(deadline));
        assert_eq!(mux.queued_packets(), 2);

        // After the deadline the parked datagram goes first, still ahead of
        // a2, and it carries its pacing reservation so the engine does not
        // reserve (and re-delay) it a second time.
        let resumed = mux.next_packet(deadline).unwrap();
        assert_eq!(resumed.bytes, datagram("a1"));
        assert!(resumed.pacing_reserved);
        let following = mux.next_packet(deadline).unwrap();
        assert_eq!(following.bytes, datagram("a2"));
        assert!(!following.pacing_reserved);
        assert!(mux.is_empty());
        // `selected_*` counts selections, including a1's re-selection after
        // parking (see `HydraStats`): a1, b1, a1 again, a2.
        assert_eq!(
            mux.stats(),
            HydraStats {
                selected_packets: 4,
                selected_bytes: 8,
                deferred_packets: 1,
                credit_refills: 0,
            }
        );
    }

    #[test]
    fn stream_credit_bounds_one_round_then_refills_without_drops() {
        let now = Instant::now();
        let (first, second) = (endpoint(51820), endpoint(51821));
        let config = HydraConfig {
            stream_window_bytes: 25,
            connection_window_bytes: 1_000,
            ..HydraConfig::default()
        };
        let mut mux = HydraMux::new(config);

        // 10-byte datagrams against a 25-byte stream window: A may send two
        // per round, then B goes, then a refill round lets A finish. Credit
        // interleaves; it never drops or stalls the mux.
        for text in ["a1", "a2", "a3", "a4"] {
            mux.enqueue_datagram(first, StreamKind::Data, padded(text));
        }
        mux.enqueue_datagram(second, StreamKind::Data, padded("b1"));

        let selected = drain(&mut mux, now);
        let texts: Vec<Bytes> = selected.into_iter().map(|(_, _, _, bytes)| bytes).collect();
        assert_eq!(
            texts,
            vec![
                padded("a1"),
                padded("b1"),
                padded("a2"),
                padded("a3"),
                padded("a4"),
            ]
        );
        assert!(mux.is_empty());
    }

    #[test]
    fn connection_credit_blocks_only_its_own_connection() {
        let now = Instant::now();
        let (first, second) = (endpoint(51820), endpoint(51821));
        let config = HydraConfig {
            stream_window_bytes: 1_000,
            connection_window_bytes: 15,
            ..HydraConfig::default()
        };
        let mut mux = HydraMux::new(config);

        mux.enqueue_datagram(first, StreamKind::Data, padded("a1"));
        mux.enqueue_datagram(first, StreamKind::Data, padded("a2"));
        mux.enqueue_datagram(second, StreamKind::Data, padded("b1"));

        // A's second datagram waits for A's credit round, but B is served
        // in between: connection credit is per-connection, like MAX_DATA.
        let selected = drain(&mut mux, now);
        let texts: Vec<Bytes> = selected.into_iter().map(|(_, _, _, bytes)| bytes).collect();
        assert_eq!(texts, vec![padded("a1"), padded("b1"), padded("a2")]);
    }

    #[test]
    fn an_oversized_datagram_still_makes_progress() {
        let now = Instant::now();
        let peer = endpoint(51820);
        let config = HydraConfig {
            stream_window_bytes: 5,
            connection_window_bytes: 5,
            ..HydraConfig::default()
        };
        let mut mux = HydraMux::new(config);

        // A 10-byte datagram can never fit a 5-byte window. Datagrams are
        // atomic, so HYDRA lets it through rather than refilling forever.
        mux.enqueue_datagram(peer, StreamKind::Data, datagram("0123456789"));
        let packet = mux.next_packet(now).unwrap();
        assert_eq!(packet.bytes.len(), 10);
        assert!(mux.is_empty());
    }

    #[test]
    fn stream_opening_respects_the_max_streams_limit() {
        let peer = endpoint(51820);
        let config = HydraConfig {
            max_data_streams_per_connection: 2,
            ..HydraConfig::default()
        };
        let mut mux = HydraMux::new(config);

        assert_eq!(
            mux.open_data_stream(peer),
            Some(StreamId::client_bidirectional(0))
        );
        assert_eq!(
            mux.open_data_stream(peer),
            Some(StreamId::client_bidirectional(1))
        );
        assert_eq!(mux.open_data_stream(peer), None);
        assert_eq!(mux.stream_count(peer), 2);

        // enqueue_datagram reuses the default stream instead of failing
        // when the limit is reached: opening more streams is optional.
        let id = mux.enqueue_datagram(peer, StreamKind::Data, datagram("data"));
        assert_eq!(id, StreamId::client_bidirectional(0));
    }

    #[test]
    fn explicit_enqueue_requires_an_opened_stream() {
        let now = Instant::now();
        let peer = endpoint(51820);
        let mut mux = HydraMux::new(HydraConfig::default());

        // Never opened: refused, and nothing is queued (no silent loss —
        // the caller sees the `false` and can use the default stream).
        assert!(!mux.enqueue(
            peer,
            StreamKind::Data,
            StreamId::client_bidirectional(0),
            datagram("lost?")
        ));
        assert!(mux.is_empty());

        let first = mux.open_data_stream(peer).unwrap();
        let _ = mux.open_data_stream(peer).unwrap();
        assert!(mux.enqueue(peer, StreamKind::Data, first, datagram("first")));
        let packet = mux.next_packet(now).unwrap();
        assert_eq!(packet.stream_id, first);
        assert_eq!(packet.bytes, datagram("first"));

        // A control datagram on a data stream id is a programming error,
        // not a packet to reroute silently.
        assert!(!mux.enqueue(peer, StreamKind::Control, first, datagram("bad")));
    }

    #[test]
    fn connection_fairness_ignores_stream_count() {
        let now = Instant::now();
        let (first, second) = (endpoint(51820), endpoint(51821));
        let mut mux = HydraMux::new(HydraConfig::default());

        // The first peer opens two incremental streams, the second one
        // stream. Hierarchical selection alternates connections first, so
        // the extra stream buys the first peer no extra share — a flat
        // stream-level round-robin would serve a1, a3, b1, a2, a4, b2.
        let first_a = mux
            .open_data_stream_with_priority(first, StreamPriority::new(3, true))
            .unwrap();
        let first_b = mux
            .open_data_stream_with_priority(first, StreamPriority::new(3, true))
            .unwrap();
        let second_a = mux
            .open_data_stream_with_priority(second, StreamPriority::new(3, true))
            .unwrap();
        assert!(mux.enqueue(first, StreamKind::Data, first_a, datagram("a1")));
        assert!(mux.enqueue(first, StreamKind::Data, first_a, datagram("a2")));
        assert!(mux.enqueue(first, StreamKind::Data, first_b, datagram("a3")));
        assert!(mux.enqueue(first, StreamKind::Data, first_b, datagram("a4")));
        assert!(mux.enqueue(second, StreamKind::Data, second_a, datagram("b1")));
        assert!(mux.enqueue(second, StreamKind::Data, second_a, datagram("b2")));

        let selected = drain(&mut mux, now);
        let texts: Vec<Bytes> = selected.into_iter().map(|(_, _, _, bytes)| bytes).collect();
        assert_eq!(
            texts,
            vec![
                datagram("a1"),
                datagram("b1"),
                datagram("a3"),
                datagram("b2"),
                datagram("a2"),
                datagram("a4"),
            ]
        );
    }

    #[test]
    fn stream_priority_orders_by_urgency_then_incremental() {
        let now = Instant::now();
        let peer = endpoint(51820);
        let mut mux = HydraMux::new(HydraConfig::default());

        // RFC 9218 classes: urgency 1 non-incremental first (drained
        // serially), then urgency 1 incremental, then the default
        // urgency 3, then urgency 5 last.
        let default = mux
            .open_data_stream_with_priority(peer, StreamPriority::new(3, false))
            .unwrap();
        let inc1 = mux
            .open_data_stream_with_priority(peer, StreamPriority::new(1, true))
            .unwrap();
        let serial1 = mux
            .open_data_stream_with_priority(peer, StreamPriority::new(1, false))
            .unwrap();
        let low = mux
            .open_data_stream_with_priority(peer, StreamPriority::new(5, true))
            .unwrap();
        let inc3 = mux
            .open_data_stream_with_priority(peer, StreamPriority::new(3, true))
            .unwrap();
        for (stream, labels) in [
            (default, &["d1", "d2"][..]),
            (inc1, &["i1a", "i1b"][..]),
            (serial1, &["s1a", "s1b"][..]),
            (low, &["l1"][..]),
            (inc3, &["i3"][..]),
        ] {
            for &label in labels {
                assert!(mux.enqueue(peer, StreamKind::Data, stream, datagram(label)));
            }
        }

        let selected = drain(&mut mux, now);
        let texts: Vec<Bytes> = selected.into_iter().map(|(_, _, _, bytes)| bytes).collect();
        assert_eq!(
            texts,
            vec![
                datagram("s1a"),
                datagram("s1b"),
                datagram("i1a"),
                datagram("i1b"),
                datagram("d1"),
                datagram("d2"),
                datagram("i3"),
                datagram("l1"),
            ]
        );
    }

    #[test]
    fn nonincremental_streams_drain_serially_incremental_round_robin() {
        let now = Instant::now();
        let peer = endpoint(51820);

        // Two non-incremental streams at the same urgency: the first is
        // kept current and drained whole before the second starts
        // (RFC 9218 §4.2: concurrent service buys nothing here).
        let mut mux = HydraMux::new(HydraConfig::default());
        let first = mux
            .open_data_stream_with_priority(peer, StreamPriority::new(3, false))
            .unwrap();
        let second = mux
            .open_data_stream_with_priority(peer, StreamPriority::new(3, false))
            .unwrap();
        assert!(mux.enqueue(peer, StreamKind::Data, first, datagram("a1")));
        assert!(mux.enqueue(peer, StreamKind::Data, first, datagram("a2")));
        assert!(mux.enqueue(peer, StreamKind::Data, second, datagram("b1")));
        assert!(mux.enqueue(peer, StreamKind::Data, second, datagram("b2")));
        let texts: Vec<Bytes> = drain(&mut mux, now)
            .into_iter()
            .map(|(_, _, _, bytes)| bytes)
            .collect();
        assert_eq!(
            texts,
            vec![datagram("a1"), datagram("a2"), datagram("b1"), datagram("b2")]
        );

        // The same shape with incremental streams interleaves instead.
        let mut mux = HydraMux::new(HydraConfig::default());
        let first = mux
            .open_data_stream_with_priority(peer, StreamPriority::new(3, true))
            .unwrap();
        let second = mux
            .open_data_stream_with_priority(peer, StreamPriority::new(3, true))
            .unwrap();
        assert!(mux.enqueue(peer, StreamKind::Data, first, datagram("a1")));
        assert!(mux.enqueue(peer, StreamKind::Data, first, datagram("a2")));
        assert!(mux.enqueue(peer, StreamKind::Data, second, datagram("b1")));
        assert!(mux.enqueue(peer, StreamKind::Data, second, datagram("b2")));
        let texts: Vec<Bytes> = drain(&mut mux, now)
            .into_iter()
            .map(|(_, _, _, bytes)| bytes)
            .collect();
        assert_eq!(
            texts,
            vec![datagram("a1"), datagram("b1"), datagram("a2"), datagram("b2")]
        );
    }

    #[test]
    fn control_burst_yields_to_pending_data() {
        let now = Instant::now();
        let peer = endpoint(51820);
        let mut mux = HydraMux::new(HydraConfig::default());

        // Bounded strict priority: eight consecutive control datagrams
        // (the default `max_control_burst`), one data datagram, then the
        // remaining control datagrams.
        for index in 0..10 {
            mux.enqueue_datagram(peer, StreamKind::Control, datagram(&format!("c{index}")));
        }
        mux.enqueue_datagram(peer, StreamKind::Data, datagram("data"));

        let selected = drain(&mut mux, now);
        let texts: Vec<String> = selected
            .iter()
            .map(|(_, _, _, bytes)| String::from_utf8(bytes.to_vec()).unwrap())
            .collect();
        let mut expected: Vec<String> = (0..8).map(|index| format!("c{index}")).collect();
        expected.push("data".to_owned());
        expected.push("c8".to_owned());
        expected.push("c9".to_owned());
        assert_eq!(texts, expected);
    }

    #[test]
    fn control_burst_bound_never_delays_control_behind_parked_data() {
        let now = Instant::now();
        let peer = endpoint(51820);
        let config = HydraConfig {
            max_control_burst: 2,
            ..HydraConfig::default()
        };
        let mut mux = HydraMux::new(config);

        mux.enqueue_datagram(peer, StreamKind::Data, datagram("a1"));
        mux.enqueue_datagram(peer, StreamKind::Data, datagram("a2"));
        let packet = mux.next_packet(now).unwrap();
        mux.defer(packet, now + Duration::from_secs(100));

        // All remaining data is parked: the burst bound must not hold
        // control hostage — three control datagrams in a row still go.
        for label in ["hs1", "hs2", "hs3"] {
            mux.enqueue_datagram(peer, StreamKind::Control, datagram(label));
        }
        let texts: Vec<Bytes> = (0..3)
            .map(|_| mux.next_packet(now).unwrap().bytes)
            .collect();
        assert_eq!(texts, vec![datagram("hs1"), datagram("hs2"), datagram("hs3")]);
        assert!(mux.next_packet(now).is_none());
    }

    #[test]
    fn stats_count_the_credit_refill_round() {
        let now = Instant::now();
        let (first, second) = (endpoint(51820), endpoint(51821));
        let config = HydraConfig {
            stream_window_bytes: 25,
            connection_window_bytes: 1_000,
            ..HydraConfig::default()
        };
        let mut mux = HydraMux::new(config);
        for text in ["a1", "a2", "a3", "a4"] {
            mux.enqueue_datagram(first, StreamKind::Data, padded(text));
        }
        mux.enqueue_datagram(second, StreamKind::Data, padded("b1"));

        drain(&mut mux, now);
        assert_eq!(
            mux.stats(),
            HydraStats {
                selected_packets: 5,
                selected_bytes: 50,
                deferred_packets: 0,
                credit_refills: 1,
            }
        );
    }

    #[test]
    fn an_empty_mux_has_nothing_to_send_or_wait_for() {
        let now = Instant::now();
        let mut mux = HydraMux::new(HydraConfig::default());
        assert!(mux.is_empty());
        assert_eq!(mux.queued_packets(), 0);
        assert!(mux.next_packet(now).is_none());
        assert_eq!(mux.earliest_wakeup(), None);
        assert_eq!(mux.stream_count(endpoint(51820)), 0);
    }
}
