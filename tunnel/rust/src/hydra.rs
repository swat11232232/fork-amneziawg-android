//! HYDRA: HTTP/3-like stream multiplexing over a single datagram channel.
//!
//! HYDRA borrows the multiplexing model of HTTP/3 over QUIC (RFC 9114 over
//! RFC 9000) without claiming wire compatibility with either: independent,
//! lightweight streams are interleaved inside one datagram connection, so a
//! lost, delayed, or reordered packet stalls only the stream whose bytes it
//! carried - never every stream sharing the connection. That absence of
//! cross-stream head-of-line blocking is the property HTTP/3 exists to get
//! from QUIC, and it is the property implemented here.
//!
//! Concepts carried over from QUIC (RFC 9000):
//!
//! - **Stream IDs** are 62-bit values. The least significant bit names the
//!   initiator (0 = client, 1 = server) and the second bit names the kind
//!   (0 = bidirectional, 1 = unidirectional), so client-bidi streams are
//!   0, 4, 8, ..., server-bidi are 1, 5, 9, ..., client-uni are 2, 6, 10,
//!   ... and server-uni are 3, 7, 11, .... IDs are never reused and are
//!   allocated in increasing order per quadrant.
//! - **STREAM frames carry an offset.** The receiver reassembles each stream
//!   independently, buffers out-of-order segments, discards duplicates and
//!   overlapping retransmissions, and delivers bytes to the application in
//!   stream order. Bytes are an ordered byte stream per stream; preserving
//!   application message boundaries is the caller's job, exactly as with
//!   QUIC streams under HTTP/3.
//! - **Flow control is credit based and two-level.** A per-stream window
//!   (`MAX_STREAM_DATA`) bounds one stream, and a connection window
//!   (`MAX_DATA`) bounds the aggregate of all streams, so neither a single
//!   slow reader nor the sum of all readers can exhaust receiver memory.
//!   Both windows are absolute offsets that only grow; the receiver
//!   raises them once at least half the granted window has been consumed,
//!   so a sender never stalls a round trip waiting for fresh credit and
//!   small reads do not each cost a control frame.
//! - **`MAX_STREAMS` bounds concurrency.** Each endpoint advertises how many
//!   streams its peer may cumulatively open; the credit is returned as
//!   streams fully close, which keeps the number of live streams bounded
//!   without ever reusing an ID.
//! - **Half-close and abort are per stream.** `FIN` ends one sending side
//!   independently of the other, `RESET_STREAM` aborts a sending side, and
//!   `STOP_SENDING` tells a peer to stop sending on a stream the receiver
//!   no longer wants.
//!
//! Packet packing is fair: control frames go first, then at most one chunk
//! per ready stream per packet, round-robin across streams. One busy stream
//! therefore cannot monopolise a datagram that other streams could have
//! used, and several streams routinely share a single packet.
//!
//! ## Scope boundary
//!
//! HYDRA is the *multiplexing* layer only - the analogue of what HTTP/3
//! layering gets from QUIC streams. It deliberately does not implement
//! QUIC's cryptographic handshake or congestion control: in this codebase
//! the surrounding AWG/Noise tunnel already provides peer authentication
//! and confidentiality for the bytes underneath, and Titanium paces the
//! outer datagrams. Loss recovery HYDRA does implement itself - cumulative
//! ACKs with duplicate-ACK fast retransmit and a timer backstop - because
//! a stream's contiguous cursor must be able to pass a lost fragment's
//! hole; without it one dropped datagram would stall the stream forever.
//! What HYDRA does guarantee over a reordering, duplicating, lossy
//! datagram channel is the multiplexing semantics themselves: per-stream
//! reassembly with no cross-stream head-of-line blocking, bounded receiver
//! buffering via two-level flow control, and bounded stream concurrency.
//!
//! ## Engine seam
//!
//! The engine (`engine.rs`) runs HYDRA *inside* the AWG tunnel, built
//! in and always on: inner IP
//! packets are length-prefixed (to keep message boundaries inside the
//! byte stream) into a per-peer HYDRA stream via
//! [`HydraConnection::write`], and the resulting HYDRA packets become
//! WireGuard inner payloads behind a minimal fake-IP shim - awgtun's
//! decapsulate only hands back payloads that parse as IP packets. The
//! surrounding tunnel authenticates and encrypts every HYDRA packet, and
//! Titanium paces the outer datagrams as usual. Negotiation is in-band
//! and probe-based - traffic flows raw until the peer answers a probe
//! stream byte, then switches; silence falls back to raw for the
//! session - so stock AmneziaWG peers keep working untouched and no
//! config flag exists to mismatch between the ends.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;

/// Frame type: stream data. Layout: flags byte (bit 0 = FIN), stream ID,
/// offset, length, then that many payload bytes.
const FRAME_STREAM: u64 = 0x00;
/// Frame type: abort a sending side. Layout: stream ID, error code, final size.
const FRAME_RESET_STREAM: u64 = 0x01;
/// Frame type: receiver no longer wants a stream's data. Layout: stream ID,
/// error code.
const FRAME_STOP_SENDING: u64 = 0x02;
/// Frame type: raise one stream's flow-control limit (absolute offset).
/// Layout: stream ID, new limit.
const FRAME_MAX_STREAM_DATA: u64 = 0x03;
/// Frame type: raise the connection flow-control limit (absolute offset).
/// Layout: new limit.
const FRAME_MAX_DATA: u64 = 0x04;
/// Frame type: raise the cumulative stream-opening credit. Layout: kind byte
/// (0 = bidirectional, 1 = unidirectional), new cumulative limit.
const FRAME_MAX_STREAMS: u64 = 0x05;
/// Frame type: graceful shutdown. Layout: last stream ID the sender will
/// process.
const FRAME_GOAWAY: u64 = 0x06;
/// Frame type: cumulative stream acknowledgment. Layout: stream ID,
/// highest contiguous received offset (exclusive): bytes [0, offset) of
/// the stream are safely held by the receiver. Drives retransmission.
const FRAME_ACK: u64 = 0x07;

/// Stream IDs are 62-bit values, as in QUIC; the exclusive bound is 2^62.
const STREAM_ID_LIMIT: u64 = 1 << 62;

/// Number of peer-initiated bidirectional streams a peer may cumulatively
/// open by default before `MAX_STREAMS` credit starts being returned.
const DEFAULT_MAX_STREAMS_BIDI: u64 = 32;
/// Number of peer-initiated unidirectional streams by default.
const DEFAULT_MAX_STREAMS_UNI: u64 = 32;
/// Per-stream flow-control credit (bytes) granted by default. The receiver
/// re-grants this much beyond what the application has consumed, so a
/// stream can keep at most roughly this many unread bytes buffered.
const DEFAULT_STREAM_CREDIT: u64 = 64 * 1024;
/// Connection-wide flow-control credit (bytes) granted by default across
/// all streams combined.
const DEFAULT_CONNECTION_CREDIT: u64 = 1024 * 1024;
/// HYDRA connection configuration. Both endpoints of a connection are
/// expected to use the same limits (except for `is_client`): there is no
/// HYDRA handshake in this layer, so the initial credits below are the
/// transport parameters both sides start from, mirroring how QUIC seeds
/// flow control from transport parameters exchanged at connection setup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HydraConfig {
    /// True for the client side (even stream IDs), false for the server
    /// side (odd stream IDs).
    pub(crate) is_client: bool,
    /// Cumulative number of peer-initiated bidirectional streams this
    /// endpoint accepts before returning `MAX_STREAMS` credit. The peer is
    /// assumed to advertise the same value for streams this endpoint opens.
    pub(crate) max_streams_bidi: u64,
    /// Same as `max_streams_bidi`, for unidirectional streams.
    pub(crate) max_streams_uni: u64,
    /// Per-stream flow-control credit in bytes, granted in both directions
    /// (symmetric seed; raised at runtime by `MAX_STREAM_DATA`).
    pub(crate) stream_credit: u64,
    /// Connection-wide flow-control credit in bytes across all streams.
    pub(crate) connection_credit: u64,
}

impl HydraConfig {
    pub(crate) fn new(is_client: bool) -> Self {
        Self {
            is_client,
            max_streams_bidi: DEFAULT_MAX_STREAMS_BIDI,
            max_streams_uni: DEFAULT_MAX_STREAMS_UNI,
            stream_credit: DEFAULT_STREAM_CREDIT,
            connection_credit: DEFAULT_CONNECTION_CREDIT,
        }
    }
}

/// Errors surfaced by HYDRA operations. Protocol violations detected in a
/// received datagram are returned from [`HydraConnection::on_datagram`];
/// frames already applied from that datagram stay applied, matching the
/// "process what you can, report the violation" stance of QUIC receivers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum HydraError {
    /// Stream ID at or above 2^62.
    InvalidStreamId(u64),
    /// Operation referenced a stream this endpoint has never seen.
    UnknownStream(u64),
    /// Operation on a stream whose relevant direction is already closed.
    StreamClosed(u64),
    /// The peer aborted its sending side with `RESET_STREAM`; buffered
    /// data was discarded.
    StreamReset(u64),
    /// The peer sent `STOP_SENDING` for this stream.
    StoppedByPeer(u64),
    /// Data attempted in a direction the stream kind forbids (for example,
    /// sending on a peer-initiated unidirectional stream).
    InvalidDirection(u64),
    /// The peer's cumulative stream-opening credit is exhausted.
    StreamLimitExceeded,
    /// A flow-control window (per-stream or connection) has no credit left
    /// for the requested bytes. The payload names the stream for per-stream
    /// exhaustion, or is `None` for connection-level exhaustion.
    FlowControlBlocked(Option<u64>),
    /// The peer sent `GOAWAY`; the payload is the last stream ID it will
    /// process, and opening a stream beyond it is refused.
    GoAwayReceived(u64),
    /// A received frame type HYDRA does not define.
    InvalidFrameType(u64),
    /// A datagram or frame ended before a complete field was present.
    Truncated,
    /// A structurally invalid protocol exchange (conflicting FIN sizes,
    /// out-of-range varints, unusable configuration, ...).
    Protocol(&'static str),
}

impl fmt::Display for HydraError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HydraError::InvalidStreamId(id) => write!(f, "invalid HYDRA stream ID {id}"),
            HydraError::UnknownStream(id) => write!(f, "unknown HYDRA stream {id}"),
            HydraError::StreamClosed(id) => write!(f, "HYDRA stream {id} is closed"),
            HydraError::StreamReset(id) => write!(f, "HYDRA stream {id} was reset by the peer"),
            HydraError::StoppedByPeer(id) => {
                write!(f, "peer sent STOP_SENDING for HYDRA stream {id}")
            }
            HydraError::InvalidDirection(id) => {
                write!(f, "HYDRA stream {id} does not carry data in this direction")
            }
            HydraError::StreamLimitExceeded => write!(f, "HYDRA stream-opening credit exhausted"),
            HydraError::FlowControlBlocked(Some(id)) => {
                write!(f, "HYDRA stream {id} flow-control credit exhausted")
            }
            HydraError::FlowControlBlocked(None) => {
                write!(f, "HYDRA connection flow-control credit exhausted")
            }
            HydraError::GoAwayReceived(last) => {
                write!(f, "HYDRA peer GOAWAY, last stream ID {last}")
            }
            HydraError::InvalidFrameType(kind) => write!(f, "unknown HYDRA frame type {kind:#x}"),
            HydraError::Truncated => write!(f, "truncated HYDRA packet or frame"),
            HydraError::Protocol(message) => write!(f, "HYDRA protocol error: {message}"),
        }
    }
}

impl std::error::Error for HydraError {}

/// One queued control frame. Control frames are packed ahead of stream data
/// so that window updates and shutdown signals are never stuck behind a
/// bulk transfer on another stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ControlFrame {
    MaxStreamData { stream_id: u64, limit: u64 },
    MaxData { limit: u64 },
    MaxStreams { unidirectional: bool, limit: u64 },
    ResetStream { stream_id: u64, error_code: u64, final_size: u64 },
    StopSending { stream_id: u64, error_code: u64 },
    GoAway { last_stream_id: u64 },
    /// Cumulative acknowledgment: bytes [0, offset) of the named stream
    /// are contiguously held by the receiver.
    Ack { stream_id: u64, offset: u64 },
}

/// Per-stream state. The two directions are tracked independently so a
/// bidirectional stream can half-close one way while the other keeps
/// flowing, exactly like QUIC stream states.
struct StreamState {
    /// Bytes accepted from the application but not yet packed into a packet.
    /// The front of the queue sits at `send_next_offset - send_queue.len()`.
    send_queue: VecDeque<u8>,
    /// Absolute offset just past the last byte ever enqueued for sending.
    send_next_offset: u64,
    /// Absolute send limit the peer has granted for this stream.
    send_limit: u64,
    /// The application finished its sending side (`finish_send`); a FIN is
    /// emitted once the queue drains.
    fin_pending: bool,
    /// A FIN has been packed into an outgoing packet.
    fin_sent: bool,
    /// This endpoint aborted its sending side with `RESET_STREAM`.
    send_reset: bool,
    /// The peer sent `STOP_SENDING`; queued data was discarded.
    send_stopped: bool,
    /// Out-of-order receive segments keyed by start offset. Segments are
    /// kept merged and non-overlapping by `insert_buffered`.
    recv_buffered: BTreeMap<u64, Vec<u8>>,
    /// Absolute offset of the next byte the application has not read yet.
    /// Also the total bytes delivered to the application on this stream,
    /// which is what receive flow-control re-grants are based on.
    recv_next_offset: u64,
    /// Absolute receive limit this endpoint has granted the peer.
    recv_limit: u64,
    /// Highest end offset ever received; the per-stream contribution to
    /// connection-level flow-control accounting.
    recv_high_water: u64,
    /// Final size from a received FIN, once known.
    recv_fin_size: Option<u64>,
    /// The peer aborted its sending side; buffered data was discarded.
    recv_reset: bool,
    /// This endpoint sent `STOP_SENDING`; buffered data was discarded and
    /// no further reads are expected.
    stop_sent: bool,
    /// The `MAX_STREAMS` credit this (peer-initiated) stream consumed has
    /// already been returned to the peer.
    credit_returned: bool,
    /// Sent-but-unacknowledged data segments keyed by start offset, kept
    /// verbatim so loss recovery can resend any lost range exactly.
    /// Segments tile the range starting at the ACK watermark.
    unacked: BTreeMap<u64, Vec<u8>>,
    /// Highest cumulative offset the peer has ACKed for sending.
    send_acked: u64,
    /// A FIN was packed but not yet ACKed; `fin_final_size` is where.
    fin_unacked: bool,
    fin_final_size: u64,
    /// Retransmission cursor: the next offset to resend while a loss
    /// recovery is pending (`None` when nothing is being resent).
    retransmit_from: Option<u64>,
    /// Duplicate ACKs counted at the current watermark; three in a row
    /// arm fast retransmit, as in RFC 5681 section 3.2.
    dup_acks: u32,
    /// Timer ticks since the ACK watermark last progressed while data
    /// (or a FIN) is unacknowledged; two schedule timer retransmit.
    ticks_since_ack: u32,
}

impl StreamState {
    fn new(initial_credit: u64) -> Self {
        Self {
            send_queue: VecDeque::new(),
            send_next_offset: 0,
            send_limit: initial_credit,
            fin_pending: false,
            fin_sent: false,
            send_reset: false,
            send_stopped: false,
            recv_buffered: BTreeMap::new(),
            recv_next_offset: 0,
            recv_limit: initial_credit,
            recv_high_water: 0,
            recv_fin_size: None,
            recv_reset: false,
            stop_sent: false,
            credit_returned: false,
            unacked: BTreeMap::new(),
            send_acked: 0,
            fin_unacked: false,
            fin_final_size: 0,
            retransmit_from: None,
            dup_acks: 0,
            ticks_since_ack: 0,
        }
    }

    /// Receiving side fully done: peer FIN drained, peer reset, or this
    /// endpoint asked the peer to stop sending.
    fn recv_done(&self) -> bool {
        self.recv_reset
            || self.stop_sent
            || self
                .recv_fin_size
                .is_some_and(|final_size| self.recv_next_offset >= final_size)
    }

    /// Sending side fully done: FIN packed, local reset, or peer
    /// `STOP_SENDING`.
    fn send_done(&self) -> bool {
        self.fin_sent || self.send_reset || self.send_stopped
    }
}

/// Snapshot counters for diagnostics and future RPC exposure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HydraStats {
    pub(crate) tracked_streams: usize,
    pub(crate) peer_bidi_opened: u64,
    pub(crate) peer_uni_opened: u64,
    pub(crate) pending_control_frames: usize,
    pub(crate) goaway_received: Option<u64>,
}

/// One end of a HYDRA connection. Transport-agnostic and synchronous: the
/// caller owns the datagram socket (or channel), pushes received datagrams
/// into [`HydraConnection::on_datagram`], and pulls packed datagrams out of
/// [`HydraConnection::next_packet`]. No timers, threads, or I/O live here,
/// which keeps the engine's existing send/receive loops in charge of when
/// packets move.
pub(crate) struct HydraConnection {
    config: HydraConfig,
    streams: BTreeMap<u64, StreamState>,
    /// Control frames waiting to be packed, coalesced where repeated
    /// updates of the same kind collapse into the latest absolute value.
    pending_frames: VecDeque<ControlFrame>,
    /// Next stream ID this endpoint will allocate, per kind.
    next_local_bidi: u64,
    next_local_uni: u64,
    /// Cumulative count of peer-initiated streams opened against us,
    /// derived from the highest peer stream ID quadrant index seen (so
    /// implicitly opened lower IDs count too, as in QUIC).
    peer_bidi_opened_total: u64,
    peer_uni_opened_total: u64,
    /// Cumulative opening credit this endpoint grants its peer; raised by
    /// `MAX_STREAMS` frames this endpoint queues as streams close.
    peer_bidi_limit: u64,
    peer_uni_limit: u64,
    /// Cumulative opening credit the peer grants this endpoint; starts at
    /// the symmetric config value and rises on received `MAX_STREAMS`.
    local_bidi_limit: u64,
    local_uni_limit: u64,
    /// Absolute connection-level send limit granted by the peer.
    send_conn_limit: u64,
    /// Absolute connection-level receive limit granted by this endpoint.
    recv_conn_limit: u64,
    /// Total bytes ever enqueued for sending across all streams.
    conn_sent_total: u64,
    /// Total bytes ever delivered to the application across all streams.
    conn_consumed_total: u64,
    /// Last stream served by the round-robin packet packer.
    rr_last_served: Option<u64>,
    /// Last stream ID from a received `GOAWAY`, if any.
    goaway_received: Option<u64>,
}

impl HydraConnection {
    /// Create an endpoint. Both ends must be built from configs with equal
    /// limits (only `is_client` differs); non-zero credits are required or
    /// no byte could ever move.
    pub(crate) fn new(config: HydraConfig) -> Result<Self, HydraError> {
        if config.stream_credit == 0 || config.connection_credit == 0 {
            return Err(HydraError::Protocol(
                "HYDRA flow-control credits must be non-zero",
            ));
        }
        let (next_local_bidi, next_local_uni) = if config.is_client {
            (0, 2)
        } else {
            (1, 3)
        };
        Ok(Self {
            config,
            streams: BTreeMap::new(),
            pending_frames: VecDeque::new(),
            next_local_bidi,
            next_local_uni,
            peer_bidi_opened_total: 0,
            peer_uni_opened_total: 0,
            peer_bidi_limit: config.max_streams_bidi,
            peer_uni_limit: config.max_streams_uni,
            local_bidi_limit: config.max_streams_bidi,
            local_uni_limit: config.max_streams_uni,
            send_conn_limit: config.connection_credit,
            recv_conn_limit: config.connection_credit,
            conn_sent_total: 0,
            conn_consumed_total: 0,
            rr_last_served: None,
            goaway_received: None,
        })
    }

    /// Allocate a new locally initiated bidirectional stream and return its
    /// ID. Fails when the peer's `MAX_STREAMS` credit is exhausted or a
    /// received `GOAWAY` forbids the next ID.
    pub(crate) fn open_bidi(&mut self) -> Result<u64, HydraError> {
        self.open_stream(false)
    }

    /// Allocate a new locally initiated unidirectional stream (this
    /// endpoint sends, the peer receives) and return its ID.
    pub(crate) fn open_uni(&mut self) -> Result<u64, HydraError> {
        self.open_stream(true)
    }

    fn open_stream(&mut self, unidirectional: bool) -> Result<u64, HydraError> {
        let (next_id, limit) = if unidirectional {
            (self.next_local_uni, self.local_uni_limit)
        } else {
            (self.next_local_bidi, self.local_bidi_limit)
        };
        let base = stream_base(self.config.is_client, unidirectional);
        let opened_by_us = (next_id - base) / 4;
        if opened_by_us >= limit {
            return Err(HydraError::StreamLimitExceeded);
        }
        if let Some(last) = self.goaway_received {
            if next_id > last {
                return Err(HydraError::GoAwayReceived(last));
            }
        }
        self.streams
            .insert(next_id, StreamState::new(self.config.stream_credit));
        if unidirectional {
            self.next_local_uni = next_id + 4;
        } else {
            self.next_local_bidi = next_id + 4;
        }
        Ok(next_id)
    }

    /// Queue bytes for sending on a stream. The write is all-or-nothing:
    /// either every byte is queued within the per-stream and connection
    /// flow-control windows, or nothing is queued and
    /// [`HydraError::FlowControlBlocked`] is returned. Bytes move onto the
    /// wire only via [`HydraConnection::next_packet`].
    pub(crate) fn write(&mut self, stream_id: u64, data: &[u8]) -> Result<usize, HydraError> {
        let peer_initiated = stream_initiator_is_client(stream_id) != self.config.is_client;
        if stream_is_unidirectional(stream_id) && peer_initiated {
            return Err(HydraError::InvalidDirection(stream_id));
        }
        let data_len = data.len() as u64;
        {
            let stream = self
                .streams
                .get_mut(&stream_id)
                .ok_or(HydraError::UnknownStream(stream_id))?;
            if stream.send_stopped {
                return Err(HydraError::StoppedByPeer(stream_id));
            }
            if stream.send_reset || stream.fin_pending {
                return Err(HydraError::StreamClosed(stream_id));
            }
            let end = stream
                .send_next_offset
                .checked_add(data_len)
                .ok_or(HydraError::Protocol("HYDRA stream offset overflow"))?;
            if end > stream.send_limit {
                return Err(HydraError::FlowControlBlocked(Some(stream_id)));
            }
            if self
                .conn_sent_total
                .checked_add(data_len)
                .is_none_or(|conn_end| conn_end > self.send_conn_limit)
            {
                return Err(HydraError::FlowControlBlocked(None));
            }
            stream.send_queue.extend(data.iter().copied());
            stream.send_next_offset = end;
        }
        self.conn_sent_total += data_len;
        Ok(data.len())
    }

    /// Read contiguous received bytes from a stream into `buf`, returning
    /// how many bytes were copied. Zero means "nothing contiguous to
    /// deliver right now" (a gap is still being buffered, or the stream is
    /// at EOF - distinguish with [`HydraConnection::is_eof`]). Reading
    /// re-grants flow-control credit to the peer once at least half the
    /// granted window has been consumed, so the peer keeps a half-window
    /// in flight while the update travels.
    pub(crate) fn read(&mut self, stream_id: u64, buf: &mut [u8]) -> Result<usize, HydraError> {
        let copied = {
            let stream = self
                .streams
                .get_mut(&stream_id)
                .ok_or(HydraError::UnknownStream(stream_id))?;
            if stream.stop_sent {
                return Err(HydraError::StreamClosed(stream_id));
            }
            if stream.recv_reset {
                return Err(HydraError::StreamReset(stream_id));
            }
            let mut copied = 0usize;
            while copied < buf.len() {
                let next = stream.recv_next_offset;
                let segment_len = match stream.recv_buffered.get(&next) {
                    Some(segment) => segment.len(),
                    None => break,
                };
                let take = segment_len.min(buf.len() - copied);
                let mut segment = stream
                    .recv_buffered
                    .remove(&next)
                    .expect("segment presence checked above");
                buf[copied..copied + take].copy_from_slice(&segment[..take]);
                copied += take;
                stream.recv_next_offset += take as u64;
                if segment.len() > take {
                    segment.drain(..take);
                    stream
                        .recv_buffered
                        .insert(stream.recv_next_offset, segment);
                }
            }
            copied
        };
        if copied > 0 {
            // Window updates follow the QUIC/Chromium policy: fresh credit
            // is advertised only once at least half the granted window has
            // been consumed. The sender still has half a window in flight
            // while an update travels, so it never stalls waiting a round
            // trip for credit, and the many-small-reads pattern does not
            // cost a control frame per read (RFC 9000 section 4.1 warns
            // against frequent small updates). The threshold is floored at
            // 1 so a 1-byte window still re-grants instead of deadlocking.
            let stream_credit = self.config.stream_credit;
            let mut stream_limit_update = None;
            if let Some(stream) = self.streams.get_mut(&stream_id) {
                let remaining = stream.recv_limit.saturating_sub(stream.recv_next_offset);
                if remaining < (stream_credit / 2).max(1) {
                    let new_limit = stream.recv_next_offset.saturating_add(stream_credit);
                    if new_limit > stream.recv_limit {
                        stream.recv_limit = new_limit;
                        stream_limit_update = Some(new_limit);
                    }
                }
            }
            if let Some(new_limit) = stream_limit_update {
                self.queue_max_stream_data(stream_id, new_limit);
            }
            self.conn_consumed_total = self.conn_consumed_total.saturating_add(copied as u64);
            let conn_remaining = self
                .recv_conn_limit
                .saturating_sub(self.conn_consumed_total);
            if conn_remaining < (self.config.connection_credit / 2).max(1) {
                let new_conn_limit = self
                    .conn_consumed_total
                    .saturating_add(self.config.connection_credit);
                if new_conn_limit > self.recv_conn_limit {
                    self.recv_conn_limit = new_conn_limit;
                    // Coalesce with an already-pending MAX_DATA, mirroring
                    // queue_max_stream_data: repeated reads between packets
                    // must not stack up redundant control frames.
                    self.queue_max_data(new_conn_limit);
                }
            }
        }
        self.maybe_return_credit(stream_id);
        Ok(copied)
    }

    /// Signal that no more bytes will be written on this stream. Queued
    /// bytes are still sent; the FIN rides the frame that drains the queue
    /// (or a standalone empty STREAM frame if the queue is already empty).
    pub(crate) fn finish_send(&mut self, stream_id: u64) -> Result<(), HydraError> {
        let peer_initiated = stream_initiator_is_client(stream_id) != self.config.is_client;
        if stream_is_unidirectional(stream_id) && peer_initiated {
            return Err(HydraError::InvalidDirection(stream_id));
        }
        let stream = self
            .streams
            .get_mut(&stream_id)
            .ok_or(HydraError::UnknownStream(stream_id))?;
        if stream.send_stopped {
            return Err(HydraError::StoppedByPeer(stream_id));
        }
        if stream.send_reset {
            return Err(HydraError::StreamClosed(stream_id));
        }
        stream.fin_pending = true;
        Ok(())
    }

    /// Abort this endpoint's sending side: queued bytes are discarded and a
    /// `RESET_STREAM` carrying the final size is queued for the next packet.
    pub(crate) fn reset_stream(
        &mut self,
        stream_id: u64,
        error_code: u64,
    ) -> Result<(), HydraError> {
        let peer_initiated = stream_initiator_is_client(stream_id) != self.config.is_client;
        if stream_is_unidirectional(stream_id) && peer_initiated {
            return Err(HydraError::InvalidDirection(stream_id));
        }
        let final_size = {
            let stream = self
                .streams
                .get_mut(&stream_id)
                .ok_or(HydraError::UnknownStream(stream_id))?;
            stream.send_queue.clear();
            stream.unacked.clear();
            stream.retransmit_from = None;
            stream.fin_unacked = false;
            stream.send_reset = true;
            stream.send_next_offset
        };
        self.pending_frames.push_back(ControlFrame::ResetStream {
            stream_id,
            error_code,
            final_size,
        });
        self.maybe_return_credit(stream_id);
        Ok(())
    }

    /// Tell the peer to stop sending on a stream this endpoint no longer
    /// wants. Buffered receive data is discarded immediately.
    pub(crate) fn stop_sending(
        &mut self,
        stream_id: u64,
        error_code: u64,
    ) -> Result<(), HydraError> {
        {
            let stream = self
                .streams
                .get_mut(&stream_id)
                .ok_or(HydraError::UnknownStream(stream_id))?;
            stream.stop_sent = true;
            stream.recv_buffered.clear();
        }
        self.pending_frames.push_back(ControlFrame::StopSending {
            stream_id,
            error_code,
        });
        self.maybe_return_credit(stream_id);
        Ok(())
    }

    /// Queue a graceful-shutdown `GOAWAY` naming the last stream ID this
    /// endpoint will process. Already-open streams keep flowing; the peer
    /// must not open streams beyond `last_stream_id`.
    pub(crate) fn goaway(&mut self, last_stream_id: u64) {
        self.pending_frames.push_back(ControlFrame::GoAway { last_stream_id });
    }

    /// True when the peer's sending side finished (FIN) and every byte has
    /// been read by the application.
    pub(crate) fn is_eof(&self, stream_id: u64) -> bool {
        match self.streams.get(&stream_id) {
            Some(stream) => stream.recv_done() && !stream.recv_reset && !stream.stop_sent,
            None => false,
        }
    }

    /// True when the peer aborted its sending side with `RESET_STREAM`.
    pub(crate) fn is_reset_by_peer(&self, stream_id: u64) -> bool {
        match self.streams.get(&stream_id) {
            Some(stream) => stream.recv_reset,
            None => false,
        }
    }

    /// The last stream ID named by a received `GOAWAY`, if any.
    pub(crate) fn goaway_received(&self) -> Option<u64> {
        self.goaway_received
    }

    pub(crate) fn stats(&self) -> HydraStats {
        HydraStats {
            tracked_streams: self.streams.len(),
            peer_bidi_opened: self.peer_bidi_opened_total,
            peer_uni_opened: self.peer_uni_opened_total,
            pending_control_frames: self.pending_frames.len(),
            goaway_received: self.goaway_received,
        }
    }

    /// Apply one cumulative ACK for a stream: drop acknowledged ranges
    /// from retransmission retention, clear an ACKed FIN, reset the timer
    /// backstop on progress, and count duplicates toward fast retransmit
    /// (three duplicate ACKs at the stuck watermark resend from it).
    /// ACK offsets past everything sent are clamped, not fatal: the peer
    /// is authenticated by the surrounding tunnel, and a stray ACK must
    /// not poison the connection.
    fn on_stream_ack(&mut self, stream_id: u64, offset: u64) {
        let Some(stream) = self.streams.get_mut(&stream_id) else {
            return;
        };
        if stream.send_reset || stream.send_stopped {
            return;
        }
        let offset = offset.min(stream.send_next_offset);
        if offset > stream.send_acked {
            stream.send_acked = offset;
            stream.ticks_since_ack = 0;
            stream.dup_acks = 0;
            // Drop fully acknowledged segments; trim a straddling one.
            let drained: Vec<u64> = stream
                .unacked
                .iter()
                .filter(|(start, data)| **start + data.len() as u64 <= offset)
                .map(|(start, _)| *start)
                .collect();
            for key in drained {
                stream.unacked.remove(&key);
            }
            if let Some((&start, _)) = stream.unacked.first_key_value() {
                if start < offset {
                    if let Some(mut segment) = stream.unacked.remove(&start) {
                        let drop = (offset - start) as usize;
                        if drop < segment.len() {
                            segment.drain(..drop);
                            stream.unacked.insert(offset, segment);
                        }
                    }
                }
            }
            if stream.fin_unacked && offset >= stream.fin_final_size {
                stream.fin_unacked = false;
            }
            if stream.unacked.is_empty() && !stream.fin_unacked {
                stream.retransmit_from = None;
            } else if let Some(cursor) = stream.retransmit_from {
                if cursor < offset {
                    stream.retransmit_from = Some(offset);
                }
            }
        } else if offset == stream.send_acked
            && (!stream.unacked.is_empty() || stream.fin_unacked)
        {
            stream.dup_acks = stream.dup_acks.saturating_add(1);
            if stream.dup_acks >= 3 && stream.retransmit_from.is_none() {
                stream.retransmit_from = Some(offset);
                stream.dup_acks = 0;
            }
        }
    }

    /// Timer backstop for loss recovery. The caller owns the cadence (the
    /// engine calls this on its timer tick, tests call it directly): a
    /// stream with unacknowledged data or FIN whose ACK watermark made no
    /// progress for two ticks resends from its oldest unacked offset.
    /// Duplicate ACKs normally trigger the same recovery sooner; this
    /// covers tail loss and lost ACKs, where no duplicates ever arrive.
    pub(crate) fn on_timer(&mut self) {
        for stream in self.streams.values_mut() {
            if stream.send_reset || stream.send_stopped {
                continue;
            }
            let oldest_unacked = stream
                .unacked
                .first_key_value()
                .map(|(key, _)| *key)
                .or_else(|| stream.fin_unacked.then_some(stream.fin_final_size));
            let Some(oldest) = oldest_unacked else {
                stream.ticks_since_ack = 0;
                continue;
            };
            stream.ticks_since_ack = stream.ticks_since_ack.saturating_add(1);
            if stream.ticks_since_ack >= 2 && stream.retransmit_from.is_none() {
                stream.retransmit_from = Some(oldest);
                stream.ticks_since_ack = 0;
            }
        }
    }

    /// Bytes the flow-control windows currently allow queueing on a
    /// stream (0 for unknown or closed streams). `write` is
    /// all-or-nothing, so callers chunk by this room.
    pub(crate) fn sendable_bytes(&self, stream_id: u64) -> usize {
        let Some(stream) = self.streams.get(&stream_id) else {
            return 0;
        };
        if stream.send_reset || stream.send_stopped || stream.fin_pending {
            return 0;
        }
        let stream_room = stream.send_limit.saturating_sub(stream.send_next_offset);
        let conn_room = self.send_conn_limit.saturating_sub(self.conn_sent_total);
        usize::try_from(stream_room.min(conn_room)).unwrap_or(usize::MAX)
    }

    /// Cut one retransmission chunk for a stream with a pending loss
    /// recovery, advancing its cursor past the returned range. A chunk
    /// reaching the FIN final size carries the FIN again; when only the
    /// FIN is unacknowledged the chunk is an empty FIN frame at the final
    /// offset. Sizing reserves the frame header with the largest varint
    /// the chunk could need, so the result always fits `remaining`.
    fn retransmit_chunk(
        &mut self,
        stream_id: u64,
        remaining: usize,
    ) -> Option<(u64, Vec<u8>, bool)> {
        let stream = self.streams.get_mut(&stream_id)?;
        let cursor = stream.retransmit_from?;
        let budget = remaining
            .checked_sub(stream_frame_header_len(stream_id, cursor, remaining as u64))?;
        let mut data: Vec<u8> = Vec::new();
        let mut pos = cursor;
        let first_key = stream
            .unacked
            .range(..=cursor)
            .next_back()
            .map(|(key, _)| *key)
            .or_else(|| stream.unacked.first_key_value().map(|(key, _)| *key));
        if let Some(start_key) = first_key {
            let keys: Vec<u64> = stream
                .unacked
                .range(start_key..)
                .map(|(key, _)| *key)
                .collect();
            for key in keys {
                if data.len() >= budget {
                    break;
                }
                let segment = &stream.unacked[&key];
                let seg_end = key + segment.len() as u64;
                if seg_end <= pos {
                    continue;
                }
                let skip = if pos > key { (pos - key) as usize } else { 0 };
                let take = (segment.len() - skip).min(budget - data.len());
                data.extend_from_slice(&segment[skip..skip + take]);
                pos += take as u64;
            }
        }
        let fin = stream.fin_unacked && pos == stream.fin_final_size;
        if data.is_empty() && !fin {
            if budget > 0 {
                // The cursor sits past everything retained: stale state
                // (e.g. the ACK that would have cleared it was processed
                // without trimming). Drop it; the timer re-arms if more
                // loss shows up.
                stream.retransmit_from = None;
            }
            return None;
        }
        let sent_end = stream
            .unacked
            .last_key_value()
            .map(|(key, data)| *key + data.len() as u64)
            .unwrap_or(pos);
        let complete = pos >= sent_end && (fin || !stream.fin_unacked);
        stream.retransmit_from = if complete { None } else { Some(pos) };
        Some((cursor, data, fin))
    }

    /// Pack the next outgoing datagram: pending control frames first, then
    /// at most one data chunk per ready stream, round-robin, up to
    /// `max_payload` bytes. Returns `None` when nothing is waiting to send.
    /// A single control frame larger than `max_payload` is dropped rather
    /// than stalling the connection forever; sane MTUs never trigger this.
    pub(crate) fn next_packet(&mut self, max_payload: usize) -> Option<Vec<u8>> {
        if max_payload == 0 {
            return None;
        }
        let mut packet: Vec<u8> = Vec::new();

        while let Some(frame) = self.pending_frames.front() {
            let encoded = encode_control_frame(frame);
            if packet.len() + encoded.len() > max_payload {
                if packet.is_empty() {
                    self.pending_frames.pop_front();
                    continue;
                }
                break;
            }
            let frame = self
                .pending_frames
                .pop_front()
                .expect("control frame presence checked above");
            packet.extend_from_slice(&encode_control_frame(&frame));
        }

        // Retransmissions outrank new data: a lost range already stalls
        // the receiver's contiguous cursor, so resending it goes ahead
        // of fresh bytes. One chunk per affected stream per packet,
        // mirroring the new-data fairness below.
        if packet.len() < max_payload {
            let ids: Vec<u64> = self.streams.keys().copied().collect();
            for stream_id in ids {
                let remaining = max_payload.saturating_sub(packet.len());
                if remaining == 0 {
                    break;
                }
                if let Some((offset, data, fin)) = self.retransmit_chunk(stream_id, remaining) {
                    encode_stream_frame(&mut packet, stream_id, offset, &data, fin);
                    self.rr_last_served = Some(stream_id);
                }
            }
        }

        let mut fin_completed: Vec<u64> = Vec::new();
        if packet.len() < max_payload {
            let mut ids: Vec<u64> = self.streams.keys().copied().collect();
            if let Some(last_served) = self.rr_last_served {
                if let Some(position) = ids.iter().position(|id| *id > last_served) {
                    ids.rotate_left(position);
                }
            }
            for stream_id in ids {
                let remaining = max_payload.saturating_sub(packet.len());
                if remaining == 0 {
                    break;
                }
                let (front_offset, queued_len, fin_candidate) = match self.streams.get(&stream_id)
                {
                    Some(stream) => {
                        if stream.send_reset || stream.send_stopped {
                            continue;
                        }
                        let queued_len = stream.send_queue.len() as u64;
                        if queued_len == 0 && !(stream.fin_pending && !stream.fin_sent) {
                            continue;
                        }
                        let front_offset =
                            stream.send_next_offset - stream.send_queue.len() as u64;
                        (front_offset, queued_len, stream.fin_pending && !stream.fin_sent)
                    }
                    None => continue,
                };

                // Choose the largest chunk whose encoded frame fits. The
                // header length depends on the chunk length's varint size,
                // so iterate: shrinking the chunk can only shrink or keep
                // the header, hence one recomputation always suffices and
                // the loop still terminates via the chunk == 0 exit.
                let mut chunk = queued_len.min(remaining as u64);
                let (header_len, fin_included) = loop {
                    let fin = fin_candidate && chunk == queued_len;
                    let header = stream_frame_header_len(stream_id, front_offset, chunk);
                    if header + chunk as usize <= remaining || chunk == 0 {
                        break (header, fin);
                    }
                    chunk = (remaining - header.min(remaining)) as u64;
                };
                if header_len + chunk as usize > remaining {
                    continue;
                }
                if chunk == 0 && !fin_included {
                    continue;
                }

                let stream = match self.streams.get_mut(&stream_id) {
                    Some(stream) => stream,
                    None => continue,
                };
                let data: Vec<u8> = stream.send_queue.drain(..chunk as usize).collect();
                // Retain every packed range verbatim until the peer ACKs
                // it: retransmission resends these exact bytes.
                if !data.is_empty() {
                    stream.unacked.insert(front_offset, data.clone());
                }
                if fin_included {
                    stream.fin_sent = true;
                    stream.fin_unacked = true;
                    stream.fin_final_size = front_offset + chunk;
                    fin_completed.push(stream_id);
                }
                self.rr_last_served = Some(stream_id);
                encode_stream_frame(&mut packet, stream_id, front_offset, &data, fin_included);
            }
        }
        for stream_id in fin_completed {
            self.maybe_return_credit(stream_id);
        }

        if packet.is_empty() {
            None
        } else {
            Some(packet)
        }
    }

    /// Process one received datagram and return how many frames it carried.
    /// Frames are applied in order; a protocol violation part-way through
    /// returns its error with earlier frames applied.
    pub(crate) fn on_datagram(&mut self, packet: &[u8]) -> Result<usize, HydraError> {
        let mut pos = 0usize;
        let mut frames = 0usize;
        while pos < packet.len() {
            let frame_type = decode_varint(packet, &mut pos)?;
            match frame_type {
                FRAME_STREAM => {
                    if pos >= packet.len() {
                        return Err(HydraError::Truncated);
                    }
                    let flags = packet[pos];
                    pos += 1;
                    let stream_id = decode_varint(packet, &mut pos)?;
                    let offset = decode_varint(packet, &mut pos)?;
                    let length = decode_varint(packet, &mut pos)?;
                    let length = usize::try_from(length)
                        .map_err(|_| HydraError::Truncated)?;
                    // Compare against the remaining space instead of
                    // computing pos + length: the length comes from the wire
                    // and can be up to 2^62 - 1, so the addition could
                    // overflow (panic in debug, wrap in release) before the
                    // bounds check ever ran.
                    if length > packet.len() - pos {
                        return Err(HydraError::Truncated);
                    }
                    let data = &packet[pos..pos + length];
                    pos += length;
                    self.handle_stream_frame(stream_id, offset, data, flags & 1 != 0)?;
                }
                FRAME_RESET_STREAM => {
                    let stream_id = decode_varint(packet, &mut pos)?;
                    let _error_code = decode_varint(packet, &mut pos)?;
                    let final_size = decode_varint(packet, &mut pos)?;
                    self.get_or_create_stream(stream_id)?;
                    if let Some(stream) = self.streams.get_mut(&stream_id) {
                        stream.recv_reset = true;
                        stream.recv_buffered.clear();
                        stream.recv_fin_size = Some(final_size);
                    }
                    self.maybe_return_credit(stream_id);
                }
                FRAME_STOP_SENDING => {
                    let stream_id = decode_varint(packet, &mut pos)?;
                    let _error_code = decode_varint(packet, &mut pos)?;
                    self.get_or_create_stream(stream_id)?;
                    if let Some(stream) = self.streams.get_mut(&stream_id) {
                        stream.send_stopped = true;
                        stream.send_queue.clear();
                        stream.unacked.clear();
                        stream.retransmit_from = None;
                        stream.fin_unacked = false;
                    }
                    self.maybe_return_credit(stream_id);
                }
                FRAME_MAX_STREAM_DATA => {
                    let stream_id = decode_varint(packet, &mut pos)?;
                    let limit = decode_varint(packet, &mut pos)?;
                    self.get_or_create_stream(stream_id)?;
                    if let Some(stream) = self.streams.get_mut(&stream_id) {
                        if limit > stream.send_limit {
                            stream.send_limit = limit;
                        }
                    }
                }
                FRAME_MAX_DATA => {
                    let limit = decode_varint(packet, &mut pos)?;
                    if limit > self.send_conn_limit {
                        self.send_conn_limit = limit;
                    }
                }
                FRAME_MAX_STREAMS => {
                    if pos >= packet.len() {
                        return Err(HydraError::Truncated);
                    }
                    let kind = packet[pos];
                    pos += 1;
                    let limit = decode_varint(packet, &mut pos)?;
                    match kind {
                        0 => {
                            if limit > self.local_bidi_limit {
                                self.local_bidi_limit = limit;
                            }
                        }
                        1 => {
                            if limit > self.local_uni_limit {
                                self.local_uni_limit = limit;
                            }
                        }
                        _ => {
                            return Err(HydraError::Protocol("invalid MAX_STREAMS kind"));
                        }
                    }
                }
                FRAME_GOAWAY => {
                    let last_stream_id = decode_varint(packet, &mut pos)?;
                    self.goaway_received = Some(match self.goaway_received {
                        Some(previous) => previous.min(last_stream_id),
                        None => last_stream_id,
                    });
                }
                FRAME_ACK => {
                    let stream_id = decode_varint(packet, &mut pos)?;
                    let offset = decode_varint(packet, &mut pos)?;
                    self.get_or_create_stream(stream_id)?;
                    self.on_stream_ack(stream_id, offset);
                }
                other => return Err(HydraError::InvalidFrameType(other)),
            }
            frames += 1;
        }
        Ok(frames)
    }

    fn handle_stream_frame(
        &mut self,
        stream_id: u64,
        offset: u64,
        data: &[u8],
        fin: bool,
    ) -> Result<(), HydraError> {
        self.get_or_create_stream(stream_id)?;
        let peer_initiated = stream_initiator_is_client(stream_id) != self.config.is_client;
        if stream_is_unidirectional(stream_id) && !peer_initiated {
            // Our own unidirectional stream: we are the sender, the peer
            // must never send stream data on it.
            return Err(HydraError::InvalidDirection(stream_id));
        }
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or(HydraError::Protocol("HYDRA stream offset overflow"))?;

        // Discard data for streams whose receiving side already ended (it
        // must not consume connection flow-control credit below), and
        // reject data past a received FIN's final size: the FIN is the
        // sender's promise that no byte exists beyond it, and a second FIN
        // must agree with the first.
        {
            let stream = self
                .streams
                .get(&stream_id)
                .ok_or(HydraError::UnknownStream(stream_id))?;
            if stream.recv_reset || stream.stop_sent {
                return Ok(());
            }
            if let Some(final_size) = stream.recv_fin_size {
                if fin && final_size != end {
                    return Err(HydraError::Protocol("conflicting FIN final sizes"));
                }
                if end > final_size {
                    return Err(HydraError::Protocol("stream data beyond FIN final size"));
                }
            }
        }

        // Connection-level accounting uses per-stream high-water marks, so
        // retransmissions and duplicates are only counted once.
        let old_high_water = self
            .streams
            .get(&stream_id)
            .map(|stream| stream.recv_high_water)
            .unwrap_or(0);
        let new_high_water = old_high_water.max(end);
        let conn_received: u64 = self
            .streams
            .iter()
            .map(|(id, stream)| {
                if *id == stream_id {
                    new_high_water
                } else {
                    stream.recv_high_water
                }
            })
            .fold(0u64, |total, value| total.saturating_add(value));
        if conn_received > self.recv_conn_limit {
            return Err(HydraError::FlowControlBlocked(None));
        }

        {
            let stream = self
                .streams
                .get_mut(&stream_id)
                .ok_or(HydraError::UnknownStream(stream_id))?;
            if stream.recv_reset || stream.stop_sent {
                return Ok(());
            }
            if end > stream.recv_limit {
                return Err(HydraError::FlowControlBlocked(Some(stream_id)));
            }
            if fin {
                if let Some(previous_final) = stream.recv_fin_size {
                    if previous_final != end {
                        return Err(HydraError::Protocol("conflicting FIN final sizes"));
                    }
                } else {
                    stream.recv_fin_size = Some(end);
                }
            }
            stream.recv_high_water = new_high_water;
            insert_buffered(stream, offset, data);
        }
        // Acknowledge this arrival: the cumulative watermark is the
        // contiguous end the sender may drop from its retransmission
        // retention. Queued on every accepted arrival (repeated ACKs at
        // one watermark are the sender's duplicate-ACK loss signal) - a
        // retransmitted range therefore re-ACKs, and additionally
        // re-advertises the current flow limits to heal any window
        // update that was lost on the wire.
        let watermark = self
            .streams
            .get(&stream_id)
            .map_or(offset, contiguous_received_end);
        self.queue_ack(stream_id, watermark);
        if offset < watermark {
            let stream_limit = self
                .streams
                .get(&stream_id)
                .map_or(0, |stream| stream.recv_limit);
            let conn_limit = self.recv_conn_limit;
            self.queue_max_stream_data(stream_id, stream_limit);
            self.queue_max_data(conn_limit);
        }
        self.maybe_return_credit(stream_id);
        Ok(())
    }

    /// Return the `MAX_STREAMS` credit consumed by a peer-initiated stream
    /// once both directions are done, queueing the raised cumulative limit
    /// for the peer.
    fn maybe_return_credit(&mut self, stream_id: u64) {
        let (peer_initiated, unidirectional, already_returned, can_return) =
            match self.streams.get(&stream_id) {
                Some(stream) => {
                    let peer_initiated =
                        stream_initiator_is_client(stream_id) != self.config.is_client;
                    let recv_done = stream.recv_done();
                    let send_done = stream_is_unidirectional(stream_id) || stream.send_done();
                    (
                        peer_initiated,
                        stream_is_unidirectional(stream_id),
                        stream.credit_returned,
                        recv_done && send_done,
                    )
                }
                None => return,
            };
        if !peer_initiated || already_returned || !can_return {
            return;
        }
        if let Some(stream) = self.streams.get_mut(&stream_id) {
            stream.credit_returned = true;
        }
        if unidirectional {
            self.peer_uni_limit = self.peer_uni_limit.saturating_add(1);
            let limit = self.peer_uni_limit;
            self.queue_max_streams(true, limit);
        } else {
            self.peer_bidi_limit = self.peer_bidi_limit.saturating_add(1);
            let limit = self.peer_bidi_limit;
            self.queue_max_streams(false, limit);
        }
    }

    /// Queue (or refresh) a `MAX_DATA` update, coalescing with an
    /// already-pending one, mirroring `queue_max_stream_data`.
    fn queue_max_data(&mut self, limit: u64) {
        for frame in &mut self.pending_frames {
            if let ControlFrame::MaxData {
                limit: pending_limit,
            } = frame
            {
                *pending_limit = (*pending_limit).max(limit);
                return;
            }
        }
        self.pending_frames.push_back(ControlFrame::MaxData { limit });
    }

    /// Queue a cumulative ACK for one stream. Deliberately not coalesced:
    /// repeated ACKs at the same watermark are the sender's duplicate-ACK
    /// loss signal, and merging them would erase it.
    fn queue_ack(&mut self, stream_id: u64, offset: u64) {
        self.pending_frames
            .push_back(ControlFrame::Ack { stream_id, offset });
    }

    fn queue_max_stream_data(&mut self, stream_id: u64, limit: u64) {
        for frame in &mut self.pending_frames {
            if let ControlFrame::MaxStreamData {
                stream_id: pending_id,
                limit: pending_limit,
            } = frame
            {
                if *pending_id == stream_id {
                    *pending_limit = (*pending_limit).max(limit);
                    return;
                }
            }
        }
        self.pending_frames
            .push_back(ControlFrame::MaxStreamData { stream_id, limit });
    }

    fn queue_max_streams(&mut self, unidirectional: bool, limit: u64) {
        for frame in &mut self.pending_frames {
            if let ControlFrame::MaxStreams {
                unidirectional: pending_uni,
                limit: pending_limit,
            } = frame
            {
                if *pending_uni == unidirectional {
                    *pending_limit = (*pending_limit).max(limit);
                    return;
                }
            }
        }
        self.pending_frames
            .push_back(ControlFrame::MaxStreams {
                unidirectional,
                limit,
            });
    }

    /// Fetch or implicitly create the stream a received frame references,
    /// enforcing this endpoint's advertised `MAX_STREAMS` credit and any
    /// received `GOAWAY` bound for peer-initiated streams.
    fn get_or_create_stream(&mut self, stream_id: u64) -> Result<(), HydraError> {
        if self.streams.contains_key(&stream_id) {
            return Ok(());
        }
        if stream_id >= STREAM_ID_LIMIT {
            return Err(HydraError::InvalidStreamId(stream_id));
        }
        let peer_initiated = stream_initiator_is_client(stream_id) != self.config.is_client;
        if peer_initiated {
            if let Some(last) = self.goaway_received {
                if stream_id > last {
                    return Err(HydraError::GoAwayReceived(last));
                }
            }
            // Streams of a quadrant are opened in order, so reaching ID
            // `base + 4*k` implies k+1 streams of that quadrant exist.
            let implied_opened = (stream_id >> 2).saturating_add(1);
            if stream_is_unidirectional(stream_id) {
                if implied_opened > self.peer_uni_limit {
                    return Err(HydraError::StreamLimitExceeded);
                }
                if implied_opened > self.peer_uni_opened_total {
                    self.peer_uni_opened_total = implied_opened;
                }
            } else if implied_opened > self.peer_bidi_limit {
                return Err(HydraError::StreamLimitExceeded);
            } else if implied_opened > self.peer_bidi_opened_total {
                self.peer_bidi_opened_total = implied_opened;
            }
        }
        self.streams.insert(
            stream_id,
            StreamState::new(self.config.stream_credit),
        );
        Ok(())
    }
}

/// First stream ID of a quadrant: bit 0 = initiator (0 client, 1 server),
/// bit 1 = unidirectional.
fn stream_base(initiator_is_client: bool, unidirectional: bool) -> u64 {
    (if initiator_is_client { 0 } else { 1 }) + (if unidirectional { 2 } else { 0 })
}

fn stream_initiator_is_client(stream_id: u64) -> bool {
    stream_id & 1 == 0
}

fn stream_is_unidirectional(stream_id: u64) -> bool {
    stream_id & 2 != 0
}

/// The stream's contiguous received end: every byte below it is either
/// already consumed by the application or buffered without gaps. This is
/// the watermark cumulative ACKs report and retransmission resumes from.
fn contiguous_received_end(stream: &StreamState) -> u64 {
    let mut end = stream.recv_next_offset;
    for (offset, segment) in &stream.recv_buffered {
        if *offset == end {
            end += segment.len() as u64;
        } else if *offset < end && *offset + segment.len() as u64 > end {
            end = *offset + segment.len() as u64;
        } else if *offset > end {
            break;
        }
    }
    end
}

/// Insert a received segment into a stream's reassembly buffer, merging it
/// with overlapping or adjacent segments and trimming any part the
/// application has already consumed. Conflicting retransmissions keep the
/// originally buffered bytes (QUIC treats changed data at a received offset
/// as a protocol violation; HYDRA simply prefers the first copy).
fn insert_buffered(stream: &mut StreamState, offset: u64, data: &[u8]) {
    if data.is_empty() {
        return;
    }
    let mut start = offset;
    let mut bytes: Vec<u8> = data.to_vec();
    if start + bytes.len() as u64 <= stream.recv_next_offset {
        return;
    }
    if start < stream.recv_next_offset {
        let drop_count = (stream.recv_next_offset - start) as usize;
        bytes.drain(..drop_count);
        start = stream.recv_next_offset;
    }
    let end = start + bytes.len() as u64;

    let mut overlapping_keys: Vec<u64> = Vec::new();
    for (segment_start, segment) in &stream.recv_buffered {
        let segment_end = *segment_start + segment.len() as u64;
        if segment_end >= start && *segment_start <= end {
            overlapping_keys.push(*segment_start);
        }
    }
    let mut merged_start = start;
    let mut merged_end = end;
    for key in &overlapping_keys {
        if let Some(segment) = stream.recv_buffered.get(key) {
            merged_start = merged_start.min(*key);
            merged_end = merged_end.max(*key + segment.len() as u64);
        }
    }
    let mut merged = vec![0u8; (merged_end - merged_start) as usize];
    let new_offset = (start - merged_start) as usize;
    merged[new_offset..new_offset + bytes.len()].copy_from_slice(&bytes);
    for key in overlapping_keys {
        if let Some(segment) = stream.recv_buffered.remove(&key) {
            let segment_offset = (key - merged_start) as usize;
            merged[segment_offset..segment_offset + segment.len()].copy_from_slice(&segment);
        }
    }
    stream.recv_buffered.insert(merged_start, merged);
}

/// Encode a QUIC-style variable-length integer: the two most significant
/// bits of the first byte give the encoded length (1, 2, 4, or 8 bytes).
fn encode_varint(out: &mut Vec<u8>, value: u64) -> Result<(), HydraError> {
    if value >= STREAM_ID_LIMIT {
        return Err(HydraError::Protocol(
            "variable-length integer exceeds 62 bits",
        ));
    }
    if value < 64 {
        out.push(value as u8);
    } else if value < 16_384 {
        out.extend_from_slice(&((value as u16) | 0x4000).to_be_bytes());
    } else if value < (1 << 30) {
        out.extend_from_slice(&((value as u32) | 0x8000_0000).to_be_bytes());
    } else {
        out.extend_from_slice(&(value | 0xC000_0000_0000_0000).to_be_bytes());
    }
    Ok(())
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

fn decode_varint(input: &[u8], pos: &mut usize) -> Result<u64, HydraError> {
    if *pos >= input.len() {
        return Err(HydraError::Truncated);
    }
    let first = input[*pos];
    let length = 1usize << (first >> 6);
    if *pos + length > input.len() {
        return Err(HydraError::Truncated);
    }
    let mut value = u64::from(first & 0x3f);
    for byte in &input[*pos + 1..*pos + length] {
        value = (value << 8) | u64::from(*byte);
    }
    *pos += length;
    Ok(value)
}

fn stream_frame_header_len(stream_id: u64, offset: u64, payload_len: u64) -> usize {
    // Frame type varint, flags byte, stream ID, offset, length.
    varint_len(FRAME_STREAM)
        + 1
        + varint_len(stream_id)
        + varint_len(offset)
        + varint_len(payload_len)
}

fn encode_stream_frame(
    out: &mut Vec<u8>,
    stream_id: u64,
    offset: u64,
    data: &[u8],
    fin: bool,
) {
    // Frame sizes here are bounded by packet packing, and stream IDs are
    // validated on creation, so encoding cannot fail; the expects document
    // that invariant instead of silently dropping the frame.
    encode_varint(out, FRAME_STREAM).expect("frame type fits varint");
    out.push(if fin { 1 } else { 0 });
    encode_varint(out, stream_id).expect("validated stream ID fits varint");
    encode_varint(out, offset).expect("stream offset fits varint");
    encode_varint(out, data.len() as u64).expect("payload length fits varint");
    out.extend_from_slice(data);
}

fn encode_control_frame(frame: &ControlFrame) -> Vec<u8> {
    let mut out = Vec::new();
    match *frame {
        ControlFrame::MaxStreamData { stream_id, limit } => {
            encode_varint(&mut out, FRAME_MAX_STREAM_DATA).expect("static frame type");
            encode_varint(&mut out, stream_id).expect("validated stream ID fits varint");
            encode_varint(&mut out, limit).expect("flow-control limit fits varint");
        }
        ControlFrame::MaxData { limit } => {
            encode_varint(&mut out, FRAME_MAX_DATA).expect("static frame type");
            encode_varint(&mut out, limit).expect("flow-control limit fits varint");
        }
        ControlFrame::MaxStreams {
            unidirectional,
            limit,
        } => {
            encode_varint(&mut out, FRAME_MAX_STREAMS).expect("static frame type");
            out.push(if unidirectional { 1 } else { 0 });
            encode_varint(&mut out, limit).expect("stream limit fits varint");
        }
        ControlFrame::ResetStream {
            stream_id,
            error_code,
            final_size,
        } => {
            encode_varint(&mut out, FRAME_RESET_STREAM).expect("static frame type");
            encode_varint(&mut out, stream_id).expect("validated stream ID fits varint");
            encode_varint(&mut out, error_code).expect("error code fits varint");
            encode_varint(&mut out, final_size).expect("final size fits varint");
        }
        ControlFrame::StopSending {
            stream_id,
            error_code,
        } => {
            encode_varint(&mut out, FRAME_STOP_SENDING).expect("static frame type");
            encode_varint(&mut out, stream_id).expect("validated stream ID fits varint");
            encode_varint(&mut out, error_code).expect("error code fits varint");
        }
        ControlFrame::GoAway { last_stream_id } => {
            encode_varint(&mut out, FRAME_GOAWAY).expect("static frame type");
            encode_varint(&mut out, last_stream_id).expect("stream ID fits varint");
        }
        ControlFrame::Ack {
            stream_id,
            offset,
        } => {
            encode_varint(&mut out, FRAME_ACK).expect("static frame type");
            encode_varint(&mut out, stream_id).expect("validated stream ID fits varint");
            encode_varint(&mut out, offset).expect("ACK offset fits varint");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::ErrorKind;
    use std::net::UdpSocket;

    fn pair() -> (HydraConnection, HydraConnection) {
        (
            HydraConnection::new(HydraConfig::new(true)).unwrap(),
            HydraConnection::new(HydraConfig::new(false)).unwrap(),
        )
    }

    fn pump_one_way(
        src: &mut HydraConnection,
        dst: &mut HydraConnection,
        max_payload: usize,
    ) -> usize {
        let mut packets = 0usize;
        while let Some(packet) = src.next_packet(max_payload) {
            dst.on_datagram(&packet)
                .expect("HYDRA must accept packets it packed itself");
            packets += 1;
            assert!(packets < 100_000, "packet pump did not quiesce");
        }
        packets
    }

    fn pump_both(a: &mut HydraConnection, b: &mut HydraConnection, max_payload: usize) {
        for _ in 0..64 {
            let ab = pump_one_way(a, b, max_payload);
            let ba = pump_one_way(b, a, max_payload);
            if ab == 0 && ba == 0 {
                return;
            }
        }
        panic!("HYDRA endpoints did not quiesce");
    }

    fn read_all(conn: &mut HydraConnection, stream_id: u64) -> Vec<u8> {
        let mut out = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            let n = conn
                .read(stream_id, &mut buf)
                .expect("stream must stay readable while draining");
            if n == 0 {
                break;
            }
            out.extend_from_slice(&buf[..n]);
        }
        out
    }

    /// Stream IDs carried by STREAM frames in a packet packed by HYDRA
    /// itself (known well-formed, so the test decoder may be trusting).
    fn frame_stream_ids(packet: &[u8]) -> Vec<u64> {
        let mut ids = Vec::new();
        let mut pos = 0usize;
        while pos < packet.len() {
            let frame_type = decode_varint(packet, &mut pos).unwrap();
            assert_eq!(frame_type, FRAME_STREAM);
            pos += 1; // flags byte
            let stream_id = decode_varint(packet, &mut pos).unwrap();
            let _offset = decode_varint(packet, &mut pos).unwrap();
            let length = decode_varint(packet, &mut pos).unwrap() as usize;
            ids.push(stream_id);
            pos += length;
        }
        ids
    }

    #[test]
    fn varints_round_trip_at_every_length_boundary() {
        for value in [
            0u64,
            1,
            63,
            64,
            16_383,
            16_384,
            (1 << 30) - 1,
            1 << 30,
            (1 << 62) - 1,
        ] {
            let mut encoded = Vec::new();
            encode_varint(&mut encoded, value).unwrap();
            assert_eq!(encoded.len(), varint_len(value), "value {value}");
            let mut pos = 0usize;
            assert_eq!(decode_varint(&encoded, &mut pos).unwrap(), value);
            assert_eq!(pos, encoded.len());
        }
        let mut encoded = Vec::new();
        assert!(encode_varint(&mut encoded, 1 << 62).is_err());
        let mut pos = 0usize;
        assert_eq!(
            decode_varint(&[0xff, 0x01], &mut pos),
            Err(HydraError::Truncated)
        );
    }

    #[test]
    fn stream_id_quadrants_match_quic_bit_encoding() {
        assert!(stream_initiator_is_client(0));
        assert!(stream_initiator_is_client(2));
        assert!(!stream_initiator_is_client(1));
        assert!(!stream_initiator_is_client(3));
        assert!(!stream_is_unidirectional(0));
        assert!(!stream_is_unidirectional(1));
        assert!(stream_is_unidirectional(2));
        assert!(stream_is_unidirectional(3));
        assert_eq!(stream_base(true, false), 0);
        assert_eq!(stream_base(false, false), 1);
        assert_eq!(stream_base(true, true), 2);
        assert_eq!(stream_base(false, true), 3);

        let (mut client, mut server) = pair();
        assert_eq!(client.open_bidi().unwrap(), 0);
        assert_eq!(client.open_bidi().unwrap(), 4);
        assert_eq!(client.open_uni().unwrap(), 2);
        assert_eq!(client.open_uni().unwrap(), 6);
        assert_eq!(server.open_bidi().unwrap(), 1);
        assert_eq!(server.open_uni().unwrap(), 3);
    }

    #[test]
    fn streams_interleave_in_one_packet_and_reassemble_out_of_order() {
        let (mut client, _server) = pair();
        let first = client.open_bidi().unwrap();
        let second = client.open_bidi().unwrap();
        let data_first: Vec<u8> = (0..500u32).map(|i| (i % 253) as u8).collect();
        let data_second: Vec<u8> = (0..700u32)
            .map(|i| 255u8.wrapping_sub((i % 251) as u8))
            .collect();
        client.write(first, &data_first[..100]).unwrap();
        client.write(second, &data_second[..200]).unwrap();
        client.write(first, &data_first[100..]).unwrap();
        client.write(second, &data_second[200..]).unwrap();
        client.finish_send(first).unwrap();
        client.finish_send(second).unwrap();

        // One large packet must multiplex both streams.
        let mut packed = Vec::new();
        while let Some(packet) = client.next_packet(1200) {
            packed.push(packet);
        }
        assert!(packed.len() > 1, "small packets must fragment the streams");
        assert!(
            packed
                .iter()
                .any(|packet| frame_stream_ids(packet).len() > 1),
            "at least one packet must carry frames of multiple streams"
        );

        // Small packets, delivered in reverse order with a duplicate: the
        // per-stream reassembly must be unaffected by both.
        let (mut client, mut server) = pair();
        let first = client.open_bidi().unwrap();
        let second = client.open_bidi().unwrap();
        client.write(first, &data_first).unwrap();
        client.write(second, &data_second).unwrap();
        client.finish_send(first).unwrap();
        client.finish_send(second).unwrap();
        let mut packets = Vec::new();
        while let Some(packet) = client.next_packet(48) {
            packets.push(packet);
        }
        assert!(packets.len() > 4);
        for packet in packets.iter().rev() {
            server.on_datagram(packet).unwrap();
        }
        server.on_datagram(&packets[0]).unwrap();

        assert_eq!(read_all(&mut server, first), data_first);
        assert_eq!(read_all(&mut server, second), data_second);
        assert!(server.is_eof(first));
        assert!(server.is_eof(second));
    }

    #[test]
    fn bidirectional_streams_carry_data_both_ways() {
        let (mut client, mut server) = pair();
        let stream = client.open_bidi().unwrap();
        client.write(stream, b"ping").unwrap();
        pump_both(&mut client, &mut server, 1200);
        assert_eq!(read_all(&mut server, stream).as_slice(), b"ping");

        server.write(stream, b"pong").unwrap();
        server.finish_send(stream).unwrap();
        pump_both(&mut client, &mut server, 1200);
        assert_eq!(read_all(&mut client, stream).as_slice(), b"pong");
        assert!(client.is_eof(stream));
    }

    #[test]
    fn unidirectional_streams_only_carry_data_one_way() {
        let (mut client, mut server) = pair();
        let client_uni = client.open_uni().unwrap();
        assert_eq!(
            server.write(client_uni, b"nope"),
            Err(HydraError::InvalidDirection(client_uni))
        );
        client.write(client_uni, b"one way").unwrap();
        client.finish_send(client_uni).unwrap();
        pump_both(&mut client, &mut server, 1200);
        assert_eq!(read_all(&mut server, client_uni).as_slice(), b"one way");
        assert!(server.is_eof(client_uni));

        let server_uni = server.open_uni().unwrap();
        server.write(server_uni, b"back").unwrap();
        pump_both(&mut client, &mut server, 1200);
        assert_eq!(read_all(&mut client, server_uni).as_slice(), b"back");
        assert_eq!(
            client.write(server_uni, b"nope"),
            Err(HydraError::InvalidDirection(server_uni))
        );
    }

    #[test]
    fn loss_on_one_stream_does_not_block_another_stream() {
        let (mut client, mut server) = pair();
        let blocked = client.open_bidi().unwrap();
        let flowing = client.open_bidi().unwrap();
        let blocked_data: Vec<u8> = (0..200u32).map(|i| (i % 241) as u8).collect();
        let flowing_data: Vec<u8> = (0..50u32).map(|i| (i % 239) as u8).collect();

        client.write(blocked, &blocked_data).unwrap();
        let mut blocked_packets = Vec::new();
        while let Some(packet) = client.next_packet(64) {
            blocked_packets.push(packet);
        }
        assert!(blocked_packets.len() > 1);
        // Deliver only the first fragment of the blocked stream; the rest
        // are "lost" and never retransmitted by this layer.
        server.on_datagram(&blocked_packets[0]).unwrap();

        client.write(flowing, &flowing_data).unwrap();
        pump_one_way(&mut client, &mut server, 64);

        assert_eq!(read_all(&mut server, flowing), flowing_data);
        let partial = read_all(&mut server, blocked);
        assert!(!partial.is_empty() && partial.len() < blocked_data.len());
        assert_eq!(partial, blocked_data[..partial.len()]);
        assert!(!server.is_eof(blocked));
    }

    #[test]
    fn per_stream_flow_control_blocks_until_the_reader_consumes() {
        let mut client_config = HydraConfig::new(true);
        client_config.stream_credit = 16;
        client_config.connection_credit = 1024;
        let mut server_config = HydraConfig::new(false);
        server_config.stream_credit = 16;
        server_config.connection_credit = 1024;
        let mut client = HydraConnection::new(client_config).unwrap();
        let mut server = HydraConnection::new(server_config).unwrap();

        let stream = client.open_bidi().unwrap();
        client.write(stream, &[1u8; 16]).unwrap();
        assert_eq!(
            client.write(stream, &[2u8; 1]),
            Err(HydraError::FlowControlBlocked(Some(stream)))
        );

        pump_one_way(&mut client, &mut server, 1200);
        assert_eq!(read_all(&mut server, stream).len(), 16);
        pump_one_way(&mut server, &mut client, 1200);

        client.write(stream, &[3u8; 16]).unwrap();
        assert_eq!(
            client.write(stream, &[4u8; 1]),
            Err(HydraError::FlowControlBlocked(Some(stream)))
        );
    }

    #[test]
    fn connection_flow_control_bounds_all_streams_together() {
        let mut client_config = HydraConfig::new(true);
        client_config.stream_credit = 1024;
        client_config.connection_credit = 16;
        let mut server_config = HydraConfig::new(false);
        server_config.stream_credit = 1024;
        server_config.connection_credit = 16;
        let mut client = HydraConnection::new(client_config).unwrap();
        let mut server = HydraConnection::new(server_config).unwrap();

        let first = client.open_bidi().unwrap();
        let second = client.open_bidi().unwrap();
        client.write(first, &[1u8; 10]).unwrap();
        client.write(second, &[2u8; 6]).unwrap();
        assert_eq!(
            client.write(second, &[3u8; 1]),
            Err(HydraError::FlowControlBlocked(None))
        );

        pump_one_way(&mut client, &mut server, 1200);
        assert_eq!(read_all(&mut server, first).len(), 10);
        pump_one_way(&mut server, &mut client, 1200);

        // Reading 10 bytes re-granted exactly 10 connection credits.
        client.write(second, &[4u8; 10]).unwrap();
        assert_eq!(
            client.write(second, &[5u8; 1]),
            Err(HydraError::FlowControlBlocked(None))
        );
    }

    #[test]
    fn window_updates_wait_until_half_the_window_is_consumed() {
        let mut client_config = HydraConfig::new(true);
        client_config.stream_credit = 16;
        client_config.connection_credit = 1024;
        let mut server_config = HydraConfig::new(false);
        server_config.stream_credit = 16;
        server_config.connection_credit = 1024;
        let mut client = HydraConnection::new(client_config).unwrap();
        let mut server = HydraConnection::new(server_config).unwrap();

        let stream = client.open_bidi().unwrap();
        client.write(stream, &[1u8; 16]).unwrap();
        assert_eq!(
            client.write(stream, &[2u8; 1]),
            Err(HydraError::FlowControlBlocked(Some(stream)))
        );
        pump_one_way(&mut client, &mut server, 1200);

        // Exactly half the granted window consumed: half still remains in
        // flight, so no MAX_STREAM_DATA is queued yet - the reader does
        // not owe the peer a control frame for every small read.
        let mut buf = [0u8; 8];
        assert_eq!(server.read(stream, &mut buf).unwrap(), 8);
        // Drain the cumulative ACK for the delivered data first: it is a
        // pending control frame too, just not a window update.
        pump_one_way(&mut server, &mut client, 1200);
        assert_eq!(server.stats().pending_control_frames, 0);

        // One byte past halfway: the update is queued, and once it lands
        // the client has 9 more bytes of credit (limit 9 + window 16 = 25,
        // 16 already sent) without the reader draining the stream.
        let mut one = [0u8; 1];
        assert_eq!(server.read(stream, &mut one).unwrap(), 1);
        assert_eq!(server.stats().pending_control_frames, 1);
        pump_one_way(&mut server, &mut client, 1200);
        client.write(stream, &[3u8; 9]).unwrap();
        assert_eq!(
            client.write(stream, &[4u8; 1]),
            Err(HydraError::FlowControlBlocked(Some(stream)))
        );
    }

    #[test]
    fn connection_window_updates_also_wait_for_half_consumption() {
        let mut client_config = HydraConfig::new(true);
        client_config.stream_credit = 1024;
        client_config.connection_credit = 16;
        let mut server_config = HydraConfig::new(false);
        server_config.stream_credit = 1024;
        server_config.connection_credit = 16;
        let mut client = HydraConnection::new(client_config).unwrap();
        let mut server = HydraConnection::new(server_config).unwrap();

        let first = client.open_bidi().unwrap();
        let second = client.open_bidi().unwrap();
        client.write(first, &[1u8; 10]).unwrap();
        client.write(second, &[2u8; 6]).unwrap();
        assert_eq!(
            client.write(second, &[3u8; 1]),
            Err(HydraError::FlowControlBlocked(None))
        );
        pump_one_way(&mut client, &mut server, 1200);

        // Half the connection window consumed (8 of 16): no MAX_DATA yet.
        // The per-stream windows are huge here, so no stream update is
        // owed either.
        let mut buf = [0u8; 8];
        assert_eq!(server.read(first, &mut buf).unwrap(), 8);
        pump_one_way(&mut server, &mut client, 1200);
        assert_eq!(server.stats().pending_control_frames, 0);

        // Past halfway (9 of 16 consumed in total): MAX_DATA is queued as
        // the only pending control frame.
        let mut one = [0u8; 1];
        assert_eq!(server.read(first, &mut one).unwrap(), 1);
        assert_eq!(server.stats().pending_control_frames, 1);

        pump_one_way(&mut server, &mut client, 1200);
        // The new connection limit is 9 + 16 = 25; 16 bytes already sent,
        // so exactly 9 more fit, on any stream.
        client.write(second, &[4u8; 9]).unwrap();
        assert_eq!(
            client.write(second, &[5u8; 1]),
            Err(HydraError::FlowControlBlocked(None))
        );
    }

    #[test]
    fn max_streams_credit_returns_when_a_stream_fully_closes() {
        let mut client_config = HydraConfig::new(true);
        client_config.max_streams_bidi = 1;
        let mut server_config = HydraConfig::new(false);
        server_config.max_streams_bidi = 1;
        let mut client = HydraConnection::new(client_config).unwrap();
        let mut server = HydraConnection::new(server_config).unwrap();

        let stream = client.open_bidi().unwrap();
        assert_eq!(client.open_bidi(), Err(HydraError::StreamLimitExceeded));

        client.write(stream, b"x").unwrap();
        client.finish_send(stream).unwrap();
        pump_one_way(&mut client, &mut server, 1200);
        assert_eq!(read_all(&mut server, stream).as_slice(), b"x");

        // The credit only comes back once the server's side has finished
        // too, and then travels back as a MAX_STREAMS frame.
        server.finish_send(stream).unwrap();
        pump_both(&mut client, &mut server, 1200);
        assert_eq!(client.open_bidi().unwrap(), 4);
    }

    #[test]
    fn peer_cannot_exceed_the_advertised_stream_limit() {
        let mut client_config = HydraConfig::new(true);
        client_config.max_streams_bidi = 2;
        let mut server_config = HydraConfig::new(false);
        server_config.max_streams_bidi = 1;
        let mut client = HydraConnection::new(client_config).unwrap();
        let mut server = HydraConnection::new(server_config).unwrap();

        let first = client.open_bidi().unwrap();
        let second = client.open_bidi().unwrap();
        client.write(first, b"a").unwrap();
        client.write(second, b"b").unwrap();

        let mut saw_limit = false;
        while let Some(packet) = client.next_packet(1200) {
            match server.on_datagram(&packet) {
                Err(HydraError::StreamLimitExceeded) => saw_limit = true,
                result => {
                    result.expect("first stream must be accepted");
                }
            }
        }
        assert!(saw_limit);
        assert_eq!(read_all(&mut server, first).as_slice(), b"a");
    }

    #[test]
    fn reset_and_stop_sending_abort_only_their_stream() {
        let (mut client, mut server) = pair();
        let stream = client.open_bidi().unwrap();
        client.write(stream, b"hello").unwrap();
        pump_one_way(&mut client, &mut server, 1200);
        client.reset_stream(stream, 42).unwrap();
        pump_one_way(&mut client, &mut server, 1200);

        let mut buf = [0u8; 8];
        assert_eq!(
            server.read(stream, &mut buf),
            Err(HydraError::StreamReset(stream))
        );
        assert!(server.is_reset_by_peer(stream));
        assert_eq!(
            client.write(stream, b"x"),
            Err(HydraError::StreamClosed(stream))
        );

        let (mut client, mut server) = pair();
        let stream = client.open_bidi().unwrap();
        client.write(stream, b"hello").unwrap();
        pump_one_way(&mut client, &mut server, 1200);
        server.stop_sending(stream, 7).unwrap();
        pump_one_way(&mut server, &mut client, 1200);
        assert_eq!(
            client.write(stream, b"x"),
            Err(HydraError::StoppedByPeer(stream))
        );
    }

    #[test]
    fn goaway_stops_new_streams_beyond_the_last_advertised_id() {
        let (mut client, mut server) = pair();
        server.goaway(3);
        pump_one_way(&mut server, &mut client, 1200);
        assert_eq!(client.goaway_received(), Some(3));
        assert_eq!(client.open_bidi().unwrap(), 0);
        assert_eq!(client.open_bidi(), Err(HydraError::GoAwayReceived(3)));
    }

    #[test]
    fn a_large_message_fragments_and_reassembles_across_many_packets() {
        let mut client_config = HydraConfig::new(true);
        client_config.stream_credit = 1_000_000;
        client_config.connection_credit = 2_000_000;
        let mut server_config = HydraConfig::new(false);
        server_config.stream_credit = 1_000_000;
        server_config.connection_credit = 2_000_000;
        let mut client = HydraConnection::new(client_config).unwrap();
        let mut server = HydraConnection::new(server_config).unwrap();

        let stream = client.open_bidi().unwrap();
        let data: Vec<u8> = (0..10_000u32).map(|i| (i % 251) as u8).collect();
        client.write(stream, &data).unwrap();
        client.finish_send(stream).unwrap();
        pump_one_way(&mut client, &mut server, 256);
        assert_eq!(read_all(&mut server, stream), data);
        assert!(server.is_eof(stream));
    }

    #[test]
    fn a_truncated_packet_is_rejected_without_poisoning_the_connection() {
        let (mut client, mut server) = pair();
        assert_eq!(
            server.on_datagram(&[0xff, 0x01]),
            Err(HydraError::Truncated)
        );
        assert_eq!(
            server.on_datagram(&[FRAME_STREAM as u8, 0x00]),
            Err(HydraError::Truncated)
        );

        let stream = client.open_bidi().unwrap();
        client.write(stream, b"still alive").unwrap();
        pump_both(&mut client, &mut server, 1200);
        assert_eq!(read_all(&mut server, stream).as_slice(), b"still alive");
    }

    #[test]
    fn oversized_stream_length_is_truncated_not_an_overflow_panic() {
        let (mut client, mut server) = pair();
        // STREAM frame whose declared length is the largest varint value
        // (2^62 - 1): `pos + length` would overflow before any bounds check.
        let mut packet = vec![0u8, 0, 0, 0];
        packet.extend_from_slice(&[0xff; 8]);
        assert_eq!(
            server.on_datagram(&packet),
            Err(HydraError::Truncated)
        );

        // The connection is still usable afterwards.
        let stream = client.open_bidi().unwrap();
        client.write(stream, b"alive").unwrap();
        pump_both(&mut client, &mut server, 1200);
        assert_eq!(read_all(&mut server, stream).as_slice(), b"alive");
    }

    #[test]
    fn stream_data_beyond_the_fin_final_size_is_rejected() {
        let (_client, mut server) = pair();
        let mut first = Vec::new();
        encode_stream_frame(&mut first, 0, 0, b"abc", true);
        server.on_datagram(&first).unwrap();

        // Bytes past the FIN's declared final size (3) violate the stream.
        let mut beyond = Vec::new();
        encode_stream_frame(&mut beyond, 0, 3, b"defgh", false);
        assert_eq!(
            server.on_datagram(&beyond),
            Err(HydraError::Protocol("stream data beyond FIN final size"))
        );
        assert_eq!(read_all(&mut server, 0).as_slice(), b"abc");
        assert!(server.is_eof(0));
    }

    #[test]
    fn hydra_runs_over_real_udp_sockets() {
        let client_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        client_sock.set_nonblocking(true).unwrap();
        let server_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        server_sock.set_nonblocking(true).unwrap();
        let server_addr = server_sock.local_addr().unwrap();
        let client_addr = client_sock.local_addr().unwrap();

        let (mut client, mut server) = pair();
        let stream = client.open_bidi().unwrap();
        client.write(stream, b"hello hydra").unwrap();
        client.finish_send(stream).unwrap();

        let mut reply: Vec<u8> = Vec::new();
        let mut echoed = false;
        let mut datagram = [0u8; 2048];
        for _ in 0..10_000 {
            while let Some(packet) = client.next_packet(1200) {
                client_sock.send_to(&packet, server_addr).unwrap();
            }
            loop {
                match server_sock.recv_from(&mut datagram) {
                    Ok((n, _from)) => {
                        server.on_datagram(&datagram[..n]).unwrap();
                        if !echoed {
                            let mut tmp = [0u8; 64];
                            let read = server.read(stream, &mut tmp).unwrap();
                            if read > 0 {
                                echoed = true;
                                server.write(stream, b"echo:").unwrap();
                                server.write(stream, &tmp[..read]).unwrap();
                                server.finish_send(stream).unwrap();
                            }
                        }
                    }
                    Err(error) if error.kind() == ErrorKind::WouldBlock => break,
                    Err(error) => panic!("server socket recv failed: {error}"),
                }
            }
            while let Some(packet) = server.next_packet(1200) {
                server_sock.send_to(&packet, client_addr).unwrap();
            }
            loop {
                match client_sock.recv_from(&mut datagram) {
                    Ok((n, _from)) => {
                        client.on_datagram(&datagram[..n]).unwrap();
                        let mut tmp = [0u8; 64];
                        loop {
                            let read = client.read(stream, &mut tmp).unwrap();
                            if read == 0 {
                                break;
                            }
                            reply.extend_from_slice(&tmp[..read]);
                        }
                    }
                    Err(error) if error.kind() == ErrorKind::WouldBlock => break,
                    Err(error) => panic!("client socket recv failed: {error}"),
                }
            }
            if reply.as_slice() == b"echo:hello hydra" {
                break;
            }
        }
        assert_eq!(reply.as_slice(), b"echo:hello hydra");
        assert!(client.is_eof(stream));
    }

    #[test]
    fn timer_retransmit_recovers_a_lost_fragment() {
        let (mut client, mut server) = pair();
        let stream = client.open_bidi().unwrap();
        let data: Vec<u8> = (0..300u32).map(|i| (i % 251) as u8).collect();
        client.write(stream, &data).unwrap();
        client.finish_send(stream).unwrap();

        // Pack small; the second fragment will be lost on the wire.
        let mut packets = Vec::new();
        while let Some(packet) = client.next_packet(64) {
            packets.push(packet);
        }
        assert!(packets.len() > 2);
        packets.remove(1);

        // Deliver the first fragment and return its ACK (watermark at
        // the first fragment's end), then deliver everything else
        // without returning further ACKs: only the timer backstop can
        // schedule recovery now.
        server.on_datagram(&packets[0]).unwrap();
        pump_one_way(&mut server, &mut client, 1200);
        for packet in &packets[1..] {
            server.on_datagram(packet).unwrap();
        }
        // The hole stalls the contiguous cursor: a prefix is readable,
        // EOF is not. (Reading the prefix consumes it, so the final
        // assertion accumulates both reads.)
        let mut received = read_all(&mut server, stream);
        assert!(!received.is_empty() && received.len() < data.len());
        assert!(!server.is_eof(stream));

        client.on_timer();
        client.on_timer();
        let mut resent = 0usize;
        while let Some(packet) = client.next_packet(64) {
            server.on_datagram(&packet).unwrap();
            resent += 1;
        }
        assert!(resent > 0, "timer must schedule a retransmission");
        received.extend(read_all(&mut server, stream));
        assert_eq!(received, data);
        assert!(server.is_eof(stream));

        // Everything ACKed: no spurious retransmission stays scheduled.
        pump_both(&mut client, &mut server, 1200);
        client.on_timer();
        client.on_timer();
        client.on_timer();
        assert!(client.next_packet(1200).is_none());
    }

    #[test]
    fn duplicate_acks_trigger_fast_retransmit_without_the_timer() {
        let (mut client, mut server) = pair();
        let stream = client.open_bidi().unwrap();
        let data: Vec<u8> = (0..300u32).map(|i| (i % 241) as u8).collect();
        client.write(stream, &data).unwrap();
        client.finish_send(stream).unwrap();

        let mut packets = Vec::new();
        while let Some(packet) = client.next_packet(64) {
            packets.push(packet);
        }
        packets.remove(1); // drop the second fragment
        for packet in &packets {
            server.on_datagram(packet).unwrap();
        }
        // Every fragment past the hole re-ACKs the stuck watermark;
        // returning those ACKs must arm fast retransmit on its own -
        // no timer call involved.
        pump_one_way(&mut server, &mut client, 1200);
        let mut resent = 0usize;
        while let Some(packet) = client.next_packet(64) {
            server.on_datagram(&packet).unwrap();
            resent += 1;
        }
        assert!(resent > 0, "duplicate ACKs must trigger retransmission");
        assert_eq!(read_all(&mut server, stream), data);
        assert!(server.is_eof(stream));
    }

    #[test]
    fn lost_ack_is_recovered_by_retransmission_and_reack() {
        let (mut client, mut server) = pair();
        let stream = client.open_bidi().unwrap();
        client.write(stream, b"precious cargo").unwrap();
        client.finish_send(stream).unwrap();
        pump_one_way(&mut client, &mut server, 1200);
        assert_eq!(read_all(&mut server, stream), b"precious cargo");
        assert!(server.is_eof(stream));

        // The ACK (and with it the FIN acknowledgment) is lost: the
        // receiver's pending ACK packet is simply never delivered.
        let _lost_ack = server.next_packet(1200);
        client.on_timer();
        client.on_timer();
        let mut resent = 0usize;
        while let Some(packet) = client.next_packet(1200) {
            server.on_datagram(&packet).unwrap();
            resent += 1;
        }
        assert!(resent > 0, "unacked FIN must be retransmitted");
        // The duplicate data re-ACKs; once it lands, nothing is left
        // unacknowledged on the sender.
        pump_one_way(&mut server, &mut client, 1200);
        assert!(client.next_packet(1200).is_none());
    }
}
