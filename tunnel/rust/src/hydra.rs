//! HYDRA: HTTP/3-inspired multiplexing inside the tunnel engine.
//!
//! HYDRA borrows the shape of HTTP/3 (RFC 9114) over QUIC (RFC 9000) and
//! applies it *inside* the engine, between the packet producers (TUN pump,
//! inbound replies, timers) and the UDP sockets. One engine run has one
//! HYDRA "connection" (the pair of IPv4/IPv6 UDP sockets). Many logical
//! streams are multiplexed over that single connection instead of being
//! sent as one undifferentiated sequence of datagrams:
//!
//! | HTTP/3 / QUIC concept | HYDRA equivalent |
//! |---|---|
//! | QUIC connection (RFC 9000) | One engine run's socket set |
//! | Client-initiated bidirectional stream | One `Data` stream per peer endpoint |
//! | Client-initiated unidirectional stream | One `Control` stream per peer endpoint |
//! | HTTP/3 control stream, SETTINGS first (RFC 9114 §6.2.1) | `Control` stream created with [`HydraSettings`] already advertised |
//! | HEADERS / handshake messages | Handshake-initiation / response / cookie datagrams, classified by the engine |
//! | DATA frames on a request stream | AmneziaWG transport datagrams for that peer |
//! | `MAX_STREAM_DATA` / `MAX_DATA` flow-control credit (RFC 9000 §4) | Per-stream and per-connection buffered-byte windows, autotuned between the advertised limits and 4x them as producers block on / release credit; producers wait for credit (blocked-stream semantics) instead of growing an unbounded queue |
//! | `MAX_STREAMS` | Concurrent-stream limits per class in [`HydraSettings`] |
//! | Extensible prioritization (RFC 9218) | `Control` urgency 0 (strictly first, non-incremental); `Data` urgency 3 (incremental). Scheduler: strict urgency order, non-incremental streams to completion first, incremental streams interleaved by start-time fair queueing (byte-fair, not per-frame) |
//! | Independent stream delivery, no cross-stream ordering (RFC 9000 §2) | FIFO is guaranteed *within* a stream only; a stream whose head frame is waiting on Titanium pacing never blocks frames from other streams |
//! | `RESET_STREAM` | [`HydraMux::reset_endpoint`] drops everything queued for an endpoint |
//! | `GOAWAY` (RFC 9114 §5.2) | [`HydraMux::begin_goaway`] refuses new streams; queued frames on open streams still drain |
//! | `PRIORITY_UPDATE` (RFC 9218 §6.2) | [`HydraMux::update_priority`] reprioritizes an open stream |
//!
//! Stream IDs follow RFC 9000 §2.1: the low two bits encode initiator and
//! directionality (client-initiated bidirectional `…00`, client-initiated
//! unidirectional `…10`). HYDRA is always the client side here, so it
//! allocates only those two shapes. IDs are cumulative and never reused
//! within a run. A stream stays open while its endpoint is active (even
//! when momentarily drained, so per-stream sequence/offset continuity is
//! preserved) and is closed after an idle timeout or on reset; closing one
//! frees its `MAX_STREAMS` slot but never its ID.
//!
//! Two honest boundaries keep HYDRA compatible with AmneziaWG peers:
//!
//! - HYDRA frames are an *in-engine* representation. Each frame payload is
//!   one complete WireGuard datagram, and the engine hands frames to the
//!   UDP socket one datagram at a time, unchanged. Nothing on the wire
//!   changes: a stock AmneziaWG server sees exactly the datagrams it saw
//!   before, and per-datagram boundaries are preserved (the analogue of
//!   the unreliable QUIC DATAGRAM extension, RFC 9221, rather than a byte
//!   stream that could re-segment them).
//! - HYDRA adds no reliability of its own. Loss, reordering and duplication
//!   stay UDP/WireGuard semantics; HYDRA only decides *which stream's next
//!   frame may leave now*. Scheduling still respects Titanium: a data head
//!   frame asks the pacer for a reservation exactly once and stores the
//!   resulting `not_before`; while it waits, other streams are served.
//!   Among due streams the RFC 9218 ordering above decides who goes next.
//!
//! Flow control is deliberately *blocking* for producers, mirroring a QUIC
//! sender that stops on a stream with no credit: [`HydraMux::enqueue`]
//! waits until the scheduler frees window space. Progress guarantees keep
//! one oversized datagram from deadlocking: an empty stream always admits
//! a frame past its stream window, and a totally empty connection admits
//! one past the connection window. Control streams have their own fixed
//! window instead of an unbounded queue (handshakes are small and rare,
//! but a bound stops a cookie-reply flood from growing memory), and they
//! still bypass pacing entirely.

use bytes::Bytes;
use parking_lot::Mutex;
use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::sync::Notify;

/// How long a drained stream may sit idle before the pump prunes it and
/// frees its stream-limit slot. Matches Titanium's peer-idle horizon.
pub(crate) const STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// How often the pump re-evaluates autotuned flow-control windows.
const AUTOTUNE_INTERVAL: Duration = Duration::from_millis(100);

/// Autotuned data windows may grow to this multiple of the advertised
/// initial limits, and no further (hard memory bound).
const AUTOTUNE_MAX_FACTOR: usize = 4;

/// Scale of SFQ virtual-time tags: a frame's virtual length is
/// `ceil(len * TAG_SCALE / weight)` (see `virtual_increment`).
const TAG_SCALE: u64 = 1024;

/// HYDRA connection settings, advertised on each control stream the way an
/// HTTP/3 endpoint sends its SETTINGS frame as the first control-stream
/// frame (RFC 9114 §6.2.1). The data windows are *initial* limits:
/// they autotune between these values and 4x them (see
/// [`HydraMux::autotune_tick`]). Stream-count limits are fixed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct HydraSettings {
    /// `initial_max_streams_bidi`: concurrent client-initiated
    /// bidirectional (data) streams. RFC 9114 recommends allowing at
    /// least 100 concurrent request streams; engine peers are far fewer.
    pub max_streams_bidi: u64,
    /// `initial_max_streams_uni`: concurrent client-initiated
    /// unidirectional (control) streams.
    pub max_streams_uni: u64,
    /// `initial_max_data`: buffered bytes across all data streams.
    pub max_data_bytes: usize,
    /// `initial_max_stream_data`: buffered bytes per data stream.
    pub max_stream_data_bytes: usize,
    /// Flow-control window for control (handshake/cookie) streams.
    /// HTTP/3 guarantees only 1,024 bytes of credit for its critical
    /// unidirectional streams; HYDRA handshakes are small and rare, so
    /// 64 KiB is generous — the point is having a bound at all, where
    /// control queues were previously unbounded.
    pub max_control_stream_data_bytes: usize,
}

impl Default for HydraSettings {
    fn default() -> Self {
        Self {
            max_streams_bidi: 128,
            max_streams_uni: 32,
            max_data_bytes: 1024 * 1024,
            max_stream_data_bytes: 256 * 1024,
            max_control_stream_data_bytes: 64 * 1024,
        }
    }
}

/// Which kind of logical stream a frame belongs to. `Control` is the
/// client-initiated unidirectional stream (RFC 9000 stream type `…10`);
/// `Data` is the client-initiated bidirectional stream (`…00`) carrying one
/// peer endpoint's transport datagrams.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum StreamClass {
    Control,
    Data,
}

/// Extensible-priority signal (RFC 9218) carried by every stream. Lower
/// `urgency` is more important; `incremental` streams may be interleaved
/// with each other instead of one monopolizing the connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Priority {
    pub urgency: u8,
    pub incremental: bool,
}

impl StreamClass {
    pub(crate) const fn priority(self) -> Priority {
        match self {
            // Handshakes and cookies: most urgent, and each frame is a
            // complete message, so no interleaving with anything.
            StreamClass::Control => Priority {
                urgency: 0,
                incremental: false,
            },
            // Transport data: incremental, so the scheduler round-robins
            // between peer streams rather than draining one peer first.
            StreamClass::Data => Priority {
                urgency: 3,
                incremental: true,
            },
        }
    }
}

/// The two stream-ID shapes this client-side endpoint allocates, plus the
/// server shapes for completeness (RFC 9000 §2.1, low two bits).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(dead_code)] // server shapes complete the RFC 9000 table; tests exercise `of`
pub(crate) enum StreamIdKind {
    ClientInitiatedBidirectional,
    ServerInitiatedBidirectional,
    ClientInitiatedUnidirectional,
    ServerInitiatedUnidirectional,
}

impl StreamIdKind {
    #[allow(dead_code)] // diagnostics/tests; allocation only needs `suffix`
    pub(crate) fn of(stream_id: u64) -> Self {
        match stream_id & 0b11 {
            0b00 => Self::ClientInitiatedBidirectional,
            0b01 => Self::ServerInitiatedBidirectional,
            0b10 => Self::ClientInitiatedUnidirectional,
            _ => Self::ServerInitiatedUnidirectional,
        }
    }

    const fn suffix(self) -> u64 {
        match self {
            Self::ClientInitiatedBidirectional => 0b00,
            Self::ServerInitiatedBidirectional => 0b01,
            Self::ClientInitiatedUnidirectional => 0b10,
            Self::ServerInitiatedUnidirectional => 0b11,
        }
    }
}

/// Allocate the `sequence`-th ID of a kind: IDs grow monotonically and are
/// never reused, exactly like QUIC's cumulative stream IDs.
fn stream_id(kind: StreamIdKind, sequence: u64) -> u64 {
    (sequence << 2) | kind.suffix()
}

/// A frame released by the scheduler: the next datagram that may leave,
/// with the stream bookkeeping QUIC would carry in a STREAM frame
/// (stream ID, per-stream offset and sequence).
#[derive(Clone, Debug)]
#[allow(dead_code)] // sequence/offset/priority are scheduler diagnostics
pub(crate) struct ScheduledFrame {
    pub stream_id: u64,
    /// Zero-based datagram sequence within this stream.
    pub sequence: u64,
    /// Byte offset of this frame's payload within the stream.
    pub offset: u64,
    pub endpoint: SocketAddr,
    pub class: StreamClass,
    pub priority: Priority,
    pub payload: Bytes,
}

/// Successful enqueue: which stream took the frame, and its position there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Enqueued {
    pub stream_id: u64,
    pub sequence: u64,
}

/// Why a synchronous enqueue could not take a frame right now. The async
/// [`HydraMux::enqueue`] turns the first two into a wait for flow-control
/// credit (QUIC's stream-blocked behaviour, RFC 9000 §4.1) and drops the
/// frame on `GoingAway`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TryEnqueueError {
    /// Per-stream or connection flow-control window exhausted.
    FlowControl { stream_id: u64 },
    /// No free stream slot of this class (`MAX_STREAMS` reached).
    StreamLimit { class: StreamClass },
    /// GOAWAY has begun and this endpoint has no open stream: new
    /// streams are refused. Frames for already-open streams are
    /// unaffected and still drain.
    GoingAway,
}

/// Point-in-time HYDRA counters, mirroring the diagnostics a QUIC stack
/// keeps per connection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(dead_code)] // counters are a diagnostics surface (tests, future RPC)
pub(crate) struct HydraStats {
    pub streams_opened: u64,
    pub frames_queued: u64,
    pub frames_scheduled: u64,
    pub frames_reset: u64,
    /// Times a producer had to wait for flow-control / stream credit.
    pub credit_waits: u64,
    pub bytes_scheduled: u64,
    pub priority_updates: u64,
    pub goaway_rejections: u64,
    pub open_streams: usize,
    pub queued_bytes: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct StreamKey {
    class: StreamClass,
    endpoint: SocketAddr,
}

struct QueuedFrame {
    sequence: u64,
    offset: u64,
    payload: Bytes,
    /// Pacing deadline booked with Titanium for this frame, if any. Set
    /// exactly once (the first reservation); Titanium's `reserve` advances
    /// its schedule when called, so re-reserving would book a second slot
    /// for the same datagram.
    not_before: Option<Instant>,
    /// SFQ virtual-time tags assigned at enqueue (see module docs).
    vstart: u64,
    vfinish: u64,
}

struct StreamState {
    id: u64,
    class: StreamClass,
    endpoint: SocketAddr,
    queue: VecDeque<QueuedFrame>,
    queued_bytes: usize,
    next_sequence: u64,
    next_offset: u64,
    last_activity: Instant,
    /// Current extensible priority (RFC 9218); starts at the class
    /// default, mutable via `update_priority` (PRIORITY_UPDATE).
    priority: Priority,
    /// Virtual finish tag of the last frame enqueued on this stream;
    /// the next frame starts at `max(last_finish, conn_vtime)`.
    last_finish: u64,
    /// True once this control stream has "sent" its SETTINGS frame, i.e.
    /// from the moment the stream is created (RFC 9114 §6.2.1 requires
    /// SETTINGS to be the first control-stream frame).
    settings_advertised: bool,
}

#[derive(Default)]
struct Inner {
    streams: BTreeMap<StreamKey, StreamState>,
    next_bidi_sequence: u64,
    next_uni_sequence: u64,
    /// SFQ virtual time: start tag of the most recently served frame.
    vtime: u64,
    /// Effective (possibly autotuned) data windows; initialized from
    /// the advertised settings in `HydraMux::new`.
    stream_window: usize,
    conn_window: usize,
    /// A producer blocked on credit since the last autotune tick —
    /// the autotuner's "window fully consumed" signal.
    blocked_since_tick: bool,
    last_autotune: Option<Instant>,
    going_away: bool,
    stats: HydraStats,
}

/// The HYDRA multiplexer: owns every queued outbound datagram, grouped
/// into streams, and releases them in priority/round-robin order subject
/// to flow-control windows and Titanium pacing reservations.
pub(crate) struct HydraMux {
    settings: HydraSettings,
    inner: Mutex<Inner>,
    /// Signalled (`notify_waiters`) whenever queued work appears: wakes
    /// the engine's HYDRA pump (and only the pump).
    activity: Notify,
    /// Signalled when buffer/stream space is freed or windows grow:
    /// wakes producers blocked in [`HydraMux::enqueue`]. Kept separate
    /// from `activity` so enqueues do not wake every blocked producer
    /// (thundering herd).
    credit: Notify,
}

impl HydraMux {
    pub(crate) fn new(settings: HydraSettings) -> Self {
        Self {
            settings,
            inner: Mutex::new(Inner {
                stream_window: settings.max_stream_data_bytes,
                conn_window: settings.max_data_bytes,
                ..Inner::default()
            }),
            activity: Notify::new(),
            credit: Notify::new(),
        }
    }

    pub(crate) fn settings(&self) -> HydraSettings {
        self.settings
    }

    /// The wakeup used by the pump's wait loop. Exposed so the pump can
    /// register (`enable`) its waiter *before* re-checking for work,
    /// closing the missed-wakeup race between "nothing ready" and sleep.
    pub(crate) fn activity(&self) -> &Notify {
        &self.activity
    }

    /// Take one frame now if possible, without waiting for credit.
    pub(crate) fn try_enqueue(
        &self,
        endpoint: SocketAddr,
        payload: Bytes,
        class: StreamClass,
    ) -> Result<Enqueued, TryEnqueueError> {
        let enqueued = {
            let mut inner = self.inner.lock();
            self.try_enqueue_locked(&mut inner, endpoint, payload, class)?
        };
        self.activity.notify_waiters();
        Ok(enqueued)
    }

    fn try_enqueue_locked(
        &self,
        inner: &mut Inner,
        endpoint: SocketAddr,
        payload: Bytes,
        class: StreamClass,
    ) -> Result<Enqueued, TryEnqueueError> {
        let key = StreamKey { class, endpoint };
        if !inner.streams.contains_key(&key) {
            if inner.going_away {
                inner.stats.goaway_rejections += 1;
                return Err(TryEnqueueError::GoingAway);
            }
            let open_of_class = inner
                .streams
                .values()
                .filter(|stream| stream.class == class)
                .count() as u64;
            let limit = match class {
                StreamClass::Data => self.settings.max_streams_bidi,
                StreamClass::Control => self.settings.max_streams_uni,
            };
            if open_of_class >= limit {
                return Err(TryEnqueueError::StreamLimit { class });
            }
            let id = match class {
                StreamClass::Data => {
                    let id = stream_id(
                        StreamIdKind::ClientInitiatedBidirectional,
                        inner.next_bidi_sequence,
                    );
                    inner.next_bidi_sequence += 1;
                    id
                }
                StreamClass::Control => {
                    let id = stream_id(
                        StreamIdKind::ClientInitiatedUnidirectional,
                        inner.next_uni_sequence,
                    );
                    inner.next_uni_sequence += 1;
                    id
                }
            };
            inner.stats.streams_opened += 1;
            inner.streams.insert(
                key,
                StreamState {
                    id,
                    class,
                    endpoint,
                    queue: VecDeque::new(),
                    queued_bytes: 0,
                    next_sequence: 0,
                    next_offset: 0,
                    last_activity: Instant::now(),
                    priority: class.priority(),
                    last_finish: inner.vtime,
                    settings_advertised: class == StreamClass::Control,
                },
            );
        }

        let len = payload.len();
        // Snapshot the effective windows and the data total before
        // borrowing the stream, so no field borrow spans the checks.
        let stream_window = inner.stream_window;
        let conn_window = inner.conn_window;
        let total_data = if class == StreamClass::Data {
            data_queued_bytes(inner)
        } else {
            0
        };
        let stream = inner.streams.get(&key).expect("stream just ensured");
        let stream_id = stream.id;
        if class == StreamClass::Control {
            // Control streams have their own fixed window (previously
            // unbounded): handshakes are small, but a bound keeps a
            // cookie-reply flood from growing memory without limit.
            if !stream.queue.is_empty()
                && stream.queued_bytes + len > self.settings.max_control_stream_data_bytes
            {
                return Err(TryEnqueueError::FlowControl { stream_id });
            }
        } else {
            // Flow control (RFC 9000 §4): never buffer past the stream or
            // connection window. Two progress guarantees keep a single
            // oversized datagram from deadlocking: an empty stream always
            // accepts one frame past its *stream* window, and a totally
            // empty connection always accepts one frame past the
            // *connection* window. A new stream's first frame still waits
            // when other streams hold the connection credit.
            let stream_full =
                !stream.queue.is_empty() && stream.queued_bytes + len > stream_window;
            let connection_full = total_data > 0 && total_data + len > conn_window;
            if stream_full || connection_full {
                return Err(TryEnqueueError::FlowControl { stream_id });
            }
        }

        let vtime = inner.vtime;
        let stream = inner.streams.get_mut(&key).expect("stream just ensured");
        let enqueued = Enqueued {
            stream_id,
            sequence: stream.next_sequence,
        };
        // Start-time fair queueing tags (RFC 9218 interleaving within an
        // urgency level, made byte-fair): this frame starts no earlier
        // than the stream's previous frame finished in virtual time, nor
        // earlier than the connection's virtual time.
        let start = stream.last_finish.max(vtime);
        let finish = start + virtual_increment(len, stream.priority);
        stream.last_finish = finish;
        stream.queue.push_back(QueuedFrame {
            sequence: stream.next_sequence,
            offset: stream.next_offset,
            payload,
            not_before: None,
            vstart: start,
            vfinish: finish,
        });
        stream.next_sequence += 1;
        stream.next_offset += len as u64;
        stream.queued_bytes += len;
        stream.last_activity = Instant::now();
        inner.stats.frames_queued += 1;
        Ok(enqueued)
    }

    /// Queue a frame, waiting until flow-control credit or a stream slot
    /// frees up. This is the producer-side backpressure point: the pump
    /// task is independent, so waiting here can never starve the drain.
    ///
    /// Returns `None` only when the frame is dropped because it would
    /// open a new stream after GOAWAY ([`HydraMux::begin_goaway`]);
    /// frames for already-open streams always eventually enqueue.
    pub(crate) async fn enqueue(
        &self,
        endpoint: SocketAddr,
        payload: Bytes,
        class: StreamClass,
    ) -> Option<Enqueued> {
        loop {
            // Register on the *credit* channel before checking, so a
            // dequeue that frees window space between check and wait
            // cannot be missed. (Enqueues signal `activity` for the
            // pump; only scheduler progress signals `credit`, so blocked
            // producers are not woken by every successful enqueue.)
            let waiter = self.credit.notified();
            tokio::pin!(waiter);
            let _ = waiter.as_mut().enable();
            match self.try_enqueue(endpoint, payload.clone(), class) {
                Ok(enqueued) => return Some(enqueued),
                Err(TryEnqueueError::GoingAway) => return None,
                Err(_) => {
                    {
                        let mut inner = self.inner.lock();
                        inner.stats.credit_waits += 1;
                        inner.blocked_since_tick = true;
                    }
                    waiter.await;
                }
            }
        }
    }

    /// Reprioritize an open stream — the analogue of an HTTP/3
    /// PRIORITY_UPDATE frame on the control stream (RFC 9218 §6.2). The
    /// new urgency applies to scheduling immediately; virtual-finish
    /// tags already assigned keep the weight from their enqueue time.
    /// Returns false when the endpoint has no open stream of this class.
    #[allow(dead_code)] // engine-facing API; exercised by tests today
    pub(crate) fn update_priority(
        &self,
        endpoint: SocketAddr,
        class: StreamClass,
        priority: Priority,
    ) -> bool {
        let mut inner = self.inner.lock();
        match inner.streams.get_mut(&StreamKey { class, endpoint }) {
            Some(stream) => {
                stream.priority = priority;
                inner.stats.priority_updates += 1;
                true
            }
            None => false,
        }
    }

    /// Begin graceful shutdown (GOAWAY, RFC 9114 §5.2): new streams are
    /// refused from now on (`try_enqueue` returns `GoingAway`, the async
    /// `enqueue` drops such frames), but frames for already-open streams
    /// keep flowing so the pump can drain them. Idempotent.
    #[allow(dead_code)] // engine shutdown path; exercised by tests today
    pub(crate) fn begin_goaway(&self) {
        self.inner.lock().going_away = true;
        // Wake producers blocked on a stream slot: they must re-check
        // and observe GOAWAY instead of waiting for an idle prune.
        self.credit.notify_waiters();
        self.activity.notify_waiters();
    }

    #[allow(dead_code)] // diagnostics/test surface; see HydraStats
    pub(crate) fn is_going_away(&self) -> bool {
        self.inner.lock().going_away
    }

    /// Conservative flow-control autotuning (RFC 9000 §4.2; the quic-go
    /// signal): a producer blocked on credit means a window was fully
    /// consumed, so grow both data windows by 50% (bounded at
    /// `AUTOTUNE_MAX_FACTOR`x the advertised limits). A quiet interval
    /// decays them 25% back toward the advertised limits. The pump
    /// calls this each scheduler cycle; internally rate-limited to one
    /// adjustment per `AUTOTUNE_INTERVAL`.
    pub(crate) fn autotune_tick(&self, now: Instant) {
        let grew = {
            let mut inner = self.inner.lock();
            if inner
                .last_autotune
                .is_some_and(|at| now.saturating_duration_since(at) < AUTOTUNE_INTERVAL)
            {
                return;
            }
            inner.last_autotune = Some(now);
            let stream_cap = self
                .settings
                .max_stream_data_bytes
                .saturating_mul(AUTOTUNE_MAX_FACTOR)
                .max(self.settings.max_stream_data_bytes);
            let conn_cap = self
                .settings
                .max_data_bytes
                .saturating_mul(AUTOTUNE_MAX_FACTOR)
                .max(self.settings.max_data_bytes);
            if inner.blocked_since_tick {
                inner.blocked_since_tick = false;
                inner.stream_window =
                    (inner.stream_window + inner.stream_window / 2).min(stream_cap);
                inner.conn_window = (inner.conn_window + inner.conn_window / 2).min(conn_cap);
                true
            } else {
                inner.stream_window = (inner.stream_window - inner.stream_window / 4)
                    .max(self.settings.max_stream_data_bytes);
                inner.conn_window =
                    (inner.conn_window - inner.conn_window / 4).max(self.settings.max_data_bytes);
                false
            }
        };
        if grew {
            self.credit.notify_waiters();
        }
    }

    /// Effective (possibly autotuned) per-stream data window.
    #[allow(dead_code)] // diagnostics/test surface; see HydraStats
    pub(crate) fn effective_stream_window(&self) -> usize {
        self.inner.lock().stream_window
    }

    /// Effective (possibly autotuned) connection data window.
    #[allow(dead_code)] // diagnostics/test surface; see HydraStats
    pub(crate) fn effective_connection_window(&self) -> usize {
        self.inner.lock().conn_window
    }

    /// Does this endpoint have a control stream whose SETTINGS frame has
    /// been advertised? Always true for an open control stream; exposed
    /// for tests/diagnostics of the RFC 9114 §6.2.1 invariant.
    #[allow(dead_code)] // diagnostics/test surface; see HydraStats
    pub(crate) fn control_settings_advertised(&self, endpoint: SocketAddr) -> bool {
        let inner = self.inner.lock();
        inner
            .streams
            .get(&StreamKey {
                class: StreamClass::Control,
                endpoint,
            })
            .is_some_and(|stream| stream.settings_advertised)
    }

    /// Stream ID currently open for `(endpoint, class)`, if any.
    #[allow(dead_code)] // diagnostics/test surface; see HydraStats
    pub(crate) fn stream_id(&self, endpoint: SocketAddr, class: StreamClass) -> Option<u64> {
        self.inner
            .lock()
            .streams
            .get(&StreamKey { class, endpoint })
            .map(|stream| stream.id)
    }

    /// Earliest pacing deadline among stream heads, if any frame is booked
    /// and waiting. The pump sleeps until this instant (or new activity).
    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        let inner = self.inner.lock();
        inner
            .streams
            .values()
            .filter_map(|stream| stream.queue.front())
            .filter_map(|frame| frame.not_before)
            .min()
    }

    pub(crate) fn has_pending(&self) -> bool {
        let inner = self.inner.lock();
        inner.streams.values().any(|stream| !stream.queue.is_empty())
    }

    /// Release the next frame that may leave now, if any.
    ///
    /// Scheduling follows the RFC 9218 §7 guidance. Control streams
    /// first (urgency 0, bypassing pacing, as handshakes always have).
    /// Among data streams: strict urgency order; within one urgency,
    /// non-incremental streams are served to completion (lowest stream
    /// ID first); incremental streams are interleaved by start-time
    /// fair queueing on their virtual tags, so fairness is by bytes
    /// rather than by frame count.
    ///
    /// Pacing reservations are booked *outside* the HYDRA lock. The
    /// scheduler picks the best eligible head (due, or not yet booked);
    /// if it still needs a reservation, the lock is dropped, Titanium
    /// is asked for exactly one slot, and the deadline is stored back
    /// (matched by stream + sequence, so a concurrent reset cannot
    /// misaddress it) before re-evaluating. Producers therefore never
    /// wait behind the pacer, and there is no HYDRA->Titanium lock
    /// ordering to reason about. A head whose deadline is in the future
    /// makes its stream ineligible this round — other streams are
    /// served instead of sleeping behind it (no cross-stream
    /// head-of-line blocking).
    pub(crate) fn poll_ready<F>(&self, now: Instant, reserve: &mut F) -> Option<ScheduledFrame>
    where
        F: FnMut(SocketAddr, usize) -> Duration,
    {
        struct Reservation {
            key: StreamKey,
            sequence: u64,
            endpoint: SocketAddr,
            len: usize,
        }
        loop {
            enum Next {
                Frame(ScheduledFrame),
                Book(Reservation),
                Empty,
            }
            let next = {
                let mut inner = self.inner.lock();
                if inner.streams.values().all(|stream| stream.queue.is_empty()) {
                    // Nothing queued anywhere: reset virtual time so the
                    // SFQ tags cannot grow without bound over a
                    // long-lived run.
                    inner.vtime = 0;
                    for stream in inner.streams.values_mut() {
                        stream.last_finish = 0;
                    }
                    Next::Empty
                } else if let Some(key) = control_head_key(&inner) {
                    Next::Frame(pop_frame(&mut inner, key, now))
                } else if let Some((key, due)) = best_stream_key(&inner, now) {
                    if due {
                        Next::Frame(pop_frame(&mut inner, key, now))
                    } else {
                        let stream = &inner.streams[&key];
                        let head = stream.queue.front().expect("eligible stream has a head");
                        Next::Book(Reservation {
                            key,
                            sequence: head.sequence,
                            endpoint: stream.endpoint,
                            len: head.payload.len(),
                        })
                    }
                } else {
                    Next::Empty
                }
            };
            match next {
                Next::Frame(frame) => {
                    // Buffer window space was just freed.
                    self.credit.notify_waiters();
                    return Some(frame);
                }
                Next::Empty => return None,
                Next::Book(reservation) => {
                    // Reserve outside the lock. Titanium's `reserve`
                    // advances its schedule per call, so exactly one call
                    // per head; the stored deadline is matched by
                    // (stream, sequence) and never re-reserved. Then
                    // loop: the head is now due (zero delay) or the next
                    // stream in RFC 9218 order gets its turn.
                    let delay = reserve(reservation.endpoint, reservation.len);
                    let mut inner = self.inner.lock();
                    if let Some(stream) = inner.streams.get_mut(&reservation.key) {
                        if let Some(head) = stream.queue.front_mut() {
                            if head.sequence == reservation.sequence
                                && head.not_before.is_none()
                            {
                                head.not_before = Some(now + delay);
                            }
                        }
                    }
                }
            }
        }
    }

    /// Close streams that have been drained and idle for at least
    /// `idle_timeout`, freeing their `MAX_STREAMS` slots. Their IDs stay
    /// consumed (cumulative QUIC IDs). Returns streams closed. The pump
    /// calls this each scheduler cycle; a reopened endpoint gets a fresh
    /// stream with the next ID of its class.
    pub(crate) fn prune_idle(&self, now: Instant, idle_timeout: Duration) -> usize {
        let closed = {
            let mut inner = self.inner.lock();
            let before = inner.streams.len();
            inner.streams.retain(|_, stream| {
                !stream.queue.is_empty()
                    || now.saturating_duration_since(stream.last_activity) < idle_timeout
            });
            before - inner.streams.len()
        };
        if closed > 0 {
            // Stream slots freed: producers waiting on MAX_STREAMS retry.
            self.credit.notify_waiters();
        }
        closed
    }

    /// Drop everything queued for an endpoint (both classes), the analogue
    /// of `RESET_STREAM` for its streams. Returns frames dropped.
    #[allow(dead_code)] // diagnostics/test surface; see HydraStats
    pub(crate) fn reset_endpoint(&self, endpoint: SocketAddr) -> usize {
        let dropped = {
            let mut inner = self.inner.lock();
            let mut dropped = 0usize;
            for class in [StreamClass::Control, StreamClass::Data] {
                if let Some(stream) = inner.streams.remove(&StreamKey { class, endpoint }) {
                    dropped += stream.queue.len();
                }
            }
            inner.stats.frames_reset += dropped as u64;
            dropped
        };
        if dropped > 0 {
            self.credit.notify_waiters();
        }
        dropped
    }

    #[allow(dead_code)] // diagnostics/test surface; see HydraStats
    pub(crate) fn stats(&self) -> HydraStats {
        let mut inner = self.inner.lock();
        inner.stats.open_streams = inner.streams.len();
        inner.stats.queued_bytes = queued_bytes_total(&inner);
        inner.stats
    }
}

fn queued_bytes_total(inner: &Inner) -> usize {
    inner.streams.values().map(|stream| stream.queued_bytes).sum()
}

/// Pop the head frame of `key`, maintaining sequence/credit/release
/// bookkeeping. The stream itself stays open (see module docs).
fn pop_frame(inner: &mut Inner, key: StreamKey, now: Instant) -> ScheduledFrame {
    let stream = inner.streams.get_mut(&key).expect("stream present");
    let frame = stream.queue.pop_front().expect("non-empty stream");
    stream.queued_bytes -= frame.payload.len();
    let len = frame.payload.len() as u64;
    let vstart = frame.vstart;
    let scheduled = ScheduledFrame {
        stream_id: stream.id,
        sequence: frame.sequence,
        offset: frame.offset,
        endpoint: stream.endpoint,
        class: stream.class,
        priority: stream.priority,
        payload: frame.payload,
    };
    // The stream stays open while its endpoint is active; only an idle
    // prune or a reset closes it (see `prune_idle` / `reset_endpoint`).
    stream.last_activity = now;
    if vstart > inner.vtime {
        inner.vtime = vstart;
    }
    inner.stats.frames_scheduled += 1;
    inner.stats.bytes_scheduled += len;
    scheduled
}

/// Head of the lowest-ID non-empty control stream, if any.
fn control_head_key(inner: &Inner) -> Option<StreamKey> {
    inner
        .streams
        .iter()
        .filter(|(_, stream)| {
            stream.class == StreamClass::Control && !stream.queue.is_empty()
        })
        .min_by_key(|(_, stream)| stream.id)
        .map(|(key, _)| *key)
}

/// The data stream that should serve next, among heads that are due or
/// not yet booked. Returns the key plus whether the head is already due
/// (booked and its deadline reached) as opposed to needing a reservation.
/// Ordering: see `candidate_wins`.
fn best_stream_key(inner: &Inner, now: Instant) -> Option<(StreamKey, bool)> {
    let mut best: Option<(StreamKey, u8, bool, u64, u64, u64)> = None;
    for (key, stream) in inner.streams.iter() {
        if stream.class != StreamClass::Data {
            continue;
        }
        let Some(head) = stream.queue.front() else {
            continue;
        };
        // Eligible: unbooked, or booked and due. Booked-but-future heads
        // make their stream ineligible this round.
        match head.not_before {
            None => {}
            Some(deadline) if deadline <= now => {}
            Some(_) => continue,
        }
        let candidate = (
            *key,
            stream.priority.urgency,
            stream.priority.incremental,
            head.vstart,
            head.vfinish,
            stream.id,
        );
        best = Some(match best {
            None => candidate,
            Some(current) => {
                if candidate_wins(candidate, current) {
                    candidate
                } else {
                    current
                }
            }
        });
    }
    best.map(|(key, _, _, _, _, _)| {
        // `due` was folded into eligibility above; recompute it for the
        // winner from its head (the winner is by construction eligible).
        let stream = &inner.streams[&key];
        let due = stream
            .queue
            .front()
            .and_then(|head| head.not_before)
            .is_some_and(|deadline| deadline <= now);
        (key, due)
    })
}

/// RFC 9218 ordering between two eligible stream heads: lower urgency
/// first; within one urgency, non-incremental before incremental
/// (lowest stream ID among non-incremental — served to completion);
/// otherwise start-time fair queueing (smallest virtual start, then
/// finish, then stream ID).
fn candidate_wins(
    candidate: (StreamKey, u8, bool, u64, u64, u64),
    current: (StreamKey, u8, bool, u64, u64, u64),
) -> bool {
    let (_, urgency, incremental, vstart, vfinish, id) = candidate;
    let (_, cur_urgency, cur_incremental, cur_vstart, cur_vfinish, cur_id) = current;
    if urgency != cur_urgency {
        return urgency < cur_urgency;
    }
    match (incremental, cur_incremental) {
        (false, true) => return true,
        (true, false) => return false,
        (false, false) => return id < cur_id,
        (true, true) => {}
    }
    (vstart, vfinish, id) < (cur_vstart, cur_vfinish, cur_id)
}

/// SFQ weight for an urgency level: each step down in urgency doubles
/// the share (urgency 0 -> 128, default 3 -> 16, background 7 -> 1).
fn priority_weight(priority: Priority) -> u64 {
    1u64 << (7 - priority.urgency.min(7))
}

/// Virtual length of one frame, assigned at enqueue time. Always at
/// least 1 so virtual time advances even for empty payloads.
fn virtual_increment(len: usize, priority: Priority) -> u64 {
    let weight = priority_weight(priority);
    let scaled = len as u64 * TAG_SCALE;
    scaled.div_ceil(weight).max(1)
}

fn data_queued_bytes(inner: &Inner) -> usize {
    inner
        .streams
        .values()
        .filter(|stream| stream.class == StreamClass::Data)
        .map(|stream| stream.queued_bytes)
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn endpoint(port: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], port))
    }

    fn no_pacing() -> impl FnMut(SocketAddr, usize) -> Duration {
        |_, _| Duration::ZERO
    }

    #[test]
    fn stream_ids_encode_initiator_and_direction_in_low_bits() {
        // RFC 9000 §2.1: 0b00 client-bidi, 0b10 client-uni.
        assert_eq!(
            StreamIdKind::of(0),
            StreamIdKind::ClientInitiatedBidirectional
        );
        assert_eq!(
            StreamIdKind::of(stream_id(
                StreamIdKind::ClientInitiatedBidirectional,
                3
            )),
            StreamIdKind::ClientInitiatedBidirectional
        );
        assert_eq!(stream_id(StreamIdKind::ClientInitiatedBidirectional, 1), 4);
        assert_eq!(stream_id(StreamIdKind::ClientInitiatedUnidirectional, 0), 2);
        assert_eq!(stream_id(StreamIdKind::ClientInitiatedUnidirectional, 1), 6);
        assert_eq!(
            StreamIdKind::of(3),
            StreamIdKind::ServerInitiatedUnidirectional
        );
    }

    #[test]
    fn each_endpoint_gets_its_own_data_stream_and_fifo_order_holds() {
        let mux = HydraMux::new(HydraSettings::default());
        let a = endpoint(51820);
        let b = endpoint(51821);
        let first = mux
            .try_enqueue(a, Bytes::from_static(b"a1"), StreamClass::Data)
            .unwrap();
        let second = mux
            .try_enqueue(b, Bytes::from_static(b"b1"), StreamClass::Data)
            .unwrap();
        let third = mux
            .try_enqueue(a, Bytes::from_static(b"a2"), StreamClass::Data)
            .unwrap();
        assert_ne!(first.stream_id, second.stream_id);
        assert_eq!(first.stream_id, third.stream_id);
        assert_eq!(
            StreamIdKind::of(first.stream_id),
            StreamIdKind::ClientInitiatedBidirectional
        );
        assert_eq!((first.sequence, third.sequence), (0, 1));

        let now = Instant::now();
        let mut reserve = no_pacing();
        // Byte-fair (SFQ) order between the two incremental streams.
        let f1 = mux.poll_ready(now, &mut reserve).unwrap();
        let f2 = mux.poll_ready(now, &mut reserve).unwrap();
        let f3 = mux.poll_ready(now, &mut reserve).unwrap();
        assert_eq!(f1.payload, Bytes::from_static(b"a1"));
        assert_eq!(f2.payload, Bytes::from_static(b"b1"));
        assert_eq!(f3.payload, Bytes::from_static(b"a2"));
        assert_eq!((f3.sequence, f3.offset), (1, 2));
        assert!(mux.poll_ready(now, &mut reserve).is_none());
    }

    #[test]
    fn control_stream_is_unidirectional_settings_first_and_never_paced() {
        let mux = HydraMux::new(HydraSettings::default());
        let peer = endpoint(51820);
        let enqueued = mux
            .try_enqueue(peer, Bytes::from_static(b"handshake"), StreamClass::Control)
            .unwrap();
        assert_eq!(
            StreamIdKind::of(enqueued.stream_id),
            StreamIdKind::ClientInitiatedUnidirectional
        );
        assert!(mux.control_settings_advertised(peer));

        mux.try_enqueue(peer, Bytes::from_static(b"data"), StreamClass::Data)
            .unwrap();
        let now = Instant::now();
        // Even a pacer that would delay everything by a minute must not
        // hold the control frame back.
        let mut reserve = |_, _| Duration::from_secs(60);
        let frame = mux.poll_ready(now, &mut reserve).unwrap();
        assert_eq!(frame.class, StreamClass::Control);
        assert_eq!(frame.priority.urgency, 0);
        assert!(!frame.priority.incremental);
        assert_eq!(frame.payload, Bytes::from_static(b"handshake"));
    }

    #[test]
    fn a_paced_stream_does_not_block_other_streams() {
        let mux = HydraMux::new(HydraSettings::default());
        let slow = endpoint(51820);
        let fast = endpoint(51821);
        mux.try_enqueue(slow, Bytes::from_static(b"slow"), StreamClass::Data)
            .unwrap();
        mux.try_enqueue(fast, Bytes::from_static(b"fast"), StreamClass::Data)
            .unwrap();

        let now = Instant::now();
        // A Cell, not a plain counter: the closure mutably captures it for
        // the whole test, so plain reads between polls would not borrowck.
        let calls = std::cell::Cell::new(0usize);
        let mut reserve = |peer: SocketAddr, _| {
            calls.set(calls.get() + 1);
            if peer == slow {
                Duration::from_millis(50)
            } else {
                Duration::ZERO
            }
        };
        // The fast stream leaves immediately although it was queued second:
        // no cross-stream head-of-line blocking (RFC 9000 §2).
        let frame = mux.poll_ready(now, &mut reserve).unwrap();
        assert_eq!(frame.endpoint, fast);
        assert_eq!(calls.get(), 2, "both heads were offered one reservation");
        assert_eq!(mux.next_deadline(), Some(now + Duration::from_millis(50)));

        // Before the deadline the slow frame stays booked, not re-reserved.
        assert!(mux.poll_ready(now, &mut reserve).is_none());
        assert_eq!(calls.get(), 2);
        // At the deadline it is released without reserving again.
        let frame = mux
            .poll_ready(now + Duration::from_millis(50), &mut reserve)
            .unwrap();
        assert_eq!(frame.endpoint, slow);
        assert_eq!(calls.get(), 2);
    }

    #[test]
    fn flow_control_blocks_past_stream_and_connection_windows() {
        let settings = HydraSettings {
            max_streams_bidi: 4,
            max_streams_uni: 4,
            max_data_bytes: 12,
            max_stream_data_bytes: 8,
            max_control_stream_data_bytes: 64,
        };
        let mux = HydraMux::new(settings);
        let a = endpoint(51820);
        let b = endpoint(51821);
        mux.try_enqueue(a, Bytes::from(vec![0u8; 6]), StreamClass::Data)
            .unwrap();
        // Stream window: 6 + 6 > 8 while the stream is non-empty.
        let err = mux
            .try_enqueue(a, Bytes::from(vec![0u8; 6]), StreamClass::Data)
            .unwrap_err();
        assert!(matches!(err, TryEnqueueError::FlowControl { .. }));
        // Connection window: 6 (on a) + 6 = 12 fits exactly, one more byte
        // of stream b would exceed the aggregate window.
        mux.try_enqueue(b, Bytes::from(vec![0u8; 6]), StreamClass::Data)
            .unwrap();
        let err = mux
            .try_enqueue(b, Bytes::from_static(b"x"), StreamClass::Data)
            .unwrap_err();
        assert!(matches!(err, TryEnqueueError::FlowControl { .. }));

        // Draining one frame returns credit to both windows.
        let now = Instant::now();
        let mut reserve = no_pacing();
        assert!(mux.poll_ready(now, &mut reserve).is_some());
        mux.try_enqueue(a, Bytes::from(vec![0u8; 6]), StreamClass::Data)
            .unwrap();
    }

    #[test]
    fn a_single_oversized_datagram_still_makes_progress() {
        let settings = HydraSettings {
            max_stream_data_bytes: 4,
            max_data_bytes: 4,
            ..HydraSettings::default()
        };
        let mux = HydraMux::new(settings);
        let peer = endpoint(51820);
        mux.try_enqueue(peer, Bytes::from(vec![0u8; 64]), StreamClass::Data)
            .unwrap();
        let now = Instant::now();
        let mut reserve = no_pacing();
        assert!(mux.poll_ready(now, &mut reserve).is_some());
    }

    #[test]
    fn stream_limit_and_id_monotonicity_are_enforced() {
        let settings = HydraSettings {
            max_streams_bidi: 1,
            ..HydraSettings::default()
        };
        let mux = HydraMux::new(settings);
        let a = endpoint(51820);
        let b = endpoint(51821);
        let first = mux
            .try_enqueue(a, Bytes::from_static(b"a"), StreamClass::Data)
            .unwrap();
        let err = mux
            .try_enqueue(b, Bytes::from_static(b"b"), StreamClass::Data)
            .unwrap_err();
        assert_eq!(
            err,
            TryEnqueueError::StreamLimit {
                class: StreamClass::Data
            }
        );
        // Drain a's stream: it stays open (sequence continuity) until it
        // has been idle long enough to be pruned; then b's stream gets a
        // fresh, higher ID (QUIC IDs are cumulative, never reused).
        let now = Instant::now();
        let mut reserve = no_pacing();
        assert!(mux.poll_ready(now, &mut reserve).is_some());
        assert_eq!(mux.stream_id(a, StreamClass::Data), Some(first.stream_id));
        assert_eq!(mux.prune_idle(now, Duration::from_secs(60)), 0);
        assert_eq!(
            mux.prune_idle(now + Duration::from_secs(61), Duration::from_secs(60)),
            1
        );
        assert_eq!(mux.stream_id(a, StreamClass::Data), None);
        let second = mux
            .try_enqueue(b, Bytes::from_static(b"b"), StreamClass::Data)
            .unwrap();
        assert_eq!(second.stream_id, first.stream_id + 4);
    }

    #[test]
    fn reset_endpoint_drops_both_stream_classes() {
        let mux = HydraMux::new(HydraSettings::default());
        let peer = endpoint(51820);
        mux.try_enqueue(peer, Bytes::from_static(b"hs"), StreamClass::Control)
            .unwrap();
        mux.try_enqueue(peer, Bytes::from_static(b"d1"), StreamClass::Data)
            .unwrap();
        mux.try_enqueue(peer, Bytes::from_static(b"d2"), StreamClass::Data)
            .unwrap();
        assert_eq!(mux.reset_endpoint(peer), 3);
        assert!(!mux.has_pending());
        assert_eq!(mux.stats().frames_reset, 3);
    }

    #[test]
    fn async_enqueue_waits_for_credit_and_resumes_on_drain() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let settings = HydraSettings {
                max_stream_data_bytes: 8,
                max_data_bytes: 8,
                ..HydraSettings::default()
            };
            let mux = HydraMux::new(settings);
            let peer = endpoint(51820);
            mux.enqueue(peer, Bytes::from(vec![0u8; 6]), StreamClass::Data)
                .await
                .expect("first frame accepted");
            let mux = std::sync::Arc::new(mux);
            let blocked = {
                let mux = std::sync::Arc::clone(&mux);
                tokio::spawn(async move {
                    mux.enqueue(peer, Bytes::from(vec![0u8; 6]), StreamClass::Data)
                        .await
                })
            };
            // Give the producer a chance to block on credit.
            tokio::time::sleep(Duration::from_millis(20)).await;
            assert!(mux.stats().credit_waits >= 1);
            let now = Instant::now();
            let mut reserve = no_pacing();
            assert!(mux.poll_ready(now, &mut reserve).is_some());
            let enqueued = tokio::time::timeout(Duration::from_secs(1), blocked)
                .await
                .expect("producer unblocked")
                .unwrap()
                .expect("second frame accepted");
            assert_eq!(enqueued.sequence, 1);
        });
    }
    #[test]
    fn byte_fair_scheduling_serves_by_virtual_time_not_frames() {
        let mux = HydraMux::new(HydraSettings::default());
        let a = endpoint(51820);
        let b = endpoint(51821);
        // A: one 100-byte frame (virtual finish 6400). B: three 1-byte
        // frames (finishes 64, 128, 192). Frame-count round-robin would
        // send A,B,B,B; byte-fair SFQ sends B1 (smaller finish at equal
        // start 0), then A1 (start 0 beats B2's start 64), then B2, B3.
        mux.try_enqueue(a, Bytes::from(vec![b'A'; 100]), StreamClass::Data)
            .unwrap();
        for _ in 0..3 {
            mux.try_enqueue(b, Bytes::from_static(b"b"), StreamClass::Data)
                .unwrap();
        }
        let now = Instant::now();
        let mut reserve = no_pacing();
        let mut order = Vec::new();
        while let Some(frame) = mux.poll_ready(now, &mut reserve) {
            order.push(frame.endpoint);
        }
        assert_eq!(order, vec![b, a, b, b]);
        assert_eq!(mux.stats().bytes_scheduled, 103);
    }

    #[test]
    fn priority_update_orders_by_urgency_then_nonincremental_first() {
        let mux = HydraMux::new(HydraSettings::default());
        let a = endpoint(51820);
        let b = endpoint(51821);
        let c = endpoint(51822);
        mux.try_enqueue(a, Bytes::from_static(b"a1"), StreamClass::Data)
            .unwrap();
        mux.try_enqueue(b, Bytes::from_static(b"b1"), StreamClass::Data)
            .unwrap();
        mux.try_enqueue(c, Bytes::from_static(b"c1"), StreamClass::Data)
            .unwrap();
        mux.try_enqueue(c, Bytes::from_static(b"c2"), StreamClass::Data)
            .unwrap();
        // No open stream for this endpoint: nothing to update.
        assert!(!mux.update_priority(
            endpoint(59999),
            StreamClass::Data,
            Priority {
                urgency: 1,
                incremental: true,
            },
        ));
        // B jumps the queue by urgency; C becomes non-incremental, so
        // within urgency 3 it drains to completion before A.
        assert!(mux.update_priority(
            b,
            StreamClass::Data,
            Priority {
                urgency: 1,
                incremental: true,
            },
        ));
        assert!(mux.update_priority(
            c,
            StreamClass::Data,
            Priority {
                urgency: 3,
                incremental: false,
            },
        ));
        let now = Instant::now();
        let mut reserve = no_pacing();
        let mut served = Vec::new();
        while let Some(frame) = mux.poll_ready(now, &mut reserve) {
            served.push(frame.payload);
        }
        assert_eq!(
            served,
            vec![
                Bytes::from_static(b"b1"),
                Bytes::from_static(b"c1"),
                Bytes::from_static(b"c2"),
                Bytes::from_static(b"a1"),
            ]
        );
        assert_eq!(mux.stats().priority_updates, 2);
    }

    #[test]
    fn control_streams_have_a_bounded_window() {
        let settings = HydraSettings {
            max_control_stream_data_bytes: 8,
            ..HydraSettings::default()
        };
        let mux = HydraMux::new(settings);
        let peer = endpoint(51820);
        mux.try_enqueue(peer, Bytes::from(vec![0u8; 6]), StreamClass::Control)
            .unwrap();
        let err = mux
            .try_enqueue(peer, Bytes::from(vec![0u8; 6]), StreamClass::Control)
            .unwrap_err();
        assert!(matches!(err, TryEnqueueError::FlowControl { .. }));
        // Data streams are unaffected by the control budget.
        mux.try_enqueue(peer, Bytes::from(vec![0u8; 6]), StreamClass::Data)
            .unwrap();
    }

    #[test]
    fn goaway_refuses_new_streams_but_drains_existing_ones() {
        let mux = HydraMux::new(HydraSettings::default());
        let a = endpoint(51820);
        let b = endpoint(51821);
        mux.try_enqueue(a, Bytes::from_static(b"a1"), StreamClass::Data)
            .unwrap();
        assert!(!mux.is_going_away());
        mux.begin_goaway();
        mux.begin_goaway(); // idempotent
        assert!(mux.is_going_away());
        // An already-open stream still accepts frames (draining).
        mux.try_enqueue(a, Bytes::from_static(b"a2"), StreamClass::Data)
            .unwrap();
        // A new stream is refused.
        assert_eq!(
            mux.try_enqueue(b, Bytes::from_static(b"b1"), StreamClass::Data),
            Err(TryEnqueueError::GoingAway)
        );
        assert_eq!(mux.stats().goaway_rejections, 1);
        let now = Instant::now();
        let mut reserve = no_pacing();
        assert_eq!(
            mux.poll_ready(now, &mut reserve).unwrap().payload,
            Bytes::from_static(b"a1")
        );
        assert_eq!(
            mux.poll_ready(now, &mut reserve).unwrap().payload,
            Bytes::from_static(b"a2")
        );
    }

    #[test]
    fn goaway_enqueue_drops_new_stream_frames_instead_of_hanging() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let mux = HydraMux::new(HydraSettings::default());
            mux.begin_goaway();
            let dropped = tokio::time::timeout(
                Duration::from_secs(1),
                mux.enqueue(
                    endpoint(51820),
                    Bytes::from_static(b"x"),
                    StreamClass::Data,
                ),
            )
            .await
            .expect("enqueue must not hang after GOAWAY");
            assert!(dropped.is_none());
        });
    }

    #[test]
    fn autotune_grows_windows_on_credit_waits_and_decays_when_quiet() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let settings = HydraSettings {
                max_stream_data_bytes: 8,
                max_data_bytes: 1024,
                ..HydraSettings::default()
            };
            let mux = std::sync::Arc::new(HydraMux::new(settings));
            let peer = endpoint(51820);
            mux.enqueue(peer, Bytes::from(vec![0u8; 6]), StreamClass::Data)
                .await
                .expect("first frame accepted");
            assert_eq!(mux.effective_stream_window(), 8);
            let blocked = {
                let mux = std::sync::Arc::clone(&mux);
                tokio::spawn(async move {
                    mux.enqueue(peer, Bytes::from(vec![0u8; 6]), StreamClass::Data)
                        .await
                })
            };
            tokio::time::sleep(Duration::from_millis(20)).await;
            assert!(mux.stats().credit_waits >= 1);
            // The window was fully consumed (a producer blocked): grow.
            mux.autotune_tick(Instant::now());
            let grown = mux.effective_stream_window();
            assert!(grown > 8, "window should have grown past the advertised 8");
            // Drain; the blocked producer completes either way.
            let now = Instant::now();
            let mut reserve = no_pacing();
            assert!(mux.poll_ready(now, &mut reserve).is_some());
            let enqueued = tokio::time::timeout(Duration::from_secs(1), blocked)
                .await
                .expect("producer unblocked")
                .unwrap()
                .expect("second frame accepted");
            assert_eq!(enqueued.sequence, 1);
            // A quiet tick decays back toward the advertised window.
            mux.autotune_tick(now + Duration::from_millis(200));
            let decayed = mux.effective_stream_window();
            assert!(decayed < grown);
            assert!(decayed >= 8);
        });
    }

}
