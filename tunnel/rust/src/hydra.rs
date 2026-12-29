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
//! | `MAX_STREAM_DATA` / `MAX_DATA` flow-control credit (RFC 9000 §4) | Per-stream and per-connection buffered-byte windows; producers wait for credit (blocked-stream semantics) instead of growing an unbounded queue |
//! | `MAX_STREAMS` | Concurrent-stream limits per class in [`HydraSettings`] |
//! | Extensible prioritization (RFC 9218) | `Control` urgency 0 (strictly first, non-incremental); `Data` urgency 3 (incremental: weighted round-robin interleaving) |
//! | Independent stream delivery, no cross-stream ordering (RFC 9000 §2) | FIFO is guaranteed *within* a stream only; a stream whose head frame is waiting on Titanium pacing never blocks frames from other streams |
//! | `RESET_STREAM` | [`HydraMux::reset_endpoint`] drops everything queued for an endpoint |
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
//!
//! Flow control is deliberately *blocking* for producers, mirroring a QUIC
//! sender that stops on a stream with no credit: [`HydraMux::enqueue`]
//! waits until the scheduler frees window space. Progress guarantees keep
//! one oversized datagram from deadlocking: an empty stream always admits
//! a frame past its stream window, and a totally empty connection admits
//! one past the connection window. Control streams bypass the data windows
//! entirely (handshakes are small, rare, and were never allowed to sit
//! behind paced data).

use bytes::Bytes;
use parking_lot::Mutex;
use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::sync::Notify;

/// How long a drained stream may sit idle before the pump prunes it and
/// frees its stream-limit slot. Matches Titanium's peer-idle horizon.
pub(crate) const STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// HYDRA connection settings, advertised on each control stream the way an
/// HTTP/3 endpoint sends its SETTINGS frame as the first control-stream
/// frame (RFC 9114 §6.2.1). These are the *initial* limits: HYDRA never
/// renegotiates them mid-run.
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
}

impl Default for HydraSettings {
    fn default() -> Self {
        Self {
            max_streams_bidi: 128,
            max_streams_uni: 32,
            max_data_bytes: 1024 * 1024,
            max_stream_data_bytes: 256 * 1024,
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
pub(crate) enum StreamIdKind {
    ClientInitiatedBidirectional,
    ServerInitiatedBidirectional,
    ClientInitiatedUnidirectional,
    ServerInitiatedUnidirectional,
}

impl StreamIdKind {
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
/// [`HydraMux::enqueue`] turns both into a wait for scheduler activity,
/// which is QUIC's stream-blocked behaviour (RFC 9000 §4.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TryEnqueueError {
    /// Per-stream or connection flow-control window exhausted.
    FlowControl { stream_id: u64 },
    /// No free stream slot of this class (`MAX_STREAMS` reached).
    StreamLimit { class: StreamClass },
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
    last_served_stream_id: Option<u64>,
    stats: HydraStats,
}

/// The HYDRA multiplexer: owns every queued outbound datagram, grouped
/// into streams, and releases them in priority/round-robin order subject
/// to flow-control windows and Titanium pacing reservations.
pub(crate) struct HydraMux {
    settings: HydraSettings,
    inner: Mutex<Inner>,
    /// Signalled (`notify_waiters`) whenever queued work appears or window
    /// space is freed: wakes the engine's HYDRA pump and any producer
    /// blocked in [`HydraMux::enqueue`].
    activity: Notify,
}

impl HydraMux {
    pub(crate) fn new(settings: HydraSettings) -> Self {
        Self {
            settings,
            inner: Mutex::new(Inner::default()),
            activity: Notify::new(),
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
                    settings_advertised: class == StreamClass::Control,
                },
            );
        }

        let len = payload.len();
        let stream = inner.streams.get(&key).expect("stream just ensured");
        let stream_id = stream.id;
        if class == StreamClass::Data {
            // Flow control (RFC 9000 §4): never buffer past the stream or
            // connection window. Two progress guarantees keep a single
            // oversized datagram from deadlocking: an empty stream always
            // accepts one frame past its *stream* window, and a totally
            // empty connection always accepts one frame past the
            // *connection* window. A new stream's first frame still waits
            // when other streams hold the connection credit.
            let stream_full = !stream.queue.is_empty()
                && stream.queued_bytes + len > self.settings.max_stream_data_bytes;
            let total = queued_bytes_total(inner);
            let connection_full = total > 0 && total + len > self.settings.max_data_bytes;
            if stream_full || connection_full {
                return Err(TryEnqueueError::FlowControl { stream_id });
            }
        }

        let stream = inner.streams.get_mut(&key).expect("stream just ensured");
        let enqueued = Enqueued {
            stream_id,
            sequence: stream.next_sequence,
        };
        stream.queue.push_back(QueuedFrame {
            sequence: stream.next_sequence,
            offset: stream.next_offset,
            payload,
            not_before: None,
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
    pub(crate) async fn enqueue(
        &self,
        endpoint: SocketAddr,
        payload: Bytes,
        class: StreamClass,
    ) -> Enqueued {
        loop {
            // Register the waiter before checking, so a dequeue that
            // frees credit between check and wait cannot be missed.
            let waiter = self.activity.notified();
            tokio::pin!(waiter);
            let _ = waiter.as_mut().enable();
            match self.try_enqueue(endpoint, payload.clone(), class) {
                Ok(enqueued) => return enqueued,
                Err(_) => {
                    self.inner.lock().stats.credit_waits += 1;
                    waiter.await;
                }
            }
        }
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
    /// Order: control streams first (urgency 0, bypassing pacing, as
    /// handshakes always have), then data streams in incremental
    /// round-robin order starting after the stream served last time. A
    /// data head with no reservation yet asks `reserve` for one; a zero
    /// delay releases the frame immediately, a non-zero delay books
    /// `not_before` and the scheduler moves on to the *next* stream
    /// instead of sleeping in front of every other stream's frames — the
    /// cross-stream independence QUIC streams exist to provide.
    pub(crate) fn poll_ready<F>(&self, now: Instant, reserve: &mut F) -> Option<ScheduledFrame>
    where
        F: FnMut(SocketAddr, usize) -> Duration,
    {
        let frame = {
            let mut inner = self.inner.lock();
            self.poll_ready_locked(&mut inner, now, reserve)
        };
        if frame.is_some() {
            // Buffer window space was just freed for blocked producers.
            self.activity.notify_waiters();
        }
        frame
    }

    fn poll_ready_locked<F>(
        &self,
        inner: &mut Inner,
        now: Instant,
        reserve: &mut F,
    ) -> Option<ScheduledFrame>
    where
        F: FnMut(SocketAddr, usize) -> Duration,
    {
        // 1. Control streams, lowest ID first. Never paced.
        let control_key = inner
            .streams
            .iter()
            .filter(|(_, stream)| {
                stream.class == StreamClass::Control && !stream.queue.is_empty()
            })
            .min_by_key(|(_, stream)| stream.id)
            .map(|(key, _)| *key);
        if let Some(key) = control_key {
            return Some(pop_frame(inner, key, now));
        }

        // Data streams in incremental (RFC 9218) round-robin order:
        // ascending stream ID, starting after the last stream served.
        let mut data_ids: Vec<u64> = inner
            .streams
            .values()
            .filter(|stream| stream.class == StreamClass::Data && !stream.queue.is_empty())
            .map(|stream| stream.id)
            .collect();
        data_ids.sort_unstable();
        if let Some(last) = inner.last_served_stream_id {
            let start = data_ids.partition_point(|id| *id <= last);
            data_ids.rotate_left(start);
        }
        let key_of = |inner: &Inner, id: u64| {
            inner
                .streams
                .iter()
                .find(|(_, stream)| stream.id == id)
                .map(|(key, _)| *key)
        };

        // 2. A head already booked whose pacing slot has arrived.
        for id in &data_ids {
            let Some(key) = key_of(inner, *id) else {
                continue;
            };
            let stream = &inner.streams[&key];
            let due = stream
                .queue
                .front()
                .and_then(|frame| frame.not_before)
                .is_some_and(|deadline| deadline <= now);
            if due {
                return Some(pop_frame(inner, key, now));
            }
        }

        // 3. No reservation yet for this head: book one. Zero delay
        // releases now; a future slot is stored and the next stream in
        // the rotation gets its chance in this same call.
        for id in &data_ids {
            let Some(key) = key_of(inner, *id) else {
                continue;
            };
            let (endpoint, len, booked) = {
                let stream = &inner.streams[&key];
                let head = stream.queue.front().expect("non-empty stream");
                (
                    stream.endpoint,
                    head.payload.len(),
                    head.not_before.is_some(),
                )
            };
            if booked {
                continue;
            }
            let delay = reserve(endpoint, len);
            if delay.is_zero() {
                return Some(pop_frame(inner, key, now));
            }
            let stream = inner.streams.get_mut(&key).expect("stream present");
            if let Some(head) = stream.queue.front_mut() {
                head.not_before = Some(now + delay);
            }
        }
        None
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
            self.activity.notify_waiters();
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
            self.activity.notify_waiters();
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
    let scheduled = ScheduledFrame {
        stream_id: stream.id,
        sequence: frame.sequence,
        offset: frame.offset,
        endpoint: stream.endpoint,
        class: stream.class,
        priority: stream.class.priority(),
        payload: frame.payload,
    };
    // The stream stays open while its endpoint is active; only an idle
    // prune or a reset closes it (see `prune_idle` / `reset_endpoint`).
    stream.last_activity = now;
    inner.last_served_stream_id = Some(stream.id);
    inner.stats.frames_scheduled += 1;
    scheduled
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
        // Round-robin between the two incremental streams.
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
        let mut calls = 0usize;
        let mut reserve = |peer: SocketAddr, _| {
            calls += 1;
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
        assert_eq!(calls, 2, "both heads were offered one reservation");
        assert_eq!(mux.next_deadline(), Some(now + Duration::from_millis(50)));

        // Before the deadline the slow frame stays booked, not re-reserved.
        assert!(mux.poll_ready(now, &mut reserve).is_none());
        assert_eq!(calls, 2);
        // At the deadline it is released without reserving again.
        let frame = mux
            .poll_ready(now + Duration::from_millis(50), &mut reserve)
            .unwrap();
        assert_eq!(frame.endpoint, slow);
        assert_eq!(calls, 2);
    }

    #[test]
    fn flow_control_blocks_past_stream_and_connection_windows() {
        let settings = HydraSettings {
            max_streams_bidi: 4,
            max_streams_uni: 4,
            max_data_bytes: 12,
            max_stream_data_bytes: 8,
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
                .await;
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
                .unwrap();
            assert_eq!(enqueued.sequence, 1);
        });
    }
}
