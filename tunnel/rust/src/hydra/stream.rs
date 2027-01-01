//! Per-stream state: the sending half, the receiving half, and the flow-control
//! accounting both halves share with the connection.
//!
//! A HYDRA stream carries two kinds of payload on the same credit:
//!
//! * `STREAM` frames — one ordered byte stream with QUIC semantics: offsets,
//!   `FIN`, out-of-order reassembly, and a final size that later frames may not
//!   exceed.
//! * `PACKET` frames — one whole inner IP packet each, delivered as it arrives
//!   and never reassembled across datagrams.
//!
//! Both kinds are charged against the same byte budget (`sent` on the sender,
//! `highest` on the receiver), which is what makes the window arithmetic
//! identical for a media flow and a control byte stream.

use super::frame::{self, Frame};
use super::mux::Received;
use super::varint::varint_len;
use super::{HydraError, Priority, MAX_STREAM_QUEUE_BYTES};
use std::collections::{BTreeMap, VecDeque};

/// One queued item on a sending half.
struct Outbound {
    /// Stream offset of `data[0]`; only meaningful for `STREAM` items.
    offset: u64,
    /// Bytes of `data` already framed.
    sent: usize,
    data: Vec<u8>,
    kind: OutboundKind,
}

#[cfg_attr(not(test), allow(dead_code))]
enum OutboundKind {
    Bytes { fin: bool },
    Packet { priority: u8 },
}

/// Sending half of a stream.
pub(crate) struct SendStream {
    queue: VecDeque<Outbound>,
    queued_bytes: usize,
    /// Next stream offset for byte data (packets do not advance it).
    next_offset: u64,
    /// Payload bytes already framed, i.e. this is what the peer's window sees.
    sent: u64,
    /// Absolute limit from the peer's `MAX_STREAM_DATA`.
    limit: u64,
    fin_sent: bool,
    fin_queued: bool,
    stop: Option<u64>,
    blocked_reported: bool,
}

impl SendStream {
    pub(crate) fn new(limit: u64) -> Self {
        Self {
            queue: VecDeque::new(),
            queued_bytes: 0,
            next_offset: 0,
            sent: 0,
            limit,
            fin_sent: false,
            fin_queued: false,
            stop: None,
            blocked_reported: false,
        }
    }

    /// Bytes waiting to be framed; the engine uses this as its backpressure
    /// signal instead of growing the queue without bound.
    pub(crate) fn queued_bytes(&self) -> usize {
        self.queued_bytes
    }

    pub(crate) fn has_pending(&self) -> bool {
        !self.queue.is_empty()
    }

    /// True once a `FIN` has been queued, after which the stream may not be
    /// retired underneath the peer.
    pub(crate) fn fin_queued(&self) -> bool {
        self.fin_queued
    }

    /// Queue one inner IP packet. Atomic: it is either framed whole or not at
    /// all, because nothing reassembles an inner packet across datagrams.
    pub(crate) fn queue_packet(&mut self, priority: u8, data: &[u8]) -> Result<(), HydraError> {
        if self.stop.is_some() || self.fin_queued {
            return Err(HydraError::StreamClosed);
        }
        if self.queued_bytes.saturating_add(data.len()) > MAX_STREAM_QUEUE_BYTES {
            return Err(HydraError::FlowControlExceeded);
        }
        let item = Outbound {
            offset: 0,
            sent: 0,
            data: data.to_vec(),
            kind: OutboundKind::Packet { priority },
        };
        self.queued_bytes += data.len();
        self.queue.push_back(item);
        Ok(())
    }

    /// Queue ordered stream bytes, optionally ending the stream. Reached
    /// through `Mux::send_bytes`, which the unit tests drive.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn queue_bytes(&mut self, data: &[u8], fin: bool) -> Result<(), HydraError> {
        if self.stop.is_some() || self.fin_queued {
            return Err(HydraError::StreamClosed);
        }
        if self.queued_bytes.saturating_add(data.len()) > MAX_STREAM_QUEUE_BYTES {
            return Err(HydraError::FlowControlExceeded);
        }
        if !data.is_empty() {
            let item = Outbound {
                offset: self.next_offset,
                sent: 0,
                data: data.to_vec(),
                kind: OutboundKind::Bytes { fin },
            };
            self.next_offset = self.next_offset.saturating_add(data.len() as u64);
            self.queued_bytes += data.len();
            self.queue.push_back(item);
        }
        if fin {
            self.fin_queued = true;
            if data.is_empty() {
                // An empty `FIN` still has to be framed: keep a zero-length
                // item so the scheduler emits it.
                let offset = self.next_offset;
                self.queue.push_back(Outbound {
                    offset,
                    sent: 0,
                    data: Vec::new(),
                    kind: OutboundKind::Bytes { fin: true },
                });
            }
        }
        Ok(())
    }

    /// Build the next frame this stream can send, or `None` if the window, the
    /// datagram or the stream state does not allow one right now.
    ///
    /// `charged` is the payload byte count the connection window must debit.
    pub(crate) fn poll_frame(
        &mut self,
        stream_id: u64,
        room: usize,
        connection_credit: u64,
        pending: &mut VecDeque<Frame>,
    ) -> Option<(Frame, usize)> {
        if self.stop.is_some() || self.fin_sent {
            // Nothing may follow the final frame of a stream.
            return None;
        }
        let stream_credit = self.limit.saturating_sub(self.sent);
        if stream_credit == 0 {
            if !self.blocked_reported {
                self.blocked_reported = true;
                pending.push_back(Frame::StreamDataBlocked {
                    stream_id,
                    limit: self.limit,
                });
            }
            return None;
        }
        if connection_credit == 0 {
            return None;
        }
        let credit = stream_credit.min(connection_credit);

        let (is_packet, priority, remaining, fin) = {
            let item = self.queue.front()?;
            match &item.kind {
                OutboundKind::Packet { priority } => {
                    (true, *priority, item.data.len() - item.sent, false)
                }
                OutboundKind::Bytes { fin } => (false, 0, item.data.len() - item.sent, *fin),
            }
        };

        if is_packet {
            let overhead = varint_len(frame::PACKET)
                + varint_len(stream_id)
                + varint_len(u64::from(priority))
                + varint_len(remaining as u64);
            if overhead.saturating_add(remaining) > room {
                // No room now; the datagram is already too full for an atomic
                // packet. It stays queued and the next datagram takes it.
                return None;
            }
            if (remaining as u64) > credit {
                if !self.blocked_reported {
                    self.blocked_reported = true;
                    pending.push_back(Frame::StreamDataBlocked {
                        stream_id,
                        limit: self.limit,
                    });
                }
                return None;
            }
            let item = self.queue.pop_front()?;
            self.queued_bytes = self.queued_bytes.saturating_sub(item.data.len());
            self.sent = self.sent.saturating_add(remaining as u64);
            self.blocked_reported = false;
            return Some((
                Frame::Packet {
                    stream_id,
                    priority,
                    data: item.data,
                },
                remaining,
            ));
        }

        let offset = {
            let item = self.queue.front()?;
            item.offset.saturating_add(item.sent as u64)
        };
        let kind_bits = 0x02u64
            | if offset > 0 { 0x04 } else { 0 }
            | if fin { 0x01 } else { 0 };
        let kind = frame::STREAM_BASE | kind_bits;
        // Sizing the length field with `room` (the largest value it could
        // take) makes the overhead an upper bound, so a frame that fits by
        // this arithmetic always fits for real.
        let overhead = varint_len(kind)
            + varint_len(stream_id)
            + if offset > 0 { varint_len(offset) } else { 0 }
            + varint_len(room as u64);
        let allowance = room.saturating_sub(overhead);
        if allowance == 0 {
            return None;
        }
        let credit = usize::try_from(credit).unwrap_or(usize::MAX);
        let take = remaining.min(allowance).min(credit);
        if take == 0 && remaining > 0 {
            return None;
        }

        let (data, item_complete, item_len) = {
            let item = self.queue.front_mut()?;
            let start = item.sent;
            item.sent += take;
            (
                item.data[start..start + take].to_vec(),
                item.sent == item.data.len(),
                item.data.len(),
            )
        };
        if item_complete {
            self.queue.pop_front();
            self.queued_bytes = self.queued_bytes.saturating_sub(item_len);
        }
        self.sent = self.sent.saturating_add(take as u64);
        let final_frame = fin && item_complete;
        if final_frame {
            self.fin_sent = true;
        }
        self.blocked_reported = false;
        Some((
            Frame::Stream {
                stream_id,
                offset,
                data,
                fin: final_frame,
            },
            take,
        ))
    }

    /// Apply a peer `MAX_STREAM_DATA`; reneging is ignored, as in QUIC.
    pub(crate) fn on_max_stream_data(&mut self, maximum: u64) {
        if maximum > self.limit {
            self.limit = maximum;
            self.blocked_reported = false;
        }
    }

    /// The peer asked us to stop (`STOP_SENDING`): drop what is queued.
    pub(crate) fn on_stop_sending(&mut self, error_code: u64) {
        self.stop = Some(error_code);
        self.queue.clear();
        self.queued_bytes = 0;
    }

    pub(crate) fn is_stopped(&self) -> bool {
        self.stop.is_some()
    }

    /// Final size to report if this half is reset.
    pub(crate) fn final_size(&self) -> u64 {
        self.next_offset
    }
}

/// Receiving half of a stream.
pub(crate) struct RecvStream {
    /// Next offset the application has not consumed yet.
    next: u64,
    /// Out-of-order data, keyed by its starting offset.
    chunks: BTreeMap<u64, Vec<u8>>,
    /// Highest offset the window has been charged for. `STREAM` frames charge
    /// their end offset, so duplicates and overlaps are free; `PACKET` frames
    /// have no offsets and charge their length.
    highest: u64,
    /// Largest absolute limit this half has advertised.
    limit: u64,
    /// Window size, i.e. how far ahead of `highest` the advertised limit runs.
    window: u64,
    final_size: Option<u64>,
    reset: Option<u64>,
    finished: bool,
}

impl RecvStream {
    pub(crate) fn new(window: u64) -> Self {
        Self {
            next: 0,
            chunks: BTreeMap::new(),
            highest: 0,
            limit: window,
            window,
            final_size: None,
            reset: None,
            finished: false,
        }
    }

    /// Accept one `STREAM` frame.
    pub(crate) fn on_stream(
        &mut self,
        offset: u64,
        data: &[u8],
        fin: bool,
    ) -> Result<(), HydraError> {
        let length = data.len() as u64;
        let end = offset
            .checked_add(length)
            .ok_or(HydraError::FlowControlExceeded)?;
        // The window bounds the highest offset seen, exactly as in RFC 9000
        // §4.1. Charging raw bytes instead would make a retransmitted or
        // overlapping frame spend the window twice and, eventually, kill the
        // stream for data the peer has already sent.
        if end > self.limit {
            return Err(HydraError::FlowControlExceeded);
        }
        if let Some(final_size) = self.final_size {
            if end > final_size {
                return Err(HydraError::StreamClosed);
            }
        }
        if fin {
            match self.final_size {
                Some(final_size) if final_size != end => return Err(HydraError::StreamClosed),
                _ => self.final_size = Some(end),
            }
        }
        self.highest = self.highest.max(end);
        if self.reset.is_some() || length == 0 {
            return Ok(());
        }
        if end > self.next {
            self.insert(offset.max(self.next), data);
        }
        Ok(())
    }

    /// Accept one `PACKET` frame: no offsets, no reassembly, credit only.
    ///
    /// A packet is unique by construction, so it always advances the charged
    /// offset by its own length.
    pub(crate) fn on_packet(&mut self, length: usize) -> Result<(), HydraError> {
        let end = self.highest.saturating_add(length as u64);
        if end > self.limit {
            return Err(HydraError::FlowControlExceeded);
        }
        self.highest = end;
        Ok(())
    }

    /// Highest offset this half has been charged for, i.e. what the window and
    /// the connection's window must stay ahead of.
    pub(crate) fn highest(&self) -> u64 {
        self.highest
    }

    /// Merge a chunk into the reassembly buffer, trimming overlaps so a
    /// duplicated or overlapping frame can never corrupt the byte stream.
    fn insert(&mut self, start: u64, data: &[u8]) {
        let mut start = start;
        let mut begin = 0usize;
        if let Some((&previous_start, previous)) = self.chunks.range(..=start).next_back() {
            let previous_end = previous_start.saturating_add(previous.len() as u64);
            if previous_end > start {
                let skip = (previous_end - start) as usize;
                if skip >= data.len() {
                    return;
                }
                begin = skip;
                start = start.saturating_add(skip as u64);
            }
        }
        let end = start.saturating_add((data.len() - begin) as u64);
        let mut take = data.len() - begin;
        if let Some((&next_start, _)) = self.chunks.range(start..).next() {
            if next_start < end {
                take = take.min((next_start - start) as usize);
            }
        }
        if take == 0 {
            return;
        }
        self.chunks
            .insert(start, data[begin..begin + take].to_vec());
    }

    /// Move every contiguous byte to the application, reporting `FIN` where it
    /// lands. Data after a gap stays buffered: that is per-stream ordering, and
    /// it is exactly the head-of-line blocking QUIC accepts *within* a stream.
    pub(crate) fn drain(&mut self, stream_id: u64, output: &mut Vec<Received>) {
        // Hoisted so the cursor and the map are borrowed separately; the
        // cursor still advances with every chunk, otherwise a second
        // contiguous chunk would never be picked up.
        let mut next = self.next;
        while let Some(chunk) = self.chunks.remove(&next) {
            let length = chunk.len() as u64;
            next = next.saturating_add(length);
            self.next = next;
            let fin = self.final_size == Some(self.next);
            output.push(Received::Bytes {
                stream_id,
                data: chunk,
                fin,
            });
        }
        if !self.finished && self.chunks.is_empty() && self.final_size == Some(self.next) {
            self.finished = true;
            output.push(Received::StreamFinished { stream_id });
        }
    }

    /// Replenish the window once half of it has been charged.
    ///
    /// The rule counts the highest offset charged, not the bytes the
    /// application has consumed: `PACKET` frames carry no offsets, so a
    /// consumption-based rule would never advertise anything back for the
    /// streams that carry the tunnel's actual IP traffic, and they would stall
    /// at their first window for good.
    pub(crate) fn take_window_update(&mut self) -> Option<u64> {
        if self.limit.saturating_sub(self.highest) >= self.window / 2 {
            return None;
        }
        let limit = self.highest.saturating_add(self.window);
        if limit <= self.limit {
            return None;
        }
        self.limit = limit;
        Some(limit)
    }

    /// The peer reset the stream. The final size is validated the way QUIC
    /// requires, so a peer cannot shrink the stream after the fact.
    pub(crate) fn on_reset(&mut self, error_code: u64, final_size: u64) -> Result<(), HydraError> {
        if final_size < self.next || self.final_size.is_some_and(|size| size != final_size) {
            return Err(HydraError::StreamClosed);
        }
        self.final_size = Some(final_size);
        self.chunks.clear();
        self.reset = Some(error_code);
        Ok(())
    }

    pub(crate) fn is_idle(&self) -> bool {
        self.chunks.is_empty() && self.final_size.is_none() && self.reset.is_none()
    }

    pub(crate) fn has_reset(&self) -> bool {
        self.reset.is_some()
    }
}

/// One stream: an identity, a scheduling weight and the two halves.
pub(crate) struct Stream {
    /// Identity and class are kept next to the state they describe, even
    /// though the scheduler works from `weight` alone.
    #[allow(dead_code)]
    pub(crate) id: u64,
    #[allow(dead_code)]
    pub(crate) priority: Priority,
    pub(crate) weight: u32,
    pub(crate) send: SendStream,
    pub(crate) recv: RecvStream,
    pub(crate) locally_initiated: bool,
}

impl Stream {
    pub(crate) fn new(
        id: u64,
        priority: Priority,
        send_limit: u64,
        recv_window: u64,
        locally_initiated: bool,
    ) -> Self {
        Self {
            id,
            priority,
            weight: priority.weight(),
            send: SendStream::new(send_limit),
            recv: RecvStream::new(recv_window),
            locally_initiated,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn drain_into(stream: &mut RecvStream, stream_id: u64) -> Vec<Received> {
        let mut received = Vec::new();
        stream.drain(stream_id, &mut received);
        received
    }

    #[test]
    fn packets_are_framed_atomically_and_charged_to_the_window() {
        let mut send = SendStream::new(4096);
        send.queue_packet(1, &[0x45; 60]).expect("queue");
        assert_eq!(send.queued_bytes(), 60);

        let mut pending = VecDeque::new();
        let (frame, charged) = send
            .poll_frame(4, 1200, 4096, &mut pending)
            .expect("frame fits");
        assert_eq!(charged, 60);
        match frame {
            Frame::Packet {
                stream_id,
                priority,
                data,
            } => {
                assert_eq!(stream_id, 4);
                assert_eq!(priority, 1);
                assert_eq!(data.len(), 60);
            }
            other => panic!("expected a PACKET frame, got {other:?}"),
        }
        assert!(!send.has_pending());
        assert!(pending.is_empty());
    }

    #[test]
    fn a_packet_that_does_not_fit_is_left_queued_not_split() {
        let mut send = SendStream::new(4096);
        send.queue_packet(0, &[0u8; 1200]).expect("queue");
        let mut pending = VecDeque::new();
        assert!(send.poll_frame(0, 200, 4096, &mut pending).is_none());
        assert!(send.has_pending(), "the packet must stay queued");
        assert_eq!(send.queued_bytes(), 1200);
        // A datagram that can hold it takes it whole.
        assert!(send.poll_frame(0, 1400, 4096, &mut pending).is_some());
    }

    #[test]
    fn ordered_bytes_respect_offsets_and_fin() {
        let mut send = SendStream::new(1 << 20);
        send.queue_bytes(b"hello ", false).expect("queue");
        send.queue_bytes(b"world", true).expect("queue");

        let mut pending = VecDeque::new();
        let mut frames = Vec::new();
        while let Some((frame, _)) = send.poll_frame(0, 1200, 1 << 20, &mut pending) {
            frames.push(frame);
        }
        assert_eq!(frames.len(), 2);
        match &frames[0] {
            Frame::Stream {
                offset,
                data,
                fin,
                stream_id,
            } => {
                assert_eq!(*offset, 0);
                assert_eq!(data, b"hello ");
                assert!(!fin);
                assert_eq!(*stream_id, 0);
            }
            other => panic!("expected a STREAM frame, got {other:?}"),
        }
        match &frames[1] {
            Frame::Stream { offset, fin, .. } => {
                assert_eq!(*offset, 6);
                assert!(fin);
            }
            other => panic!("expected a STREAM frame, got {other:?}"),
        }
        assert_eq!(send.final_size(), 11);
    }

    #[test]
    fn a_closed_window_reports_the_blockage_once() {
        let mut send = SendStream::new(4);
        send.queue_bytes(b"0123456789", false).expect("queue");
        let mut pending = VecDeque::new();
        assert!(send.poll_frame(8, 1200, 1 << 20, &mut pending).is_some());
        // 4 of 10 bytes went out; the window is now closed.
        assert!(send.poll_frame(8, 1200, 1 << 20, &mut pending).is_none());
        assert!(send.poll_frame(8, 1200, 1 << 20, &mut pending).is_none());
        let blocked = pending
            .iter()
            .filter(|frame| matches!(**frame, Frame::StreamDataBlocked { .. }))
            .count();
        assert_eq!(blocked, 1, "the blockage is reported exactly once");

        // A window update unblocks it and lets the rest through.
        send.on_max_stream_data(64);
        let mut pending = VecDeque::new();
        assert!(send.poll_frame(8, 1200, 1 << 20, &mut pending).is_some());
        assert!(!send.has_pending(), "the queue drained once the window opened");
    }

    #[test]
    fn connection_credit_is_respected_independently() {
        let mut send = SendStream::new(1 << 20);
        send.queue_bytes(&[7u8; 100], false).expect("queue");
        let mut pending = VecDeque::new();
        // Connection credit of 10 bytes caps the frame, not the stream window.
        let (frame, charged) = send
            .poll_frame(0, 1200, 10, &mut pending)
            .expect("partial frame");
        assert_eq!(charged, 10);
        match frame {
            Frame::Stream { data, .. } => assert_eq!(data.len(), 10),
            other => panic!("expected a STREAM frame, got {other:?}"),
        }
    }

    #[test]
    fn out_of_order_data_is_buffered_until_the_gap_closes() {
        let mut recv = RecvStream::new(1 << 20);
        recv.on_stream(5, b"world", false).expect("frame");
        assert!(drain_into(&mut recv, 0).is_empty(), "gap blocks delivery");

        recv.on_stream(0, b"hello", false).expect("frame");
        let received = drain_into(&mut recv, 0);
        assert_eq!(received.len(), 2);
        match &received[0] {
            Received::Bytes { data, .. } => assert_eq!(data, &b"hello"[..]),
            other => panic!("expected bytes, got {other:?}"),
        }
        match &received[1] {
            Received::Bytes { data, .. } => assert_eq!(data, &b"world"[..]),
            other => panic!("expected bytes, got {other:?}"),
        }
    }

    #[test]
    fn overlaps_and_duplicates_cannot_corrupt_the_stream() {
        let mut recv = RecvStream::new(1 << 20);
        recv.on_stream(0, b"abcdef", false).expect("frame");
        // Fully inside what is already buffered.
        recv.on_stream(2, b"cd", false).expect("duplicate frame");
        // Overlapping the tail.
        recv.on_stream(4, b"efgh", false).expect("overlapping frame");
        let received = drain_into(&mut recv, 0);
        let mut assembled = Vec::new();
        for event in received {
            if let Received::Bytes { data, .. } = event {
                assembled.extend_from_slice(&data);
            }
        }
        assert_eq!(assembled, b"abcdefgh".to_vec());
    }

    #[test]
    fn fin_is_reported_with_the_last_byte_and_the_stream_finishes() {
        let mut recv = RecvStream::new(1 << 20);
        recv.on_stream(0, b"abc", true).expect("frame");
        let received = drain_into(&mut recv, 4);
        assert_eq!(received.len(), 2);
        assert!(matches!(
            received[0],
            Received::Bytes { fin: true, .. }
        ));
        assert!(matches!(received[1], Received::StreamFinished { stream_id: 4 }));

        // Nothing more may arrive after the final size.
        assert_eq!(
            recv.on_stream(5, b"x", false),
            Err(HydraError::StreamClosed)
        );
    }

    #[test]
    fn a_packet_stream_replenishes_its_window() {
        // `PACKET` frames carry no offsets, so the application consuming them
        // never moves a byte cursor. The window still has to open up as it
        // fills, otherwise a packet stream stalls at its first window and the
        // engine's data path stops for good.
        let mut recv = RecvStream::new(1024);
        let mut updates = 0;
        for _ in 0..300 {
            recv.on_packet(8)
                .expect("a packet stream never stalls on its first window");
            if recv.take_window_update().is_some() {
                updates += 1;
            }
        }
        assert_eq!(recv.highest(), 2400);
        assert!(updates >= 2, "the window is replenished as it fills: {updates}");
        assert!(recv.limit >= recv.highest());
    }

    #[test]
    fn duplicate_and_overlapping_stream_data_is_charged_once() {
        let mut recv = RecvStream::new(1024);
        recv.on_stream(0, &[7u8; 512], false).expect("first half");
        // The same range again, and a range that partly overlaps it, must both
        // be free: charging them would spend a window the peer already paid.
        recv.on_stream(0, &[7u8; 512], false).expect("duplicate");
        recv.on_stream(256, &[7u8; 512], false).expect("overlap");
        assert_eq!(recv.highest(), 768);
        // Half of the window is now charged, so the update is already due.
        assert!(recv.take_window_update().is_some());
        recv.on_stream(768, &[7u8; 256], false)
            .expect("the rest fits in the new window");
    }

    #[test]
    fn exceeding_the_advertised_window_is_an_error() {
        let mut recv = RecvStream::new(64);
        assert_eq!(
            recv.on_stream(0, &[0u8; 65], false),
            Err(HydraError::FlowControlExceeded)
        );
        assert_eq!(
            recv.on_packet(65),
            Err(HydraError::FlowControlExceeded)
        );
        assert!(recv.on_stream(0, &[0u8; 64], false).is_ok());
    }

    #[test]
    fn reset_validates_the_final_size_and_releases_the_buffer() {
        let mut recv = RecvStream::new(1 << 20);
        recv.on_stream(0, b"abc", false).expect("frame");
        drain_into(&mut recv, 0);
        assert_eq!(
            recv.on_reset(1, 2),
            Err(HydraError::StreamClosed),
            "a final size below the delivered offset is invalid"
        );
        assert!(recv.on_reset(1, 3).is_ok());
        assert!(recv.has_reset());
    }

    #[test]
    fn stop_sending_drops_the_send_queue() {
        let mut send = SendStream::new(1 << 20);
        send.queue_bytes(&[1u8; 128], false).expect("queue");
        send.on_stop_sending(7);
        assert!(send.is_stopped());
        assert!(!send.has_pending());
        assert_eq!(send.queued_bytes(), 0);
        assert_eq!(
            send.queue_bytes(b"more", false),
            Err(HydraError::StreamClosed)
        );
    }
}
