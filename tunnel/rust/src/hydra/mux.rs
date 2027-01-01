//! The HYDRA connection multiplexer: streams, flow control and scheduling.

use super::frame::{self, Frame};
use super::stream::Stream;
use super::varint::varint_len;
use super::{
    write_envelope_header, HydraError, Priority, Role, Settings, ENVELOPE_HEADER_LEN,
    MAX_STREAM_QUEUE_BYTES,
};
use std::collections::{HashMap, VecDeque};

/// Something the receiving side has to act on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Received {
    /// One complete inner IP packet from a `PACKET` frame.
    Packet { stream_id: u64, data: Vec<u8> },
    /// Contiguous ordered bytes from one or more `STREAM` frames.
    Bytes {
        stream_id: u64,
        data: Vec<u8>,
        fin: bool,
    },
    /// The peer finished the stream and everything was delivered.
    StreamFinished { stream_id: u64 },
    /// The peer aborted the stream.
    Reset { stream_id: u64, error_code: u64 },
    /// The peer is shutting the connection down.
    GoAway { stream_id: u64 },
    /// Echo of a `PING`; only a liveness signal, never a retransmission hint.
    Ack { largest: u64, delay_ms: u64 },
    Ping,
}

/// What happened to a packet handed to [`Mux::send_packet`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SendOutcome {
    /// Framed and waiting for the next datagram.
    Queued,
    /// Cannot be framed (too large for one datagram, or no stream available):
    /// the caller should send it as a plain payload instead.
    Passthrough,
    /// Refused by queue backpressure; dropping it is correct for IP traffic,
    /// whose own transport layer retransmits.
    Dropped,
}

/// One HYDRA connection: the set of streams that share one tunnel peer.
pub(crate) struct Mux {
    role: Role,
    local: Settings,
    streams: HashMap<u64, Stream>,
    /// Streams with data to send, serviced round-robin (weighted by share).
    scheduler: VecDeque<u64>,
    /// Streams in creation order, used to retire forgotten ones.
    open_order: VecDeque<u64>,
    /// Control frames waiting for space in a datagram.
    pending: VecDeque<Frame>,
    /// Whether the opening `SETTINGS` frame has gone out. It rides on the first
    /// datagram actually emitted rather than sitting in the queue from
    /// construction, so a capability probe carries it too. Should that datagram
    /// be lost (it is sealed before the handshake has completed), the symmetric
    /// defaults below are exactly what both ends would have advertised.
    settings_sent: bool,
    next_local_stream: u64,
    /// Locally initiated streams currently open. The peer's `MAX_STREAMS`
    /// limit is about open streams, not about every stream this endpoint ever
    /// opened, so this is decremented when one is retired.
    local_streams: u64,
    peer_max_data: u64,
    peer_max_stream_data: u64,
    peer_max_streams: u64,
    peer_datagram_size: usize,
    send_used: u64,
    send_blocked: bool,
    recv_total: u64,
    recv_limit: u64,
    received_datagrams: u64,
    goaway: Option<u64>,
}

impl Mux {
    /// Create a connection and queue the `SETTINGS` frame it opens with.
    ///
    /// Until the peer's settings arrive, the sender assumes the peer's limits
    /// are the ones this endpoint advertises. That symmetric assumption is what
    /// lets a tunnel start sending in the first datagram instead of stalling on
    /// a capability exchange; every limit is raised later by the real frames.
    pub(crate) fn new(role: Role, local: Settings) -> Self {
        Self {
            role,
            local,
            streams: HashMap::new(),
            scheduler: VecDeque::new(),
            open_order: VecDeque::new(),
            pending: VecDeque::new(),
            settings_sent: false,
            next_local_stream: match role {
                Role::Client => 0,
                Role::Server => 1,
            },
            local_streams: 0,
            peer_max_data: local.max_data,
            peer_max_stream_data: local.max_stream_data,
            peer_max_streams: local.max_streams,
            peer_datagram_size: local.datagram_size,
            send_used: 0,
            send_blocked: false,
            recv_total: 0,
            recv_limit: local.max_data,
            received_datagrams: 0,
            goaway: None,
        }
    }

    /// True while the stream still exists and can carry traffic.
    pub(crate) fn is_open(&self, stream_id: u64) -> bool {
        self.streams.contains_key(&stream_id)
            && self.streams.get(&stream_id).is_some_and(|stream| {
                !stream.send.is_stopped() && !stream.recv.has_reset()
            })
    }

    /// True when [`Mux::poll_datagram`] would produce something.
    pub(crate) fn has_pending(&self) -> bool {
        !self.pending.is_empty()
            || self
                .streams
                .values()
                .any(|stream| stream.send.has_pending())
    }

    /// Queue a `PING`, used by the engine as a capability probe: a peer that
    /// speaks HYDRA answers with an `ACK`, and a stock peer ignores the
    /// envelope — which is exactly the signal the engine needs.
    pub(crate) fn send_ping(&mut self) {
        self.pending.push_back(Frame::Ping);
    }

    /// Number of live streams, for diagnostics and tests.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn stream_count(&self) -> usize {
        self.streams.len()
    }

    /// Open a locally initiated bidirectional stream.
    pub(crate) fn open_local_stream(&mut self, priority: Priority) -> Result<u64, HydraError> {
        if self.goaway.is_some() {
            return Err(HydraError::GoAway);
        }
        if self.local_streams >= self.peer_max_streams {
            // The peer's limit covers open streams, so a drained one can be
            // retired instead of refusing to carry a new flow: the engine
            // notices a retired stream (`is_open`) and opens a fresh one.
            self.evict_drained_local_stream();
        }
        if self.local_streams >= self.peer_max_streams {
            return Err(HydraError::StreamLimitExceeded);
        }
        if self.streams.len() >= self.local.max_streams as usize {
            self.evict_idle_stream();
        }
        let stream_id = self.next_local_stream;
        self.next_local_stream = stream_id.saturating_add(4);
        self.create_stream(stream_id, priority, true);
        // Announce our receive window for the new stream up front, so the peer
        // never has to guess how much it may send back on it.
        self.pending.push_back(Frame::MaxStreamData {
            stream_id,
            maximum: self.local.max_stream_data,
        });
        Ok(stream_id)
    }

    /// Queue one inner IP packet on an existing stream.
    pub(crate) fn send_packet(
        &mut self,
        stream_id: u64,
        priority: Priority,
        data: &[u8],
    ) -> Result<SendOutcome, HydraError> {
        let size = self.datagram_size();
        let overhead = varint_len(frame::PACKET)
            + varint_len(stream_id)
            + varint_len(u64::from(priority.wire()))
            + varint_len(data.len() as u64);
        if overhead.saturating_add(data.len()) > size.saturating_sub(ENVELOPE_HEADER_LEN) {
            // A packet frame is atomic, so an oversized packet is sent outside
            // HYDRA rather than being fragmented across datagrams.
            return Ok(SendOutcome::Passthrough);
        }
        let Some(stream) = self.streams.get_mut(&stream_id) else {
            return Ok(SendOutcome::Passthrough);
        };
        if stream.send.queued_bytes().saturating_add(data.len()) > MAX_STREAM_QUEUE_BYTES {
            return Ok(SendOutcome::Dropped);
        }
        stream.send.queue_packet(priority.wire(), data)?;
        self.schedule(stream_id);
        Ok(SendOutcome::Queued)
    }

    /// Queue ordered bytes on a stream, optionally ending it.
    ///
    /// The engine's data path frames IP packets with [`Mux::send_packet`]; the
    /// ordered byte stream is the other half of HYDRA's contract with callers
    /// and is exercised by the unit tests, so it stays available in the lib.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn send_bytes(
        &mut self,
        stream_id: u64,
        data: &[u8],
        fin: bool,
    ) -> Result<(), HydraError> {
        let Some(stream) = self.streams.get_mut(&stream_id) else {
            return Err(HydraError::StreamClosed);
        };
        stream.send.queue_bytes(data, fin)?;
        self.schedule(stream_id);
        Ok(())
    }

    /// Build the next datagram in `output`, returning its length.
    ///
    /// Returns `None` (and empties `output`) when nothing is ready: no control
    /// frames, no stream with queued data, or no flow-control credit.
    pub(crate) fn poll_datagram(&mut self, output: &mut Vec<u8>) -> Option<usize> {
        let limit = self.datagram_size();
        output.clear();
        output.resize(ENVELOPE_HEADER_LEN, 0);
        if !self.settings_sent {
            self.settings_sent = true;
            let values = settings_values(&self.local);
            self.pending.push_back(Frame::Settings { values });
        }
        let mut progress = flush_control(&mut self.pending, output, limit);

        let Self {
            streams,
            scheduler,
            pending,
            peer_max_data,
            send_used,
            send_blocked,
            ..
        } = self;

        // Two turns per scheduled stream is enough to fill a datagram: a turn
        // either emits one frame or reports why it cannot. The scheduler is the
        // authority on who has data — `send_packet`, `send_bytes` and every
        // window update enqueue their stream — so this loop never has to scan
        // the whole table.
        let mut attempts = scheduler.len().saturating_mul(2).max(1);
        while attempts > 0 && output.len() < limit {
            let Some(stream_id) = scheduler.pop_front() else {
                break;
            };
            attempts -= 1;
            let Some(stream) = streams.get_mut(&stream_id) else {
                continue;
            };
            let room = limit - output.len();
            let credit = peer_max_data.saturating_sub(*send_used);
            if credit == 0 {
                if !*send_blocked {
                    *send_blocked = true;
                    pending.push_back(Frame::DataBlocked {
                        limit: *peer_max_data,
                    });
                }
                break;
            }
            // Weighted share: an interactive stream may fill the datagram,
            // a bulk stream gets an eighth of it per turn, so a bulk flow can
            // never crowd out the streams behind it.
            let share = ((room as u64) * u64::from(stream.weight) / 8).max(64) as usize;
            let room = room.min(share);
            match stream.send.poll_frame(stream_id, room, credit, pending) {
                Some((frame, charged)) => {
                    frame.encode(output);
                    *send_used = send_used.saturating_add(charged as u64);
                    *send_blocked = false;
                    progress = true;
                    if stream.send.has_pending() {
                        scheduler.push_back(stream_id);
                    }
                }
                None => {
                    if stream.send.has_pending() {
                        scheduler.push_back(stream_id);
                    }
                }
            }
        }

        progress |= flush_control(pending, output, limit);
        if !progress || !write_envelope_header(output) {
            output.clear();
            return None;
        }
        Some(output.len())
    }

    /// Decode and apply every frame of one received datagram.
    pub(crate) fn receive(
        &mut self,
        frames: &[u8],
        output: &mut Vec<Received>,
    ) -> Result<(), HydraError> {
        let mut decoded = Vec::new();
        frame::decode_frames(frames, &mut decoded)?;
        self.received_datagrams = self.received_datagrams.saturating_add(1);
        for frame in decoded {
            // Every arm charges `recv_total` only after its data is accepted,
            // so the connection window can never be overrun here.
            self.handle_frame(frame, output)?;
        }
        self.maybe_connection_window_update();
        Ok(())
    }

    fn handle_frame(&mut self, frame: Frame, output: &mut Vec<Received>) -> Result<(), HydraError> {
        match frame {
            Frame::Ping => {
                output.push(Received::Ping);
                self.pending.push_back(Frame::Ack {
                    largest: self.received_datagrams,
                    delay_ms: 0,
                });
            }
            Frame::Ack { largest, delay_ms } => output.push(Received::Ack { largest, delay_ms }),
            Frame::Settings { values } => self.apply_settings(&values),
            Frame::MaxData { maximum } => {
                if maximum > self.peer_max_data {
                    self.peer_max_data = maximum;
                    self.send_blocked = false;
                }
            }
            Frame::MaxStreamData { stream_id, maximum } => {
                if let Some(stream) = self.streams.get_mut(&stream_id) {
                    stream.send.on_max_stream_data(maximum);
                }
                // Only wake a stream that exists: credit for a stream this
                // endpoint never opened must not add a phantom scheduler entry.
                if self.streams.contains_key(&stream_id) {
                    self.schedule(stream_id);
                }
            }
            Frame::MaxStreams { maximum } => {
                if maximum > self.peer_max_streams {
                    self.peer_max_streams = maximum;
                }
            }
            Frame::DataBlocked { .. }
            | Frame::StreamDataBlocked { .. }
            | Frame::StreamsBlocked { .. } => {}
            Frame::Stream {
                stream_id,
                offset,
                data,
                fin,
            } => {
                let credit = self.recv_limit.saturating_sub(self.recv_total);
                let charged = {
                    let stream = self.stream_for_peer(stream_id)?;
                    let charged = stream_charge(stream.recv.highest(), offset, data.len());
                    // Charge the connection window for new bytes only, and
                    // only once they are known to fit. A refused frame that
                    // still spent credit would shrink the window until every
                    // later datagram was rejected as well.
                    if charged > credit {
                        return Err(HydraError::FlowControlExceeded);
                    }
                    stream.recv.on_stream(offset, &data, fin)?;
                    stream.recv.drain(stream_id, output);
                    charged
                };
                self.recv_total = self.recv_total.saturating_add(charged);
                self.maybe_stream_window_update(stream_id);
            }
            Frame::Packet { stream_id, data, .. } => {
                let credit = self.recv_limit.saturating_sub(self.recv_total);
                let charged = data.len() as u64;
                if charged > credit {
                    return Err(HydraError::FlowControlExceeded);
                }
                {
                    let stream = self.stream_for_peer(stream_id)?;
                    stream.recv.on_packet(data.len())?;
                }
                output.push(Received::Packet { stream_id, data });
                self.recv_total = self.recv_total.saturating_add(charged);
                self.maybe_stream_window_update(stream_id);
            }
            Frame::ResetStream {
                stream_id,
                error_code,
                final_size,
            } => {
                if let Some(stream) = self.streams.get_mut(&stream_id) {
                    stream.recv.on_reset(error_code, final_size)?;
                    stream.send.on_stop_sending(error_code);
                }
                output.push(Received::Reset {
                    stream_id,
                    error_code,
                });
            }
            Frame::StopSending {
                stream_id,
                error_code,
            } => {
                if let Some(stream) = self.streams.get_mut(&stream_id) {
                    stream.send.on_stop_sending(error_code);
                }
            }
            Frame::GoAway { stream_id } => {
                if self.goaway.is_none() {
                    self.goaway = Some(stream_id);
                    // Echo it so both ends stop opening streams.
                    self.pending.push_back(Frame::GoAway { stream_id });
                }
                output.push(Received::GoAway { stream_id });
            }
        }
        Ok(())
    }

    fn apply_settings(&mut self, values: &[(u64, u64)]) {
        for (id, value) in values {
            match *id {
                frame::SETTING_MAX_DATA => {
                    if *value > self.peer_max_data {
                        self.peer_max_data = *value;
                        self.send_blocked = false;
                    }
                }
                frame::SETTING_MAX_STREAM_DATA => {
                    if *value > self.peer_max_stream_data {
                        self.peer_max_stream_data = *value;
                        for stream in self.streams.values_mut() {
                            stream.send.on_max_stream_data(*value);
                        }
                    }
                }
                frame::SETTING_MAX_STREAMS => {
                    if *value > self.peer_max_streams {
                        self.peer_max_streams = *value;
                    }
                }
                frame::SETTING_DATAGRAM_SIZE => {
                    let size = (*value).min(u16::MAX as u64) as usize;
                    if size >= 64 && size > self.peer_datagram_size {
                        self.peer_datagram_size = size;
                    }
                }
                _ => {}
            }
        }
    }

    /// Fetch the stream a frame refers to, creating it when the peer opens it.
    ///
    /// Stream IDs are validated the way QUIC validates them: the low two bits
    /// select initiator and direction, unidirectional streams are reserved for
    /// a later revision, and a peer may not open a stream above the limit this
    /// endpoint advertised.
    fn stream_for_peer(&mut self, stream_id: u64) -> Result<&mut Stream, HydraError> {
        if stream_id & 0x2 != 0 {
            return Err(HydraError::StreamIdNotAllowed);
        }
        if !self.streams.contains_key(&stream_id) {
            if self.role.is_local(stream_id) {
                // Frames for a local stream that no longer exists: the stream
                // was retired, so there is nothing left to deliver them to.
                return Err(HydraError::StreamClosed);
            }
            if self.goaway.is_some_and(|goaway| stream_id > goaway) {
                return Err(HydraError::GoAway);
            }
            if stream_id / 4 + 1 > self.local.max_streams {
                return Err(HydraError::StreamLimitExceeded);
            }
            self.create_stream(stream_id, Priority::Normal, false);
        }
        self.streams
            .get_mut(&stream_id)
            .ok_or(HydraError::StreamClosed)
    }

    fn create_stream(&mut self, stream_id: u64, priority: Priority, locally_initiated: bool) {
        let stream = Stream::new(
            stream_id,
            priority,
            self.peer_max_stream_data,
            self.local.max_stream_data,
            locally_initiated,
        );
        if locally_initiated {
            self.local_streams = self.local_streams.saturating_add(1);
        }
        self.streams.insert(stream_id, stream);
        self.open_order.push_back(stream_id);
    }

    /// Drop a stream from every table and tell the peer, with the byte count
    /// the stream reached, that it is over.
    fn retire(&mut self, stream_id: u64) -> Option<u64> {
        // QUIC requires RESET_STREAM to report how many bytes the stream
        // reached, so the peer can settle its window.
        let final_size = self
            .streams
            .get(&stream_id)
            .map_or(0, |stream| stream.send.final_size());
        let stream = self.streams.remove(&stream_id)?;
        self.scheduler.retain(|queued| *queued != stream_id);
        if stream.locally_initiated {
            self.local_streams = self.local_streams.saturating_sub(1);
        }
        self.pending.push_back(Frame::ResetStream {
            stream_id,
            error_code: 0,
            final_size,
        });
        Some(stream_id)
    }

    fn schedule(&mut self, stream_id: u64) {
        if !self.scheduler.contains(&stream_id) {
            self.scheduler.push_back(stream_id);
        }
    }

    fn maybe_stream_window_update(&mut self, stream_id: u64) {
        if let Some(stream) = self.streams.get_mut(&stream_id) {
            if let Some(maximum) = stream.recv.take_window_update() {
                self.pending
                    .push_back(Frame::MaxStreamData { stream_id, maximum });
            }
        }
    }

    fn maybe_connection_window_update(&mut self) {
        if self.recv_limit.saturating_sub(self.recv_total) >= self.local.max_data / 2 {
            return;
        }
        let limit = self.recv_total.saturating_add(self.local.max_data);
        if limit > self.recv_limit {
            self.recv_limit = limit;
            self.pending.push_back(Frame::MaxData { maximum: limit });
        }
    }

    /// Retire a peer-initiated stream that has nothing buffered, to make room
    /// for a new one when the stream table is full. When the peer has nothing
    /// idle, a drained locally initiated stream is retired instead.
    fn evict_idle_stream(&mut self) -> Option<u64> {
        let total = self.open_order.len();
        for _ in 0..total {
            let stream_id = self.open_order.pop_front()?;
            let idle = self.streams.get(&stream_id).is_some_and(|stream| {
                !stream.locally_initiated && !stream.send.has_pending() && stream.recv.is_idle()
            });
            if idle {
                return self.retire(stream_id);
            }
            self.open_order.push_back(stream_id);
        }
        self.evict_drained_local_stream()
    }

    /// Retire the oldest locally initiated stream that is drained and has not
    /// been finished, so a long-lived tunnel can keep opening flows after
    /// reaching the peer's `MAX_STREAMS` limit. The engine's flow table entry
    /// stops being `is_open`, which is how it learns to open a fresh stream.
    fn evict_drained_local_stream(&mut self) -> Option<u64> {
        let total = self.open_order.len();
        for _ in 0..total {
            let stream_id = self.open_order.pop_front()?;
            let drained = self.streams.get(&stream_id).is_some_and(|stream| {
                stream.locally_initiated
                    && !stream.send.has_pending()
                    && !stream.send.fin_queued()
                    && stream.recv.is_idle()
            });
            if drained {
                return self.retire(stream_id);
            }
            self.open_order.push_back(stream_id);
        }
        None
    }

    fn datagram_size(&self) -> usize {
        let size = self
            .local
            .datagram_size
            .min(self.peer_datagram_size.max(64))
            .max(ENVELOPE_HEADER_LEN + 64);
        size.min(u16::MAX as usize)
    }
}

/// Bytes a `STREAM` frame adds to the connection window: only the part that
/// reaches past the highest offset already charged counts, so a duplicate or an
/// overlap costs nothing.
fn stream_charge(highest: u64, offset: u64, length: usize) -> u64 {
    match offset.checked_add(length as u64) {
        Some(end) => end.saturating_sub(highest),
        // Report the overflow as a flow-control violation, not as credit.
        None => u64::MAX,
    }
}

/// The `SETTINGS` values this endpoint advertises.
fn settings_values(local: &Settings) -> Vec<(u64, u64)> {
    vec![
        (frame::SETTING_MAX_DATA, local.max_data),
        (frame::SETTING_MAX_STREAM_DATA, local.max_stream_data),
        (frame::SETTING_MAX_STREAMS, local.max_streams),
        (frame::SETTING_DATAGRAM_SIZE, local.datagram_size as u64),
    ]
}

/// Move as many control frames into the datagram as fit, in order.
fn flush_control(pending: &mut VecDeque<Frame>, output: &mut Vec<u8>, limit: usize) -> bool {
    let mut wrote = false;
    while let Some(frame) = pending.front() {
        let length = frame.encoded_len();
        if output.len().saturating_add(length) > limit {
            break;
        }
        let Some(frame) = pending.pop_front() else {
            break;
        };
        frame.encode(output);
        wrote = true;
    }
    wrote
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hydra::frames_region;

    fn settings() -> Settings {
        Settings::new(64, 1 << 20, 64 << 10, 1200)
    }

    fn connected() -> (Mux, Mux) {
        let mut client = Mux::new(Role::Client, settings());
        let mut server = Mux::new(Role::Server, settings());
        // Exchange the opening SETTINGS frames both ways.
        let mut datagram = Vec::new();
        let mut received = Vec::new();
        if let Some(length) = client.poll_datagram(&mut datagram) {
            let frames = frames_region(&datagram[..length]).expect("envelope");
            server.receive(frames, &mut received).expect("settings");
        }
        if let Some(length) = server.poll_datagram(&mut datagram) {
            let frames = frames_region(&datagram[..length]).expect("envelope");
            client.receive(frames, &mut received).expect("settings");
        }
        received.clear();
        (client, server)
    }

    fn pump(sender: &mut Mux, receiver: &mut Mux) -> Vec<Received> {
        let mut datagram = Vec::new();
        let mut events = Vec::new();
        while let Some(length) = sender.poll_datagram(&mut datagram) {
            let frames = frames_region(&datagram[..length]).expect("envelope");
            receiver.receive(frames, &mut events).expect("frames apply");
        }
        events
    }

    #[test]
    fn the_first_datagram_carries_settings_inside_a_valid_envelope() {
        let mut mux = Mux::new(Role::Client, settings());
        let mut datagram = Vec::new();
        let length = mux.poll_datagram(&mut datagram).expect("settings frame");
        assert!(length >= ENVELOPE_HEADER_LEN);
        assert_eq!(length, datagram.len());
        let frames = frames_region(&datagram[..length]).expect("envelope markers");
        let mut decoded = Vec::new();
        frame::decode_frames(frames, &mut decoded).expect("frames decode");
        assert!(matches!(decoded.first(), Some(Frame::Settings { .. })));
        // Nothing left to send: the next poll is empty, not an empty datagram.
        assert!(mux.poll_datagram(&mut datagram).is_none());
        assert!(datagram.is_empty());
    }

    #[test]
    fn packets_are_demultiplexed_per_stream_in_one_datagram() {
        let (mut client, mut server) = connected();
        let first = client
            .open_local_stream(Priority::Interactive)
            .expect("stream");
        let second = client.open_local_stream(Priority::Bulk).expect("stream");
        assert_ne!(first, second);

        client
            .send_packet(first, Priority::Interactive, &[0x45; 60])
            .expect("queue");
        client
            .send_packet(second, Priority::Bulk, &[0x60; 60])
            .expect("queue");

        let events = pump(&mut client, &mut server);
        let mut seen: Vec<(u64, u8)> = events
            .iter()
            .filter_map(|event| match event {
                Received::Packet { stream_id, data } => Some((*stream_id, data[0])),
                _ => None,
            })
            .collect();
        seen.sort_unstable();
        assert_eq!(seen, vec![(first, 0x45), (second, 0x60)]);
    }

    #[test]
    fn an_oversized_packet_is_left_to_the_caller() {
        let (mut client, _server) = connected();
        let stream = client.open_local_stream(Priority::Bulk).expect("stream");
        let big = vec![0u8; 4000];
        assert_eq!(
            client.send_packet(stream, Priority::Bulk, &big),
            Ok(SendOutcome::Passthrough)
        );
        let mut datagram = Vec::new();
        // The passthrough packet must not have been queued behind the scenes.
        while let Some(length) = client.poll_datagram(&mut datagram) {
            let frames = frames_region(&datagram[..length]).expect("envelope");
            let mut decoded = Vec::new();
            frame::decode_frames(frames, &mut decoded).expect("frames");
            assert!(
                !decoded
                    .iter()
                    .any(|frame| matches!(frame, Frame::Packet { .. })),
                "no packet frame may be queued"
            );
        }
    }

    #[test]
    fn a_bulk_stream_cannot_starve_an_interactive_one() {
        let (mut client, mut server) = connected();
        let bulk = client.open_local_stream(Priority::Bulk).expect("stream");
        let media = client.open_local_stream(Priority::Interactive).expect("stream");
        for _ in 0..8 {
            client
                .send_packet(bulk, Priority::Bulk, &[0x45; 120])
                .expect("queue");
            client
                .send_packet(media, Priority::Interactive, &[0x60; 120])
                .expect("queue");
        }

        // One datagram: both classes make progress, and the interactive flow
        // gets at least as many bytes through as the bulk flow.
        let mut datagram = Vec::new();
        let length = client.poll_datagram(&mut datagram).expect("datagram");
        let frames = frames_region(&datagram[..length]).expect("envelope");
        let mut events = Vec::new();
        server.receive(frames, &mut events).expect("frames apply");
        let mut interactive_bytes = 0;
        let mut bulk_bytes = 0;
        for event in &events {
            if let Received::Packet { stream_id, data } = event {
                if *stream_id == media {
                    interactive_bytes += data.len();
                } else if *stream_id == bulk {
                    bulk_bytes += data.len();
                }
            }
        }
        assert!(interactive_bytes > 0, "the interactive flow made progress");
        assert!(bulk_bytes > 0, "the bulk flow is not starved either");
        assert!(
            interactive_bytes >= bulk_bytes,
            "interactive {interactive_bytes} vs bulk {bulk_bytes}"
        );
    }

    #[test]
    fn a_flow_control_blocked_stream_does_not_stop_the_others() {
        // 1024 bytes is the smallest per-stream window `Settings` allows, so a
        // 120-byte packet fits exactly eight times before the stream is capped.
        // The other stream's packets are small enough to stay inside the same
        // window, which is what proves the cap applies per stream.
        let narrow = Settings::new(64, 1 << 20, 1024, 1200);
        let mut client = Mux::new(Role::Client, narrow);
        let mut server = Mux::new(Role::Server, narrow);
        let mut scratch = Vec::new();
        let mut events = Vec::new();
        if let Some(length) = client.poll_datagram(&mut scratch) {
            server
                .receive(
                    frames_region(&scratch[..length]).expect("envelope"),
                    &mut events,
                )
                .expect("settings");
        }
        events.clear();

        let capped = client.open_local_stream(Priority::Bulk).expect("stream");
        let healthy = client.open_local_stream(Priority::Interactive).expect("stream");
        for _ in 0..12 {
            client
                .send_packet(capped, Priority::Bulk, &[0x45; 120])
                .expect("queue");
            client
                .send_packet(healthy, Priority::Interactive, &[0x60; 20])
                .expect("queue");
        }

        // Drain every datagram the client still wants to send. The capped
        // stream stops exactly at its window, while the neighbour delivers
        // everything: a blocked stream never stalls the datagram or the others.
        let mut capped_packets = 0;
        let mut healthy_packets = 0;
        let mut datagram = Vec::new();
        while let Some(length) = client.poll_datagram(&mut datagram) {
            let frames = frames_region(&datagram[..length]).expect("envelope");
            let mut delivered = Vec::new();
            server.receive(frames, &mut delivered).expect("frames apply");
            for event in delivered {
                if let Received::Packet { stream_id, .. } = event {
                    if stream_id == capped {
                        capped_packets += 1;
                    } else if stream_id == healthy {
                        healthy_packets += 1;
                    }
                }
            }
        }
        assert_eq!(
            capped_packets, 8,
            "the capped stream stops at its 1024-byte window"
        );
        assert_eq!(
            healthy_packets, 12,
            "the uncapped stream delivers every packet"
        );
    }

    #[test]
    fn ordered_bytes_round_trip_through_two_multiplexers() {
        let (mut client, mut server) = connected();
        let stream = client.open_local_stream(Priority::Normal).expect("stream");
        client
            .send_bytes(stream, b"hydra", false)
            .expect("first chunk");
        client.send_bytes(stream, b"!", true).expect("final chunk");

        let events = pump(&mut client, &mut server);
        let mut assembled = Vec::new();
        let mut finished = false;
        for event in events {
            match event {
                Received::Bytes { data, fin, .. } => {
                    assembled.extend_from_slice(&data);
                    finished |= fin;
                }
                Received::StreamFinished { .. } => finished = true,
                _ => {}
            }
        }
        assert_eq!(assembled, b"hydra!".to_vec());
        assert!(finished);
    }

    #[test]
    fn the_stream_limit_from_settings_is_enforced() {
        let small = Settings::new(1, 1 << 20, 64 << 10, 1200);
        let mut mux = Mux::new(Role::Client, small);
        let stream = mux.open_local_stream(Priority::Normal).expect("first stream");
        // The stream still holds data, so it cannot be retired for room.
        mux.send_packet(stream, Priority::Normal, &[0x45; 60])
            .expect("queue");
        assert_eq!(
            mux.open_local_stream(Priority::Normal),
            Err(HydraError::StreamLimitExceeded)
        );
    }

    #[test]
    fn a_drained_local_stream_is_retired_so_a_new_flow_can_open() {
        // The peer's limit counts streams that are open, not every stream this
        // endpoint ever opened. Without retiring a drained one, a long-lived
        // tunnel would run out of streams and silently stop multiplexing.
        let small = Settings::new(1, 1 << 20, 64 << 10, 1200);
        let mut client = Mux::new(Role::Client, small);
        let mut server = Mux::new(Role::Server, small);
        let mut datagram = Vec::new();
        let mut events = Vec::new();
        if let Some(length) = client.poll_datagram(&mut datagram) {
            server
                .receive(
                    frames_region(&datagram[..length]).expect("envelope"),
                    &mut events,
                )
                .expect("settings");
        }
        events.clear();

        let first = client.open_local_stream(Priority::Normal).expect("first");
        client
            .send_packet(first, Priority::Normal, &[0x45; 60])
            .expect("queue");
        // Framing the packet drains the send queue, which is what makes the
        // stream retirable.
        assert_eq!(pump(&mut client, &mut server).len(), 1);

        let second = client
            .open_local_stream(Priority::Normal)
            .expect("room after retirement");
        assert_ne!(second, first, "a retired stream is never reused");
        assert_eq!(client.stream_count(), 1);
    }

    #[test]
    fn a_packet_stream_keeps_flowing_past_its_first_window() {
        // A 1 KiB stream window: without a window update the stream would stall
        // after eight 120-byte packets, which the engine's data path would hit
        // within a second of real traffic.
        let narrow = Settings::new(64, 1 << 20, 1024, 1200);
        let mut client = Mux::new(Role::Client, narrow);
        let mut server = Mux::new(Role::Server, narrow);
        let mut datagram = Vec::new();
        let mut events = Vec::new();
        if let Some(length) = client.poll_datagram(&mut datagram) {
            server
                .receive(
                    frames_region(&datagram[..length]).expect("envelope"),
                    &mut events,
                )
                .expect("settings");
        }
        events.clear();

        let stream = client.open_local_stream(Priority::Normal).expect("stream");
        let mut delivered = 0;
        for _ in 0..40 {
            client
                .send_packet(stream, Priority::Normal, &[0x45; 120])
                .expect("queue");
            for event in pump(&mut client, &mut server) {
                if matches!(event, Received::Packet { .. }) {
                    delivered += 1;
                }
            }
            // Carry the window updates back to the sender.
            pump(&mut server, &mut client);
        }
        assert_eq!(delivered, 40, "the stream kept flowing past its window");
    }

    #[test]
    fn refused_frames_do_not_spend_the_connection_window() {
        // One allowed stream and a 1 KiB connection window. A peer that keeps
        // sending frames for a stream above the limit must not be able to
        // exhaust the connection window with them, because that would wedge the
        // connection for every later frame, valid ones included.
        let small = Settings::new(1, 1024, 1024, 1200);
        let mut server = Mux::new(Role::Server, small);
        let mut events = Vec::new();
        for _ in 0..12 {
            let mut bytes = Vec::new();
            Frame::Packet {
                stream_id: 400,
                priority: 1,
                data: vec![0x45; 120],
            }
            .encode(&mut bytes);
            assert_eq!(
                server.receive(&bytes, &mut events),
                Err(HydraError::StreamLimitExceeded)
            );
        }
        assert_eq!(server.recv_total, 0, "refused frames charge nothing");
        let mut bytes = Vec::new();
        Frame::Packet {
            stream_id: 0,
            priority: 1,
            data: vec![0x45; 120],
        }
        .encode(&mut bytes);
        server
            .receive(&bytes, &mut events)
            .expect("the connection still accepts data");
        assert_eq!(events.len(), 1);
    }

    #[test]
    fn a_peer_cannot_open_more_streams_than_advertised() {
        let mut mux = Mux::new(Role::Server, Settings::new(1, 1 << 20, 64 << 10, 1200));
        let mut events = Vec::new();
        let mut datagram = Vec::new();
        // Client stream 0 is within the limit; stream 4 is not.
        let frames = {
            let mut bytes = Vec::new();
            Frame::Packet {
                stream_id: 0,
                priority: 1,
                data: vec![1, 2, 3],
            }
            .encode(&mut bytes);
            bytes
        };
        mux.receive(&frames, &mut events).expect("first stream");
        let mut bytes = Vec::new();
        Frame::Packet {
            stream_id: 4,
            priority: 1,
            data: vec![1, 2, 3],
        }
        .encode(&mut bytes);
        assert_eq!(
            mux.receive(&bytes, &mut events),
            Err(HydraError::StreamLimitExceeded)
        );
        assert_eq!(mux.stream_count(), 1);
        // A datagram is still produced for the frames already queued.
        assert!(mux.poll_datagram(&mut datagram).is_some());
    }

    #[test]
    fn goaway_stops_new_streams_and_is_echoed() {
        let (mut client, mut server) = connected();
        let mut events = Vec::new();
        let mut bytes = Vec::new();
        Frame::GoAway { stream_id: 0 }.encode(&mut bytes);
        client.receive(&bytes, &mut events).expect("goaway");
        assert!(matches!(events[0], Received::GoAway { stream_id: 0 }));
        assert_eq!(
            client.open_local_stream(Priority::Normal),
            Err(HydraError::GoAway)
        );

        // The echo reaches the peer.
        let mut datagram = Vec::new();
        let mut echoed = Vec::new();
        while let Some(length) = client.poll_datagram(&mut datagram) {
            server
                .receive(
                    frames_region(&datagram[..length]).expect("envelope"),
                    &mut echoed,
                )
                .expect("frames");
        }
        assert!(echoed.iter().any(|event| matches!(event, Received::GoAway { .. })));
    }

    #[test]
    fn a_reset_reports_the_abort_and_releases_the_queue() {
        let (mut client, mut server) = connected();
        let stream = client.open_local_stream(Priority::Normal).expect("stream");
        client
            .send_packet(stream, Priority::Normal, &[0x45; 40])
            .expect("queue");

        let mut bytes = Vec::new();
        Frame::ResetStream {
            stream_id: stream,
            error_code: 3,
            final_size: 0,
        }
        .encode(&mut bytes);
        let mut events = Vec::new();
        server.receive(&bytes, &mut events).expect("reset applies");
        assert!(matches!(
            events[0],
            Received::Reset {
                stream_id,
                error_code: 3
            } if stream_id == stream
        ));
        assert!(!server.is_open(stream));
    }

    #[test]
    fn unidirectional_stream_ids_are_rejected_for_now() {
        let mut mux = Mux::new(Role::Server, settings());
        let mut bytes = Vec::new();
        Frame::Packet {
            stream_id: 2, // client-initiated unidirectional
            priority: 0,
            data: vec![1, 2, 3],
        }
        .encode(&mut bytes);
        let mut events = Vec::new();
        assert_eq!(
            mux.receive(&bytes, &mut events),
            Err(HydraError::StreamIdNotAllowed)
        );
    }

    #[test]
    fn backpressure_refuses_packets_instead_of_growing_without_bound() {
        let mut mux = Mux::new(Role::Client, settings());
        let stream = mux.open_local_stream(Priority::Bulk).expect("stream");
        let packet = vec![0u8; 900];
        // The queue cap is per stream; fill it and the next packet is refused.
        let mut queued = 0;
        while let Ok(SendOutcome::Queued) =
            mux.send_packet(stream, Priority::Bulk, &packet)
        {
            queued += 1;
            assert!(queued < 1000, "the queue cap must stop the loop");
        }
        assert!(queued > 0);
        assert!(mux.has_pending());
    }
}
