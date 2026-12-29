//! HYDRA: the engine's HTTP/3-shaped multiplexer for the UDP data path.
//!
//! HTTP/3 gets its multiplexing from QUIC: many independent streams share one
//! connection, every stream carries its own flow-control window, the sender
//! schedules between them by weight instead of draining one at a time, and a
//! stream that is blocked - paced, or waiting on a full window - never delays
//! the others. This module gives the userspace data path that same shape. The
//! *connection* is a peer's UDP flow (one socket, one Titanium controller), and
//! the *streams* are the inner flows travelling through the tunnel.
//!
//! What HYDRA is deliberately not: a wire format. The peer is an ordinary
//! AmneziaWG/WireGuard endpoint, so nothing here frames, numbers, or reorders
//! anything on the network - the datagram bytes stay exactly what awgtun
//! produced, and multiplexing is a local scheduling property only:
//!
//! - **Streams.** Each datagram is bucketed by `(peer endpoint, inner flow)`,
//!   where the inner flow is the encapsulated packet's protocol and transport
//!   ports ([`FlowKey`]). One peer running a download, a voice call and a DNS
//!   lookup carries three streams instead of one FIFO, and so do two peers that
//!   happen to share a socket.
//! - **No head-of-line blocking.** The next stream is the one whose pacing
//!   deadline (Titanium, the connection-level pacer) comes first, not the one
//!   that was queued first. A stream waiting on its pacing interval therefore
//!   cannot hold back a datagram from a stream that is already due - the
//!   failure mode a single ordered queue has by construction.
//! - **Scheduling weight.** Streams that are due at the same instant take turns
//!   under deficit round robin with a fixed byte quantum ([`STREAM_QUANTUM`]),
//!   so a bulk flow cannot take a whole drain while a latency-sensitive flow
//!   waits behind it. This is the local analogue of HTTP/3's stream weights.
//! - **Per-stream flow control.** A stream never holds more than
//!   [`STREAM_WINDOW_BYTES`] of undelivered data. Overflow is reported back to
//!   the caller, which sends that datagram through the direct path instead, so
//!   one stalled stream can neither grow an unbounded queue nor drop data.
//! - **One drainer, many producers.** Producers enqueue immediately, then take
//!   [`HydraScheduler::drain_gate`], so exactly one task drains at a time while
//!   every task's datagrams are already visible to it. A producer inside its
//!   own pacing wait therefore cannot keep another task's datagram out of the
//!   scheduler, and a waiting producer re-checks after it acquires the gate, so
//!   nothing is left behind. Combined with the per-stream window this bounds
//!   queued bytes (streams * window) without ever blocking a producer.
//!
//! Control datagrams (handshakes, cookies) never enter HYDRA: they are sent
//! immediately by the engine, because a stream backlog must never delay them.
//!
//! # Naming
//!
//! HYDRA is the many-headed serpent: many streams, one body, one wire.

use crate::engine::NetworkPacket;
use crate::titanium::TitaniumPacer;
use bytes::Bytes;
use parking_lot::Mutex;
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::time::Instant;
use tokio::sync::Mutex as AsyncMutex;

/// Per-stream flow-control window: the most undelivered data one stream may
/// hold. Comparable to a QUIC stream's flow-control credit, sized so a single
/// TUN read plus a paced drain fits without ever making the window the reason a
/// datagram is delayed.
pub(crate) const STREAM_WINDOW_BYTES: usize = 128 * 1024;

/// Deficit round-robin quantum: the byte allowance a stream gets before it
/// yields to the next due stream. One quantum is a whole drain's worth of
/// datagrams at an ordinary MTU, which keeps the scheduler cheap while still
/// interleaving bulk and small flows.
pub(crate) const STREAM_QUANTUM: i64 = 16 * 1024;

/// Upper bound on concurrent streams per engine. On overflow the datagram is
/// reported back to the caller (direct send) rather than evicting a live
/// stream, so a flood of short-lived flows degrades to the plain path instead
/// of to memory growth.
pub(crate) const MAX_STREAMS: usize = 256;

// A quantum has to cover a handful of ordinary datagrams and still fit several
// times inside one stream's window; otherwise the round robin degenerates into
// per-packet alternation, or the window turns into a per-round cap.
const _: () = assert!(STREAM_QUANTUM >= 8 * 1024);
const _: () = assert!(STREAM_QUANTUM as usize * 2 <= STREAM_WINDOW_BYTES);

/// Identity of a HYDRA stream's inner flow: IP protocol plus transport ports.
///
/// The classification is deliberately coarse. It is read from the *inner* IPv4
/// or IPv6 packet that was just encapsulated, never from the AmneziaWG
/// datagram, and it only decides which local queue a datagram joins, so a
/// misclassification costs a coarser bucket and nothing else.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FlowKey {
    protocol: u8,
    src_port: u16,
    dst_port: u16,
}

impl FlowKey {
    /// Stream for datagrams the engine itself produces (timer output, queued
    /// handshake/keepalive drain) which carry no inner packet.
    pub(crate) const CONTROL: Self = Self {
        protocol: 0,
        src_port: 0,
        dst_port: 0,
    };

    /// Bucket an inner IP packet by its 5-tuple.
    ///
    /// IPv4 and IPv6 fixed headers are enough: extension-header chains and
    /// fragments are not walked, so those packets simply land in a bucket keyed
    /// by their first next-header value. Anything unparseable shares
    /// [`FlowKey::CONTROL`] with the engine's own datagrams.
    pub(crate) fn from_inner_packet(packet: &[u8]) -> Self {
        let Some(first) = packet.first() else {
            return Self::CONTROL;
        };
        match first >> 4 {
            4 => {
                let header_len = usize::from(first & 0x0f) * 4;
                if header_len < 20 || packet.len() < header_len {
                    return Self::CONTROL;
                }
                let protocol = packet[9];
                let (src_port, dst_port) = transport_ports(packet, header_len, protocol);
                Self {
                    protocol,
                    src_port,
                    dst_port,
                }
            }
            6 => {
                if packet.len() < 40 {
                    return Self::CONTROL;
                }
                let protocol = packet[6];
                let (src_port, dst_port) = transport_ports(packet, 40, protocol);
                Self {
                    protocol,
                    src_port,
                    dst_port,
                }
            }
            _ => Self::CONTROL,
        }
    }
}

/// TCP, UDP and SCTP all start with the source and destination ports; every
/// other inner protocol is bucketed by protocol number alone.
fn transport_ports(packet: &[u8], offset: usize, protocol: u8) -> (u16, u16) {
    if !matches!(protocol, 6 | 17 | 132) {
        return (0, 0);
    }
    let Some(ports) = packet.get(offset..offset + 4) else {
        return (0, 0);
    };
    (
        u16::from_be_bytes([ports[0], ports[1]]),
        u16::from_be_bytes([ports[2], ports[3]]),
    )
}

/// What the scheduler wants the drainer to do next.
pub(crate) enum Selection {
    /// No stream has anything queued.
    Idle,
    /// Every queued stream is still inside its pacing interval; the earliest
    /// one becomes eligible at this instant.
    Wait(Instant),
    /// The next datagram to put on the wire, already charged to its stream.
    Ready(NetworkPacket),
}

/// One HYDRA stream: the datagrams for one `(peer, inner flow)` pair, in order.
struct Stream {
    endpoint: SocketAddr,
    flow: FlowKey,
    queue: VecDeque<Bytes>,
    /// Bytes currently held in `queue`, maintained across push and pop so the
    /// window check is O(1).
    bytes: usize,
    /// Deficit round-robin credit, in bytes. Positive credit means this stream
    /// has allowance left in the current round; it goes negative after a packet
    /// larger than the quantum and is repaid by later rounds, which is what
    /// makes the sharing proportional rather than strictly alternating.
    credit: i64,
}

impl Stream {
    fn new(endpoint: SocketAddr, flow: FlowKey) -> Self {
        Self {
            endpoint,
            flow,
            queue: VecDeque::new(),
            bytes: 0,
            credit: 0,
        }
    }

    fn accepts(&self, packet: &NetworkPacket) -> bool {
        self.endpoint == packet.endpoint && self.flow == packet.flow
    }

    /// Queue one datagram, or hand it back when the stream's window is full.
    /// An empty stream always accepts, so a single oversized datagram can never
    /// be unstoppable.
    fn push(&mut self, packet: NetworkPacket) -> Result<(), NetworkPacket> {
        if self.bytes + packet.bytes.len() > STREAM_WINDOW_BYTES && !self.queue.is_empty() {
            return Err(packet);
        }
        self.bytes += packet.bytes.len();
        self.queue.push_back(packet.bytes);
        Ok(())
    }
}

/// The engine's multiplexer: streams, their windows, and the drain gate.
pub(crate) struct HydraScheduler {
    streams: Mutex<Vec<Stream>>,
    gate: AsyncMutex<()>,
}

impl HydraScheduler {
    pub(crate) fn new() -> Self {
        Self {
            streams: Mutex::new(Vec::new()),
            gate: AsyncMutex::new(()),
        }
    }

    /// Take the right to drain. Only one task sends at a time, so the stream
    /// table is stable while it picks between them. Producers enqueue before
    /// taking this gate, which is what lets a drain run serve every task's
    /// datagrams instead of just the drainer's.
    pub(crate) async fn drain_gate(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.gate.lock().await
    }

    /// Queue one datagram on its stream.
    ///
    /// Returns the datagram back when its stream's window is full or the
    /// scheduler already holds [`MAX_STREAMS`] streams; the caller then sends
    /// it directly, so the multiplexer can never drop data or grow without
    /// bound.
    pub(crate) fn enqueue(&self, packet: NetworkPacket) -> Result<(), NetworkPacket> {
        let mut streams = self.streams.lock();
        if let Some(stream) = streams.iter_mut().find(|stream| stream.accepts(&packet)) {
            return stream.push(packet);
        }

        // New stream: first reclaim the slots of streams that have drained, so
        // a long-lived engine does not need to evict live flows.
        streams.retain(|stream| !stream.queue.is_empty());
        if streams.len() >= MAX_STREAMS {
            return Err(packet);
        }

        let mut stream = Stream::new(packet.endpoint, packet.flow);
        stream.bytes = packet.bytes.len();
        stream.queue.push_back(packet.bytes);
        streams.push(stream);
        Ok(())
    }

    /// Choose the next datagram: earliest pacing deadline first, deficit round
    /// robin among streams that are due at the same instant.
    pub(crate) fn select(&self, titanium: &TitaniumPacer, now: Instant) -> Selection {
        let mut streams = self.streams.lock();
        streams.retain(|stream| !stream.queue.is_empty());
        if streams.is_empty() {
            return Selection::Idle;
        }

        // Refill the allowance of any stream that spent its quantum, so every
        // queued stream is a candidate for this pick.
        for stream in streams.iter_mut() {
            if stream.credit <= 0 {
                stream.credit += STREAM_QUANTUM;
            }
        }

        // The pacer's schedule is per peer, so streams of one peer share a
        // deadline and are separated by weight; streams of different peers are
        // separated by whichever peer may send first.
        let whens: Vec<Instant> = streams
            .iter()
            .map(|stream| titanium.next_eligible(stream.endpoint, now))
            .collect();
        let mut best = 0usize;
        for index in 1..streams.len() {
            let earlier = whens[index] < whens[best];
            let fairer = whens[index] == whens[best] && streams[index].credit > streams[best].credit;
            if earlier || fairer {
                best = index;
            }
        }
        if whens[best] > now {
            return Selection::Wait(whens[best]);
        }

        let stream = &mut streams[best];
        let Some(bytes) = stream.queue.pop_front() else {
            return Selection::Idle;
        };
        stream.bytes = stream.bytes.saturating_sub(bytes.len());
        stream.credit -= bytes.len() as i64;
        Selection::Ready(NetworkPacket {
            bytes,
            endpoint: stream.endpoint,
            flow: stream.flow,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(endpoint: SocketAddr, flow: FlowKey, size: usize) -> NetworkPacket {
        NetworkPacket {
            bytes: Bytes::from(vec![0u8; size]),
            endpoint,
            flow,
        }
    }

    fn flow(protocol: u8, src_port: u16, dst_port: u16) -> FlowKey {
        FlowKey {
            protocol,
            src_port,
            dst_port,
        }
    }

    /// The core HYDRA property: a stream that is being paced must not hold back
    /// another peer whose datagram is already due.
    #[test]
    fn a_paced_stream_does_not_block_another_peer() {
        let now = Instant::now();
        let paced: SocketAddr = "127.0.0.1:1111".parse().unwrap();
        let free: SocketAddr = "127.0.0.1:2222".parse().unwrap();
        let titanium = TitaniumPacer::new();
        let hydra = HydraScheduler::new();

        // Spend the paced peer's quantum: keep reserving until a reservation
        // would really have to wait.
        let mut reservations = 0u32;
        while titanium.next_eligible(paced, now) == now {
            titanium.reserve(paced, 1200, now);
            reservations += 1;
            assert!(reservations < 100_000, "the pacer never left its quantum");
        }

        assert!(hydra.enqueue(packet(paced, flow(6, 1, 443), 1200)).is_ok());
        assert!(hydra.enqueue(packet(free, flow(6, 2, 443), 1200)).is_ok());

        // Arrival order would have handed out the paced datagram first and made
        // the other peer wait; HYDRA hands out the one that may go now.
        match hydra.select(&titanium, now) {
            Selection::Ready(selected) => assert_eq!(selected.endpoint, free),
            _ => panic!("the unpaced peer should be ready"),
        }
        match hydra.select(&titanium, now) {
            Selection::Wait(when) => assert!(when > now),
            _ => panic!("the paced peer should still be waiting"),
        }
    }

    /// Streams that are equally due must share the wire instead of one being
    /// drained completely before the other starts.
    #[test]
    fn equally_due_streams_take_turns() {
        let now = Instant::now();
        let peer: SocketAddr = "127.0.0.1:3333".parse().unwrap();
        let first = flow(6, 1000, 443);
        let second = flow(17, 1001, 53);
        let titanium = TitaniumPacer::new();
        let hydra = HydraScheduler::new();

        // Worst case for a FIFO: every datagram of one stream queued before any
        // datagram of the other.
        for _ in 0..4 {
            assert!(hydra.enqueue(packet(peer, first, 1200)).is_ok());
        }
        for _ in 0..4 {
            assert!(hydra.enqueue(packet(peer, second, 1200)).is_ok());
        }

        let mut order = Vec::new();
        for _ in 0..8 {
            match hydra.select(&titanium, now) {
                Selection::Ready(selected) => order.push(selected.flow),
                _ => panic!("both streams are due"),
            }
        }

        for (index, selected) in order.iter().enumerate() {
            let expected = if index % 2 == 0 { first } else { second };
            assert_eq!(*selected, expected, "streams should alternate, got {order:?}");
        }
    }

    /// Per-stream flow control: the window bounds one stream's backlog, and the
    /// datagram that does not fit comes back to the caller instead of being
    /// dropped or queued.
    #[test]
    fn the_stream_window_bounds_the_queue() {
        let now = Instant::now();
        let peer: SocketAddr = "127.0.0.1:4444".parse().unwrap();
        let flow = flow(6, 2000, 443);
        let titanium = TitaniumPacer::new();
        let hydra = HydraScheduler::new();

        let mut accepted = 0usize;
        let mut rejected = 0usize;
        for _ in 0..200 {
            match hydra.enqueue(packet(peer, flow, 1200)) {
                Ok(()) => accepted += 1,
                Err(returned) => {
                    assert_eq!(returned.bytes.len(), 1200);
                    rejected += 1;
                }
            }
        }

        assert!(rejected > 0, "the window must eventually refuse work");
        assert!(
            accepted * 1200 <= STREAM_WINDOW_BYTES,
            "accepted {accepted} datagrams, over the {STREAM_WINDOW_BYTES}-byte window"
        );

        // Everything accepted is still handed out, in order, and then the
        // scheduler goes idle.
        let mut drained = 0usize;
        while let Selection::Ready(_) = hydra.select(&titanium, now) {
            drained += 1;
        }
        assert_eq!(drained, accepted);
        assert!(matches!(hydra.select(&titanium, now), Selection::Idle));
    }

    /// Inner flows are separated by their own 5-tuple, and unparseable packets
    /// share the engine's control stream.
    #[test]
    fn flow_key_separates_inner_flows() {
        // Minimal IPv4 header (20 bytes) followed by the transport ports.
        let mut https = vec![0u8; 40];
        https[0] = 0x45;
        https[9] = 6;
        https[20..22].copy_from_slice(&443u16.to_be_bytes());
        https[22..24].copy_from_slice(&50_000u16.to_be_bytes());

        let mut dns = https.clone();
        dns[9] = 17;
        dns[20..22].copy_from_slice(&53u16.to_be_bytes());

        assert_ne!(
            FlowKey::from_inner_packet(&https),
            FlowKey::from_inner_packet(&dns)
        );
        assert_eq!(
            FlowKey::from_inner_packet(&https),
            flow(6, 443, 50_000)
        );

        // IPv6 keeps the same shape one fixed header later.
        let mut https6 = vec![0u8; 44];
        https6[0] = 0x60;
        https6[6] = 6;
        https6[40..42].copy_from_slice(&443u16.to_be_bytes());
        https6[42..44].copy_from_slice(&50_000u16.to_be_bytes());
        assert_eq!(FlowKey::from_inner_packet(&https6), flow(6, 443, 50_000));

        // Truncated or unknown-version packets fold into the control stream.
        assert_eq!(FlowKey::from_inner_packet(&[]), FlowKey::CONTROL);
        assert_eq!(FlowKey::from_inner_packet(&[0x00, 0x01]), FlowKey::CONTROL);
        assert_eq!(FlowKey::from_inner_packet(&[0x45, 0x00]), FlowKey::CONTROL);
    }

    /// The scheduler must come back idle rather than spin when nothing is
    /// queued or when every queued datagram has been handed out.
    #[test]
    fn an_empty_scheduler_is_idle() {
        let now = Instant::now();
        let titanium = TitaniumPacer::new();
        let hydra = HydraScheduler::new();
        assert!(matches!(hydra.select(&titanium, now), Selection::Idle));
    }
}
