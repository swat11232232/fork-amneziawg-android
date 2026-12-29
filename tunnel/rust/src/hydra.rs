//! HYDRA: the engine's HTTP/3-shaped connection multiplexer for the UDP data
//! path.
//!
//! HTTP/3 multiplexes over QUIC, and the useful half of that idea is not "split
//! everything into streams" - it is that a *connection* is scheduled as a unit
//! against its peers, while the packets of one connection keep the order the
//! transport gave them. QUIC never reorders its own datagrams; what it
//! multiplexes is which stream's data goes into the next packet. This module
//! applies that shape to the userspace data path, where one peer endpoint is one
//! connection and the inner flows travelling through it are its streams:
//!
//! - **Connections.** One queue per peer endpoint. Datagrams of a connection
//!   leave in the order the engine produced them, always.
//! - **No head-of-line blocking between peers.** The connection that goes next
//!   is the one whose Titanium pacing deadline comes first, not the one that was
//!   queued first, so a peer waiting on its pacing interval cannot hold back a
//!   peer that is already due.
//! - **Weighted sharing.** Connections that are due at the same instant take
//!   turns under deficit round robin with a fixed byte quantum, so a bulk peer
//!   cannot take a whole drain while a small peer waits behind it.
//! - **Per-stream flow control.** Each inner flow (protocol plus ports, see
//!   [`FlowKey`]) and each connection has its own window, so one stalled flow or
//!   peer cannot grow an unbounded queue. Overflow is reported back to the
//!   caller, which sends that datagram directly: never dropped, never queued
//!   without bound.
//! - **Bounded turns.** A drain sends at most one turn's worth of datagrams
//!   before releasing the gate and yielding, because a send path that owns the
//!   task indefinitely starves the receive path (the classic per-event send
//!   budget every QUIC stack has).
//!
//! # Why the order inside a connection is preserved
//!
//! AmneziaWG transport packets carry a monotonically increasing counter, and the
//! receiver accepts only a bounded window behind the highest counter it has seen
//! (wireguard-go: 8128 counters, kernel: 8192). Reordering within that window is
//! normal and harmless - but it is *bounded*, and the bound is a property of the
//! receiver, not of this engine. If two flows of one peer are interleaved, a
//! datagram held back for pacing drifts away from the counters that overtake it;
//! hold it long enough and the peer drops it as a replay. That is exactly how a
//! scheduler in front of WireGuard can silently break a connection, so HYDRA
//! keeps one FIFO per connection and does its multiplexing *between*
//! connections. The per-flow windows still bound each flow's backlog; they just
//! never reorder the wire.
//!
//! What HYDRA deliberately is not: a wire format. The peer is an ordinary
//! AmneziaWG/WireGuard endpoint, so nothing here frames, numbers, or reorders
//! anything on the network - the datagram bytes stay exactly what awgtun
//! produced. Control datagrams (handshakes, cookies) never enter HYDRA at all.
//!
//! # Naming
//!
//! HYDRA is the many-headed serpent: many heads (inner flows) on one body (the
//! peer's UDP connection), one wire.

use crate::engine::NetworkPacket;
use crate::titanium::TitaniumPacer;
use bytes::Bytes;
use parking_lot::Mutex;
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::time::Instant;
use tokio::sync::Mutex as AsyncMutex;

/// Per-flow (inner 5-tuple) flow-control window: the most undelivered data one
/// inner flow may hold inside its connection.
pub(crate) const FLOW_WINDOW_BYTES: usize = 64 * 1024;

/// Per-connection flow-control window: the most undelivered data one peer may
/// hold. Eight flows' worth, so the per-flow windows are the usual limit and
/// this one only catches a peer with many active flows.
pub(crate) const CONNECTION_WINDOW_BYTES: usize = 256 * 1024;

/// Upper bound on concurrent connections (peer endpoints). On overflow the
/// datagram goes back to the caller for a direct send rather than evicting a
/// live connection.
pub(crate) const MAX_CONNECTIONS: usize = 64;

/// Upper bound on flows tracked per connection. A peer with more concurrent
/// inner flows than this keeps its connection window but loses per-flow
/// accounting for the extra flows, which is a coarser limit, never a leak.
pub(crate) const MAX_FLOWS_PER_CONNECTION: usize = 32;

/// Deficit round-robin quantum: the byte allowance a connection gets before it
/// yields to another connection that is due at the same instant.
pub(crate) const CONNECTION_QUANTUM: i64 = 16 * 1024;

// A quantum has to cover a handful of ordinary datagrams and still fit inside
// one connection's window; otherwise the round robin degenerates into
// per-packet alternation, or the window turns into a per-round cap.
const _: () = assert!(CONNECTION_QUANTUM >= 8 * 1024);
const _: () = assert!(CONNECTION_QUANTUM as usize * 4 <= CONNECTION_WINDOW_BYTES);

/// Identity of an inner flow: IP protocol plus transport ports.
///
/// The classification is deliberately coarse. It is read from the *inner* IPv4
/// or IPv6 packet that was just encapsulated, never from the AmneziaWG
/// datagram, and it only decides which flow window a datagram is charged to, so
/// a misclassification costs a coarser window and nothing else.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FlowKey {
    protocol: u8,
    src_port: u16,
    dst_port: u16,
}

impl FlowKey {
    /// Flow for datagrams the engine itself produces (timer output, queued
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
    /// Nothing is queued.
    Idle,
    /// The next datagram to put on the wire, already charged to its connection
    /// and flow. Pacing (waiting for its deadline) is [`TitaniumPacer::reserve`]'s
    /// job, not the scheduler's: picking by deadline is what keeps a paced peer
    /// from blocking a due one, and the wait itself stays per datagram.
    Ready(NetworkPacket),
}

/// One queued datagram plus the flow it is charged to.
struct Queued {
    bytes: Bytes,
    flow: FlowKey,
}

/// Bytes currently queued for one inner flow of a connection.
struct FlowBytes {
    flow: FlowKey,
    bytes: usize,
}

/// One HYDRA connection: the datagrams for one peer endpoint, in arrival order.
struct Connection {
    endpoint: SocketAddr,
    queue: VecDeque<Queued>,
    /// Bytes currently held in `queue`, maintained across push and pop so the
    /// window checks are O(1).
    bytes: usize,
    /// Per-flow accounting, bounded by [`MAX_FLOWS_PER_CONNECTION`].
    flows: Vec<FlowBytes>,
    /// Deficit round-robin credit, in bytes. Positive credit means this
    /// connection has allowance left in the current round; it goes negative
    /// after a datagram larger than the quantum and is repaid by later rounds,
    /// which is what makes the sharing proportional rather than strictly
    /// alternating.
    credit: i64,
}

impl Connection {
    fn new(endpoint: SocketAddr) -> Self {
        Self {
            endpoint,
            queue: VecDeque::new(),
            bytes: 0,
            flows: Vec::new(),
            credit: 0,
        }
    }

    fn flow_bytes(&self, flow: FlowKey) -> usize {
        self.flows
            .iter()
            .find(|entry| entry.flow == flow)
            .map_or(0, |entry| entry.bytes)
    }

    /// Queue one datagram, or hand it back when a window is full. A connection
    /// with an empty queue always accepts, so a single oversized datagram can
    /// never be unstoppable.
    fn push(&mut self, packet: NetworkPacket) -> Result<(), NetworkPacket> {
        let len = packet.bytes.len();
        if !self.queue.is_empty()
            && (self.bytes + len > CONNECTION_WINDOW_BYTES
                || self.flow_bytes(packet.flow) + len > FLOW_WINDOW_BYTES)
        {
            return Err(packet);
        }

        match self.flows.iter_mut().find(|entry| entry.flow == packet.flow) {
            Some(entry) => entry.bytes += len,
            None => {
                if self.flows.len() < MAX_FLOWS_PER_CONNECTION {
                    self.flows.push(FlowBytes {
                        flow: packet.flow,
                        bytes: len,
                    });
                }
            }
        }
        self.bytes += len;
        self.queue.push_back(Queued {
            bytes: packet.bytes,
            flow: packet.flow,
        });
        Ok(())
    }

    /// Take the oldest datagram. Order inside a connection is never rearranged.
    fn pop(&mut self) -> Option<Queued> {
        let queued = self.queue.pop_front()?;
        self.bytes = self.bytes.saturating_sub(queued.bytes.len());
        if let Some(entry) = self.flows.iter_mut().find(|entry| entry.flow == queued.flow) {
            entry.bytes = entry.bytes.saturating_sub(queued.bytes.len());
        }
        self.flows.retain(|entry| entry.bytes > 0);
        Some(queued)
    }
}

/// The engine's multiplexer: connections, their windows, and the drain gate.
pub(crate) struct HydraScheduler {
    connections: Mutex<Vec<Connection>>,
    gate: AsyncMutex<()>,
}

impl HydraScheduler {
    pub(crate) fn new() -> Self {
        Self {
            connections: Mutex::new(Vec::new()),
            gate: AsyncMutex::new(()),
        }
    }

    /// Take the right to drain, waiting for the current drainer to finish.
    ///
    /// Only the bulk data path waits here; it is the task the pacer is meant to
    /// serialise. Latency-critical senders (the receive path, the timer) never
    /// take this gate through any path that can block - a send path must never
    /// be able to stall packet reception.
    pub(crate) async fn drain_gate(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.gate.lock().await
    }

    /// Take the right to drain only if nobody holds it. Used by the timer, whose
    /// job is to keep queued datagrams from being stranded, not to become the
    /// data path.
    pub(crate) fn try_drain_gate(&self) -> Option<tokio::sync::MutexGuard<'_, ()>> {
        self.gate.try_lock().ok()
    }

    /// Queue one datagram on its connection.
    ///
    /// Returns the datagram back when a window is full or the connection table
    /// is; the caller then sends it directly, so the multiplexer can never drop
    /// data or grow without bound.
    pub(crate) fn enqueue(&self, packet: NetworkPacket) -> Result<(), NetworkPacket> {
        let mut connections = self.connections.lock();
        if let Some(index) = connections
            .iter()
            .position(|connection| connection.endpoint == packet.endpoint)
        {
            return connections[index].push(packet);
        }

        // New connection: reclaim the slots of connections that have drained, so
        // a long-lived engine does not need to evict live peers.
        connections.retain(|connection| !connection.queue.is_empty());
        if connections.len() >= MAX_CONNECTIONS {
            return Err(packet);
        }
        let mut connection = Connection::new(packet.endpoint);
        connection.push(packet)?;
        connections.push(connection);
        Ok(())
    }

    /// Choose the next datagram: the connection whose pacing deadline comes
    /// first, and among connections due at the same instant the one with the
    /// most deficit-round-robin credit (ties go to the earlier connection).
    pub(crate) fn select(&self, titanium: &TitaniumPacer, now: Instant) -> Selection {
        let mut connections = self.connections.lock();
        connections.retain(|connection| !connection.queue.is_empty());
        if connections.is_empty() {
            return Selection::Idle;
        }

        // Refill the allowance of any connection that spent its quantum, so
        // every queued connection is a candidate for this pick.
        for connection in connections.iter_mut() {
            if connection.credit <= 0 {
                connection.credit += CONNECTION_QUANTUM;
            }
        }

        let whens: Vec<Instant> = connections
            .iter()
            .map(|connection| titanium.next_eligible(connection.endpoint, now))
            .collect();
        let mut best = 0usize;
        for index in 1..connections.len() {
            let earlier = whens[index] < whens[best];
            let fairer =
                whens[index] == whens[best] && connections[index].credit > connections[best].credit;
            if earlier || fairer {
                best = index;
            }
        }

        let connection = &mut connections[best];
        let Some(queued) = connection.pop() else {
            return Selection::Idle;
        };
        connection.credit -= queued.bytes.len() as i64;
        Selection::Ready(NetworkPacket {
            bytes: queued.bytes,
            endpoint: connection.endpoint,
            flow: queued.flow,
        })
    }

    /// Whether anything is still queued. The data path uses it to stop taking
    /// turns once the scheduler is empty.
    pub(crate) fn pending(&self) -> bool {
        self.connections
            .lock()
            .iter()
            .any(|connection| !connection.queue.is_empty())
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

    fn drain(hydra: &HydraScheduler, titanium: &TitaniumPacer, now: Instant) -> Vec<NetworkPacket> {
        let mut sent = Vec::new();
        while let Selection::Ready(packet) = hydra.select(titanium, now) {
            sent.push(packet);
        }
        sent
    }

    /// The core HYDRA property: the peer that is due first is chosen first, even
    /// though another peer's datagram arrived earlier. The wait itself belongs
    /// to `TitaniumPacer::reserve` at send time.
    #[test]
    fn a_paced_peer_does_not_block_another_peer() {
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
            Selection::Idle => panic!("both datagrams are queued"),
        }
        match hydra.select(&titanium, now) {
            Selection::Ready(selected) => assert_eq!(selected.endpoint, paced),
            Selection::Idle => panic!("the paced datagram is still queued"),
        }
    }

    /// A connection never reorders its own datagrams, whatever mix of inner
    /// flows arrives: the receiver's replay window tolerates a bounded spread,
    /// so the spread must not be created here in the first place.
    #[test]
    fn one_peer_keeps_the_order_it_was_given() {
        let now = Instant::now();
        let peer: SocketAddr = "127.0.0.1:3333".parse().unwrap();
        let web = flow(6, 1000, 443);
        let dns = flow(17, 1001, 53);
        let titanium = TitaniumPacer::new();
        let hydra = HydraScheduler::new();

        // Interleave two flows in a strict arrival order.
        let arrival = [web, dns, web, web, dns, web, dns, dns];
        for flow_key in arrival {
            assert!(hydra.enqueue(packet(peer, flow_key, 1200)).is_ok());
        }

        let sent = drain(&hydra, &titanium, now);
        assert_eq!(sent.len(), arrival.len());
        for (index, packet) in sent.iter().enumerate() {
            assert_eq!(packet.endpoint, peer);
            assert_eq!(
                packet.flow, arrival[index],
                "datagram {index} left in the wrong order"
            );
        }
    }

    /// Different peers that are due at the same instant share the wire instead
    /// of one being drained completely before the other starts.
    #[test]
    fn peers_due_together_take_turns() {
        let now = Instant::now();
        let first: SocketAddr = "127.0.0.1:4444".parse().unwrap();
        let second: SocketAddr = "127.0.0.1:5555".parse().unwrap();
        let titanium = TitaniumPacer::new();
        let hydra = HydraScheduler::new();

        // Worst case for a timetable: every datagram of one peer queued first.
        for _ in 0..4 {
            assert!(hydra.enqueue(packet(first, flow(6, 1, 443), 1200)).is_ok());
        }
        for _ in 0..4 {
            assert!(hydra.enqueue(packet(second, flow(6, 2, 443), 1200)).is_ok());
        }

        let sent = drain(&hydra, &titanium, now);
        assert_eq!(sent.len(), 8);
        for (index, packet) in sent.iter().enumerate() {
            let expected = if index % 2 == 0 { first } else { second };
            assert_eq!(packet.endpoint, expected, "peers should alternate");
        }
    }

    /// Flow control: one inner flow's window bounds its backlog, and the
    /// datagram that does not fit comes back to the caller instead of being
    /// dropped or queued without bound.
    #[test]
    fn the_flow_window_bounds_one_flow() {
        let now = Instant::now();
        let peer: SocketAddr = "127.0.0.1:6666".parse().unwrap();
        let flow_key = flow(6, 2000, 443);
        let titanium = TitaniumPacer::new();
        let hydra = HydraScheduler::new();

        let mut accepted = 0usize;
        let mut rejected = 0usize;
        for _ in 0..200 {
            match hydra.enqueue(packet(peer, flow_key, 1200)) {
                Ok(()) => accepted += 1,
                Err(returned) => {
                    assert_eq!(returned.bytes.len(), 1200);
                    rejected += 1;
                }
            }
        }

        assert!(rejected > 0, "the window must eventually refuse work");
        assert!(
            accepted * 1200 <= FLOW_WINDOW_BYTES,
            "accepted {accepted} datagrams, over the {FLOW_WINDOW_BYTES}-byte flow window"
        );

        let sent = drain(&hydra, &titanium, now);
        assert_eq!(sent.len(), accepted);
        assert!(!hydra.pending());
    }

    /// The connection window catches a peer with many flows, each still inside
    /// its own window.
    #[test]
    fn the_connection_window_bounds_one_peer() {
        let now = Instant::now();
        let peer: SocketAddr = "127.0.0.1:7777".parse().unwrap();
        let titanium = TitaniumPacer::new();
        let hydra = HydraScheduler::new();

        let flows: Vec<FlowKey> = (0..8).map(|index| flow(6, 1000 + index, 443)).collect();
        let mut accepted = 0usize;
        let mut rejected = 0usize;
        for index in 0..400 {
            let flow_key = flows[index % flows.len()];
            match hydra.enqueue(packet(peer, flow_key, 1200)) {
                Ok(()) => accepted += 1,
                Err(_) => rejected += 1,
            }
        }

        assert!(rejected > 0, "the connection window must refuse work");
        assert!(
            accepted * 1200 <= CONNECTION_WINDOW_BYTES,
            "accepted {accepted} datagrams, over the {CONNECTION_WINDOW_BYTES}-byte connection window"
        );
        let sent = drain(&hydra, &titanium, now);
        assert_eq!(sent.len(), accepted);
    }

    /// Inner flows are separated by their own 5-tuple, and unparseable packets
    /// share the engine's control flow.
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
        assert_eq!(FlowKey::from_inner_packet(&https), flow(6, 443, 50_000));

        // IPv6 keeps the same shape one fixed header later.
        let mut https6 = vec![0u8; 44];
        https6[0] = 0x60;
        https6[6] = 6;
        https6[40..42].copy_from_slice(&443u16.to_be_bytes());
        https6[42..44].copy_from_slice(&50_000u16.to_be_bytes());
        assert_eq!(FlowKey::from_inner_packet(&https6), flow(6, 443, 50_000));

        // Truncated or unknown-version packets fold into the control flow.
        assert_eq!(FlowKey::from_inner_packet(&[]), FlowKey::CONTROL);
        assert_eq!(FlowKey::from_inner_packet(&[0x00, 0x01]), FlowKey::CONTROL);
        assert_eq!(FlowKey::from_inner_packet(&[0x45, 0x00]), FlowKey::CONTROL);
    }

    /// Nothing queued means nothing to do, and the table does not keep empty
    /// connections around.
    #[test]
    fn an_empty_scheduler_is_idle() {
        let now = Instant::now();
        let peer: SocketAddr = "127.0.0.1:8888".parse().unwrap();
        let titanium = TitaniumPacer::new();
        let hydra = HydraScheduler::new();

        assert!(matches!(hydra.select(&titanium, now), Selection::Idle));
        assert!(!hydra.pending());

        assert!(hydra.enqueue(packet(peer, flow(6, 1, 443), 1200)).is_ok());
        assert!(hydra.pending());
        assert!(matches!(hydra.select(&titanium, now), Selection::Ready(_)));
        assert!(!hydra.pending());
        assert!(matches!(hydra.select(&titanium, now), Selection::Idle));
    }
}
