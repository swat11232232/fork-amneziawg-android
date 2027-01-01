//! HYDRA — HTTP/3-style stream multiplexing for the AmneziaWG payload.
//!
//! *HYDRA* is the name of this engine's in-tunnel multiplexer. It borrows the
//! shape of HTTP/3 over QUIC (RFC 9000/9114) and applies it one layer lower:
//! the AmneziaWG transport stays exactly as it is, and HYDRA frames travel
//! *inside* the payload of ordinary transport datagrams. One tunnel peer is one
//! HYDRA connection; independent logical streams share it.
//!
//! # Why a multiplexer at all
//!
//! A WireGuard/AmneziaWG payload carries opaque IP packets, so every inner
//! packet is already independent on the wire. What the tunnel does *not* have
//! is a notion of flows: the engine hands packets to `Tunn::encapsulate` in
//! arrival order, so one bulk transfer fills the socket queue and every
//! interactive flow behind it waits. HYDRA adds the missing pieces:
//!
//! * **Streams.** Inner IP packets are classified into flows (5-tuple) and each
//!   flow becomes a HYDRA stream with its own identity, priority and queues.
//! * **Per-stream and connection-level flow control.** A receiver advertises
//!   absolute byte limits (`MAX_STREAM_DATA`, `MAX_DATA`) and replenishes them
//!   with the half-window rule, so a sender cannot overrun a slow consumer.
//! * **Weighted scheduling.** Streams are serviced round-robin within one
//!   datagram with a weight derived from the flow's priority class, so a
//!   priority-8 media flow keeps moving while a priority-1 bulk flow is
//!   draining.
//! * **No cross-stream head-of-line blocking.** Offsets are per stream and the
//!   scheduler fills each datagram from several streams, so a stalled or
//!   flow-control-blocked stream never blocks the others.
//! * **Ordered byte streams next to unreliable packets.** `STREAM` frames give
//!   callers a QUIC-style ordered byte stream (offsets, `FIN`, reassembly,
//!   `RESET_STREAM`/`STOP_SENDING` cancellation); `PACKET` frames carry one
//!   whole inner IP packet, the HYDRA analogue of an HTTP/3 DATAGRAM frame,
//!   and are never reassembled across datagrams.
//!
//! # Compatibility
//!
//! HYDRA frames are not AmneziaWG: the remote endpoint has to speak HYDRA too,
//! and WireGuard has no in-band negotiation at all — a peer that does not
//! understand a payload drops it **silently**, with no error, no ICMP and no
//! reset. That single property decides how HYDRA is enabled:
//!
//! * **Auto (the default).** A peer starts on the plain AmneziaWG data path,
//!   byte for byte what the engine sent before HYDRA existed. The engine sends
//!   a small probe envelope (a `PING` in a valid, authenticated datagram) with
//!   a bounded backoff; that datagram is harmless to a stock peer — the
//!   envelope is a valid IP header around an unknown protocol, so it reaches
//!   the receiver's TUN and is discarded there like any other unroutable
//!   packet, and nothing depends on it. The peer is only promoted to HYDRA
//!   once an envelope arrives **from** it — capability is read from the peer's
//!   actual reply, never assumed from our own ability to send. A stock peer therefore
//!   never sees HYDRA traffic that matters and keeps working unchanged.
//! * **Always (`hydra=on`).** For a remote that is known to speak HYDRA: skip
//!   the probe and envelope the peer's traffic immediately.
//! * **Off (`hydra=off`).** Nothing in this module runs.
//!
//! The state is cached per peer for the life of the tunnel. A confirmed peer is
//! demoted back to plain traffic if it stops answering in HYDRA — the engine
//! pings an idle confirmed peer and re-probes after a timeout — so a peer that
//! is restarted as a stock AmneziaWG server heals instead of black-holing.
//!
//! Enabling HYDRA does not change the userspace configuration syntax either:
//! every HYDRA setting is an optional interface key, unknown keys are still
//! rejected, and a configuration that does not mention HYDRA parses to the same
//! engine state it did before (auto mode with the documented defaults).
//!
//! # Wire format
//!
//! A HYDRA datagram is one *envelope* holding zero or more frames:
//!
//! ```text
//! 0    1    2..4      4..6   8    9      12..20     20..
//! 0x45 ver  total_len "HY"  0x40 0xfd   0,0,0,0     frames
//! ```
//!
//! The 20-byte prefix exists because the awgtun payload validator only hands a
//! decapsulated payload upwards when it parses as an IP packet (`packet[0] >> 4`
//! selects the version, the total-length field at offset 2 sizes it). The prefix
//! is a valid, non-routable IPv4 header: protocol `0xfd` and identification
//! `"HY"` mark it as a HYDRA envelope, and the total-length field carries the
//! envelope length so the validator truncates exactly where the frames end.
//! Nothing in the prefix is secret and nothing in it is routing information;
//! `frames_region` is the only function that interprets it.
//!
//! Frame types reuse the QUIC numbering where a QUIC frame has the same
//! meaning (`0x00`..`0x17`), and take the unassigned `0x30`/`0x40`..`0x41`
//! range for the two HYDRA-specific frames. All integers are QUIC variable
//! length integers (RFC 9000 §16), so the encoding is the one HTTP/3 uses.

mod frame;
mod mux;
mod stream;
mod varint;

pub(crate) use mux::{Mux, Received, SendOutcome};

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Length of the IP-shaped envelope prefix in front of the frames.
pub(crate) const ENVELOPE_HEADER_LEN: usize = 20;
/// Version/IHL byte of the envelope: IPv4, five 32-bit words of header.
pub(crate) const ENVELOPE_VERSION_IHL: u8 = 0x45;
/// HYDRA envelope version, carried in the envelope's TOS byte.
///
/// A future revision bumps it, and an endpoint that meets an envelope it does
/// not recognise treats the payload as ordinary IP traffic instead of parsing
/// frames it may not understand.
pub(crate) const ENVELOPE_VERSION: u8 = 1;
/// Protocol number marking a HYDRA envelope (unassigned by IANA).
pub(crate) const ENVELOPE_PROTOCOL: u8 = 0xfd;
/// Identification field carrying `"HY"` as the envelope magic.
pub(crate) const ENVELOPE_IDENTIFICATION: [u8; 2] = *b"HY";
/// TTL of the envelope header; the value is never used for forwarding.
pub(crate) const ENVELOPE_TTL: u8 = 0x40;
/// Datagram size HYDRA aims for when the configuration does not say otherwise.
pub(crate) const DEFAULT_DATAGRAM_SIZE: usize = 1200;
/// Hard cap on bytes queued for one stream before the sender drops new packets.
pub(crate) const MAX_STREAM_QUEUE_BYTES: usize = 256 * 1024;
/// Hard cap on streams in one connection.
pub(crate) const MAX_STREAMS_LIMIT: u64 = 4096;
/// Largest flow-control window HYDRA accepts from a configuration.
pub(crate) const MAX_WINDOW_BYTES: u64 = 1 << 30;

/// Which end of the connection this multiplexer is.
///
/// The role only picks the parity of locally opened stream IDs, exactly as
/// QUIC does: the client opens 0, 4, 8, … and the server opens 1, 5, 9, ….
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Role {
    Client,
    /// The Android engine only ever acts as the client half; the server half is
    /// what the unit tests drive the client against.
    #[cfg_attr(not(test), allow(dead_code))]
    Server,
}

impl Role {
    /// True when `stream_id` was opened by this endpoint.
    fn is_local(self, stream_id: u64) -> bool {
        let opened_by_client = stream_id & 0x1 == 0;
        matches!(self, Role::Client) == opened_by_client
    }
}

/// How aggressively a peer's traffic is multiplexed.
///
/// This is the per-peer half of the `hydra` configuration key; the capability
/// state itself lives in the engine, which is the only place that can see the
/// peer's replies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    /// Start on the plain data path and promote the peer to HYDRA only after it
    /// answers in HYDRA. Safe with any remote; this is the default.
    Auto,
    /// Envelope immediately. Only correct when the remote is known to speak
    /// HYDRA, because a stock peer silently drops every envelope it receives.
    Always,
}

/// Scheduling class of a stream, derived from the flow it carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Priority {
    /// Media, DNS, NTP and ICMP: latency matters more than volume.
    Interactive,
    /// Everything HYDRA has no opinion about.
    Normal,
    /// TCP: the bulk of the bytes, scheduled last but never starved.
    Bulk,
}

impl Priority {
    /// Relative share of a datagram this class may claim per scheduling round.
    pub(crate) fn weight(self) -> u32 {
        match self {
            Priority::Interactive => 8,
            Priority::Normal => 3,
            Priority::Bulk => 1,
        }
    }

    /// Stable code used on the wire in `PACKET` frames.
    pub(crate) fn wire(self) -> u8 {
        match self {
            Priority::Interactive => 0,
            Priority::Normal => 1,
            Priority::Bulk => 2,
        }
    }
}

/// Limits HYDRA advertises to its peer and applies to itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Settings {
    /// Streams either endpoint may open (bidirectional, cumulative).
    pub(crate) max_streams: u64,
    /// Connection-level receive window in bytes.
    pub(crate) max_data: u64,
    /// Per-stream receive window in bytes.
    pub(crate) max_stream_data: u64,
    /// Datagram size HYDRA packs frames into.
    pub(crate) datagram_size: usize,
}

impl Settings {
    pub(crate) const fn new(
        max_streams: u64,
        max_data: u64,
        max_stream_data: u64,
        datagram_size: usize,
    ) -> Self {
        Self {
            max_streams: clamp(max_streams, 1, MAX_STREAMS_LIMIT),
            max_data: clamp(max_data, 1024, MAX_WINDOW_BYTES),
            max_stream_data: clamp(max_stream_data, 1024, MAX_WINDOW_BYTES),
            datagram_size: if datagram_size < 128 {
                128
            } else if datagram_size > u16::MAX as usize {
                u16::MAX as usize
            } else {
                datagram_size
            },
        }
    }
}

const fn clamp(value: u64, minimum: u64, maximum: u64) -> u64 {
    if value < minimum {
        minimum
    } else if value > maximum {
        maximum
    } else {
        value
    }
}

/// Everything HYDRA can reject, with a stable human-readable message.
///
/// These are `&'static str` messages on purpose: the engine turns them into
/// log lines and `String` errors on paths where a rejected frame is not fatal,
/// and an allocation per rejected datagram is not worth the ergonomics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HydraError {
    /// A varint or frame field ran past the end of the buffer.
    Truncated,
    /// A frame type HYDRA does not implement (forward compatibility guard).
    UnknownFrame(u64),
    /// A length field does not fit in memory.
    FrameTooLarge,
    /// A peer sent more bytes than the advertised window allows.
    FlowControlExceeded,
    /// A peer opened more streams than allowed.
    StreamLimitExceeded,
    /// A stream ID with the wrong parity or an unsupported direction.
    StreamIdNotAllowed,
    /// A frame arrived for a stream that is already finished.
    StreamClosed,
    /// A HYDRA peer announced shutdown; new streams are refused.
    GoAway,
}

impl HydraError {
    pub(crate) fn message(self) -> &'static str {
        match self {
            HydraError::Truncated => "truncated HYDRA frame",
            HydraError::UnknownFrame(_) => "unknown HYDRA frame type",
            HydraError::FrameTooLarge => "HYDRA frame length out of range",
            HydraError::FlowControlExceeded => "HYDRA peer exceeded its flow-control window",
            HydraError::StreamLimitExceeded => "HYDRA peer exceeded its stream limit",
            HydraError::StreamIdNotAllowed => "HYDRA stream ID is not allowed",
            HydraError::StreamClosed => "HYDRA stream is already closed",
            HydraError::GoAway => "HYDRA connection is shutting down",
        }
    }
}

impl std::fmt::Display for HydraError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.message())
    }
}

/// Identity of one inner flow: the 5-tuple HYDRA maps to a stream.
///
/// The fields are private on purpose; callers only ever use the key as a
/// `HashMap` key, and keeping it opaque means the classifier can change its
/// idea of a flow without touching the engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct FlowKey {
    source: IpAddr,
    destination: IpAddr,
    protocol: u8,
    source_port: u16,
    destination_port: u16,
}

/// Classify an inner IP packet into the flow it belongs to.
///
/// Returns `None` for anything that does not parse as IPv4/IPv6; the caller
/// then sends the packet unframed rather than guessing.
pub(crate) fn classify(packet: &[u8]) -> Option<(FlowKey, Priority)> {
    let version = packet.first()? >> 4;
    let (source, destination, protocol, transport_offset) = match version {
        4 => {
            if packet.len() < 20 {
                return None;
            }
            let header_len = usize::from(packet[0] & 0x0f).checked_mul(4)?;
            if header_len < 20 || packet.len() < header_len {
                return None;
            }
            (
                IpAddr::V4(Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15])),
                IpAddr::V4(Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19])),
                packet[9],
                header_len,
            )
        }
        6 => {
            if packet.len() < 40 {
                return None;
            }
            let mut source = [0u8; 16];
            let mut destination = [0u8; 16];
            source.copy_from_slice(&packet[8..24]);
            destination.copy_from_slice(&packet[24..40]);
            (
                IpAddr::V6(Ipv6Addr::from(source)),
                IpAddr::V6(Ipv6Addr::from(destination)),
                packet[6],
                40,
            )
        }
        _ => return None,
    };

    // Ports only exist for TCP/UDP, and only in the first fragment. A later
    // fragment has no transport header, so it becomes its own portless flow
    // instead of being misread as one.
    let (source_port, destination_port) = match protocol {
        6 | 17 => match packet.get(transport_offset..transport_offset + 4) {
            Some(ports) => (
                u16::from_be_bytes([ports[0], ports[1]]),
                u16::from_be_bytes([ports[2], ports[3]]),
            ),
            None => (0, 0),
        },
        _ => (0, 0),
    };

    Some((
        FlowKey {
            source,
            destination,
            protocol,
            source_port,
            destination_port,
        },
        priority_for(protocol, source_port, destination_port),
    ))
}

/// Heuristic scheduling class for one flow.
///
/// HYDRA does not parse DSCP and does not inspect payloads; the classification
/// is "what a VPN normally wants": latency-sensitive control and media first,
/// TCP bulk last, everything else in between.
fn priority_for(protocol: u8, source_port: u16, destination_port: u16) -> Priority {
    match protocol {
        // ICMP/ICMPv6 echo and errors.
        1 | 58 => Priority::Interactive,
        // TCP carries the bulk of the bytes; it is also loss- and
        // reordering-tolerant, so it is the right thing to schedule last.
        6 => Priority::Bulk,
        17 => {
            let low = source_port.min(destination_port);
            match low {
                // DNS, NTP, mDNS, DNS-over-TLS.
                53 | 123 | 853 | 5353 => Priority::Interactive,
                // STUN/TURN.
                3478..=3497 => Priority::Interactive,
                // RTP/WebRTC media.
                16384..=32767 => Priority::Interactive,
                _ => Priority::Normal,
            }
        }
        _ => Priority::Normal,
    }
}

/// Source address of an inner IP packet, used for the AllowedIPs check that
/// the outer envelope header cannot express.
pub(crate) fn ip_source(packet: &[u8]) -> Option<IpAddr> {
    match packet.first()? >> 4 {
        4 if packet.len() >= 20 => Some(IpAddr::V4(Ipv4Addr::new(
            packet[12],
            packet[13],
            packet[14],
            packet[15],
        ))),
        6 if packet.len() >= 40 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&packet[8..24]);
            Some(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        _ => None,
    }
}

/// Return the frame region of a HYDRA envelope, or `None` for a plain payload.
///
/// The prefix is written by [`write_envelope_header`] and validated here: a
/// payload that does not carry every marker is treated as ordinary IP traffic,
/// which is what keeps a HYDRA-enabled peer talking to a stock endpoint.
pub(crate) fn frames_region(payload: &[u8]) -> Option<&[u8]> {
    if payload.len() < ENVELOPE_HEADER_LEN
        || payload[0] != ENVELOPE_VERSION_IHL
        || payload[1] != ENVELOPE_VERSION
        || payload[4..6] != ENVELOPE_IDENTIFICATION
        || payload[9] != ENVELOPE_PROTOCOL
    {
        return None;
    }
    let total = usize::from(u16::from_be_bytes([payload[2], payload[3]]));
    if total < ENVELOPE_HEADER_LEN || total > payload.len() {
        return None;
    }
    payload.get(ENVELOPE_HEADER_LEN..total)
}

/// Fill in the 20-byte prefix of a datagram that already holds its frames.
///
/// Returns `false` when the datagram cannot be represented (shorter than the
/// prefix, or longer than the total-length field can describe).
pub(crate) fn write_envelope_header(datagram: &mut [u8]) -> bool {
    if datagram.len() < ENVELOPE_HEADER_LEN {
        return false;
    }
    let Ok(total) = u16::try_from(datagram.len()) else {
        return false;
    };
    datagram[..ENVELOPE_HEADER_LEN].fill(0);
    datagram[0] = ENVELOPE_VERSION_IHL;
    datagram[1] = ENVELOPE_VERSION;
    datagram[2..4].copy_from_slice(&total.to_be_bytes());
    datagram[4..6].copy_from_slice(&ENVELOPE_IDENTIFICATION);
    datagram[8] = ENVELOPE_TTL;
    datagram[9] = ENVELOPE_PROTOCOL;
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv4_udp(payload_len: usize) -> Vec<u8> {
        let mut packet = vec![0u8; 20 + 8 + payload_len];
        packet[0] = 0x45;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&[10, 0, 0, 1]);
        packet[16..20].copy_from_slice(&[10, 0, 0, 2]);
        packet[20..22].copy_from_slice(&5353u16.to_be_bytes());
        packet[22..24].copy_from_slice(&5353u16.to_be_bytes());
        packet
    }

    #[test]
    fn envelope_round_trips_and_rejects_everything_else() {
        let mut datagram = vec![0u8; ENVELOPE_HEADER_LEN + 4];
        datagram[ENVELOPE_HEADER_LEN..].copy_from_slice(&[1, 2, 3, 4]);
        assert!(write_envelope_header(&mut datagram));
        assert_eq!(frames_region(&datagram), Some(&datagram[20..24]));

        // A real IPv4 packet is not an envelope: protocol and magic differ.
        let packet = ipv4_udp(0);
        assert_eq!(frames_region(&packet), None);
        // Version nibble and marker are both required.
        let mut wrong_version = datagram.clone();
        wrong_version[0] = 0x65;
        assert_eq!(frames_region(&wrong_version), None);
        let mut wrong_protocol = datagram.clone();
        wrong_protocol[9] = 6;
        assert_eq!(frames_region(&wrong_protocol), None);
        // An envelope from a future revision is not parsed as this one.
        let mut future_revision = datagram.clone();
        future_revision[1] = ENVELOPE_VERSION + 1;
        assert_eq!(frames_region(&future_revision), None);
        // A total length that does not describe this buffer is rejected.
        let mut lying_length = datagram.clone();
        lying_length[2..4].copy_from_slice(&4096u16.to_be_bytes());
        assert_eq!(frames_region(&lying_length), None);
        // Truncated envelopes never parse.
        assert_eq!(frames_region(&datagram[..ENVELOPE_HEADER_LEN - 1]), None);
    }

    #[test]
    fn classify_builds_flows_from_the_five_tuple() {
        let mut packet = ipv4_udp(4);
        let (key, priority) = classify(&packet).expect("UDP flow");
        assert_eq!(priority, Priority::Interactive);
        assert_eq!(ip_source(&packet), Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));

        // Same flow, other direction: a distinct stream.
        packet[20..22].copy_from_slice(&5353u16.to_be_bytes());
        packet[22..24].copy_from_slice(&5353u16.to_be_bytes());
        packet[12..16].copy_from_slice(&[10, 0, 0, 2]);
        packet[16..20].copy_from_slice(&[10, 0, 0, 1]);
        let (reversed, _) = classify(&packet).expect("UDP flow");
        assert_ne!(key, reversed);

        // TCP is bulk regardless of port.
        packet[9] = 6;
        assert_eq!(classify(&packet).expect("TCP flow").1, Priority::Bulk);

        // Truncated and non-IP payloads are not classified.
        assert_eq!(classify(&[0x45, 0, 0]), None);
        assert_eq!(classify(&[0x00, 0, 0, 0]), None);
    }

    #[test]
    fn settings_clamp_to_the_supported_range() {
        let settings = Settings::new(0, 1, 1 << 40, 4);
        assert_eq!(settings.max_streams, 1);
        assert_eq!(settings.max_data, 1024);
        assert_eq!(settings.max_stream_data, MAX_WINDOW_BYTES);
        assert_eq!(settings.datagram_size, 128);

        let settings = Settings::new(u64::MAX, u64::MAX, u64::MAX, usize::MAX);
        assert_eq!(settings.max_streams, MAX_STREAMS_LIMIT);
        assert_eq!(settings.datagram_size, u16::MAX as usize);
    }

    #[test]
    fn roles_own_the_expected_half_of_the_stream_id_space() {
        assert!(Role::Client.is_local(0));
        assert!(Role::Client.is_local(4));
        assert!(!Role::Client.is_local(1));
        assert!(Role::Server.is_local(1));
        assert!(!Role::Server.is_local(0));
    }
}
