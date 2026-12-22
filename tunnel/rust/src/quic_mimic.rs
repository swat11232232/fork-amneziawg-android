//! QUIC Short Header mimicry + sender-only padding adaptation for AmneziaWG
//! transport datagrams.
//!
//! # Why the mimicry lives *inside* the AWG S4 prefix
//!
//! An AmneziaWG transport datagram is laid out by `awgtun` as
//! `[S4 random prefix][H4 header][receiver idx][counter][AEAD payload]`.
//! The receiver locates the `H4` header at offset `S4` and *skips* the prefix
//! bytes without interpreting them, whatever they contain. The prefix bytes
//! are therefore the one part of a stock AWG datagram that a sender may fill
//! with arbitrary content while remaining byte-for-byte acceptable to an
//! unmodified AmneziaWG peer (Go, kernel module, or `awgtun` itself).
//!
//! This module uses that freedom to write a structurally valid QUIC v1
//! Short Header (1-RTT, RFC 9000 section 17.3) into the first bytes of the
//! S4 prefix of every outgoing *transport* datagram:
//!
//! ```text
//! byte 0     Header Form (0) | Fixed (1) | Spin | Reserved (2) = 0 |
//!            Key Phase (0) | Packet Number Length (2, = len-1)
//! bytes 1..  Destination Connection ID (stable per peer endpoint)
//! next       Packet Number (truncated, big-endian, monotonically increasing)
//! ...        the rest of the S4 prefix, left as awgtun's random padding
//! then       the untouched AWG transport header at offset S4
//! ```
//!
//! Consequences that keep this compatible with stock AWG:
//! - Packet length is unchanged: nothing is prepended or appended, so S4/H4
//!   offsets and every length check on the peer still hold.
//! - Handshake initiation/response and cookie datagrams are *not* touched.
//!   They are not transport datagrams, a short header before any QUIC
//!   handshake would be nonsensical, and their S1/S2/S3 prefixes are left
//!   exactly as configured. Pre-handshake QUIC-Initial mimicry remains the
//!   job of the AWG CPS `I1`-`I5` chains, which `awgtun` already emits.
//! - With AWG 3.0 header protection enabled, the first 12 prefix bytes are
//!   the ChaCha20 nonce for the 16-byte transport header. Overwriting them
//!   naively would corrupt that header for the peer, so [`QuicMimicry`]
//!   re-protects the header under the crafted prefix (header protection is
//!   a symmetric XOR keystream derived from the prefix) and verifies the
//!   result before sending.
//! - Before a crafted datagram is handed to the socket, it is checked
//!   against the reference peer classification order (init/response/cookie
//!   first, as in amneziawg-go). If the crafted prefix could make a peer
//!   mistake this transport datagram for a handshake message, the original
//!   `awgtun` bytes are restored and the datagram is sent unmodified.
//!
//! The mimicry is egress-only and client-local: inbound datagrams need no
//! stripping because the peer's prefix is skipped by the normal AWG receive
//! path, and a server running stock AmneziaWG requires no change at all.
//! A DPI observer sees a UDP flow whose first bytes parse as QUIC 1-RTT
//! short-header packets with a stable connection ID and increasing packet
//! numbers; it does *not* see a complete QUIC connection (there is no QUIC
//! handshake on this flow unless the configured `I1`-`I5` CPS chains provide
//! one), which is exactly the traffic `awgtun` + S4/H4 already produced.
//!
//! # Padding adaptation
//!
//! `S1`-`S4` lengths themselves cannot be adapted client-side: the peer
//! reads the header at those exact offsets. The sender-only padding knob
//! that *can* change safely is AWG 3.0 `content_padding_addition`: random
//! zero bytes inside the AEAD envelope that the receiver discards by
//! trimming the decrypted plaintext to the inner IP length field. When the
//! peer configuration sets neither `content_padding_addition` nor
//! `random_trailers`, [`adapt_transport_padding`] installs a local range
//! for the client `Tunn` instances only. The server configuration does not
//! need to change, and an explicitly configured range in the tunnel config
//! always wins.

use awgtun::amnezia::{Amnezia3Config, FastRandom, RandomSource, U32Range};
use awgtun::noise::PacketClassifier;
use std::collections::HashMap;
use std::net::SocketAddr;

/// Length of the WireGuard transport header (`type + receiver + counter`)
/// that AWG 3.0 header protection covers.
const TRANSPORT_HEADER_LEN: usize = 16;
/// Fixed sizes of the three handshake datagram types after their prefix.
const HANDSHAKE_INIT_SIZE: usize = 148;
const HANDSHAKE_RESPONSE_SIZE: usize = 92;
const COOKIE_REPLY_SIZE: usize = 64;
/// Minimum transport datagram size after the S4 prefix: 16-byte header plus
/// the 16-byte AEAD tag of an (empty-payload) keepalive.
const MIN_TRANSPORT_BODY_LEN: usize = 32;
/// Header-protection nonce length taken from the start of the S prefix.
const HEADER_PROTECTION_NONCE_LEN: usize = 12;

/// Destination Connection ID length used when the S4 prefix has room for
/// the usual 8-byte ID.
pub(crate) const MAX_DCID_LEN: usize = 8;
/// Truncated Packet Number length written by the mimicry (RFC 9000 allows
/// 1..=4 bytes, encoded as length-1 in the first byte).
pub(crate) const PACKET_NUMBER_LEN: usize = 4;
/// Smallest S4 prefix that can carry `1 + DCID(>=1) + PN(4)` bytes.
const MIN_S4_FOR_SHORT_HEADER: usize = 1 + 1 + PACKET_NUMBER_LEN;
/// Cap on remembered peer endpoints (DCID + packet number per endpoint).
const MAX_TRACKED_ENDPOINTS: usize = 256;
/// Upper bound of the locally injected `content_padding_addition` range.
/// See [`adapt_transport_padding`].
pub(crate) const INJECTED_CONTENT_PADDING_MAX: u32 = 255;

/// Returns `(dcid_len, packet_number_len)` for a given S4 prefix length, or
/// `None` when the prefix is too short to hold even a minimal short header.
/// With `S4 >= 13` the full 8-byte DCID fits; shorter prefixes shrink the
/// DCID (the packet number length stays at 4 so the counter remains
/// readable across a whole session).
pub(crate) fn short_header_layout(s4: usize) -> Option<(usize, usize)> {
    if s4 < MIN_S4_FOR_SHORT_HEADER {
        return None;
    }
    let dcid_len = (s4 - 1 - PACKET_NUMBER_LEN).min(MAX_DCID_LEN);
    Some((dcid_len, PACKET_NUMBER_LEN))
}

/// Installs sender-only AWG 3.0 content padding on this (client-side) copy of
/// the configuration when the tunnel configuration does not already provide
/// a padding mechanism. `content_padding_addition` bytes live inside the
/// AEAD envelope and are trimmed by the receiver using the inner IP length
/// field, so no matching server setting is required; `S1`-`S4` and `H1`-`H4`
/// are deliberately left untouched because those must match the server.
/// When `random_trailers` is already on, `awgtun` already randomizes
/// transport content length, so nothing is injected. An explicitly
/// configured `content_padding_addition` (any non-zero range; a zero range
/// parses as unset) always takes precedence and is the opt-out knob.
pub(crate) fn adapt_transport_padding(config: &mut Amnezia3Config) {
    if config.content_padding_addition.is_none() && !config.random_trailers {
        config.content_padding_addition =
            U32Range::new(0, INJECTED_CONTENT_PADDING_MAX).ok();
    }
}

/// Latency spin bit (RFC 9000 section 17.3): a real sender flips it roughly
/// once per round trip. The mimicry has no RTT clock per packet, so the bit
/// is derived from the packet number instead — it flips every 1024 packets,
/// which is the same observable shape (long runs of one value, then a flip)
/// without pretending to measure RTT.
fn spin_bit(packet_number: u32) -> bool {
    (packet_number >> 10) & 1 != 0
}

/// Writes a QUIC v1 Short Header into `dst`: first byte, then `dcid`, then
/// the low `packet_number_len` bytes of `packet_number` in big-endian
/// (truncated) encoding. Returns the header length written. Callers must
/// provide a buffer of at least `1 + dcid.len() + packet_number_len` bytes.
fn encode_short_header(
    dst: &mut [u8],
    dcid: &[u8],
    packet_number: u32,
    packet_number_len: usize,
    spin: bool,
) -> usize {
    debug_assert!((1..=4).contains(&packet_number_len));
    debug_assert!(dst.len() >= 1 + dcid.len() + packet_number_len);

    // Header Form 0 (short) | Fixed 1 | Spin | Reserved 00 | Key Phase 0 |
    // Packet Number Length - 1.
    dst[0] = 0x40 | ((spin as u8) << 5) | (packet_number_len as u8 - 1);
    dst[1..1 + dcid.len()].copy_from_slice(dcid);
    let pn_offset = 1 + dcid.len();
    let pn_bytes = packet_number.to_be_bytes();
    dst[pn_offset..pn_offset + packet_number_len]
        .copy_from_slice(&pn_bytes[4 - packet_number_len..]);
    pn_offset + packet_number_len
}

/// Mirrors the reference peer's classification order (amneziawg-go tries
/// handshake initiation, response and cookie before transport): returns
/// `true` when a peer could mistake this transport datagram for a handshake
/// message because the value at a handshake candidate's padding offset
/// falls inside that message type's `H` range.
fn peer_would_misclassify(datagram: &[u8], config: &Amnezia3Config) -> bool {
    let candidates = [
        (config.paddings.s1 as usize, config.headers.init, HANDSHAKE_INIT_SIZE),
        (config.paddings.s2 as usize, config.headers.response, HANDSHAKE_RESPONSE_SIZE),
        (config.paddings.s3 as usize, config.headers.cookie, COOKIE_REPLY_SIZE),
    ];

    // Every candidate shares the datagram's first 12 bytes as the nonce, so
    // one keystream covers all candidate type fields.
    let mask = config
        .header_protection()
        .map(|hp| hp.keystream::<4>(&datagram[..HEADER_PROTECTION_NONCE_LEN]));

    for (padding, header_range, message_size) in candidates {
        let expected = padding + message_size;
        let size_ok = datagram.len() == expected
            || (config.random_trailers && datagram.len() > expected);
        if !size_ok || padding + 4 > datagram.len() {
            continue;
        }
        let mut type_bytes = [
            datagram[padding],
            datagram[padding + 1],
            datagram[padding + 2],
            datagram[padding + 3],
        ];
        if let Some(mask) = mask {
            for (byte, mask_byte) in type_bytes.iter_mut().zip(mask.iter()) {
                *byte ^= mask_byte;
            }
        }
        if header_range.contains(u32::from_le_bytes(type_bytes)) {
            return true;
        }
    }
    false
}

#[derive(Debug, Clone, Copy)]
struct PeerMimicState {
    dcid: [u8; MAX_DCID_LEN],
    next_packet_number: u32,
}

fn new_peer_state() -> PeerMimicState {
    let mut dcid = [0u8; MAX_DCID_LEN];
    FastRandom.fill_bytes(&mut dcid);
    // Start at a random packet number, like a connection first observed
    // mid-flight; only the truncated low bytes are ever written.
    let mut pn_bytes = [0u8; 4];
    FastRandom.fill_bytes(&mut pn_bytes);
    PeerMimicState {
        dcid,
        next_packet_number: u32::from_ne_bytes(pn_bytes),
    }
}

/// Stateful QUIC Short Header mimicry, owned by the single egress sender
/// task so packet numbers are assigned in actual wire order with no locking.
pub(crate) struct QuicMimicry {
    config: Amnezia3Config,
    peers: HashMap<SocketAddr, PeerMimicState>,
}

impl QuicMimicry {
    pub(crate) fn new(config: Amnezia3Config) -> Self {
        Self {
            config,
            peers: HashMap::new(),
        }
    }

    /// Rewrites the S4 prefix of `datagram` in place with a QUIC Short
    /// Header when `datagram` is a transport datagram under this
    /// configuration and the crafted bytes are still classified as such by
    /// a reference peer. Returns `true` when the mimicry was applied.
    /// In every other case (handshake/cookie datagram, S4 too short,
    /// header protection without a nonce-sized prefix, or a would-be peer
    /// misclassification) the datagram is left byte-identical to what
    /// `awgtun` produced and `false` is returned.
    pub(crate) fn apply(&mut self, endpoint: SocketAddr, datagram: &mut [u8]) -> bool {
        let s4 = self.config.paddings.s4 as usize;
        let Some((dcid_len, packet_number_len)) = short_header_layout(s4) else {
            return false;
        };
        if datagram.len() < s4 + MIN_TRANSPORT_BODY_LEN {
            return false;
        }
        // Header protection derives its nonce from the first 12 prefix
        // bytes; without at least that much prefix we cannot safely
        // re-protect the header under a crafted prefix.
        if self.config.header_protection().is_some() && s4 < HEADER_PROTECTION_NONCE_LEN {
            return false;
        }

        // Only ever touch genuine transport datagrams; handshake and cookie
        // datagrams keep their configured S1/S2/S3 + H1/H2/H3 framing.
        let Some(classified) = PacketClassifier::from_config(&self.config).classify(datagram)
        else {
            return false;
        };
        if classified.msg_size.is_some() || classified.padding != s4 {
            return false;
        }

        // Everything we may overwrite: the prefix (whose first bytes become
        // the short header) and, for header protection, the 16-byte header
        // right after it. Kept so a rejected craft can be rolled back to
        // the exact bytes awgtun produced.
        let backup_len = s4 + TRANSPORT_HEADER_LEN;
        let backup = datagram[..backup_len].to_vec();

        if !self.peers.contains_key(&endpoint) && self.peers.len() >= MAX_TRACKED_ENDPOINTS {
            // Endpoint roaming is bounded by the peer count in practice;
            // this only guards against unbounded growth from hostile
            // source addresses. Existing flows simply re-randomize.
            self.peers.clear();
        }
        let state = self
            .peers
            .entry(endpoint)
            .or_insert_with(new_peer_state);
        let dcid: [u8; MAX_DCID_LEN] = state.dcid;
        let packet_number = state.next_packet_number;

        encode_short_header(
            &mut datagram[..],
            &dcid[..dcid_len],
            packet_number,
            packet_number_len,
            spin_bit(packet_number),
        );

        if let Some(hp) = self.config.header_protection() {
            // The header is currently protected under the original prefix.
            // Unmask it with the old nonce, then mask it again under the
            // crafted prefix, so a stock peer derives the same cleartext
            // header from the first bytes on the wire.
            let mut clear_header = [0u8; TRANSPORT_HEADER_LEN];
            clear_header.copy_from_slice(&backup[s4..backup_len]);
            hp.apply(&backup[..s4], &mut clear_header);
            hp.apply(&datagram[..s4], &mut clear_header);
            datagram[s4..backup_len].copy_from_slice(&clear_header);
        }

        if peer_would_misclassify(datagram, &self.config) {
            datagram[..backup_len].copy_from_slice(&backup);
            return false;
        }

        if let Some(state) = self.peers.get_mut(&endpoint) {
            state.next_packet_number = state.next_packet_number.wrapping_add(1);
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use awgtun::amnezia::PaddingConfig;
    use awgtun::noise::{Tunn, TunnResult};
    use awgtun::x25519::{PublicKey, StaticSecret};

    #[test]
    fn short_header_layout_shrinks_dcid_below_13_and_skips_tiny_prefixes() {
        assert_eq!(short_header_layout(0), None);
        assert_eq!(short_header_layout(5), None);
        assert_eq!(short_header_layout(6), Some((1, 4)));
        assert_eq!(short_header_layout(9), Some((4, 4)));
        assert_eq!(short_header_layout(12), Some((7, 4)));
        assert_eq!(short_header_layout(13), Some((8, 4)));
        assert_eq!(short_header_layout(27), Some((8, 4)));
    }

    #[test]
    fn encode_short_header_matches_rfc9000_17_3_layout() {
        let dcid = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let mut buf = [0u8; 16];

        let len = encode_short_header(&mut buf, &dcid, 0x0102_0304, 4, false);
        assert_eq!(len, 13);
        // 0 | 1 | spin 0 | reserved 00 | key phase 0 | PN length 4-1 = 0x43.
        assert_eq!(buf[0], 0x43);
        assert_eq!(&buf[1..9], &dcid);
        assert_eq!(&buf[9..13], &[1, 2, 3, 4]);

        let len = encode_short_header(&mut buf, &dcid, 0x0102_0304, 4, true);
        assert_eq!(len, 13);
        assert_eq!(buf[0], 0x63, "spin bit is 0x20 in the first byte");

        // Truncated encoding keeps the low bytes, big-endian.
        let len = encode_short_header(&mut buf, &dcid[..4], 0xaabb_ccdd, 2, false);
        assert_eq!(len, 7);
        assert_eq!(buf[0], 0x41, "PN length 2-1 = 1 in the low two bits");
        assert_eq!(&buf[5..7], &[0xcc, 0xdd]);
    }

    #[test]
    fn padding_adaptation_injects_only_when_no_padding_mechanism_is_set() {
        let mut config = Amnezia3Config::default();
        adapt_transport_padding(&mut config);
        assert_eq!(
            config.content_padding_addition,
            U32Range::new(0, INJECTED_CONTENT_PADDING_MAX).ok()
        );

        // An explicit range (the opt-out knob) always wins.
        let mut configured = Amnezia3Config::default();
        configured.content_padding_addition = Some(U32Range::single(7));
        adapt_transport_padding(&mut configured);
        assert_eq!(
            configured.content_padding_addition,
            Some(U32Range::single(7))
        );

        // Random trailers already randomize transport content length.
        let mut trailers = Amnezia3Config::default();
        trailers.random_trailers = true;
        adapt_transport_padding(&mut trailers);
        assert_eq!(trailers.content_padding_addition, None);
    }

    fn test_config(header_protection: bool) -> Amnezia3Config {
        let mut config = Amnezia3Config::default();
        config.paddings = PaddingConfig::new(20, 24, 16, 20).expect("valid paddings");
        config.header_protection_key = header_protection.then_some([0x42; 32]);
        config
    }

    /// Builds an established client/server `awgtun` pair under `config` and
    /// hands the server to the caller as the stock-AWG reference peer: it
    /// knows nothing about the mimicry.
    fn established_pair(config: &Amnezia3Config) -> (Tunn, Tunn) {
        let client_private = StaticSecret::random();
        let client_public = PublicKey::from(&client_private);
        let server_private = StaticSecret::random();
        let server_public = PublicKey::from(&server_private);

        let mut client = Tunn::new_with_amnezia3(
            client_private,
            server_public.clone(),
            None,
            None,
            1,
            None,
            config.clone(),
        )
        .expect("valid client config");
        let mut server = Tunn::new_with_amnezia3(
            server_private,
            client_public,
            None,
            None,
            2,
            None,
            config.clone(),
        )
        .expect("valid server config");

        let mut dst = vec![0u8; 2048];
        let init = match client.format_handshake_initiation(&mut dst, false) {
            TunnResult::WriteToNetwork(packet) => packet.to_vec(),
            other => panic!("expected handshake initiation, got {other:?}"),
        };
        let response = match server.decapsulate(None, &init, &mut dst) {
            TunnResult::WriteToNetwork(packet) => packet.to_vec(),
            other => panic!("expected handshake response, got {other:?}"),
        };
        let keepalive = match client.decapsulate(None, &response, &mut dst) {
            TunnResult::WriteToNetwork(packet) => packet.to_vec(),
            other => panic!("expected keepalive, got {other:?}"),
        };
        assert!(matches!(
            server.decapsulate(None, &keepalive, &mut dst),
            TunnResult::Done
        ));
        (client, server)
    }

    fn inner_ipv4_packet() -> Vec<u8> {
        // Minimal IPv4/UDP packet: 20-byte IP header + 8-byte UDP header.
        let mut packet = vec![0u8; 32];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&32u16.to_be_bytes());
        packet[8] = 64;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&[10, 0, 0, 2]);
        packet[16..20].copy_from_slice(&[10, 0, 0, 1]);
        packet[20..22].copy_from_slice(&40000u16.to_be_bytes());
        packet[22..24].copy_from_slice(&53u16.to_be_bytes());
        packet[24..26].copy_from_slice(&12u16.to_be_bytes());
        packet
    }

    fn encapsulate_inner(client: &mut Tunn, inner: &[u8]) -> Vec<u8> {
        let mut dst = vec![0u8; 2048];
        match client.encapsulate(inner, &mut dst) {
            TunnResult::WriteToNetwork(packet) => packet.to_vec(),
            other => panic!("expected a transport datagram, got {other:?}"),
        }
    }

    fn assert_stock_server_recovers(server: &mut Tunn, datagram: &[u8], inner: &[u8]) {
        let mut dst = vec![0u8; 2048];
        match server.decapsulate(None, datagram, &mut dst) {
            TunnResult::WriteToTunnelV4(packet, _) => assert_eq!(packet, inner),
            other => panic!("stock server rejected crafted datagram: {other:?}"),
        }
    }

    fn run_mimicked_exchange(header_protection: bool) {
        let config = test_config(header_protection);
        let (mut client, mut server) = established_pair(&config);
        let endpoint: SocketAddr = "203.0.113.10:51820".parse().unwrap();
        let mut mimicry = QuicMimicry::new(config.clone());
        let s4 = config.paddings.s4 as usize;
        let inner = inner_ipv4_packet();

        let mut wires = Vec::new();
        for _ in 0..3 {
            wires.push(encapsulate_inner(&mut client, &inner));
        }

        let mut applied = 0usize;
        let mut dcids = Vec::new();
        let mut packet_numbers = Vec::new();
        for wire in &mut wires {
            let len_before = wire.len();
            if mimicry.apply(endpoint, wire) {
                applied += 1;
                assert_eq!(wire.len(), len_before, "mimicry must not change length");
                // QUIC Short Header invariants on the wire.
                assert_eq!(wire[0] & 0xc0, 0x40, "header form 0 + fixed bit 1");
                assert_eq!(wire[0] & 0x03, 3, "packet number length 4");
                dcids.push(wire[1..9].to_vec());
                packet_numbers
                    .push(u32::from_be_bytes(wire[9..13].try_into().unwrap()));
            }
            // Whether crafted or rolled back, a stock AWG peer must accept
            // the datagram and recover the exact inner packet.
            assert_stock_server_recovers(&mut server, wire, &inner);
            let classified = PacketClassifier::from_config(&config)
                .classify(wire)
                .expect("datagram must still classify");
            assert_eq!(classified.padding, s4);
            assert_eq!(classified.msg_size, None, "must stay a transport packet");
        }

        assert!(applied >= 1, "mimicry should apply to transport datagrams");
        assert!(
            dcids.windows(2).all(|pair| pair[0] == pair[1]),
            "DCID must be stable per endpoint"
        );
        assert!(
            packet_numbers.windows(2).all(|pair| pair[1] == pair[0].wrapping_add(1)),
            "packet numbers must increase by one per applied datagram"
        );

        // A handshake initiation must never be rewritten.
        let mut dst = vec![0u8; 2048];
        let mut fresh_client = Tunn::new_with_amnezia3(
            StaticSecret::random(),
            PublicKey::from(&StaticSecret::random()),
            None,
            None,
            9,
            None,
            config.clone(),
        )
        .expect("valid client config");
        let init = match fresh_client.format_handshake_initiation(&mut dst, false) {
            TunnResult::WriteToNetwork(packet) => packet.to_vec(),
            other => panic!("expected handshake initiation, got {other:?}"),
        };
        let mut crafted = init.clone();
        assert!(
            !mimicry.apply(endpoint, &mut crafted),
            "handshake datagrams are out of scope for short-header mimicry"
        );
        assert_eq!(crafted, init);
    }

    #[test]
    fn short_header_mimicry_is_accepted_by_a_stock_awg_peer() {
        run_mimicked_exchange(false);
    }

    #[test]
    fn short_header_mimicry_survives_awg_header_protection() {
        run_mimicked_exchange(true);
    }

    #[test]
    fn mimicry_skips_datagrams_when_s4_prefix_is_too_short() {
        let mut config = test_config(false);
        config.paddings = PaddingConfig::new(0, 0, 0, 4).expect("valid paddings");
        let (mut client, mut server) = established_pair(&config);
        let endpoint: SocketAddr = "203.0.113.10:51820".parse().unwrap();
        let mut mimicry = QuicMimicry::new(config.clone());
        let inner = inner_ipv4_packet();

        let mut wire = encapsulate_inner(&mut client, &inner);
        let original = wire.clone();
        assert!(!mimicry.apply(endpoint, &mut wire));
        assert_eq!(wire, original, "too-short S4 must be a strict no-op");
        assert_stock_server_recovers(&mut server, &wire, &inner);
    }

    #[test]
    fn content_padding_injection_keeps_stock_peer_compatible() {
        // The adapted (client) side pads inside the AEAD envelope; the
        // unadapted stock server config must still decrypt every packet
        // and recover the exact inner packet via its length field.
        let stock_config = test_config(false);
        let mut adapted_config = stock_config.clone();
        adapt_transport_padding(&mut adapted_config);
        assert!(adapted_config.content_padding_addition.is_some());

        let client_private = StaticSecret::random();
        let client_public = PublicKey::from(&client_private);
        let server_private = StaticSecret::random();
        let server_public = PublicKey::from(&server_private);
        let mut client = Tunn::new_with_amnezia3(
            client_private,
            server_public,
            None,
            None,
            1,
            None,
            adapted_config,
        )
        .expect("valid adapted client config");
        let mut server = Tunn::new_with_amnezia3(
            server_private,
            client_public,
            None,
            None,
            2,
            None,
            stock_config,
        )
        .expect("valid stock server config");

        let mut dst = vec![0u8; 2048];
        let init = match client.format_handshake_initiation(&mut dst, false) {
            TunnResult::WriteToNetwork(packet) => packet.to_vec(),
            other => panic!("expected handshake initiation, got {other:?}"),
        };
        let response = match server.decapsulate(None, &init, &mut dst) {
            TunnResult::WriteToNetwork(packet) => packet.to_vec(),
            other => panic!("expected handshake response, got {other:?}"),
        };
        let keepalive = match client.decapsulate(None, &response, &mut dst) {
            TunnResult::WriteToNetwork(packet) => packet.to_vec(),
            other => panic!("expected keepalive, got {other:?}"),
        };
        assert!(matches!(
            server.decapsulate(None, &keepalive, &mut dst),
            TunnResult::Done
        ));

        let inner = inner_ipv4_packet();
        for _ in 0..16 {
            let wire = encapsulate_inner(&mut client, &inner);
            assert_stock_server_recovers(&mut server, &wire, &inner);
        }
    }
}
