//! WPACK: QPACK-like compression of TUN IP packets, inside WireGuard.
//!
//! WireGuard ciphertext is incompressible by definition, so WPACK sits
//! where the plaintext is: between the TUN device and `Tunn::encapsulate`.
//! It compresses the part of an IP packet that repeats — the L3/L4 header
//! fields of a flow — and passes the payload through literally, exactly as
//! HTTP/3 DATA frames carry bodies that HEADERS compression never touches.
//! A bulk packet saves only its header (~40 B per 1400 B), but the packets
//! that dominate count in real tunnels — TCP ACKs, DNS, QUIC ACKs, VoIP —
//! are mostly header, and there WPACK shrinks 40–80 B packets to a handful.
//!
//! ## Mapping to QPACK (RFC 9204)
//!
//! - **Field lines → header fields.** A QPACK field line is a name/value
//!   pair; a WPACK "field line" is one stable IP header field (source,
//!   destination, protocol, ports, …). The stable fields of a packet are
//!   its template; the volatile fields (IP id/TTL, TCP seq/ack/flags/
//!   window, checksums) cannot repeat even within one flow, so they travel
//!   as a small literal delta — the analogue of a literal field line.
//! - **Static table → [`STATIC_TABLE`].** Common (protocol, destination
//!   port) pairs with predefined entries, indexed from 0 as in QPACK.
//!   A packet whose stable fields differ from the static entry only in
//!   addresses/ports uses the *literal-with-name-reference* representation
//!   (RFC 9204 §4.5.4): `STATIC_REF` here.
//! - **Dynamic table → per-peer FIFO table.** Entries are the stable-field
//!   templates of recent flows, addressed by absolute index (the first
//!   insert is 1) and referenced by relative index from the newest entry
//!   (RFC 9204 §3.2.6). Entry size is `len(name) + len(value) + 32`
//!   adapted to `stable_len + 32` bytes of capacity accounting (§3.2.1),
//!   evicted oldest-first when over capacity.
//! - **Prefixed integers** (RFC 7541 §5.1, reused by RFC 9204 §4.1.1)
//!   encode the representation tag's primary value: relative index for
//!   indexed lines, static index, or literal length.
//! - **Required Insert Count** (§4.5.1.1) becomes the frame's insert
//!   count: the encoder's total inserts so far, letting the decoder turn
//!   a relative index into an absolute one without any shared counter.
//!
//! Two adaptations are forced by the transport. QPACK assumes a reliable,
//! ordered encoder stream, so a decoder may *block* a stream until inserts
//! arrive (§2.1 blocked streams). WPACK runs over lossy UDP/WireGuard: a
//! packet referencing a lost insert is simply dropped (the same loss the
//! underlay already causes; TCP/QUIC above retransmit), and the encoder
//! re-literals an entry after a bounded number of indexed uses so a lost
//! insert stops costing packets quickly. Huffman coding (RFC 7541
//! Appendix B) is not ported: IP header fields are fixed-width binary,
//! where Huffman gains nothing and only adds a 257-symbol table.
//!
//! Both ends must enable WPACK (same requirement as AmneziaWG's own
//! parameters); a stock peer would deliver WPACK frames to its TUN as
//! garbage. Frames that cannot be compressed — unparseable or fragmented
//! packets, or any packet whose compressed form is not smaller — travel
//! as `RAW`, so WPACK never makes a packet meaningfully larger beyond its
//! own framing bytes and never splits headers it does not understand.

use crate::hydra::{decode_varint, encode_varint};
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

// Representation tags in the top two bits of the first byte.
const REP_INDEXED: u8 = 0b00 << 6;
const REP_LITERAL_INSERT: u8 = 0b01 << 6;
const REP_LITERAL_NO_INSERT: u8 = 0b10 << 6;
const REP_STATIC_REF: u8 = 0b11 << 6;
/// First byte 0xFF escapes every representation: a verbatim packet follows.
/// Static indices are capped far below 63 so this byte is unambiguous.
const RAW_FRAME: u8 = 0xff;

/// Dynamic-table capacity in accounted bytes (entry = stable_len + 32).
const DYNAMIC_CAPACITY: usize = 4096;
/// An entry is referenced by relative index only within this many inserts
/// of the newest entry (the blocked-streams bound, adapted).
const MAX_REFERENCE_AGE: u64 = 128;
/// After this many indexed uses the encoder re-literals the entry, bounding
/// how long a lost insert can cause drops at the decoder.
const REFRESH_AFTER_USES: u32 = 64;

const PROTO_TCP: u8 = 6;
const PROTO_UDP: u8 = 17;
const PROTO_ICMP: u8 = 1;
const PROTO_ICMPV6: u8 = 58;

/// QPACK-style static table (RFC 9204 Appendix A analogue): the well-known
/// (protocol, destination port) pairs of tunnel traffic. Entries are
/// indexed from 0, as in QPACK (HPACK's 1-based indexing is not used).
#[derive(Clone, Copy)]
struct StaticEntry {
    family: u8,
    protocol: u8,
    dst_port: u16,
}

const STATIC_TABLE: &[StaticEntry] = &[
    StaticEntry { family: 4, protocol: PROTO_UDP, dst_port: 53 },  // DNS
    StaticEntry { family: 4, protocol: PROTO_TCP, dst_port: 443 }, // HTTPS
    StaticEntry { family: 4, protocol: PROTO_TCP, dst_port: 80 },  // HTTP
    StaticEntry { family: 4, protocol: PROTO_UDP, dst_port: 443 }, // QUIC
    StaticEntry { family: 6, protocol: PROTO_TCP, dst_port: 443 },
    StaticEntry { family: 6, protocol: PROTO_UDP, dst_port: 443 },
    StaticEntry { family: 4, protocol: PROTO_TCP, dst_port: 22 },  // SSH
    StaticEntry { family: 4, protocol: PROTO_UDP, dst_port: 123 }, // NTP
    StaticEntry { family: 6, protocol: PROTO_UDP, dst_port: 53 },
    StaticEntry { family: 4, protocol: PROTO_ICMP, dst_port: 0 },
    StaticEntry { family: 6, protocol: PROTO_ICMPV6, dst_port: 0 },
];

fn static_entry_for(family: u8, protocol: u8, dst_port: u16) -> Option<usize> {
    STATIC_TABLE
        .iter()
        .position(|entry| entry.family == family && entry.protocol == protocol && entry.dst_port == dst_port)
}

/// RFC 7541 §5.1 prefixed-integer encoding: `prefix_bits` low bits of the
/// first byte carry the value (with the flag bits above them preserved),
/// 0x80-continuation 7-bit groups follow for larger values.
fn put_prefixed_int(out: &mut Vec<u8>, flags: u8, prefix_bits: u32, value: u64) {
    let mask: u64 = (1u64 << prefix_bits) - 1;
    if value < mask {
        out.push(flags | value as u8);
        return;
    }
    out.push(flags | mask as u8);
    let mut rest = value - mask;
    loop {
        let mut byte = (rest % 128) as u8;
        rest /= 128;
        if rest > 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if rest == 0 {
            break;
        }
    }
}

/// Inverse of [`put_prefixed_int`]; `input[*offset]` must be the first byte.
fn get_prefixed_int(input: &[u8], offset: &mut usize, prefix_bits: u32) -> Option<u64> {
    let mask: u64 = (1u64 << prefix_bits) - 1;
    let first = *input.get(*offset)?;
    *offset += 1;
    let mut value = u64::from(first) & mask;
    if value < mask {
        return Some(value);
    }
    let mut shift = 0u32;
    loop {
        let byte = *input.get(*offset)?;
        *offset += 1;
        value = value.checked_add(u64::from(byte & 0x7f).checked_shl(shift)?)?;
        shift += 7;
        if byte & 0x80 == 0 {
            return Some(value);
        }
        if shift > 57 {
            return None;
        }
    }
}

/// RFC 1071 one's-complement checksum over `data` (odd tail zero-padded).
pub(crate) fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    if let [last] = chunks.remainder() {
        sum += u32::from(*last) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn transport_checksum(
    src: &[u8],
    dst: &[u8],
    protocol: u8,
    upper: &[u8],
) -> u16 {
    // Pseudo-header (RFC 1071 §3.1 / RFC 8200 §8.1): addresses, upper-layer
    // length, and the protocol/next-header values. `upper` must already
    // have its checksum field zeroed.
    let mut pseudo = Vec::with_capacity(src.len() + dst.len() + 8);
    pseudo.extend_from_slice(src);
    pseudo.extend_from_slice(dst);
    if src.len() == 4 {
        pseudo.push(0);
        pseudo.push(protocol);
        pseudo.extend_from_slice(&(upper.len() as u16).to_be_bytes());
    } else {
        pseudo.extend_from_slice(&(upper.len() as u32).to_be_bytes());
        pseudo.extend_from_slice(&[0, 0, 0, protocol]);
    }
    let mut sum_data = pseudo;
    sum_data.extend_from_slice(upper);
    let checksum = internet_checksum(&sum_data);
    // A computed zero checksum is transmitted as all-ones (RFC 768 §3).
    if checksum == 0 {
        0xffff
    } else {
        checksum
    }
}

/// Parsed view of one TUN packet, split into the parts WPACK stores,
/// references and replays. `stable` is the dictionary key;
/// `volatile` + `ext` + payload reconstruct the original byte-for-byte.
struct ParsedIp<'a> {
    family: u8,
    protocol: u8,
    stable: Vec<u8>,
    volatile: Vec<u8>,
    /// TCP options (header bytes past the fixed 20), empty otherwise.
    ext: &'a [u8],
    payload: &'a [u8],
}

fn parse_ip(packet: &[u8]) -> Option<ParsedIp<'_>> {
    match packet.first()? >> 4 {
        4 => parse_ipv4(packet),
        6 => parse_ipv6(packet),
        _ => None,
    }
}

fn parse_l4<'a>(
    packet: &'a [u8],
    ip_header_len: usize,
    protocol: u8,
    volatile: &mut Vec<u8>,
) -> Option<(u16, u16, &'a [u8], &'a [u8])> {
    // Returns (sport, dport, ext, payload) appending the per-packet
    // volatile L4 fields to `volatile`.
    let l4 = packet.get(ip_header_len..)?;
    match protocol {
        PROTO_TCP => {
            let header = l4.get(..20)?;
            let tcp_len = (header[12] >> 4) as usize * 4;
            if !(20..=60).contains(&tcp_len) || l4.len() < tcp_len {
                return None;
            }
            volatile.extend_from_slice(&header[4..16]); // seq..window
            volatile.extend_from_slice(&header[18..20]); // urgent pointer
            let sport = u16::from_be_bytes([header[0], header[1]]);
            let dport = u16::from_be_bytes([header[2], header[3]]);
            Some((sport, dport, &l4[20..tcp_len], &l4[tcp_len..]))
        }
        PROTO_UDP => {
            let header = l4.get(..8)?;
            let udp_len = u16::from_be_bytes([header[4], header[5]]) as usize;
            if udp_len != l4.len() {
                return None;
            }
            // Zero-checksum is legal IPv4 UDP and must survive the trip.
            volatile.push(u8::from(header[6] == 0 && header[7] == 0));
            let sport = u16::from_be_bytes([header[0], header[1]]);
            let dport = u16::from_be_bytes([header[2], header[3]]);
            Some((sport, dport, &[], &l4[8..]))
        }
        PROTO_ICMP | PROTO_ICMPV6 => {
            let header = l4.get(..8)?;
            volatile.extend_from_slice(header);
            Some((0, 0, &[], &l4[8..]))
        }
        // Unknown protocol (or IPv6 extension chain): the rest of the
        // packet is opaque payload — IP header only is compressed.
        _ => Some((0, 0, &[], l4)),
    }
}

fn parse_ipv4(packet: &[u8]) -> Option<ParsedIp<'_>> {
    if packet.len() < 20 {
        return None;
    }
    let ihl = (packet[0] & 0x0f) as usize * 4;
    // IP options (IHL > 5) and non-first fragments (no L4 header present)
    // fall back to RAW: rare on a TUN, not worth template state.
    let frag = u16::from_be_bytes([packet[6], packet[7]]);
    let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if ihl != 20 || total_len != packet.len() || frag & 0x1fff != 0 {
        return None;
    }
    let protocol = packet[9];
    let mut volatile = vec![packet[4], packet[5], packet[6], packet[7], packet[8]];
    let (sport, dport, ext, payload) = parse_l4(packet, ihl, protocol, &mut volatile)?;
    let mut stable = Vec::with_capacity(15);
    stable.extend_from_slice(&packet[0..2]); // version/IHL byte + TOS
    stable.extend_from_slice(&packet[12..20]); // src + dst
    stable.push(protocol);
    stable.extend_from_slice(&sport.to_be_bytes());
    stable.extend_from_slice(&dport.to_be_bytes());
    Some(ParsedIp {
        family: 4,
        protocol,
        stable,
        volatile,
        ext,
        payload,
    })
}

fn parse_ipv6(packet: &[u8]) -> Option<ParsedIp<'_>> {
    if packet.len() < 40 {
        return None;
    }
    let payload_len = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    if payload_len != packet.len() - 40 || payload_len > u16::MAX as usize {
        return None;
    }
    let protocol = packet[6];
    let mut volatile = vec![packet[7]]; // hop limit
    let (sport, dport, ext, payload) = parse_l4(packet, 40, protocol, &mut volatile)?;
    let mut stable = Vec::with_capacity(41);
    stable.extend_from_slice(&packet[0..4]); // version/TC/flow label
    stable.extend_from_slice(&packet[8..40]); // src + dst
    stable.push(protocol);
    stable.extend_from_slice(&sport.to_be_bytes());
    stable.extend_from_slice(&dport.to_be_bytes());
    Some(ParsedIp {
        family: 6,
        protocol,
        stable,
        volatile,
        ext,
        payload,
    })
}

/// Source address of a (reconstructed) IP packet, for the engine's
/// AllowedIPs check after WPACK decoding.
pub(crate) fn packet_source_address(packet: &[u8]) -> Option<IpAddr> {
    match packet.first()? >> 4 {
        4 if packet.len() >= 16 => Some(IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&packet[12..16]).ok()?))),
        6 if packet.len() >= 24 => Some(IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).ok()?))),
        _ => None,
    }
}

fn volatile_len(family: u8, protocol: u8) -> usize {
    let base = if family == 4 { 5 } else { 1 };
    base + match protocol {
        PROTO_TCP => 14,
        PROTO_UDP => 1,
        PROTO_ICMP | PROTO_ICMPV6 => 8,
        _ => 0,
    }
}

fn raw_frame(packet: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(packet.len() + 4);
    frame.push(RAW_FRAME);
    encode_varint(&mut frame, packet.len() as u64);
    frame.extend_from_slice(packet);
    frame
}

#[derive(Default, Clone, Copy)]
pub(crate) struct WpackStats {
    pub indexed: u64,
    pub static_ref: u64,
    pub literal_insert: u64,
    pub raw: u64,
    pub dropped_missing_entry: u64,
    pub dropped_corrupt: u64,
}

/// WPACK encoder: one per peer (the dynamic table is per-connection state,
/// exactly as QPACK's is per HTTP/3 connection).
#[derive(Default)]
pub(crate) struct WpackEncoder {
    by_key: HashMap<Vec<u8>, u64>,
    by_abs: BTreeMap<u64, Vec<u8>>,
    uses: HashMap<u64, u32>,
    total_bytes: usize,
    /// Next absolute index to assign (first insert is 1).
    next_abs: u64,
    pub stats: WpackStats,
}

impl WpackEncoder {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    fn commit_insert(&mut self, stable: &[u8]) -> u64 {
        let abs = if self.next_abs == 0 { 1 } else { self.next_abs };
        self.next_abs = abs + 1;
        let cost = stable.len() + 32;
        self.by_abs.insert(abs, stable.to_vec());
        self.by_key.insert(stable.to_vec(), abs);
        self.uses.insert(abs, 0);
        self.total_bytes += cost;
        while self.total_bytes > DYNAMIC_CAPACITY && self.by_abs.len() > 1 {
            let oldest = *self.by_abs.keys().next().expect("non-empty");
            if let Some(evicted) = self.by_abs.remove(&oldest) {
                self.total_bytes -= evicted.len() + 32;
                if self.by_key.get(&evicted) == Some(&oldest) {
                    self.by_key.remove(&evicted);
                }
                self.uses.remove(&oldest);
            }
        }
        abs
    }

    /// Remainder literal for a STATIC_REF frame: the stable fields the
    /// static entry does not supply (the name-reference analogue).
    fn static_remainder(parsed: &ParsedIp<'_>) -> Vec<u8> {
        let stable = &parsed.stable;
        let mut remainder = Vec::new();
        if parsed.family == 4 {
            remainder.push(stable[1]); // TOS
            remainder.extend_from_slice(&stable[2..10]); // src + dst
            remainder.extend_from_slice(&stable[11..13]); // sport
        } else {
            remainder.extend_from_slice(&stable[0..4]); // flow label
            remainder.extend_from_slice(&stable[4..36]); // src + dst
            remainder.extend_from_slice(&stable[37..39]); // sport
        }
        remainder
    }

    fn append_body(frame: &mut Vec<u8>, parsed: &ParsedIp<'_>) {
        encode_varint(frame, parsed.volatile.len() as u64);
        frame.extend_from_slice(&parsed.volatile);
        encode_varint(frame, parsed.ext.len() as u64);
        frame.extend_from_slice(parsed.ext);
        encode_varint(frame, parsed.payload.len() as u64);
        frame.extend_from_slice(parsed.payload);
    }

    pub(crate) fn encode(&mut self, packet: &[u8]) -> Vec<u8> {
        let Some(parsed) = parse_ip(packet) else {
            self.stats.raw += 1;
            return raw_frame(packet);
        };
        // Try an indexed reference within the age bound and before the
        // refresh deadline (see the module docs on loss adaptation).
        if let Some(&abs) = self.by_key.get(&parsed.stable) {
            let newest = self.next_abs.saturating_sub(1);
            let age_ok = newest.saturating_sub(abs) < MAX_REFERENCE_AGE;
            let fresh = self.uses.get(&abs).copied().unwrap_or(0) < REFRESH_AFTER_USES;
            if age_ok && fresh && self.by_abs.contains_key(&abs) {
                let relative = newest - abs;
                let mut frame = Vec::new();
                put_prefixed_int(&mut frame, REP_INDEXED, 6, relative);
                encode_varint(&mut frame, newest);
                Self::append_body(&mut frame, &parsed);
                if frame.len() < packet.len() {
                    self.stats.indexed += 1;
                    *self.uses.entry(abs).or_insert(0) += 1;
                    return frame;
                }
                self.stats.raw += 1;
                return raw_frame(packet);
            }
        }
        // Literal paths: build with the would-be insert count, and only
        // commit the insert when the frame actually wins — a RAW fallback
        // must not leave the decoder's table silently behind ours.
        let insert_count = if self.next_abs == 0 { 1 } else { self.next_abs }; // abs the insert will receive
        let mut frame = Vec::new();
        let is_static = static_entry_for(parsed.family, parsed.protocol, sport_dport(&parsed.stable).1);
        match is_static {
            Some(index) => {
                put_prefixed_int(&mut frame, REP_STATIC_REF, 6, index as u64);
                encode_varint(&mut frame, insert_count);
                frame.extend_from_slice(&Self::static_remainder(&parsed));
                Self::append_body(&mut frame, &parsed);
            }
            None => {
                put_prefixed_int(&mut frame, REP_LITERAL_INSERT, 6, parsed.stable.len() as u64);
                encode_varint(&mut frame, insert_count);
                frame.extend_from_slice(&parsed.stable);
                Self::append_body(&mut frame, &parsed);
            }
        }
        if frame.len() >= packet.len() {
            self.stats.raw += 1;
            return raw_frame(packet);
        }
        self.commit_insert(&parsed.stable);
        if is_static.is_some() {
            self.stats.static_ref += 1;
        } else {
            self.stats.literal_insert += 1;
        }
        frame
    }
}

fn sport_dport(stable: &[u8]) -> (u16, u16) {
    match stable.len() {
        15 => (
            u16::from_be_bytes([stable[11], stable[12]]),
            u16::from_be_bytes([stable[13], stable[14]]),
        ),
        41 => (
            u16::from_be_bytes([stable[37], stable[38]]),
            u16::from_be_bytes([stable[39], stable[40]]),
        ),
        _ => (0, 0),
    }
}

/// WPACK decoder: mirrors the encoder's dynamic table from the insert
/// stream itself, so no capacity eviction message is ever needed.
#[derive(Default)]
pub(crate) struct WpackDecoder {
    by_abs: BTreeMap<u64, Vec<u8>>,
    total_bytes: usize,
    pub stats: WpackStats,
}

impl WpackDecoder {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    fn decoder_insert(&mut self, stable: Vec<u8>, abs: u64) {
        if abs == 0 || self.by_abs.contains_key(&abs) {
            return;
        }
        self.total_bytes += stable.len() + 32;
        self.by_abs.insert(abs, stable);
        while self.total_bytes > DYNAMIC_CAPACITY && self.by_abs.len() > 1 {
            let oldest = *self.by_abs.keys().next().expect("non-empty");
            if let Some(evicted) = self.by_abs.remove(&oldest) {
                self.total_bytes -= evicted.len() + 32;
            }
        }
    }

    pub(crate) fn decode(&mut self, frame: &[u8]) -> Option<Vec<u8>> {
        let first = *frame.first()?;
        if first == RAW_FRAME {
            let mut cursor = 1;
            let len = decode_varint(frame, &mut cursor)? as usize;
            let packet = frame.get(cursor..cursor + len)?;
            if cursor + len != frame.len() {
                self.stats.dropped_corrupt += 1;
                return None;
            }
            self.stats.raw += 1;
            return Some(packet.to_vec());
        }
        let representation = first & 0xc0;
        let mut cursor = 0;
        let primary = get_prefixed_int(frame, &mut cursor, 6)?;
        let insert_count = decode_varint(frame, &mut cursor)?;

        let stable: Vec<u8> = match representation {
            REP_INDEXED => {
                let abs = insert_count.checked_sub(primary)?;
                if abs == 0 {
                    self.stats.dropped_missing_entry += 1;
                    return None;
                }
                match self.by_abs.get(&abs) {
                    Some(stable) => {
                        self.stats.indexed += 1;
                        stable.clone()
                    }
                    None => {
                        // The insert literal was lost on the wire: drop this
                        // packet (the loss the underlay already caused) and
                        // let the encoder's refresh deadline heal the table.
                        self.stats.dropped_missing_entry += 1;
                        return None;
                    }
                }
            }
            REP_STATIC_REF => {
                let entry = *STATIC_TABLE.get(primary as usize)?;
                let remainder_len = if entry.family == 4 { 11 } else { 38 };
                let remainder = frame.get(cursor..cursor + remainder_len)?;
                cursor += remainder_len;
                let stable = build_stable_from_static(entry, remainder);
                self.decoder_insert(stable.clone(), insert_count);
                self.stats.static_ref += 1;
                stable
            }
            REP_LITERAL_INSERT | REP_LITERAL_NO_INSERT => {
                let len = primary as usize;
                if len != 15 && len != 41 {
                    self.stats.dropped_corrupt += 1;
                    return None;
                }
                let stable = frame.get(cursor..cursor + len)?.to_vec();
                cursor += len;
                if representation == REP_LITERAL_INSERT {
                    self.decoder_insert(stable.clone(), insert_count);
                    self.stats.literal_insert += 1;
                }
                stable
            }
            _ => unreachable!("top two bits are the representation"),
        };

        let volatile_len = decode_varint(frame, &mut cursor)? as usize;
        let volatile = frame.get(cursor..cursor + volatile_len)?;
        cursor += volatile_len;
        let ext_len = decode_varint(frame, &mut cursor)? as usize;
        let ext = frame.get(cursor..cursor + ext_len)?;
        cursor += ext_len;
        let payload_len = decode_varint(frame, &mut cursor)? as usize;
        let payload = frame.get(cursor..cursor + payload_len)?;
        cursor += payload_len;
        if cursor != frame.len() {
            self.stats.dropped_corrupt += 1;
            return None;
        }
        let packet = reconstruct(&stable, volatile, ext, payload);
        if packet.is_none() {
            self.stats.dropped_corrupt += 1;
        }
        packet
    }
}


fn build_stable_from_static(entry: StaticEntry, remainder: &[u8]) -> Vec<u8> {
    let mut stable = Vec::new();
    if entry.family == 4 {
        stable.push(0x45);
        stable.push(remainder[0]); // TOS
        stable.extend_from_slice(&remainder[1..9]); // src + dst
    } else {
        stable.extend_from_slice(&remainder[0..4]); // flow label
        stable.extend_from_slice(&remainder[4..36]); // src + dst
    }
    stable.push(entry.protocol);
    let sport = if entry.family == 4 {
        [remainder[9], remainder[10]]
    } else {
        [remainder[36], remainder[37]]
    };
    stable.extend_from_slice(&sport);
    stable.extend_from_slice(&entry.dst_port.to_be_bytes());
    stable
}

fn reconstruct(stable: &[u8], volatile: &[u8], ext: &[u8], payload: &[u8]) -> Option<Vec<u8>> {
    let family = stable.first()? >> 4;
    let expected_stable = match family {
        4 => 15,
        6 => 41,
        _ => return None,
    };
    if stable.len() != expected_stable {
        return None;
    }
    let protocol = if family == 4 {
        stable[10]
    } else {
        stable[36]
    };
    if volatile.len() != volatile_len(family, protocol) {
        return None;
    }
    let (sport, dport) = sport_dport(stable);
    let base = if family == 4 { 5 } else { 1 };
    let rest = &volatile[base..];
    let l4_header_len = match protocol {
        PROTO_TCP => 20 + ext.len(),
        PROTO_UDP => 8,
        PROTO_ICMP | PROTO_ICMPV6 => 8,
        _ => 0,
    };
    if protocol == PROTO_TCP && !(20..=60).contains(&l4_header_len) {
        return None;
    }
    if protocol != PROTO_TCP && !ext.is_empty() {
        return None;
    }
    if protocol == PROTO_TCP && (rest[8] >> 4) as usize * 4 != l4_header_len {
        return None;
    }
    let ip_header_len = if family == 4 { 20 } else { 40 };
    let total_len = ip_header_len + l4_header_len + payload.len();
    if family == 4 && total_len > u16::MAX as usize {
        return None;
    }
    if family == 6 && l4_header_len + payload.len() > u16::MAX as usize {
        return None;
    }

    let mut out = Vec::with_capacity(total_len);
    if family == 4 {
        out.extend_from_slice(&stable[0..2]);
        out.extend_from_slice(&(total_len as u16).to_be_bytes());
        out.extend_from_slice(&volatile[0..5]); // id, flags/frag, TTL
        out.push(protocol);
        out.extend_from_slice(&[0, 0]); // header checksum placeholder
        out.extend_from_slice(&stable[2..10]); // src + dst
    } else {
        out.extend_from_slice(&stable[0..4]);
        out.extend_from_slice(&((l4_header_len + payload.len()) as u16).to_be_bytes());
        out.push(protocol);
        out.push(volatile[0]); // hop limit
        out.extend_from_slice(&stable[4..36]); // src + dst
    }

    match protocol {
        PROTO_TCP => {
            out.extend_from_slice(&sport.to_be_bytes());
            out.extend_from_slice(&dport.to_be_bytes());
            out.extend_from_slice(&rest[0..12]); // seq, ack, offset, flags, window
            out.extend_from_slice(&[0, 0]); // checksum placeholder
            out.extend_from_slice(&rest[12..14]); // urgent pointer
            out.extend_from_slice(ext);
        }
        PROTO_UDP => {
            out.extend_from_slice(&sport.to_be_bytes());
            out.extend_from_slice(&dport.to_be_bytes());
            out.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
            out.extend_from_slice(&[0, 0]); // checksum placeholder
        }
        PROTO_ICMP | PROTO_ICMPV6 => {
            out.extend_from_slice(&rest[0..2]); // type, code
            out.extend_from_slice(&[0, 0]); // checksum placeholder
            out.extend_from_slice(&rest[4..8]); // identifier/rest of header
        }
        _ => {}
    }
    out.extend_from_slice(payload);

    // Checksums are recomputed, never carried: they are pure functions of
    // the reconstructed packet (and the UDPv4 zero case is preserved).
    if family == 4 {
        let checksum = internet_checksum(&out[..20]);
        out[10..12].copy_from_slice(&checksum.to_be_bytes());
    }
    let l4_offset = ip_header_len;
    let (src, dst): (&[u8], &[u8]) = if family == 4 {
        (&stable[2..6], &stable[6..10])
    } else {
        (&stable[4..20], &stable[20..36])
    };
    match protocol {
        PROTO_TCP => {
            let checksum = transport_checksum(src, dst, protocol, &out[l4_offset..]);
            out[l4_offset + 16..l4_offset + 18].copy_from_slice(&checksum.to_be_bytes());
        }
        PROTO_UDP => {
            let zero_checksum = family == 4 && rest.first().copied().unwrap_or(0) != 0;
            if !zero_checksum {
                let checksum = transport_checksum(src, dst, protocol, &out[l4_offset..]);
                out[l4_offset + 6..l4_offset + 8].copy_from_slice(&checksum.to_be_bytes());
            }
        }
        PROTO_ICMP | PROTO_ICMPV6 => {
            let checksum = transport_checksum(src, dst, protocol, &out[l4_offset..]);
            out[l4_offset + 2..l4_offset + 4].copy_from_slice(&checksum.to_be_bytes());
        }
        _ => {}
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finish_ipv4(packet: &mut [u8]) {
        let checksum = internet_checksum(&packet[..20]);
        packet[10..12].copy_from_slice(&checksum.to_be_bytes());
    }

    fn finish_transport(packet: &mut [u8], l4_offset: usize, checksum_at: usize, protocol: u8) {
        let (src, dst): (Vec<u8>, Vec<u8>) = if packet[0] >> 4 == 4 {
            (packet[12..16].to_vec(), packet[16..20].to_vec())
        } else {
            (packet[8..24].to_vec(), packet[24..40].to_vec())
        };
        let checksum = transport_checksum(&src, &dst, protocol, &packet[l4_offset..]);
        packet[checksum_at..checksum_at + 2].copy_from_slice(&checksum.to_be_bytes());
    }

    fn tcp_packet(seq: u32, payload: &[u8]) -> Vec<u8> {
        let mut packet = vec![0u8; 40 + payload.len()];
        packet[0] = 0x45;
        let total_len = packet.len() as u16;
        packet[2..4].copy_from_slice(&total_len.to_be_bytes());
        packet[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
        packet[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF
        packet[8] = 64;
        packet[9] = PROTO_TCP;
        packet[12..16].copy_from_slice(&[10, 0, 0, 2]);
        packet[16..20].copy_from_slice(&[10, 0, 0, 1]);
        packet[20..22].copy_from_slice(&51_000u16.to_be_bytes());
        packet[22..24].copy_from_slice(&443u16.to_be_bytes());
        packet[24..28].copy_from_slice(&seq.to_be_bytes());
        packet[28..32].copy_from_slice(&77u32.to_be_bytes());
        packet[32] = 5 << 4;
        packet[33] = 0x18; // PSH+ACK
        packet[34..36].copy_from_slice(&64_000u16.to_be_bytes());
        packet[40..].copy_from_slice(payload);
        finish_ipv4(&mut packet);
        finish_transport(&mut packet, 20, 36, PROTO_TCP);
        packet
    }

    fn udp_packet(family: u8, sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        let (mut packet, l4) = if family == 4 {
            (vec![0u8; 28 + payload.len()], 20usize)
        } else {
            (vec![0u8; 48 + payload.len()], 40usize)
        };
        packet[0] = (family << 4) | if family == 4 { 5 } else { 0 };
        if family == 4 {
            let total_len = packet.len() as u16;
        packet[2..4].copy_from_slice(&total_len.to_be_bytes());
            packet[8] = 64;
            packet[9] = PROTO_UDP;
            packet[12..16].copy_from_slice(&[10, 0, 0, 2]);
            packet[16..20].copy_from_slice(&[10, 0, 0, 1]);
        } else {
            packet[4..6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
            packet[6] = PROTO_UDP;
            packet[7] = 64;
            packet[8..24].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0x20, 0x01, 0x0d, 0xb8, 0x20, 0x01, 0x0d, 0xb8, 0x20, 0x01, 0x0d, 0xb8]);
            packet[24..40].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0x20, 0x01, 0x0d, 0xb8, 0x20, 0x01, 0x0d, 0xb8, 0x20, 0x01, 0x0d, 0xb8]);
        }
        packet[l4..l4 + 2].copy_from_slice(&sport.to_be_bytes());
        packet[l4 + 2..l4 + 4].copy_from_slice(&dport.to_be_bytes());
        packet[l4 + 4..l4 + 6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        packet[l4 + 8..].copy_from_slice(payload);
        if family == 4 {
            finish_ipv4(&mut packet);
        }
        finish_transport(&mut packet, l4, l4 + 6, PROTO_UDP);
        packet
    }

    fn icmp_packet(id: u16, seq: u16, payload: &[u8]) -> Vec<u8> {
        let mut packet = vec![0u8; 28 + payload.len()];
        packet[0] = 0x45;
        let total_len = packet.len() as u16;
        packet[2..4].copy_from_slice(&total_len.to_be_bytes());
        packet[8] = 64;
        packet[9] = PROTO_ICMP;
        packet[12..16].copy_from_slice(&[10, 0, 0, 2]);
        packet[16..20].copy_from_slice(&[8, 8, 8, 8]);
        packet[20] = 8; // echo request
        packet[24..26].copy_from_slice(&id.to_be_bytes());
        packet[26..28].copy_from_slice(&seq.to_be_bytes());
        packet[28..].copy_from_slice(payload);
        finish_ipv4(&mut packet);
        finish_transport(&mut packet, 20, 22, PROTO_ICMP);
        packet
    }

    #[test]
    fn prefixed_integers_match_rfc7541_examples() {
        // RFC 7541 Appendix C.1: 10 with a 5-bit prefix is 0x0a;
        // 1337 with a 5-bit prefix is 1f 9a 0a.
        let mut out = Vec::new();
        put_prefixed_int(&mut out, 0, 5, 10);
        assert_eq!(out, vec![0x0a]);
        let mut out = Vec::new();
        put_prefixed_int(&mut out, 0, 5, 1337);
        assert_eq!(out, vec![0x1f, 0x9a, 0x0a]);
        // Round-trip under a representation flag, incl. the 6-bit tag size.
        for value in [0u64, 1, 62, 63, 64, 300, 4096, 1_000_000] {
            let mut encoded = Vec::new();
            put_prefixed_int(&mut encoded, REP_INDEXED, 6, value);
            let mut cursor = 0;
            assert_eq!(get_prefixed_int(&encoded, &mut cursor, 6), Some(value));
            assert_eq!(cursor, encoded.len());
        }
        assert_eq!(get_prefixed_int(&[0x3f], &mut 0, 6), None);
    }

    #[test]
    fn internet_checksum_matches_rfc1071_example() {
        // RFC 1071 §3 example: 00 01 f2 03 f4 f5 f6 f7 -> 0x220d.
        let data = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        assert_eq!(internet_checksum(&data), 0x220d);
    }

    #[test]
    fn tcp_flow_compresses_after_first_packet_and_roundtrips() {
        let mut encoder = WpackEncoder::new();
        let mut decoder = WpackDecoder::new();
        let mut first_len = 0;
        let mut seq = 1000u32;
        for round in 0..5 {
            let payload = vec![b'x'; 100 + round];
            let packet = tcp_packet(seq, &payload);
            seq += payload.len() as u32 + 7; // seq advances: template + delta
            let frame = encoder.encode(&packet);
            if round == 0 {
                first_len = frame.len();
                assert_eq!(encoder.stats.static_ref, 1, "443 is a static entry");
            }
            let restored = decoder.decode(&frame).expect("decode");
            assert_eq!(restored, packet, "round {round}");
            if round > 0 {
                assert!(
                    frame.len() < first_len,
                    "indexed frames must beat the first literal: {} < {}",
                    frame.len(),
                    first_len
                );
            }
        }
        assert!(encoder.stats.indexed >= 3);
        assert_eq!(decoder.stats.dropped_missing_entry, 0);
    }

    #[test]
    fn udp_dns_uses_static_entry_then_dynamic() {
        let mut encoder = WpackEncoder::new();
        let mut decoder = WpackDecoder::new();
        let query = udp_packet(4, 53_001, 53, b"\x12\x34query-bytes");
        let frame = encoder.encode(&query);
        assert_eq!(frame[0] & 0xc0, REP_STATIC_REF);
        assert_eq!(decoder.decode(&frame).unwrap(), query);
        let response_src = udp_packet(4, 53_001, 53, b"\x12\x34answer-bytes!");
        let frame = encoder.encode(&response_src);
        assert_eq!(frame[0] & 0xc0, REP_INDEXED);
        assert_eq!(decoder.decode(&frame).unwrap(), response_src);
    }

    #[test]
    fn ipv6_and_icmp_roundtrip() {
        let mut encoder = WpackEncoder::new();
        let mut decoder = WpackDecoder::new();
        for packet in [
            udp_packet(6, 4000, 443, b"quic-ish payload"),
            icmp_packet(0x4242, 7, b"ping-data"),
            icmp_packet(0x4242, 8, b"ping-data-2"),
        ] {
            let frame = encoder.encode(&packet);
            assert_eq!(decoder.decode(&frame).unwrap(), packet);
        }
    }

    #[test]
    fn new_flow_with_unknown_port_uses_literal_insert() {
        let mut encoder = WpackEncoder::new();
        let mut decoder = WpackDecoder::new();
        let packet = udp_packet(4, 4000, 9999, b"some payload here");
        let frame = encoder.encode(&packet);
        assert_eq!(frame[0] & 0xc0, REP_LITERAL_INSERT);
        assert_eq!(decoder.decode(&frame).unwrap(), packet);
        let again = udp_packet(4, 4000, 9999, b"some payload here!");
        let frame = encoder.encode(&again);
        assert_eq!(frame[0] & 0xc0, REP_INDEXED);
        assert_eq!(decoder.decode(&frame).unwrap(), again);
    }

    #[test]
    fn missing_dynamic_entry_drops_packet_without_panicking() {
        let mut encoder = WpackEncoder::new();
        let mut fresh_decoder = WpackDecoder::new();
        let first = udp_packet(4, 7777, 9999, b"first payload");
        let _ = encoder.encode(&first); // insert never reaches the fresh decoder
        let second = udp_packet(4, 7777, 9999, b"second payload");
        let frame = encoder.encode(&second);
        assert_eq!(frame[0] & 0xc0, REP_INDEXED);
        assert_eq!(fresh_decoder.decode(&frame), None);
        assert_eq!(fresh_decoder.stats.dropped_missing_entry, 1);
        // And garbage input is rejected cleanly.
        assert_eq!(fresh_decoder.decode(b"\xff\x05ab"), None);
        assert_eq!(fresh_decoder.decode(&[0x40, 0x01, 0x00]), None);
        assert_eq!(fresh_decoder.decode(b""), None);
    }

    #[test]
    fn unparseable_and_fragmented_packets_travel_raw() {
        let mut encoder = WpackEncoder::new();
        let mut decoder = WpackDecoder::new();
        // Non-first IPv4 fragment: no L4 header to template against.
        let mut fragment = icmp_packet(1, 1, b"frag");
        fragment[6] = 0x00;
        fragment[7] = 0x01; // fragment offset 1
        let frame = encoder.encode(&fragment);
        assert_eq!(frame[0], RAW_FRAME);
        assert_eq!(decoder.decode(&frame).unwrap(), fragment);
        // Not an IP packet at all.
        let frame = encoder.encode(b"definitely not ip");
        assert_eq!(frame[0], RAW_FRAME);
        assert_eq!(decoder.decode(&frame).unwrap(), b"definitely not ip".to_vec());
    }

    #[test]
    fn tiny_packets_fall_back_to_raw_instead_of_growing() {
        // A bare UDP header + 0 payload compresses to more bytes than it
        // saves; WPACK must not grow it (and must not insert state that
        // the decoder never learns about).
        let mut encoder = WpackEncoder::new();
        let mut decoder = WpackDecoder::new();
        let packet = icmp_packet(1, 1, b"");
        let frame = encoder.encode(&packet);
        assert_eq!(frame[0], RAW_FRAME);
        assert_eq!(decoder.decode(&frame).unwrap(), packet);
        assert_eq!(encoder.by_abs.len(), 0, "raw fallback must not insert");
    }
}
