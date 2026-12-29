//! WPACK — a QPACK-inspired packet codec for the engine's local egress
//! buffering.
//!
//! QPACK (RFC 9204) compresses HTTP field sections with three tools: a fixed
//! *static table* of well-known entries, a FIFO *dynamic table* that encoder
//! and decoder build up in lockstep as the connection runs, and HPACK's
//! *prefixed integer* encoding for the numbers in between. WPACK borrows
//! exactly that shape for AmneziaWG/WireGuard datagrams and applies it to the
//! one place a userspace VPN engine legitimately owns packet bytes in bulk:
//! the pending queues of the HYDRA multiplexer ([`crate::hydra::HydraMux`]).
//! Storing a datagram compressed there is pure RAM economics on a phone: the
//! queues are the engine's only large pool of packets at rest, and every byte
//! they do not hold is memory the rest of the tunnel can use.
//!
//! ## Why the wire is untouched
//!
//! A stock AmneziaWG peer decrypts ChaCha20-Poly1305 ciphertext and nothing
//! else: there is no capability negotiation in the protocol, no header slot to
//! announce "this flow speaks WPACK", and no way to fall back once a compressed
//! datagram has confused the peer's MAC check. Compressing before encryption
//! would therefore break every interoperable deployment, so WPACK never leaves
//! the process: HYDRA stores frames, and the sender decodes each frame back to
//! the exact datagram before the syscall. What reaches the UDP socket is
//! byte-identical to what TUN produced, which is this engine's oldest invariant.
//!
//! ## What actually compresses
//!
//! A WireGuard transport datagram is `[type u32 LE][receiver index u32 LE]
//! [counter u64 LE]` followed by ciphertext. The 4-byte type word is constant
//! per packet class, the receiver index is constant per session, and the
//! counter increments monotonically - precisely the redundancy a static plus
//! dynamic table pair exists to elide. The encrypted payload is incompressible
//! by construction (good ChaCha20 output looks random), so WPACK never attempts
//! it: it is carried verbatim after a few table tokens. Concretely, a transport
//! header of 16 bytes collapses to about 3-6 frame bytes; handshake, cookie
//! and header-protected or junk-padded datagrams (whose prologues are random or
//! masked) fall back to a literal with at most three bytes of framing. QPACK
//! behaves the same way on high-entropy strings: the table is an *opportunity*,
//! never a requirement.
//!
//! ## Format
//!
//! A frame is one opcode byte followed by fields; all integers use HPACK
//! §5.1's prefixed-integer encoding with an 8-bit prefix (7 payload bits per
//! byte, high bit = continuation):
//!
//! - `OP_LITERAL (0x00)`: `varint(total_len)` + the raw datagram. Used when
//!   the prologue matches nothing.
//! - `OP_STATIC_NEW (0x10 | t)`, `t` in `0..4`: `varint(receiver_index)` +
//!   `varint(counter)` + `varint(payload_len)` + payload. Rebuilds the
//!   datagram as [`STATIC_TABLE`][`STATIC_TABLE`] entry `t` plus the two LE
//!   integers plus the payload, and inserts `(receiver_index, counter)` into
//!   the dynamic table - the "insert with static name reference" instruction
//!   of QPACK §4.3.
//! - `OP_DYN_MATCH (0x20)`: `varint(relative_index)` + `varint(counter_delta)`
//!   + `varint(payload_len)` + payload. Relative index `0` is the most
//!   recently inserted entry (QPACK §4.1.3); the entry's receiver index and
//!   counter are reused, the counter advanced by the delta, and the refreshed
//!   entry re-inserted at the front.
//!
//! Encoder and decoder touch the dynamic table at exactly the same moments
//! (successful `STATIC_NEW`/`DYN_MATCH` frames), so as long as frames are
//! decoded in the order they were encoded - true here because HYDRA preserves
//! queue order - the two tables stay in lockstep with no required-insert-count
//! bookkeeping. QPACK needs that bookkeeping because HTTP/3 streams deliver
//! field sections out of order; HYDRA's egress is one ordered queue.
//!
//! The decoder is total: malformed, truncated, or oversized frames return an
//! error and never panic, and a failed frame inserts no table entry, so a
//! decoding failure can never desynchronize a stream of correctly encoded frames.
//!
//! ## Two states, one direction
//!
//! As in QPACK, the encoder and the decoder are *separate* [`WpackCodec`]
//! instances that each see the same frame sequence exactly once. A codec must
//! not be used as both halves of one direction: every encode advances the
//! encoder's table and every decode advances the decoder's table, and the two
//! stay in lockstep only while each frame is encoded and decoded in the same
//! order. HYDRA holds one pair for the egress path; the producer side encodes
//! in queue order and the sender side decodes in the same order.

use std::collections::VecDeque;
use std::fmt;

/// Longest datagram WPACK will represent. Matches the kernel's UDP payload
/// ceiling; the engine's `MAX_UDP_PAYLOAD_SIZE` stays comfortably inside it.
pub(crate) const MAX_WPACK_DATAGRAM: usize = 65_535;

/// WireGuard/AWG datagram prologue: 4-byte LE type word, 4-byte LE receiver
/// index, 8-byte LE counter - the 16-byte header every WG/AWG datagram starts
/// with.
const PROLOGUE_LEN: usize = 16;

/// Fixed table of the recurring 4-byte LE type words, indexed `0..4`. The
/// static analog of QPACK §3.1: these four patterns appear at the start of
/// every well-formed handshake, cookie and transport datagram the engine
/// produces.
const STATIC_TABLE: [[u8; 4]; 4] = [
    [0x01, 0x00, 0x00, 0x00], // handshake initiation
    [0x02, 0x00, 0x00, 0x00], // handshake response
    [0x03, 0x00, 0x00, 0x00], // cookie reply
    [0x04, 0x00, 0x00, 0x00], // transport data
];

/// Opcode for the verbatim fallback.
const OP_LITERAL: u8 = 0x00;
/// Opcode base for `insert via static table reference`; the low nibble
/// holds the static table index.
const OP_STATIC_NEW: u8 = 0x10;
/// Opcode for a dynamic table reference with a counter delta.
const OP_DYN_MATCH: u8 = 0x20;

/// Entries in the dynamic table. One active session per peer contributes one
/// entry that is updated in place, so 64 covers peer counts well beyond what
/// a phone configuration realistically holds, plus rekey churn.
const DYNAMIC_TABLE_CAPACITY: usize = 64;

/// One dynamic table entry: the static type word the frame was built from,
/// the session index word (receiver index for transport and cookie datagrams,
/// sender index for handshake datagrams), and the last `[8..16]` value seen
/// with it - a monotonic counter for transport datagrams, where the delta
/// prediction pays off. Front of the deque is the most recently inserted
/// entry.
type Entry = ([u8; 4], u32, u64);

/// Everything that can be wrong with a frame. Decoding never panics; every
/// malformed input surfaces as one of these.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WpackError {
    /// The frame ended in the middle of an opcode or its fields.
    Truncated,
    /// The first byte is not an opcode this codec defines.
    UnknownOpcode(u8),
    /// A `STATIC_NEW` frame named a static table slot that does not exist.
    BadStaticType(u8),
    /// A `DYN_MATCH` frame referenced a dynamic entry that was never inserted
    /// (or was already evicted).
    UnknownDynamicEntry,
    /// An integer field overflowed `u64`, or a length field exceeded
    /// [`MAX_WPACK_DATAGRAM`].
    BadInteger,
    /// The reconstructed datagram would exceed [`MAX_WPACK_DATAGRAM`].
    DatagramTooLarge(u64),
}

impl fmt::Display for WpackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => write!(f, "frame truncated"),
            Self::UnknownOpcode(byte) => write!(f, "unknown opcode 0x{byte:02x}"),
            Self::BadStaticType(byte) => write!(f, "bad static table index 0x{byte:02x}"),
            Self::UnknownDynamicEntry => write!(f, "unknown dynamic table entry"),
            Self::BadInteger => write!(f, "integer field overflows its width"),
            Self::DatagramTooLarge(size) => write!(f, "datagram of {size} bytes exceeds the limit"),
        }
    }
}

/// Encoder and decoder state. Engine producers encode datagrams into frames
/// before HYDRA admission; the sender decodes frames back into exact
/// datagrams. One instance serves the whole egress path: entries are keyed by
/// receiver index, which is unique per session, so concurrent peers coexist
/// and rekeys simply insert fresh entries.
pub(crate) struct WpackCodec {
    table: VecDeque<Entry>,
}

impl WpackCodec {
    pub(crate) fn new() -> Self {
        Self {
            table: VecDeque::new(),
        }
    }

    /// Encode one datagram into a frame. Always succeeds: anything the tables
    /// cannot represent becomes a literal, so the frame is never larger than
    /// the datagram plus four bytes of framing.
    pub(crate) fn encode(&mut self, datagram: &[u8]) -> Vec<u8> {
        if let Some((static_word, session_index, counter)) = transport_prologue(datagram) {
            let payload = &datagram[PROLOGUE_LEN..];
            if let Some(relative) = self
                .table
                .iter()
                .position(|entry| entry.1 == session_index)
            {
                // Re-inserting the refreshed entry at the front is what keeps
                // the next delta of a monotonic counter at one byte; the same
                // session index updating in place avoids churning the FIFO.
                let entry = self
                    .table
                    .remove(relative)
                    .expect("position() returned a live index");
                let delta = counter.wrapping_sub(entry.2);
                self.table.push_front((static_word, session_index, counter));

                let mut frame = Vec::with_capacity(
                    1 + varint_len(relative as u64)
                        + varint_len(delta)
                        + varint_len(payload.len() as u64)
                        + payload.len(),
                );
                frame.push(OP_DYN_MATCH);
                write_varint(&mut frame, relative as u64);
                write_varint(&mut frame, delta);
                write_varint(&mut frame, payload.len() as u64);
                frame.extend_from_slice(payload);
                return frame;
            }

            self.table
                .push_front((static_word, session_index, counter));
            if self.table.len() > DYNAMIC_TABLE_CAPACITY {
                self.table.pop_back();
            }
            let mut frame = Vec::with_capacity(
                1 + varint_len(u64::from(session_index))
                    + varint_len(counter)
                    + varint_len(payload.len() as u64)
                    + payload.len(),
            );
            frame.push(OP_STATIC_NEW | type_word_index(static_word) as u8);
            write_varint(&mut frame, u64::from(session_index));
            write_varint(&mut frame, counter);
            write_varint(&mut frame, payload.len() as u64);
            frame.extend_from_slice(payload);
            return frame;
        }

        let mut frame = Vec::with_capacity(1 + varint_len(datagram.len() as u64) + datagram.len());
        frame.push(OP_LITERAL);
        write_varint(&mut frame, datagram.len() as u64);
        frame.extend_from_slice(datagram);
        frame
    }

    /// Decode one frame back into the exact datagram that was encoded. A
    /// failed frame leaves the dynamic table untouched, so a malformed input
    /// can never desynchronize a stream of correctly encoded frames.
    pub(crate) fn decode(&mut self, frame: &[u8]) -> Result<Vec<u8>, WpackError> {
        let Some(&opcode) = frame.first() else {
            return Err(WpackError::Truncated);
        };
        let mut cursor = 1usize;

        match opcode {
            OP_LITERAL => {
                let length = read_varint(frame, &mut cursor)?;
                let payload = take_payload(frame, &mut cursor, length)?;
                Ok(payload.to_vec())
            }
            op if op & 0xf0 == OP_STATIC_NEW => {
                let static_word = STATIC_TABLE
                    .get(usize::from(op & 0x0f))
                    .ok_or(WpackError::BadStaticType(op))?;
                let session_index = read_varint(frame, &mut cursor)?;
                if session_index > u64::from(u32::MAX) {
                    return Err(WpackError::BadInteger);
                }
                let counter = read_varint(frame, &mut cursor)?;
                let payload_len = read_varint(frame, &mut cursor)?;
                let payload = take_payload(frame, &mut cursor, payload_len)?;

                let mut datagram = Vec::with_capacity(PROLOGUE_LEN + payload.len());
                datagram.extend_from_slice(static_word);
                datagram.extend_from_slice(&(session_index as u32).to_le_bytes());
                datagram.extend_from_slice(&counter.to_le_bytes());
                datagram.extend_from_slice(payload);
                self.insert((*static_word, session_index as u32, counter));
                Ok(datagram)
            }
            OP_DYN_MATCH => {
                let relative = read_varint(frame, &mut cursor)?;
                let delta = read_varint(frame, &mut cursor)?;
                let payload_len = read_varint(frame, &mut cursor)?;
                let payload = take_payload(frame, &mut cursor, payload_len)?;

                let relative = usize::try_from(relative).map_err(|_| WpackError::BadInteger)?;
                if relative >= self.table.len() {
                    return Err(WpackError::UnknownDynamicEntry);
                }
                let entry = self
                    .table
                    .remove(relative)
                    .expect("relative index was bounds-checked");
                let counter = entry.2.wrapping_add(delta);

                let mut datagram = Vec::with_capacity(PROLOGUE_LEN + payload.len());
                datagram.extend_from_slice(&entry.0);
                datagram.extend_from_slice(&entry.1.to_le_bytes());
                datagram.extend_from_slice(&counter.to_le_bytes());
                datagram.extend_from_slice(payload);
                self.insert((entry.0, entry.1, counter));
                Ok(datagram)
            }
            unknown => Err(WpackError::UnknownOpcode(unknown)),
        }
    }

    /// Decoder-side insert with FIFO eviction; mirrors what `encode` did.
    fn insert(&mut self, entry: Entry) {
        self.table.push_front(entry);
        if self.table.len() > DYNAMIC_TABLE_CAPACITY {
            self.table.pop_back();
        }
    }
}

/// Matches a datagram prologue against the static table. `None` when the
/// datagram is too short or starts with something the table does not know -
/// junk prefixes, header-protected bytes and foreign type words all land here
/// and are carried as literals.
fn transport_prologue(datagram: &[u8]) -> Option<([u8; 4], u32, u64)> {
    if datagram.len() < PROLOGUE_LEN {
        return None;
    }
    let static_word: [u8; 4] = datagram[..4].try_into().ok()?;
    if !STATIC_TABLE.contains(&static_word) {
        return None;
    }
    let session_bytes: [u8; 4] = datagram[4..8].try_into().ok()?;
    let counter_bytes: [u8; 8] = datagram[8..PROLOGUE_LEN].try_into().ok()?;
    Some((
        static_word,
        u32::from_le_bytes(session_bytes),
        u64::from_le_bytes(counter_bytes),
    ))
}

/// Position of a static type word in [`STATIC_TABLE`]; the word always comes
/// from the table, so the index always exists.
fn type_word_index(word: [u8; 4]) -> usize {
    STATIC_TABLE
        .iter()
        .position(|candidate| *candidate == word)
        .unwrap_or(0)
}

/// Slices a length-checked payload out of a frame. Reconstructed datagrams
/// may never exceed [`MAX_WPACK_DATAGRAM`]: that bound is what makes every
/// allocation the decoder performs bounded by the encoder's own wire limit.
fn take_payload<'frame>(
    frame: &'frame [u8],
    cursor: &mut usize,
    length: u64,
) -> Result<&'frame [u8], WpackError> {
    if length > u64::try_from(MAX_WPACK_DATAGRAM).unwrap_or(u64::MAX) {
        return Err(WpackError::DatagramTooLarge(length));
    }
    let length = length as usize;
    let payload = frame
        .get(*cursor..)
        .and_then(|rest| rest.get(..length))
        .ok_or(WpackError::Truncated)?;
    *cursor += length;
    Ok(payload)
}

/// HPACK §5.1 prefixed integer with an 8-bit prefix: seven payload bits per
/// byte, the high bit marks continuation.
fn write_varint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            return;
        }
    }
}

/// Inverse of [`write_varint`]. Rejects encodings longer than ten bytes and
/// bytes that set bits above bit 63.
fn read_varint(frame: &[u8], cursor: &mut usize) -> Result<u64, WpackError> {
    let mut value = 0u64;
    for shift in (0..64).step_by(7) {
        let Some(&byte) = frame.get(*cursor) else {
            return Err(WpackError::Truncated);
        };
        *cursor += 1;
        if shift == 63 && byte & 0x7f > 1 {
            return Err(WpackError::BadInteger);
        }
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err(WpackError::BadInteger)
}

/// Encoded length of a varint, for frame capacity pre-allocation only.
fn varint_len(value: u64) -> usize {
    (65 - value.max(1).leading_zeros() as usize).div_ceil(7)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic xorshift64* for payload generation; std has no PRNG and
    /// the codec's tests must not depend on one.
    struct Xorshift(u64);

    impl Xorshift {
        fn next(&mut self) -> u64 {
            let mut state = self.0;
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            self.0 = state;
            state
        }

        fn fill(&mut self, out: &mut [u8]) {
            for chunk in out.chunks_mut(8) {
                let value = self.next().to_le_bytes();
                chunk.copy_from_slice(&value[..chunk.len()]);
            }
        }
    }

    fn transport_datagram(receiver_index: u32, counter: u64, payload_len: usize, seed: u64) -> Vec<u8> {
        let mut datagram = Vec::with_capacity(PROLOGUE_LEN + payload_len);
        datagram.extend_from_slice(&[0x04, 0x00, 0x00, 0x00]);
        datagram.extend_from_slice(&receiver_index.to_le_bytes());
        datagram.extend_from_slice(&counter.to_le_bytes());
        let mut payload = vec![0u8; payload_len];
        Xorshift(seed).fill(&mut payload);
        datagram.extend_from_slice(&payload);
        datagram
    }

    /// A whole session of consecutive transport datagrams round-trips exactly
    /// and keeps shrinking the header to a few tokens.
    #[test]
    fn consecutive_transport_datagrams_round_trip_and_compress() {
        let mut encoder = WpackCodec::new();
        let mut decoder = WpackCodec::new();
        let receiver_index = 0x0012_3456;
        let mut total_stored = 0usize;
        let mut total_raw = 0usize;

        for counter in 0..256u64 {
            let datagram = transport_datagram(receiver_index, counter, 480, counter ^ 0xdead_beef);
            let frame = encoder.encode(&datagram);
            assert!(
                frame.len() < datagram.len(),
                "counter {counter}: frame {} must beat datagram {}",
                frame.len(),
                datagram.len()
            );
            assert_eq!(decoder.decode(&frame).as_deref(), Ok(datagram.as_slice()));
            total_stored += frame.len();
            total_raw += datagram.len();
        }
        // Header elision beats its own framing cost across a whole session of
        // bulk-sized datagrams (small control datagrams do far better).
        assert!(total_stored < total_raw);

        // One active session updates its entry in place instead of churning
        // the FIFO ring.
        assert_eq!(encoder.table.len(), 1);
        assert_eq!(decoder.table.len(), 1);
    }

    /// The first transport datagram inserts via the static table; every
    /// later one matches the dynamic entry. Both opcode paths decode to the
    /// exact bytes.
    #[test]
    fn first_datagram_uses_static_new_and_rest_use_dyn_match() {
        let mut encoder = WpackCodec::new();
        let mut decoder = WpackCodec::new();
        let datagram = transport_datagram(0x0000_00ff, 42, 16, 7);

        let frame = encoder.encode(&datagram);
        assert_eq!(frame[0], OP_STATIC_NEW | 3, "transport type index is 3");
        assert_eq!(decoder.decode(&frame).as_deref(), Ok(datagram.as_slice()));

        let datagram = transport_datagram(0x0000_00ff, 43, 16, 8);
        let frame = encoder.encode(&datagram);
        assert_eq!(frame[0], OP_DYN_MATCH, "second datagram matches the entry");
        assert_eq!(decoder.decode(&frame).as_deref(), Ok(datagram.as_slice()));
    }

    /// A rekey gives the peer a new receiver index; both sessions' entries
    /// coexist and stay independently decodable.
    #[test]
    fn rekey_inserts_a_second_entry_without_disturbing_the_old_one() {
        let mut encoder = WpackCodec::new();
        let mut decoder = WpackCodec::new();
        let first = transport_datagram(0x0000_0001, 10, 8, 1);
        let frame_first = encoder.encode(&first);
        let second = transport_datagram(0x0000_0002, 900, 8, 2);
        let frame_second = encoder.encode(&second);

        assert_eq!(encoder.table.len(), 2);
        assert_eq!(decoder.decode(&frame_first).as_deref(), Ok(first.as_slice()));
        assert_eq!(decoder.decode(&frame_second).as_deref(), Ok(second.as_slice()));

        // The old session's entry survived the rekey insert and still matches
        // by relative index.
        let again = transport_datagram(0x0000_0001, 11, 8, 3);
        let frame = encoder.encode(&again);
        assert_eq!(frame[0], OP_DYN_MATCH);
        assert_eq!(decoder.decode(&frame).as_deref(), Ok(again.as_slice()));
    }

    /// Counter leaps (catch-up after sleep, rekey catch-up) stay exact: the
    /// delta is a varint, not a byte.
    #[test]
    fn counter_leaps_survive_the_delta_varint() {
        let mut encoder = WpackCodec::new();
        let mut decoder = WpackCodec::new();
        let datagram = transport_datagram(0x5a5a_5a5a, 1, 8, 5);
        let frame = encoder.encode(&datagram);
        assert_eq!(decoder.decode(&frame).as_deref(), Ok(datagram.as_slice()));

        let datagram = transport_datagram(0x5a5a_5a5a, u64::MAX, 8, 6);
        let frame = encoder.encode(&datagram);
        assert_eq!(decoder.decode(&frame).as_deref(), Ok(datagram.as_slice()));
    }

    /// Well-formed handshake datagrams compress through the static table even
    /// though their "counter" window is ephemeral material; junk-prefixed,
    /// short and empty datagrams go through the literal fallback. Everything
    /// round-trips exactly.
    #[test]
    fn matched_prologues_use_the_static_table_and_the_rest_use_literals() {
        let mut codec = WpackCodec::new();

        // Handshake initiation word: the 4-byte type word plus the session
        // index word collapse; the ephemeral material rides along losslessly.
        let mut init = vec![0u8; 148];
        init[..4].copy_from_slice(&[0x01, 0x00, 0x00, 0x00]);
        init[4..8].copy_from_slice(&0x017e_21a6u32.to_le_bytes());
        init[8..24].fill(0x9d);
        let frame = codec.encode(&init);
        assert_eq!(frame[0], OP_STATIC_NEW, "init prologue matches the table");
        assert!(frame.len() <= init.len() + 4);
        assert_eq!(codec.decode(&frame).as_deref(), Ok(init.as_slice()));

        // Junk-prefixed transport datagram: the type word is not at offset 0.
        let mut padded = vec![0xa5u8; 40];
        padded[28..32].copy_from_slice(&[0x04, 0x00, 0x00, 0x00]);
        let frame = codec.encode(&padded);
        assert_eq!(frame[0], OP_LITERAL);
        assert_eq!(codec.decode(&frame).as_deref(), Ok(padded.as_slice()));

        // Shorter than any prologue.
        let tiny = vec![0x04, 0x00, 0x00];
        let frame = codec.encode(&tiny);
        assert_eq!(frame[0], OP_LITERAL);
        assert_eq!(codec.decode(&frame).as_deref(), Ok(tiny.as_slice()));

        // An empty datagram is still a datagram.
        let frame = codec.encode(&[]);
        assert_eq!(codec.decode(&frame).as_deref(), Ok(&[] as &[u8]));
    }

    /// Every truncation of a valid frame must decode to an error, never to a
    /// shorter datagram and never to a panic.
    #[test]
    fn truncated_frames_are_rejected_without_panic() {
        let mut encoder = WpackCodec::new();
        let mut decoder = WpackCodec::new();
        let first = transport_datagram(0x0000_0042, 7, 32, 9);
        decoder
            .decode(&encoder.encode(&first))
            .expect("the seeding frame decodes");
        let datagram = transport_datagram(0x0000_0042, 8, 32, 10);
        let frame = encoder.encode(&datagram);

        for cut in 0..frame.len() {
            assert!(
                decoder.decode(&frame[..cut]).is_err(),
                "prefix of length {cut} must not decode"
            );
        }
        assert_eq!(decoder.decode(&frame).as_deref(), Ok(datagram.as_slice()));
    }

    /// Random bytes (opcode fuzz) decode to Ok or Err, never panic, and Ok
    /// results keep the dynamic table consistent enough for later frames.
    #[test]
    fn random_frames_never_panic_and_errors_leave_the_table_intact() {
        let mut codec = WpackCodec::new();
        let mut rng = Xorshift(0x0102_0304_0506_0708);
        let mut decoded_any = false;

        for _ in 0..20_000u64 {
            let len = (rng.next() % 96) as usize;
            let mut frame = vec![0u8; len];
            rng.fill(&mut frame);
            let before = codec.table.len();
            match codec.decode(&frame) {
                Ok(datagram) => {
                    decoded_any = true;
                    assert!(datagram.len() <= MAX_WPACK_DATAGRAM);
                    assert!(codec.table.len() <= before + 1);
                }
                Err(_) => assert_eq!(codec.table.len(), before, "failed decode must not mutate"),
            }
        }
        assert!(decoded_any, "fuzzing must hit the success paths too");
    }

    /// A decoder must refuse to allocate beyond the wire limit, whatever the
    /// frame claims.
    #[test]
    fn oversized_length_fields_are_rejected() {
        let mut codec = WpackCodec::new();

        let mut frame = vec![OP_LITERAL];
        write_varint(&mut frame, MAX_WPACK_DATAGRAM as u64 + 1);
        assert_eq!(codec.decode(&frame), Err(WpackError::DatagramTooLarge(u64::from(MAX_WPACK_DATAGRAM as u32 + 1))));

        let mut frame = vec![OP_STATIC_NEW | 3];
        write_varint(&mut frame, 1);
        write_varint(&mut frame, 1);
        write_varint(&mut frame, MAX_WPACK_DATAGRAM as u64 + 1);
        assert!(matches!(
            codec.decode(&frame),
            Err(WpackError::DatagramTooLarge(_))
        ));

        // One byte too short inside the payload is a truncation, not a panic.
        let mut frame = vec![OP_LITERAL];
        write_varint(&mut frame, 10);
        frame.extend_from_slice(b"short");
        assert_eq!(codec.decode(&frame), Err(WpackError::Truncated));
    }

    /// A `DYN_MATCH` naming an entry that was never inserted is an error, and
    /// unknown opcodes surface as such.
    #[test]
    fn unknown_references_and_opcodes_are_rejected() {
        let mut codec = WpackCodec::new();

        let mut frame = vec![OP_DYN_MATCH];
        write_varint(&mut frame, 0);
        write_varint(&mut frame, 1);
        write_varint(&mut frame, 8);
        frame.extend_from_slice(b"12345678");
        assert_eq!(codec.decode(&frame), Err(WpackError::UnknownDynamicEntry));

        assert_eq!(
            codec.decode(&[0x7f, 0x00]),
            Err(WpackError::UnknownOpcode(0x7f))
        );
        assert_eq!(codec.decode(&[]), Err(WpackError::Truncated));

        let unknown_static_index = OP_STATIC_NEW | 0x04;
        assert!(matches!(
            codec.decode(&[unknown_static_index]),
            Err(WpackError::BadStaticType(_))
        ));
    }

    /// The FIFO ring evicts its oldest entry at capacity and the encoder
    /// transparently falls back to `STATIC_NEW` for an evicted receiver.
    #[test]
    fn dynamic_table_evicts_at_capacity_and_recovers() {
        let mut encoder = WpackCodec::new();
        let mut decoder = WpackCodec::new();

        // Fill the table beyond capacity with distinct receiver indexes.
        let mut frames = Vec::new();
        for index in 0..(DYNAMIC_TABLE_CAPACITY + 8) as u32 {
            let datagram = transport_datagram(index, 1, 8, index as u64);
            frames.push(encoder.encode(&datagram));
        }
        assert!(encoder.table.len() <= DYNAMIC_TABLE_CAPACITY);

        // The very first receiver index has long been evicted; re-encoding it
        // must fall back to a static insert and still round-trip.
        let datagram = transport_datagram(0, 2, 8, 0xabc);
        let frame = encoder.encode(&datagram);
        assert_eq!(frame[0], OP_STATIC_NEW | 3);
        assert_eq!(decoder.decode(&frame).as_deref(), Ok(datagram.as_slice()));

        for (index, frame) in frames.iter().enumerate() {
            let expected = transport_datagram(index as u32, 1, 8, index as u64);
            let decoded = decoder.decode(frame).expect("all inserts decode");
            assert_eq!(decoded, expected, "entry {index} round-trips");
        }
    }

    /// Varints round-trip their boundary values, and non-canonical over-long
    /// encodings that set bits above bit 63 are rejected.
    #[test]
    fn varint_boundary_values_round_trip() {
        for value in [0u64, 1, 0x7f, 0x80, 0x3fff, 0x4000, u32::MAX as u64, u64::MAX] {
            let mut buffer = Vec::new();
            write_varint(&mut buffer, value);
            let mut cursor = 0usize;
            assert_eq!(read_varint(&buffer, &mut cursor).as_ref(), Ok(&value));
            assert_eq!(cursor, buffer.len());
        }

        // Two continuation bytes at shift 63 setting bits above bit 63.
        let overflow = [0xff; 10];
        let mut cursor = 0usize;
        assert_eq!(read_varint(&overflow, &mut cursor), Err(WpackError::BadInteger));

        // Exactly u64::MAX is representable in ten bytes.
        let max_encoded = {
            let mut buffer = Vec::new();
            write_varint(&mut buffer, u64::MAX);
            buffer
        };
        assert_eq!(max_encoded.len(), 10);
        let mut cursor = 0usize;
        assert!(read_varint(&max_encoded, &mut cursor).is_ok());
    }

    /// Literal framing costs at most four bytes no matter what the payload.
    #[test]
    fn literals_never_expand_beyond_framing() {
        let mut encoder = WpackCodec::new();
        let mut decoder = WpackCodec::new();
        let mut rng = Xorshift(99);
        for length in [0usize, 1, 15, 16, 127, 128, 148, 500, 1400, 65_507] {
            let mut datagram = vec![0u8; length];
            rng.fill(&mut datagram);
            let frame = encoder.encode(&datagram);
            assert!(frame.len() <= datagram.len() + 4, "length {length}");
            assert_eq!(decoder.decode(&frame).as_deref(), Ok(datagram.as_slice()));
        }
    }
}
