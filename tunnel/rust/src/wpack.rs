//! WPACK: QPACK-like (RFC 9204) field-section compression for the engine's
//! control plane.
//!
//! WPACK adapts QPACK's field-section format so that a block is one
//! self-contained buffer: the QPACK encoder-stream instructions are carried
//! in-band, preceded by their byte length. Everything else follows
//! [RFC 9204](https://rfc-editor.org/rfc/rfc9204) and
//! [RFC 7541](https://rfc-editor.org/rfc/rfc7541) unmodified: the 99-entry
//! static table (Appendix A), the dynamic table with absolute indices, the
//! Required Insert Count / Sign-Delta Base block prefix and post-Base
//! indexing, prefixed integers (RFC 7541 §5.1), string literals with the
//! HPACK Huffman table (RFC 7541 Appendix B) and all five field-line
//! representations. The unit tests decode the worked examples of RFC 9204
//! Appendix B byte-for-byte.
//!
//! Block layout:
//!
//! ```text
//! | Instruction Length (8+)    |  (bytes of the instruction region)
//! | Encoder Instructions ...   |
//! | Required Insert Count (8+) |
//! | S | Delta Base (7+)        |
//! | Encoded Field Lines ...    |
//! ```
//!
//! Deliberate departures from HTTP/3 QPACK, all single-buffer adaptations:
//!
//! * instructions travel in-band instead of on a separate encoder stream, so
//!   there is no head-of-line blocking question and no decoder-stream
//!   acknowledgments (Section Acknowledgment / Insert Count Increment);
//! * the dynamic-table capacity is fixed at construction for both peers, so
//!   the encoder never emits Set Dynamic Table Capacity (the instruction is
//!   still parsed for wire compatibility);
//! * both peers construct the same `MaxEntries = capacity / 32`, which the
//!   Required Insert Count reconstruction needs.
//!
//! The encoder follows the single-pass algorithm sketched in RFC 9204
//! Appendix C with two policy choices: a field line is indexed on its second
//! sighting (stable pairs collapse into table references while one-off values
//! such as per-block counters never churn the table), and inserts are skipped
//! when they would evict an entry referenced earlier in the same block. WPACK
//! never touches WireGuard/AmneziaWG packet bytes; this codec is for
//! structured field lists on the control plane.

#![allow(dead_code)]
// The codec is exercised end-to-end by this module's unit tests (including
// byte-exact RFC 9204 Appendix B vectors) but is not yet attached to a packet
// path, so the non-test build legitimately sees the API as unused.

use std::collections::VecDeque;

/// Size added to every dynamic-table entry (RFC 9204 §3.2.2).
const ENTRY_OVERHEAD: usize = 32;
/// Symbol 256 of the Huffman table (EOS); it must never appear in a string.
const EOS_SYMBOL: u16 = 256;
/// QPACK requires decoders to handle integers up to 62 bits (RFC 9204 §6.1).
const MAX_INTEGER: u64 = 1 << 62;
/// Upper bound on the encoder's seen-once pair memory.
const SEEN_LIMIT: usize = 1024;
/// Longest Huffman code in RFC 7541 Appendix B.
const HUFFMAN_MAX_LENGTH: usize = 30;

/// Compression failure reasons shared by the encoder and the decoder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WpackError(&'static str);

impl WpackError {
    const TRUNCATED: Self = Self("truncated block");
    const BAD_PREFIX: Self = Self("invalid prefixed integer");
    const BAD_STRING: Self = Self("invalid string literal");
    const BAD_HUFFMAN: Self = Self("invalid huffman string");
    const BAD_STATIC_INDEX: Self = Self("invalid static table index");
    const BAD_DYNAMIC_INDEX: Self = Self("invalid dynamic table index");
    const BAD_INSERT_COUNT: Self = Self("invalid required insert count");
    const BAD_BASE: Self = Self("invalid delta base");
    const BAD_INSERT: Self = Self("insert exceeds dynamic table capacity");
}

impl std::fmt::Display for WpackError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "wpack: {}", self.0)
    }
}

/// MSB-first bit writer. Every construct is byte-aligned by construction, so
/// `finish` asserts that the stream ends on a byte boundary.
struct BitWriter {
    out: Vec<u8>,
    current: u8,
    nbits: u8,
}

impl BitWriter {
    fn new() -> Self {
        Self {
            out: Vec::new(),
            current: 0,
            nbits: 0,
        }
    }

    fn write_bits(&mut self, value: u64, n: u8) {
        debug_assert!(n == 0 || value < (1u64 << n));
        for i in (0..n).rev() {
            let bit = ((value >> i) & 1) as u8;
            self.current = (self.current << 1) | bit;
            self.nbits += 1;
            if self.nbits == 8 {
                self.out.push(self.current);
                self.current = 0;
                self.nbits = 0;
            }
        }
    }

    /// Write whole bytes; the stream must be byte-aligned.
    fn write_bytes(&mut self, data: &[u8]) {
        debug_assert!(self.nbits == 0, "data must start byte-aligned");
        self.out.extend_from_slice(data);
    }

    /// RFC 7541 §5.1 prefixed integer: an N-bit prefix on the current byte,
    /// continued with 7-bit little-endian groups when the value does not fit.
    fn write_varint(&mut self, prefix_bits: u8, value: u64) {
        let limit = (1u64 << prefix_bits) - 1;
        if value < limit {
            self.write_bits(value, prefix_bits);
            return;
        }
        self.write_bits(limit, prefix_bits);
        let mut value = value - limit;
        loop {
            let group = value & 0x7f;
            value >>= 7;
            if value == 0 {
                self.write_bits(group, 8);
                return;
            }
            self.write_bits(0x80 | group, 8);
        }
    }

    /// String literal (RFC 7541 §5.2): Huffman flag, length as a
    /// (prefix_bits - 1)-bit prefixed integer, then the payload. Huffman
    /// coding is used only when it shrinks the payload.
    fn write_string(&mut self, prefix_bits: u8, data: &[u8]) {
        let encoded = huffman_encode(data);
        let use_huffman = encoded.len() < data.len();
        let payload: &[u8] = if use_huffman { &encoded } else { data };
        self.write_bits(u64::from(use_huffman), 1);
        self.write_varint(prefix_bits - 1, payload.len() as u64);
        self.write_bytes(payload);
    }

    /// Flush the stream; blocks are always byte-aligned.
    fn finish(self) -> Vec<u8> {
        debug_assert!(self.nbits == 0, "blocks are always byte-aligned");
        self.out
    }
}

/// MSB-first bit reader over an encoded block.
struct BitReader<'a> {
    data: &'a [u8],
    /// Absolute bit position.
    pos: usize,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn read_bits(&mut self, n: u8) -> Result<u64, WpackError> {
        let mut value = 0u64;
        for _ in 0..n {
            if self.pos >= self.data.len() * 8 {
                return Err(WpackError::TRUNCATED);
            }
            let byte = self.data[self.pos >> 3];
            value = (value << 1) | u64::from((byte >> (7 - (self.pos & 7))) & 1);
            self.pos += 1;
        }
        Ok(value)
    }

    fn read_bytes(&mut self, length: usize) -> Result<&'a [u8], WpackError> {
        debug_assert!(self.pos & 7 == 0, "data must start byte-aligned");
        let start = self.pos >> 3;
        if start.saturating_add(length) > self.data.len() {
            return Err(WpackError::TRUNCATED);
        }
        self.pos += length * 8;
        Ok(&self.data[start..start + length])
    }

    fn at_end(&self) -> bool {
        self.pos == self.data.len() * 8
    }

    fn read_varint(&mut self, prefix_bits: u8) -> Result<u64, WpackError> {
        let limit = (1u64 << prefix_bits) - 1;
        let mut value = self.read_bits(prefix_bits)?;
        if value < limit {
            return Ok(value);
        }
        let mut shift = 0u32;
        loop {
            let byte = self.read_bits(8)?;
            let group = byte & 0x7f;
            value = value
                .checked_add(group.checked_shl(shift).unwrap_or(0))
                .ok_or(WpackError::BAD_PREFIX)?;
            if byte & 0x80 == 0 {
                if value >= MAX_INTEGER {
                    return Err(WpackError::BAD_PREFIX);
                }
                return Ok(value);
            }
            shift += 7;
            if shift > 56 {
                return Err(WpackError::BAD_PREFIX);
            }
        }
    }

    fn read_string(&mut self, prefix_bits: u8) -> Result<Vec<u8>, WpackError> {
        let huffman_flag = self.read_bits(1)?;
        let length = self
            .read_varint(prefix_bits - 1)?
            .try_into()
            .map_err(|_| WpackError::BAD_STRING)?;
        let payload = self.read_bytes(length)?;
        if huffman_flag == 1 {
            huffman_decode(payload)
        } else {
            Ok(payload.to_vec())
        }
    }
}

/// Encode `data` with the RFC 7541 Appendix B Huffman code, padding the final
/// byte with the most significant bits of EOS (all ones, fewer than 8).
fn huffman_encode(data: &[u8]) -> Vec<u8> {
    let mut writer = BitWriter::new();
    for &symbol in data {
        let code = HUFFMAN_CODES[usize::from(symbol)];
        let length = HUFFMAN_LENGTHS[usize::from(symbol)];
        writer.write_bits(u64::from(code), length);
    }
    // Pad with the EOS prefix. EOS is 30 bits of ones, so any padding of
    // fewer than 8 bits is ones.
    while writer.nbits != 0 {
        writer.write_bits(1, 1);
    }
    writer.out
}

/// Decode an RFC 7541 Appendix B Huffman string. The code is canonical within
/// each bit length but not exhaustive (it has gaps between lengths), so the
/// decoder checks the accumulated code against each length's range.
fn huffman_decode(data: &[u8]) -> Result<Vec<u8>, WpackError> {
    let mut out = Vec::with_capacity(data.len() * 8 / 5);
    let mut code = 0u32;
    let mut length = 0usize;
    let mut last_complete = 0usize; // bit index after the last emitted symbol
    let total_bits = data.len() * 8;
    for (byte_index, &byte) in data.iter().enumerate() {
        for bit_index in (0..8usize).rev() {
            code = (code << 1) | u32::from((byte >> bit_index) & 1);
            length += 1;
            if length > HUFFMAN_MAX_LENGTH {
                return Err(WpackError::BAD_HUFFMAN);
            }
            let first = HUFF_FIRST_CODE[length];
            let count = HUFF_COUNT[length];
            if count > 0 && code >= first && code - first < count {
                let symbol = HUFFMAN_SYMBOLS
                    [HUFF_SYM_OFFSET[length] as usize + (code - first) as usize];
                if symbol == EOS_SYMBOL {
                    return Err(WpackError::BAD_HUFFMAN);
                }
                out.push(symbol as u8);
                code = 0;
                length = 0;
                last_complete = byte_index + 1;
            }
        }
    }
    if length > 0 {
        // A partial symbol may only be padding: fewer than 8 bits of the EOS
        // prefix, i.e. all ones.
        if total_bits - last_complete * 8 > 7 {
            return Err(WpackError::BAD_HUFFMAN);
        }
        for byte in &data[last_complete..] {
            if *byte != 0xff {
                return Err(WpackError::BAD_HUFFMAN);
            }
        }
    }
    Ok(out)
}

/// The QPACK dynamic table (RFC 9204 §3.2): FIFO entries addressed by
/// monotonically increasing absolute indices, sized name + value + 32 bytes.
struct DynamicTable {
    capacity: usize,
    entries: VecDeque<(Vec<u8>, Vec<u8>)>,
    /// Total number of entries ever inserted (absolute index watermark).
    insert_count: u64,
    /// Total number of entries evicted from the front.
    dropped: u64,
    size: usize,
}

impl DynamicTable {
    fn new(capacity: usize) -> Result<Self, WpackError> {
        if capacity > u32::MAX as usize {
            return Err(WpackError::BAD_PREFIX);
        }
        Ok(Self {
            capacity,
            entries: VecDeque::new(),
            insert_count: 0,
            dropped: 0,
            size: 0,
        })
    }

    /// Insert an entry, evicting oldest entries while it does not fit.
    /// Returns the new absolute index, or `None` when the entry can never fit
    /// the capacity (an oversized entry must not evict anything).
    fn insert(&mut self, name: &[u8], value: &[u8]) -> Option<u64> {
        let entry_size = name.len() + value.len() + ENTRY_OVERHEAD;
        if entry_size > self.capacity {
            return None;
        }
        while self.size + entry_size > self.capacity {
            let (old_name, old_value) = self.entries.pop_front()?;
            self.size -= old_name.len() + old_value.len() + ENTRY_OVERHEAD;
            self.dropped += 1;
        }
        self.entries
            .push_back((name.to_vec(), value.to_vec()));
        self.insert_count += 1;
        self.size += entry_size;
        Some(self.insert_count - 1)
    }

    /// Apply a Set Dynamic Table Capacity instruction (RFC 9204 §4.3.1).
    fn set_capacity(&mut self, capacity: usize) {
        self.capacity = capacity;
        while self.size > self.capacity {
            let Some((old_name, old_value)) = self.entries.pop_front() else {
                break;
            };
            self.size -= old_name.len() + old_value.len() + ENTRY_OVERHEAD;
            self.dropped += 1;
        }
    }

    fn get_abs(&self, abs_index: u64) -> Result<&(Vec<u8>, Vec<u8>), WpackError> {
        if abs_index < self.dropped || abs_index >= self.insert_count {
            return Err(WpackError::BAD_DYNAMIC_INDEX);
        }
        let slot = (abs_index - self.dropped) as usize;
        self.entries
            .get(slot)
            .ok_or(WpackError::BAD_DYNAMIC_INDEX)
    }

    /// Newest-first lookup of a full (name, value) match.
    fn find(&self, name: &[u8], value: &[u8]) -> Option<u64> {
        for (slot, entry) in self.entries.iter().enumerate().rev() {
            if entry.0 == name && entry.1 == value {
                return Some(self.dropped + slot as u64);
            }
        }
        None
    }

    /// Newest-first lookup of a name-only match.
    fn find_name(&self, name: &[u8]) -> Option<u64> {
        for (slot, entry) in self.entries.iter().enumerate().rev() {
            if entry.0 == name {
                return Some(self.dropped + slot as u64);
            }
        }
        None
    }

    fn max_entries(&self) -> u64 {
        (self.capacity / ENTRY_OVERHEAD) as u64
    }
}

fn static_find(name: &[u8], value: &[u8]) -> Option<u64> {
    STATIC_TABLE
        .iter()
        .position(|&(n, v)| n.as_bytes() == name && v.as_bytes() == value)
        .map(|i| i as u64)
}

fn static_find_name(name: &[u8]) -> Option<u64> {
    STATIC_TABLE
        .iter()
        .position(|&(n, _)| n.as_bytes() == name)
        .map(|i| i as u64)
}

fn static_entry(index: u64) -> Result<(&'static str, &'static str), WpackError> {
    STATIC_TABLE
        .get(index as usize)
        .copied()
        .ok_or(WpackError::BAD_STATIC_INDEX)
}

/// WPACK block encoder. Pairs are indexed on their second sighting; a block
/// never evicts an entry it referenced earlier.
pub(crate) struct Encoder {
    table: DynamicTable,
    seen: VecDeque<(Vec<u8>, Vec<u8>)>,
}

impl Encoder {
    /// Create an encoder whose dynamic table holds `capacity` bytes. The
    /// decoding peer must be constructed with the same capacity.
    pub(crate) fn new(capacity: usize) -> Result<Self, WpackError> {
        Ok(Self {
            table: DynamicTable::new(capacity)?,
            seen: VecDeque::new(),
        })
    }

    fn mark_seen(&mut self, name: &[u8], value: &[u8]) {
        let pair = (name.to_vec(), value.to_vec());
        if !self.seen.iter().any(|p| p == &pair) {
            self.seen.push_back(pair);
            if self.seen.len() > SEEN_LIMIT {
                self.seen.pop_front();
            }
        }
    }

    /// True when inserting the entry would not evict an entry referenced
    /// earlier in this block and the entry can fit the capacity.
    fn insertable(&self, name: &[u8], value: &[u8], referenced: &[u64]) -> bool {
        let entry_size = name.len() + value.len() + ENTRY_OVERHEAD;
        if entry_size > self.table.capacity {
            return false;
        }
        let needed = (self.table.size + entry_size).saturating_sub(self.table.capacity);
        if needed == 0 {
            return true;
        }
        // Replicate the eviction walk to learn how many oldest entries the
        // insert would evict, then require none of them to be referenced.
        let mut acc = 0usize;
        let mut evicted = 0usize;
        for (old_name, old_value) in &self.table.entries {
            acc += old_name.len() + old_value.len() + ENTRY_OVERHEAD;
            evicted += 1;
            if acc >= needed {
                break;
            }
        }
        if acc < needed {
            return false; // cannot fit even after evicting every entry
        }
        let first = self.table.dropped;
        (first..first + evicted as u64)
            .all(|abs| !referenced.contains(&abs))
    }

    /// Encode one field section into a single WPACK block.
    pub(crate) fn encode(
        &mut self,
        fields: &[(&[u8], &[u8])],
    ) -> Result<Vec<u8>, WpackError> {
        let mut instructions = BitWriter::new();
        let mut lines = BitWriter::new();
        let base = self.table.insert_count;
        let mut ric = 0u64;
        let mut referenced: Vec<u64> = Vec::new();

        for &(name, value) in fields {
            let was_seen = self
                .seen
                .iter()
                .any(|p| p.0 == name && p.1 == value);
            self.mark_seen(name, value);

            if let Some(static_index) = static_find(name, value) {
                // Indexed Field Line, static: 1 T(1) Index(6+)
                lines.write_bits(1, 1);
                lines.write_bits(1, 1);
                lines.write_varint(6, static_index);
                continue;
            }
            if let Some(abs) = self.table.find(name, value) {
                ric = ric.max(abs + 1);
                referenced.push(abs);
                if abs >= base {
                    // Indexed Field Line, post-Base Index: 0001 Index(4+)
                    lines.write_bits(0, 1);
                    lines.write_bits(0, 1);
                    lines.write_bits(0, 1);
                    lines.write_bits(1, 1);
                    lines.write_varint(4, abs - base);
                } else {
                    // Indexed Field Line, dynamic: 1 T(0) Index(6+)
                    lines.write_bits(1, 1);
                    lines.write_bits(0, 1);
                    lines.write_varint(6, base - 1 - abs);
                }
                continue;
            }

            // No full match: insert on the second sighting and reference the
            // new entry post-Base, or fall back to a literal representation.
            let static_name = static_find_name(name);
            let dynamic_name = if static_name.is_none() {
                self.table.find_name(name)
            } else {
                None
            };
            if was_seen && self.insertable(name, value, &referenced) {
                if let Some(index) = static_name {
                    // Insert With Name Reference, static: 1 T(1) Index(6+)
                    instructions.write_bits(1, 1);
                    instructions.write_bits(1, 1);
                    instructions.write_varint(6, index);
                    instructions.write_string(8, value);
                } else if let Some(abs) = dynamic_name {
                    // Insert With Name Reference, dynamic: 1 T(0) Index(6+);
                    // the index is relative to the current insert count.
                    instructions.write_bits(1, 1);
                    instructions.write_bits(0, 1);
                    instructions.write_varint(6, self.table.insert_count - 1 - abs);
                    instructions.write_string(8, value);
                } else {
                    // Insert With Literal Name: 01 + name string (6-bit) + value
                    instructions.write_bits(0, 1);
                    instructions.write_bits(1, 1);
                    instructions.write_string(6, name);
                    instructions.write_string(8, value);
                }
                let new_abs = self
                    .table
                    .insert(name, value)
                    .ok_or(WpackError::BAD_INSERT)?;
                ric = ric.max(new_abs + 1);
                referenced.push(new_abs);
                lines.write_bits(0, 1);
                lines.write_bits(0, 1);
                lines.write_bits(0, 1);
                lines.write_bits(1, 1);
                lines.write_varint(4, new_abs - base);
            } else if let Some(index) = static_name {
                // Literal Field Line with Name Reference: 01 N T Index(4+)
                lines.write_bits(0, 1);
                lines.write_bits(1, 1);
                lines.write_bits(0, 1); // N = 0
                lines.write_bits(1, 1); // T = 1
                lines.write_varint(4, index);
                lines.write_string(8, value);
            } else if let Some(abs) = dynamic_name.filter(|&abs| abs < base) {
                // Literal Field Line with Name Reference, dynamic name
                ric = ric.max(abs + 1);
                referenced.push(abs);
                lines.write_bits(0, 1);
                lines.write_bits(1, 1);
                lines.write_bits(0, 1); // N = 0
                lines.write_bits(0, 1); // T = 0
                lines.write_varint(4, base - 1 - abs);
                lines.write_string(8, value);
            } else if let Some(abs) = dynamic_name {
                // Literal Field Line with Post-Base Name Reference: 0000 N
                ric = ric.max(abs + 1);
                referenced.push(abs);
                lines.write_bits(0, 1);
                lines.write_bits(0, 1);
                lines.write_bits(0, 1);
                lines.write_bits(0, 1);
                lines.write_bits(0, 1); // N = 0
                lines.write_varint(3, abs - base);
                lines.write_string(8, value);
            } else {
                // Literal Field Line with Literal Name: 001 N + strings
                lines.write_bits(0, 1);
                lines.write_bits(0, 1);
                lines.write_bits(1, 1);
                lines.write_bits(0, 1); // N = 0
                lines.write_string(4, name);
                lines.write_string(8, value);
            }
        }

        // Field-section prefix: Required Insert Count, then Sign | Delta Base.
        let mut prefix = BitWriter::new();
        let encoded_insert_count = if ric == 0 {
            0
        } else {
            let max_entries = self.table.max_entries();
            if max_entries == 0 {
                return Err(WpackError::BAD_INSERT_COUNT);
            }
            (ric % (2 * max_entries)) + 1
        };
        prefix.write_varint(8, encoded_insert_count);
        if base >= ric {
            prefix.write_bits(0, 1);
            prefix.write_varint(7, base - ric);
        } else {
            prefix.write_bits(1, 1);
            prefix.write_varint(7, ric - base - 1);
        }

        let instruction_bytes = instructions.finish();
        let mut block = BitWriter::new();
        block.write_varint(8, instruction_bytes.len() as u64);
        block.write_bytes(&instruction_bytes);
        block.write_bytes(&prefix.finish());
        block.write_bytes(&lines.finish());
        Ok(block.finish())
    }
}

/// WPACK block decoder. The decoding peer must be constructed with the same
/// dynamic-table capacity as the encoder.
pub(crate) struct Decoder {
    table: DynamicTable,
}

impl Decoder {
    pub(crate) fn new(capacity: usize) -> Result<Self, WpackError> {
        Ok(Self {
            table: DynamicTable::new(capacity)?,
        })
    }

    /// Decode one WPACK block into its field lines.
    pub(crate) fn decode(
        &mut self,
        block: &[u8],
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>, WpackError> {
        let mut reader = BitReader::new(block);
        let instruction_length = reader.read_varint(8)?;
        let region = reader.read_bytes(
            instruction_length
                .try_into()
                .map_err(|_| WpackError::BAD_PREFIX)?,
        )?;
        let mut instructions = BitReader::new(region);
        while !instructions.at_end() {
            self.instruction(&mut instructions)?;
        }

        let encoded_insert_count = reader.read_varint(8)?;
        let ric = self.reconstruct_insert_count(encoded_insert_count)?;
        let sign = reader.read_bits(1)?;
        let delta_base = reader.read_varint(7)?;
        let base = if sign == 0 {
            ric.checked_add(delta_base).ok_or(WpackError::BAD_BASE)?
        } else {
            if ric <= delta_base {
                return Err(WpackError::BAD_BASE);
            }
            ric - delta_base - 1
        };

        let mut fields = Vec::new();
        while !reader.at_end() {
            fields.push(self.field_line(&mut reader, base)?);
        }
        Ok(fields)
    }

    /// One encoder-stream instruction (RFC 9204 §4.3), carried in-band.
    fn instruction(&mut self, reader: &mut BitReader<'_>) -> Result<(), WpackError> {
        if reader.read_bits(1)? == 1 {
            // Insert With Name Reference: 1 T Name Index(6+) + value string
            let static_table = reader.read_bits(1)? == 1;
            let index = reader.read_varint(6)?;
            let name: Vec<u8> = if static_table {
                static_entry(index)?.0.as_bytes().to_vec()
            } else {
                if index >= self.table.insert_count {
                    return Err(WpackError::BAD_DYNAMIC_INDEX);
                }
                self.table
                    .get_abs(self.table.insert_count - 1 - index)?
                    .0
                    .clone()
            };
            let value = reader.read_string(8)?;
            if self.table.insert(&name, &value).is_none() {
                return Err(WpackError::BAD_INSERT);
            }
            return Ok(());
        }
        if reader.read_bits(1)? == 1 {
            // Insert With Literal Name: 01 + name string (6-bit) + value string
            let name = reader.read_string(6)?;
            let value = reader.read_string(8)?;
            if self.table.insert(&name, &value).is_none() {
                return Err(WpackError::BAD_INSERT);
            }
            return Ok(());
        }
        if reader.read_bits(1)? == 1 {
            // Set Dynamic Table Capacity: 001 Capacity(5+)
            let capacity = reader
                .read_varint(5)?
                .try_into()
                .map_err(|_| WpackError::BAD_PREFIX)?;
            self.table.set_capacity(capacity);
            return Ok(());
        }
        // Duplicate: 000 Index(5+)
        let index = reader.read_varint(5)?;
        if index >= self.table.insert_count {
            return Err(WpackError::BAD_DYNAMIC_INDEX);
        }
        let (name, value) = {
            let entry = self
                .table
                .get_abs(self.table.insert_count - 1 - index)?;
            (entry.0.clone(), entry.1.clone())
        };
        if self.table.insert(&name, &value).is_none() {
            return Err(WpackError::BAD_INSERT);
        }
        Ok(())
    }

    /// Reverse the Required Insert Count transformation (RFC 9204 §4.5.1.1).
    /// WPACK decodes synchronously, so the decoder's insert count is always
    /// at least the encoder's, which makes the reconstruction unambiguous.
    fn reconstruct_insert_count(&self, encoded: u64) -> Result<u64, WpackError> {
        if encoded == 0 {
            return Ok(0);
        }
        let max_entries = self.table.max_entries();
        if max_entries == 0 {
            return Err(WpackError::BAD_INSERT_COUNT);
        }
        let full_range = 2 * max_entries;
        if encoded > full_range {
            return Err(WpackError::BAD_INSERT_COUNT);
        }
        let max_value = self.table.insert_count + max_entries;
        let max_wrapped = (max_value / full_range) * full_range;
        let mut ric = max_wrapped + encoded - 1;
        if ric > max_value {
            if ric <= full_range {
                return Err(WpackError::BAD_INSERT_COUNT);
            }
            ric -= full_range;
        }
        if ric == 0 {
            return Err(WpackError::BAD_INSERT_COUNT);
        }
        Ok(ric)
    }

    /// One field line representation (RFC 9204 §4.5).
    fn field_line(
        &mut self,
        reader: &mut BitReader<'_>,
        base: u64,
    ) -> Result<(Vec<u8>, Vec<u8>), WpackError> {
        if reader.read_bits(1)? == 1 {
            // Indexed Field Line: 1 T Index(6+)
            let value = if reader.read_bits(1)? == 1 {
                let index = reader.read_varint(6)?;
                let (name, value) = static_entry(index)?;
                (name.as_bytes().to_vec(), value.as_bytes().to_vec())
            } else {
                let index = reader.read_varint(6)?;
                if index >= base {
                    return Err(WpackError::BAD_DYNAMIC_INDEX);
                }
                let entry = self.table.get_abs(base - 1 - index)?;
                (entry.0.clone(), entry.1.clone())
            };
            return Ok(value);
        }
        if reader.read_bits(1)? == 1 {
            // Literal Field Line with Name Reference: 01 N T Index(4+)
            reader.read_bits(1)?; // N bit (parsed, unused: point-to-point codec)
            let static_table = reader.read_bits(1)? == 1;
            let index = reader.read_varint(4)?;
            let name: Vec<u8> = if static_table {
                static_entry(index)?.0.as_bytes().to_vec()
            } else {
                if index >= base {
                    return Err(WpackError::BAD_DYNAMIC_INDEX);
                }
                self.table.get_abs(base - 1 - index)?.0.clone()
            };
            let value = reader.read_string(8)?;
            return Ok((name, value));
        }
        if reader.read_bits(1)? == 1 {
            // Literal Field Line with Literal Name: 001 N + strings
            reader.read_bits(1)?; // N bit
            let name = reader.read_string(4)?;
            let value = reader.read_string(8)?;
            return Ok((name, value));
        }
        if reader.read_bits(1)? == 1 {
            // Indexed Field Line, Post-Base Index: 0001 Index(4+)
            let index = reader.read_varint(4)?;
            let abs = base
                .checked_add(index)
                .ok_or(WpackError::BAD_DYNAMIC_INDEX)?;
            if abs >= self.table.insert_count {
                return Err(WpackError::BAD_DYNAMIC_INDEX);
            }
            let entry = self.table.get_abs(abs)?;
            return Ok((entry.0.clone(), entry.1.clone()));
        }
        // Literal Field Line with Post-Base Name Reference: 0000 N Index(3+)
        reader.read_bits(1)?; // N bit
        let index = reader.read_varint(3)?;
        let abs = base
            .checked_add(index)
            .ok_or(WpackError::BAD_DYNAMIC_INDEX)?;
        if abs >= self.table.insert_count {
            return Err(WpackError::BAD_DYNAMIC_INDEX);
        }
        let name = self.table.get_abs(abs)?.0.clone();
        let value = reader.read_string(8)?;
        Ok((name, value))
    }
}
/// RFC 9204 Appendix A static table (99 field lines, zero-based).
pub(crate) static STATIC_TABLE: [(&str, &str); 99] = [
    (":authority", ""),
    (":path", "/"),
    ("age", "0"),
    ("content-disposition", ""),
    ("content-length", "0"),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("referer", ""),
    ("set-cookie", ""),
    (":method", "CONNECT"),
    (":method", "DELETE"),
    (":method", "GET"),
    (":method", "HEAD"),
    (":method", "OPTIONS"),
    (":method", "POST"),
    (":method", "PUT"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "103"),
    (":status", "200"),
    (":status", "304"),
    (":status", "404"),
    (":status", "503"),
    ("accept", "*/*"),
    ("accept", "application/dns-message"),
    ("accept-encoding", "gzip, deflate, br"),
    ("accept-ranges", "bytes"),
    ("access-control-allow-headers", "cache-control"),
    ("access-control-allow-headers", "content-type"),
    ("access-control-allow-origin", "*"),
    ("cache-control", "max-age=0"),
    ("cache-control", "max-age=2592000"),
    ("cache-control", "max-age=604800"),
    ("cache-control", "no-cache"),
    ("cache-control", "no-store"),
    ("cache-control", "public, max-age=31536000"),
    ("content-encoding", "br"),
    ("content-encoding", "gzip"),
    ("content-type", "application/dns-message"),
    ("content-type", "application/javascript"),
    ("content-type", "application/json"),
    ("content-type", "application/x-www-form-urlencoded"),
    ("content-type", "image/gif"),
    ("content-type", "image/jpeg"),
    ("content-type", "image/png"),
    ("content-type", "text/css"),
    ("content-type", "text/html; charset=utf-8"),
    ("content-type", "text/plain"),
    ("content-type", "text/plain;charset=utf-8"),
    ("range", "bytes=0-"),
    ("strict-transport-security", "max-age=31536000"),
    ("strict-transport-security", "max-age=31536000; includesubdomains"),
    ("strict-transport-security", "max-age=31536000; includesubdomains; preload"),
    ("vary", "accept-encoding"),
    ("vary", "origin"),
    ("x-content-type-options", "nosniff"),
    ("x-xss-protection", "1; mode=block"),
    (":status", "100"),
    (":status", "204"),
    (":status", "206"),
    (":status", "302"),
    (":status", "400"),
    (":status", "403"),
    (":status", "421"),
    (":status", "425"),
    (":status", "500"),
    ("accept-language", ""),
    ("access-control-allow-credentials", "FALSE"),
    ("access-control-allow-credentials", "TRUE"),
    ("access-control-allow-headers", "*"),
    ("access-control-allow-methods", "get"),
    ("access-control-allow-methods", "get, post, options"),
    ("access-control-allow-methods", "options"),
    ("access-control-expose-headers", "content-length"),
    ("access-control-request-headers", "content-type"),
    ("access-control-request-method", "get"),
    ("access-control-request-method", "post"),
    ("alt-svc", "clear"),
    ("authorization", ""),
    ("content-security-policy", "script-src 'none'; object-src 'none'; base-uri 'none'"),
    ("early-data", "1"),
    ("expect-ct", ""),
    ("forwarded", ""),
    ("if-range", ""),
    ("origin", ""),
    ("purpose", "prefetch"),
    ("server", ""),
    ("timing-allow-origin", "*"),
    ("upgrade-insecure-requests", "1"),
    ("user-agent", ""),
    ("x-forwarded-for", ""),
    ("x-frame-options", "deny"),
    ("x-frame-options", "sameorigin"),
];

/// RFC 7541 Appendix B Huffman code: (code, bit length) per symbol 0..=256.
pub(crate) static HUFFMAN_CODES: [u32; 257] = [
    0x1ff8, 0x7fffd8, 0xfffffe2, 0xfffffe3, 0xfffffe4, 0xfffffe5, 0xfffffe6, 0xfffffe7, 0xfffffe8,
    0xffffea, 0x3ffffffc, 0xfffffe9, 0xfffffea, 0x3ffffffd, 0xfffffeb, 0xfffffec, 0xfffffed,
    0xfffffee, 0xfffffef, 0xffffff0, 0xffffff1, 0xffffff2, 0x3ffffffe, 0xffffff3, 0xffffff4,
    0xffffff5, 0xffffff6, 0xffffff7, 0xffffff8, 0xffffff9, 0xffffffa, 0xffffffb, 0x14, 0x3f8, 0x3f9,
    0xffa, 0x1ff9, 0x15, 0xf8, 0x7fa, 0x3fa, 0x3fb, 0xf9, 0x7fb, 0xfa, 0x16, 0x17, 0x18, 0x0, 0x1,
    0x2, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x5c, 0xfb, 0x7ffc, 0x20, 0xffb, 0x3fc, 0x1ffa,
    0x21, 0x5d, 0x5e, 0x5f, 0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b,
    0x6c, 0x6d, 0x6e, 0x6f, 0x70, 0x71, 0x72, 0xfc, 0x73, 0xfd, 0x1ffb, 0x7fff0, 0x1ffc, 0x3ffc,
    0x22, 0x7ffd, 0x3, 0x23, 0x4, 0x24, 0x5, 0x25, 0x26, 0x27, 0x6, 0x74, 0x75, 0x28, 0x29, 0x2a,
    0x7, 0x2b, 0x76, 0x2c, 0x8, 0x9, 0x2d, 0x77, 0x78, 0x79, 0x7a, 0x7b, 0x7ffe, 0x7fc, 0x3ffd,
    0x1ffd, 0xffffffc, 0xfffe6, 0x3fffd2, 0xfffe7, 0xfffe8, 0x3fffd3, 0x3fffd4, 0x3fffd5, 0x7fffd9,
    0x3fffd6, 0x7fffda, 0x7fffdb, 0x7fffdc, 0x7fffdd, 0x7fffde, 0xffffeb, 0x7fffdf, 0xffffec,
    0xffffed, 0x3fffd7, 0x7fffe0, 0xffffee, 0x7fffe1, 0x7fffe2, 0x7fffe3, 0x7fffe4, 0x1fffdc,
    0x3fffd8, 0x7fffe5, 0x3fffd9, 0x7fffe6, 0x7fffe7, 0xffffef, 0x3fffda, 0x1fffdd, 0xfffe9,
    0x3fffdb, 0x3fffdc, 0x7fffe8, 0x7fffe9, 0x1fffde, 0x7fffea, 0x3fffdd, 0x3fffde, 0xfffff0,
    0x1fffdf, 0x3fffdf, 0x7fffeb, 0x7fffec, 0x1fffe0, 0x1fffe1, 0x3fffe0, 0x1fffe2, 0x7fffed,
    0x3fffe1, 0x7fffee, 0x7fffef, 0xfffea, 0x3fffe2, 0x3fffe3, 0x3fffe4, 0x7ffff0, 0x3fffe5,
    0x3fffe6, 0x7ffff1, 0x3ffffe0, 0x3ffffe1, 0xfffeb, 0x7fff1, 0x3fffe7, 0x7ffff2, 0x3fffe8,
    0x1ffffec, 0x3ffffe2, 0x3ffffe3, 0x3ffffe4, 0x7ffffde, 0x7ffffdf, 0x3ffffe5, 0xfffff1,
    0x1ffffed, 0x7fff2, 0x1fffe3, 0x3ffffe6, 0x7ffffe0, 0x7ffffe1, 0x3ffffe7, 0x7ffffe2, 0xfffff2,
    0x1fffe4, 0x1fffe5, 0x3ffffe8, 0x3ffffe9, 0xffffffd, 0x7ffffe3, 0x7ffffe4, 0x7ffffe5, 0xfffec,
    0xfffff3, 0xfffed, 0x1fffe6, 0x3fffe9, 0x1fffe7, 0x1fffe8, 0x7ffff3, 0x3fffea, 0x3fffeb,
    0x1ffffee, 0x1ffffef, 0xfffff4, 0xfffff5, 0x3ffffea, 0x7ffff4, 0x3ffffeb, 0x7ffffe6, 0x3ffffec,
    0x3ffffed, 0x7ffffe7, 0x7ffffe8, 0x7ffffe9, 0x7ffffea, 0x7ffffeb, 0xffffffe, 0x7ffffec,
    0x7ffffed, 0x7ffffee, 0x7ffffef, 0x7fffff0, 0x3ffffee, 0x3fffffff
];
pub(crate) static HUFFMAN_LENGTHS: [u8; 257] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28,
    28, 28, 28, 28, 28, 28, 28, 28, 6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5, 5,
    6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6, 15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5,
    6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28, 20, 22, 20, 20, 22, 22, 22, 23, 22, 23, 23,
    23, 23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24, 22, 21, 20,
    22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21, 23, 22, 23, 23, 20, 22, 22,
    22, 23, 22, 22, 23, 26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19, 21, 26,
    27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27, 20, 24, 20, 21, 22, 21, 21, 23, 22, 22, 25,
    25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26, 30
];

/// Canonical-decode tables derived from the Huffman code: for each bit
/// length, the first code, the number of codes, and the symbol offsets
/// into HUFFMAN_SYMBOLS (symbols sorted by (length, code)).
pub(crate) static HUFF_FIRST_CODE: [u32; 31] = [
    0, 0, 0, 0, 0, 0, 20, 92, 248, 0, 1016, 2042, 4090, 8184, 16380, 32764, 0, 0, 0, 524272,
    1048550, 2097116, 4194258, 8388568, 16777194, 33554412, 67108832, 134217694, 268435426, 0,
    1073741820
];
pub(crate) static HUFF_COUNT: [u32; 31] = [
    0, 0, 0, 0, 0, 10, 26, 32, 6, 0, 5, 3, 2, 6, 2, 3, 0, 0, 0, 3, 8, 13, 26, 29, 12, 4, 15, 19, 29,
    0, 4
];
pub(crate) static HUFF_SYM_OFFSET: [u16; 32] = [
    0, 0, 0, 0, 0, 0, 10, 36, 68, 74, 74, 79, 82, 84, 90, 92, 95, 95, 95, 95, 98, 106, 119, 145,
    174, 186, 190, 205, 224, 253, 253, 257
];
pub(crate) static HUFFMAN_SYMBOLS: [u16; 257] = [
    48, 49, 50, 97, 99, 101, 105, 111, 115, 116, 32, 37, 45, 46, 47, 51, 52, 53, 54, 55, 56, 57, 61,
    65, 95, 98, 100, 102, 103, 104, 108, 109, 110, 112, 114, 117, 58, 66, 67, 68, 69, 70, 71, 72,
    73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 89, 106, 107, 113, 118, 119, 120,
    121, 122, 38, 42, 44, 59, 88, 90, 33, 34, 40, 41, 63, 39, 43, 124, 35, 62, 0, 36, 64, 91, 93,
    126, 94, 125, 60, 96, 123, 92, 195, 208, 128, 130, 131, 162, 184, 194, 224, 226, 153, 161, 167,
    172, 176, 177, 179, 209, 216, 217, 227, 229, 230, 129, 132, 133, 134, 136, 146, 154, 156, 160,
    163, 164, 169, 170, 173, 178, 181, 185, 186, 187, 189, 190, 196, 198, 228, 232, 233, 1, 135,
    137, 138, 139, 140, 141, 143, 147, 149, 150, 151, 152, 155, 157, 158, 165, 166, 168, 174, 175,
    180, 182, 183, 188, 191, 197, 231, 239, 9, 142, 144, 145, 148, 159, 171, 206, 215, 225, 236,
    237, 199, 207, 234, 235, 192, 193, 200, 201, 202, 205, 210, 213, 218, 219, 238, 240, 242, 243,
    255, 203, 204, 211, 212, 214, 221, 222, 223, 241, 244, 245, 246, 247, 248, 250, 251, 252, 253,
    254, 2, 3, 4, 5, 6, 7, 8, 11, 12, 14, 15, 16, 17, 18, 19, 20, 21, 23, 24, 25, 26, 27, 28, 29,
    30, 31, 127, 220, 249, 10, 13, 22, 256
];


#[cfg(test)]
mod tests {
    use super::*;

    /// Parse a hex string into bytes (test helper, no external crates).
    fn hexbytes(s: &str) -> Vec<u8> {
        let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        assert!(clean.len() % 2 == 0);
        (0..clean.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).unwrap())
            .collect()
    }


    #[test]
    fn huffman_matches_the_rfc_7541_appendix_b_vectors() {
        assert_eq!(
            huffman_decode(&hexbytes(concat!("f1e3c2e5f23a6ba0ab90f4ff"))).unwrap(),
            b"www.example.com".to_vec()
        );
        assert_eq!(
            huffman_decode(&hexbytes(concat!("a8eb10649cbf"))).unwrap(),
            b"no-cache".to_vec()
        );
        assert_eq!(
            huffman_decode(&hexbytes(concat!("25a849e95ba97d7f"))).unwrap(),
            b"custom-key".to_vec()
        );
        assert_eq!(
            huffman_decode(&hexbytes(concat!("25a849e95bb8e8b4bf"))).unwrap(),
            b"custom-value".to_vec()
        );
        assert_eq!(
            huffman_encode(b"www.example.com"),
            hexbytes(concat!("f1e3c2e5f23a6ba0ab90f4ff"))
        );
        assert_eq!(huffman_encode(b"no-cache"), hexbytes(concat!("a8eb10649cbf")));
    }

    #[test]
    fn huffman_padding_and_eos_are_enforced() {
        // 'a' (code 3, 5 bits) padded with 3 ones is valid.
        assert_eq!(huffman_decode(&hexbytes(concat!("1f"))).unwrap(), b"a".to_vec());
        // EOS (all-ones, 30 bits) decoded explicitly is an error...
        assert!(huffman_decode(&hexbytes(concat!("fffffffffe"))).is_err());
        // ...as are 8 bits of padding and a zero-bit pad.
        assert!(huffman_decode(&hexbytes(concat!("ff"))).is_err());
        assert!(huffman_decode(&hexbytes(concat!("003fffffff"))).is_err());
        assert!(huffman_decode(&hexbytes(concat!("5fffffffff"))).is_err());
    }

    #[test]
    fn huffman_round_trips_arbitrary_bytes() {
        let mut samples: Vec<Vec<u8>> = vec![
            b"".to_vec(),
            b"a".to_vec(),
            b"0".to_vec(),
            b"admin".to_vec(),
            b"Sec-WebSocket-Key".to_vec(),
            (32u8..127).collect(),
            vec![0x80, 0x81, b'b', 0xff, 0xfe],
            vec![b'm'; 32],
        ];
        let mut seed = 0x5eedu64;
        for _ in 0..64 {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let len = (seed >> 33) as usize % 24;
            let mut data = Vec::with_capacity(len);
            for _ in 0..len {
                seed = seed
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                data.push((seed >> 33) as u8);
            }
            samples.push(data);
        }
        for data in &samples {
            let encoded = huffman_encode(data);
            if encoded.len() < data.len() {
                assert_eq!(huffman_decode(&encoded).unwrap(), *data);
            }
        }
        // The raw sample with bytes 32..127 must decode back exactly.
        let printable: Vec<u8> = (32u8..127).collect();
        assert_eq!(
            huffman_decode(&huffman_encode(&printable)).unwrap(),
            printable
        );
    }

    #[test]
    fn decodes_the_rfc_9204_literal_with_name_reference_example() {
        // RFC 9204 Appendix B, first example: WPACK adds the zero-length
        // instruction region in front of the RFC's field section.
        let mut decoder = Decoder::new(4096).unwrap();
        let fields = decoder
            .decode(&hexbytes(concat!("000000510b2f696e6465782e68746d6c")))
            .unwrap();
        assert_eq!(
            fields,
            vec![(b":path".to_vec(), b"/index.html".to_vec())]
        );
    }

    #[test]
    fn decodes_the_rfc_9204_dynamic_table_example() {
        // RFC 9204 Appendix B, second example: Set Dynamic Table Capacity=220,
        // two inserts with static name references, then a field section with
        // Required Insert Count 2 / Sign 1 / Delta Base 1 (Base 0) referencing
        // both entries post-Base.
        let mut decoder = Decoder::new(4096).unwrap();
        let block = hexbytes(concat!("22", "3fbd01", "c00f7777772e6578616d706c652e636f6d", "c10c2f73616d706c652f70617468", "0381", "1011"));
        let fields = decoder.decode(&block).unwrap();
        assert_eq!(
            fields,
            vec![
                (b":authority".to_vec(), b"www.example.com".to_vec()),
                (b":path".to_vec(), b"/sample/path".to_vec()),
            ]
        );
        assert_eq!(decoder.table.capacity, 220);
        assert_eq!(decoder.table.insert_count, 2);
        assert_eq!(
            decoder.table.get_abs(0).unwrap(),
            &(b":authority".to_vec(), b"www.example.com".to_vec())
        );
        assert_eq!(
            decoder.table.get_abs(1).unwrap(),
            &(b":path".to_vec(), b"/sample/path".to_vec())
        );
    }

    #[test]
    fn decodes_the_rfc_9204_speculative_insert_and_duplicate_examples() {
        let mut decoder = Decoder::new(4096).unwrap();
        decoder
            .decode(&hexbytes(
                "223fbd01c00f7777772e6578616d706c652e636f6d\
                 c10c2f73616d706c652f7061746803811011",
            ))
            .unwrap();
        // Speculative insert with a literal name (RFC 9204 example 3).
        let fields = decoder
            .decode(&hexbytes(concat!("18", "4a637573746f6d2d6b65790c637573746f6d2d76616c7565", "0000")))
            .unwrap();
        assert!(fields.is_empty());
        assert_eq!(
            decoder.table.get_abs(2).unwrap(),
            &(b"custom-key".to_vec(), b"custom-value".to_vec())
        );
        assert_eq!(decoder.table.insert_count, 3);

        // Duplicate of absolute index 0, then a field section referencing the
        // duplicate, a static entry and the original (RFC 9204 example 4).
        let fields = decoder
            .decode(&hexbytes(concat!("0102050080c181")))
            .unwrap();
        assert_eq!(
            fields,
            vec![
                (b":authority".to_vec(), b"www.example.com".to_vec()),
                (b":path".to_vec(), b"/".to_vec()),
                (b"custom-key".to_vec(), b"custom-value".to_vec()),
            ]
        );
        assert_eq!(decoder.table.insert_count, 4);
        assert_eq!(
            decoder.table.get_abs(3).unwrap(),
            &(b":authority".to_vec(), b"www.example.com".to_vec())
        );
    }

    #[test]
    fn decodes_the_rfc_9204_eviction_example() {
        // RFC 9204 Appendix B, eviction example: the insert with a dynamic
        // name reference evicts the oldest entry; the table ends at 215 bytes.
        let mut decoder = Decoder::new(4096).unwrap();
        decoder
            .decode(&hexbytes(
                "223fbd01c00f7777772e6578616d706c652e636f6d\
                 c10c2f73616d706c652f7061746803811011",
            ))
            .unwrap();
        decoder
            .decode(&hexbytes(
                "184a637573746f6d2d6b65790c637573746f6d2d76616c75650000",
            ))
            .unwrap();
        decoder.decode(&hexbytes(concat!("0102050080c181"))).unwrap();

        let fields = decoder
            .decode(&hexbytes(concat!("0f", "810d637573746f6d2d76616c756532", "0000")))
            .unwrap();
        assert!(fields.is_empty());
        assert_eq!(decoder.table.insert_count, 5);
        assert_eq!(decoder.table.dropped, 1);
        assert_eq!(
            decoder.table.get_abs(4).unwrap(),
            &(b"custom-key".to_vec(), b"custom-value2".to_vec())
        );
        assert_eq!(decoder.table.size, 215);
    }

    #[test]
    fn encoder_indexes_a_field_line_on_its_second_sighting() {
        // First sighting: literal field line with literal name. Second
        // sighting: Insert With Literal Name instruction + post-Base
        // reference. The byte-exact expectation was verified with the
        // executable Python spec of the same algorithm.
        let mut encoder = Encoder::new(4096).unwrap();
        let mut decoder = Decoder::new(4096).unwrap();
        let field = (b"x-bin".as_slice(), [0xffu8, 0x00].as_slice());
        let first = encoder.encode(&[field]).unwrap();
        assert_eq!(
            decoder.decode(&first).unwrap(),
            vec![(b"x-bin".to_vec(), vec![0xff, 0x00])]
        );
        let second = encoder.encode(&[field]).unwrap();
        assert_eq!(second, hexbytes(concat!("0864f2b466ab02ff00028010")));
        assert_eq!(
            decoder.decode(&second).unwrap(),
            vec![(b"x-bin".to_vec(), vec![0xff, 0x00])]
        );
        assert_eq!(
            decoder.table.get_abs(0).unwrap(),
            &(b"x-bin".to_vec(), vec![0xff, 0x00])
        );
    }

    #[test]
    fn encoder_static_full_match_is_a_single_indexed_field_line() {
        let mut encoder = Encoder::new(4096).unwrap();
        let mut decoder = Decoder::new(4096).unwrap();
        let block = encoder
            .encode(&[(b":status".as_slice(), b"200".as_slice())])
            .unwrap();
        assert_eq!(block, hexbytes(concat!("000000d9")));
        assert_eq!(
            decoder.decode(&block).unwrap(),
            vec![(b":status".to_vec(), b"200".to_vec())]
        );
    }

    #[test]
    fn encoder_matches_its_decoder_over_random_churn() {
        // Deterministic LCG-driven field lists: repeated pairs, one-off
        // values, oversized values and empty strings, over a table small
        // enough to force constant eviction.
        let mut encoder = Encoder::new(1024).unwrap();
        let mut decoder = Decoder::new(1024).unwrap();
        let pool: Vec<(Vec<u8>, Option<Vec<u8>>)> = vec![
            (b":status".to_vec(), Some(b"200".to_vec())),
            (
                b"content-type".to_vec(),
                Some(b"application/json".to_vec()),
            ),
            (b"user-agent".to_vec(), Some(b"awg-android/1.0".to_vec())),
            (b"x-session-id".to_vec(), Some(b"0123456789abcdef".to_vec())),
            (b"cache-control".to_vec(), Some(b"no-cache".to_vec())),
            (b"accept".to_vec(), Some(b"*/*".to_vec())),
            (b"x-custom".to_vec(), Some(vec![b'v'; 200])),
            (b"".to_vec(), Some(b"".to_vec())),
            (b"a".to_vec(), Some(b"b".to_vec())),
            (b"x-seq".to_vec(), None), // unique value per block
        ];
        let mut seed = 1234u64;
        let mut next = move || {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (seed >> 33) as usize
        };
        for i in 0..300usize {
            let count = next() % (pool.len() + 1);
            let mut fields: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
            let mut used: Vec<usize> = Vec::new();
            for _ in 0..count {
                let mut pick = next() % pool.len();
                while used.contains(&pick) {
                    pick = (pick + 1) % pool.len();
                }
                used.push(pick);
                let (name, value) = match &pool[pick] {
                    (name, Some(value)) => (name.clone(), value.clone()),
                    (name, None) => (name.clone(), i.to_string().into_bytes()),
                };
                fields.push((name, value));
            }
            let refs: Vec<(&[u8], &[u8])> = fields
                .iter()
                .map(|(n, v)| (n.as_slice(), v.as_slice()))
                .collect();
            let block = encoder.encode(&refs).unwrap();
            let decoded = decoder.decode(&block).unwrap();
            assert_eq!(decoded, fields, "block {i}");
        }
        // Repeated pairs were inserted (or are indexed) after their second
        // sighting; unique values never churned the table.
        assert!(decoder.table.insert_count >= 1);
        assert!(decoder.table.insert_count < 40);
    }

    #[test]
    fn required_insert_count_survives_wraparound() {
        // capacity 220 -> MaxEntries=6, FullRange=12: repeated pairs are
        // inserted and immediately evicted, so the Required Insert Count wraps
        // modulo 12 and the decoder must reconstruct it (RFC 9204 s4.5.1.1).
        let mut encoder = Encoder::new(220).unwrap();
        let mut decoder = Decoder::new(220).unwrap();
        for i in 0..60 {
            let value = i.to_string().into_bytes();
            let fields = [
                (b"x-wpack-seq".as_slice(), value.as_slice()),
                (b"x-wpack-seq".as_slice(), value.as_slice()),
            ];
            let block = encoder.encode(&fields).unwrap();
            let decoded = decoder.decode(&block).unwrap();
            assert_eq!(
                decoded,
                vec![
                    (b"x-wpack-seq".to_vec(), value.clone()),
                    (b"x-wpack-seq".to_vec(), value),
                ]
            );
        }
        assert!(decoder.table.insert_count >= 12);
    }

    #[test]
    fn zero_capacity_tables_stay_consistent() {
        let mut encoder = Encoder::new(0).unwrap();
        let mut decoder = Decoder::new(0).unwrap();
        let block = encoder
            .encode(&[(b"a".as_slice(), b"b".as_slice())])
            .unwrap();
        assert_eq!(
            decoder.decode(&block).unwrap(),
            vec![(b"a".to_vec(), b"b".to_vec())]
        );
        // A Required Insert Count without any capacity is invalid...
        assert!(decoder.decode(&hexbytes(concat!("000100"))).is_err());
        // ...and so is an insert instruction into a zero-capacity table.
        assert!(decoder
            .decode(&hexbytes(concat!("08c00568656c6c6f00")))
            .is_err());
    }

    #[test]
    fn malformed_blocks_are_rejected() {
        let mut encoder = Encoder::new(1024).unwrap();
        let mut decoder = Decoder::new(1024).unwrap();
        encoder.encode(&[(b"a".as_slice(), b"b".as_slice())]).unwrap();
        decoder
            .decode(&encoder.encode(&[(b"a".as_slice(), b"b".as_slice())]).unwrap())
            .unwrap();
        let block = encoder
            .encode(&[(b"fresh-field".as_slice(), b"value".as_slice())])
            .unwrap();
        for cut in 1..6usize {
            assert!(
                decoder.decode(&block[..block.len() - cut]).is_err(),
                "truncation by {cut} must fail"
            );
        }
        // Oversized insert instruction: value length 5000 exceeds capacity.
        let mut oversized = hexbytes(concat!("01c105"));
        oversized.extend(std::iter::repeat(b'x').take(5000));
        oversized.extend_from_slice(&hexbytes(concat!("00")));
        assert!(decoder.decode(&oversized).is_err());
        // Relative index 0 against Base 0.
        assert!(decoder.decode(&hexbytes(concat!("00000080"))).is_err());
        // Sign bit 1 with Delta Base >= Required Insert Count.
        assert!(decoder.decode(&hexbytes(concat!("0001ff80"))).is_err());
        // Huffman payload that decodes into EOS.
        assert!(decoder.decode(&hexbytes(concat!("000020030104ff"))).is_err());
    }

    #[test]
    fn repeated_field_lists_compress_to_a_few_bytes() {
        let mut encoder = Encoder::new(4096).unwrap();
        let mut decoder = Decoder::new(4096).unwrap();
        let fields: Vec<(&[u8], &[u8])> = vec![
            (
                b":path",
                b"/awg.session.v1.SessionService/GetSessionMetadata",
            ),
            (b"content-type", b"application/proto"),
            (b"user-agent", b"amneziawg-android"),
            (b"x-wpack-peer", &[b'k'; 44]),
        ];
        let plain: usize = fields.iter().map(|(n, v)| n.len() + v.len()).sum();
        let mut total = 0usize;
        for _ in 0..100 {
            let block = encoder.encode(&fields).unwrap();
            assert_eq!(decoder.decode(&block).unwrap(), {
                fields
                    .iter()
                    .map(|(n, v)| (n.to_vec(), v.to_vec()))
                    .collect::<Vec<_>>()
            });
            total += block.len();
        }
        let average = total as f64 / 100.0;
        assert!(
            average < plain as f64 / 8.0,
            "average block {average:.1}B should beat 1/8 of the {plain}B plain form"
        );
    }
}
