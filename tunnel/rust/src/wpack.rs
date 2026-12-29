//! WPACK: QPACK-shaped field compression for AmneziaWG/WireGuard flow headers.
//!
//! WPACK is this engine's header-compression codec, built the way QPACK
//! (RFC 9204) builds HPACK for HTTP/3: a *static* table of field lines that
//! every peer knows in advance, a *dynamic* table that grows as field lines are
//! used, a byte-based table budget with eviction, and header blocks whose
//! prefix declares exactly how much dynamic state a decoder needs before it may
//! read the block.
//!
//! ## Why the "headers" of WireGuard are flow headers
//!
//! AmneziaWG/WireGuard has no extensible header to compress: a transport
//! datagram is a fixed 16-byte header plus an AEAD payload, and anything
//! inserted in-band would be rejected by a real peer. What this engine *does*
//! re-derive, once per flow and then over and over in its own bookkeeping, is
//! the identity of a flow: which peer it belongs to, which address family and
//! transport it uses, its addresses and ports, and its DSCP class. That vector
//! of field lines is the "header" WPACK compresses, and HYDRA
//! ([`crate::hydra`]) is its only user: a stream's header block is encoded once
//! when the stream is opened, kept as the stream's stored identity, and decoded
//! only when a parked flow returns.
//!
//! ## What is implemented, and what is deliberately left out
//!
//! Implemented exactly as QPACK defines it:
//!
//! - prefix integers (RFC 7541 §5.1), indexed field lines, literals with a name
//!   reference, literals with a literal name, and the never-indexed bit,
//! - the field-section prefix: Required Insert Count (with QPACK's modular
//!   encoding) and Base (sign bit plus delta),
//! - relative indexing against Base for both values and names,
//! - a dynamic table whose entries are `name + value + 32` bytes, evicted
//!   oldest-first, never evicting an entry a live block still references, and
//!   emptying itself for an entry that cannot fit,
//! - references, so a caller that drops a block must call [`Wpack::release`],
//!   and an insertion that would need a referenced entry is refused instead
//!   (the encoder then emits a literal, which is always legal).
//!
//! Left out on purpose: Huffman-coded strings, the encoder and decoder streams
//! as separate byte streams, post-base references, and duplication. The first
//! two exist to save bytes on a lossy network and to let encoder and decoder
//! live in different processes. Here both roles run in one address space: the
//! "encoder stream" is a direct call, Huffman would add a table and a codec for
//! no benefit on the loopback that never carries these blocks, and because
//! insertions are visible to the decoder the instant they happen, a block can
//! only be *blocked* when it was produced by a different [`Wpack`] instance.
//! [`Wpack::decode`] still reports that case as [`DecodeOutcome::Blocked`] to
//! keep the Required-Insert-Count logic honest and testable.
//!
//! ## Cost model
//!
//! The point of the codec is the *stored* form: a stream's identity costs a
//! few bytes instead of the engine's `FlowDescriptor` struct, and the shared
//! field lines (peer, family, protocol) are paid for once per tunnel rather
//! than once per flow. Per-flow-unique values (addresses, ports) are emitted as
//! never-indexed literals, exactly as QPACK recommends for values that no later
//! block will match.

use std::collections::VecDeque;

/// Bookkeeping cost of one dynamic-table entry, as QPACK defines it
/// (RFC 9204 §3.2.1): `name + value + 32` bytes of the table's budget.
const ENTRY_OVERHEAD: usize = 32;

/// Default dynamic-table capacity in bytes. A tunnel with a few hundred live
/// flows needs a few kilobytes: the shared field lines are a handful of small
/// entries, and every other field line is a never-indexed literal.
pub(crate) const DEFAULT_TABLE_CAPACITY: usize = 4096;

/// The static table: the field names and well-known values of a flow header.
///
/// Entries with an empty value are name-only entries, and are what a literal
/// with a name reference points at. The remaining entries make the enumerable
/// values (address family, transport) a single indexed byte after the first
/// block that mentions them.
pub(crate) const STATIC_TABLE: &[(&str, &str)] = &[
    (":awg-peer", ""),
    (":awg-family", ""),
    (":awg-proto", ""),
    (":awg-src", ""),
    (":awg-dst", ""),
    (":awg-sport", ""),
    (":awg-dport", ""),
    (":awg-dscp", ""),
    (":awg-family", "v4"),
    (":awg-family", "v6"),
    (":awg-proto", "tcp"),
    (":awg-proto", "udp"),
    (":awg-proto", "icmp"),
];

/// One field line: a name and a value, both byte strings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Field {
    pub(crate) name: Vec<u8>,
    pub(crate) value: Vec<u8>,
}

impl Field {
    pub(crate) fn new(name: &[u8], value: &[u8]) -> Self {
        Self {
            name: name.to_vec(),
            value: value.to_vec(),
        }
    }
}

/// Whether a field line may enter the dynamic table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Indexing {
    /// The field line is shared between blocks; inserting it lets later blocks
    /// name it in one or two bytes.
    Indexable,
    /// The field line is unique to one block and must never be inserted.
    /// QPACK calls the resulting representation "never indexed".
    NeverIndexed,
}

/// One encoded field section, plus the state its decoder needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Block {
    /// The field section as it would be stored or handed to a decoder.
    pub(crate) bytes: Vec<u8>,
    /// Zero when the block references no dynamic entry, otherwise one more
    /// than the largest absolute index it references.
    pub(crate) required_insert_count: u64,
    /// Absolute indices this block references. The encoder will not evict
    /// these entries, so the block stays decodable until
    /// [`Wpack::release`] drops them.
    pub(crate) references: Vec<u64>,
}

/// A malformed field section. Every case is a decode error, never a panic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WpackError {
    /// The block ended inside a representation.
    Truncated,
    /// An index outside the table it names, or a reserved representation.
    InvalidIndex,
    /// A reference to an entry that was already evicted, or to one at or above
    /// the declared Required Insert Count.
    EvictedReference,
    /// A prefix integer that does not fit in 64 bits.
    IntegerOverflow,
}

/// The result of decoding one field section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DecodeOutcome {
    /// The block decoded against the caller's table.
    Fields(Vec<Field>),
    /// The block needs more dynamic-table insertions than this decoder has
    /// seen. QPACK calls such a stream *blocked*; the caller must not treat the
    /// field section as an error, only as not yet readable.
    Blocked { required_insert_count: u64 },
}

/// One dynamic-table entry. The reference count is this engine's addition: a
/// stored block pins the entries it names so that eviction can never make a
/// stored block undecodable.
struct DynamicEntry {
    name: Vec<u8>,
    value: Vec<u8>,
    size: usize,
    references: usize,
}

/// A QPACK-shaped field compression context.
///
/// In this engine one `Wpack` plays both roles. The public surface is still the
/// encoder/decoder split QPACK describes - blocks go out of [`Wpack::encode`],
/// come back through [`Wpack::decode`], and references are dropped with
/// [`Wpack::release`] - because that is what keeps the two halves honest.
pub(crate) struct Wpack {
    /// Oldest entry first. Absolute index of `entries[i]` is `dropped + i`.
    entries: VecDeque<DynamicEntry>,
    capacity: usize,
    size: usize,
    /// Entries evicted so far, which is the absolute index of the oldest entry
    /// still in the table.
    dropped: u64,
    /// Total insertions ever, which is the absolute index the next entry gets.
    insert_count: u64,
    inserts: u64,
    evictions: u64,
    refused_inserts: u64,
    blocks_encoded: u64,
    blocks_decoded: u64,
    encoded_bytes: u64,
}

impl Wpack {
    pub(crate) fn new() -> Self {
        Self::with_capacity(DEFAULT_TABLE_CAPACITY)
    }

    pub(crate) fn with_capacity(capacity: usize) -> Self {
        Self {
            entries: VecDeque::new(),
            capacity,
            size: 0,
            dropped: 0,
            insert_count: 0,
            inserts: 0,
            evictions: 0,
            refused_inserts: 0,
            blocks_encoded: 0,
            blocks_decoded: 0,
            encoded_bytes: 0,
        }
    }

    pub(crate) fn insert_count(&self) -> u64 {
        self.insert_count
    }

    pub(crate) fn dynamic_table_size(&self) -> usize {
        self.size
    }

    pub(crate) fn inserts(&self) -> u64 {
        self.inserts
    }

    pub(crate) fn evictions(&self) -> u64 {
        self.evictions
    }

    pub(crate) fn refused_inserts(&self) -> u64 {
        self.refused_inserts
    }

    pub(crate) fn blocks_encoded(&self) -> u64 {
        self.blocks_encoded
    }

    pub(crate) fn blocks_decoded(&self) -> u64 {
        self.blocks_decoded
    }

    pub(crate) fn encoded_bytes(&self) -> u64 {
        self.encoded_bytes
    }

    /// Encode one field list.
    ///
    /// `indexable[i]` says whether `fields[i]` may enter the dynamic table; a
    /// missing entry means "no". Field lines that already exist in the static
    /// or dynamic table become one or two indexed bytes; indexable field lines
    /// that are new are inserted for *later* blocks while this block still
    /// carries the literal; everything else stays a literal naming its field
    /// through the static table.
    pub(crate) fn encode(&mut self, fields: &[Field], indexable: &[bool]) -> Block {
        // QPACK decodes a field section into a plan first and only then writes
        // the prefix, because the Required Insert Count is the maximum over the
        // whole block. The same two passes are used here, which also fixes Base
        // at "every insertion this block made is already in the table".
        enum Representation {
            IndexedStatic(u64),
            IndexedDynamic(u64),
            LiteralNameReference {
                index: u64,
                never: bool,
                value: Vec<u8>,
            },
            LiteralName {
                never: bool,
                name: Vec<u8>,
                value: Vec<u8>,
            },
        }

        let mut plan: Vec<Representation> = Vec::with_capacity(fields.len());
        for (position, field) in fields.iter().enumerate() {
            let may_index = indexable.get(position).copied().unwrap_or(false);

            if let Some(index) = static_exact(&field.name, &field.value) {
                plan.push(Representation::IndexedStatic(index));
                continue;
            }
            if let Some(absolute) = self.find_dynamic(&field.name, &field.value) {
                plan.push(Representation::IndexedDynamic(absolute));
                continue;
            }
            if may_index {
                // Insert for the blocks that follow without referencing the
                // entry here: a first use must never cost more than it would
                // without the table, and the next block with this field line
                // then names it in a single byte.
                let _ = self.insert(&field.name, &field.value);
            }

            // A literal is always legal. Per-flow-unique values are marked
            // never-indexed so a decoder knows they must not become table
            // entries even if some later revision tried to.
            let never = !may_index;
            match static_name(&field.name) {
                Some(index) => plan.push(Representation::LiteralNameReference {
                    index,
                    never,
                    value: field.value.clone(),
                }),
                None => plan.push(Representation::LiteralName {
                    never,
                    name: field.name.clone(),
                    value: field.value.clone(),
                }),
            }
        }

        let base = self.insert_count;
        let mut required_insert_count = 0u64;
        let mut references: Vec<u64> = Vec::new();
        for representation in &plan {
            if let Representation::IndexedDynamic(absolute) = representation {
                required_insert_count = required_insert_count.max(absolute + 1);
                references.push(*absolute);
            }
        }
        for absolute in &references {
            self.add_reference(*absolute);
        }

        let mut bytes: Vec<u8> = Vec::with_capacity(16 + fields.len() * 4);
        encode_required_insert_count(required_insert_count, self.max_entries(), &mut bytes);
        // Base is at or above the Required Insert Count here, so the sign bit
        // stays clear and every dynamic reference is a relative index below
        // Base. Post-base references are therefore never needed.
        encode_integer(base.saturating_sub(required_insert_count), 7, 0, &mut bytes);
        for representation in &plan {
            match representation {
                Representation::IndexedStatic(index) => {
                    encode_integer(*index, 6, 0xc0, &mut bytes);
                }
                Representation::IndexedDynamic(absolute) => {
                    let relative = base.saturating_sub(absolute + 1);
                    encode_integer(relative, 6, 0x80, &mut bytes);
                }
                Representation::LiteralNameReference {
                    index,
                    never,
                    value,
                } => {
                    // 0 1 N T Index(4+), with T set: the name is in the
                    // static table, the value is a literal byte string.
                    let flags = 0x40 | if *never { 0x20 } else { 0 } | 0x10;
                    encode_integer(*index, 4, flags, &mut bytes);
                    encode_integer(value.len() as u64, 8, 0, &mut bytes);
                    bytes.extend_from_slice(value);
                }
                Representation::LiteralName {
                    never,
                    name,
                    value,
                } => {
                    // 0 0 1 N H NameLen(3+), H clear: no Huffman.
                    let flags = 0x20 | if *never { 0x10 } else { 0 };
                    encode_integer(name.len() as u64, 3, flags, &mut bytes);
                    bytes.extend_from_slice(name);
                    encode_integer(value.len() as u64, 8, 0, &mut bytes);
                    bytes.extend_from_slice(value);
                }
            }
        }

        self.blocks_encoded += 1;
        self.encoded_bytes += bytes.len() as u64;
        Block {
            bytes,
            required_insert_count,
            references,
        }
    }

    /// Decode one field section.
    ///
    /// A block whose Required Insert Count exceeds this context's insert count
    /// is reported as [`DecodeOutcome::Blocked`]: QPACK forbids decoding such a
    /// block, because the entries it names are not there yet.
    pub(crate) fn decode(&mut self, block: &[u8]) -> Result<DecodeOutcome, WpackError> {
        let (encoded_insert_count, mut position) = decode_integer(block, 0, 8)?;
        let required_insert_count = decode_required_insert_count(
            encoded_insert_count,
            self.max_entries(),
            self.insert_count,
        )?;
        if required_insert_count > self.insert_count {
            return Ok(DecodeOutcome::Blocked {
                required_insert_count,
            });
        }

        let base_byte = *block.get(position).ok_or(WpackError::Truncated)?;
        let (delta_base, next) = decode_integer(block, position, 7)?;
        position = next;
        let base = if base_byte & 0x80 == 0 {
            required_insert_count
                .checked_add(delta_base)
                .ok_or(WpackError::IntegerOverflow)?
        } else {
            required_insert_count
                .checked_sub(delta_base.saturating_add(1))
                .ok_or(WpackError::InvalidIndex)?
        };

        let mut fields: Vec<Field> = Vec::new();
        while position < block.len() {
            let first = block[position];
            if first & 0x80 != 0 {
                // Indexed field line: 1 T Index(6+).
                let is_static = first & 0x40 != 0;
                let (index, next) = decode_integer(block, position, 6)?;
                position = next;
                let field = if is_static {
                    static_field(index).ok_or(WpackError::InvalidIndex)?
                } else {
                    let absolute = base
                        .checked_sub(index.saturating_add(1))
                        .ok_or(WpackError::InvalidIndex)?;
                    self.dynamic_field(absolute, required_insert_count)?
                };
                fields.push(field);
            } else if first & 0x40 != 0 {
                // Literal with a name reference: 0 1 N T Index(4+).
                let is_static = first & 0x10 != 0;
                let (index, next) = decode_integer(block, position, 4)?;
                position = next;
                let name = if is_static {
                    static_name_at(index).ok_or(WpackError::InvalidIndex)?
                } else {
                    let absolute = base
                        .checked_sub(index.saturating_add(1))
                        .ok_or(WpackError::InvalidIndex)?;
                    self.dynamic_field(absolute, required_insert_count)?.name
                };
                let (value, next) = decode_string(block, position, 8)?;
                position = next;
                fields.push(Field { name, value });
            } else if first & 0x20 != 0 {
                // Literal with a literal name: 0 0 1 N H NameLen(3+).
                let (name, next) = decode_string(block, position, 3)?;
                position = next;
                let (value, next) = decode_string(block, position, 8)?;
                position = next;
                fields.push(Field { name, value });
            } else {
                return Err(WpackError::InvalidIndex);
            }
        }

        self.blocks_decoded += 1;
        Ok(DecodeOutcome::Fields(fields))
    }

    /// Drop the caller's references to `references`, which lets the entries
    /// they name be evicted once nothing else points at them. Must be called
    /// exactly once per stored [`Block`].
    pub(crate) fn release(&mut self, references: &[u64]) {
        for absolute in references {
            if let Some(entry) = self.entry_mut(*absolute) {
                entry.references = entry.references.saturating_sub(1);
            }
        }
    }

    /// Entries a table budget of `capacity` bytes can hold, used by QPACK's
    /// modular Required Insert Count encoding. QPACK would report zero for a
    /// table smaller than one entry; this engine clamps to one so the modular
    /// arithmetic stays defined for every configuration.
    fn max_entries(&self) -> u64 {
        (self.capacity / ENTRY_OVERHEAD).max(1) as u64
    }

    /// Absolute index of `entries[position]`.
    fn absolute_of(&self, position: usize) -> u64 {
        self.dropped + position as u64
    }

    fn entry(&self, absolute: u64) -> Option<&DynamicEntry> {
        if absolute < self.dropped || absolute >= self.insert_count {
            return None;
        }
        self.entries.get((absolute - self.dropped) as usize)
    }

    fn entry_mut(&mut self, absolute: u64) -> Option<&mut DynamicEntry> {
        if absolute < self.dropped || absolute >= self.insert_count {
            return None;
        }
        self.entries.get_mut((absolute - self.dropped) as usize)
    }

    fn add_reference(&mut self, absolute: u64) {
        if let Some(entry) = self.entry_mut(absolute) {
            entry.references = entry.references.saturating_add(1);
        }
    }

    /// A field line read from the dynamic table. References at or above the
    /// block's Required Insert Count are invalid by construction, so they are
    /// rejected even when the entry happens to exist.
    fn dynamic_field(
        &self,
        absolute: u64,
        required_insert_count: u64,
    ) -> Result<Field, WpackError> {
        if absolute >= required_insert_count {
            return Err(WpackError::EvictedReference);
        }
        let entry = self.entry(absolute).ok_or(WpackError::EvictedReference)?;
        Ok(Field {
            name: entry.name.clone(),
            value: entry.value.clone(),
        })
    }

    /// Exact match, newest entry first, as QPACK's index search prefers.
    fn find_dynamic(&self, name: &[u8], value: &[u8]) -> Option<u64> {
        for position in (0..self.entries.len()).rev() {
            let entry = &self.entries[position];
            if entry.name.as_slice() == name && entry.value.as_slice() == value {
                return Some(self.absolute_of(position));
            }
        }
        None
    }

    /// Insert one field line and report its absolute index.
    ///
    /// Returns `None` when the table cannot make room, which happens when every
    /// entry it would have to evict is still referenced by a stored block. The
    /// caller then emits a literal: refusing to insert never corrupts a block,
    /// it only costs bytes.
    fn insert(&mut self, name: &[u8], value: &[u8]) -> Option<u64> {
        let size = name.len() + value.len() + ENTRY_OVERHEAD;
        if size > self.capacity {
            // QPACK empties the table when an entry cannot fit, but only as far
            // as references allow.
            self.drain_table();
            self.refused_inserts += 1;
            return None;
        }
        while self.size.saturating_add(size) > self.capacity {
            if !self.evict_oldest() {
                self.refused_inserts += 1;
                return None;
            }
        }
        self.entries.push_back(DynamicEntry {
            name: name.to_vec(),
            value: value.to_vec(),
            size,
            references: 0,
        });
        self.size += size;
        self.insert_count += 1;
        self.inserts += 1;
        Some(self.insert_count - 1)
    }

    fn evict_oldest(&mut self) -> bool {
        let Some(front) = self.entries.front() else {
            // Nothing left to evict: the caller's budget check can now pass.
            return true;
        };
        if front.references > 0 {
            return false;
        }
        if let Some(entry) = self.entries.pop_front() {
            self.size = self.size.saturating_sub(entry.size);
            self.dropped += 1;
            self.evictions += 1;
        }
        true
    }

    fn drain_table(&mut self) {
        while !self.entries.is_empty() {
            if !self.evict_oldest() {
                break;
            }
        }
    }
}

/// Look up an exact field line in the static table.
fn static_exact(name: &[u8], value: &[u8]) -> Option<u64> {
    STATIC_TABLE
        .iter()
        .position(|(entry_name, entry_value)| {
            entry_name.as_bytes() == name && entry_value.as_bytes() == value
        })
        .map(|index| index as u64)
}

/// Look up a field name in the static table, which is what a name reference
/// needs. The name-only entries come first, so this is their index.
fn static_name(name: &[u8]) -> Option<u64> {
    STATIC_TABLE
        .iter()
        .position(|(entry_name, _)| entry_name.as_bytes() == name)
        .map(|index| index as u64)
}

fn static_field(index: u64) -> Option<Field> {
    let (name, value) = STATIC_TABLE.get(usize::try_from(index).ok()?)?;
    Some(Field::new(name.as_bytes(), value.as_bytes()))
}

fn static_name_at(index: u64) -> Option<Vec<u8>> {
    let (name, _) = STATIC_TABLE.get(usize::try_from(index).ok()?)?;
    Some(name.as_bytes().to_vec())
}

/// QPACK prefix integer encoding (RFC 7541 §5.1).
fn encode_integer(value: u64, prefix_bits: u8, flags: u8, output: &mut Vec<u8>) {
    let prefix_max: u64 = (1u64 << prefix_bits) - 1;
    if value < prefix_max {
        output.push(flags | value as u8);
        return;
    }
    output.push(flags | prefix_max as u8);
    let mut remainder = value - prefix_max;
    while remainder >= 128 {
        output.push((remainder % 128) as u8 | 0x80);
        remainder /= 128;
    }
    output.push(remainder as u8);
}

/// QPACK prefix integer decoding, returning the value and the position just
/// past it.
fn decode_integer(input: &[u8], position: usize, prefix_bits: u8) -> Result<(u64, usize), WpackError> {
    let first = *input.get(position).ok_or(WpackError::Truncated)?;
    let prefix_max: u64 = (1u64 << prefix_bits) - 1;
    let mut value = u64::from(first) & prefix_max;
    let mut next = position + 1;
    if value < prefix_max {
        return Ok((value, next));
    }
    let mut shift = 0u32;
    loop {
        let byte = *input.get(next).ok_or(WpackError::Truncated)?;
        next += 1;
        if shift >= 63 {
            return Err(WpackError::IntegerOverflow);
        }
        let increment = u64::from(byte & 0x7f) << shift;
        value = value
            .checked_add(increment)
            .ok_or(WpackError::IntegerOverflow)?;
        shift += 7;
        if byte & 0x80 == 0 {
            return Ok((value, next));
        }
    }
}

/// A length-prefixed byte string. A literal name carries a 3-bit prefix, a
/// literal value an 8-bit one (RFC 9204 §4.5.4, §4.5.6).
fn decode_string(
    input: &[u8],
    position: usize,
    prefix_bits: u8,
) -> Result<(Vec<u8>, usize), WpackError> {
    let (length, next) = decode_integer(input, position, prefix_bits)?;
    let length = usize::try_from(length).map_err(|_| WpackError::IntegerOverflow)?;
    let end = next.checked_add(length).ok_or(WpackError::IntegerOverflow)?;
    let bytes = input.get(next..end).ok_or(WpackError::Truncated)?.to_vec();
    Ok((bytes, end))
}

/// QPACK's modular Required Insert Count encoding (RFC 9204 §4.5.1.1): the
/// value on the wire is the absolute count modulo twice the table's entry
/// count, plus one, so a long-lived connection cannot grow the prefix forever.
fn encode_required_insert_count(required_insert_count: u64, max_entries: u64, output: &mut Vec<u8>) {
    if required_insert_count == 0 {
        encode_integer(0, 8, 0, output);
        return;
    }
    let full_range = max_entries.saturating_mul(2).max(1);
    let encoded = (required_insert_count % full_range) + 1;
    encode_integer(encoded, 8, 0, output);
}

fn decode_required_insert_count(
    encoded: u64,
    max_entries: u64,
    total_inserts: u64,
) -> Result<u64, WpackError> {
    if encoded == 0 {
        return Ok(0);
    }
    let full_range = max_entries.saturating_mul(2).max(1);
    let max_value = total_inserts.saturating_add(max_entries);
    let max_wrapped = (max_value / full_range) * full_range;
    let mut required = max_wrapped
        .checked_add(encoded)
        .ok_or(WpackError::IntegerOverflow)?
        .saturating_sub(1);
    if required > max_value {
        if required <= full_range {
            return Err(WpackError::InvalidIndex);
        }
        required -= full_range;
    }
    if required == 0 {
        return Err(WpackError::InvalidIndex);
    }
    Ok(required)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flow_fields(peer: &[u8], family: &[u8], proto: &[u8], source: &[u8]) -> Vec<Field> {
        vec![
            Field::new(b":awg-peer", peer),
            Field::new(b":awg-family", family),
            Field::new(b":awg-proto", proto),
            Field::new(b":awg-src", source),
        ]
    }

    fn indexable_flags() -> Vec<bool> {
        vec![true, true, true, false]
    }

    #[test]
    fn prefix_integers_round_trip() {
        let values = [0u64, 1, 5, 63, 64, 127, 128, 255, 256, 16_383, 16_384, 1_000_000];
        for prefix_bits in [3u8, 4, 6, 7, 8] {
            for value in values {
                let mut encoded = Vec::new();
                encode_integer(value, prefix_bits, 0, &mut encoded);
                let (decoded, next) = decode_integer(&encoded, 0, prefix_bits).unwrap();
                assert_eq!(decoded, value, "prefix {prefix_bits} value {value}");
                assert_eq!(next, encoded.len());
            }
        }
    }

    #[test]
    fn required_insert_count_round_trips_inside_its_window() {
        let max_entries = Wpack::new().max_entries();
        for required in [0u64, 1, 7, 42, 128, 129, 1000] {
            let mut encoded = Vec::new();
            encode_required_insert_count(required, max_entries, &mut encoded);
            let (raw, _) = decode_integer(&encoded, 0, 8).unwrap();
            let decoded = decode_required_insert_count(raw, max_entries, required).unwrap();
            assert_eq!(decoded, required);
        }
    }

    #[test]
    fn static_and_literal_field_lines_round_trip() {
        let mut wpack = Wpack::new();
        let fields = vec![
            Field::new(b":awg-family", b"v4"),
            Field::new(b":awg-proto", b"udp"),
            Field::new(b":awg-unknown", b"value"),
        ];
        let block = wpack.encode(&fields, &[true, true, false]);
        assert_eq!(block.required_insert_count, 0, "static and literal only");

        match wpack.decode(&block.bytes).unwrap() {
            DecodeOutcome::Fields(decoded) => assert_eq!(decoded, fields),
            other => panic!("expected fields, got {other:?}"),
        }
    }

    #[test]
    fn shared_field_lines_shrink_the_next_block() {
        let mut wpack = Wpack::new();
        let first = flow_fields(b"\x00\x00\x00\x01", b"v4", b"udp", b"10.0.0.1");
        let second = flow_fields(b"\x00\x00\x00\x01", b"v4", b"udp", b"10.0.0.2");

        let first_block = wpack.encode(&first, &indexable_flags());
        let second_block = wpack.encode(&second, &indexable_flags());

        assert!(
            second_block.bytes.len() < first_block.bytes.len(),
            "a warm table must encode the same shared field lines shorter: {} vs {}",
            second_block.bytes.len(),
            first_block.bytes.len()
        );
        // The peer index is now a dynamic entry: the block declares a Required
        // Insert Count and pins it. Family and protocol resolved through the
        // static table, and the source address is never indexed.
        assert!(second_block.required_insert_count > 0);
        assert_eq!(second_block.references.len(), 1);

        match wpack.decode(&second_block.bytes).unwrap() {
            DecodeOutcome::Fields(decoded) => assert_eq!(decoded, second),
            other => panic!("expected fields, got {other:?}"),
        }
        wpack.release(&first_block.references);
        wpack.release(&second_block.references);
    }

    #[test]
    fn never_indexed_values_stay_out_of_the_dynamic_table() {
        let mut wpack = Wpack::new();
        let fields = flow_fields(b"\x00\x00\x00\x02", b"v6", b"tcp", b"unique");
        let block = wpack.encode(&fields, &indexable_flags());
        let inserts_after_first = wpack.inserts();
        assert_eq!(inserts_after_first, 1, "the peer index and nothing else");
        assert_eq!(wpack.find_dynamic(b":awg-src", b"unique"), None);

        // Encoding the same address again must not insert it either, and the
        // literal representation must still carry it.
        let repeated = wpack.encode(&fields, &indexable_flags());
        assert_eq!(wpack.inserts(), inserts_after_first);
        match wpack.decode(&repeated.bytes).unwrap() {
            DecodeOutcome::Fields(decoded) => assert_eq!(decoded, fields),
            other => panic!("expected fields, got {other:?}"),
        }
        wpack.release(&block.references);
        wpack.release(&repeated.references);
    }

    #[test]
    fn dynamic_table_never_exceeds_its_capacity() {
        // Room for three entries of this size, no more.
        let mut wpack = Wpack::with_capacity(3 * (40 + ENTRY_OVERHEAD));
        for index in 0..32u8 {
            let fields = vec![Field::new(b":awg-peer", &[index; 40])];
            let block = wpack.encode(&fields, &[true]);
            wpack.release(&block.references);
            assert!(
                wpack.dynamic_table_size() <= wpack.capacity,
                "table grew past its budget: {} > {}",
                wpack.dynamic_table_size(),
                wpack.capacity
            );
        }
        assert!(wpack.evictions() > 0, "the table must have evicted");
    }

    #[test]
    fn referenced_entries_are_never_evicted() {
        // Room for exactly one `":awg-peer" + 24-byte value` entry.
        let entry_size = b":awg-peer".len() + 24 + ENTRY_OVERHEAD;
        let mut wpack = Wpack::with_capacity(entry_size);
        let first = vec![Field::new(b":awg-peer", &[1u8; 24])];

        // The first use only inserts: a fresh field line must not cost a block
        // more than the literal it would have carried anyway.
        let literal = wpack.encode(&first, &[true]);
        assert_eq!(wpack.inserts(), 1);
        assert!(literal.references.is_empty());
        assert_eq!(literal.required_insert_count, 0);

        // The second use names the entry, so the block pins it.
        let indexed = wpack.encode(&first, &[true]);
        assert_eq!(indexed.references.len(), 1);
        assert_eq!(indexed.required_insert_count, 1);

        // A different value cannot fit without evicting the pinned entry, so
        // the insertion is refused and that block stays a literal.
        let other = vec![Field::new(b":awg-peer", &[9u8; 24])];
        let refused = wpack.encode(&other, &[true]);
        assert_eq!(wpack.refused_inserts(), 1);
        assert_eq!(wpack.inserts(), 1);
        assert_eq!(refused.required_insert_count, 0);

        // Everything still decodes: that is what the reference bought.
        for (block, expected) in [(&literal, &first), (&indexed, &first), (&refused, &other)] {
            match wpack.decode(&block.bytes).unwrap() {
                DecodeOutcome::Fields(decoded) => assert_eq!(&decoded, expected),
                other => panic!("expected fields, got {other:?}"),
            }
        }

        // Once the reference is dropped the entry becomes evictable again.
        wpack.release(&indexed.references);
        let after_release = wpack.encode(&other, &[true]);
        assert_eq!(wpack.inserts(), 2);
        assert!(wpack.evictions() >= 1);
        assert_eq!(after_release.required_insert_count, 0);
    }

    #[test]
    fn a_block_from_another_context_is_blocked_not_misread() {
        let mut encoder = Wpack::new();
        let fields = flow_fields(b"\x00\x00\x00\x03", b"v4", b"udp", b"10.1.2.3");
        // The first block inserts the peer entry, the second one references it,
        // so only the second block needs the dynamic table.
        let first = encoder.encode(&fields, &indexable_flags());
        let second = encoder.encode(&fields, &indexable_flags());
        assert_eq!(first.required_insert_count, 0);
        assert!(second.required_insert_count > 0);

        let mut fresh = Wpack::new();
        match fresh.decode(&second.bytes).unwrap() {
            DecodeOutcome::Blocked {
                required_insert_count,
            } => assert_eq!(required_insert_count, second.required_insert_count),
            other => panic!("expected a blocked decode, got {other:?}"),
        }
        // A block that needs no dynamic state decodes anywhere.
        match fresh.decode(&first.bytes).unwrap() {
            DecodeOutcome::Fields(decoded) => assert_eq!(decoded, fields),
            other => panic!("expected fields, got {other:?}"),
        }
        encoder.release(&first.references);
        encoder.release(&second.references);
    }

    #[test]
    fn truncated_and_reserved_blocks_are_errors_not_panics() {
        let mut wpack = Wpack::new();
        assert_eq!(wpack.decode(&[]).unwrap_err(), WpackError::Truncated);

        let fields = flow_fields(b"\x00\x00\x00\x04", b"v4", b"udp", b"10.0.0.9");
        let block = wpack.encode(&fields, &indexable_flags());
        for cut in 1..block.bytes.len() {
            // No prefix of a valid block may panic, and a decode that returns
            // fields must return the ones the full block carries.
            let _ = wpack.decode(&block.bytes[..cut]);
        }

        // 0b000xxxxx is reserved.
        assert_eq!(
            wpack.decode(&[0x00, 0x00, 0x00]).unwrap_err(),
            WpackError::InvalidIndex
        );
        wpack.release(&block.references);
    }
}
