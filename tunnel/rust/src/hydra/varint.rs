//! QUIC variable-length integers (RFC 9000 §16), the integer encoding HTTP/3
//! uses for every frame field.
//!
//! The two most significant bits of the first byte give the encoded length, so
//! a decoder never needs an external length prefix:
//!
//! | Prefix | Length | Usable bits |
//! |--------|--------|-------------|
//! | `00`   | 1      | 6           |
//! | `01`   | 2      | 14          |
//! | `10`   | 4      | 30          |
//! | `11`   | 8      | 62          |

use super::HydraError;

/// Largest value a QUIC varint can carry (2^62 - 1).
pub(crate) const VARINT_MAX: u64 = (1u64 << 62) - 1;

/// Encoded length of `value`, saturating at the 8-byte form.
pub(crate) fn varint_len(value: u64) -> usize {
    match value.min(VARINT_MAX) {
        0..=0x3f => 1,
        0x40..=0x3fff => 2,
        0x4000..=0x3fff_ffff => 4,
        _ => 8,
    }
}

/// Append `value` in its shortest varint form.
///
/// Out-of-range values saturate to [`VARINT_MAX`] instead of panicking: HYDRA
/// only ever encodes window sizes and frame lengths that it has already
/// validated, and a rejected datagram is always better than a crashed tunnel
/// if that ever stops being true.
pub(crate) fn write_varint(output: &mut Vec<u8>, value: u64) {
    let value = value.min(VARINT_MAX);
    match varint_len(value) {
        1 => output.push(value as u8),
        2 => output.extend_from_slice(&(value as u16 | 0x4000).to_be_bytes()),
        4 => output.extend_from_slice(&(value as u32 | 0x8000_0000).to_be_bytes()),
        _ => output.extend_from_slice(&(value | 0xc000_0000_0000_0000).to_be_bytes()),
    }
}

/// Read one varint, returning its value and its encoded length.
pub(crate) fn read_varint(input: &[u8]) -> Result<(u64, usize), HydraError> {
    let first = *input.first().ok_or(HydraError::Truncated)?;
    let length = 1usize << (first >> 6);
    if input.len() < length {
        return Err(HydraError::Truncated);
    }
    let mut value = u64::from(first & 0x3f);
    if let Some(rest) = input.get(1..length) {
        for byte in rest {
            value = (value << 8) | u64::from(*byte);
        }
    }
    Ok((value, length))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encoded(value: u64) -> Vec<u8> {
        let mut output = Vec::new();
        write_varint(&mut output, value);
        output
    }

    #[test]
    fn matches_the_rfc_9000_appendix_a_vectors() {
        // Example values from RFC 9000 Appendix A.1.
        assert_eq!(encoded(0), vec![0x00]);
        assert_eq!(encoded(37), vec![0x25]);
        assert_eq!(encoded(15293), vec![0x7b, 0xbd]);
        assert_eq!(encoded(494_878_333), vec![0x9d, 0x7f, 0x3e, 0x7d]);
        assert_eq!(
            encoded(151_288_809_941_952_652),
            vec![0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c]
        );
    }

    #[test]
    fn round_trips_every_length_class_and_boundary() {
        let values = [
            0,
            1,
            0x3f,
            0x40,
            0x3fff,
            0x4000,
            0x3fff_ffff,
            0x4000_0000,
            VARINT_MAX,
        ];
        for value in values {
            let bytes = encoded(value);
            assert_eq!(bytes.len(), varint_len(value), "length for {value}");
            let (decoded, used) = read_varint(&bytes).expect("valid varint");
            assert_eq!(decoded, value);
            assert_eq!(used, bytes.len());
        }
    }

    #[test]
    fn rejects_truncated_and_saturates_oversized_inputs() {
        assert_eq!(read_varint(&[]), Err(HydraError::Truncated));
        // A two-byte form that lost its second byte.
        assert_eq!(read_varint(&[0x7b]), Err(HydraError::Truncated));
        assert_eq!(read_varint(&[0xc2, 0x19]), Err(HydraError::Truncated));

        // Values above 2^62 - 1 saturate rather than truncating the top bits.
        let mut output = Vec::new();
        write_varint(&mut output, u64::MAX);
        let (decoded, _) = read_varint(&output).expect("valid varint");
        assert_eq!(decoded, VARINT_MAX);
    }

    #[test]
    fn encoded_lengths_are_shortest_possible() {
        assert_eq!(varint_len(0x3f), 1);
        assert_eq!(varint_len(0x40), 2);
        assert_eq!(varint_len(0x3fff), 2);
        assert_eq!(varint_len(0x4000), 4);
        assert_eq!(varint_len(0x3fff_ffff), 4);
        assert_eq!(varint_len(0x4000_0000), 8);
    }
}
