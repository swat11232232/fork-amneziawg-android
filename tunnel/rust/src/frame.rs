use bytemuck::{Pod, Zeroable};
use std::fmt;
use uuid::{Uuid, Version};

pub(crate) const FAST_HEADER_LEN: usize = std::mem::size_of::<FastHeader>();
const MAGIC: [u8; 4] = *b"AWGF";
const VERSION: u8 = 1;

/// Fixed-size, alignment-one header for auxiliary metadata frames.
///
/// Every multibyte integer is stored as little-endian bytes rather than as a
/// native integer. Consequently the layout is identical on all Android ABIs
/// and the bytemuck cast never has to handle padding or unaligned integer
/// accesses. The header is 36 bytes:
///
/// ```text
/// 0..4   magic "AWGF"
/// 4      format version
/// 5      header length
/// 6      flags (currently zero)
/// 7      reserved (must be zero)
/// 8..12  payload length, little-endian u32
/// 12..20 sequence, little-endian u64
/// 20..36 session UUID, RFC 4122 network byte order
/// ```
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Pod, Zeroable)]
pub(crate) struct FastHeader {
    magic: [u8; 4],
    version: u8,
    header_len: u8,
    flags: u8,
    reserved: u8,
    payload_len: [u8; 4],
    sequence: [u8; 8],
    session_id: [u8; 16],
}

impl FastHeader {
    fn new(payload_len: usize, sequence: u64, session_id: Uuid) -> Result<Self, FrameError> {
        ensure_uuid_v4(session_id)?;
        let payload_len = u32::try_from(payload_len).map_err(|_| FrameError::PayloadTooLarge)?;
        Ok(Self {
            magic: MAGIC,
            version: VERSION,
            header_len: FAST_HEADER_LEN as u8,
            flags: 0,
            reserved: 0,
            payload_len: payload_len.to_le_bytes(),
            sequence: sequence.to_le_bytes(),
            session_id: *session_id.as_bytes(),
        })
    }

    fn payload_len(&self) -> usize {
        u32::from_le_bytes(self.payload_len) as usize
    }

    fn sequence(&self) -> u64 {
        u64::from_le_bytes(self.sequence)
    }
}

/// A borrowed frame. Both the header and payload point into the original
/// byte slice; parsing does not allocate or copy the protobuf payload.
pub(crate) struct FastFrameRef<'a> {
    header: &'a FastHeader,
    payload: &'a [u8],
    session_id: Uuid,
}

impl<'a> FastFrameRef<'a> {
    pub(crate) fn header(&self) -> &'a FastHeader {
        self.header
    }

    pub(crate) fn payload(&self) -> &'a [u8] {
        self.payload
    }

    pub(crate) fn session_id(&self) -> Uuid {
        self.session_id
    }

    pub(crate) fn sequence(&self) -> u64 {
        self.header.sequence()
    }

    pub(crate) fn consumed(&self) -> usize {
        FAST_HEADER_LEN + self.payload.len()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FrameError {
    TooShort,
    InvalidHeader,
    InvalidMagic,
    UnsupportedVersion,
    UnsupportedFlags,
    InvalidHeaderLength,
    InvalidPayloadLength,
    TrailingBytes,
    PayloadTooLarge,
    InvalidSessionId,
}

impl fmt::Display for FrameError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::TooShort => "frame is shorter than its fixed header",
            Self::InvalidHeader => "frame header has an invalid memory layout",
            Self::InvalidMagic => "frame magic does not match AWGF",
            Self::UnsupportedVersion => "frame version is not supported",
            Self::UnsupportedFlags => "frame flags are not supported",
            Self::InvalidHeaderLength => "frame header length is invalid",
            Self::InvalidPayloadLength => "frame payload length exceeds the input",
            Self::TrailingBytes => "frame has trailing bytes",
            Self::PayloadTooLarge => "frame payload exceeds the u32 length field",
            Self::InvalidSessionId => "frame does not contain a version-4 UUID",
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for FrameError {}

/// Append a frame to a caller-owned buffer. The Pod header is serialized
/// directly from its in-memory representation, and the payload goes straight
/// to the destination without an intermediate frame allocation.
pub(crate) fn encode_frame_into(
    output: &mut Vec<u8>,
    payload: &[u8],
    sequence: u64,
    session_id: Uuid,
) -> Result<(), FrameError> {
    let header = FastHeader::new(payload.len(), sequence, session_id)?;
    output.extend_from_slice(bytemuck::bytes_of(&header));
    output.extend_from_slice(payload);
    Ok(())
}

pub(crate) fn encode_frame(
    payload: &[u8],
    sequence: u64,
    session_id: Uuid,
) -> Result<Vec<u8>, FrameError> {
    let capacity = FAST_HEADER_LEN
        .checked_add(payload.len())
        .ok_or(FrameError::PayloadTooLarge)?;
    let mut output = Vec::with_capacity(capacity);
    encode_frame_into(&mut output, payload, sequence, session_id)?;
    Ok(output)
}

/// Parse one frame and return the unconsumed suffix for stream framing.
pub(crate) fn parse_prefix<'a>(
    bytes: &'a [u8],
) -> Result<(FastFrameRef<'a>, &'a [u8]), FrameError> {
    if bytes.len() < FAST_HEADER_LEN {
        return Err(FrameError::TooShort);
    }

    let header = bytemuck::try_from_bytes::<FastHeader>(&bytes[..FAST_HEADER_LEN])
        .map_err(|_| FrameError::InvalidHeader)?;
    if header.magic != MAGIC {
        return Err(FrameError::InvalidMagic);
    }
    if header.version != VERSION {
        return Err(FrameError::UnsupportedVersion);
    }
    if header.flags != 0 {
        return Err(FrameError::UnsupportedFlags);
    }
    if header.header_len as usize != FAST_HEADER_LEN || header.reserved != 0 {
        return Err(FrameError::InvalidHeaderLength);
    }

    let end = FAST_HEADER_LEN
        .checked_add(header.payload_len())
        .ok_or(FrameError::InvalidPayloadLength)?;
    if end > bytes.len() {
        return Err(FrameError::InvalidPayloadLength);
    }
    let session_id = Uuid::from_slice(&header.session_id)
        .map_err(|_| FrameError::InvalidSessionId)?;
    ensure_uuid_v4(session_id)?;

    Ok((
        FastFrameRef {
            header,
            payload: &bytes[FAST_HEADER_LEN..end],
            session_id,
        },
        &bytes[end..],
    ))
}

/// Parse exactly one frame, rejecting bytes belonging to a following frame.
pub(crate) fn parse<'a>(bytes: &'a [u8]) -> Result<FastFrameRef<'a>, FrameError> {
    let (frame, remaining) = parse_prefix(bytes)?;
    if remaining.is_empty() {
        Ok(frame)
    } else {
        Err(FrameError::TrailingBytes)
    }
}

fn ensure_uuid_v4(id: Uuid) -> Result<(), FrameError> {
    if id.get_version() == Some(Version::Random) {
        Ok(())
    } else {
        Err(FrameError::InvalidSessionId)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id() -> Uuid {
        Uuid::parse_str("00112233-4455-4677-8899-aabbccddeeff").unwrap()
    }

    #[test]
    fn header_layout_is_stable_and_has_no_padding() {
        assert_eq!(FAST_HEADER_LEN, 36);
        assert_eq!(std::mem::align_of::<FastHeader>(), 1);
    }

    #[test]
    fn decoding_borrows_the_original_payload() {
        let payload = [1, 2, 3, 4, 5];
        let encoded = encode_frame(&payload, 42, id()).unwrap();
        let frame = parse(&encoded).unwrap();

        assert_eq!(frame.payload(), payload.as_slice());
        assert_eq!(frame.sequence(), 42);
        assert_eq!(frame.session_id(), id());
        assert_eq!(frame.consumed(), encoded.len());
        assert_eq!(frame.payload().as_ptr(), encoded[FAST_HEADER_LEN..].as_ptr());
        assert_eq!(frame.header().payload_len(), payload.len());
    }

    #[test]
    fn encoding_can_reuse_the_callers_buffer() {
        let mut output = Vec::new();
        encode_frame_into(&mut output, &[7, 8], 9, id()).unwrap();
        let frame = parse(&output).unwrap();
        assert_eq!(frame.payload(), [7, 8].as_slice());
        assert_eq!(frame.sequence(), 9);
    }

    #[test]
    fn parse_prefix_supports_concatenated_frames() {
        let first = encode_frame(&[1, 2], 1, id()).unwrap();
        let second = encode_frame(&[3, 4, 5], 2, id()).unwrap();
        let mut stream = first.clone();
        stream.extend_from_slice(&second);

        let (frame, remaining) = parse_prefix(&stream).unwrap();
        assert_eq!(frame.payload(), [1, 2].as_slice());
        assert_eq!(remaining, second.as_slice());
        assert_eq!(parse(remaining).unwrap().payload(), [3, 4, 5].as_slice());
    }

    #[test]
    fn malformed_frames_are_rejected_without_panicking() {
        let encoded = encode_frame(&[1, 2, 3], 1, id()).unwrap();
        assert!(matches!(
            parse(&encoded[..FAST_HEADER_LEN - 1]),
            Err(FrameError::TooShort)
        ));

        let mut bad_magic = encoded.clone();
        bad_magic[0] ^= 0xff;
        assert!(parse(&bad_magic).is_err());

        let mut bad_length = encoded.clone();
        bad_length[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(parse(&bad_length).is_err());
        assert!(matches!(
            parse(&encoded[..encoded.len() - 1]),
            Err(FrameError::InvalidPayloadLength)
        ));

        let mut trailing = encoded;
        trailing.push(0);
        assert!(matches!(parse(&trailing), Err(FrameError::TrailingBytes)));
    }
}
