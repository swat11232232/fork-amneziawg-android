//! HYDRA frame codec.
//!
//! Frame types reuse the QUIC numbering (RFC 9000 §19) wherever the frame has
//! the same meaning, so the mental model — and the code — carries over from
//! HTTP/3. `PACKET` (`0x30`) and `SETTINGS`/`GOAWAY` (`0x40`/`0x41`) are
//! HYDRA-specific: QUIC leaves those values unassigned, and HYDRA needs them
//! for a datagram-oriented payload and for its connection control channel.
//!
//! Every length is a varint, `STREAM` carries the QUIC `OFF`/`LEN`/`FIN` bits,
//! and a datagram may coalesce any number of frames. Unknown frame types are a
//! decode error instead of being skipped: skipping without knowing the frame's
//! length is impossible, and guessing it would desynchronise the parser.

use super::varint::{read_varint, varint_len, write_varint};
use super::HydraError;

/// One zero byte of padding inside a datagram.
pub(crate) const PADDING: u64 = 0x00;
/// Elicit an acknowledgement from the peer.
pub(crate) const PING: u64 = 0x01;
/// Acknowledge the largest packet number seen, plus the delay it was held.
pub(crate) const ACK: u64 = 0x02;
/// Abort the sending half of a stream.
pub(crate) const RESET_STREAM: u64 = 0x04;
/// Ask the peer to stop sending on a stream.
pub(crate) const STOP_SENDING: u64 = 0x05;
/// Base of the eight `STREAM` frame types.
pub(crate) const STREAM_BASE: u64 = 0x08;
/// Connection-level flow-control window.
pub(crate) const MAX_DATA: u64 = 0x10;
/// Per-stream flow-control window.
pub(crate) const MAX_STREAM_DATA: u64 = 0x11;
/// Highest peer-initiated stream ID that may be opened.
pub(crate) const MAX_STREAMS: u64 = 0x12;
/// The sender hit the connection window.
pub(crate) const DATA_BLOCKED: u64 = 0x14;
/// The sender hit a stream window.
pub(crate) const STREAM_DATA_BLOCKED: u64 = 0x15;
/// The sender wants to open a stream but may not.
pub(crate) const STREAMS_BLOCKED: u64 = 0x16;
/// One complete inner IP packet on a stream; the HYDRA analogue of an HTTP/3
/// DATAGRAM frame. Never reassembled across datagrams.
pub(crate) const PACKET: u64 = 0x30;
/// Connection settings, sent once at the start and by every reset.
pub(crate) const SETTINGS: u64 = 0x40;
/// Graceful shutdown: no stream above this ID will be accepted.
pub(crate) const GOAWAY: u64 = 0x41;

/// Setting identifiers carried inside a `SETTINGS` frame.
pub(crate) const SETTING_MAX_DATA: u64 = 0x01;
pub(crate) const SETTING_MAX_STREAM_DATA: u64 = 0x02;
pub(crate) const SETTING_MAX_STREAMS: u64 = 0x03;
pub(crate) const SETTING_DATAGRAM_SIZE: u64 = 0x04;

/// One decoded HYDRA frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Frame {
    Ping,
    Ack {
        largest: u64,
        delay_ms: u64,
    },
    ResetStream {
        stream_id: u64,
        error_code: u64,
        final_size: u64,
    },
    StopSending {
        stream_id: u64,
        error_code: u64,
    },
    Stream {
        stream_id: u64,
        offset: u64,
        data: Vec<u8>,
        fin: bool,
    },
    Packet {
        stream_id: u64,
        priority: u8,
        data: Vec<u8>,
    },
    MaxData {
        maximum: u64,
    },
    MaxStreamData {
        stream_id: u64,
        maximum: u64,
    },
    MaxStreams {
        maximum: u64,
    },
    DataBlocked {
        limit: u64,
    },
    StreamDataBlocked {
        stream_id: u64,
        limit: u64,
    },
    StreamsBlocked {
        limit: u64,
    },
    Settings {
        values: Vec<(u64, u64)>,
    },
    GoAway {
        stream_id: u64,
    },
}

impl Frame {
    /// Exact number of bytes [`Frame::encode`] will append.
    ///
    /// The scheduler needs this *before* encoding a frame, because a frame is
    /// only allowed into the datagram if it fits; a miscount here would either
    /// exceed the MTU or waste space.
    pub(crate) fn encoded_len(&self) -> usize {
        match self {
            Frame::Ping => varint_len(PING),
            Frame::Ack { largest, delay_ms } => {
                varint_len(ACK) + varint_len(*largest) + varint_len(*delay_ms)
            }
            Frame::ResetStream {
                stream_id,
                error_code,
                final_size,
            } => {
                varint_len(RESET_STREAM)
                    + varint_len(*stream_id)
                    + varint_len(*error_code)
                    + varint_len(*final_size)
            }
            Frame::StopSending {
                stream_id,
                error_code,
            } => varint_len(STOP_SENDING) + varint_len(*stream_id) + varint_len(*error_code),
            Frame::Stream {
                stream_id,
                offset,
                data,
                fin,
            } => {
                let kind = stream_frame_kind(*offset, *fin);
                varint_len(kind)
                    + varint_len(*stream_id)
                    + if *offset > 0 { varint_len(*offset) } else { 0 }
                    + varint_len(data.len() as u64)
                    + data.len()
            }
            Frame::Packet {
                stream_id,
                priority,
                data,
            } => {
                varint_len(PACKET)
                    + varint_len(*stream_id)
                    + varint_len(u64::from(*priority))
                    + varint_len(data.len() as u64)
                    + data.len()
            }
            Frame::MaxData { maximum } => varint_len(MAX_DATA) + varint_len(*maximum),
            Frame::MaxStreamData { stream_id, maximum } => {
                varint_len(MAX_STREAM_DATA) + varint_len(*stream_id) + varint_len(*maximum)
            }
            Frame::MaxStreams { maximum } => varint_len(MAX_STREAMS) + varint_len(*maximum),
            Frame::DataBlocked { limit } => varint_len(DATA_BLOCKED) + varint_len(*limit),
            Frame::StreamDataBlocked { stream_id, limit } => {
                varint_len(STREAM_DATA_BLOCKED) + varint_len(*stream_id) + varint_len(*limit)
            }
            Frame::StreamsBlocked { limit } => varint_len(STREAMS_BLOCKED) + varint_len(*limit),
            Frame::Settings { values } => {
                varint_len(SETTINGS)
                    + varint_len(values.len() as u64)
                    + values
                        .iter()
                        .map(|(id, value)| varint_len(*id) + varint_len(*value))
                        .sum::<usize>()
            }
            Frame::GoAway { stream_id } => varint_len(GOAWAY) + varint_len(*stream_id),
        }
    }

    /// Append the frame to `output`.
    pub(crate) fn encode(&self, output: &mut Vec<u8>) {
        match self {
            Frame::Ping => write_varint(output, PING),
            Frame::Ack { largest, delay_ms } => {
                write_varint(output, ACK);
                write_varint(output, *largest);
                write_varint(output, *delay_ms);
            }
            Frame::ResetStream {
                stream_id,
                error_code,
                final_size,
            } => {
                write_varint(output, RESET_STREAM);
                write_varint(output, *stream_id);
                write_varint(output, *error_code);
                write_varint(output, *final_size);
            }
            Frame::StopSending {
                stream_id,
                error_code,
            } => {
                write_varint(output, STOP_SENDING);
                write_varint(output, *stream_id);
                write_varint(output, *error_code);
            }
            Frame::Stream {
                stream_id,
                offset,
                data,
                fin,
            } => {
                write_varint(output, stream_frame_kind(*offset, *fin));
                write_varint(output, *stream_id);
                if *offset > 0 {
                    write_varint(output, *offset);
                }
                write_varint(output, data.len() as u64);
                output.extend_from_slice(data);
            }
            Frame::Packet {
                stream_id,
                priority,
                data,
            } => {
                write_varint(output, PACKET);
                write_varint(output, *stream_id);
                write_varint(output, u64::from(*priority));
                write_varint(output, data.len() as u64);
                output.extend_from_slice(data);
            }
            Frame::MaxData { maximum } => {
                write_varint(output, MAX_DATA);
                write_varint(output, *maximum);
            }
            Frame::MaxStreamData { stream_id, maximum } => {
                write_varint(output, MAX_STREAM_DATA);
                write_varint(output, *stream_id);
                write_varint(output, *maximum);
            }
            Frame::MaxStreams { maximum } => {
                write_varint(output, MAX_STREAMS);
                write_varint(output, *maximum);
            }
            Frame::DataBlocked { limit } => {
                write_varint(output, DATA_BLOCKED);
                write_varint(output, *limit);
            }
            Frame::StreamDataBlocked { stream_id, limit } => {
                write_varint(output, STREAM_DATA_BLOCKED);
                write_varint(output, *stream_id);
                write_varint(output, *limit);
            }
            Frame::StreamsBlocked { limit } => {
                write_varint(output, STREAMS_BLOCKED);
                write_varint(output, *limit);
            }
            Frame::Settings { values } => {
                write_varint(output, SETTINGS);
                write_varint(output, values.len() as u64);
                for (id, value) in values {
                    write_varint(output, *id);
                    write_varint(output, *value);
                }
            }
            Frame::GoAway { stream_id } => {
                write_varint(output, GOAWAY);
                write_varint(output, *stream_id);
            }
        }
    }
}

/// `STREAM` frame type from its `OFF`/`FIN` bits. `LEN` is always set: without
/// it a stream frame would have to run to the end of the datagram, which rules
/// out coalescing two flows into one datagram — the whole point of HYDRA.
fn stream_frame_kind(offset: u64, fin: bool) -> u64 {
    let mut kind = STREAM_BASE | 0x02;
    if offset > 0 {
        kind |= 0x04;
    }
    if fin {
        kind |= 0x01;
    }
    kind
}

/// Decode every frame in `input`, appending to `output`.
pub(crate) fn decode_frames(input: &[u8], output: &mut Vec<Frame>) -> Result<(), HydraError> {
    let mut cursor = 0usize;
    while cursor < input.len() {
        let (kind, used) = read_varint(&input[cursor..])?;
        cursor += used;
        match kind {
            PADDING => {}
            PING => output.push(Frame::Ping),
            ACK => {
                let largest = read_varint_at(input, &mut cursor)?;
                let delay_ms = read_varint_at(input, &mut cursor)?;
                output.push(Frame::Ack { largest, delay_ms });
            }
            RESET_STREAM => {
                let stream_id = read_varint_at(input, &mut cursor)?;
                let error_code = read_varint_at(input, &mut cursor)?;
                let final_size = read_varint_at(input, &mut cursor)?;
                output.push(Frame::ResetStream {
                    stream_id,
                    error_code,
                    final_size,
                });
            }
            STOP_SENDING => {
                let stream_id = read_varint_at(input, &mut cursor)?;
                let error_code = read_varint_at(input, &mut cursor)?;
                output.push(Frame::StopSending {
                    stream_id,
                    error_code,
                });
            }
            kind if (STREAM_BASE..=STREAM_BASE | 0x07).contains(&kind) => {
                let stream_id = read_varint_at(input, &mut cursor)?;
                let offset = if kind & 0x04 != 0 {
                    read_varint_at(input, &mut cursor)?
                } else {
                    0
                };
                let length = if kind & 0x02 != 0 {
                    read_varint_at(input, &mut cursor)?
                } else {
                    // Without a length the frame runs to the end of the
                    // datagram, so nothing may follow it.
                    (input.len() - cursor) as u64
                };
                let length = usize::try_from(length).map_err(|_| HydraError::FrameTooLarge)?;
                let data = take(input, &mut cursor, length)?;
                output.push(Frame::Stream {
                    stream_id,
                    offset,
                    data: data.to_vec(),
                    fin: kind & 0x01 != 0,
                });
            }
            MAX_DATA => {
                let maximum = read_varint_at(input, &mut cursor)?;
                output.push(Frame::MaxData { maximum });
            }
            MAX_STREAM_DATA => {
                let stream_id = read_varint_at(input, &mut cursor)?;
                let maximum = read_varint_at(input, &mut cursor)?;
                output.push(Frame::MaxStreamData { stream_id, maximum });
            }
            MAX_STREAMS => {
                let maximum = read_varint_at(input, &mut cursor)?;
                output.push(Frame::MaxStreams { maximum });
            }
            DATA_BLOCKED => {
                let limit = read_varint_at(input, &mut cursor)?;
                output.push(Frame::DataBlocked { limit });
            }
            STREAM_DATA_BLOCKED => {
                let stream_id = read_varint_at(input, &mut cursor)?;
                let limit = read_varint_at(input, &mut cursor)?;
                output.push(Frame::StreamDataBlocked { stream_id, limit });
            }
            STREAMS_BLOCKED => {
                let limit = read_varint_at(input, &mut cursor)?;
                output.push(Frame::StreamsBlocked { limit });
            }
            PACKET => {
                let stream_id = read_varint_at(input, &mut cursor)?;
                let priority = read_varint_at(input, &mut cursor)?;
                let length = read_varint_at(input, &mut cursor)?;
                let length = usize::try_from(length).map_err(|_| HydraError::FrameTooLarge)?;
                let data = take(input, &mut cursor, length)?;
                output.push(Frame::Packet {
                    stream_id,
                    priority: u8::try_from(priority).unwrap_or_else(|_| super::Priority::Normal.wire()),
                    data: data.to_vec(),
                });
            }
            SETTINGS => {
                let count = read_varint_at(input, &mut cursor)?;
                // Every setting is at least two bytes, so a count larger than
                // the remaining bytes is a lie and cannot be trusted as a
                // pre-allocation size.
                if count > (input.len() - cursor) as u64 {
                    return Err(HydraError::Truncated);
                }
                let mut values = Vec::with_capacity(count as usize);
                for _ in 0..count {
                    let id = read_varint_at(input, &mut cursor)?;
                    let value = read_varint_at(input, &mut cursor)?;
                    values.push((id, value));
                }
                output.push(Frame::Settings { values });
            }
            GOAWAY => {
                let stream_id = read_varint_at(input, &mut cursor)?;
                output.push(Frame::GoAway { stream_id });
            }
            other => return Err(HydraError::UnknownFrame(other)),
        }
    }
    Ok(())
}

fn read_varint_at(input: &[u8], cursor: &mut usize) -> Result<u64, HydraError> {
    let (value, used) = read_varint(input.get(*cursor..).ok_or(HydraError::Truncated)?)?;
    *cursor = cursor.saturating_add(used);
    Ok(value)
}

fn take<'a>(input: &'a [u8], cursor: &mut usize, length: usize) -> Result<&'a [u8], HydraError> {
    let end = cursor.checked_add(length).ok_or(HydraError::Truncated)?;
    let slice = input.get(*cursor..end).ok_or(HydraError::Truncated)?;
    *cursor = end;
    Ok(slice)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip(frames: &[Frame]) -> Vec<Frame> {
        let mut bytes = Vec::new();
        let mut expected_len = 0;
        for frame in frames {
            expected_len += frame.encoded_len();
            frame.encode(&mut bytes);
        }
        assert_eq!(bytes.len(), expected_len, "encoded_len disagrees with encode");
        let mut decoded = Vec::new();
        decode_frames(&bytes, &mut decoded).expect("frames decode");
        decoded
    }

    #[test]
    fn every_frame_round_trips_and_reports_its_exact_length() {
        let frames = vec![
            Frame::Ping,
            Frame::Ack {
                largest: 1024,
                delay_ms: 7,
            },
            Frame::ResetStream {
                stream_id: 4,
                error_code: 9,
                final_size: 20_000,
            },
            Frame::StopSending {
                stream_id: 8,
                error_code: 3,
            },
            Frame::Stream {
                stream_id: 0,
                offset: 0,
                data: b"hello".to_vec(),
                fin: false,
            },
            Frame::Stream {
                stream_id: 4,
                offset: 70_000,
                data: vec![7u8; 3000],
                fin: true,
            },
            Frame::Packet {
                stream_id: 12,
                priority: 2,
                data: vec![0x45; 1200],
            },
            Frame::MaxData { maximum: 8 << 20 },
            Frame::MaxStreamData {
                stream_id: 16,
                maximum: 1 << 20,
            },
            Frame::MaxStreams { maximum: 256 },
            Frame::DataBlocked { limit: 4096 },
            Frame::StreamDataBlocked {
                stream_id: 20,
                limit: 512,
            },
            Frame::StreamsBlocked { limit: 64 },
            Frame::Settings {
                values: vec![
                    (SETTING_MAX_DATA, 8 << 20),
                    (SETTING_MAX_STREAM_DATA, 1 << 20),
                    (SETTING_MAX_STREAMS, 256),
                    (SETTING_DATAGRAM_SIZE, 1200),
                ],
            },
            Frame::GoAway { stream_id: 100 },
        ];
        assert_eq!(round_trip(&frames), frames);
    }

    #[test]
    fn many_frames_coalesce_into_one_datagram() {
        let frames = vec![
            Frame::Packet {
                stream_id: 0,
                priority: 0,
                data: vec![1u8; 32],
            },
            Frame::Packet {
                stream_id: 4,
                priority: 1,
                data: vec![2u8; 32],
            },
            Frame::Stream {
                stream_id: 8,
                offset: 0,
                data: b"control".to_vec(),
                fin: true,
            },
        ];
        let decoded = round_trip(&frames);
        assert_eq!(decoded.len(), 3);
        assert_eq!(decoded, frames);
    }

    #[test]
    fn padding_is_skipped_and_unknown_types_are_rejected() {
        let mut bytes = vec![0u8; 9];
        bytes.push(0x01); // PING after nine PADDING bytes
        let mut decoded = Vec::new();
        decode_frames(&bytes, &mut decoded).expect("padding is valid");
        assert_eq!(decoded, vec![Frame::Ping]);

        // 0x3f is not assigned by HYDRA or QUIC.
        let mut decoded = Vec::new();
        assert_eq!(
            decode_frames(&[0x3f], &mut decoded),
            Err(HydraError::UnknownFrame(0x3f))
        );
    }

    #[test]
    fn truncated_frames_are_rejected_instead_of_panicking() {
        // A PACKET frame that claims 200 bytes but carries four.
        let mut bytes = Vec::new();
        write_varint(&mut bytes, PACKET);
        write_varint(&mut bytes, 0);
        write_varint(&mut bytes, 0);
        write_varint(&mut bytes, 200);
        bytes.extend_from_slice(&[1, 2, 3, 4]);
        let mut decoded = Vec::new();
        assert_eq!(
            decode_frames(&bytes, &mut decoded),
            Err(HydraError::Truncated)
        );

        // A SETTINGS count that cannot be backed by the remaining bytes.
        let mut bytes = Vec::new();
        write_varint(&mut bytes, SETTINGS);
        write_varint(&mut bytes, 1000);
        let mut decoded = Vec::new();
        assert_eq!(
            decode_frames(&bytes, &mut decoded),
            Err(HydraError::Truncated)
        );

        // Nothing at all is an empty frame list, not an error.
        let mut decoded = Vec::new();
        assert!(decode_frames(&[], &mut decoded).is_ok());
        assert!(decoded.is_empty());
    }

    #[test]
    fn stream_frames_set_the_expected_type_bits() {
        assert_eq!(stream_frame_kind(0, false), 0x0a);
        assert_eq!(stream_frame_kind(0, true), 0x0b);
        assert_eq!(stream_frame_kind(1, false), 0x0e);
        assert_eq!(stream_frame_kind(1, true), 0x0f);
    }
}
