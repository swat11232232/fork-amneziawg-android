use prost::Message;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::{Uuid, Version};

/// Binary representation of `proto/session.proto`.
///
/// Keeping the prost derive next to the schema avoids a build-time protoc
/// dependency. The field numbers are part of the wire format and must not be
/// reused for different fields.
#[derive(Clone, PartialEq, Message)]
pub(crate) struct SessionMetadata {
    #[prost(bytes = "vec", tag = "1")]
    session_id: Vec<u8>,
    #[prost(uint64, tag = "2")]
    created_at_unix_ms: u64,
    #[prost(uint32, tag = "3")]
    peer_count: u32,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename = "session")]
struct SessionMetadataDto {
    #[serde(rename = "sessionId", alias = "session_id", alias = "session-id")]
    session_id: String,
    #[serde(
        rename = "createdAtUnixMs",
        alias = "created_at_unix_ms",
        alias = "created-at-unix-ms"
    )]
    created_at_unix_ms: u64,
    #[serde(default, rename = "peerCount", alias = "peer_count", alias = "peer-count")]
    peer_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CodecError {
    Json(String),
    Xml(String),
    Protobuf(String),
    InvalidUuid(String),
    InvalidSessionId,
}

impl fmt::Display for CodecError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json(error) => write!(formatter, "invalid session JSON: {error}"),
            Self::Xml(error) => write!(formatter, "invalid session XML: {error}"),
            Self::Protobuf(error) => write!(formatter, "invalid session Protobuf: {error}"),
            Self::InvalidUuid(error) => write!(formatter, "invalid session UUID: {error}"),
            Self::InvalidSessionId => {
                formatter.write_str("session UUID must contain exactly 16 bytes")
            }
        }
    }
}

impl std::error::Error for CodecError {}

impl SessionMetadata {
    /// Create a fresh session identity. `Uuid::new_v4` uses the operating
    /// system random source and sets both the version and variant bits.
    pub(crate) fn new(peer_count: usize) -> Self {
        let created_at_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis()
            .min(u64::MAX as u128) as u64;
        Self::from_uuid(Uuid::new_v4(), created_at_unix_ms, peer_count)
    }

    fn from_uuid(session_id: Uuid, created_at_unix_ms: u64, peer_count: usize) -> Self {
        Self {
            session_id: session_id.as_bytes().to_vec(),
            created_at_unix_ms,
            peer_count: peer_count.min(u32::MAX as usize) as u32,
        }
    }

    /// Decode the camelCase JSON representation (snake-case aliases are also
    /// accepted) and convert it to the binary protobuf representation.
    pub(crate) fn from_json(input: &str) -> Result<Self, CodecError> {
        let dto: SessionMetadataDto =
            serde_json::from_str(input).map_err(|error| CodecError::Json(error.to_string()))?;
        Self::try_from(dto)
    }

    /// Decode `<session>` XML and convert it to the same protobuf message as
    /// `from_json`. Both XML and JSON therefore have one canonical wire form.
    pub(crate) fn from_xml(input: &str) -> Result<Self, CodecError> {
        let dto: SessionMetadataDto =
            quick_xml::de::from_str(input).map_err(|error| CodecError::Xml(error.to_string()))?;
        Self::try_from(dto)
    }

    pub(crate) fn decode_protobuf(input: &[u8]) -> Result<Self, CodecError> {
        let metadata = Self::decode(input)
            .map_err(|error| CodecError::Protobuf(error.to_string()))?;
        metadata.validate()?;
        Ok(metadata)
    }

    pub(crate) fn encode_protobuf(&self) -> Vec<u8> {
        self.encode_to_vec()
    }

    pub(crate) fn uuid(&self) -> Result<Uuid, CodecError> {
        if self.session_id.len() != 16 {
            return Err(CodecError::InvalidSessionId);
        }
        let id = Uuid::from_slice(&self.session_id)
            .map_err(|error| CodecError::InvalidUuid(error.to_string()))?;
        ensure_uuid_v4(id)?;
        Ok(id)
    }

    pub(crate) fn to_json(&self) -> Result<String, CodecError> {
        let dto = self.to_dto()?;
        serde_json::to_string(&dto).map_err(|error| CodecError::Json(error.to_string()))
    }

    pub(crate) fn to_xml(&self) -> Result<String, CodecError> {
        let dto = self.to_dto()?;
        quick_xml::se::to_string(&dto).map_err(|error| CodecError::Xml(error.to_string()))
    }

    fn to_dto(&self) -> Result<SessionMetadataDto, CodecError> {
        Ok(SessionMetadataDto {
            session_id: self.uuid()?.to_string(),
            created_at_unix_ms: self.created_at_unix_ms,
            peer_count: self.peer_count,
        })
    }

    fn validate(&self) -> Result<(), CodecError> {
        self.uuid().map(|_| ())
    }
}

impl TryFrom<SessionMetadataDto> for SessionMetadata {
    type Error = CodecError;

    fn try_from(dto: SessionMetadataDto) -> Result<Self, Self::Error> {
        let id = Uuid::parse_str(&dto.session_id)
            .map_err(|error| CodecError::InvalidUuid(error.to_string()))?;
        ensure_uuid_v4(id)?;
        Ok(Self::from_uuid(
            id,
            dto.created_at_unix_ms,
            dto.peer_count as usize,
        ))
    }
}

fn ensure_uuid_v4(id: Uuid) -> Result<(), CodecError> {
    if id.get_version() == Some(Version::Random) {
        Ok(())
    } else {
        Err(CodecError::InvalidUuid(
            "expected an RFC 4122 version-4 UUID".to_owned(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "00112233-4455-4677-8899-aabbccddeeff";

    fn sample() -> SessionMetadata {
        SessionMetadata::from_uuid(Uuid::parse_str(ID).unwrap(), 1_700_000_000_123, 2)
    }

    #[test]
    fn json_and_xml_have_the_same_protobuf_representation() {
        let json = format!(
            r#"{{"sessionId":"{ID}","createdAtUnixMs":1700000000123,"peerCount":2}}"#
        );
        let xml = format!(
            "<session><sessionId>{ID}</sessionId><createdAtUnixMs>1700000000123</createdAtUnixMs><peerCount>2</peerCount></session>"
        );

        let from_json = SessionMetadata::from_json(&json).unwrap();
        let from_xml = SessionMetadata::from_xml(&xml).unwrap();
        assert!(from_json == from_xml);
        assert_eq!(from_json.uuid().unwrap().to_string(), ID);
        assert_eq!(from_json.created_at_unix_ms, 1_700_000_000_123);
        assert_eq!(from_json.peer_count, 2);

        let decoded = SessionMetadata::decode_protobuf(&from_json.encode_protobuf()).unwrap();
        assert!(decoded == from_json);
    }

    #[test]
    fn text_output_can_be_read_back() {
        let metadata = sample();
        let json = metadata.to_json().unwrap();
        let xml = metadata.to_xml().unwrap();
        assert!(SessionMetadata::from_json(&json).unwrap() == metadata);
        assert!(SessionMetadata::from_xml(&xml).unwrap() == metadata);
    }

    #[test]
    fn rejects_non_v4_uuids_and_invalid_protobuf_ids() {
        let wrong_version = r#"{"sessionId":"00112233-4455-1677-8899-aabbccddeeff","createdAtUnixMs":1}"#;
        assert!(SessionMetadata::from_json(wrong_version).is_err());

        let mut invalid = sample();
        invalid.session_id = vec![0; 15];
        assert!(SessionMetadata::decode_protobuf(&invalid.encode_protobuf()).is_err());
    }

    #[test]
    fn new_sessions_get_distinct_random_v4_identities() {
        let first = SessionMetadata::new(1);
        let second = SessionMetadata::new(1);
        assert_ne!(first.uuid().unwrap(), second.uuid().unwrap());
        assert_eq!(first.uuid().unwrap().get_version(), Some(Version::Random));
        assert_eq!(second.uuid().unwrap().get_version(), Some(Version::Random));
    }
}
