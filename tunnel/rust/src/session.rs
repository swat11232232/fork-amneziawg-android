//! Tunnel session metadata served over ConnectRPC.
//!
//! `proto/session.proto` defines `awg.session.v1.SessionService`; the
//! message types and the service trait are generated at build time by
//! connectrpc-build (see `build.rs`) into `crate::proto`. This module
//! implements the service and provides the synchronous dispatch helpers
//! used by the JNI layer.
//!
//! Requests never leave the process: they are handed to connectrpc's
//! tower service (`ConnectRpcService` over a `Router`) in-process, so
//! no listener socket is opened. Unary calls return bare protobuf
//! bodies; `StreamSession` returns standard Connect streaming-envelope
//! bytes, replacing the former hand-rolled AWGF framing.

use crate::proto::awg::session::v1::{
    GetSessionRequest, PutSessionRequest, SessionService, SessionServiceExt,
    StreamSessionRequest, StreamSessionResponse,
};

pub(crate) use crate::proto::awg::session::v1::SessionMetadata;
use buffa::Message;
use connectrpc::{
    ConnectError, ErrorCode, RequestContext, Response, Router, ServiceRequest, ServiceResult,
    ServiceStream,
};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::sync::{Arc, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::{Uuid, Version};

const PATH_GET_SESSION: &str = "/awg.session.v1.SessionService/GetSession";
const PATH_PUT_SESSION: &str = "/awg.session.v1.SessionService/PutSession";
const PATH_STREAM_SESSION: &str = "/awg.session.v1.SessionService/StreamSession";

const CONTENT_TYPE_PROTO: &str = "application/proto";
const CONTENT_TYPE_CONNECT_PROTO: &str = "application/connect+proto";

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
    Decode(String),
    Rpc(String),
    InvalidUuid(String),
    InvalidSessionId,
}

impl fmt::Display for CodecError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json(error) => write!(formatter, "invalid session JSON: {error}"),
            Self::Xml(error) => write!(formatter, "invalid session XML: {error}"),
            Self::Decode(error) => write!(formatter, "invalid session metadata: {error}"),
            Self::Rpc(error) => write!(formatter, "session RPC failed: {error}"),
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
            ..Default::default()
        }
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

    pub(crate) fn validate(&self) -> Result<(), CodecError> {
        self.uuid().map(|_| ())
    }

    /// Decode the camelCase JSON representation (snake-case aliases are
    /// also accepted) and convert it to the binary protobuf message.
    pub(crate) fn from_json(input: &str) -> Result<Self, CodecError> {
        let dto: SessionMetadataDto =
            serde_json::from_str(input).map_err(|error| CodecError::Json(error.to_string()))?;
        Self::try_from(dto)
    }

    /// Decode `<session>` XML and convert it to the same protobuf message
    /// as `from_json`. Both XML and JSON therefore have one canonical
    /// wire form.
    pub(crate) fn from_xml(input: &str) -> Result<Self, CodecError> {
        let dto: SessionMetadataDto =
            quick_xml::de::from_str(input).map_err(|error| CodecError::Xml(error.to_string()))?;
        Self::try_from(dto)
    }

    pub(crate) fn decode_message(input: &[u8]) -> Result<Self, CodecError> {
        let metadata = Self::decode_from_slice(input)
            .map_err(|error| CodecError::Decode(error.to_string()))?;
        metadata.validate()?;
        Ok(metadata)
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

/// Service state for a single in-process dispatch: the session snapshot
/// the handlers observe, plus the sequence number `StreamSession`
/// reports. The engine hands out sequence numbers monotonically (see
/// `EngineRecord::session_stream_snapshot`).
pub(crate) struct SessionServiceImpl {
    current: Option<SessionMetadata>,
    sequence: u64,
}

impl SessionService for SessionServiceImpl {
    async fn get_session(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<'_, GetSessionRequest>,
    ) -> ServiceResult<SessionMetadata> {
        match &self.current {
            Some(metadata) => Response::ok(metadata.clone()),
            None => Err(ConnectError::new(
                ErrorCode::Unavailable,
                "no active tunnel session",
            )),
        }
    }

    async fn put_session(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, PutSessionRequest>,
    ) -> ServiceResult<SessionMetadata> {
        let metadata = SessionMetadata {
            session_id: request.session_id.to_vec(),
            created_at_unix_ms: request.created_at_unix_ms,
            peer_count: request.peer_count,
            ..Default::default()
        };
        metadata
            .validate()
            .map_err(|error| ConnectError::new(ErrorCode::InvalidArgument, error.to_string()))?;
        Response::ok(metadata)
    }

    async fn stream_session(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<'_, StreamSessionRequest>,
    ) -> ServiceResult<ServiceStream<StreamSessionResponse>> {
        let Some(metadata) = &self.current else {
            return Err(ConnectError::new(
                ErrorCode::Unavailable,
                "no active tunnel session",
            ));
        };
        let item = StreamSessionResponse {
            session_id: metadata.session_id.clone(),
            created_at_unix_ms: metadata.created_at_unix_ms,
            peer_count: metadata.peer_count,
            sequence: self.sequence,
            ..Default::default()
        };
        Response::stream_ok(futures::stream::iter([Ok(item)]))
    }
}

/// Dedicated current-thread runtime for the synchronous JNI dispatch
/// helpers. The handlers are pure and complete without I/O, but the
/// connectrpc tower service is async, so each call is driven here.
fn dispatch_runtime() -> &'static tokio::runtime::Runtime {
    static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("failed to create the ConnectRPC dispatch runtime")
    })
}

async fn call_service(
    state: SessionServiceImpl,
    path: &str,
    content_type: &str,
    body: Vec<u8>,
) -> Result<Vec<u8>, CodecError> {
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    let router = Arc::new(state).register(Router::new());
    let service = connectrpc::ConnectRpcService::new(router);
    let request = connectrpc::http::Request::builder()
        .method(connectrpc::http::Method::POST)
        .uri(path)
        .header(connectrpc::http::header::CONTENT_TYPE, content_type)
        .header("connect-protocol-version", "1")
        .body(http_body_util::Full::new(bytes::Bytes::from(body)))
        .map_err(|error| CodecError::Rpc(error.to_string()))?;
    let response = match service.oneshot(request).await {
        Ok(response) => response,
        Err(infallible) => match infallible {},
    };
    let status = response.status();
    let collected = match response.into_body().collect().await {
        Ok(collected) => collected,
        Err(infallible) => match infallible {},
    };
    let payload = collected.to_bytes();
    if status != connectrpc::http::StatusCode::OK {
        return Err(CodecError::Rpc(format!(
            "{path} returned {status}: {}",
            String::from_utf8_lossy(&payload)
        )));
    }
    Ok(payload.to_vec())
}

fn dispatch(
    state: SessionServiceImpl,
    path: &str,
    content_type: &str,
    body: Vec<u8>,
) -> Result<Vec<u8>, CodecError> {
    dispatch_runtime().block_on(call_service(state, path, content_type, body))
}

/// Dispatch `GetSession` for the given snapshot and return the
/// canonical protobuf body of the response.
pub(crate) fn fetch_session_bytes(current: SessionMetadata) -> Result<Vec<u8>, CodecError> {
    dispatch(
        SessionServiceImpl {
            current: Some(current),
            sequence: 0,
        },
        PATH_GET_SESSION,
        CONTENT_TYPE_PROTO,
        GetSessionRequest::default().encode_to_vec(),
    )
}

/// Dispatch `PutSession`, which validates the metadata handler-side and
/// returns its canonical protobuf encoding.
pub(crate) fn canonicalize_session(metadata: &SessionMetadata) -> Result<Vec<u8>, CodecError> {
    let request = PutSessionRequest {
        session_id: metadata.session_id.clone(),
        created_at_unix_ms: metadata.created_at_unix_ms,
        peer_count: metadata.peer_count,
        ..Default::default()
    };
    dispatch(
        SessionServiceImpl {
            current: None,
            sequence: 0,
        },
        PATH_PUT_SESSION,
        CONTENT_TYPE_PROTO,
        request.encode_to_vec(),
    )
}

/// Dispatch `StreamSession` and return the raw Connect streaming body
/// (envelope-framed protobuf, including the end-of-stream frame).
pub(crate) fn stream_session_bytes(
    current: SessionMetadata,
    sequence: u64,
) -> Result<Vec<u8>, CodecError> {
    // Connect frames streaming requests too: server-streaming expects
    // exactly one enveloped request message.
    let request = envelope_frame(&StreamSessionRequest::default().encode_to_vec());
    dispatch(
        SessionServiceImpl {
            current: Some(current),
            sequence,
        },
        PATH_STREAM_SESSION,
        CONTENT_TYPE_CONNECT_PROTO,
        request,
    )
}

const ENVELOPE_HEADER_LEN: usize = 5;

/// Wrap a message in a single uncompressed Connect data envelope.
fn envelope_frame(payload: &[u8]) -> Vec<u8> {
    let len = u32::try_from(payload.len()).expect("stream request exceeds u32::MAX");
    let mut framed = Vec::with_capacity(ENVELOPE_HEADER_LEN + payload.len());
    framed.push(0u8);
    framed.extend_from_slice(&len.to_be_bytes());
    framed.extend_from_slice(payload);
    framed
}
const ENVELOPE_FLAG_END_STREAM: u8 = 0x02;

/// Decode a Connect streaming body produced by `StreamSession`: extract
/// the single data frame, check the end-of-stream frame for errors,
/// validate the metadata, and return its canonical protobuf encoding.
pub(crate) fn decode_session_stream(input: &[u8]) -> Result<Vec<u8>, CodecError> {
    let mut rest = input;
    let mut payload: Option<&[u8]> = None;
    loop {
        if rest.is_empty() {
            break;
        }
        let Some(body) = rest.get(ENVELOPE_HEADER_LEN..) else {
            return Err(CodecError::Decode(
                "truncated Connect envelope header".to_owned(),
            ));
        };
        let flags = rest[0];
        let len = u32::from_be_bytes([rest[1], rest[2], rest[3], rest[4]]) as usize;
        let Some(frame) = body.get(..len) else {
            return Err(CodecError::Decode(
                "Connect envelope frame exceeds the input".to_owned(),
            ));
        };
        if flags & ENVELOPE_FLAG_END_STREAM != 0 {
            check_end_stream_frame(frame)?;
            if !body[len..].is_empty() {
                return Err(CodecError::Decode(
                    "bytes follow the Connect end-of-stream frame".to_owned(),
                ));
            }
            break;
        }
        if flags != 0 {
            return Err(CodecError::Decode(format!(
                "unsupported Connect envelope flags {flags:#04x}"
            )));
        }
        if payload.is_some() {
            return Err(CodecError::Decode(
                "Connect stream contains more than one data frame".to_owned(),
            ));
        }
        payload = Some(frame);
        rest = &body[len..];
    }
    let Some(payload) = payload else {
        return Err(CodecError::Decode(
            "Connect stream contains no data frame".to_owned(),
        ));
    };
    let response = StreamSessionResponse::decode_from_slice(payload)
        .map_err(|error| CodecError::Decode(error.to_string()))?;
    let metadata = SessionMetadata {
        session_id: response.session_id,
        created_at_unix_ms: response.created_at_unix_ms,
        peer_count: response.peer_count,
        ..Default::default()
    };
    metadata.validate()?;
    Ok(metadata.encode_to_vec())
}

fn check_end_stream_frame(frame: &[u8]) -> Result<(), CodecError> {
    let text = std::str::from_utf8(frame)
        .map_err(|_| CodecError::Decode("Connect end-of-stream frame is not UTF-8".to_owned()))?;
    let text = text.trim();
    if text.is_empty() || text == "{}" {
        return Ok(());
    }
    // An error end frame carries {"code":"...","message":"..."}.
    let value: serde_json::Value =
        serde_json::from_str(text).map_err(|error| CodecError::Decode(error.to_string()))?;
    let code = value.get("code").and_then(|code| code.as_str()).unwrap_or_default();
    if code.is_empty() || code == "ok" {
        return Ok(());
    }
    let message = value
        .get("message")
        .and_then(|message| message.as_str())
        .unwrap_or_default();
    Err(CodecError::Rpc(format!("{code}: {message}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use buffa::Message;

    const ID: &str = "00112233-4455-4677-8899-aabbccddeeff";

    fn sample() -> SessionMetadata {
        SessionMetadata::from_uuid(Uuid::parse_str(ID).unwrap(), 1_700_000_000_123, 2)
    }

    fn assert_same_metadata(a: &SessionMetadata, b: &SessionMetadata) {
        assert_eq!(a.session_id, b.session_id);
        assert_eq!(a.created_at_unix_ms, b.created_at_unix_ms);
        assert_eq!(a.peer_count, b.peer_count);
    }

    #[test]
    fn json_and_xml_represent_the_same_metadata() {
        let json = format!(
            r#"{{"sessionId":"{ID}","createdAtUnixMs":1700000000123,"peerCount":2}}"#
        );
        let xml = format!(
            "<session><sessionId>{ID}</sessionId><createdAtUnixMs>1700000000123</createdAtUnixMs><peerCount>2</peerCount></session>"
        );

        let from_json = SessionMetadata::from_json(&json).unwrap();
        let from_xml = SessionMetadata::from_xml(&xml).unwrap();
        assert_same_metadata(&from_json, &from_xml);
        assert_eq!(from_json.uuid().unwrap().to_string(), ID);
        assert_eq!(from_json.created_at_unix_ms, 1_700_000_000_123);
        assert_eq!(from_json.peer_count, 2);
    }

    #[test]
    fn get_session_returns_the_active_metadata() {
        let metadata = sample();
        let bytes = fetch_session_bytes(metadata.clone()).unwrap();
        let decoded = SessionMetadata::decode_message(&bytes).unwrap();
        assert_same_metadata(&decoded, &metadata);
    }

    #[test]
    fn put_session_canonicalizes_through_the_connect_service() {
        let metadata = sample();
        let bytes = canonicalize_session(&metadata).unwrap();
        let decoded = SessionMetadata::decode_message(&bytes).unwrap();
        assert_same_metadata(&decoded, &metadata);
    }

    #[test]
    fn stream_session_envelope_round_trips_with_sequence() {
        let metadata = sample();
        let framed = stream_session_bytes(metadata.clone(), 7).unwrap();

        // First frame: 5-byte envelope header + StreamSessionResponse.
        assert_eq!(framed[0], 0);
        let len = u32::from_be_bytes([framed[1], framed[2], framed[3], framed[4]]) as usize;
        let response = StreamSessionResponse::decode_from_slice(&framed[5..5 + len]).unwrap();
        assert_eq!(response.sequence, 7);
        assert_eq!(response.session_id, metadata.session_id);

        let canonical = decode_session_stream(&framed).unwrap();
        let decoded = SessionMetadata::decode_message(&canonical).unwrap();
        assert_same_metadata(&decoded, &metadata);
    }

    #[test]
    fn rejects_non_v4_uuids_and_invalid_ids() {
        let wrong_version = r#"{"sessionId":"00112233-4455-1677-8899-aabbccddeeff","createdAtUnixMs":1}"#;
        assert!(SessionMetadata::from_json(wrong_version).is_err());

        // The 15-byte id is rejected handler-side by PutSession and by
        // the streaming-envelope decoder.
        let mut invalid = sample();
        invalid.session_id = vec![0; 15];
        assert!(canonicalize_session(&invalid).is_err());

        let response = StreamSessionResponse {
            session_id: invalid.session_id.clone(),
            created_at_unix_ms: invalid.created_at_unix_ms,
            peer_count: invalid.peer_count,
            sequence: 0,
            ..Default::default()
        };
        let mut framed = Vec::new();
        let payload = response.encode_to_vec();
        framed.push(0u8);
        framed.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        framed.extend_from_slice(&payload);
        assert!(decode_session_stream(&framed).is_err());
    }

    #[test]
    fn decode_session_stream_rejects_garbage() {
        assert!(decode_session_stream(b"").is_err());
        assert!(decode_session_stream(b"\x00\x00").is_err());
        // End-of-stream frame advertising 3 payload bytes, carrying 2.
        assert!(decode_session_stream(&[0x02, 0, 0, 0, 3, b'{', b'}']).is_err());
        // Error end frame with no preceding data frame.
        let error_frame = br#"{"code":"unavailable","message":"no active tunnel session"}"#;
        let mut framed = vec![0x02u8];
        framed.extend_from_slice(&(error_frame.len() as u32).to_be_bytes());
        framed.extend_from_slice(error_frame);
        assert!(decode_session_stream(&framed).is_err());
    }

    #[test]
    fn new_sessions_get_distinct_random_v4_identities() {
        let first = SessionMetadata::new(1);
        let second = SessionMetadata::new(1);
        assert_ne!(first.uuid().unwrap(), second.uuid().unwrap());
        assert_eq!(first.uuid().unwrap().get_version(), Some(Version::Random));
        assert_eq!(
            second.uuid().unwrap().get_version(),
            Some(Version::Random)
        );
    }
}
