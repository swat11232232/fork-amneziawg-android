use crate::proto::awg::session::v1::SessionMetadata as RpcSessionMetadata;
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::{Uuid, Version};

/// Runtime identity for one active tunnel session.
///
/// The Protobuf representation is generated from the shared ConnectRPC schema
/// and is created only when a request is served; this type stays independent
/// from the wire representation. The Titanium peer snapshots served alongside
/// these fields are attached by the RPC layer, which owns the pacer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SessionMetadata {
    session_id: Uuid,
    created_at_unix_ms: u64,
    peer_count: u32,
    /// SHA3-256 digest of the configuration text the session was started
    /// with, as produced by `config::hash_config_sha3_256`.
    config_hash: [u8; 32],
}

impl SessionMetadata {
    /// Create a fresh session identity. `Uuid::new_v4` uses the operating
    /// system random source and sets both the version and variant bits.
    pub(crate) fn new(peer_count: usize, config_hash: [u8; 32]) -> Self {
        let created_at_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis()
            .min(u64::MAX as u128) as u64;
        Self {
            session_id: Uuid::new_v4(),
            created_at_unix_ms,
            peer_count: peer_count.min(u32::MAX as usize) as u32,
            config_hash,
        }
    }

    pub(crate) fn to_rpc_message(&self) -> RpcSessionMetadata {
        RpcSessionMetadata {
            session_id: self.session_id.as_bytes().to_vec(),
            created_at_unix_ms: self.created_at_unix_ms,
            peer_count: self.peer_count,
            config_hash: self.config_hash.to_vec(),
            ..Default::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_sessions_get_distinct_random_v4_identities() {
        let first = SessionMetadata::new(1, [1u8; 32]);
        let second = SessionMetadata::new(1, [1u8; 32]);
        assert_ne!(first.session_id, second.session_id);
        assert_eq!(first.session_id.get_version(), Some(Version::Random));
        assert_eq!(second.session_id.get_version(), Some(Version::Random));
    }

    #[test]
    fn rpc_message_contains_the_session_metadata_fields() {
        let id = Uuid::parse_str("00112233-4455-4677-8899-aabbccddeeff").unwrap();
        let metadata = SessionMetadata {
            session_id: id,
            created_at_unix_ms: 1_700_000_000_123,
            peer_count: 2,
            config_hash: [7u8; 32],
        };

        let message = metadata.to_rpc_message();
        assert_eq!(message.session_id.as_slice(), id.as_bytes());
        assert_eq!(message.created_at_unix_ms, 1_700_000_000_123);
        assert_eq!(message.peer_count, 2);
        assert_eq!(message.config_hash.as_slice(), [7u8; 32].as_slice());
        assert!(message.titanium_peers.is_empty());
    }
}
