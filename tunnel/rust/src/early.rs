//! QUIC-style 0-RTT early data for the autonomous Rust fast path.
//!
//! QUIC lets a client that resumes with a session ticket carry application
//! data in its very first flight (0-RTT), saving one round trip at the cost of
//! data that is replayable and not forward-secret (RFC 8446 §2.3). AmneziaWG
//! peers already share a static key pair through their configuration, so the
//! "ticket" is always present: the handshake initiator can seal queued inner
//! packets under the static Diffie-Hellman shared secret and append them to
//! the datagram carrying its handshake initiation — the same first-flight
//! pattern QUIC uses.
//!
//! Wire format (all multi-byte fields big-endian):
//!
//! ```text
//! offset  0        1..9        9..13        13..17      17...
//!        +--------+-----------+------------+-----------+------------------+
//!        | type=5 |boot_nonce | timestamp  | counter   | ChaCha20-Poly1305|
//!        |  (1B)  |   (8B)    |  unix secs |   (4B)    | ciphertext+tag   |
//!        +--------+-----------+------------+-----------+------------------+
//! ```
//!
//! * **Key**: `X25519(local_static_priv, peer_static_pub)` — both sides derive
//!   the same 32 bytes from keys they already share.
//! * **Nonce**: `boot_nonce (8) || counter (4)`. `boot_nonce` is random per
//!   engine run and `counter` never resets within a run, so a key/nonce pair
//!   is never reused.
//! * **AAD**: the 17-byte header, binding the type, nonce material, and
//!   timestamp into the ciphertext.
//!
//! The receiver only attempts decryption after it has seen a
//! MAC1-authenticated handshake-initiation from a peer within the gate
//! window (early data rides the same flight) and the embedded timestamp is
//! within a bounded window, which keeps unauthenticated callers from
//! spending CPU on decryption. Content is deduplicated against packets
//! already delivered so awgtun's post-handshake flush of the same queued
//! original is not injected twice.
//!
//! Interop: standard AmneziaWG receivers classify this datagram as neither a
//! handshake nor a transport message (or as transport they cannot decrypt)
//! and drop it silently, exactly like junk datagrams. The queued original is
//! still delivered by the normal handshake path, so a standard peer merely
//! loses the one-round-trip advantage — the same graceful degradation QUIC
//! applies when a server rejects early data.
//!
//! Replay: like QUIC 0-RTT, a captured datagram can be resent within the
//! timestamp window. Only enable semantics where a repeated inner packet is
//! harmless; the tunnel content-deduplication already drops bit-identical
//! replays that reach the same engine instance.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};

/// Wire type of an early-data datagram.
pub(crate) const EARLY_TYPE: u8 = 5;
/// Fixed header length: type (1) + boot nonce (8) + timestamp (4) + counter (4).
pub(crate) const EARLY_HEADER_LEN: usize = 17;
/// Poly1305 tag length appended to the ciphertext.
const AEAD_TAG_LEN: usize = 16;
/// How far an early packet's timestamp may lag the receiver's clock. Past
/// this the datagram is dropped before any cryptography runs; combined with
/// content deduplication this bounds the replay window.
pub(crate) const EARLY_TS_PAST: i64 = 120;
/// How far an early packet's timestamp may lead the receiver's clock
/// (small allowance for clock skew).
pub(crate) const EARLY_TS_FUTURE: i64 = 30;
/// Early data is only accepted within this long after a MAC1-authenticated
/// handshake-initiation arrived — the same flight QUIC's 0-RTT rides on.
pub(crate) const EARLY_GATE_WINDOW: Duration = Duration::from_secs(10);
/// Delivery marks live at least as long as the timestamp window so a replay
/// within the window always collides with an existing mark.
pub(crate) const EARLY_MARK_TTL: Duration = Duration::from_secs(150);
/// Maximum early-data packets appended to one handshake flight.
pub(crate) const EARLY_BUDGET: u32 = 16;
/// Maximum decryption attempts per gate window; caps the work an
/// authenticated-adjacent flood of early-shaped datagrams can cost.
pub(crate) const EARLY_MAX_ATTEMPTS: u32 = 64;

/// Seal `inner` into an early-data datagram.
///
/// `counter` must never repeat for the same `(shared_secret, boot_nonce)`
/// pair; the engine keeps it monotonic for the lifetime of a run.
pub(crate) fn seal(
    shared_secret: &[u8; 32],
    boot_nonce: [u8; 8],
    counter: u32,
    timestamp: u32,
    inner: &[u8],
) -> Vec<u8> {
    let mut header = [0u8; EARLY_HEADER_LEN];
    header[0] = EARLY_TYPE;
    header[1..9].copy_from_slice(&boot_nonce);
    header[9..13].copy_from_slice(&timestamp.to_be_bytes());
    header[13..17].copy_from_slice(&counter.to_be_bytes());

    let cipher = ChaCha20Poly1305::new(Key::from_slice(shared_secret));
    let nonce = nonce(&boot_nonce, counter);
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: inner, aad: &header })
        .expect("ChaCha20-Poly1305 encryption of an in-memory buffer cannot fail");

    let mut datagram = Vec::with_capacity(EARLY_HEADER_LEN + ciphertext.len());
    datagram.extend_from_slice(&header);
    datagram.extend_from_slice(&ciphertext);
    datagram
}

/// Open an early-data datagram; `None` when it is not structurally ours or
/// does not authenticate under `shared_secret`.
pub(crate) fn open(shared_secret: &[u8; 32], datagram: &[u8]) -> Option<Vec<u8>> {
    let header: [u8; EARLY_HEADER_LEN] = datagram.get(..EARLY_HEADER_LEN)?.try_into().ok()?;
    if header[0] != EARLY_TYPE {
        return None;
    }
    let boot_nonce: [u8; 8] = header[1..9].try_into().ok()?;
    let counter = u32::from_be_bytes(header[13..17].try_into().ok()?);
    let ciphertext = datagram.get(EARLY_HEADER_LEN..)?;
    if ciphertext.len() < AEAD_TAG_LEN {
        return None;
    }

    let cipher = ChaCha20Poly1305::new(Key::from_slice(shared_secret));
    let nonce = nonce(&boot_nonce, counter);
    cipher
        .decrypt(Nonce::from_slice(&nonce), Payload { msg: ciphertext, aad: &header })
        .ok()
}

/// The embedded timestamp when `datagram` is structurally an early-data
/// datagram, `None` otherwise. Used as the cheap pre-crypto filter.
pub(crate) fn header_timestamp(datagram: &[u8]) -> Option<u32> {
    let header: [u8; EARLY_HEADER_LEN] = datagram.get(..EARLY_HEADER_LEN)?.try_into().ok()?;
    if header[0] != EARLY_TYPE {
        return None;
    }
    Some(u32::from_be_bytes(header[9..13].try_into().ok()?))
}

/// Source address of a raw inner IPv4/IPv6 packet, mirroring the parse the
/// transport path performs when delivering to the tun device.
pub(crate) fn inner_source_address(inner: &[u8]) -> Option<IpAddr> {
    match (*inner.first()?) >> 4 {
        4 if inner.len() >= 20 => Some(IpAddr::V4(Ipv4Addr::new(
            inner[12],
            inner[13],
            inner[14],
            inner[15],
        ))),
        6 if inner.len() >= 40 => {
            let octets: [u8; 16] = inner[24..40].try_into().ok()?;
            Some(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        _ => None,
    }
}

fn nonce(boot_nonce: &[u8; 8], counter: u32) -> [u8; 12] {
    // 12-byte nonce: boot_nonce (unique per engine run) || counter (monotonic
    // within a run), so a key/nonce pair never repeats.
    let mut bytes = [0u8; 12];
    bytes[..8].copy_from_slice(boot_nonce);
    bytes[8..].copy_from_slice(&counter.to_be_bytes());
    bytes
}
