//! Hardware-accelerated ChaCha20-Poly1305 via ring, in WireGuard layout.
//!
//! AmneziaWG's bulk confidentiality is ChaCha20-Poly1305 AEAD, and the hot
//! paths already run on ring's assembly implementations (NEON on aarch64,
//! AVX2/SSE2 on x86_64): awgtun's `noise::session` seals and opens every
//! transport packet with ring's `CHACHA20_POLY1305`, and its handshake AEAD
//! does the same. Switching that backend is therefore not the work left
//! here - there is nothing to swap in. What was missing is the accelerated
//! AEAD at *this* crate's level, with the exact WireGuard nonce/tag layout
//! awgtun's session uses, so engine-side code that ever needs to seal or
//! open AmneziaWG-shaped payloads outside `Tunn` (and tests that prove the
//! two implementations agree byte for byte) has one obvious place to call.
//!
//! Layout mirrored from awgtun's session (and the WireGuard protocol):
//!
//! - nonce (12 bytes): four zero bytes followed by the little-endian u64
//!   packet counter - see [`transport_nonce`];
//! - associated data: empty;
//! - tag (16 bytes): separate from the ciphertext, appended after it on
//!   the wire - see [`TransportAead::seal`] / [`TransportAead::open`].
//!
//! `LessSafeKey` is ring's type for exactly this contract: the caller must
//! guarantee nonce uniqueness per key, which the monotonically increasing
//! WireGuard counter provides. Reusing a (key, counter) pair would leak
//! the XOR of the two plaintexts and the Poly1305 key, as with any
//! ChaCha20-Poly1305 nonce reuse.
//!
//! Why ring and not aws-lc-rs: ring 0.17 is already in this build through
//! awgtun (one audited implementation, already compiled for every Android
//! ABI in CI), and its ChaCha20-Poly1305 assembly is in the same
//! performance class as AWS-LC's. aws-lc-rs would add a second large C
//! crypto stack (aws-lc-sys) on top of ring for no data-path gain. The
//! remaining RustCrypto uses in awgtun are not the bulk path: cookie
//! XChaCha20-Poly1305 runs only on handshake cookie exchange, and the
//! header-protection ChaCha20 stream's NEON/AVX2 backends are selected by
//! target features inside the `chacha20` crate itself.

use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};
use std::fmt;

pub(crate) const KEY_LEN: usize = 32;
pub(crate) const NONCE_LEN: usize = 12;
pub(crate) const TAG_LEN: usize = 16;

/// Any ring AEAD failure: wrong key length, tag mismatch, or a ciphertext
/// shorter than its tag. Ring deliberately does not distinguish these
/// (error-oracle hygiene), and neither do we.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AeadError;

impl fmt::Display for AeadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ChaCha20-Poly1305 operation failed")
    }
}

impl std::error::Error for AeadError {}

fn less_safe_key(key: &[u8]) -> Result<LessSafeKey, AeadError> {
    UnboundKey::new(&CHACHA20_POLY1305, key)
        .map(LessSafeKey::new)
        .map_err(|_| AeadError)
}

/// Seal `plaintext` under an explicit 12-byte nonce and associated data,
/// returning ciphertext with the 16-byte tag appended.
pub(crate) fn seal(
    key: &[u8],
    nonce: [u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, AeadError> {
    let mut out = Vec::with_capacity(plaintext.len() + TAG_LEN);
    out.extend_from_slice(plaintext);
    less_safe_key(key)?
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad),
            &mut out,
        )
        .map_err(|_| AeadError)?;
    Ok(out)
}

/// Open a `ciphertext || tag` buffer produced by [`seal`], verifying the
/// tag against the same nonce and associated data.
pub(crate) fn open(
    key: &[u8],
    nonce: [u8; NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, AeadError> {
    if ciphertext.len() < TAG_LEN {
        return Err(AeadError);
    }
    let mut buf = ciphertext.to_vec();
    let plaintext = less_safe_key(key)?
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad),
            &mut buf,
        )
        .map_err(|_| AeadError)?;
    Ok(plaintext.to_vec())
}

/// The WireGuard transport nonce for a packet counter: four zero bytes
/// followed by the counter in little-endian.
pub(crate) fn transport_nonce(counter: u64) -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    nonce[4..].copy_from_slice(&counter.to_le_bytes());
    nonce
}

/// ChaCha20-Poly1305 sealing/opening for one WireGuard session direction,
/// with the key schedule done once at construction (mirroring awgtun's
/// per-session `LessSafeKey` pair).
pub(crate) struct TransportAead {
    key: LessSafeKey,
}

impl TransportAead {
    pub(crate) fn new(key: &[u8]) -> Result<Self, AeadError> {
        Ok(Self {
            key: less_safe_key(key)?,
        })
    }

    /// Encrypt `plaintext` in place under `counter` and return the tag
    /// separately, ready to be written after the ciphertext (the WireGuard
    /// data-packet layout).
    pub(crate) fn seal(
        &self,
        counter: u64,
        plaintext: &mut [u8],
    ) -> Result<[u8; TAG_LEN], AeadError> {
        let tag = self
            .key
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(transport_nonce(counter)),
                Aad::from(&[] as &[u8]),
                plaintext,
            )
            .map_err(|_| AeadError)?;
        let mut out = [0u8; TAG_LEN];
        out.copy_from_slice(tag.as_ref());
        Ok(out)
    }

    /// Decrypt `data` (`ciphertext || tag`) in place under `counter`,
    /// returning the plaintext length on success.
    pub(crate) fn open(&self, counter: u64, data: &mut [u8]) -> Result<usize, AeadError> {
        if data.len() < TAG_LEN {
            return Err(AeadError);
        }
        let plaintext_len = {
            let plaintext = self
                .key
                .open_in_place(
                    Nonce::assume_unique_for_key(transport_nonce(counter)),
                    Aad::from(&[] as &[u8]),
                    data,
                )
                .map_err(|_| AeadError)?;
            plaintext.len()
        };
        Ok(plaintext_len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; KEY_LEN] = [0x2a; KEY_LEN];

    #[test]
    fn transport_layout_matches_generic_aead_with_the_counter_nonce() {
        let aead = TransportAead::new(&KEY).unwrap();
        let mut plaintext = *b"wireguard transport layout";
        let tag = aead.seal(42, &mut plaintext).unwrap();

        let mut wire_format = plaintext.to_vec();
        wire_format.extend_from_slice(&tag);
        let generic = seal(&KEY, transport_nonce(42), b"", b"wireguard transport layout").unwrap();
        assert_eq!(wire_format, generic);
        // The counter occupies the nonce's last eight bytes, little-endian.
        assert_eq!(transport_nonce(42), [0, 0, 0, 0, 42, 0, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn transport_seal_open_round_trips_and_rejects_tampering() {
        let aead = TransportAead::new(&KEY).unwrap();
        let mut buf = *b"hello tunnel";
        let tag = aead.seal(0, &mut buf).unwrap();
        let mut wire = buf.to_vec();
        wire.extend_from_slice(&tag);

        let mut opened = wire.clone();
        assert_eq!(aead.open(0, &mut opened).unwrap(), 12);
        assert_eq!(&opened[..12], b"hello tunnel");

        // The same ciphertext under a different counter must not open.
        let mut wrong_counter = wire.clone();
        assert_eq!(aead.open(1, &mut wrong_counter), Err(AeadError));

        // And neither must a tampered ciphertext.
        let mut tampered = wire;
        tampered[0] ^= 0xff;
        assert_eq!(aead.open(0, &mut tampered), Err(AeadError));
    }

    #[test]
    fn generic_seal_open_binds_key_nonce_and_aad() {
        let nonce = [7u8; NONCE_LEN];
        let ciphertext = seal(&KEY, nonce, b"aad", b"secret").unwrap();
        assert_eq!(open(&KEY, nonce, b"aad", &ciphertext).unwrap(), b"secret");
        assert_eq!(open(&KEY, nonce, b"wrong aad", &ciphertext), Err(AeadError));

        let mut wrong_nonce = nonce;
        wrong_nonce[0] ^= 0xff;
        assert_eq!(open(&KEY, wrong_nonce, b"aad", &ciphertext), Err(AeadError));
        assert_eq!(
            open(&[0x2b; KEY_LEN], nonce, b"aad", &ciphertext),
            Err(AeadError)
        );
    }

    #[test]
    fn malformed_inputs_are_errors_not_panics() {
        assert_eq!(TransportAead::new(&[0u8; 31]).map(|_| ()), Err(AeadError));
        assert_eq!(seal(&[0u8; 31], [0u8; NONCE_LEN], b"", b"x"), Err(AeadError));
        assert_eq!(
            open(&KEY, [0u8; NONCE_LEN], b"", &[0u8; TAG_LEN - 1]),
            Err(AeadError)
        );
        let aead = TransportAead::new(&KEY).unwrap();
        assert_eq!(aead.open(0, &mut [0u8; TAG_LEN - 1]), Err(AeadError));
    }

    #[test]
    #[allow(deprecated)] // aead 0.6's Nonce::from_slice gives way to TryFrom
    fn ring_aead_is_byte_compatible_with_the_rustcrypto_backend() {
        use aead::{Aead, KeyInit, Payload};
        use chacha20poly1305::{ChaCha20Poly1305, Nonce};

        let nonce = [0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47];
        let aad = b"cookie";
        let plaintext = b"encrypt with either backend, open with the other";

        // RustCrypto (the backend awgtun uses for its cookie XChaCha path)
        // seals; ring opens - and produces the identical bytes itself.
        let rustcrypto = ChaCha20Poly1305::new_from_slice(&KEY).unwrap();
        let nonce_ga = Nonce::from_slice(&nonce);
        let ciphertext = rustcrypto
            .encrypt(nonce_ga, Payload { msg: plaintext, aad })
            .map_err(|_| AeadError)
            .unwrap();
        assert_eq!(open(&KEY, nonce, aad, &ciphertext).unwrap(), plaintext);
        assert_eq!(seal(&KEY, nonce, aad, plaintext).unwrap(), ciphertext);
        assert_eq!(
            rustcrypto
                .decrypt(nonce_ga, Payload { msg: &ciphertext, aad })
                .map_err(|_| AeadError)
                .unwrap(),
            plaintext
        );
    }
}
