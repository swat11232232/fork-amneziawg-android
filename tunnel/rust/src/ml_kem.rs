//! ML-KEM-768 (FIPS 203) key encapsulation for the userspace engine.
//!
//! The crate deliberately carries only the parameter set NIST recommends for
//! long-lived key establishment, ML-KEM-768 (security category 3). The
//! implementation itself is the RustCrypto [`ml-kem`] crate, pinned exactly so
//! a bump is a reviewable diff; this module is the engine's audited boundary
//! around it. It fixes the encoded sizes, the seed representation, the base64
//! config encoding, and the one place where ML-KEM output is mixed into the
//! AmneziaWG handshake.
//!
//! # Where ML-KEM is used
//!
//! AmneziaWG already accepts an optional preshared key (PSK) that is mixed into
//! the Noise-like handshake. This engine can *derive* that PSK from ML-KEM-768
//! instead of storing it directly:
//!
//! ```text
//! psk = SHA3-256("AWG-RUST-ML-KEM-768-PSK-V1" || X25519(static) || ML-KEM-768)
//! ```
//!
//! `X25519(static)` is the ordinary static-static Curve25519 shared secret both
//! peers can compute from the WireGuard keys already in the config, so the PSK
//! stays a hybrid of the classical and post-quantum secrets.
//!
//! Establishing the ML-KEM secret needs one encapsulation, and the ciphertext
//! has to reach the decapsulator. The AWG handshake-init packet is a fixed
//! 148 bytes owned by `awgtun` (sender index, ephemeral, encrypted static,
//! encrypted timestamp, MAC1, MAC2) and `awgtun` generates the AWG padding
//! internally, so there is no field the engine could carry a 1088-byte
//! ciphertext in without forking the protocol implementation. The ciphertext
//! therefore travels with the configuration, exactly like a PSK does:
//!
//! * the decapsulating peer stores the interface `ml_kem_seed` plus the peer's
//!   `ml_kem_ciphertext`, and recovers the secret by decapsulating;
//! * the encapsulating peer stores the peer's `ml_kem_shared_key` (the secret
//!   it obtained when it performed that encapsulation) and skips decapsulation.
//!
//! Both sides derive the same hybrid PSK, and a peer that configures neither
//! field keeps the plain AmneziaWG behaviour. Nothing about the wire format
//! changes, so an ML-KEM-enabled engine interoperates with a stock peer as long
//! as the PSK fields are left out.
//!
//! [`ml-kem`]: https://crates.io/crates/ml-kem

use ::ml_kem::kem::{Decapsulate, Encapsulate, KeyExport, TryKeyInit};
use ::ml_kem::{ml_kem_768, Seed};
use base64::Engine as _;
use sha3::{Digest, Sha3_256};
use zeroize::Zeroize;

/// FIPS 203 seed (`d || z`) for ML-KEM-768, in bytes. The seed is the private
/// key: 64 uniformly random bytes, never an expanded decapsulation key.
pub(crate) const SEED_SIZE: usize = 64;
/// ML-KEM-768 encapsulation (public) key, in bytes.
pub(crate) const ENCAPSULATION_KEY_SIZE: usize = 1184;
/// ML-KEM-768 ciphertext, in bytes.
pub(crate) const CIPHERTEXT_SIZE: usize = 1088;
/// ML-KEM-768 shared secret, in bytes.
pub(crate) const SHARED_SECRET_SIZE: usize = 32;

/// Domain separator for the hybrid PSK derivation. It ties the digest to this
/// protocol, so the same ML-KEM secret can never be reused as a PSK by another
/// construction.
const HYBRID_PSK_DOMAIN: &[u8] = b"AWG-RUST-ML-KEM-768-PSK-V1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Error {
    /// The encapsulation key failed the FIPS 203 modulus check, or was not
    /// exactly [`ENCAPSULATION_KEY_SIZE`] bytes.
    InvalidEncapsulationKey,
    /// The ciphertext was not exactly [`CIPHERTEXT_SIZE`] bytes.
    InvalidCiphertext,
    /// A decoded value had the wrong length.
    InvalidLength,
    /// A configuration value was not valid standard base64.
    InvalidEncoding,
}

impl core::fmt::Display for Error {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let message = match self {
            Self::InvalidEncapsulationKey => "invalid ML-KEM-768 encapsulation key",
            Self::InvalidCiphertext => "invalid ML-KEM-768 ciphertext",
            Self::InvalidLength => "invalid ML-KEM-768 value length",
            Self::InvalidEncoding => "invalid ML-KEM-768 base64 value",
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for Error {}

/// Generate an ML-KEM-768 seed from the operating system random source.
///
/// FIPS 203 `ML-KEM.KeyGen_internal` draws `d` and `z` as 64 uniform bytes in
/// total, so filling the seed directly is the standard key generation step; the
/// lattice keypair is derived from it afterwards.
pub(crate) fn generate_seed() -> Result<[u8; SEED_SIZE], getrandom::Error> {
    let mut seed = [0u8; SEED_SIZE];
    getrandom::fill(&mut seed)?;
    Ok(seed)
}

/// Derive the encapsulation (public) key for an ML-KEM-768 seed.
pub(crate) fn encapsulation_key(seed: &[u8; SEED_SIZE]) -> Result<[u8; ENCAPSULATION_KEY_SIZE], Error> {
    let decapsulation_key = ml_kem_768::DecapsulationKey::from_seed(seed_from_bytes(seed)?);
    decapsulation_key
        .encapsulation_key()
        .to_bytes()
        .as_slice()
        .try_into()
        .map_err(|_| Error::InvalidLength)
}

/// Encapsulate a fresh shared secret to an ML-KEM-768 encapsulation key.
///
/// The encapsulation key is validated on import (FIPS 203 section 7), so a
/// malformed key is rejected here rather than silently producing a secret.
pub(crate) fn encapsulate(
    encapsulation_key: &[u8; ENCAPSULATION_KEY_SIZE],
) -> Result<([u8; CIPHERTEXT_SIZE], [u8; SHARED_SECRET_SIZE]), Error> {
    let encapsulation_key = ml_kem_768::EncapsulationKey::new_from_slice(encapsulation_key)
        .map_err(|_| Error::InvalidEncapsulationKey)?;
    let (ciphertext, shared_secret) = encapsulation_key.encapsulate();
    let ciphertext: [u8; CIPHERTEXT_SIZE] = ciphertext
        .as_slice()
        .try_into()
        .map_err(|_| Error::InvalidLength)?;
    let shared_secret: [u8; SHARED_SECRET_SIZE] = shared_secret
        .as_slice()
        .try_into()
        .map_err(|_| Error::InvalidLength)?;
    Ok((ciphertext, shared_secret))
}

/// Recover the shared secret from an ML-KEM-768 ciphertext.
///
/// FIPS 203 decapsulation never fails: a ciphertext that does not reproduce
/// yields the pseudo-random implicit-rejection secret instead of an error. The
/// caller therefore cannot use the return value to tell an authentic peer from
/// an attacker, which is exactly why the result is only ever fed into the PSK
/// derivation below and never used to authenticate an endpoint.
pub(crate) fn decapsulate(
    seed: &[u8; SEED_SIZE],
    ciphertext: &[u8; CIPHERTEXT_SIZE],
) -> Result<[u8; SHARED_SECRET_SIZE], Error> {
    let decapsulation_key = ml_kem_768::DecapsulationKey::from_seed(seed_from_bytes(seed)?);
    let shared_secret = decapsulation_key
        .decapsulate_slice(ciphertext)
        .map_err(|_| Error::InvalidCiphertext)?;
    shared_secret
        .as_slice()
        .try_into()
        .map_err(|_| Error::InvalidLength)
}

/// Mix the classical and post-quantum static secrets into the AmneziaWG PSK.
///
/// Both inputs are 32 bytes. The X25519 input is the static-static ECDH secret
/// of the two WireGuard peers, so it is computable by each side from the keys
/// already in its config; the ML-KEM input is the secret established as
/// described in the module documentation.
pub(crate) fn hybrid_preshared_key(
    x25519_static_shared: &[u8; 32],
    ml_kem_shared_secret: &[u8; SHARED_SECRET_SIZE],
) -> [u8; SHARED_SECRET_SIZE] {
    let mut hasher = Sha3_256::new();
    hasher.update(HYBRID_PSK_DOMAIN);
    hasher.update(x25519_static_shared);
    hasher.update(ml_kem_shared_secret);
    let digest = hasher.finalize();
    let mut preshared_key = [0u8; SHARED_SECRET_SIZE];
    preshared_key.copy_from_slice(&digest);
    preshared_key
}

/// Encode key material for a userspace config line, using the same padded
/// standard base64 as WireGuard keys.
pub(crate) fn encode_base64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// Decode a fixed-size base64 value from a userspace config line.
pub(crate) fn decode_base64_array<const SIZE: usize>(value: &str) -> Result<[u8; SIZE], Error> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(value)
        .map_err(|_| Error::InvalidEncoding)?;
    bytes.try_into().map_err(|_| Error::InvalidLength)
}

/// The ML-KEM-768 half of one peer's userspace config.
///
/// `ciphertext` is the decapsulator role (this side holds `ml_kem_seed`);
/// `shared_key` is the encapsulator role (this side already performed the
/// encapsulation and stores the resulting secret). The two are mutually
/// exclusive, and a peer with neither keeps plain AmneziaWG behaviour.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct PeerMlKem {
    pub(crate) ciphertext: Option<[u8; CIPHERTEXT_SIZE]>,
    pub(crate) shared_key: Option<[u8; SHARED_SECRET_SIZE]>,
}

impl PeerMlKem {
    /// Resolve the ML-KEM shared secret for this peer.
    ///
    /// Returns `Ok(None)` when the peer has no ML-KEM configuration at all, so
    /// the caller can distinguish "no post-quantum PSK" from "post-quantum PSK
    /// with a zero secret".
    pub(crate) fn resolve(
        self,
        seed: Option<&[u8; SEED_SIZE]>,
    ) -> Result<Option<[u8; SHARED_SECRET_SIZE]>, String> {
        match (self.shared_key, self.ciphertext) {
            (Some(_), Some(_)) => Err(
                "peer configures both ml_kem_shared_key and ml_kem_ciphertext".to_owned(),
            ),
            (Some(shared_key), None) => Ok(Some(shared_key)),
            (None, Some(ciphertext)) => {
                let seed = seed.ok_or_else(|| {
                    "ml_kem_ciphertext requires the interface ml_kem_seed".to_owned()
                })?;
                let shared_key = decapsulate(seed, &ciphertext).map_err(|error| error.to_string())?;
                Ok(Some(shared_key))
            }
            (None, None) => Ok(None),
        }
    }
}

fn seed_from_bytes(seed: &[u8; SEED_SIZE]) -> Result<Seed, Error> {
    seed.as_slice().try_into().map_err(|_| Error::InvalidLength)
}

/// Zeroize a resolved shared secret once the caller no longer needs it.
pub(crate) fn zeroize_shared_secret(shared_secret: &mut [u8; SHARED_SECRET_SIZE]) {
    shared_secret.zeroize();
}
