//! Post-quantum key establishment: ML-KEM-768 (FIPS 203) hybridized with X25519.
//!
//! # Why the pre-shared key is the integration point
//!
//! The handshake itself belongs to awgtun: [`awgtun::noise`] runs the
//! AmneziaWG/WireGuard Noise construction and performs both X25519 operations
//! internally, and the pinned dependency exposes no hook for replacing or
//! extending them (`awgtun::x25519` is a re-export of x25519-dalek, not a
//! pluggable KEX). Rewriting the handshake would mean forking awgtun and
//! breaking interoperability with every AmneziaWG and WireGuard peer, including
//! the kernel-module backend this library also drives.
//!
//! There is, however, one handshake input the engine fully controls, and awgtun
//! mixes it into the Noise KDF exactly as the kernel does: the per-peer 32-byte
//! **pre-shared key**. In `awgtun::noise::handshake` both the responder (when it
//! formats the handshake response) and the initiator (when it receives it) run
//! `temp = HMAC(chaining_key, preshared_key)` before deriving the session's send
//! and receive keys, so every transport key of every session depends on it. A
//! peer that does not know the PSK cannot derive the session keys even given both
//! static keypairs and the complete handshake transcript.
//!
//! This module therefore supplies a PSK that a quantum adversary cannot recover:
//! derived from an ML-KEM-768 shared secret *and* the classical X25519 secret, and
//! written into the configuration as an ordinary `PresharedKey`. Everything
//! downstream — re-handshakes, obfuscation layers, the kernel-module backend, any
//! conformant server — behaves unchanged, because on the wire there is nothing new
//! at all. It is the same conclusion the protocol reached from the other side:
//! WireGuard's documented answer to post-quantum confidentiality is the optional
//! pre-shared key, and `X25519MLKEM768` (RFC 10024) does exactly this for TLS —
//! hybrid exchange, concatenate the two shared secrets, hand the result to the
//! ordinary key schedule.
//!
//! # What it protects, and what it does not
//!
//! * Protects: confidentiality of recorded traffic against harvest-now-decrypt-later.
//!   Session keys depend on an ML-KEM-768 secret, so a quantum computer that breaks
//!   Curve25519 alone still cannot decrypt a capture.
//! * Does not protect: peer *authentication*. Static keys stay Curve25519, so an
//!   attacker who can impersonate a peer during provisioning can install its own
//!   PSK. Post-quantum *identity* needs signatures (ML-DSA, FIPS 204) in the
//!   provisioning channel, which is outside this module.
//! * Does not add: forward secrecy for the PSK itself. Re-run the exchange and
//!   reissue the peer configuration to rotate it.
//!
//! # Construction
//!
//! ML-KEM-768 is NIST's post-quantum KEM (FIPS 203, security category 3) and the
//! parameter set RFC 10024 pairs with X25519. Sizes are fixed by the standard:
//!
//! | value                               | bytes |
//! |-------------------------------------|-------|
//! | encapsulation (public) key          | 1184  |
//! | decapsulation key seed (`d \|\| z`) | 64    |
//! | expanded decapsulation key (unused) | 2400  |
//! | ciphertext                          | 1088  |
//! | shared secret                       | 32    |
//!
//! Each exchange has two roles, as in any KEM. The **receiver** — the peer that
//! published its encapsulation key during provisioning — holds the decapsulation
//! key; the **encapsulator** imports that key (which runs the FIPS 203 §7.2 type
//! and modulus check), encapsulates a fresh secret, and then both sides derive:
//!
//! ```text
//! ss_kem  = ML-KEM-768 shared secret                              (32 bytes)
//! ss_dh   = X25519(local static private, peer static public)      (32 bytes)
//! extract = SHA3-256("AWG-PQ-PSK-V1-EXTRACT" || ss_kem || ss_dh)
//! psk     = SHA3-256("AWG-PQ-PSK-V1-EXPAND" || extract
//!                    || u32le(len(context)) || context
//!                    || min(pk_a, pk_b) || max(pk_a, pk_b)
//!                    || encapsulation_key || ciphertext)
//! ```
//!
//! Choices worth their weight in comments:
//!
//! * **ML-KEM secret first.** RFC 10024 fixes that order for `X25519MLKEM768` (the
//!   name starts with X25519, the bytes start with ML-KEM), and NIST IR 8547 allows
//!   the hybrid to be FIPS 140-validated because at least one input comes from an
//!   approved scheme. Order is part of the wire contract: a swapped concatenation
//!   yields a different key, so it is spelled out here rather than assumed.
//! * **A hash combiner, not raw concatenation.** SP 800-227 recommends deriving the
//!   combined secret with a hash-based combiner; the two-stage extract/expand shape
//!   also means a biased or partially leaked component still yields a uniform
//!   32-byte key. SHA3-256 is the digest this engine already uses for configuration
//!   fingerprints (`config::sha3_256`), so no second hash implementation enters the
//!   binary.
//! * **Both secrets, always.** Neither is optional: recovering the tunnel keys
//!   requires breaking ML-KEM-768 *and* knowing a static private key.
//! * **Static public keys sorted, not role-labelled.** Both peers know both
//!   AmneziaWG public keys; sorting lets them agree without negotiating who
//!   encapsulated, and avoids the class of ordering problems RFC 10024 had to
//!   resolve with a "historical reasons" note.
//! * **The ciphertext and encapsulation key are bound into the expansion.** A
//!   tampered ciphertext therefore changes the PSK instead of yielding a second
//!   usable key for the same transcript, and ML-KEM's implicit rejection (an
//!   invalid ciphertext returns the pseudorandom `J(z || c)`, never an error) means
//!   decapsulation cannot be used as a chosen-ciphertext oracle.
//!
//! `tests/vectors/mlkem768_vectors.json` pins every step, and
//! `tests/vectors/generate_vectors.py` documents where each value came from: NIST
//! ACVP for KeyGen and encapsulation, PyPI `mlkem` as a second implementation for
//! decapsulation and the rejection key, and a pure-Python X25519 plus `hashlib`
//! SHA3 for the derivation.

use crate::key::{derive_public_key, AWG_KEY_LEN};
use awgtun::x25519::{PublicKey, StaticSecret};
use ml_kem::kem::{Decapsulate, Encapsulate, KeyExport, TryKeyInit};
// `DecapsulationKey768`/`EncapsulationKey768` are the crate's ML-KEM-768 aliases;
// the ciphertext type is only aliased inside the parameter-set module.
use ml_kem::ml_kem_768::Ciphertext as Ciphertext768;
use ml_kem::{DecapsulationKey768, EncapsulationKey768, Seed};
use zeroize::Zeroizing;

/// ML-KEM-768 encapsulation key size, FIPS 203 Table 3 (`384k + 32`, k = 3).
pub(crate) const MLKEM768_ENCAPSULATION_KEY_LEN: usize = 1184;
/// ML-KEM-768 decapsulation key seed size: `d` (32) followed by `z` (32).
pub(crate) const MLKEM768_SEED_LEN: usize = 64;
/// ML-KEM-768 ciphertext size, FIPS 203 Table 3.
pub(crate) const MLKEM768_CIPHERTEXT_LEN: usize = 1088;
/// ML-KEM-768 shared secret size, which is also a WireGuard pre-shared key size.
pub(crate) const PQ_PSK_LEN: usize = 32;

/// Labels are domain separation, not decoration: they are what keeps a PSK
/// derived here from ever being reproducible by another KDF in the process.
const LABEL_EXTRACT: &[u8] = b"AWG-PQ-PSK-V1-EXTRACT";
const LABEL_EXPAND: &[u8] = b"AWG-PQ-PSK-V1-EXPAND";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PqError {
    /// The decapsulation key seed is not exactly 64 bytes (FIPS 203 §7.3 type check).
    SeedLength(usize),
    /// The encapsulation key is not exactly 1184 bytes (FIPS 203 §7.2 type check).
    EncapsulationKeyLength(usize),
    /// The ciphertext is not exactly 1088 bytes.
    CiphertextLength(usize),
    /// The encapsulation key is the right length but failed the §7.2 modulus check.
    InvalidEncapsulationKey,
    /// The operating system random source was unavailable.
    RandomSource,
}

impl PqError {
    /// Message for the Java layer. The observed length is included because a
    /// truncated or padded provisioning blob is the failure mode a caller can
    /// actually fix, and it is also what keeps the enum payloads read.
    pub(crate) fn message(self) -> String {
        match self {
            Self::SeedLength(length) => format!(
                "ML-KEM-768 seed must be exactly {MLKEM768_SEED_LEN} bytes, got {length}"
            ),
            Self::EncapsulationKeyLength(length) => format!(
                "ML-KEM-768 encapsulation key must be exactly {MLKEM768_ENCAPSULATION_KEY_LEN} bytes, got {length}"
            ),
            Self::CiphertextLength(length) => format!(
                "ML-KEM-768 ciphertext must be exactly {MLKEM768_CIPHERTEXT_LEN} bytes, got {length}"
            ),
            Self::InvalidEncapsulationKey => {
                "ML-KEM-768 encapsulation key failed the FIPS 203 section 7.2 check".to_string()
            }
            Self::RandomSource => "system random source is unavailable".to_string(),
        }
    }
}

/// SHA3-256 over several buffers, without first concatenating key material.
///
/// This is the same FIPS 202 function as `config::sha3_256` (same crate, same
/// digest); the multi-part form exists because the hybrid expansion binds an
/// 1184-byte encapsulation key and a 1088-byte ciphertext, and staging those into
/// one temporary would leave a second copy of key-derivation input in memory.
fn sha3_256_parts(parts: &[&[u8]]) -> [u8; PQ_PSK_LEN] {
    use sha3::{Digest, Sha3_256};
    let mut hasher = Sha3_256::new();
    for part in parts {
        hasher.update(part);
    }
    let digest = hasher.finalize();
    let mut output = [0u8; PQ_PSK_LEN];
    output.copy_from_slice(&digest);
    output
}

/// The X25519 half of the hybrid: the very same Curve25519 secret awgtun computes
/// from the two static keys, derived here with the very same implementation.
fn classical_shared_secret(
    local_private: &[u8; AWG_KEY_LEN],
    peer_public: &[u8; AWG_KEY_LEN],
) -> [u8; AWG_KEY_LEN] {
    let secret = StaticSecret::from(*local_private);
    let shared = secret.diffie_hellman(&PublicKey::from(*peer_public));
    let mut output = [0u8; AWG_KEY_LEN];
    output.copy_from_slice(shared.as_bytes());
    output
}

/// An ML-KEM-768 decapsulation key: the receiver's half of an exchange.
///
/// The key is kept in FIPS 203's preferred compact form — the 64-byte `(d, z)`
/// seed — so it is byte-for-byte exportable and re-importable and the expanded
/// 2400-byte private key never needs to be stored. Seed format is also what
/// OpenSSL, AWS-LC and the ACVP vectors use, which keeps provisioning data
/// interchangeable with server-side tooling. The seed *is* secret key material.
pub(crate) struct PqDecapsulationKey {
    seed: Zeroizing<[u8; MLKEM768_SEED_LEN]>,
    key: DecapsulationKey768,
}

impl core::fmt::Debug for PqDecapsulationKey {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Seed bytes must never reach a log; the encapsulation key is public.
        formatter
            .debug_struct("PqDecapsulationKey")
            .field("seed", &"[redacted]")
            .finish_non_exhaustive()
    }
}

impl PqDecapsulationKey {
    /// Rebuild a key pair from its 64-byte seed. Deterministic by construction:
    /// the same seed always yields the same encapsulation key, which is what makes
    /// a stored seed usable across app restarts.
    pub(crate) fn from_seed(seed: &[u8]) -> Result<Self, PqError> {
        let seed: Seed = Seed::try_from(seed).map_err(|_| PqError::SeedLength(seed.len()))?;
        let key = DecapsulationKey768::from_seed(seed);
        let mut bytes = Zeroizing::new([0u8; MLKEM768_SEED_LEN]);
        bytes.copy_from_slice(seed.as_slice());
        Ok(Self { key, seed: bytes })
    }

    /// Draw a fresh seed from the operating system random source. Only the seed is
    /// needed to reconstruct the key later, so this is also the value a
    /// provisioning format should store.
    pub(crate) fn generate() -> Result<Self, PqError> {
        let mut seed = Zeroizing::new([0u8; MLKEM768_SEED_LEN]);
        // Slice borrow, not `&mut seed`: the compiler will not chain `Zeroizing`'s
        // deref with the unsize coercion here, and the OS random source wants a
        // `&mut [u8]`.
        getrandom::fill(&mut seed[..]).map_err(|_| PqError::RandomSource)?;
        Self::from_seed(&seed[..])
    }

    /// The secret seed. Callers should treat the returned slice as key material.
    pub(crate) fn seed(&self) -> &[u8; MLKEM768_SEED_LEN] {
        &self.seed
    }

    /// The 1184-byte encapsulation key to hand to the peer that will encapsulate
    /// to this one.
    pub(crate) fn encapsulation_key_bytes(&self) -> Vec<u8> {
        self.key.encapsulation_key().to_bytes().to_vec()
    }

    /// `ML-KEM.Decaps(dk, ct)`.
    ///
    /// ML-KEM never reports failure: an invalid ciphertext returns the
    /// pseudorandom rejection key `J(z || ct)` rather than an error, so a caller
    /// must confirm the derived key by other means — here, the AmneziaWG
    /// handshake's own authentication does that, and the mismatched-PSK test shows
    /// it failing.
    pub(crate) fn decapsulate(
        &self,
        ciphertext: &[u8],
    ) -> Result<Zeroizing<[u8; PQ_PSK_LEN]>, PqError> {
        let ciphertext = Ciphertext768::try_from(ciphertext)
            .map_err(|_| PqError::CiphertextLength(ciphertext.len()))?;
        let shared = self.key.decapsulate(&ciphertext);
        let mut output = Zeroizing::new([0u8; PQ_PSK_LEN]);
        output.copy_from_slice(shared.as_slice());
        Ok(output)
    }
}

/// An imported ML-KEM-768 encapsulation key, validated on entry.
#[derive(Debug)]
pub(crate) struct PqEncapsulationKey {
    key: EncapsulationKey768,
    bytes: Vec<u8>,
}

impl PqEncapsulationKey {
    /// Import a peer's encapsulation key.
    ///
    /// `new_from_slice` performs the FIPS 203 §7.2 check — a type check on the
    /// length, then the `ByteEncode12(ByteDecode12(ek[0:384k]))` modulus test —
    /// which the standard requires before `ML-KEM.Encaps` may be run against a key
    /// at all. Encapsulating to an unchecked key can hand an attacker the shared
    /// secret, so no path in this module accepts one.
    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, PqError> {
        let key = EncapsulationKey768::new_from_slice(bytes).map_err(|_| {
            if bytes.len() != MLKEM768_ENCAPSULATION_KEY_LEN {
                PqError::EncapsulationKeyLength(bytes.len())
            } else {
                PqError::InvalidEncapsulationKey
            }
        })?;
        Ok(Self {
            key,
            bytes: bytes.to_vec(),
        })
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// `ML-KEM.Encaps(ek)` with fresh randomness from the OS CSPRNG.
    ///
    /// Ciphertexts and the randomness behind them must never be reused (RFC 9794
    /// §4.2), which is why this draws new entropy on every call instead of taking
    /// a seed.
    pub(crate) fn encapsulate(&self) -> (Vec<u8>, Zeroizing<[u8; PQ_PSK_LEN]>) {
        let (ciphertext, shared) = self.key.encapsulate();
        let mut secret = Zeroizing::new([0u8; PQ_PSK_LEN]);
        secret.copy_from_slice(shared.as_slice());
        (ciphertext.to_vec(), secret)
    }
}

/// Everything the hybrid derivation binds. Both peers can supply every field:
/// each holds its own static private key (from which its public key follows) and
/// both static public keys, and the encapsulation key and ciphertext are public
/// or transmitted by construction.
pub(crate) struct HybridPsk<'a> {
    pub(crate) kem_shared_secret: &'a [u8; PQ_PSK_LEN],
    pub(crate) classical_shared_secret: &'a [u8; AWG_KEY_LEN],
    pub(crate) encapsulation_key: &'a [u8],
    pub(crate) ciphertext: &'a [u8],
    pub(crate) first_static_public: &'a [u8; AWG_KEY_LEN],
    pub(crate) second_static_public: &'a [u8; AWG_KEY_LEN],
    pub(crate) context: &'a str,
}

/// Derive the 32-byte WireGuard pre-shared key from the hybrid secrets.
///
/// The key is as secret as the *pair* of inputs: an attacker needs both
/// `ss_kem` and `ss_dh`, so neither a future break of ML-KEM-768 nor a quantum
/// break of Curve25519 alone recovers it.
pub(crate) fn derive_psk(input: &HybridPsk<'_>) -> Zeroizing<[u8; PQ_PSK_LEN]> {
    let extract = sha3_256_parts(&[
        LABEL_EXTRACT,
        input.kem_shared_secret,
        input.classical_shared_secret,
    ]);
    let context = input.context.as_bytes();
    // Length-prefixed so a context can never shift the boundary between the
    // fields that follow it.
    let context_len = (context.len() as u32).to_le_bytes();
    // Sorted so the two peers agree without negotiating a role.
    let (low, high) = if input.first_static_public <= input.second_static_public {
        (input.first_static_public, input.second_static_public)
    } else {
        (input.second_static_public, input.first_static_public)
    };
    Zeroizing::new(sha3_256_parts(&[
        LABEL_EXPAND,
        &extract,
        &context_len,
        context,
        low,
        high,
        input.encapsulation_key,
        input.ciphertext,
    ]))
}

/// The encapsulator's result: the 1088-byte ciphertext to deliver to the peer
/// (typically embedded in the configuration handed back to it) and the PSK that
/// both peers will use.
pub(crate) struct ProvisionedPsk {
    pub(crate) ciphertext: Vec<u8>,
    pub(crate) preshared_key: Zeroizing<[u8; PQ_PSK_LEN]>,
}

/// Encapsulator role: derive a PSK for a peer that published `encapsulation_key`.
///
/// `local_private` and `peer_public` are the *AmneziaWG* static private key of the
/// encapsulator and the static public key of the receiver, so the classical half
/// of the hybrid is the same Curve25519 secret the WireGuard handshake already
/// mixes in. `context` must be something both peers can reproduce — a provisioning
/// session identifier, or an empty string.
pub(crate) fn provision_psk(
    encapsulation_key: &[u8],
    local_private: &[u8; AWG_KEY_LEN],
    peer_public: &[u8; AWG_KEY_LEN],
    context: &str,
) -> Result<ProvisionedPsk, PqError> {
    let key = PqEncapsulationKey::from_bytes(encapsulation_key)?;
    let (ciphertext, kem_shared) = key.encapsulate();
    // Bound the *public* identity of both peers; deriving the local public key
    // here rather than taking it as an argument removes a silent misuse where a
    // caller passes the wrong pair and still gets a matching PSK on one side.
    let local_public = derive_public_key(*local_private);
    let preshared_key = derive_psk(&HybridPsk {
        kem_shared_secret: &kem_shared,
        classical_shared_secret: &classical_shared_secret(local_private, peer_public),
        encapsulation_key: key.bytes(),
        ciphertext: &ciphertext,
        first_static_public: &local_public,
        second_static_public: peer_public,
        context,
    });
    Ok(ProvisionedPsk {
        ciphertext,
        preshared_key,
    })
}

/// Decapsulator role: recover the PSK that the holder of the matching
/// encapsulation key derived for `ciphertext`.
pub(crate) fn recover_psk(
    local_seed: &[u8],
    ciphertext: &[u8],
    local_private: &[u8; AWG_KEY_LEN],
    peer_public: &[u8; AWG_KEY_LEN],
    context: &str,
) -> Result<Zeroizing<[u8; PQ_PSK_LEN]>, PqError> {
    let key = PqDecapsulationKey::from_seed(local_seed)?;
    let kem_shared = key.decapsulate(ciphertext)?;
    let encapsulation_key = key.encapsulation_key_bytes();
    let local_public = derive_public_key(*local_private);
    Ok(derive_psk(&HybridPsk {
        kem_shared_secret: &kem_shared,
        classical_shared_secret: &classical_shared_secret(local_private, peer_public),
        // Bound the key as the receiver derives it, not as it was transmitted:
        // a ciphertext made against a different key cannot produce this PSK.
        encapsulation_key: &encapsulation_key,
        ciphertext,
        first_static_public: &local_public,
        second_static_public: peer_public,
        context,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use awgtun::amnezia::Amnezia3Config;
    use awgtun::noise::errors::WireGuardError;
    use awgtun::noise::rate_limiter::RateLimiter;
    use awgtun::noise::{Tunn, TunnResult};
    use awgtun::x25519::{PublicKey, StaticSecret};
    use ml_kem::B32;
    use serde::Deserialize;
    use std::collections::HashMap;
    use std::net::IpAddr;
    use std::sync::Arc;

    /// Post-quantum vectors, embedded at compile time so the suite can never
    /// "pass" by silently skipping a missing fixture file.
    const VECTORS_JSON: &str = include_str!("../tests/vectors/mlkem768_vectors.json");

    #[derive(Debug, Deserialize)]
    struct Vectors {
        schema: String,
        keygen: Vec<KeygenCase>,
        encap: Vec<EncapCase>,
        decap: Vec<DecapCase>,
        #[serde(rename = "implicit_rejection")]
        rejection: Vec<RejectionCase>,
        hybrid: Vec<HybridCase>,
    }

    /// NIST ACVP ML-KEM-768 key generation case. The fixture also carries the
    /// expanded private key, which only `generate_vectors.py --check` needs.
    #[derive(Debug, Deserialize)]
    struct KeygenCase {
        #[serde(rename = "tcId")]
        id: usize,
        d: String,
        z: String,
        ek: String,
    }

    #[derive(Debug, Deserialize)]
    struct EncapCase {
        #[serde(rename = "tcId")]
        id: usize,
        ek: String,
        m: String,
        ct: String,
        ss: String,
    }

    #[derive(Debug, Deserialize)]
    struct DecapCase {
        #[serde(rename = "tcId")]
        id: usize,
        ct: String,
        ss: String,
    }

    #[derive(Debug, Deserialize)]
    struct RejectionCase {
        #[serde(rename = "tcId")]
        id: usize,
        ct: String,
        kbar: String,
    }

    #[derive(Debug, Deserialize)]
    struct HybridCase {
        #[serde(rename = "tcId")]
        id: usize,
        context: String,
        encapsulator_static_private: String,
        receiver_static_private: String,
        psk: String,
    }

    /// NIST ACVP publishes hex in upper case and the Python oracle in lower case,
    /// so every expected value is normalised once here rather than at each
    /// comparison. CI proved this matters: the first run failed only because
    /// `56b4…` did not string-equal `56B4…`.
    fn vectors() -> Vectors {
        let mut parsed: Vectors =
            serde_json::from_str(VECTORS_JSON).expect("post-quantum vectors must parse");
        fn lower(value: &mut String) {
            *value = value.to_lowercase();
        }
        for case in &mut parsed.keygen {
            for field in [&mut case.d, &mut case.z, &mut case.ek] {
                lower(field);
            }
        }
        for case in &mut parsed.encap {
            for field in [&mut case.ek, &mut case.m, &mut case.ct, &mut case.ss] {
                lower(field);
            }
        }
        for case in &mut parsed.decap {
            for field in [&mut case.ct, &mut case.ss] {
                lower(field);
            }
        }
        for case in &mut parsed.rejection {
            for field in [&mut case.ct, &mut case.kbar] {
                lower(field);
            }
        }
        for case in &mut parsed.hybrid {
            for field in [
                &mut case.encapsulator_static_private,
                &mut case.receiver_static_private,
                &mut case.psk,
            ] {
                lower(field);
            }
        }
        assert_eq!(parsed.schema, "awg-pq-vectors/1");
        assert!(!parsed.keygen.is_empty(), "fixture has no keygen cases");
        assert!(!parsed.encap.is_empty(), "fixture has no encap cases");
        assert!(!parsed.decap.is_empty(), "fixture has no decap cases");
        assert!(!parsed.rejection.is_empty(), "fixture has no rejection cases");
        assert!(!parsed.hybrid.is_empty(), "fixture has no hybrid cases");
        parsed
    }

    fn unhex(value: &str) -> Vec<u8> {
        (0..value.len())
            .step_by(2)
            .map(|index| {
                u8::from_str_radix(&value[index..index + 2], 16)
                    .unwrap_or_else(|_| panic!("vector contains non-hex text at offset {index}"))
            })
            .collect()
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn key32(value: &str) -> [u8; AWG_KEY_LEN] {
        unhex(value).try_into().expect("vector holds a 32-byte key")
    }

    fn seed_of(case: &KeygenCase) -> Vec<u8> {
        [unhex(&case.d), unhex(&case.z)].concat()
    }

    fn public_of(private_key: &[u8; AWG_KEY_LEN]) -> [u8; AWG_KEY_LEN] {
        derive_public_key(*private_key)
    }

    /// X25519 clamps the scalar when it uses it, and WireGuard stores the clamped
    /// form (`key::generate_private_key`). Test keys are clamped the same way so
    /// they behave like real ones, including against the Python generator.
    fn clamped(first: u8, last: u8) -> [u8; AWG_KEY_LEN] {
        let mut key = [first; AWG_KEY_LEN];
        key[0] &= 248;
        key[AWG_KEY_LEN - 1] &= 127;
        key[AWG_KEY_LEN - 1] |= 64;
        key[AWG_KEY_LEN - 1] |= last & 0x0f;
        key
    }

    /// A transport payload has to look like an IP packet: awgtun rejects
    /// anything whose first nibble is not 4 or 6, so the handshake tests carry a
    /// minimal IPv4 header.
    fn ipv4_payload() -> Vec<u8> {
        let mut packet = vec![0u8; 28];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(28u16).to_be_bytes());
        packet[8] = 64;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&[10, 0, 0, 2]);
        packet[16..20].copy_from_slice(&[10, 0, 0, 1]);
        packet[20..23].copy_from_slice(b"pq!");
        packet
    }

    #[test]
    fn mlkem768_parameter_sizes_match_fips_203() {
        // FIPS 203 Table 3 for security category 3. The same numbers are the API
        // contract of the Android layer and of any provisioning format, so an
        // unintended switch to ML-KEM-512/1024 has to fail here first.
        assert_eq!(MLKEM768_SEED_LEN, 64);
        assert_eq!(MLKEM768_ENCAPSULATION_KEY_LEN, 384 * 3 + 32);
        assert_eq!(MLKEM768_CIPHERTEXT_LEN, 1088);
        assert_eq!(PQ_PSK_LEN, 32);

        let key = PqDecapsulationKey::generate().expect("the OS RNG must be usable in tests");
        assert_eq!(key.seed().len(), MLKEM768_SEED_LEN);
        assert_eq!(
            key.encapsulation_key_bytes().len(),
            MLKEM768_ENCAPSULATION_KEY_LEN
        );
        let (ciphertext, secret) = PqEncapsulationKey::from_bytes(&key.encapsulation_key_bytes())
            .unwrap()
            .encapsulate();
        assert_eq!(ciphertext.len(), MLKEM768_CIPHERTEXT_LEN);
        assert_eq!(secret.len(), PQ_PSK_LEN);
    }

    #[test]
    fn seed_derives_the_nist_encapsulation_key() {
        // NIST ACVP ML-KEM-768 KeyGen vectors: the 64-byte seed must produce
        // exactly the published encapsulation key. This is what proves the engine
        // runs real FIPS 203 rather than something merely self-consistent.
        for case in vectors().keygen {
            let key = PqDecapsulationKey::from_seed(&seed_of(&case))
                .unwrap_or_else(|error| panic!("seed rejected for tcId {}: {error:?}", case.id));
            assert_eq!(key.seed().to_vec(), seed_of(&case));
            assert_eq!(
                hex(&key.encapsulation_key_bytes()),
                case.ek,
                "encapsulation key mismatch for keygen tcId {}",
                case.id
            );
        }
    }

    #[test]
    fn reimporting_a_seed_reproduces_the_key() {
        for case in vectors().keygen {
            let key = PqDecapsulationKey::from_seed(&seed_of(&case)).unwrap();
            let reimported = PqDecapsulationKey::from_seed(key.seed()).unwrap();
            assert_eq!(
                reimported.encapsulation_key_bytes(),
                key.encapsulation_key_bytes(),
                "seed round trip changed the key for tcId {}",
                case.id
            );
        }
        assert_eq!(
            PqDecapsulationKey::from_seed(&[0u8; 32]).err(),
            Some(PqError::SeedLength(32))
        );
    }

    #[test]
    fn deterministic_encapsulation_matches_nist_acvp() {
        // ACVP encapsulation vectors fix the coins `m`, which is the only way to
        // test `ML-KEM.Encaps` against a published answer. `encapsulate_deterministic`
        // is the crate's testing seam (its `hazmat` feature) and is used here, in
        // tests only; production code always goes through `encapsulate`, which draws
        // fresh entropy from the OS CSPRNG.
        for case in vectors().encap {
            let key = PqEncapsulationKey::from_bytes(&unhex(&case.ek)).unwrap();
            let coins =
                B32::try_from(unhex(&case.m).as_slice()).expect("ACVP coins are 32 bytes");
            let (ciphertext, secret) = key.key.encapsulate_deterministic(&coins);
            assert_eq!(
                hex(&ciphertext.to_vec()),
                case.ct,
                "ciphertext mismatch for encap tcId {}",
                case.id
            );
            assert_eq!(
                hex(secret.as_slice()),
                case.ss,
                "shared secret mismatch for encap tcId {}",
                case.id
            );
        }
    }

    #[test]
    fn encapsulation_key_check_rejects_malformed_keys() {
        // FIPS 203 §7.2 forbids running Encaps against an unchecked key. A wrong
        // length fails the type check; 0xff bytes encode coefficients outside
        // [0, q-1] and must fail the modulus check.
        assert_eq!(
            PqEncapsulationKey::from_bytes(&[0u8; 32]).err(),
            Some(PqError::EncapsulationKeyLength(32))
        );
        assert_eq!(
            PqEncapsulationKey::from_bytes(&vec![0u8; MLKEM768_ENCAPSULATION_KEY_LEN - 1]).err(),
            Some(PqError::EncapsulationKeyLength(
                MLKEM768_ENCAPSULATION_KEY_LEN - 1
            ))
        );
        assert_eq!(
            PqEncapsulationKey::from_bytes(&vec![0xffu8; MLKEM768_ENCAPSULATION_KEY_LEN]).err(),
            Some(PqError::InvalidEncapsulationKey)
        );
        let key = PqDecapsulationKey::generate().unwrap();
        assert!(PqEncapsulationKey::from_bytes(&key.encapsulation_key_bytes()).is_ok());
        // And provisioning refuses to produce a PSK from a bad key.
        assert!(provision_psk(&vec![0u8; 16], &[7u8; 32], &[9u8; 32], "").is_err());
    }

    #[test]
    fn decapsulation_agrees_with_an_independent_implementation() {
        // These ciphertexts and secrets come from PyPI `mlkem`, a different FIPS 203
        // implementation, encapsulated against the ACVP keys above. Agreement means
        // the engine's decapsulation path matches across implementations, which no
        // amount of self-consistency inside Rust could show.
        let vectors = vectors();
        let by_id: HashMap<usize, &KeygenCase> =
            vectors.keygen.iter().map(|case| (case.id, case)).collect();
        for case in &vectors.decap {
            let keygen = by_id[&case.id];
            let key = PqDecapsulationKey::from_seed(&seed_of(keygen)).unwrap();
            let ciphertext = unhex(&case.ct);
            let shared = key.decapsulate(&ciphertext).unwrap();
            assert_eq!(
                hex(&shared[..]),
                case.ss,
                "decapsulation mismatch for decap tcId {}",
                case.id
            );
            let again = PqDecapsulationKey::from_seed(key.seed()).unwrap();
            assert_eq!(again.decapsulate(&ciphertext).unwrap()[..], shared[..]);
        }
        let key = PqDecapsulationKey::generate().unwrap();
        assert_eq!(
            key.decapsulate(&[0u8; 16]).err(),
            Some(PqError::CiphertextLength(16))
        );
    }

    #[test]
    fn invalid_ciphertext_yields_the_fips_203_rejection_key() {
        // Implicit rejection: a ciphertext that does not decode to the right
        // plaintext yields K = J(z || c), never an error and never the real secret.
        // Code that adds its own error path here, or that leaks which ciphertexts
        // were valid, reintroduces chosen-ciphertext attacks, so the expected value
        // comes from the fixture (verified against a second implementation in CI)
        // rather than from anything this crate computed.
        let vectors = vectors();
        let by_id: HashMap<usize, &KeygenCase> =
            vectors.keygen.iter().map(|case| (case.id, case)).collect();
        let decap_by_id: HashMap<usize, &DecapCase> =
            vectors.decap.iter().map(|case| (case.id, case)).collect();
        for case in &vectors.rejection {
            let keygen = by_id[&case.id];
            let valid = decap_by_id[&case.id];
            assert_ne!(case.ct, valid.ct, "rejection vector was not tampered");
            let key = PqDecapsulationKey::from_seed(&seed_of(keygen)).unwrap();
            let shared = key.decapsulate(&unhex(&case.ct)).unwrap();
            assert_eq!(
                hex(&shared[..]),
                case.kbar,
                "implicit rejection key mismatch for tcId {}",
                case.id
            );
            let valid_secret = unhex(&valid.ss);
            assert_ne!(&shared[..], &valid_secret[..]);
        }
    }

    #[test]
    fn hybrid_psk_matches_the_generated_vectors() {
        // The whole construction end to end: an ACVP keypair, a ciphertext from
        // another ML-KEM implementation, RFC 7748 X25519, and the two-stage SHA3-256
        // derivation — recomputed in Python, in a second language, from scratch.
        let vectors = vectors();
        let keygen_by_id: HashMap<usize, &KeygenCase> =
            vectors.keygen.iter().map(|case| (case.id, case)).collect();
        let decap_by_id: HashMap<usize, &DecapCase> =
            vectors.decap.iter().map(|case| (case.id, case)).collect();
        assert_eq!(vectors.hybrid.len(), vectors.keygen.len());

        for case in &vectors.hybrid {
            let keygen = keygen_by_id[&case.id];
            let decap = decap_by_id[&case.id];
            let receiver_private = key32(&case.receiver_static_private);
            let encapsulator_private = key32(&case.encapsulator_static_private);

            let psk = recover_psk(
                &seed_of(keygen),
                &unhex(&decap.ct),
                &receiver_private,
                &public_of(&encapsulator_private),
                &case.context,
            )
            .unwrap_or_else(|error| {
                panic!("hybrid derivation failed for tcId {}: {error:?}", case.id)
            });
            assert_eq!(
                hex(&psk[..]),
                case.psk,
                "hybrid pre-shared key mismatch for tcId {}",
                case.id
            );
            assert_eq!(psk.len(), PQ_PSK_LEN);
        }
    }

    #[test]
    fn hybrid_psk_binds_the_transcript() {
        let vectors = vectors();
        let keygen = &vectors.keygen[0];
        let decap = &vectors.decap[0];
        let hybrid = &vectors.hybrid[0];
        let receiver = key32(&hybrid.receiver_static_private);
        let encapsulator = key32(&hybrid.encapsulator_static_private);
        let receiver_public = public_of(&receiver);
        let encapsulator_public = public_of(&encapsulator);
        let ciphertext = unhex(&decap.ct);
        let seed = seed_of(keygen);
        let context = hybrid.context.clone();

        let baseline =
            recover_psk(&seed, &ciphertext, &receiver, &encapsulator_public, &context).unwrap();
        let swapped =
            recover_psk(&seed, &ciphertext, &receiver, &receiver_public, &context).unwrap();
        let contextual =
            recover_psk(&seed, &ciphertext, &receiver, &encapsulator_public, "other-context")
                .unwrap();
        let mut flipped = ciphertext.clone();
        flipped[0] ^= 0x01;
        let tampered =
            recover_psk(&seed, &flipped, &receiver, &encapsulator_public, &context).unwrap();
        let other_key = {
            let mut seed = seed.clone();
            seed[0] ^= 0x01;
            recover_psk(&seed, &ciphertext, &receiver, &encapsulator_public, &context).unwrap()
        };

        // Every one of these must be distinct: the derivation is a function of the
        // whole transcript, not of the ML-KEM secret alone.
        assert_ne!(&baseline[..], &swapped[..]);
        assert_ne!(&baseline[..], &contextual[..]);
        assert_ne!(&baseline[..], &tampered[..]);
        assert_ne!(&baseline[..], &other_key[..]);
        // The context is length-prefixed, so a context cannot borrow bytes from the
        // fields that follow it.
        assert_ne!(
            &baseline[..],
            &recover_psk(&seed, &ciphertext, &receiver, &encapsulator_public, "x").unwrap()[..]
        );
    }

    #[test]
    fn provisioning_round_trips_between_fresh_peers() {
        for index in 0..8u8 {
            let receiver = PqDecapsulationKey::generate().unwrap();
            let receiver_private = clamped(0x40 + index, index);
            let encapsulator_private = clamped(0x80 + index, index + 1);
            let receiver_public = public_of(&receiver_private);
            let encapsulator_public = public_of(&encapsulator_private);
            let context = format!("provision-{index}");

            let provisioned = provision_psk(
                &receiver.encapsulation_key_bytes(),
                &encapsulator_private,
                &receiver_public,
                &context,
            )
            .expect("the receiver publishes a valid encapsulation key");
            let recovered = recover_psk(
                receiver.seed(),
                &provisioned.ciphertext,
                &receiver_private,
                &encapsulator_public,
                &context,
            )
            .unwrap();
            assert_eq!(
                provisioned.preshared_key[..],
                recovered[..],
                "the two peers derived different pre-shared keys"
            );

            // A second exchange must not reuse the ciphertext or the key: reusing
            // encapsulation randomness leaks the secret (RFC 9794 §4.2).
            let again = provision_psk(
                &receiver.encapsulation_key_bytes(),
                &encapsulator_private,
                &receiver_public,
                &context,
            )
            .unwrap();
            assert_ne!(again.ciphertext, provisioned.ciphertext);
            assert_ne!(&again.preshared_key[..], &provisioned.preshared_key[..]);
        }
    }

    /// Drive a client and a server through one AmneziaWG handshake and report
    /// whether the server accepted the transport packet that followed.
    fn handshake_outcome(
        client_private: [u8; AWG_KEY_LEN],
        server_private: [u8; AWG_KEY_LEN],
        client_psk: [u8; PQ_PSK_LEN],
        server_psk: [u8; PQ_PSK_LEN],
    ) -> HandshakeResult {
        let client_secret = StaticSecret::from(client_private);
        let server_secret = StaticSecret::from(server_private);
        let client_public = PublicKey::from(&client_secret);
        let server_public = PublicKey::from(&server_secret);
        let peer_address: IpAddr = "203.0.113.9".parse().unwrap();
        let config = Amnezia3Config::default();

        // Generous rate limits: the limiter issues a cookie only under load, and a
        // cookie exchange would test the rate limiter rather than the PSK.
        let mut client = Tunn::new_with_amnezia3(
            client_secret,
            server_public,
            Some(client_psk),
            None,
            7,
            Some(Arc::new(RateLimiter::new(&client_public, 200))),
            config.clone(),
        )
        .unwrap();
        let mut server = Tunn::new_with_amnezia3(
            server_secret,
            client_public,
            Some(server_psk),
            None,
            1,
            Some(Arc::new(RateLimiter::new(&server_public, 200))),
            config,
        )
        .unwrap();

        let mut client_output = vec![0u8; 2048];
        let mut server_output = vec![0u8; 2048];
        let payload = ipv4_payload();

        // With no session yet, awgtun queues the payload and emits a handshake
        // initiation, which by design does not depend on the PSK.
        let initiation = match client.encapsulate(&payload, &mut client_output) {
            TunnResult::WriteToNetwork(packet) => packet.to_vec(),
            other => panic!("expected a handshake initiation, got {other:?}"),
        };
        let response =
            match server.decapsulate(Some(peer_address), &initiation, &mut server_output) {
            TunnResult::WriteToNetwork(packet) => packet.to_vec(),
            other => panic!("expected a handshake response, got {other:?}"),
        };
        // The response is encrypted and MACed under keys derived with the PSK, so
        // this is where a mismatched key shows up. The match ends the borrow of
        // `client_output` before the next call.
        match client.decapsulate(Some(peer_address), &response, &mut client_output) {
            TunnResult::Err(error) => return HandshakeResult::Rejected(error),
            _ => {}
        }

        let transport = match client.encapsulate(&payload, &mut client_output) {
            TunnResult::WriteToNetwork(packet) => packet.to_vec(),
            other => panic!("expected a transport packet, got {other:?}"),
        };
        match server.decapsulate(Some(peer_address), &transport, &mut server_output) {
            TunnResult::WriteToTunnelV4(data, _) => {
                HandshakeResult::Delivered(data.iter().copied().collect())
            }
            TunnResult::WriteToTunnelV6(data, _) => {
                HandshakeResult::Delivered(data.iter().copied().collect())
            }
            TunnResult::Done => HandshakeResult::Established,
            TunnResult::Err(error) => HandshakeResult::Rejected(error),
            TunnResult::WriteToNetwork(_) => HandshakeResult::Established,
        }
    }

    #[derive(Debug)]
    enum HandshakeResult {
        /// The peer completed the handshake and accepted the transport packet.
        Delivered(Vec<u8>),
        /// The peer completed the handshake; the packet was consumed silently.
        Established,
        /// The peer could not authenticate or decrypt.
        Rejected(WireGuardError),
    }

    #[test]
    fn awgtun_mixes_the_post_quantum_psk_into_the_handshake() {
        // The point of the whole module: a PSK derived here is an ordinary
        // WireGuard pre-shared key, so awgtun folds it into the Noise chaining key
        // and every session key ends up dependent on the ML-KEM secret.
        let client_private = clamped(0x33, 0x03);
        let server_key = PqDecapsulationKey::generate().unwrap();
        let server_private = clamped(0x44, 0x04);
        let client_public = public_of(&client_private);
        let server_public = public_of(&server_private);
        let context = "awg-pq-handshake";

        let provisioned = provision_psk(
            &server_key.encapsulation_key_bytes(),
            &client_private,
            &server_public,
            context,
        )
        .unwrap();
        let recovered = recover_psk(
            server_key.seed(),
            &provisioned.ciphertext,
            &server_private,
            &client_public,
            context,
        )
        .unwrap();
        assert_eq!(&provisioned.preshared_key[..], &recovered[..]);

        match handshake_outcome(
            client_private,
            server_private,
            *provisioned.preshared_key,
            *recovered,
        ) {
            HandshakeResult::Delivered(data) => {
                assert_eq!(data[0] >> 4, 4, "the inner packet must still be IPv4");
            }
            other => panic!("a shared post-quantum PSK must yield a session, got {other:?}"),
        }
    }

    #[test]
    fn a_mismatched_post_quantum_psk_breaks_the_handshake() {
        let client_private = clamped(0x55, 0x05);
        let server_key = PqDecapsulationKey::generate().unwrap();
        let server_private = clamped(0x66, 0x06);
        let client_public = public_of(&client_private);
        let server_public = public_of(&server_private);

        let provisioned = provision_psk(
            &server_key.encapsulation_key_bytes(),
            &client_private,
            &server_public,
            "",
        )
        .unwrap();
        // Same transcript, same ciphertext, but the receiver's seed has been
        // altered: ML-KEM's implicit rejection gives it a different, valid-looking
        // key, and the handshake must not come up.
        let mut wrong_seed = *server_key.seed();
        wrong_seed[0] ^= 0x01;
        let wrong = recover_psk(
            &wrong_seed,
            &provisioned.ciphertext,
            &server_private,
            &client_public,
            "",
        )
        .unwrap();
        assert_ne!(&provisioned.preshared_key[..], &wrong[..]);

        match handshake_outcome(
            client_private,
            server_private,
            *provisioned.preshared_key,
            *wrong,
        ) {
            HandshakeResult::Rejected(error) => {
                // Read the reason rather than swallowing it: the exchange must fail
                // cryptographically. `DestinationBufferTooSmall`, `LockFailed` or
                // `UnderLoad` would mean the test rejected the packet for a reason
                // that has nothing to do with the pre-shared key, and would pass this
                // assertion while proving nothing.
                assert!(
                    !matches!(
                        error,
                        WireGuardError::DestinationBufferTooSmall
                            | WireGuardError::LockFailed
                            | WireGuardError::UnderLoad
                    ),
                    "the handshake failed for a non-cryptographic reason: {error:?}"
                );
            }
            other => panic!("a mismatched pre-shared key must not yield a session, got {other:?}"),
        }
    }
}
