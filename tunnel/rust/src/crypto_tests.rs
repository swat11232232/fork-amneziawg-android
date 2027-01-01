//! Regression tests for the ChaCha20-Poly1305 backend choice.
//!
//! The AEAD work in this tunnel happens inside the pinned `awgtun`: its
//! transport sessions (`noise/session.rs`) and handshake sealing
//! (`noise/handshake.rs`) already run on `ring`'s `CHACHA20_POLY1305`
//! (BoringSSL assembly — NEON on aarch64, AVX2/SSE4.1 on x86_64), while the
//! XChaCha20-Poly1305 cookie path stays on RustCrypto because ring has no
//! XChaCha20 variant. These tests pin the two backends to byte-identical
//! output in the exact WireGuard transport layout awgtun uses, so bumping
//! either dependency cannot silently change the bytes on the wire.

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::ChaCha20Poly1305;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};

/// The nonce layout of awgtun's `Session`: four zero bytes followed by the
/// packet counter as little-endian u64, empty AAD, tag appended separately.
fn session_nonce(counter: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(&counter.to_le_bytes());
    nonce
}

/// Seal exactly like awgtun's `Session::format_packet_data`, via ring.
fn ring_seal(key: &[u8; 32], counter: u64, plaintext: &[u8]) -> Vec<u8> {
    let ring_key = LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, key).unwrap());
    let mut buf = plaintext.to_vec();
    let tag = ring_key
        .seal_in_place_separate_tag(
            Nonce::assume_unique_for_key(session_nonce(counter)),
            Aad::from(&[]),
            &mut buf,
        )
        .unwrap();
    buf.extend_from_slice(tag.as_ref());
    buf
}

/// Open exactly like awgtun's `Session::receive_packet_data`, via ring.
fn ring_open(key: &[u8; 32], counter: u64, ciphertext_and_tag: &[u8]) -> Option<Vec<u8>> {
    let ring_key = LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, key).unwrap());
    let mut buf = ciphertext_and_tag.to_vec();
    match ring_key.open_in_place(
        Nonce::assume_unique_for_key(session_nonce(counter)),
        Aad::from(&[]),
        &mut buf,
    ) {
        Ok(plaintext) => Some(plaintext.to_vec()),
        Err(_) => None,
    }
}

fn rustcrypto_cipher(key: &[u8; 32]) -> ChaCha20Poly1305 {
    ChaCha20Poly1305::new_from_slice(key).unwrap()
}

fn rustcrypto_nonce(counter: u64) -> [u8; 12] {
    session_nonce(counter)
}

/// Seal the same wire layout via the RustCrypto reference implementation.
fn rustcrypto_seal(key: &[u8; 32], counter: u64, plaintext: &[u8]) -> Vec<u8> {
    let nonce_bytes = rustcrypto_nonce(counter);
    let nonce: &chacha20poly1305::Nonce = nonce_bytes.as_slice().try_into().unwrap();
    rustcrypto_cipher(key)
        .encrypt(nonce, plaintext)
        .expect("RustCrypto seal should not fail")
}

fn rustcrypto_open(key: &[u8; 32], counter: u64, ciphertext_and_tag: &[u8]) -> Option<Vec<u8>> {
    let nonce_bytes = session_nonce(counter);
    let nonce: &chacha20poly1305::Nonce = nonce_bytes.as_slice().try_into().unwrap();
    rustcrypto_cipher(key).decrypt(nonce, ciphertext_and_tag).ok()
}

/// Deterministic non-constant fill, so a shifted or swapped buffer cannot pass.
fn packet(len: usize) -> Vec<u8> {
    (0..len).map(|i| ((i * 31 + 7) % 251) as u8).collect()
}

#[test]
fn ring_matches_the_rfc8439_aead_vector() {
    // RFC 8439 section 2.8.2 vector, as exercised by awgtun's own
    // `chacha20_seal_rfc7530_test_vector` through its ring-based seal helper.
    let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let aad: [u8; 12] = [
        0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
    ];
    let key: [u8; 32] = [
        0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d,
        0x8e, 0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b,
        0x9c, 0x9d, 0x9e, 0x9f,
    ];
    let nonce: [u8; 12] = [
        0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
    ];
    const EXPECTED_CIPHERTEXT: [u8; 114] = [
        0xd3, 0x1a, 0x8d, 0x34, 0x64, 0x8e, 0x60, 0xdb, 0x7b, 0x86, 0xaf, 0xbc, 0x53, 0xef,
        0x7e, 0xc2, 0xa4, 0xad, 0xed, 0x51, 0x29, 0x6e, 0x08, 0xfe, 0xa9, 0xe2, 0xb5, 0xa7,
        0x36, 0xee, 0x62, 0xd6, 0x3d, 0xbe, 0xa4, 0x5e, 0x8c, 0xa9, 0x67, 0x12, 0x82, 0xfa,
        0xfb, 0x69, 0xda, 0x92, 0x72, 0x8b, 0x1a, 0x71, 0xde, 0x0a, 0x9e, 0x06, 0x0b, 0x29,
        0x05, 0xd6, 0xa5, 0xb6, 0x7e, 0xcd, 0x3b, 0x36, 0x92, 0xdd, 0xbd, 0x7f, 0x2d, 0x77,
        0x8b, 0x8c, 0x98, 0x03, 0xae, 0xe3, 0x28, 0x09, 0x1b, 0x58, 0xfa, 0xb3, 0x24, 0xe4,
        0xfa, 0xd6, 0x75, 0x94, 0x55, 0x85, 0x80, 0x8b, 0x48, 0x31, 0xd7, 0xbc, 0x3f, 0xf4,
        0xde, 0xf0, 0x8e, 0x4b, 0x7a, 0x9d, 0xe5, 0x76, 0xd2, 0x65, 0x86, 0xce, 0xc6, 0x4b,
        0x61, 0x16,
    ];
    const EXPECTED_TAG: [u8; 16] = [
        0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a, 0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60,
        0x06, 0x91,
    ];

    let ring_key = LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, &key).unwrap());
    let mut buffer = plaintext.to_vec();
    let tag = ring_key
        .seal_in_place_separate_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(&aad),
            &mut buffer,
        )
        .unwrap();
    assert_eq!(buffer, EXPECTED_CIPHERTEXT);
    assert_eq!(tag.as_ref(), EXPECTED_TAG);

    // The RustCrypto reference must open ring's packet under the same AAD.
    let mut wire = EXPECTED_CIPHERTEXT.to_vec();
    wire.extend_from_slice(&EXPECTED_TAG);
    let rc_nonce: &chacha20poly1305::Nonce = nonce.as_slice().try_into().unwrap();
    let payload = chacha20poly1305::aead::Payload {
        aad: &aad,
        msg: wire.as_slice(),
    };
    let opened = rustcrypto_cipher(&key)
        .decrypt(rc_nonce, payload)
        .expect("RustCrypto should open the RFC vector sealed by ring");
    assert_eq!(opened, plaintext);
}

#[test]
fn ring_and_rustcrypto_agree_on_the_transport_wire_format() {
    let key: [u8; 32] = core::array::from_fn(|i| i as u8);
    // Empty packet, sub-block sizes, common MTUs and a jumbo frame.
    for len in [0, 1, 16, 64, 576, 1200, 1420, 1500, 9000] {
        let plaintext = packet(len);
        for counter in [0, 1, 42, u64::MAX - 1] {
            let sealed_by_ring = ring_seal(&key, counter, &plaintext);
            let sealed_by_rustcrypto = rustcrypto_seal(&key, counter, &plaintext);
            assert_eq!(
                sealed_by_ring, sealed_by_rustcrypto,
                "backends diverged at len={len} counter={counter}"
            );
            assert_eq!(
                ring_open(&key, counter, &sealed_by_rustcrypto).as_deref(),
                Some(plaintext.as_slice())
            );
            assert_eq!(
                rustcrypto_open(&key, counter, &sealed_by_ring).as_deref(),
                Some(plaintext.as_slice())
            );
        }
    }
}

#[test]
fn tampered_packets_are_rejected_by_both_backends() {
    let key = [0x5Au8; 32];
    let plaintext = packet(1420);
    let sealed = ring_seal(&key, 7, &plaintext);
    assert_eq!(
        rustcrypto_open(&key, 7, &sealed).as_deref(),
        Some(plaintext.as_slice())
    );

    // Tag tamper.
    let mut bad_tag = sealed.clone();
    let last = bad_tag.len() - 1;
    bad_tag[last] ^= 1;
    assert!(ring_open(&key, 7, &bad_tag).is_none());
    assert!(rustcrypto_open(&key, 7, &bad_tag).is_none());

    // Ciphertext tamper.
    let mut bad_ct = sealed.clone();
    bad_ct[0] ^= 1;
    assert!(ring_open(&key, 7, &bad_ct).is_none());
    assert!(rustcrypto_open(&key, 7, &bad_ct).is_none());

    // Wrong counter (nonce) — the replay-protection input must be authenticated.
    assert!(ring_open(&key, 8, &sealed).is_none());
    assert!(rustcrypto_open(&key, 8, &sealed).is_none());
}
