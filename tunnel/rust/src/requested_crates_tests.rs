#[test]
fn requested_crates_are_usable_on_the_host() {
    let input = b"amneziawg";
    let compressed = lz4_flex::block::compress(input);
    let restored = lz4_flex::block::decompress(&compressed, input.len())
        .expect("LZ4 block should round-trip");
    assert_eq!(restored, input);

    let _stdout = rustix::stdio::stdout();

    let payload = b"amneziawg";
    let builder = etherparse::PacketBuilder::ethernet2(
        [1, 2, 3, 4, 5, 6],
        [7, 8, 9, 10, 11, 12],
    )
    .ipv4([192, 168, 1, 1], [192, 168, 1, 2], 64)
    .udp(1234, 51820);
    let mut packet = Vec::with_capacity(builder.size(payload.len()));
    builder
        .write(&mut packet, payload)
        .expect("Etherparse should build a UDP packet");

    let sliced = etherparse::SlicedPacket::from_ethernet(&packet)
        .expect("Etherparse should parse the UDP packet");
    assert!(sliced.net.is_some());
    assert!(sliced.transport.is_some());
}

#[test]
fn ring_chacha20_poly1305_round_trips_on_the_host() {
    use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};

    let key = LessSafeKey::new(
        UnboundKey::new(&CHACHA20_POLY1305, &[0x42; 32])
            .expect("ChaCha20-Poly1305 accepts a 32-byte key"),
    );
    let nonce = Nonce::assume_unique_for_key([0u8; 12]);

    let mut sealed = b"amneziawg".to_vec();
    key.seal_in_place_append_tag(nonce, Aad::from(&[] as &[u8]), &mut sealed)
        .expect("ring should seal the payload");
    assert_eq!(sealed.len(), b"amneziawg".len() + AEAD_TAG_LEN);

    // ring's Nonce is consumed by value; build the same one-time value again.
    let nonce = Nonce::assume_unique_for_key([0u8; 12]);
    let opened = key
        .open_in_place(nonce, Aad::from(&[] as &[u8]), &mut sealed)
        .expect("ring should open its own ciphertext");
    assert_eq!(opened, b"amneziawg".as_slice());
}

/// ring's ChaCha20-Poly1305 tag length.
const AEAD_TAG_LEN: usize = 16;
