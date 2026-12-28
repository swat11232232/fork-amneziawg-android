#[test]
fn sha3_256_matches_the_published_vector() {
    use sha3::{Digest, Sha3_256};

    // FIPS 202 SHA3-256("abc"), independent of this crate.
    let mut hasher = Sha3_256::new();
    hasher.update(b"abc");
    let digest = hasher.finalize();
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&digest[..]);
    assert_eq!(
        hash.iter().map(|byte| format!("{byte:02x}")).collect::<String>(),
        "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
    );
    assert_eq!(
        crate::config::hash_config_sha3_256("abc"),
        hash,
        "config hashing must be the same SHA3-256"
    );
}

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
