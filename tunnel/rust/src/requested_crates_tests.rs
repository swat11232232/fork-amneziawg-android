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
