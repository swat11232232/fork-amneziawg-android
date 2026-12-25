#[test]
fn requested_crates_are_usable_on_the_host() {
    let input = b"amneziawg";
    let compressed = lz4_flex::block::compress(input);
    let restored = lz4_flex::block::decompress(&compressed, input.len())
        .expect("LZ4 block should round-trip");
    assert_eq!(restored, input);

    let _stdout = rustix::stdio::stdout();

    // Constructing the builder checks that monoio and its default drivers
    // compile without requiring io_uring access on the CI runner.
    let _builder = monoio::RuntimeBuilder::<monoio::FusionDriver>::new();
}
