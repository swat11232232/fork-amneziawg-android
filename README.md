# Android GUI for [AmneziaWG](https://amnezia.org/learn-more/31_amneziawg)

**[Download from the Play Store](https://play.google.com/store/apps/details?id=org.amnezia.awg)**

This is an Android GUI for [AmneziaWG](https://amnezia.org/learn-more/31_amneziawg). The userspace tunnel engine is Rust: the AmneziaWG/WireGuard protocol and X25519 operations are provided by [awgtun](https://github.com/AYastrebov/awgtun), the `VpnService` TUN descriptor is pumped through [tun-rs](https://github.com/tun-rs/tun-rs), UDP sockets are driven by [quinn-udp](https://github.com/quinn-rs/quinn) (batched `recvmmsg`/GRO receives and `sendmsg` with ECN cmsgs), and the Android packet pumps use Tokio and `Bytes`. Android's `VpnService`, UI, and kernel-module/`awg-quick` integration remain platform glue.

## Building

Clone the repository with its submodules, then install JDK 17, the Android SDK/NDK 26.1.10909125, Rust 1.97 or newer, and `cargo-ndk`. Set `ANDROID_NDK_HOME` to the pinned NDK so Cargo uses the same revision as Gradle:

```sh
git clone --recurse-submodules https://github.com/amnezia-vpn/amneziawg-android
cd amneziawg-android
rustup target add aarch64-linux-android armv7-linux-androideabi i686-linux-android x86_64-linux-android
cargo install cargo-ndk
export ANDROID_NDK_HOME="$ANDROID_HOME/ndk/26.1.10909125"
./gradlew assembleRelease
```

The Gradle build compiles the Rust JNI library for all four Android ABIs and packages it with the tunnel library. JVM unit tests also build the host Rust library so key/config tests can exercise the same awgtun X25519 implementation.

macOS users may need [flock(1)](https://github.com/discoteq/flock).

## Autonomous Rust fast path

The userspace engine now includes five related, autonomous mechanisms:

- **BBR-like UDP pacing** (`tunnel/rust/src/congestion.rs`): each peer endpoint has its own Startup/Drain/ProbeBW/ProbeRTT-style controller. It uses awgtun's handshake RTT, downstream loss estimate, and received-byte counters; no sysctl, root operation, or manual tuning is required. UDP has no per-packet ACK equivalent in this engine, so this is deliberately a BBR-inspired approximation, not the Linux TCP BBR algorithm. Handshake and cookie control datagrams bypass the data pacing queue, and packet bytes are not modified.
- **QUIC-style 0-RTT early data** (`tunnel/rust/src/early.rs`): while a handshake is in flight, the initiator seals queued inner packets under the static Diffie-Hellman shared secret both peers already have and appends them to the datagram carrying its handshake initiation — the same first-flight pattern QUIC uses for 0-RTT data. A receiver that has just seen a MAC1-authenticated initiation opens them (bounded timestamp window, per-run nonce, content deduplication) and injects them into the tun device a round trip early; awgtun's post-handshake flush of the same queued packets is dropped as a duplicate. Standard AmneziaWG peers drop the datagrams like junk, and the queued original is still flushed by the normal handshake path, so interop degrades gracefully — the same fallback QUIC applies when a server rejects early data. As in QUIC, early data is replayable within the timestamp window and is not forward-secret; at most 16 packets ride each handshake flight.
- **Protobuf session metadata** (`tunnel/rust/proto/session.proto` and `src/session.rs`): a small `SessionMetadata` message contains a 16-byte UUIDv4, creation time, and peer count. Runtime JSON and XML inputs are converted to the same canonical Protobuf payload. `RustNative.awgMetadataFromJson` and `awgMetadataFromXml` expose the conversion to Android; `awgGetSessionMetadata` returns the current session's payload.
- **Zero-copy AWGF framing** (`src/frame.rs`): a 36-byte, alignment-one header with explicit little-endian lengths and a borrowed payload view. `bytemuck` checks the cast, and `parse_prefix` supports concatenated frames without copying the Protobuf payload. `RustNative.awgGetSessionFrame` returns this framed representation; `awgDecodeSessionFrame` validates both UUIDs and decodes the borrowed payload. AWGF is an auxiliary metadata format and is **not** inserted into AmneziaWG/WireGuard packets.
- **Per-session UUIDv4**: `SessionMetadata::new` calls `Uuid::new_v4()` when an engine is actually started. `RustNative.awgGetSessionId` exposes the canonical UUID string; stopping and starting a tunnel creates a new identity.

A metadata JSON document looks like:

```json
{"sessionId":"00112233-4455-4677-8899-aabbccddeeff","createdAtUnixMs":1700000000123,"peerCount":2}
```

The equivalent XML root is `<session>` with `sessionId`, `createdAtUnixMs`, and `peerCount` elements. Snake-case field aliases are accepted as well. UUIDs supplied to the text codecs must be version 4; newly started tunnel sessions always generate their own.
