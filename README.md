# Android GUI for [AmneziaWG](https://amnezia.org/learn-more/31_amneziawg)

**[Download from the Play Store](https://play.google.com/store/apps/details?id=org.amnezia.awg)**

This is an Android GUI for [AmneziaWG](https://amnezia.org/learn-more/31_amneziawg). The userspace tunnel engine is Rust: the AmneziaWG/WireGuard protocol and X25519 operations are provided by [awgtun](https://github.com/AYastrebov/awgtun), and the Android packet pumps use Tokio and `Bytes`. Android's `VpnService`, UI, and kernel-module/`awg-quick` integration remain platform glue.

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
- **UDP GSO** (`tunnel/rust/src/udp_gso.rs`): the TUN pump drains up to 64 ready packets and groups consecutive, classified transport datagrams for the same peer into one `sendmsg` carrying a per-call `UDP_SEGMENT` control message. Only segments of at least 1024 bytes are coalesced; handshake, cookie, junk/decoy, and small packets stay on the ordinary send path. Batches obey Linux's 64-segment and UDP-payload limits ([`udp(7)`](https://man7.org/linux/man-pages/man7/udp.7.html)). Unsupported GSO is disabled per socket, and a rejected batch is retried as individual datagrams.
- **Protobuf session metadata** (`tunnel/rust/proto/session.proto` and `src/session.rs`): a small `SessionMetadata` message contains a 16-byte UUIDv4, creation time, and peer count. Runtime JSON and XML inputs are converted to the same canonical Protobuf payload. `RustNative.awgMetadataFromJson` and `awgMetadataFromXml` expose the conversion to Android; `awgGetSessionMetadata` returns the current session's payload.
- **Zero-copy AWGF framing** (`src/frame.rs`): a 36-byte, alignment-one header with explicit little-endian lengths and a borrowed payload view. `bytemuck` checks the cast, and `parse_prefix` supports concatenated frames without copying the Protobuf payload. `RustNative.awgGetSessionFrame` returns this framed representation; `awgDecodeSessionFrame` validates both UUIDs and decodes the borrowed payload. AWGF is an auxiliary metadata format and is **not** inserted into AmneziaWG/WireGuard packets.
- **Per-session UUIDv4**: `SessionMetadata::new` calls `Uuid::new_v4()` when an engine is actually started. `RustNative.awgGetSessionId` exposes the canonical UUID string; stopping and starting a tunnel creates a new identity.

A metadata JSON document looks like:

```json
{"sessionId":"00112233-4455-4677-8899-aabbccddeeff","createdAtUnixMs":1700000000123,"peerCount":2}
```

The equivalent XML root is `<session>` with `sessionId`, `createdAtUnixMs`, and `peerCount` elements. Snake-case field aliases are accepted as well. UUIDs supplied to the text codecs must be version 4; newly started tunnel sessions always generate their own.
