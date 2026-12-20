# Apk: [Downloads](https://github.com/swat11232232/fork-amneziawg-android/actions/runs/50600748580/artifacts/17355609078)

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

The Gradle build compiles the Rust JNI library for all four Android ABIs and packages it with the tunnel library. Rust ConnectRPC bindings are generated from the shared schema using a vendored `protoc`; Android generates its lite messages and Connect-Kotlin client from that same schema. JVM unit tests also build the host Rust library so key/config tests can exercise the same awgtun X25519 implementation.

macOS users may need [flock(1)](https://github.com/discoteq/flock).

## Autonomous Rust fast path

The userspace engine includes these related mechanisms:

- **BBR-like UDP pacing** (`tunnel/rust/src/congestion.rs`): each peer endpoint has its own Startup/Drain/ProbeBW/ProbeRTT-style controller. It uses awgtun's handshake RTT, downstream loss estimate, and received-byte counters; no sysctl, root operation, or manual tuning is required. UDP has no per-packet ACK equivalent in this engine, so this is deliberately a BBR-inspired approximation, not the Linux TCP BBR algorithm. Handshake and cookie control datagrams bypass the data pacing queue, and packet bytes are not modified.
- **ConnectRPC session metadata** (`proto/awg/session/v1/session.proto`): the schema generates the Rust service and the Android Connect-Kotlin client. While a userspace tunnel is active, Rust serves `SessionService.GetSessionMetadata` on an ephemeral `127.0.0.1` port. JNI exposes only that port; `TunnelManager.getSessionMetadata` uses the generated RPC client and returns the session UUIDv4, creation time, and peer count. The listener is read-only, loopback-only, and stopped with the tunnel. Android cleartext traffic is allowed only for `localhost`; this RPC is not part of AmneziaWG/WireGuard packets.
- **Per-session UUIDv4**: a new identity is created when a tunnel engine starts. The ConnectRPC response is the Android API for reading it; stopping and starting a tunnel creates a new identity.
