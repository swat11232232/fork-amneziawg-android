# Android GUI for [AmneziaWG](https://amnezia.org/learn-more/31_amneziawg)

**[Download from the Play Store](https://play.google.com/store/apps/details?id=org.amnezia.awg)**

This is an Android GUI for [AmneziaWG](https://amnezia.org/learn-more/31_amneziawg). The userspace tunnel engine is Rust: the AmneziaWG/WireGuard protocol and X25519 operations are provided by [awgtun](https://github.com/AYastrebov/awgtun), and the Android packet pumps use [tun-rs](https://docs.rs/tun-rs), [quinn-udp](https://docs.rs/quinn-udp), Tokio and `Bytes`. Android's `VpnService`, UI, and kernel-module/`awg-quick` integration remain platform glue.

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

## Packet I/O layer: tun-rs + quinn-udp

All TUN and UDP packet movement in `tunnel/rust/src/engine.rs` goes through two dedicated crates; the hand-rolled `AsyncFd` + raw `libc::read`/`write` TUN pump and the `tokio::net::UdpSocket::send_to`/`recv_from` UDP path are gone (`libc` remains only for the PMTU socket-option reset described below).

- **TUN — tun-rs.** The fd produced by `VpnService.Builder.establish().detachFd()` in Java is adopted in Rust with `tun_rs::AsyncDevice::from_fd` (unsafe; Android TUN fds are raw-IP `IFF_NO_PI` with no `IFF_VNET_HDR`, which is the framing adoption requires). Adoption happens inside the engine's Tokio runtime, transfers ownership exactly once — including on setup failure — and is what puts the fd into nonblocking mode. `DeviceBuilder` is deliberately *not* used: on Android there is no `/dev/net/tun` to open and no privilege to configure an interface with; `VpnService` owns the name, addresses, routes and MTU. The `address-management` feature is disabled for the same reason; only `async` (Tokio) is enabled.
- **UDP — quinn-udp.** Each socket is a `QuinnSocket`: a Tokio `UdpSocket` stays the readiness owner and the fd that Java `VpnService.protect()`s via `awgGetSocketV4/V6` (that JNI/Java contract is unchanged), while a `quinn_udp::UdpSocketState` performs the actual syscalls — `try_send`/`recv` (`sendmsg`/`recvmmsg` batching, packet-info control messages, `UDP_GRO` where the kernel offers it). `WouldBlock` waits on `readable()`/`writable()`; other errors are surfaced (logged, pacer notified, or returned) rather than retried in a busy loop. Sends use `ecn: None`, `segment_size: None`, `src_ip: None`, so AWG datagram bytes and addressing on the wire are exactly what they were before — no ECN marking, no GSO splitting of WireGuard packets.
- **No PMTU probing (`IP_PMTUDISC_DONT`).** `UdpSocketState::new` installs `IP_PMTUDISC_PROBE` (and `IPV6_DONTFRAG` on IPv6 sockets) because QUIC probes and sizes its own packets. For AmneziaWG that is a blackhole waiting to happen: PROBE means "set DF but ignore path MTU", so a datagram larger than the path MTU is sent with DF=1 and dropped by the first router that cannot forward it, with recovery depending on ICMP that mobile paths often filter; larger than the link MTU it fails with EMSGSIZE instead of fragmenting. Handshake/junk/padding sizes are configuration-controlled and routinely exceed a 1280-byte inner MTU, so PROBE can kill the handshake outright. `QuinnSocket::new` therefore resets `IP_MTU_DISCOVER`/`IPV6_MTU_DISCOVER` to `IP_PMTUDISC_DONT` (and clears `IPV6_DONTFRAG`) immediately after quinn-udp creates its state — restoring plain UDP/WireGuard behaviour: DF=0, no kernel PMTUD, source fragmentation as a fallback. A unit test asserts the reset with `getsockopt`.
- **Stream multiplexing (internal, QUIC/HTTP-3-style).** Outbound traffic is no longer sent directly by whichever task produced it. Producers (TUN pump, receive tasks, timers) *submit* framed packets to `udp_mux_sender`, the single task that owns the peer sockets for sending. Frames belong to independent logical streams — one per peer plus a reserved control stream for pre-peer cookie replies — each with its own FIFO queue (`StreamQueues`), scheduled round-robin so one peer's burst cannot head-of-line block another's, with handshake/cookie control frames sent first. The bounded submit channel (1024 frames) is the connection-level flow-control window: when full, producers block, backpressuring the TUN read instead of silently dropping. This mirrors HTTP/3's model (many independent streams over one UDP endpoint, per-stream flow control plus connection-level control) *inside* the engine only — it is not QUIC/HTTP/3 on the wire, which would be incompatible with an AmneziaWG server; AWG datagram bytes are unchanged.
- **GRO receive handling.** With `UDP_GRO` one `recv` may return several coalesced datagrams in a single buffer, delimited by `RecvMeta::stride`. Receive buffers are therefore sized `gro_segments() × 64 KiB`, and `split_datagrams` hands each segment to `decapsulate_packet` as an independent AWG datagram from the same source; without GRO (`stride == len`) this degenerates to the previous one-datagram path. IPv6 socket setup remains best-effort when no peer endpoint is IPv6, and is a startup error only when a configured peer needs it.

## Autonomous Rust fast path

The userspace engine now includes four related, autonomous mechanisms:

- **BBR-like UDP pacing** (`tunnel/rust/src/congestion.rs`): each peer endpoint has its own Startup/Drain/ProbeBW/ProbeRTT-style controller. It uses awgtun's handshake RTT, downstream loss estimate, and received-byte counters; no sysctl, root operation, or manual tuning is required. UDP has no per-packet ACK equivalent in this engine, so this is deliberately a BBR-inspired approximation, not the Linux TCP BBR algorithm. Handshake and cookie control datagrams bypass the data pacing queue, and packet bytes are not modified.
- **ConnectRPC session service** (`tunnel/rust/proto/session.proto`, generated types in `crate::proto`): `SessionService` exposes `GetSession`, `PutSession`, and `StreamSession` over a `SessionMetadata` message (16-byte UUIDv4, creation time, peer count). Message types and the service trait are generated at build time by `connectrpc-build` from the precompiled descriptor set `proto/session.bin`, so the build host needs no `protoc` (regenerate with the command in `build.rs`). Runtime JSON/XML documents are converted to the same message and canonicalized through `PutSession`; `RustNative.awgMetadataFromJson`/`awgMetadataFromXml` expose the conversion and `awgGetSessionMetadata` returns the current session's payload. The JNI layer dispatches through connectrpc's tower service **in-process** — no listener socket is opened, and the generated HTTP client stays behind a disabled Cargo feature.
- **Connect streaming envelope framing**: `StreamSession` replaces the former hand-rolled AWGF header. `RustNative.awgGetSessionFrame` returns the standard Connect envelope-framed body (5-byte frame headers + protobuf + end-of-stream frame) carrying the per-session sequence number; `awgDecodeSessionFrame` validates the envelope, checks the end-of-stream frame for errors, and returns the canonical metadata payload. Like the metadata itself, the stream is auxiliary and is **not** inserted into AmneziaWG/WireGuard packets.
- **Per-session UUIDv4**: `SessionMetadata::new` calls `Uuid::new_v4()` when an engine is actually started. `RustNative.awgGetSessionId` exposes the canonical UUID string; stopping and starting a tunnel creates a new identity.

A metadata JSON document looks like:

```json
{"sessionId":"00112233-4455-4677-8899-aabbccddeeff","createdAtUnixMs":1700000000123,"peerCount":2}
```

The equivalent XML root is `<session>` with `sessionId`, `createdAtUnixMs`, and `peerCount` elements. Snake-case field aliases are accepted as well. UUIDs supplied to the text codecs must be version 4; newly started tunnel sessions always generate their own.
