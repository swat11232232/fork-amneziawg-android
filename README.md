# ⚠️ Code has been realized with [Claude Opus](https://arena.ai/agent)

And by the way, if you have [Android Developer Verifier](https://developer.android.com/developer-verification), you can execute on [Shevery](https://github.com/HmnDev-Tech/shevery) or [Shizuku](https://github.com/rikkaapps/shizuku) + [aShell](https://github.com/sunilpaulmathew/aShell) this command: pm disable-user --user 0 com.google.android.verifier

If you have [Samsung Autoblocker](https://docs.samsungknox.com/admin/fundamentals/whitepaper/samsung-knox-mobile-security/system-security/samsung-auto-blocker/), then execute this too: pm disable-user --user 0 com.samsung.android.rampart

# Android GUI for [AmneziaWG](https://amnezia.org/learn-more/31_amneziawg)

**[Download from the Play Store](https://play.google.com/store/apps/details?id=org.amnezia.awg)**

This is an Android GUI for [AmneziaWG](https://amnezia.org/learn-more/31_amneziawg). The userspace tunnel engine is Rust: the AmneziaWG/WireGuard protocol and X25519 operations are provided by [awgtun](https://github.com/AYastrebov/awgtun), and the Android packet pumps use Tokio and `Bytes`. Android's `VpnService`, UI, and kernel-module/`awg-quick` integration remain platform glue. The userspace engine's autonomous, BBR-inspired UDP pacer is called **Titanium**.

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

- **Titanium pacing** (`tunnel/rust/src/titanium.rs`): *Titanium* is this engine's name for its autonomous, BBR-inspired UDP pacer. Each peer endpoint gets its own controller: a bandwidth/RTT model plus a Startup/Drain/ProbeBW/ProbeRTT-style state machine that together set a pacing rate and a congestion window. Titanium is BBR-*inspired*, not BBR: the kernel's TCP BBR is clocked by per-packet ACKs, and AmneziaWG runs over UDP with no ACK channel, so the model is fed by awgtun's RTT, downstream loss estimate, and received-byte counters. The model follows the kernel BBR / BBRv3 draft shape where UDP feedback permits: bottleneck bandwidth is a 10-second *windowed-max filter* over delivery-rate samples (application-limited samples below 8 KiB never enter it), state-machine rounds are scaled by the measured RTT instead of a fixed 100 ms, `min_rtt` is refreshed only by lower samples so its 10-second expiry actually enters ProbeRTT (which paces at 0.5×BDP and adopts the minimum measured during the drain), ProbeBW probes with the gentler symmetric 1.25/0.75 gains, and queueing/loss decreases (loss tolerated up to 2%) apply at most once per round instead of compounding per timer tick. Reservations may run one bounded pacing quantum (5 ms, capped at 128 KiB) ahead of schedule so sub-millisecond pacing intervals survive `tokio::sleep` wakeup granularity. No sysctl, root operation, or manual tuning is required; handshake and cookie control datagrams bypass the data pacing queue, and packet bytes are not modified.
- **Lock-free pacing feedback** (`tunnel/rust/src/pacing.rs`): the engine timer publishes the raw awgtun counters into a single-producer snapshot buffer of `AtomicU64`/`AtomicU32` seqlock slots, and Titanium folds that in-process snapshot into its controllers on the same tick. The control loop therefore does not serialize a protobuf, open a socket, or wait for a task wakeup; the earlier revision routed this feedback through the loopback ConnectRPC endpoint, which added HTTP framing and two socket wakeups per peer per tick. Each consumer keeps its own delivered/elapsed baseline, so a fast UI poll cannot shorten the window Titanium measures. `SessionService.GetPeerPacingStats` remains as the *external* read-only view for the Android UI and is no longer part of pacing.
- **RTT from inbound traffic**: the handshake RTT awgtun reports is refreshed only when a handshake runs, which is too slow for RTT-scaled rounds and a 10-second `min_rtt` filter. Titanium also pairs the first send of an *inbound-quiet* period with the next authenticated datagram from that endpoint and treats `received - sent` as an RTT sample: an upper bound that the min filter drives down to the propagation delay. The quiet-period rule is what keeps sustained two-way traffic from fabricating sub-millisecond samples (the datagram that returns answers something older than the latest send); samples far below the current estimate need three confirmations before they may lower `min_rtt`, and inflated ones feed the delay-based backoff instead.
- **Startup fairness**: Startup's exponential gain is kept (a timid gain merely starves this flow), but its duration is bounded — the bandwidth plateau test, loss above the 2% tolerance, an early exit after two consecutive rounds with `latest_rtt ≥ 1.25 × min_rtt` (the Hystart++-like delay test that real-time BBR variants propose), and a hard 2 s cap. Leaving early costs one round: the next ProbeBW cycle starts with its 1.25 up-probe.
- **ConnectRPC session metadata** (`proto/awg/session/v1/session.proto`): the schema generates the Rust service and the Android Connect-Kotlin client. While a userspace tunnel is active, Rust serves `SessionService.GetSessionMetadata` and `SessionService.GetPeerPacingStats` on an ephemeral `127.0.0.1` port; this listener is the external API only — the in-engine pacer reads the same counters from shared memory rather than from its own RPC endpoint. JNI exposes only that port; `TunnelManager.getSessionMetadata` uses the generated RPC client and returns the session UUIDv4, creation time, peer count, and `config_sha3_256` — the SHA3-256 fingerprint (RustCrypto `sha3` crate) of the exact userspace config string the session was started with, computed in `tunnel/rust/src/config.rs`. `TunnelManager.getPeerPacingStats` returns the same pacing feedback Titanium consumes, with its own per-client delivered/elapsed baseline. The listener is read-only, loopback-only, and stopped with the tunnel. Android cleartext traffic is allowed only for `localhost`; this RPC is not part of AmneziaWG/WireGuard packets.
- **Per-session UUIDv4**: a new identity is created when a tunnel engine starts. The ConnectRPC response is the Android API for reading it; stopping and starting a tunnel creates a new identity.
