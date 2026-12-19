use crate::config::{parse_userspace_config, select_route, IpPrefix, Route};
use crate::congestion::UdpPacer;
use crate::session::SessionMetadata;
use awgtun::amnezia::{Amnezia3Config, FastRandom, RandomSource};
use awgtun::noise::handshake::parse_handshake_anon;
use awgtun::noise::rate_limiter::RateLimiter;
use awgtun::noise::{Packet, PacketClassifier, Tunn, TunnResult};
use awgtun::x25519::{PublicKey, StaticSecret};
use bytes::{Bytes, BytesMut};
use parking_lot::Mutex;
use quinn_udp::{RecvMeta, Transmit, UdpSockRef, UdpSocketState};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt::Write as _;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket as StdUdpSocket};
use std::os::fd::{AsFd, AsRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::unix::AsyncFd;
use tokio::net::UdpSocket;
use tokio::runtime::{Builder as RuntimeBuilder, Runtime};
use tokio::sync::{mpsc, oneshot, watch, Mutex as AsyncMutex};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{self, MissedTickBehavior};
use zeroize::Zeroize;

const MAX_PACKET_SIZE: usize = u16::MAX as usize;
const MAX_UDP_PAYLOAD_SIZE: usize = 65_507;
// Fixed WireGuard handshake-init/cookie-reply lengths before AWG padding.
const HANDSHAKE_INIT_SIZE: usize = 148;
const HANDSHAKE_RESPONSE_SIZE: usize = 92;
const COOKIE_REPLY_SIZE: usize = 64;
// Inbound packets are checked once here for device-level peer routing and once
// again inside Tunn::decapsulate. Double the upstream 100/s threshold so the
// shared limiter retains the same effective budget.
const HANDSHAKE_RATE_LIMIT: u64 = 200;
const TIMER_TICK: Duration = Duration::from_millis(200);
// Stream IDs for the internal UDP multiplexer (see StreamQueues). Peer
// streams use the peer's index in EngineState::peers; this reserved ID is
// the connection-level control stream for datagrams produced before a peer
// is known (device-level cookie replies). It never appears on the wire.
const CONTROL_STREAM_ID: u32 = u32::MAX;
// Connection-level flow-control window of the multiplexer: at most this
// many framed packets may be queued between producers and the socket.
// Producers (TUN pump, timers, receive tasks) block when it is full, which
// propagates backpressure to the TUN instead of dropping packets silently.
const MUX_CHANNEL_CAPACITY: usize = 1024;

struct PeerRuntime {
    public_key: [u8; 32],
    endpoint: Option<SocketAddr>,
    allowed_ips: Vec<IpPrefix>,
    amnezia: Amnezia3Config,
    tunnel: Tunn,
}

struct EngineState {
    peers: Vec<PeerRuntime>,
    routes: Vec<Route>,
    peer_index_by_key: HashMap<[u8; 32], usize>,
    peer_index_by_tunnel_index: HashMap<u32, usize>,
    local_private_key: StaticSecret,
    local_public_key: PublicKey,
    amnezia: Amnezia3Config,
    rate_limiter: Arc<RateLimiter>,
}

struct NetworkPacket {
    bytes: Bytes,
    endpoint: SocketAddr,
    // Internal multiplexer stream this frame belongs to (peer index, or
    // CONTROL_STREAM_ID). Local scheduling metadata only; never serialised.
    stream_id: u32,
    // Handshake/cookie control traffic, classified at submit time. Control
    // frames bypass pacing (as before) and jump the mux queue, like
    // QUIC/HTTP-3 control and ACK traffic ahead of bulk stream data.
    control: bool,
}

#[derive(Default)]
struct PacketActions {
    network: Vec<NetworkPacket>,
    tunnel: Vec<Bytes>,
}

pub(crate) struct EngineRecord {
    state: Arc<Mutex<EngineState>>,
    tun_fd: Mutex<Option<OwnedFd>>,
    udp4: Mutex<Option<StdUdpSocket>>,
    udp6: Mutex<Option<StdUdpSocket>>,
    started: AtomicBool,
    start_lock: Mutex<()>,
    runtime: Mutex<Option<Runtime>>,
    task: Mutex<Option<JoinHandle<()>>>,
    stop: Mutex<Option<watch::Sender<bool>>>,
    // A new metadata identity is created for each actual engine start. The
    // handle remains stable while the engine is running, and is discarded on
    // stop together with the rest of the session state.
    session: Mutex<Option<SessionMetadata>>,
    session_sequence: Mutex<u64>,
}

impl EngineRecord {
    fn new(tun_fd: OwnedFd, userspace_config: &str) -> Result<Self, String> {
        let mut parsed = parse_userspace_config(userspace_config)?;
        let private_key = StaticSecret::from(parsed.private_key);
        parsed.private_key.zeroize();
        validate_buffer_requirements(&parsed.amnezia)?;
        set_nonblocking(tun_fd.as_raw_fd()).map_err(|_| "unable to prepare TUN descriptor".to_owned())?;

        let local_public_key = PublicKey::from(&private_key);
        let rate_limiter = Arc::new(RateLimiter::new(&local_public_key, HANDSHAKE_RATE_LIMIT));
        let interface_amnezia = parsed.amnezia.clone();
        let mut used_indices = HashSet::with_capacity(parsed.peers.len());
        let mut peers = Vec::with_capacity(parsed.peers.len());
        let mut routes = Vec::new();
        let mut peer_index_by_key = HashMap::with_capacity(parsed.peers.len());
        let mut peer_index_by_tunnel_index = HashMap::with_capacity(parsed.peers.len());

        for mut peer_config in parsed.peers {
            let index = next_peer_index(&mut used_indices)?;
            let mut amnezia = interface_amnezia.clone();
            if let Some(range) = peer_config.keepalive_range {
                amnezia.timing_ranges.persistent_keepalive = range;
            }
            let allowed_ips = peer_config.allowed_ips;
            let preshared_key = peer_config.preshared_key.take().map(|key| *key);

            let peer_amnezia = amnezia.clone();
            let tunnel = Tunn::new_with_amnezia3(
                private_key.clone(),
                PublicKey::from(peer_config.public_key),
                preshared_key,
                peer_config.keepalive,
                index,
                Some(Arc::clone(&rate_limiter)),
                amnezia,
            )
            .map_err(|_| "invalid AmneziaWG peer settings".to_owned())?;

            let peer_index = peers.len();
            peer_index_by_key.insert(peer_config.public_key, peer_index);
            peer_index_by_tunnel_index.insert(index, peer_index);
            routes.extend(allowed_ips.iter().copied().map(|prefix| Route {
                peer_index,
                prefix,
            }));
            peers.push(PeerRuntime {
                public_key: peer_config.public_key,
                endpoint: peer_config.endpoint,
                allowed_ips,
                amnezia: peer_amnezia,
                tunnel,
            });
        }

        let udp4 = bind_udp_socket(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), parsed.listen_port),
            false,
        )
        .map_err(|_| "unable to open IPv4 UDP socket".to_owned())?;
        let bound_listen_port = udp4
            .local_addr()
            .map_err(|_| "unable to determine UDP listen port".to_owned())?
            .port();

        // Keep the dual-stack sockets on one port when the requested port was
        // zero and the OS chose an ephemeral IPv4 port for us.
        // Android devices without IPv6 support can still use IPv4 peers. If a
        // configured peer requires IPv6, fail early instead of silently
        // bringing up a tunnel that can never send packets to it.
        let udp6 = bind_udp_socket(
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), bound_listen_port),
            true,
        )
        .ok();
        if udp6.is_none()
            && peers
                .iter()
                .any(|peer| peer.endpoint.is_some_and(|endpoint| endpoint.is_ipv6()))
        {
            return Err("unable to open IPv6 UDP socket for a configured peer".to_owned());
        }

        Ok(Self {
            state: Arc::new(Mutex::new(EngineState {
                peers,
                routes,
                peer_index_by_key,
                peer_index_by_tunnel_index,
                local_private_key: private_key,
                local_public_key,
                amnezia: interface_amnezia,
                rate_limiter,
            })),
            tun_fd: Mutex::new(Some(tun_fd)),
            udp4: Mutex::new(Some(udp4)),
            udp6: Mutex::new(udp6),
            started: AtomicBool::new(false),
            start_lock: Mutex::new(()),
            runtime: Mutex::new(None),
            task: Mutex::new(None),
            stop: Mutex::new(None),
            session: Mutex::new(None),
            session_sequence: Mutex::new(0),
        })
    }

    fn start(self: &Arc<Self>) -> bool {
        let _start_lock = self.start_lock.lock();
        if self.started.load(Ordering::Acquire) {
            return true;
        }

        let Some(tun_fd) = self.tun_fd.lock().take() else {
            return false;
        };
        let Some(udp4) = self.udp4.lock().take() else {
            return false;
        };
        let udp6 = self.udp6.lock().take();

        let peer_count = self.state.lock().peers.len();
        *self.session.lock() = Some(SessionMetadata::new(peer_count));
        *self.session_sequence.lock() = 0;

        let runtime = match RuntimeBuilder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
        {
            Ok(runtime) => runtime,
            Err(_) => return false,
        };
        let (stop, receiver) = watch::channel(false);
        let (startup_tx, startup_rx) = oneshot::channel();
        let task = runtime.spawn(run_engine(
            Arc::clone(&self.state),
            tun_fd,
            udp4,
            udp6,
            receiver,
            startup_tx,
        ));

        match runtime.block_on(startup_rx) {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                eprintln!("[awg-rust] failed to start tunnel engine: {error}");
                let _ = runtime.block_on(task);
                runtime.shutdown_timeout(Duration::from_secs(2));
                return false;
            }
            Err(error) => {
                eprintln!("[awg-rust] tunnel engine exited during startup: {error}");
                let _ = runtime.block_on(task);
                runtime.shutdown_timeout(Duration::from_secs(2));
                return false;
            }
        }

        *self.stop.lock() = Some(stop);
        *self.task.lock() = Some(task);
        *self.runtime.lock() = Some(runtime);
        self.started.store(true, Ordering::Release);
        true
    }

    fn stop(&self) {
        let _start_lock = self.start_lock.lock();
        if let Some(stop) = self.stop.lock().take() {
            let _ = stop.send(true);
        }

        let runtime = self.runtime.lock().take();
        let task = self.task.lock().take();
        if let Some(runtime) = runtime {
            if let Some(task) = task {
                // Bounded wait: a wedged engine task must not wedge
                // teardown forever. Until the runtime (and the TUN
                // descriptor it owns) is actually dropped,
                // the Android TUN interface stays established — the VPN
                // key icon remains and every route points into a dead
                // tunnel. After the grace window, force the runtime down
                // in the background instead of waiting indefinitely.
                let _ = runtime.block_on(async {
                    let _ = time::timeout(Duration::from_secs(5), task).await;
                });
            }
            runtime.shutdown_background();
        }
    }

    pub(crate) fn socket_v4_fd(&self) -> RawFd {
        self.udp4
            .lock()
            .as_ref()
            .map(AsRawFd::as_raw_fd)
            .unwrap_or(-1)
    }

    pub(crate) fn socket_v6_fd(&self) -> RawFd {
        self.udp6
            .lock()
            .as_ref()
            .map(AsRawFd::as_raw_fd)
            .unwrap_or(-1)
    }

    fn session_snapshot(&self) -> Option<SessionMetadata> {
        self.session.lock().clone()
    }

    /// Clone the current session metadata together with the next
    /// stream sequence number (handed out monotonically, starting at
    /// 0, exactly as the former AWGF frame header did).
    fn session_stream_snapshot(&self) -> Option<(SessionMetadata, u64)> {
        let session = self.session.lock();
        let metadata = session.as_ref()?.clone();
        metadata.validate().ok()?;
        let sequence = {
            let mut next = self.session_sequence.lock();
            let current = *next;
            *next = (*next).wrapping_add(1);
            current
        };
        Some((metadata, sequence))
    }

    pub(crate) fn stats_as_uapi(&self) -> String {
        let state = self.state.lock();
        let mut output = String::new();

        for peer in &state.peers {
            let (since_handshake, tx_bytes, rx_bytes, _, _) = peer.tunnel.stats();
            let _ = writeln!(output, "public_key={}", encode_hex(&peer.public_key));
            let _ = writeln!(output, "rx_bytes={rx_bytes}");
            let _ = writeln!(output, "tx_bytes={tx_bytes}");

            if let Some(age) = since_handshake {
                let last_handshake = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .saturating_sub(age);
                let _ = writeln!(output, "last_handshake_time_sec={}", last_handshake.as_secs());
                let _ = writeln!(
                    output,
                    "last_handshake_time_nsec={}",
                    last_handshake.subsec_nanos()
                );
            }
        }

        output
    }
}

fn validate_buffer_requirements(config: &Amnezia3Config) -> Result<(), String> {
    for (field, padding, message_size) in [
        ("s1", config.paddings.s1, 148usize),
        ("s2", config.paddings.s2, 92usize),
        ("s3", config.paddings.s3, 64usize),
        ("s4", config.paddings.s4, 32usize),
    ] {
        let datagram_size = usize::from(padding) + message_size;
        if datagram_size > MAX_UDP_PAYLOAD_SIZE {
            return Err(format!("{field} padding exceeds the UDP datagram limit"));
        }
    }

    if config.junk.count > 0 && usize::from(config.junk.max_size) > MAX_UDP_PAYLOAD_SIZE {
        return Err("jmax exceeds the UDP datagram limit".to_owned());
    }
    if config
        .init_packets
        .active_chains()
        .any(|chain| chain.encoded_len_for_init() > MAX_UDP_PAYLOAD_SIZE)
    {
        return Err("an I-packet exceeds the UDP datagram limit".to_owned());
    }

    Ok(())
}

fn bind_udp_socket(address: SocketAddr, v6_only: bool) -> io::Result<StdUdpSocket> {
    let domain = if address.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    if address.is_ipv6() {
        socket.set_only_v6(v6_only)?;
    }
    socket.set_nonblocking(true)?;
    socket.bind(&SockAddr::from(address))?;
    Ok(socket.into())
}

fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    // The file descriptor is owned by the caller and remains open throughout
    // this operation.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Register the Android `VpnService` TUN descriptor with Tokio's reactor.
///
/// The descriptor arrives detached (`VpnService.Builder.establish()
/// .detachFd()`, transferred at the JNI boundary — see `jni::awgTurnOn`)
/// and is switched to nonblocking mode in `EngineRecord::new` before it
/// gets here. Reads/writes go through raw `libc::read`/`libc::write` on
/// readiness (see `read_tun_packet`/`write_tun_packet`): this direct
/// AsyncFd pump is deliberately preferred over a TUN abstraction layer —
/// when teardown drops the registration, the OwnedFd is closed exactly
/// once and the interface (and its status-bar icon) goes away with it.
fn register_tun(fd: OwnedFd) -> io::Result<AsyncFd<OwnedFd>> {
    // SAFETY: OwnedFd holds the detached Android TUN descriptor. It remains
    // the sole owner and is moved into AsyncFd, so the registered descriptor
    // stays valid and unchanged until Tokio deregisters it.
    unsafe { AsyncFd::register(fd) }.map_err(io::Error::from)
}

fn next_peer_index(used: &mut HashSet<u32>) -> Result<u32, String> {
    for _ in 0..1024 {
        let index = getrandom::u32()
            .map_err(|_| "secure random source unavailable for peer index".to_owned())?
            & 0x00ff_ffff;
        if index != 0 && used.insert(index) {
            return Ok(index);
        }
    }
    Err("unable to allocate a unique peer index".to_owned())
}

fn encode_hex(key: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(key.len() * 2);
    for byte in key {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

/// One peer-facing UDP socket: Tokio owns readiness and the fd (which Java
/// must be able to `VpnService.protect()` before the engine starts), while
/// quinn-udp owns the actual send/receive syscalls.
///
/// `UdpSocketState::new` configures the socket for the datagram path
/// (nonblocking, `IP_PKTINFO`/`IPV6_RECVPKTINFO`, ECN receive flags, and
/// `UDP_GRO` where the kernel supports it). That is the whole point of
/// adopting quinn-udp instead of calling
/// `tokio::net::UdpSocket::send_to`/`recv_from`: batched `recvmmsg`,
/// packet-info control messages, and GRO coalescing.
///
/// One thing quinn-udp sets up — `IP_PMTUDISC_PROBE` (plus `IPV6_DONTFRAG`
/// on IPv6 sockets), designed for QUIC's packetization-layer PMTU probing —
/// is explicitly undone in `QuinnSocket::new`; see
/// [`QuinnSocket::disable_pmtudisc_probe`].
struct QuinnSocket {
    io: Arc<UdpSocket>,
    state: UdpSocketState,
}

impl QuinnSocket {
    fn new(io: Arc<UdpSocket>) -> io::Result<Self> {
        let state = UdpSocketState::new(UdpSockRef::from(&*io))?;
        let socket = Self { io, state };
        socket.disable_pmtudisc_probe()?;
        socket.disable_udp_gro();
        Ok(socket)
    }

    /// Undo quinn-udp's PMTU-probing socket options.
    ///
    /// `IP_PMTUDISC_PROBE` means "set DF but ignore path MTU" (ip(7)): the
    /// kernel neither fragments an oversized datagram nor reports EMSGSIZE
    /// against the cached PMTU — it sends it with DF=1 and relies on ICMP
    /// "fragmentation needed" to shrink the path MTU. Where that ICMP is
    /// filtered (common on mobile/carrier paths) an oversized datagram is
    /// silently blackholed, and one bigger than the link MTU fails outright
    /// with EMSGSIZE. AmneziaWG routinely produces such datagrams —
    /// handshake/junk/padding sizes are configuration, not bounded by the
    /// 1280-byte inner MTU — so leaving PROBE in place can keep a tunnel
    /// from ever completing its handshake. QUIC wants PROBE because it
    /// probes and sizes its own packets (RFC 9000 §14 / DPLPMTUD); a
    /// WireGuard engine must not inherit that.
    ///
    /// Resetting to `IP_PMTUDISC_DONT` restores plain UDP/WireGuard
    /// behaviour: DF=0, no kernel PMTUD, and the kernel fragments at the
    /// source when a datagram exceeds the link MTU. The IPPROTO_IP option
    /// is also what governs IPv4-mapped traffic on the IPv6 socket, and
    /// `IPV6_DONTFRAG` (set by quinn-udp alongside the v6 PROBE) is cleared
    /// for the same reason. Failures of the MTU_DISCOVER resets are fatal
    /// (better to fail startup than silently run with DF blackholing);
    /// clearing DONTFRAG is best-effort because a kernel without that
    /// option cannot have it set either.
    fn disable_pmtudisc_probe(&self) -> io::Result<()> {
        let fd = self.io.as_fd().as_raw_fd();
        set_sockopt_i32(
            fd,
            libc::IPPROTO_IP,
            libc::IP_MTU_DISCOVER,
            libc::IP_PMTUDISC_DONT,
        )?;
        if self.io.local_addr()?.is_ipv6() {
            set_sockopt_i32(
                fd,
                libc::IPPROTO_IPV6,
                libc::IPV6_MTU_DISCOVER,
                libc::IP_PMTUDISC_DONT,
            )?;
            if let Err(error) =
                set_sockopt_i32(fd, libc::IPPROTO_IPV6, libc::IPV6_DONTFRAG, 0)
            {
                eprintln!("[awg-rust] unable to clear IPV6_DONTFRAG: {error}");
            }
        }
        Ok(())
    }

    /// Turn `UDP_GRO` back off. quinn-udp enables generic receive offload
    /// when the kernel offers it, letting the kernel coalesce datagrams and
    /// report their boundaries only via the `UDP_GRO` control message
    /// (`RecvMeta::stride`). That is a throughput optimisation this engine
    /// does not need — the receive loop issues one `recvmmsg` per iteration
    /// anyway — and some vendor kernels have shipped GRO implementations
    /// whose stride reporting does not match the packed buffer, which
    /// would silently corrupt the datagram split and drop handshake
    /// responses. Plain one-datagram receives keep behaviour identical to
    /// the pre-quinn path. Best-effort: kernels without `UDP_GRO` never
    /// enabled it in the first place.
    fn disable_udp_gro(&self) {
        let fd = self.io.as_fd().as_raw_fd();
        if let Err(error) = set_sockopt_i32(fd, libc::SOL_UDP, libc::UDP_GRO, 0) {
            eprintln!("[awg-rust] unable to disable UDP_GRO: {error}");
        }
    }

    fn sock_ref(&self) -> UdpSockRef<'_> {
        UdpSockRef::from(&*self.io)
    }

    /// Receive-buffer size for this socket. With `UDP_GRO` the kernel may
    /// coalesce up to `gro_segments()` datagrams into one buffer, so the
    /// buffer has to hold that many maximum-size datagrams; without GRO
    /// this is a single maximum-size datagram.
    fn recv_buffer_size(&self) -> usize {
        self.state.gro_segments().max(1).saturating_mul(MAX_PACKET_SIZE)
    }
}

fn set_sockopt_i32(fd: RawFd, level: libc::c_int, name: libc::c_int, value: libc::c_int) -> io::Result<()> {
    // SAFETY: `fd` is a live socket owned by the caller, and `value` (a
    // stack copy that outlives the call) is a valid `int` for the option.
    let result = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            (&raw const value).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[derive(Clone)]
struct SocketSet {
    v4: Arc<QuinnSocket>,
    v6: Option<Arc<QuinnSocket>>,
    amnezia: Amnezia3Config,
    pacer: Arc<UdpPacer>,
}

impl SocketSet {
    fn for_address(&self, address: SocketAddr) -> Option<Arc<QuinnSocket>> {
        if address.is_ipv4() {
            Some(Arc::clone(&self.v4))
        } else {
            self.v6.as_ref().map(Arc::clone)
        }
    }
}

/// Producer-side handle to the UDP multiplexer: everything that used to
/// call `send_to` directly (TUN pump, receive tasks, timers) now submits
/// framed packets here. Pacing and control classification still happen at
/// submit time (per-endpoint BBR-like pacing, handshake/cookie bypass),
/// then the single `udp_mux_sender` task owns the sockets and schedules
/// the streams onto them.
#[derive(Clone)]
struct Outbound {
    mux: mpsc::Sender<NetworkPacket>,
    pacer: Arc<UdpPacer>,
    amnezia: Amnezia3Config,
}

impl Outbound {
    fn new(sockets: &SocketSet, mux: mpsc::Sender<NetworkPacket>) -> Self {
        Self {
            mux,
            pacer: Arc::clone(&sockets.pacer),
            amnezia: sockets.amnezia.clone(),
        }
    }
}

/// HTTP/3/QUIC-style stream multiplexing, internal to this engine.
///
/// All peer traffic shares one UDP endpoint (one `SocketSet`), but frames
/// are organised into independent logical streams — one per peer, plus a
/// reserved control stream — each with its own FIFO queue. A single sender
/// task drains the queues onto the socket(s) in round-robin order, so a
/// burst from one peer (or a stalled `WouldBlock` send) cannot head-of-line
/// block another peer's traffic, and per-stream ordering is preserved.
/// Handshake/cookie control frames go first, mirroring how QUIC sends
/// ACK/crypto/control data ahead of bulk stream data.
///
/// This is deliberately *not* QUIC/HTTP/3 on the wire: the remote end is an
/// AmneziaWG server speaking the WireGuard protocol, so datagram bytes and
/// the peer demultiplexing (receiver index) are unchanged. The bounded
/// channel feeding this scheduler is the connection-level flow-control
/// window; per-stream pacing is layered on top by `UdpPacer` at submit.
#[derive(Default)]
struct StreamQueues {
    control: VecDeque<NetworkPacket>,
    streams: HashMap<u32, VecDeque<NetworkPacket>>,
    // Stream IDs with non-empty queues, in rotation order.
    round_robin: VecDeque<u32>,
    queued: usize,
}

impl StreamQueues {
    fn push(&mut self, packet: NetworkPacket) {
        self.queued += 1;
        if packet.control {
            self.control.push_back(packet);
            return;
        }
        let queue = self.streams.entry(packet.stream_id).or_default();
        if queue.is_empty() {
            self.round_robin.push_back(packet.stream_id);
        }
        queue.push_back(packet);
    }

    fn pop_next(&mut self) -> Option<NetworkPacket> {
        if let Some(packet) = self.control.pop_front() {
            self.queued -= 1;
            return Some(packet);
        }
        while let Some(stream_id) = self.round_robin.pop_front() {
            let (packet, has_more) = {
                let Some(queue) = self.streams.get_mut(&stream_id) else {
                    continue;
                };
                let Some(packet) = queue.pop_front() else {
                    continue;
                };
                (packet, !queue.is_empty())
            };
            self.queued -= 1;
            if has_more {
                self.round_robin.push_back(stream_id);
            } else {
                self.streams.remove(&stream_id);
            }
            return Some(packet);
        }
        None
    }

    fn is_empty(&self) -> bool {
        self.queued == 0
    }
}

fn is_control_packet(bytes: &[u8], config: &Amnezia3Config) -> bool {
    // Handshake and cookie control traffic must not sit behind a large
    // backlog of paced data packets. Classification is local only; the
    // bytes sent on the wire are unchanged.
    PacketClassifier::from_config(config).classify(bytes).is_some_and(|classified| {
        matches!(
            classified.msg_size,
            Some(HANDSHAKE_INIT_SIZE) | Some(HANDSHAKE_RESPONSE_SIZE) | Some(COOKIE_REPLY_SIZE)
        )
    })
}

async fn submit_network_packets(outbound: &Outbound, packets: Vec<NetworkPacket>) {
    for mut packet in packets {
        packet.control = is_control_packet(&packet.bytes, &outbound.amnezia);
        if !packet.control {
            outbound.pacer.wait(packet.endpoint, packet.bytes.len()).await;
        }
        let endpoint = packet.endpoint;
        if outbound.mux.send(packet).await.is_err() {
            // The mux sender is gone (engine shutting down or its task
            // failed); run_engine's JoinSet handling tears the rest down.
            eprintln!("[awg-rust] UDP multiplexer closed; dropping queued datagram for {endpoint}");
            outbound.pacer.on_send_error(endpoint);
            return;
        }
    }
}

/// Split one quinn-udp receive buffer into individual datagrams.
///
/// Without GRO, `stride == len` and this yields the whole buffer. With GRO,
/// datagrams are packed at `stride` increments and the last one may be
/// shorter than `stride` (see [`RecvMeta::stride`]). A zero `stride` (empty
/// datagram) yields nothing, matching the old "ignore empty datagrams"
/// behaviour in `decapsulate_packet`.
fn split_datagrams<'a>(buffer: &'a [u8], len: usize, stride: usize) -> Vec<&'a [u8]> {
    let len = len.min(buffer.len());
    if len == 0 {
        return Vec::new();
    }
    if stride == 0 || stride >= len {
        return vec![&buffer[..len]];
    }
    buffer[..len].chunks(stride).collect()
}

async fn run_engine(
    state: Arc<Mutex<EngineState>>,
    tun_fd: OwnedFd,
    udp4_std: StdUdpSocket,
    udp6_std: Option<StdUdpSocket>,
    mut stop: watch::Receiver<bool>,
    startup: oneshot::Sender<Result<(), String>>,
) {
    // Registering the TUN and configuring the quinn-udp sockets happens
    // here, inside the Tokio runtime spawned by `start`: Tokio's reactor
    // registration is runtime-bound, and the startup oneshot below reports
    // any failure back to that caller.
    let tun = match register_tun(tun_fd) {
        Ok(tun) => Arc::new(tun),
        Err(error) => {
            let message = format!("failed to register TUN descriptor: {error}");
            eprintln!("[awg-rust] {message}");
            let _ = startup.send(Err(message));
            return;
        }
    };

    let udp4 = match UdpSocket::from_std(udp4_std)
        .map(Arc::new)
        .and_then(QuinnSocket::new)
    {
        Ok(socket) => Arc::new(socket),
        Err(error) => {
            let message = format!("failed to register IPv4 UDP socket: {error}");
            eprintln!("[awg-rust] {message}");
            let _ = startup.send(Err(message));
            return;
        }
    };

    // IPv6 stays best-effort, as it was when the std sockets were bound:
    // devices without IPv6 (or kernels refusing a quinn-udp sockopt) can
    // still run IPv4-only peers. It is fatal only when a configured peer
    // actually needs an IPv6 endpoint, which would otherwise blackhole.
    let peer_needs_ipv6 = state
        .lock()
        .peers
        .iter()
        .any(|peer| peer.endpoint.is_some_and(|endpoint| endpoint.is_ipv6()));
    let udp6 = match udp6_std {
        Some(udp6_std) => {
            match UdpSocket::from_std(udp6_std)
                .map(Arc::new)
                .and_then(QuinnSocket::new)
            {
                Ok(socket) => Some(Arc::new(socket)),
                Err(error) => {
                    let message = format!("failed to register IPv6 UDP socket: {error}");
                    if peer_needs_ipv6 {
                        eprintln!("[awg-rust] {message}");
                        let _ = startup.send(Err(message));
                        return;
                    }
                    eprintln!("[awg-rust] {message}; continuing without IPv6");
                    None
                }
            }
        }
        None => None,
    };

    let amnezia = state.lock().amnezia.clone();
    let sockets = SocketSet {
        v4: udp4,
        v6: udp6,
        amnezia,
        pacer: Arc::new(UdpPacer::new()),
    };
    let _ = startup.send(Ok(()));
    let tun_write_lock = Arc::new(AsyncMutex::new(()));

    // All outbound datagrams are multiplexed onto the peer sockets by one
    // sender task (see StreamQueues); producers only submit framed packets.
    // The channel is created before the initial submit below, so its
    // bounded capacity buffers those frames until the task is spawned.
    let (mux_tx, mux_rx) = mpsc::channel(MUX_CHANNEL_CAPACITY);
    let outbound = Outbound::new(&sockets, mux_tx);

    let initial_packets = drain_initial_packets(&state);
    submit_network_packets(&outbound, initial_packets).await;

    let mut tasks = JoinSet::new();
    tasks.spawn(udp_mux_sender(sockets.clone(), mux_rx));
    tasks.spawn(tun_to_network(
        Arc::clone(&tun),
        Arc::clone(&state),
        outbound.clone(),
        BytesMut::with_capacity(MAX_PACKET_SIZE),
        BytesMut::with_capacity(MAX_PACKET_SIZE),
    ));
    tasks.spawn(network_to_tun(
        Arc::clone(&sockets.v4),
        outbound.clone(),
        Arc::clone(&tun),
        Arc::clone(&state),
        Arc::clone(&tun_write_lock),
        // Sized for quinn-udp GRO: one buffer may carry several datagrams.
        BytesMut::with_capacity(sockets.v4.recv_buffer_size()),
        BytesMut::with_capacity(MAX_PACKET_SIZE),
    ));
    if let Some(udp6) = sockets.v6.as_ref() {
        tasks.spawn(network_to_tun(
            Arc::clone(udp6),
            outbound.clone(),
            Arc::clone(&tun),
            Arc::clone(&state),
            Arc::clone(&tun_write_lock),
            BytesMut::with_capacity(udp6.recv_buffer_size()),
            BytesMut::with_capacity(MAX_PACKET_SIZE),
        ));
    }
    tasks.spawn(tunnel_timers(
        Arc::clone(&state),
        outbound,
        BytesMut::with_capacity(MAX_PACKET_SIZE),
    ));

    loop {
        tokio::select! {
            _ = stop.changed() => break,
            result = tasks.join_next() => {
                match result {
                    Some(Ok(Ok(()))) => break,
                    Some(Ok(Err(error))) => {
                        eprintln!("[awg-rust] tunnel task stopped: {error}");
                        break;
                    }
                    Some(Err(error)) => {
                        eprintln!("[awg-rust] tunnel task panicked: {error}");
                        break;
                    }
                    None => break,
                }
            }
        }
    }

    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
}

async fn tun_to_network(
    tun: Arc<AsyncFd<OwnedFd>>,
    state: Arc<Mutex<EngineState>>,
    outbound: Outbound,
    mut input: BytesMut,
    mut output: BytesMut,
) -> io::Result<()> {
    input.resize(MAX_PACKET_SIZE, 0);
    output.resize(MAX_PACKET_SIZE, 0);

    let mut logged_first_packet = false;
    loop {
        let read = read_tun_packet(&tun, &mut input[..]).await?;
        if read == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "TUN closed"));
        }
        if !logged_first_packet {
            logged_first_packet = true;
            eprintln!("[awg-rust] first TUN packet read ({read} bytes)");
        }

        let packets = encapsulate_packet(&state, &input[..read], &mut output[..]);
        submit_network_packets(&outbound, packets).await;
    }
}

/// Decapsulate every datagram received in one buffer (a single datagram
/// from a plain receive, or GRO segments from a quinn-udp receive).
/// Synchronous on purpose: the EngineState lock and the crypto happen
/// here, and the owned actions let callers drop the input borrow before
/// awaiting the submit/TUN-write steps.
fn collect_packet_actions(
    state: &Arc<Mutex<EngineState>>,
    source: SocketAddr,
    datagrams: &[&[u8]],
    output: &mut [u8],
) -> (Vec<NetworkPacket>, Vec<Bytes>) {
    let mut network = Vec::new();
    let mut tunnel = Vec::new();
    for datagram in datagrams {
        let actions = decapsulate_packet(state, source, datagram, output);
        network.extend(actions.network);
        tunnel.extend(actions.tunnel);
    }
    (network, tunnel)
}

async fn network_to_tun(
    socket: Arc<QuinnSocket>,
    outbound: Outbound,
    tun: Arc<AsyncFd<OwnedFd>>,
    state: Arc<Mutex<EngineState>>,
    tun_write_lock: Arc<AsyncMutex<()>>,
    mut input: BytesMut,
    mut output: BytesMut,
) -> io::Result<()> {
    // `input` was allocated with this socket's GRO-sized capacity by the
    // caller; keep that length instead of shrinking it to one datagram.
    // (GRO is disabled on QuinnSocket, so the extra capacity is inert.)
    input.resize(input.capacity(), 0);
    output.resize(MAX_PACKET_SIZE, 0);

    // quinn-udp performs the receive syscall (`recvmmsg` where available)
    // on the nonblocking fd; the Tokio socket is only the readiness owner.
    // A `WouldBlock` means "wait for readable", never spin.
    //
    // Any other error used to kill this task — and with it the whole
    // engine, leaving the UI polling handshake stats of a dead tunnel
    // forever ("Connecting..." with no way out). Some kernels/seccomp
    // profiles make `recvmmsg` itself fail (ENOSYS/EINVAL class), so the
    // first hard error now degrades this task permanently to a plain
    // Tokio `recv_from` instead of dying. Losing individual datagrams to
    // transient errors is fine (WireGuard retransmits its handshake);
    // losing the receive task is not.
    let mut use_plain_recv = false;
    let mut logged_first_datagram = false;
    let mut plain_recv_errors: u64 = 0;

    loop {
        let received = if use_plain_recv {
            match socket.io.recv_from(&mut input[..]).await {
                Ok((len, addr)) => Some((addr, len, len)),
                Err(error) => {
                    plain_recv_errors += 1;
                    if plain_recv_errors == 1 || plain_recv_errors % 1000 == 0 {
                        eprintln!(
                            "[awg-rust] UDP receive (plain) failed ({plain_recv_errors} so far): {error}"
                        );
                    }
                    time::sleep(Duration::from_millis(10)).await;
                    None
                }
            }
        } else {
            let (result, meta) = {
                let mut bufs = [IoSliceMut::new(&mut input[..])];
                let mut meta = [RecvMeta::default()];
                let result = socket.state.recv(socket.sock_ref(), &mut bufs, &mut meta);
                (result, meta[0])
            };
            match result {
                Ok(_) => Some((meta.addr, meta.len, meta.stride)),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    // Even a readiness error must not kill the task.
                    let _ = socket.io.readable().await;
                    None
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => None,
                Err(error) => {
                    eprintln!(
                        "[awg-rust] quinn-udp receive failed: {error}; falling back to plain recv_from"
                    );
                    use_plain_recv = true;
                    None
                }
            }
        };

        let Some((source, len, stride)) = received else {
            continue;
        };
        if !logged_first_datagram {
            logged_first_datagram = true;
            eprintln!("[awg-rust] first UDP datagram received from {source} ({len} bytes)");
        }

        // Gather the actions first so no borrow of `input` lives across an
        // await. Without GRO, `stride == len` and this is one datagram.
        let datagrams = split_datagrams(&input[..], len, stride);
        let (network, tunnel) =
            collect_packet_actions(&state, source, &datagrams, &mut output[..]);

        submit_network_packets(&outbound, network).await;
        for packet in tunnel {
            write_tun_packet(&tun, &tun_write_lock, &packet).await?;
        }
    }
}

async fn tunnel_timers(
    state: Arc<Mutex<EngineState>>,
    outbound: Outbound,
    mut output: BytesMut,
) -> io::Result<()> {
    output.resize(MAX_PACKET_SIZE, 0);
    let mut interval = time::interval(TIMER_TICK);
    interval.set_missed_tick_behavior(MissedTickBehavior::Skip);

    loop {
        interval.tick().await;
        outbound.pacer.tick(Instant::now());
        let packets = update_timers(&state, &outbound.pacer, &mut output[..]);
        submit_network_packets(&outbound, packets).await;
    }
}

async fn read_tun_packet(tun: &AsyncFd<OwnedFd>, output: &mut [u8]) -> io::Result<usize> {
    loop {
        let mut readiness = tun.readable().await?;
        match readiness.try_io(|inner| {
            let result = unsafe {
                libc::read(
                    inner.get_ref().as_raw_fd(),
                    output.as_mut_ptr().cast(),
                    output.len(),
                )
            };
            if result < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(result as usize)
            }
        }) {
            Ok(Ok(read)) => return Ok(read),
            Ok(Err(error)) if error.kind() == io::ErrorKind::Interrupted => continue,
            Ok(Err(error)) => return Err(error),
            Err(_) => continue,
        }
    }
}

async fn write_tun_packet(
    tun: &AsyncFd<OwnedFd>,
    write_lock: &AsyncMutex<()>,
    packet: &[u8],
) -> io::Result<()> {
    // Serialise writers: the IPv4 and IPv6 receive tasks share one device,
    // and Tokio readiness only wakes the most recent waiter per direction,
    // so concurrent writes could lose wakeups. One writer at a time keeps
    // writes straightforwardly correct.
    let _write_guard = write_lock.lock().await;
    loop {
        let mut readiness = tun.writable().await?;
        match readiness.try_io(|inner| {
            let result = unsafe {
                libc::write(
                    inner.get_ref().as_raw_fd(),
                    packet.as_ptr().cast(),
                    packet.len(),
                )
            };
            if result < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(result as usize)
            }
        }) {
            Ok(Ok(written)) if written == packet.len() => return Ok(()),
            Ok(Ok(_)) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "TUN accepted a partial IP packet",
                ));
            }
            Ok(Err(error)) if error.kind() == io::ErrorKind::Interrupted => continue,
            Ok(Err(error)) => return Err(error),
            Err(_) => continue,
        }
    }
}
fn encapsulate_packet(state: &Arc<Mutex<EngineState>>, packet: &[u8], output: &mut [u8]) -> Vec<NetworkPacket> {
    let Some(destination) = Tunn::dst_address(packet) else {
        return Vec::new();
    };

    let mut state = state.lock();
    let Some(peer_index) = select_route(&state.routes, destination) else {
        return Vec::new();
    };
    let peer = &mut state.peers[peer_index];
    let endpoint = peer.endpoint;
    match peer.tunnel.encapsulate(packet, output) {
        TunnResult::WriteToNetwork(packet) => {
            let packet = Bytes::copy_from_slice(packet);
            let mut queued = drain_peer_queue(&mut peer.tunnel);
            queued.push(packet);
            network_packets(endpoint, peer_index as u32, queued)
        }
        _ => Vec::new(),
    }
}

fn decapsulate_packet(
    state: &Arc<Mutex<EngineState>>,
    source: SocketAddr,
    packet: &[u8],
    output: &mut [u8],
) -> PacketActions {
    let mut state = state.lock();
    let mut actions = PacketActions::default();
    if packet.is_empty() {
        // awgtun treats an empty slice as a request to drain its outgoing queue,
        // not as an incoming UDP datagram. Ignore empty network datagrams here.
        return actions;
    }

    let Some((is_transport_packet, message)) = normalize_incoming_packet(packet, &state.amnezia) else {
        return actions;
    };

    // Match the upstream device's ordering: authenticate MAC1 and enforce the
    // device rate limiter before decrypting a handshake-init's static key to
    // find its peer. The public Tunn API verifies this again after routing, so
    // HANDSHAKE_RATE_LIMIT is doubled to preserve the effective 100/s budget.
    let mut cookie_buffer = [0u8; COOKIE_REPLY_SIZE];
    let parsed = match state.rate_limiter.verify_packet(
        Some(source.ip()),
        &message,
        &mut cookie_buffer,
        &state.amnezia.headers,
        state.amnezia.disable_cookies,
    ) {
        Ok(parsed) => parsed,
        Err(TunnResult::WriteToNetwork(cookie_reply)) => {
            // The device-level rate limiter runs before peer lookup. Format its
            // cookie reply here, matching awgtun's device path; it is not proof
            // that the sender is an authenticated peer and must never roam.
            let padding = usize::from(state.amnezia.paddings.s3);
            let Some(end) = padding.checked_add(cookie_reply.len()) else {
                return actions;
            };
            if end > output.len() {
                return actions;
            }
            if padding > 0 {
                FastRandom.fill_bytes(&mut output[..padding]);
            }
            output[padding..end].copy_from_slice(cookie_reply);
            if let Some(header_protection) = state.amnezia.header_protection() {
                let (prefix, encoded) = output[..end].split_at_mut(padding);
                header_protection.apply(prefix, encoded);
            }
            actions.network = network_packets(
                Some(source),
                CONTROL_STREAM_ID,
                vec![Bytes::copy_from_slice(&output[..end])],
            );
            return actions;
        }
        Err(_) => return actions,
    };

    let Some(peer_index) = select_peer_index(
        &state.local_private_key,
        &state.local_public_key,
        &state.peer_index_by_key,
        &state.peer_index_by_tunnel_index,
        parsed,
    ) else {
        return actions;
    };

    let peer = &mut state.peers[peer_index];
    let mut network_from_result = Vec::new();
    let mut tunnel_packets = Vec::new();
    let mut result = peer.tunnel.decapsulate(Some(source.ip()), packet, output);
    let mut first_result = true;
    let mut accepted = false;
    let mut authenticated = false;

    loop {
        match result {
            TunnResult::Done => {
                accepted = true;
                // A Done from a transport packet can be an authenticated
                // keepalive. A cookie reply also returns Done, but its AEAD key
                // is derived from public data, so it does not authenticate the
                // sender or authorize endpoint roaming. Done after an empty
                // follow-up call only means the outgoing queue is empty.
                authenticated |= first_result && is_transport_packet;
                break;
            }
            TunnResult::Err(_) => break,
            TunnResult::WriteToNetwork(bytes) => {
                accepted = true;
                authenticated |= network_packet_authenticates_peer(bytes, &peer.amnezia);
                let response = Bytes::copy_from_slice(bytes);
                network_from_result.extend(drain_peer_queue(&mut peer.tunnel));
                network_from_result.push(response);
                result = peer.tunnel.decapsulate(None, &[], output);
                first_result = false;
            }
            TunnResult::WriteToTunnelV4(bytes, source_ip) => {
                accepted = true;
                authenticated = true;
                if source_is_allowed(&peer.allowed_ips, IpAddr::V4(source_ip)) {
                    tunnel_packets.push(Bytes::copy_from_slice(bytes));
                }
                break;
            }
            TunnResult::WriteToTunnelV6(bytes, source_ip) => {
                accepted = true;
                authenticated = true;
                if source_is_allowed(&peer.allowed_ips, IpAddr::V6(source_ip)) {
                    tunnel_packets.push(Bytes::copy_from_slice(bytes));
                }
                break;
            }
        }
    }

    if !accepted {
        return actions;
    }

    if authenticated && peer.endpoint != Some(source) {
        peer.tunnel.reset_udp_window();
        peer.endpoint = Some(source);
    }
    actions.network = network_packets(Some(source), peer_index as u32, network_from_result);
    actions.tunnel = tunnel_packets;
    actions
}

fn normalize_incoming_packet(
    datagram: &[u8],
    config: &Amnezia3Config,
) -> Option<(bool, Vec<u8>)> {
    let classified = PacketClassifier::from_config(config).classify(datagram)?;
    let payload = datagram.get(classified.padding..)?;
    // Routing a transport packet needs only its 16-byte header and the minimum
    // 16-byte AEAD tag for the public parser. Tunn later decapsulates the full
    // original datagram; avoid allocating and copying an entire data packet here.
    let message_size = classified.msg_size.unwrap_or(32);
    let mut message = payload.get(..message_size)?.to_vec();

    if let Some(header_protection) = config.header_protection() {
        let protected_len = classified.protected_len.min(message.len());
        if protected_len > 0 {
            let prefix = datagram.get(..classified.padding)?;
            header_protection.apply(prefix, &mut message[..protected_len]);
        }
    }

    Some((classified.msg_size.is_none(), message))
}

fn select_peer_index(
    local_private_key: &StaticSecret,
    local_public_key: &PublicKey,
    peer_index_by_key: &HashMap<[u8; 32], usize>,
    peer_index_by_tunnel_index: &HashMap<u32, usize>,
    packet: Packet<'_>,
) -> Option<usize> {
    match packet {
        Packet::HandshakeInit(init) => {
            let handshake = parse_handshake_anon(local_private_key, local_public_key, &init).ok()?;
            peer_index_by_key.get(&handshake.peer_static_public).copied()
        }
        Packet::HandshakeResponse(response) => peer_index_by_tunnel_index
            .get(&(response.receiver_idx >> 8))
            .copied(),
        Packet::PacketCookieReply(cookie) => peer_index_by_tunnel_index
            .get(&(cookie.receiver_idx >> 8))
            .copied(),
        Packet::PacketData(data) => peer_index_by_tunnel_index
            .get(&(data.receiver_idx >> 8))
            .copied(),
    }
}

fn source_is_allowed(allowed_ips: &[IpPrefix], source: IpAddr) -> bool {
    allowed_ips.iter().any(|prefix| prefix.contains(source))
}

fn network_packet_authenticates_peer(packet: &[u8], config: &Amnezia3Config) -> bool {
    // `decapsulate` may emit a cookie reply for an unverified packet, and its
    // empty-datagram follow-ups can drain queued outbound handshake inits. Those
    // packets do not authenticate the remote endpoint; other replies do.
    PacketClassifier::from_config(config)
        .classify(packet)
        .is_some_and(|classified| {
            !matches!(
                classified.msg_size,
                Some(COOKIE_REPLY_SIZE) | Some(HANDSHAKE_INIT_SIZE)
            )
        })
}

fn update_timers(
    state: &Arc<Mutex<EngineState>>,
    pacer: &UdpPacer,
    output: &mut [u8],
) -> Vec<NetworkPacket> {
    let mut state = state.lock();
    state.rate_limiter.reset_count();
    let mut packets = Vec::new();
    let now = Instant::now();

    for (peer_index, peer) in state.peers.iter_mut().enumerate() {
        let endpoint = peer.endpoint;
        // awgtun exposes handshake RTT, downstream loss, and received-byte
        // counters. They provide feedback without inventing UDP ACKs or
        // changing the AmneziaWG wire format.
        let (_, _, rx_bytes, loss, rtt) = peer.tunnel.stats();
        if let Some(endpoint) = endpoint {
            pacer.observe_peer(endpoint, rx_bytes, loss, rtt, now);
        }
        if let TunnResult::WriteToNetwork(packet) = peer.tunnel.update_timers(output) {
            let packet = Bytes::copy_from_slice(packet);
            let mut queued = drain_peer_queue(&mut peer.tunnel);
            queued.push(packet);
            packets.extend(network_packets(endpoint, peer_index as u32, queued));
        }
    }

    packets
}

fn drain_initial_packets(state: &Arc<Mutex<EngineState>>) -> Vec<NetworkPacket> {
    let mut state = state.lock();
    let mut packets = Vec::new();
    for (peer_index, peer) in state.peers.iter_mut().enumerate() {
        packets.extend(network_packets(
            peer.endpoint,
            peer_index as u32,
            drain_peer_queue(&mut peer.tunnel),
        ));
    }
    packets
}

fn drain_peer_queue(tunnel: &mut Tunn) -> Vec<Bytes> {
    let mut packets = Vec::new();
    while let Some(packet) = tunnel.poll_outgoing_packet() {
        packets.push(Bytes::from(packet));
    }
    packets
}

fn network_packets(
    endpoint: Option<SocketAddr>,
    stream_id: u32,
    packets: Vec<Bytes>,
) -> Vec<NetworkPacket> {
    let Some(endpoint) = endpoint else {
        return Vec::new();
    };
    packets
        .into_iter()
        .map(|bytes| NetworkPacket {
            bytes,
            endpoint,
            stream_id,
            control: false,
        })
        .collect()
}

/// The single sender task behind `Outbound`: owns the peer sockets for
/// sending, demultiplexes submitted frames by stream, and schedules them
/// round-robin (control frames first). Keeping every `try_send` in this one
/// task means producers never contend on a socket, and a `WouldBlock` wait
/// here stalls only the send side — receive tasks keep decapsulating, with
/// the bounded channel (not memory) absorbing the difference.
async fn udp_mux_sender(sockets: SocketSet, mut rx: mpsc::Receiver<NetworkPacket>) -> io::Result<()> {
    let mut queues = StreamQueues::default();
    let mut closed = false;
    let mut logged_first_send = false;

    loop {
        if !closed {
            // Top the queues up without blocking, in bounded bursts so a
            // flood of submissions cannot starve actual sends.
            for _ in 0..64 {
                match rx.try_recv() {
                    Ok(packet) => queues.push(packet),
                    Err(mpsc::error::TryRecvError::Empty) => break,
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        closed = true;
                        break;
                    }
                }
            }
        }

        if queues.is_empty() {
            if closed {
                return Ok(());
            }
            match rx.recv().await {
                Some(packet) => queues.push(packet),
                None => closed = true,
            }
            continue;
        }

        let packet = queues.pop_next().expect("queues reported non-empty");
        send_one_packet(&sockets, &packet).await;
        if !logged_first_send {
            logged_first_send = true;
            eprintln!(
                "[awg-rust] first UDP datagram handed to socket for {} ({} bytes)",
                packet.endpoint,
                packet.bytes.len()
            );
        }
    }
}

async fn send_one_packet(sockets: &SocketSet, packet: &NetworkPacket) {
    let Some(socket) = sockets.for_address(packet.endpoint) else {
        return;
    };

    // One datagram per `try_send`: no GSO segmentation of AWG packets, and
    // no ECN/source-address rewriting, so the bytes and addressing on the
    // wire are exactly what the previous `send_to` path sent. `try_send`
    // (not the error-swallowing `send`) keeps failures visible to the
    // pacer, as before. The PMTUDISC_PROBE setting quinn-udp installed has
    // already been reset to PMTUDISC_DONT, so oversized datagrams fragment
    // at the source instead of being DF-blackholed.
    let transmit = Transmit {
        destination: packet.endpoint,
        ecn: None,
        contents: &packet.bytes,
        segment_size: None,
        src_ip: None,
    };
    loop {
        match socket.state.try_send(socket.sock_ref(), &transmit) {
            Ok(()) => break,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if let Err(error) = socket.io.writable().await {
                    eprintln!("[awg-rust] UDP send failed: {error}");
                    sockets.pacer.on_send_error(packet.endpoint);
                    break;
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => {
                eprintln!("[awg-rust] UDP send failed: {error}");
                sockets.pacer.on_send_error(packet.endpoint);
                break;
            }
        }
    }
}

fn engine_registry() -> &'static Mutex<HashMap<i32, Arc<EngineRecord>>> {
    static ENGINES: OnceLock<Mutex<HashMap<i32, Arc<EngineRecord>>>> = OnceLock::new();
    ENGINES.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(crate) fn register(tun_fd: OwnedFd, settings: &str) -> Result<i32, String> {
    static NEXT_HANDLE: AtomicI32 = AtomicI32::new(1);
    let engine = Arc::new(EngineRecord::new(tun_fd, settings)?);
    let mut registry = engine_registry().lock();

    loop {
        let handle = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
        if handle <= 0 {
            continue;
        }
        if let std::collections::hash_map::Entry::Vacant(entry) = registry.entry(handle) {
            entry.insert(Arc::clone(&engine));
            return Ok(handle);
        }
    }
}

pub(crate) fn start(handle: i32) -> bool {
    find(handle).is_some_and(|engine| engine.start())
}

pub(crate) fn stop(handle: i32) {
    let engine = { engine_registry().lock().remove(&handle) };
    if let Some(engine) = engine {
        engine.stop();
    }
}

pub(crate) fn socket_v4_fd(handle: i32) -> RawFd {
    find(handle).map_or(-1, |engine| engine.socket_v4_fd())
}

pub(crate) fn socket_v6_fd(handle: i32) -> RawFd {
    find(handle).map_or(-1, |engine| engine.socket_v6_fd())
}

pub(crate) fn stats_as_uapi(handle: i32) -> Option<String> {
    find(handle).map(|engine| engine.stats_as_uapi())
}

pub(crate) fn session_snapshot(handle: i32) -> Option<SessionMetadata> {
    find(handle).and_then(|engine| engine.session_snapshot())
}

pub(crate) fn session_stream_snapshot(handle: i32) -> Option<(SessionMetadata, u64)> {
    find(handle).and_then(|engine| engine.session_stream_snapshot())
}

fn find(handle: i32) -> Option<Arc<EngineRecord>> {
    engine_registry().lock().get(&handle).cloned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inbound_source_ip_must_match_a_peer_allowed_ip() {
        let allowed_ips = [
            IpPrefix::parse("10.0.0.0/8").unwrap(),
            IpPrefix::parse("2001:db8::/32").unwrap(),
        ];

        assert!(source_is_allowed(&allowed_ips, "10.1.2.3".parse().unwrap()));
        assert!(source_is_allowed(&allowed_ips, "2001:db8::1".parse().unwrap()));
        assert!(!source_is_allowed(&allowed_ips, "192.0.2.1".parse().unwrap()));
        assert!(!source_is_allowed(&allowed_ips, "2001:4860::1".parse().unwrap()));
    }

    #[test]
    fn cookie_replies_do_not_authenticate_endpoint_roaming() {
        let config = Amnezia3Config::default();
        let mut cookie_reply = vec![0; COOKIE_REPLY_SIZE];
        cookie_reply[..4].copy_from_slice(&3u32.to_le_bytes());
        assert!(!network_packet_authenticates_peer(&cookie_reply, &config));
        let (is_transport_packet, _) = normalize_incoming_packet(&cookie_reply, &config).unwrap();
        assert!(!is_transport_packet);

        let mut handshake_init = vec![0; HANDSHAKE_INIT_SIZE];
        handshake_init[..4].copy_from_slice(&1u32.to_le_bytes());
        assert!(!network_packet_authenticates_peer(&handshake_init, &config));

        let mut handshake_response = vec![0; 92];
        handshake_response[..4].copy_from_slice(&2u32.to_le_bytes());
        assert!(network_packet_authenticates_peer(&handshake_response, &config));

        let mut transport_packet = vec![0; 32];
        transport_packet[..4].copy_from_slice(&4u32.to_le_bytes());
        assert!(network_packet_authenticates_peer(&transport_packet, &config));
        let (is_transport_packet, _) = normalize_incoming_packet(&transport_packet, &config).unwrap();
        assert!(is_transport_packet);
    }

    #[test]
    fn handshake_init_routes_by_decrypted_static_key_after_mac1_validation() {
        use awgtun::amnezia::PaddingConfig;

        let local_private = StaticSecret::random();
        let local_public = PublicKey::from(&local_private);
        let peer_private = StaticSecret::random();
        let peer_public = PublicKey::from(&peer_private);
        let mut config = Amnezia3Config::default();
        config.paddings = PaddingConfig::new(12, 12, 12, 12).unwrap();
        config.header_protection_key = Some([0x42; 32]);

        let mut initiator = Tunn::new_with_amnezia3(
            peer_private,
            local_public.clone(),
            None,
            None,
            1,
            None,
            config.clone(),
        )
        .unwrap();
        let mut output = vec![0; 512];
        let initiation = match initiator.format_handshake_initiation(&mut output, false) {
            TunnResult::WriteToNetwork(packet) => packet.to_vec(),
            other => panic!("expected a handshake initiation, got {:?}", other),
        };

        let (is_transport_packet, message) =
            normalize_incoming_packet(&initiation, &config).expect("classify the AWG datagram");
        assert!(!is_transport_packet);
        let limiter = RateLimiter::new(&local_public, HANDSHAKE_RATE_LIMIT);
        let mut cookie_buffer = [0u8; COOKIE_REPLY_SIZE];
        let parsed = limiter
            .verify_packet(
                Some("192.0.2.10".parse().unwrap()),
                &message,
                &mut cookie_buffer,
                &config.headers,
                true,
            )
            .expect("MAC1 for the local public key must verify");

        let mut peer_index_by_key = HashMap::new();
        peer_index_by_key.insert([0x55; 32], 0);
        peer_index_by_key.insert(*peer_public.as_bytes(), 1);
        assert_eq!(
            select_peer_index(
                &local_private,
                &local_public,
                &peer_index_by_key,
                &HashMap::new(),
                parsed,
            ),
            Some(1),
        );
    }

    #[test]
    fn response_cookie_and_transport_indexes_route_to_their_peer() {
        let local_private = StaticSecret::random();
        let local_public = PublicKey::from(&local_private);
        let config = Amnezia3Config::default();
        let tunnel_index: u32 = 0x0012_3456;
        let receiver_index = (tunnel_index << 8) | 7;
        let peer_indexes = HashMap::from([(tunnel_index, 9usize)]);

        let mut response = vec![0; 92];
        response[..4].copy_from_slice(&2u32.to_le_bytes());
        response[8..12].copy_from_slice(&receiver_index.to_le_bytes());
        let parsed = Tunn::parse_incoming_packet_config(&response, &config.headers).unwrap();
        assert_eq!(
            select_peer_index(&local_private, &local_public, &HashMap::new(), &peer_indexes, parsed),
            Some(9),
        );

        let mut cookie_reply = vec![0; COOKIE_REPLY_SIZE];
        cookie_reply[..4].copy_from_slice(&3u32.to_le_bytes());
        cookie_reply[4..8].copy_from_slice(&receiver_index.to_le_bytes());
        let parsed = Tunn::parse_incoming_packet_config(&cookie_reply, &config.headers).unwrap();
        assert_eq!(
            select_peer_index(&local_private, &local_public, &HashMap::new(), &peer_indexes, parsed),
            Some(9),
        );

        let mut transport = vec![0; 32];
        transport[..4].copy_from_slice(&4u32.to_le_bytes());
        transport[4..8].copy_from_slice(&receiver_index.to_le_bytes());
        let parsed = Tunn::parse_incoming_packet_config(&transport, &config.headers).unwrap();
        assert_eq!(
            select_peer_index(&local_private, &local_public, &HashMap::new(), &peer_indexes, parsed),
            Some(9),
        );
    }

    #[test]
    fn unauthenticated_cookie_reply_does_not_roam_peer_endpoint() {
        let config = Amnezia3Config::default();
        let local_private = StaticSecret::random();
        let local_public = PublicKey::from(&local_private);
        let peer_private = StaticSecret::random();
        let peer_public = PublicKey::from(&peer_private);
        let client_rate_limiter = Arc::new(RateLimiter::new(&local_public, HANDSHAKE_RATE_LIMIT));
        let mut client = Tunn::new_with_amnezia3(
            local_private.clone(),
            peer_public.clone(),
            None,
            None,
            7,
            Some(Arc::clone(&client_rate_limiter)),
            config.clone(),
        )
        .unwrap();
        let mut client_output = vec![0; 512];
        let initiation = match client.format_handshake_initiation(&mut client_output, false) {
            TunnResult::WriteToNetwork(packet) => packet.to_vec(),
            other => panic!("expected a handshake initiation, got {:?}", other),
        };

        // Have the peer generate a valid cookie reply, then deliver it from a
        // different source address. The cookie tag is keyed from public data;
        // accepting it may update the handshake's cookie state, but must not
        // authorize that source as the peer's roaming endpoint.
        let server_rate_limiter = Arc::new(RateLimiter::new(&peer_public, 0));
        let mut server = Tunn::new_with_amnezia3(
            peer_private,
            local_public.clone(),
            None,
            None,
            1,
            Some(server_rate_limiter),
            config.clone(),
        )
        .unwrap();
        let mut server_output = vec![0; 512];
        let cookie = match server.decapsulate(
            Some("203.0.113.10".parse().unwrap()),
            &initiation,
            &mut server_output,
        ) {
            TunnResult::WriteToNetwork(packet) => packet.to_vec(),
            other => panic!("expected a rate-limit cookie reply, got {:?}", other),
        };

        let old_endpoint = "192.0.2.10:51820".parse().unwrap();
        let peer = PeerRuntime {
            public_key: *peer_public.as_bytes(),
            endpoint: Some(old_endpoint),
            allowed_ips: Vec::new(),
            amnezia: config.clone(),
            tunnel: client,
        };
        let mut peer_index_by_key = HashMap::new();
        peer_index_by_key.insert(*peer_public.as_bytes(), 0);
        let state = Arc::new(Mutex::new(EngineState {
            peers: vec![peer],
            routes: Vec::new(),
            peer_index_by_key,
            peer_index_by_tunnel_index: HashMap::from([(7, 0)]),
            local_private_key: local_private,
            local_public_key: local_public,
            amnezia: config,
            rate_limiter: client_rate_limiter,
        }));

        let attacker_source = "198.51.100.77:40000".parse().unwrap();
        let mut output = vec![0; 512];
        let actions = decapsulate_packet(&state, attacker_source, &cookie, &mut output);
        assert_eq!(state.lock().peers[0].endpoint, Some(old_endpoint));
        assert!(actions.network.is_empty());
        assert!(actions.tunnel.is_empty());
    }

    #[test]
    fn hexadecimal_key_encoding_is_exactly_64_lowercase_characters() {
        let key = [0xab; 32];
        assert_eq!(encode_hex(&key), "ab".repeat(32));
    }

    #[test]
    fn gro_receive_buffer_splits_into_individual_datagrams() {
        // No GRO: stride covers the whole buffer, one datagram.
        let buffer = b"hello awg";
        assert_eq!(split_datagrams(buffer, 9, 9), vec![&b"hello awg"[..]]);

        // GRO: three datagrams packed at a fixed stride, last one shorter.
        let packed = b"AAAABBBBCC";
        assert_eq!(
            split_datagrams(packed, 10, 4),
            vec![&b"AAAA"[..], &b"BBBB"[..], &b"CC"[..]],
        );

        // Zero stride with a zero length is an empty datagram: nothing to
        // decapsulate (the caller then simply waits for the next packet).
        assert!(split_datagrams(buffer, 0, 0).is_empty());
        // A bogus zero stride with bytes present must not lose the bytes.
        assert_eq!(split_datagrams(buffer, 9, 0), vec![&b"hello awg"[..]]);
        // Lengths are clamped to the buffer the caller actually owns.
        assert_eq!(split_datagrams(buffer, 4096, 4096), vec![&b"hello awg"[..]]);
    }

    #[test]
    fn stream_queues_schedule_control_first_then_round_robin_per_stream() {
        fn frame(stream_id: u32, control: bool, byte: u8) -> NetworkPacket {
            NetworkPacket {
                bytes: Bytes::copy_from_slice(&[byte]),
                endpoint: "192.0.2.1:51820".parse().unwrap(),
                stream_id,
                control,
            }
        }

        let mut queues = StreamQueues::default();
        queues.push(frame(0, false, 1));
        queues.push(frame(0, false, 2));
        queues.push(frame(1, false, 3));
        queues.push(frame(CONTROL_STREAM_ID, true, 9));
        queues.push(frame(1, false, 4));

        let mut order = Vec::new();
        while let Some(packet) = queues.pop_next() {
            order.push(packet.bytes[0]);
        }
        // Control frame first, then streams alternate fairly (0, 1, 0, 1)
        // while each stream keeps its own FIFO order.
        assert_eq!(order, vec![9, 1, 3, 2, 4]);
        assert!(queues.is_empty());
        assert!(queues.pop_next().is_none());
    }

    #[test]
    fn pmtudisc_probe_is_reset_to_dont_on_new_sockets() {
        fn mtu_discover(socket: &QuinnSocket) -> io::Result<libc::c_int> {
            let mut value: libc::c_int = -1;
            let mut len = size_of::<libc::c_int>() as libc::socklen_t;
            let result = unsafe {
                libc::getsockopt(
                    socket.io.as_fd().as_raw_fd(),
                    libc::IPPROTO_IP,
                    libc::IP_MTU_DISCOVER,
                    (&raw mut value).cast::<libc::c_void>(),
                    &mut len,
                )
            };
            if result != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(value)
        }

        // A current_thread runtime is required to register the Tokio socket.
        let runtime = RuntimeBuilder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            let std_socket = bind_udp_socket("127.0.0.1:0".parse().unwrap(), false).unwrap();
            let socket = QuinnSocket::new(Arc::new(UdpSocket::from_std(std_socket).unwrap())).unwrap();
            // quinn-udp installs IP_PMTUDISC_PROBE in UdpSocketState::new;
            // QuinnSocket must have turned it back off (DF=0, kernel may
            // fragment) before the socket is used for AmneziaWG traffic.
            assert_eq!(mtu_discover(&socket).unwrap(), libc::IP_PMTUDISC_DONT);
            assert_ne!(mtu_discover(&socket).unwrap(), libc::IP_PMTUDISC_PROBE);
        });
    }

    #[test]
    fn udp_gro_is_disabled_on_new_sockets() {
        fn gro_enabled(socket: &QuinnSocket) -> io::Result<libc::c_int> {
            let mut value: libc::c_int = -1;
            let mut len = size_of::<libc::c_int>() as libc::socklen_t;
            let result = unsafe {
                libc::getsockopt(
                    socket.io.as_fd().as_raw_fd(),
                    libc::SOL_UDP,
                    libc::UDP_GRO,
                    (&raw mut value).cast::<libc::c_void>(),
                    &mut len,
                )
            };
            if result != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(value)
        }

        // A current_thread runtime is required to register the Tokio socket.
        let runtime = RuntimeBuilder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            let std_socket = bind_udp_socket("127.0.0.1:0".parse().unwrap(), false).unwrap();
            let socket = QuinnSocket::new(Arc::new(UdpSocket::from_std(std_socket).unwrap())).unwrap();
            // quinn-udp enables UDP_GRO where the kernel offers it;
            // QuinnSocket must turn it back off so receives are always
            // single datagrams (no stride-based splitting to corrupt on
            // kernels with imperfect GRO reporting).
            assert_eq!(gro_enabled(&socket).unwrap(), 0);
        });
    }

    #[tokio::test]
    async fn quinn_udp_loopback_reports_the_datagram_source() {
        let receiver_std = bind_udp_socket("127.0.0.1:0".parse().unwrap(), false).unwrap();
        let receiver_addr = receiver_std.local_addr().unwrap();
        let receiver =
            QuinnSocket::new(Arc::new(UdpSocket::from_std(receiver_std).unwrap())).unwrap();

        let sender_std = bind_udp_socket("127.0.0.1:0".parse().unwrap(), false).unwrap();
        let sender = QuinnSocket::new(Arc::new(UdpSocket::from_std(sender_std).unwrap())).unwrap();
        let sender_addr = sender.io.local_addr().unwrap();

        sender
            .state
            .try_send(
                sender.sock_ref(),
                &Transmit {
                    destination: receiver_addr,
                    ecn: None,
                    contents: b"hello awg",
                    segment_size: None,
                    src_ip: None,
                },
            )
            .unwrap();

        let mut buffer = vec![0u8; 2048];
        let meta = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let (result, meta) = {
                    let mut bufs = [IoSliceMut::new(&mut buffer[..])];
                    let mut meta = [RecvMeta::default()];
                    let result = receiver.state.recv(receiver.sock_ref(), &mut bufs, &mut meta);
                    (result, meta[0])
                };
                match result {
                    Ok(_) => return meta,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        receiver.io.readable().await.unwrap();
                    }
                    Err(error) => panic!("quinn-udp receive failed: {error}"),
                }
            }
        })
        .await
        .expect("loopback datagram timed out");

        assert_eq!(meta.addr, sender_addr);
        assert_eq!(&buffer[..meta.len], b"hello awg");
        // A single sent datagram must come back as a single segment, GRO or not.
        assert_eq!(split_datagrams(&buffer, meta.len, meta.stride).len(), 1);
    }

    #[test]
    fn ipv4_and_ipv6_sockets_share_the_selected_listen_port() {
        let ipv4 = bind_udp_socket("0.0.0.0:0".parse().unwrap(), false).unwrap();
        let listen_port = ipv4.local_addr().unwrap().port();
        assert_ne!(listen_port, 0);

        if let Ok(ipv6) = bind_udp_socket(format!("[::]:{listen_port}").parse().unwrap(), true) {
            assert_eq!(ipv6.local_addr().unwrap().port(), listen_port);
        }
    }
}
