use crate::config::{parse_userspace_config, select_route, IpPrefix, Route};
use crate::congestion::UdpPacer;
use crate::early::{
    self, EARLY_BUDGET, EARLY_GATE_WINDOW, EARLY_MARK_TTL, EARLY_MAX_ATTEMPTS, EARLY_TS_FUTURE,
    EARLY_TS_PAST,
};
use crate::frame::encode_frame;
use crate::session::SessionMetadata;
use awgtun::amnezia::{Amnezia3Config, FastRandom, RandomSource};
use awgtun::noise::handshake::parse_handshake_anon;
use awgtun::noise::rate_limiter::RateLimiter;
use awgtun::noise::{Packet, PacketClassifier, Tunn, TunnResult};
use awgtun::x25519::{PublicKey, StaticSecret};
use bytes::{Bytes, BytesMut};
use parking_lot::Mutex;
use quinn_udp::{RecvMeta, Transmit, UdpSocketState};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket as StdUdpSocket};
use std::os::fd::{AsRawFd, IntoRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::Interest;
use tokio::net::UdpSocket;
use tokio::runtime::{Builder as RuntimeBuilder, Runtime};
use tokio::sync::{oneshot, watch, Mutex as AsyncMutex};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{self, MissedTickBehavior};
use tun_rs::AsyncDevice;
use zeroize::Zeroize;

const MAX_PACKET_SIZE: usize = u16::MAX as usize;
const MAX_UDP_PAYLOAD_SIZE: usize = 65_507;
// Datagrams one `network_to_tun` task pulls per `recvmmsg` call. quinn-udp
// caps a batch at BATCH_SIZE (32 on Linux/Android); eight full-size slots
// keep the scratch slab near 512 KiB per socket task on Android while still
// amortizing the syscall. Each slot holds any single datagram (<= 65507
// bytes) or a GRO-coalesced list (the kernel stops merging below 64 KiB).
const UDP_RECV_BATCH: usize = 8;
// Fixed WireGuard handshake-init/cookie-reply lengths before AWG padding.
const HANDSHAKE_INIT_SIZE: usize = 148;
const HANDSHAKE_RESPONSE_SIZE: usize = 92;
const COOKIE_REPLY_SIZE: usize = 64;
// Inbound packets are checked once here for device-level peer routing and once
// again inside Tunn::decapsulate. Double the upstream 100/s threshold so the
// shared limiter retains the same effective budget.
const HANDSHAKE_RATE_LIMIT: u64 = 200;
const TIMER_TICK: Duration = Duration::from_millis(200);

struct PeerRuntime {
    public_key: [u8; 32],
    endpoint: Option<SocketAddr>,
    allowed_ips: Vec<IpPrefix>,
    amnezia: Amnezia3Config,
    tunnel: Tunn,
    // Early-data packets still allowed on the current handshake flight;
    // refilled to EARLY_BUDGET whenever a new initiation is sent.
    early_budget: u32,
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
    // QUIC-style 0-RTT early data (see crate::early).
    // Random per-run boot nonce: early-data nonces are unique for the
    // lifetime of this engine instance without any cross-run state.
    early_boot_nonce: [u8; 8],
    // Monotonic seal counter; never resets within a run, so a
    // (boot nonce, counter) pair cannot repeat.
    early_counter: u32,
    // Set when a MAC1-authenticated handshake-initiation arrives; early data
    // is only accepted within EARLY_GATE_WINDOW of it (same-flight rule).
    early_gate: Option<Instant>,
    // Decryption attempts left in the current gate window (DoS budget).
    early_attempts: u32,
    // Content hashes of inner packets already delivered as early data, for
    // EARLY_MARK_TTL: the post-handshake transport flush of the same queued
    // original (and a replayed early datagram) matches and is dropped.
    early_marks: HashMap<u64, Instant>,
}

struct NetworkPacket {
    bytes: Bytes,
    endpoint: SocketAddr,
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
                early_budget: EARLY_BUDGET,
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

        let mut early_boot_nonce = [0u8; 8];
        getrandom::fill(&mut early_boot_nonce)
            .map_err(|_| "unable to generate early-data boot nonce".to_owned())?;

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
                early_boot_nonce,
                early_counter: 0,
                early_gate: None,
                early_attempts: 0,
                early_marks: HashMap::new(),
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
                let _ = runtime.block_on(task);
            }
            runtime.shutdown_timeout(Duration::from_secs(2));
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

    fn session_id(&self) -> Option<String> {
        let session = self.session.lock();
        session
            .as_ref()?
            .uuid()
            .ok()
            .map(|id| id.to_string())
    }

    fn session_metadata(&self) -> Option<Vec<u8>> {
        let session = self.session.lock();
        session.as_ref().map(SessionMetadata::encode_protobuf)
    }

    fn session_frame(&self) -> Option<Vec<u8>> {
        let session = self.session.lock();
        let session = session.as_ref()?;
        let id = session.uuid().ok()?;
        let payload = session.encode_protobuf();
        let sequence = {
            let mut next = self.session_sequence.lock();
            let current = *next;
            *next = (*next).wrapping_add(1);
            current
        };
        encode_frame(&payload, sequence, id).ok()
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

/// Attaches quinn-udp state to a freshly bound socket.
///
/// `UdpSocketState::new` switches the socket to `IP_PMTUDISC_PROBE` /
/// `IPV6_DONTFRAG`, which rejects datagrams larger than the path MTU with
/// `EMSGSIZE`. AmneziaWG datagrams may legally exceed the path MTU — padding
/// and junk are validated up to 65507 bytes and have always ridden on IP
/// fragmentation — so the kernel default (`IP_PMTUDISC_WANT`, fragment when
/// needed) is restored right after the state is created. Nothing in
/// quinn-udp consults the policy afterwards; this engine never enables GSO
/// or path MTU discovery.
fn create_udp_state(socket: &StdUdpSocket) -> io::Result<UdpSocketState> {
    let state = UdpSocketState::new(socket.into())?;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        set_socket_option(
            socket,
            libc::IPPROTO_IP,
            libc::IP_MTU_DISCOVER,
            libc::IP_PMTUDISC_WANT,
        )?;
        if socket.local_addr()?.is_ipv6() {
            set_socket_option(
                socket,
                libc::IPPROTO_IPV6,
                libc::IPV6_MTU_DISCOVER,
                libc::IPV6_PMTUDISC_WANT,
            )?;
            set_socket_option(socket, libc::IPPROTO_IPV6, libc::IPV6_DONTFRAG, 0)?;
        }
    }
    Ok(state)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn set_socket_option(
    socket: &StdUdpSocket,
    level: libc::c_int,
    name: libc::c_int,
    value: libc::c_int,
) -> io::Result<()> {
    // SAFETY: `socket` owns a valid descriptor, `value` is a plain C int that
    // the kernel copies during the call, and the kernel never writes more
    // than the announced `optlen`.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            level,
            name,
            (&value as *const libc::c_int).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// A bound UDP socket paired with the quinn-udp state that drives its
/// batched `recvmmsg` receive and `sendmsg` transmit paths.
struct UdpEndpoint {
    io: UdpSocket,
    state: UdpSocketState,
}

impl UdpEndpoint {
    fn new(socket: StdUdpSocket) -> io::Result<Self> {
        let state = create_udp_state(&socket)?;
        Ok(Self {
            io: UdpSocket::from_std(socket)?,
            state,
        })
    }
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

#[derive(Clone)]
struct SocketSet {
    v4: Arc<UdpEndpoint>,
    v6: Option<Arc<UdpEndpoint>>,
    amnezia: Amnezia3Config,
    pacer: Arc<UdpPacer>,
}

impl SocketSet {
    fn for_address(&self, address: SocketAddr) -> Option<Arc<UdpEndpoint>> {
        if address.is_ipv4() {
            Some(Arc::clone(&self.v4))
        } else {
            self.v6.as_ref().map(Arc::clone)
        }
    }
}

async fn run_engine(
    state: Arc<Mutex<EngineState>>,
    tun_fd: OwnedFd,
    udp4_std: StdUdpSocket,
    udp6_std: Option<StdUdpSocket>,
    mut stop: watch::Receiver<bool>,
    startup: oneshot::Sender<Result<(), String>>,
) {
    // SAFETY: the descriptor comes from Android's VpnService: an open TUN
    // device with IFF_NO_PI framing and no IFF_VNET_HDR, which is exactly
    // the adoption contract of `AsyncDevice::from_fd`. Ownership of the fd
    // moves into the device, including when setup fails.
    let tun = match unsafe { AsyncDevice::from_fd(tun_fd.into_raw_fd()) } {
        Ok(tun) => Arc::new(tun),
        Err(error) => {
            let message = format!("failed to adopt TUN descriptor: {error}");
            eprintln!("[awg-rust] {message}");
            let _ = startup.send(Err(message));
            return;
        }
    };

    let udp4 = match UdpEndpoint::new(udp4_std) {
        Ok(socket) => Arc::new(socket),
        Err(error) => {
            let message = format!("failed to register IPv4 UDP socket: {error}");
            eprintln!("[awg-rust] {message}");
            let _ = startup.send(Err(message));
            return;
        }
    };
    let udp6 = match udp6_std.map(UdpEndpoint::new).transpose() {
        Ok(socket) => socket.map(Arc::new),
        Err(error) => {
            let message = format!("failed to register IPv6 UDP socket: {error}");
            eprintln!("[awg-rust] {message}");
            let _ = startup.send(Err(message));
            return;
        }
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

    let initial_packets = drain_initial_packets(&state);
    send_network_packets(&sockets, initial_packets).await;

    let mut tasks = JoinSet::new();
    tasks.spawn(tun_to_network(
        Arc::clone(&tun),
        Arc::clone(&state),
        sockets.clone(),
        BytesMut::with_capacity(MAX_PACKET_SIZE),
        BytesMut::with_capacity(MAX_PACKET_SIZE),
    ));
    tasks.spawn(network_to_tun(
        Arc::clone(&sockets.v4),
        sockets.clone(),
        Arc::clone(&tun),
        Arc::clone(&state),
        Arc::clone(&tun_write_lock),
        BytesMut::with_capacity(MAX_PACKET_SIZE),
    ));
    if let Some(udp6) = sockets.v6.as_ref() {
        tasks.spawn(network_to_tun(
            Arc::clone(udp6),
            sockets.clone(),
            Arc::clone(&tun),
            Arc::clone(&state),
            Arc::clone(&tun_write_lock),
            BytesMut::with_capacity(MAX_PACKET_SIZE),
        ));
    }
    tasks.spawn(tunnel_timers(
        Arc::clone(&state),
        sockets.clone(),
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
    tun: Arc<AsyncDevice>,
    state: Arc<Mutex<EngineState>>,
    sockets: SocketSet,
    mut input: BytesMut,
    mut output: BytesMut,
) -> io::Result<()> {
    input.resize(MAX_PACKET_SIZE, 0);
    output.resize(MAX_PACKET_SIZE, 0);

    loop {
        let read = read_tun_packet(&tun, &mut input[..]).await?;
        if read == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "TUN closed"));
        }

        let packets = encapsulate_packet(&state, &input[..read], &mut output[..]);
        send_network_packets(&sockets, packets).await;
    }
}

/// Receives a batch of datagrams through quinn-udp, waiting for socket
/// readiness and retrying `WouldBlock` the way quinn's own tokio runtime
/// does. On success the first `RecvMeta` entries are filled.
async fn recv_datagrams(
    endpoint: &UdpEndpoint,
    buffers: &mut [IoSliceMut<'_>],
    metas: &mut [RecvMeta],
) -> io::Result<usize> {
    loop {
        endpoint.io.readable().await?;
        match endpoint.io.try_io(Interest::READABLE, || {
            endpoint.state.recv((&endpoint.io).into(), buffers, metas)
        }) {
            Ok(count) => return Ok(count),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
            Err(error) => return Err(error),
        }
    }
}

async fn network_to_tun(
    endpoint: Arc<UdpEndpoint>,
    sockets: SocketSet,
    tun: Arc<AsyncDevice>,
    state: Arc<Mutex<EngineState>>,
    tun_write_lock: Arc<AsyncMutex<()>>,
    mut output: BytesMut,
) -> io::Result<()> {
    output.resize(MAX_PACKET_SIZE, 0);

    // Scratch slab for one batched receive: quinn-udp fills these slots with
    // `recvmmsg`, possibly as GRO-coalesced lists that are split on
    // `RecvMeta::stride` below. Every slot is a full-size datagram buffer so
    // a single 65507-byte datagram or a coalesced list always fits.
    let mut scratch = vec![0u8; UDP_RECV_BATCH * MAX_PACKET_SIZE];
    let mut buffers: Vec<IoSliceMut<'_>> = scratch
        .chunks_mut(MAX_PACKET_SIZE)
        .map(IoSliceMut::new)
        .collect();
    let mut metas = vec![RecvMeta::default(); UDP_RECV_BATCH];

    loop {
        let count = recv_datagrams(&endpoint, &mut buffers, &mut metas).await?;
        for index in 0..count {
            let meta = metas[index];
            let datagrams: &[u8] = &buffers[index];
            let datagrams = &datagrams[..meta.len];
            if datagrams.is_empty() {
                continue;
            }
            let stride = if meta.stride == 0 {
                datagrams.len()
            } else {
                meta.stride
            };
            for datagram in datagrams.chunks(stride) {
                let actions = decapsulate_packet(&state, meta.addr, datagram, &mut output[..]);

                send_network_packets(&sockets, actions.network).await;

                for packet in actions.tunnel {
                    write_tun_packet(&tun, &tun_write_lock, &packet).await?;
                }
            }
        }
    }
}

async fn tunnel_timers(
    state: Arc<Mutex<EngineState>>,
    sockets: SocketSet,
    mut output: BytesMut,
) -> io::Result<()> {
    output.resize(MAX_PACKET_SIZE, 0);
    let mut interval = time::interval(TIMER_TICK);
    interval.set_missed_tick_behavior(MissedTickBehavior::Skip);

    loop {
        interval.tick().await;
        sockets.pacer.tick(Instant::now());
        let packets = update_timers(&state, &sockets, &mut output[..]);
        send_network_packets(&sockets, packets).await;
    }
}

async fn read_tun_packet(tun: &AsyncDevice, output: &mut [u8]) -> io::Result<usize> {
    loop {
        match tun.recv(output).await {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            result => return result,
        }
    }
}

async fn write_tun_packet(
    tun: &AsyncDevice,
    write_lock: &AsyncMutex<()>,
    packet: &[u8],
) -> io::Result<()> {
    let _write_guard = write_lock.lock().await;
    let written = loop {
        match tun.send(packet).await {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
            Ok(written) => break written,
        }
    };
    if written == packet.len() {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "TUN accepted a partial IP packet",
        ))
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
    let endpoint = state.peers[peer_index].endpoint;
    // `Some(queued)` when encapsulation produced (or queued) bytes to send;
    // `None` on an error, where awgtun has already handled the packet.
    let mut outgoing: Option<Vec<Bytes>> = None;
    // True while there is no session yet: either a fresh initiation went out
    // or one is already in flight with this packet queued behind it.
    let mut no_session = false;
    {
        let peer = &mut state.peers[peer_index];
        match peer.tunnel.encapsulate(packet, output) {
            TunnResult::WriteToNetwork(datagram) => {
                let initiation = is_handshake_datagram(&peer.amnezia, datagram);
                let datagram = Bytes::copy_from_slice(datagram);
                let mut queued = drain_peer_queue(&mut peer.tunnel);
                queued.push(datagram);
                if initiation {
                    // A new initiation starts a fresh early-data flight.
                    peer.early_budget = EARLY_BUDGET;
                    no_session = true;
                }
                outgoing = Some(queued);
            }
            // Handshake in progress: the packet is queued inside Tunn and an
            // initiation is already on the wire. Mirror QUIC's first flight
            // by also sealing this packet as early data.
            TunnResult::Done => {
                no_session = true;
                outgoing = Some(Vec::new());
            }
            _ => {}
        }
    }
    let Some(mut queued) = outgoing else {
        return Vec::new();
    };
    if no_session && endpoint.is_some() && !packet.is_empty() {
        if let Some(early) = seal_early(&mut state, peer_index, packet) {
            // Flight order mirrors QUIC: the initiation datagram first, then
            // the early data it carries.
            queued.push(early);
        }
    }
    network_packets(endpoint, queued)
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

    // QUIC-style 0-RTT: try to open the datagram as early data before the
    // AmneziaWG path runs. Only a datagram that authenticates under some
    // peer's static shared secret, passes the initiation and timestamp gates,
    // and is not a replay is delivered here; everything else falls through
    // and is handled (usually dropped) exactly as before.
    if let Some(inner) = try_open_early(&mut state, packet) {
        actions.tunnel.push(Bytes::from(inner));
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
        Ok(parsed) => {
            if matches!(&parsed, Packet::HandshakeInit(_)) {
                // An authenticated initiation opens the 0-RTT gate: early
                // data rides the same flight, like QUIC's first flight.
                state.early_gate = Some(Instant::now());
                state.early_attempts = EARLY_MAX_ATTEMPTS;
            }
            parsed
        }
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
    // Drop the post-handshake transport copy of any packet already delivered
    // as early data: awgtun flushes the queued original right after the
    // handshake, and injecting it twice would duplicate the inner packet.
    tunnel_packets.retain(|inner| !take_early_mark(&mut state.early_marks, inner));
    actions.network = network_packets(Some(source), network_from_result);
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

/// Seal `inner` as early data for the peer's next handshake flight.
///
/// Called only while no session exists; the datagram is appended after the
/// initiation so the flight order mirrors QUIC (hello, then early data).
fn seal_early(state: &mut EngineState, peer_index: usize, inner: &[u8]) -> Option<Bytes> {
    if state.peers[peer_index].early_budget == 0 {
        return None;
    }
    let peer_public = state.peers[peer_index].public_key;
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()?
        .as_secs() as u32;
    let counter = state.early_counter;
    let shared = state
        .local_private_key
        .diffie_hellman(&PublicKey::from(peer_public));
    let datagram = early::seal(
        &shared.to_bytes(),
        state.early_boot_nonce,
        counter,
        timestamp,
        inner,
    );
    state.early_counter = counter.wrapping_add(1);
    state.peers[peer_index].early_budget -= 1;
    Some(Bytes::from(datagram))
}

/// Open `datagram` as 0-RTT early data (see [`crate::early`]).
///
/// Returns the inner packet only when the datagram is structurally ours, the
/// timestamp and initiation gates pass, some peer's static shared secret
/// authenticates it, the inner source is in that peer's allowed IPs, and the
/// content has not already been delivered. `None` means "not early data (or
/// rejected)"; the caller then falls through to the normal AmneziaWG path,
/// which drops the datagram exactly like any other unknown traffic.
fn try_open_early(state: &mut EngineState, datagram: &[u8]) -> Option<Vec<u8>> {
    let timestamp = early::header_timestamp(datagram)?;
    if state.early_gate?.elapsed() > EARLY_GATE_WINDOW || state.early_attempts == 0 {
        return None;
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let drift = now - i64::from(timestamp);
    if drift < -EARLY_TS_FUTURE || drift > EARLY_TS_PAST {
        return None;
    }
    state.early_attempts -= 1;

    let mut opened = None;
    for (index, peer) in state.peers.iter().enumerate() {
        let shared = state
            .local_private_key
            .diffie_hellman(&PublicKey::from(peer.public_key));
        if let Some(inner) = early::open(&shared.to_bytes(), datagram) {
            opened = Some((index, inner));
            break;
        }
    }
    let (peer_index, inner) = opened?;
    if !source_is_allowed(
        &state.peers[peer_index].allowed_ips,
        early::inner_source_address(&inner)?,
    ) {
        return None;
    }

    let delivered_at = Instant::now();
    state
        .early_marks
        .retain(|_, marked_at| marked_at.elapsed() < EARLY_MARK_TTL);
    let hash = early_content_hash(&state.early_marks, &inner);
    if state.early_marks.contains_key(&hash) {
        // Replayed early datagram, or content already delivered.
        return None;
    }
    state.early_marks.insert(hash, delivered_at);
    Some(inner)
}

/// True when `inner` was already delivered as early data: the matching
/// transport copy (awgtun's post-handshake flush of the queued original, or a
/// replay within the mark lifetime) must not be injected a second time.
fn take_early_mark(marks: &mut HashMap<u64, Instant>, inner: &[u8]) -> bool {
    let hash = early_content_hash(marks, inner);
    marks.remove(&hash).is_some()
}

fn early_content_hash(marks: &HashMap<u64, Instant>, inner: &[u8]) -> u64 {
    use std::hash::{BuildHasher, Hash, Hasher};
    let mut hasher = marks.hasher().build_hasher();
    inner.hash(&mut hasher);
    hasher.finish()
}

/// True when `datagram` classifies as one of the handshake message types.
fn is_handshake_datagram(config: &Amnezia3Config, datagram: &[u8]) -> bool {
    PacketClassifier::from_config(config)
        .classify(datagram)
        .is_some_and(|classified| {
            matches!(
                classified.msg_size,
                Some(HANDSHAKE_INIT_SIZE)
                    | Some(HANDSHAKE_RESPONSE_SIZE)
                    | Some(COOKIE_REPLY_SIZE)
            )
        })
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
    sockets: &SocketSet,
    output: &mut [u8],
) -> Vec<NetworkPacket> {
    let mut state = state.lock();
    state.rate_limiter.reset_count();
    let mut packets = Vec::new();
    let now = Instant::now();

    for peer in &mut state.peers {
        let endpoint = peer.endpoint;
        // awgtun exposes handshake RTT, downstream loss, and received-byte
        // counters. They provide feedback without inventing UDP ACKs or
        // changing the AmneziaWG wire format.
        let (_, _, rx_bytes, loss, rtt) = peer.tunnel.stats();
        if let Some(endpoint) = endpoint {
            sockets
                .pacer
                .observe_peer(endpoint, rx_bytes, loss, rtt, now);
        }
        if let TunnResult::WriteToNetwork(packet) = peer.tunnel.update_timers(output) {
            let packet = Bytes::copy_from_slice(packet);
            let mut queued = drain_peer_queue(&mut peer.tunnel);
            queued.push(packet);
            packets.extend(network_packets(endpoint, queued));
        }
    }

    packets
}

fn drain_initial_packets(state: &Arc<Mutex<EngineState>>) -> Vec<NetworkPacket> {
    let mut state = state.lock();
    let mut packets = Vec::new();
    for peer in &mut state.peers {
        packets.extend(network_packets(peer.endpoint, drain_peer_queue(&mut peer.tunnel)));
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

fn network_packets(endpoint: Option<SocketAddr>, packets: Vec<Bytes>) -> Vec<NetworkPacket> {
    let Some(endpoint) = endpoint else {
        return Vec::new();
    };
    packets
        .into_iter()
        .map(|bytes| NetworkPacket { bytes, endpoint })
        .collect()
}

/// Sends one datagram through quinn-udp, waiting for writability and
/// retrying `WouldBlock` the way quinn's own tokio runtime does. The
/// transmit is either written in full or reported as an error; datagram
/// sends are never partial.
async fn send_datagram(endpoint: &UdpEndpoint, transmit: &Transmit<'_>) -> io::Result<()> {
    loop {
        endpoint.io.writable().await?;
        match endpoint.io.try_io(Interest::WRITABLE, || {
            endpoint.state.try_send((&endpoint.io).into(), transmit)
        }) {
            Ok(()) => return Ok(()),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
            Err(error) => return Err(error),
        }
    }
}

async fn send_network_packets(sockets: &SocketSet, packets: Vec<NetworkPacket>) {
    for packet in packets {
        let Some(socket) = sockets.for_address(packet.endpoint) else {
            continue;
        };

        // Handshake and cookie control traffic must not sit behind a large
        // backlog of paced data packets. Classification is local only; the
        // bytes sent on the wire are unchanged. Early-data datagrams are not
        // handshake-classified here, so they ride the pacer with data.
        let is_control = is_handshake_datagram(&sockets.amnezia, &packet.bytes);
        if !is_control {
            sockets.pacer.wait(packet.endpoint, packet.bytes.len()).await;
        }

        let transmit = Transmit {
            destination: packet.endpoint,
            ecn: None,
            contents: &packet.bytes,
            segment_size: None,
            src_ip: None,
        };
        if let Err(error) = send_datagram(&socket, &transmit).await {
            eprintln!("[awg-rust] UDP send failed: {error}");
            sockets.pacer.on_send_error(packet.endpoint);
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

pub(crate) fn session_id(handle: i32) -> Option<String> {
    find(handle).and_then(|engine| engine.session_id())
}

pub(crate) fn session_metadata(handle: i32) -> Option<Vec<u8>> {
    find(handle).and_then(|engine| engine.session_metadata())
}

pub(crate) fn session_frame(handle: i32) -> Option<Vec<u8>> {
    find(handle).and_then(|engine| engine.session_frame())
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
            early_budget: EARLY_BUDGET,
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
            early_boot_nonce: [0u8; 8],
            early_counter: 0,
            early_gate: None,
            early_attempts: 0,
            early_marks: HashMap::new(),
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
    fn ipv4_and_ipv6_sockets_share_the_selected_listen_port() {
        let ipv4 = bind_udp_socket("0.0.0.0:0".parse().unwrap(), false).unwrap();
        let listen_port = ipv4.local_addr().unwrap().port();
        assert_ne!(listen_port, 0);

        if let Ok(ipv6) = bind_udp_socket(format!("[::]:{listen_port}").parse().unwrap(), true) {
            assert_eq!(ipv6.local_addr().unwrap().port(), listen_port);
        }
    }

    #[test]
    fn quinn_udp_state_round_trips_a_datagram() {
        let sender = bind_udp_socket("127.0.0.1:0".parse().unwrap(), false).unwrap();
        let receiver = bind_udp_socket("127.0.0.1:0".parse().unwrap(), false).unwrap();
        let sender_state = create_udp_state(&sender).unwrap();
        let receiver_state = create_udp_state(&receiver).unwrap();

        let transmit = Transmit {
            destination: receiver.local_addr().unwrap(),
            ecn: None,
            contents: b"quinn-udp datagram",
            segment_size: None,
            src_ip: None,
        };
        let mut sent = false;
        for _ in 0..500 {
            match sender_state.try_send((&sender).into(), &transmit) {
                Ok(()) => {
                    sent = true;
                    break;
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(2));
                }
                Err(error) => panic!("try_send failed: {error}"),
            }
        }
        assert!(sent, "sender socket never became writable");

        let mut buffer = [0u8; 64];
        let mut buffers = [IoSliceMut::new(&mut buffer)];
        let mut metas = [RecvMeta::default()];
        let mut received = None;
        for _ in 0..500 {
            match receiver_state.recv((&receiver).into(), &mut buffers, &mut metas) {
                Ok(count) => {
                    received = Some(count);
                    break;
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(2));
                }
                Err(error) => panic!("recv failed: {error}"),
            }
        }
        assert_eq!(received, Some(1), "receiver socket never became readable");

        let datagram: &[u8] = &buffers[0];
        assert_eq!(&datagram[..metas[0].len], b"quinn-udp datagram");
        assert_eq!(metas[0].addr, sender.local_addr().unwrap());
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn quinn_udp_state_keeps_ip_fragmentation_available() {
        let socket = bind_udp_socket("127.0.0.1:0".parse().unwrap(), false).unwrap();
        create_udp_state(&socket).unwrap();

        let mut value: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: `socket` owns a valid descriptor, `value` and `len` point
        // at live stack slots of the matching types, and the kernel writes at
        // most the announced length into `value`.
        let result = unsafe {
            libc::getsockopt(
                socket.as_raw_fd(),
                libc::IPPROTO_IP,
                libc::IP_MTU_DISCOVER,
                (&mut value as *mut libc::c_int).cast::<libc::c_void>(),
                &mut len,
            )
        };
        assert_eq!(
            result,
            0,
            "getsockopt(IP_MTU_DISCOVER) failed: {}",
            io::Error::last_os_error()
        );
        assert_eq!(value, libc::IP_PMTUDISC_WANT);
    }

    fn unix_now() -> u32 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32
    }

    /// Minimal IPv4 packet with the given source address.
    fn ipv4_inner(source: [u8; 4]) -> Vec<u8> {
        let mut packet = vec![0u8; 20];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&20u16.to_be_bytes());
        packet[9] = 17;
        packet[12..16].copy_from_slice(&source);
        packet
    }

    fn early_test_state(
        local_private: StaticSecret,
        peer_public: PublicKey,
        allowed_ips: Vec<IpPrefix>,
    ) -> Arc<Mutex<EngineState>> {
        let config = Amnezia3Config::default();
        let local_public = PublicKey::from(&local_private);
        let rate_limiter = Arc::new(RateLimiter::new(&local_public, HANDSHAKE_RATE_LIMIT));
        let tunnel = Tunn::new_with_amnezia3(
            local_private.clone(),
            peer_public.clone(),
            None,
            None,
            0,
            Some(Arc::clone(&rate_limiter)),
            config.clone(),
        )
        .unwrap();
        let peer_public_bytes = *peer_public.as_bytes();
        let mut peer_index_by_key = HashMap::new();
        peer_index_by_key.insert(peer_public_bytes, 0);
        Arc::new(Mutex::new(EngineState {
            peers: vec![PeerRuntime {
                public_key: peer_public_bytes,
                endpoint: Some("192.0.2.1:51820".parse().unwrap()),
                allowed_ips,
                amnezia: config.clone(),
                tunnel,
                early_budget: EARLY_BUDGET,
            }],
            routes: Vec::new(),
            peer_index_by_key,
            peer_index_by_tunnel_index: HashMap::new(),
            local_private_key: local_private,
            local_public_key: local_public,
            amnezia: config,
            rate_limiter,
            early_boot_nonce: [7u8; 8],
            early_counter: 0,
            early_gate: None,
            early_attempts: 0,
            early_marks: HashMap::new(),
        }))
    }

    #[test]
    fn early_data_round_trips_between_static_key_pairs() {
        let alice = StaticSecret::random();
        let bob = StaticSecret::random();
        let alice_public = PublicKey::from(&alice);
        let bob_public = PublicKey::from(&bob);

        let inner = ipv4_inner([10, 0, 0, 7]);
        let datagram = early::seal(
            &alice.diffie_hellman(&bob_public).to_bytes(),
            [0x5a; 8],
            3,
            unix_now(),
            &inner,
        );

        // The responder derives the same shared secret from its own key.
        assert_eq!(
            early::open(&bob.diffie_hellman(&alice_public).to_bytes(), &datagram),
            Some(inner.clone())
        );
        // A third party's key opens nothing.
        let eve = StaticSecret::random();
        assert_eq!(
            early::open(&eve.diffie_hellman(&bob_public).to_bytes(), &datagram),
            None
        );
        // Tampering with the ciphertext fails authentication.
        let mut tampered = datagram;
        let last = tampered.len() - 1;
        tampered[last] ^= 0x40;
        assert_eq!(
            early::open(&bob.diffie_hellman(&alice_public).to_bytes(), &tampered),
            None
        );
    }

    #[test]
    fn early_data_requires_a_recent_initiation_and_fresh_timestamp() {
        let local = StaticSecret::random();
        let peer_private = StaticSecret::random();
        let peer_public = PublicKey::from(&peer_private);
        let state = early_test_state(
            local.clone(),
            peer_public.clone(),
            vec![IpPrefix::parse("10.0.0.0/8").unwrap()],
        );
        let seal_key = peer_private.diffie_hellman(&PublicKey::from(&local)).to_bytes();
        let inner = ipv4_inner([10, 0, 0, 7]);
        let datagram = early::seal(&seal_key, [1u8; 8], 0, unix_now(), &inner);

        // Gate closed: no authenticated initiation has been seen yet.
        assert!(try_open_early(&mut state.lock(), &datagram).is_none());

        // A stale gate no longer admits early data.
        {
            let mut locked = state.lock();
            locked.early_gate = Some(Instant::now() - EARLY_GATE_WINDOW - Duration::from_secs(1));
            locked.early_attempts = EARLY_MAX_ATTEMPTS;
        }
        assert!(try_open_early(&mut state.lock(), &datagram).is_none());

        // Fresh gate, but the timestamp is outside the accepted window.
        {
            let mut locked = state.lock();
            locked.early_gate = Some(Instant::now());
            locked.early_attempts = EARLY_MAX_ATTEMPTS;
        }
        let stale = early::seal(
            &seal_key,
            [1u8; 8],
            1,
            unix_now() - EARLY_TS_PAST as u32 - 10,
            &inner,
        );
        assert!(try_open_early(&mut state.lock(), &stale).is_none());
        let future = early::seal(
            &seal_key,
            [1u8; 8],
            2,
            unix_now() + EARLY_TS_FUTURE as u32 + 10,
            &inner,
        );
        assert!(try_open_early(&mut state.lock(), &future).is_none());

        // The attempt budget bounds decryption work per gate window.
        state.lock().early_attempts = 0;
        assert!(try_open_early(&mut state.lock(), &datagram).is_none());

        // Fresh gate, timestamp, and budget: delivered exactly once.
        state.lock().early_attempts = EARLY_MAX_ATTEMPTS;
        assert_eq!(try_open_early(&mut state.lock(), &datagram), Some(inner.clone()));
        // A replayed datagram is not delivered twice.
        assert!(try_open_early(&mut state.lock(), &datagram).is_none());
    }

    #[test]
    fn early_data_honors_allowed_ips_and_drops_duplicate_flushes() {
        let local = StaticSecret::random();
        let peer_private = StaticSecret::random();
        let peer_public = PublicKey::from(&peer_private);
        let state = early_test_state(
            local.clone(),
            peer_public,
            vec![IpPrefix::parse("10.0.0.0/8").unwrap()],
        );
        let seal_key = peer_private
            .diffie_hellman(&PublicKey::from(&local))
            .to_bytes();
        {
            let mut locked = state.lock();
            locked.early_gate = Some(Instant::now());
            locked.early_attempts = EARLY_MAX_ATTEMPTS;
        }

        // Inner source outside the peer's allowed IPs: rejected.
        let foreign = early::seal(
            &seal_key,
            [2u8; 8],
            0,
            unix_now(),
            &ipv4_inner([192, 168, 1, 1]),
        );
        assert!(try_open_early(&mut state.lock(), &foreign).is_none());

        // Inner source inside allowed IPs: delivered once. The transport copy
        // of the same bytes (awgtun's post-handshake flush of the queued
        // original) must then be dropped instead of injected twice.
        let inner = ipv4_inner([10, 1, 2, 3]);
        let datagram = early::seal(&seal_key, [2u8; 8], 1, unix_now(), &inner);
        assert_eq!(
            try_open_early(&mut state.lock(), &datagram),
            Some(inner.clone())
        );
        assert!(take_early_mark(&mut state.lock().early_marks, &inner));
        assert!(!take_early_mark(&mut state.lock().early_marks, &inner));
    }

    #[test]
    fn early_data_budget_caps_the_initial_flight() {
        let local = StaticSecret::random();
        let peer_public = PublicKey::from(&StaticSecret::random());
        let state = early_test_state(local, peer_public, Vec::new());
        state.lock().routes.push(Route {
            peer_index: 0,
            prefix: IpPrefix::parse("10.0.0.0/8").unwrap(),
        });

        // IPv4 packet addressed into the peer's route.
        let mut packet = vec![0u8; 20];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&20u16.to_be_bytes());
        packet[9] = 17;
        packet[16..20].copy_from_slice(&[10, 1, 2, 3]);

        let config = state.lock().amnezia.clone();
        let mut output = vec![0u8; 1500];
        let mut early_count = 0usize;
        let mut initiation_count = 0usize;
        for _ in 0..(EARLY_BUDGET + 4) {
            for sent in encapsulate_packet(&state, &packet, &mut output) {
                if sent.bytes.first() == Some(&early::EARLY_TYPE) {
                    early_count += 1;
                }
                if is_handshake_datagram(&config, &sent.bytes) {
                    initiation_count += 1;
                }
            }
        }
        // One initiation, then at most EARLY_BUDGET early-data datagrams; the
        // queued originals stay queued for awgtun's normal flush.
        assert_eq!(early_count, EARLY_BUDGET as usize);
        assert_eq!(initiation_count, 1);

        // Empty keepalives never ride early data.
        assert!(encapsulate_packet(&state, &[], &mut output).is_empty());
    }
}
