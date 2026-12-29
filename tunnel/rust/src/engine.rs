use crate::config::{parse_userspace_config, select_route, IpPrefix, Route};
use crate::hydra::HydraEndpoint;
use crate::wpack::{packet_source_address, WpackDecoder, WpackEncoder};
use crate::pacing::{PacingFeed, RawPacingSample};
use crate::rpc::SessionRpcServer;
use crate::titanium::TitaniumPacer;
use crate::session::SessionMetadata;
use awgtun::amnezia::{Amnezia3Config, FastRandom, RandomSource};
use awgtun::noise::handshake::parse_handshake_anon;
use awgtun::noise::rate_limiter::RateLimiter;
use awgtun::noise::{Packet, PacketClassifier, Tunn, TunnResult};
use awgtun::x25519::{PublicKey, StaticSecret};
use bytes::{Bytes, BytesMut};
use parking_lot::Mutex;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket as StdUdpSocket};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::unix::AsyncFd;
use tokio::io::Interest;
use tokio::net::UdpSocket;
use tokio::runtime::{Builder as RuntimeBuilder, Runtime};
use tokio::sync::{oneshot, watch, Mutex as AsyncMutex};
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
/// TUN packets opportunistically pulled (non-blocking) into one HYDRA
/// coalescing round. This never waits, so it cannot add latency.
const HYDRA_TUN_BURST: usize = 32;

struct PeerRuntime {
    public_key: [u8; 32],
    endpoint: Option<SocketAddr>,
    allowed_ips: Vec<IpPrefix>,
    amnezia: Amnezia3Config,
    tunnel: Tunn,
    /// HYDRA multiplexer/demultiplexer for this peer (only exercised when
    /// `EngineState::hydra_enabled`), and its WPACK codec pair. They are
    /// constructed unconditionally so peer setup has one shape; with
    /// HYDRA off they simply never see a packet.
    hydra: HydraEndpoint,
    wpack_tx: WpackEncoder,
    wpack_rx: WpackDecoder,
}

struct EngineState {
    /// HYDRA enabled (explicitly, or implied by WPACK): TUN payload is
    /// multiplexed into HYDRA datagrams inside WG transport packets.
    hydra_enabled: bool,
    wpack_enabled: bool,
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
    // ConnectRPC listener shares this state and is stopped with the session.
    session: Arc<Mutex<Option<SessionMetadata>>>,
    rpc_server: Mutex<Option<SessionRpcServer>>,
    rpc_port: AtomicI32,
    config_sha3_256: [u8; 32],
    // Latest raw awgtun counters: published lock-free by the engine timer,
    // read in-process by Titanium and, for the Android UI, by the read-only
    // GetPeerPacingStats handler.
    pacing_feed: Arc<PacingFeed>,
}

impl EngineRecord {
    fn new(tun_fd: OwnedFd, userspace_config: &str) -> Result<Self, String> {
        let mut parsed = parse_userspace_config(userspace_config)?;
        let config_sha3_256 = parsed.config_sha3_256;
        let private_key = StaticSecret::from(parsed.private_key);
        parsed.private_key.zeroize();
        validate_buffer_requirements(&parsed.amnezia)?;
        set_nonblocking(tun_fd.as_raw_fd()).map_err(|_| "unable to prepare TUN descriptor".to_owned())?;

        let local_public_key = PublicKey::from(&private_key);
        let rate_limiter = Arc::new(RateLimiter::new(&local_public_key, HANDSHAKE_RATE_LIMIT));
        let interface_amnezia = parsed.amnezia.clone();
        let hydra_enabled = parsed.hydra || parsed.wpack;
        let wpack_enabled = parsed.wpack;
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
                amnezia: peer_amnezia.clone(),
                tunnel,
                hydra: HydraEndpoint::new(
                    getrandom::u32().unwrap_or(0x2545_f491),
                    hydra_datagram_budget(&peer_amnezia),
                    wpack_enabled,
                ),
                wpack_tx: WpackEncoder::new(),
                wpack_rx: WpackDecoder::new(),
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
                hydra_enabled,
                wpack_enabled,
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
            session: Arc::new(Mutex::new(None)),
            rpc_server: Mutex::new(None),
            rpc_port: AtomicI32::new(-1),
            config_sha3_256,
            pacing_feed: Arc::new(PacingFeed::new()),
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
        *self.session.lock() =
            Some(SessionMetadata::new(peer_count, self.config_sha3_256));

        let runtime = match RuntimeBuilder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
        {
            Ok(runtime) => runtime,
            Err(_) => {
                self.session.lock().take();
                return false;
            }
        };

        // Bind the session RPC listener before spawning the engine. The
        // listener is the external (Android UI) view of the session; Titanium
        // no longer polls it - it reads the same lock-free feed in-process, so
        // an idle or busy listener cannot disturb pacing. The port is only
        // published once startup succeeds.
        let rpc_server = match runtime.block_on(SessionRpcServer::bind(
            Arc::clone(&self.session),
            Arc::clone(&self.pacing_feed),
        )) {
            Ok(server) => server,
            Err(error) => {
                eprintln!("[awg-rust] failed to start the session RPC server: {error}");
                runtime.shutdown_timeout(Duration::from_secs(2));
                self.session.lock().take();
                return false;
            }
        };
        let (stop, receiver) = watch::channel(false);
        let (startup_tx, startup_rx) = oneshot::channel();
        let task = runtime.spawn(run_engine(
            Arc::clone(&self.state),
            tun_fd,
            udp4,
            udp6,
            receiver,
            Arc::clone(&self.pacing_feed),
            startup_tx,
        ));

        match runtime.block_on(startup_rx) {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                eprintln!("[awg-rust] failed to start tunnel engine: {error}");
                runtime.block_on(rpc_server.shutdown());
                let _ = runtime.block_on(task);
                runtime.shutdown_timeout(Duration::from_secs(2));
                self.session.lock().take();
                return false;
            }
            Err(error) => {
                eprintln!("[awg-rust] tunnel engine exited during startup: {error}");
                runtime.block_on(rpc_server.shutdown());
                let _ = runtime.block_on(task);
                runtime.shutdown_timeout(Duration::from_secs(2));
                self.session.lock().take();
                return false;
            }
        }
        self.rpc_port
            .store(i32::from(rpc_server.port()), Ordering::Release);
        *self.rpc_server.lock() = Some(rpc_server);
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

        let rpc_server = self.rpc_server.lock().take();
        let runtime = self.runtime.lock().take();
        let task = self.task.lock().take();
        if let Some(runtime) = runtime {
            if let Some(rpc_server) = rpc_server {
                runtime.block_on(rpc_server.shutdown());
            }
            if let Some(task) = task {
                let _ = runtime.block_on(task);
            }
            runtime.shutdown_timeout(Duration::from_secs(2));
        }

        self.rpc_port.store(-1, Ordering::Release);
        self.session.lock().take();
        self.started.store(false, Ordering::Release);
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

    fn session_rpc_port(&self) -> i32 {
        if self.started.load(Ordering::Acquire) {
            self.rpc_port.load(Ordering::Acquire)
        } else {
            -1
        }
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

/// Largest plaintext HYDRA datagram for a peer: the interface MTU minus
/// WireGuard transport header/tag, S4 padding headroom and the outer
/// UDP/IP headers, clamped to a sane range. Smaller datagrams fragment
/// at the HYDRA layer; larger ones would fragment at the IP layer.
fn hydra_datagram_budget(amnezia: &Amnezia3Config) -> usize {
    let mtu = if amnezia.mtu == 0 {
        1280
    } else {
        amnezia.mtu as usize
    };
    mtu.saturating_sub(96).clamp(256, 9000)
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

fn register_tun(fd: OwnedFd) -> io::Result<AsyncFd<OwnedFd>> {
    // SAFETY: OwnedFd holds the detached Android TUN descriptor. It remains
    // the sole owner and is moved into AsyncFd, so the registered descriptor
    // stays valid and unchanged until Tokio deregisters it.
    unsafe { AsyncFd::register(fd) }.map_err(io::Error::from)
}

#[derive(Clone)]
struct SocketSet {
    v4: Arc<UdpSocket>,
    v6: Option<Arc<UdpSocket>>,
    amnezia: Amnezia3Config,
    hydra_enabled: bool,
    titanium: Arc<TitaniumPacer>,
    // Lock-free counters the engine timer publishes and Titanium folds into
    // its controllers on the same tick.
    pacing_feed: Arc<PacingFeed>,
}

impl SocketSet {
    fn for_address(&self, address: SocketAddr) -> Option<Arc<UdpSocket>> {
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
    pacing_feed: Arc<PacingFeed>,
    startup: oneshot::Sender<Result<(), String>>,
) {
    let tun = match register_tun(tun_fd) {
        Ok(tun) => Arc::new(tun),
        Err(error) => {
            let message = format!("failed to register TUN descriptor: {error}");
            eprintln!("[awg-rust] {message}");
            let _ = startup.send(Err(message));
            return;
        }
    };

    let udp4 = match UdpSocket::from_std(udp4_std) {
        Ok(socket) => Arc::new(socket),
        Err(error) => {
            let message = format!("failed to register IPv4 UDP socket: {error}");
            eprintln!("[awg-rust] {message}");
            let _ = startup.send(Err(message));
            return;
        }
    };
    let udp6 = match udp6_std.map(UdpSocket::from_std).transpose() {
        Ok(socket) => socket.map(Arc::new),
        Err(error) => {
            let message = format!("failed to register IPv6 UDP socket: {error}");
            eprintln!("[awg-rust] {message}");
            let _ = startup.send(Err(message));
            return;
        }
    };

    let (amnezia, hydra_enabled) = {
        let state = state.lock();
        (state.amnezia.clone(), state.hydra_enabled)
    };
    let sockets = SocketSet {
        v4: udp4,
        v6: udp6,
        amnezia,
        hydra_enabled,
        titanium: Arc::new(TitaniumPacer::new()),
        pacing_feed,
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
            BytesMut::with_capacity(MAX_PACKET_SIZE),
        ));
    }
    tasks.spawn(tunnel_timers(
        Arc::clone(&state),
        sockets.clone(),
        BytesMut::with_capacity(MAX_PACKET_SIZE),
    ));

    // Exactly one of these two events ends the tunnel: the stop signal, or a
    // data-path task finishing (or panicking) on its own. Both paths fall
    // through to the teardown below, so this is a single wait, not a loop.
    tokio::select! {
        _ = stop.changed() => {}
        result = tasks.join_next() => {
            match result {
                Some(Ok(Ok(()))) => {}
                Some(Ok(Err(error))) => {
                    eprintln!("[awg-rust] tunnel task stopped: {error}");
                }
                Some(Err(error)) => {
                    eprintln!("[awg-rust] tunnel task panicked: {error}");
                }
                None => {}
            }
        }
    }

    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
}

async fn tun_to_network(
    tun: Arc<AsyncFd<OwnedFd>>,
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

        let packets = if sockets.hydra_enabled {
            // Queue the packet on its flow's HYDRA stream, then pull the
            // rest of an already-queued TUN burst into the same coalescing
            // round (non-blocking: a lone packet still leaves at once).
            // drain_hydra_packets packs the queued messages into as few
            // datagrams as the MTU budget allows.
            push_hydra_packet(&state, &input[..read]);
            for _ in 0..HYDRA_TUN_BURST {
                match try_read_tun_packet(&tun, &mut input[..])? {
                    Some(0) | None => break,
                    Some(burst_read) => push_hydra_packet(&state, &input[..burst_read]),
                }
            }
            drain_hydra_packets(&state, &mut output[..])
        } else {
            encapsulate_packet(&state, &input[..read], &mut output[..])
        };

        send_network_packets(&sockets, packets).await;
    }
}

async fn network_to_tun(
    socket: Arc<UdpSocket>,
    sockets: SocketSet,
    tun: Arc<AsyncFd<OwnedFd>>,
    state: Arc<Mutex<EngineState>>,
    tun_write_lock: Arc<AsyncMutex<()>>,
    mut input: BytesMut,
    mut output: BytesMut,
) -> io::Result<()> {
    input.resize(MAX_PACKET_SIZE, 0);
    output.resize(MAX_PACKET_SIZE, 0);

    loop {
        let (read, source) = socket.recv_from(&mut input[..]).await?;
        let actions = decapsulate_packet(&state, source, &input[..read], &mut output[..]);

        if !actions.tunnel.is_empty() {
            // An authenticated peer datagram arrived. Titanium pairs it with
            // the last datagram it handed to the socket for that endpoint to
            // sample the round trip, so RTT feedback no longer waits for the
            // next handshake (which may be minutes away).
            sockets.titanium.on_inbound(source, Instant::now());
        }

        send_network_packets(&sockets, actions.network).await;

        if sockets.hydra_enabled {
            // Window advertisements earned by consuming inbound DATA ride
            // the next outbound datagram; an otherwise idle tunnel would
            // strand the peer's send window, so drain control now.
            let control = drain_hydra_packets(&state, &mut output[..]);
            send_network_packets(&sockets, control).await;
        }

        for packet in actions.tunnel {
            write_tun_packet(&tun, &tun_write_lock, &packet).await?;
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
        let now = Instant::now();
        sockets.titanium.tick(now);
        let mut packets = update_timers(&state, &sockets, &mut output[..]);
        if sockets.hydra_enabled {
            packets.extend(drain_hydra_packets(&state, &mut output[..]));
        }
        send_network_packets(&sockets, packets).await;

        // Titanium's feedback is the lock-free feed update_timers just
        // published: reading it costs a handful of atomic loads in this same
        // task, with no HTTP request, protobuf round trip or task wakeup.
        sockets.titanium.pump(&sockets.pacing_feed, Instant::now());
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

/// Non-blocking variant of [`read_tun_packet`], used only by the HYDRA path
/// in `tun_to_network` to collect the rest of a burst that has already
/// arrived into the same coalescing round. `Ok(None)` means the TUN has
/// nothing more queued right now; this never waits.
fn try_read_tun_packet(tun: &AsyncFd<OwnedFd>, output: &mut [u8]) -> io::Result<Option<usize>> {
    let read = tun.try_io(Interest::READABLE, |inner| {
        // SAFETY: `inner` owns the TUN descriptor for the duration of the call
        // and `output` is a live buffer of the advertised length.
        let result = unsafe {
            libc::read(
                inner.as_raw_fd(),
                output.as_mut_ptr().cast(),
                output.len(),
            )
        };
        if result < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(result as usize)
        }
    });
    match read {
        Ok(read) => Ok(Some(read)),
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(None),
        Err(error) => Err(error),
    }
}

async fn write_tun_packet(
    tun: &AsyncFd<OwnedFd>,
    write_lock: &AsyncMutex<()>,
    packet: &[u8],
) -> io::Result<()> {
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
            network_packets(endpoint, queued)
        }
        _ => Vec::new(),
    }
}

/// Queue one TUN packet onto its flow's HYDRA stream (WPACK-compressing it
/// first when enabled). Routing uses the real IP destination, before any
/// compression. The message leaves only when `drain_hydra_packets` runs —
/// possibly dropping here if the stream/queue is out of credit.
fn push_hydra_packet(state: &Arc<Mutex<EngineState>>, packet: &[u8]) {
    let Some(destination) = Tunn::dst_address(packet) else {
        return;
    };
    let mut state = state.lock();
    let wpack_enabled = state.wpack_enabled;
    let Some(peer_index) = select_route(&state.routes, destination) else {
        return;
    };
    let peer = &mut state.peers[peer_index];
    let payload = if wpack_enabled {
        peer.wpack_tx.encode(packet)
    } else {
        packet.to_vec()
    };
    let (stream_id, _priority) = peer.hydra.stream_for_packet(packet);
    peer.hydra.push_message(stream_id, payload);
}

/// Turn every queued HYDRA datagram of every peer into WireGuard network
/// packets: one `Tunn::encapsulate` per datagram. Control packets the
/// tunnel emits instead of a transport packet (handshake initiation while
/// a datagram waits for a session) ride along exactly as on the legacy
/// path, via the drained peer queue.
fn drain_hydra_packets(
    state: &Arc<Mutex<EngineState>>,
    output: &mut [u8],
) -> Vec<NetworkPacket> {
    let mut state = state.lock();
    let mut packets = Vec::new();
    for peer in &mut state.peers {
        for datagram in peer.hydra.drain_datagrams() {
            if let TunnResult::WriteToNetwork(bytes) = peer.tunnel.encapsulate(&datagram, output)
            {
                let packet = Bytes::copy_from_slice(bytes);
                let mut queued = drain_peer_queue(&mut peer.tunnel);
                queued.push(packet);
                packets.extend(network_packets(peer.endpoint, queued));
            }
        }
    }
    packets
}

/// Demultiplex one decrypted transport payload back to TUN IP packets:
/// HYDRA reassembly first, WPACK decoding second, then the AllowedIPs
/// check on the *real* source (the address `Tunn` reports for a HYDRA
/// datagram is its shim header, not a peer address).
fn hydra_tunnel_packets(
    peer: &mut PeerRuntime,
    datagram: &[u8],
    wpack_enabled: bool,
) -> Vec<Bytes> {
    let mut packets = Vec::new();
    for message in peer.hydra.feed_datagram(datagram) {
        let ip_packet = if wpack_enabled {
            peer.wpack_rx.decode(&message.data)
        } else {
            Some(message.data)
        };
        if let Some(ip_packet) = ip_packet {
            if packet_source_address(&ip_packet)
                .is_some_and(|source| source_is_allowed(&peer.allowed_ips, source))
            {
                packets.push(Bytes::from(ip_packet));
            }
        }
    }
    packets
}

fn decapsulate_packet(
    state: &Arc<Mutex<EngineState>>,
    source: SocketAddr,
    packet: &[u8],
    output: &mut [u8],
) -> PacketActions {
    let mut state = state.lock();
    let hydra_enabled = state.hydra_enabled;
    let wpack_enabled = state.wpack_enabled;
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
                if hydra_enabled {
                    tunnel_packets
                        .extend(hydra_tunnel_packets(peer, bytes, wpack_enabled));
                } else if source_is_allowed(&peer.allowed_ips, IpAddr::V4(source_ip)) {
                    tunnel_packets.push(Bytes::copy_from_slice(bytes));
                }
                break;
            }
            TunnResult::WriteToTunnelV6(bytes, source_ip) => {
                accepted = true;
                authenticated = true;
                if hydra_enabled {
                    tunnel_packets
                        .extend(hydra_tunnel_packets(peer, bytes, wpack_enabled));
                } else if source_is_allowed(&peer.allowed_ips, IpAddr::V6(source_ip)) {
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
    let mut pacing_samples = Vec::with_capacity(state.peers.len());

    for peer in &mut state.peers {
        let endpoint = peer.endpoint;
        // awgtun exposes handshake RTT, downstream loss, and received-byte
        // counters. They provide pacing feedback without inventing UDP ACKs
        // or changing the AmneziaWG wire format. Publishing them into the
        // lock-free feed is what Titanium reads on this same tick, and it is
        // also what the external GetPeerPacingStats view reports.
        let (_, _, rx_bytes, loss, rtt) = peer.tunnel.stats();
        if let Some(endpoint) = endpoint {
            pacing_samples.push(RawPacingSample {
                public_key: peer.public_key,
                endpoint,
                rx_bytes: rx_bytes as u64,
                loss,
                rtt_ms: rtt,
            });
        }
        if let TunnResult::WriteToNetwork(packet) = peer.tunnel.update_timers(output) {
            let packet = Bytes::copy_from_slice(packet);
            let mut queued = drain_peer_queue(&mut peer.tunnel);
            queued.push(packet);
            packets.extend(network_packets(endpoint, queued));
        }
    }

    sockets.pacing_feed.publish(&pacing_samples);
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

/// Handshake and cookie control traffic must not sit behind a backlog of
/// paced data datagrams, and it is never paced. Classification is local
/// only; the bytes sent on the wire are unchanged.
fn is_control_packet(amnezia: &Amnezia3Config, bytes: &[u8]) -> bool {
    PacketClassifier::from_config(amnezia)
        .classify(bytes)
        .is_some_and(|classified| {
            matches!(
                classified.msg_size,
                Some(HANDSHAKE_INIT_SIZE) | Some(HANDSHAKE_RESPONSE_SIZE) | Some(COOKIE_REPLY_SIZE)
            )
        })
}

/// Send every datagram the engine produced, one `send_to` each.
///
/// There is deliberately no syscall-level batching here any more:
/// coalescing already happened where it pays twice — HYDRA packs whole
/// TUN bursts into single datagrams *before* WireGuard encryption, so
/// one syscall per datagram is no longer the bottleneck the old batched
/// path existed to remove, and per-datagram sends keep the Titanium
/// pacing wait attached to exactly the packet it delayed. Control
/// packets bypass the pacer (see `is_control_packet`).
async fn send_network_packets(sockets: &SocketSet, packets: Vec<NetworkPacket>) {
    for packet in packets {
        if is_control_packet(&sockets.amnezia, &packet.bytes) {
            if let Some(socket) = sockets.for_address(packet.endpoint) {
                send_single(&socket, &packet, &sockets.titanium).await;
            }
            continue;
        }

        let delay = sockets
            .titanium
            .reserve(packet.endpoint, packet.bytes.len(), Instant::now());
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        if let Some(socket) = sockets.for_address(packet.endpoint) {
            send_single(&socket, &packet, &sockets.titanium).await;
        }
    }
}

/// Send one datagram through the ordinary per-datagram path, waiting for
/// the socket when necessary.
async fn send_single(socket: &UdpSocket, packet: &NetworkPacket, titanium: &TitaniumPacer) {
    match socket.send_to(&packet.bytes, packet.endpoint).await {
        Ok(written) if written == packet.bytes.len() => {
            titanium.on_send(packet.endpoint, Instant::now());
        }
        Ok(_) => {
            eprintln!("[awg-rust] UDP socket accepted a partial datagram");
            titanium.on_send_error(packet.endpoint);
        }
        Err(error) => {
            eprintln!("[awg-rust] UDP send failed: {error}");
            titanium.on_send_error(packet.endpoint);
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

pub(crate) fn session_rpc_port(handle: i32) -> i32 {
    find(handle).map_or(-1, |engine| engine.session_rpc_port())
}

fn find(handle: i32) -> Option<Arc<EngineRecord>> {
    engine_registry().lock().get(&handle).cloned()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The per-datagram send path must deliver every packet, in order, to
    /// the address it names — including several distinct peers in one call.
    /// (Coalescing is HYDRA's job now; the socket path sends one by one.)
    #[test]
    fn send_network_packets_delivers_every_datagram_to_its_endpoint() {
        let runtime = RuntimeBuilder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let second = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let sockets = SocketSet {
                v4: Arc::new(sender),
                v6: None,
                amnezia: Amnezia3Config::default(),
                hydra_enabled: false,
                titanium: Arc::new(TitaniumPacer::new()),
                pacing_feed: Arc::new(PacingFeed::new()),
            };
            let first_endpoint = first.local_addr().unwrap();
            let second_endpoint = second.local_addr().unwrap();

            let packets: Vec<NetworkPacket> = vec![
                NetworkPacket {
                    bytes: Bytes::from_static(b"one"),
                    endpoint: first_endpoint,
                },
                NetworkPacket {
                    bytes: Bytes::from_static(b"two"),
                    endpoint: second_endpoint,
                },
                NetworkPacket {
                    bytes: Bytes::from_static(b"three"),
                    endpoint: first_endpoint,
                },
                NetworkPacket {
                    bytes: Bytes::from_static(b"four"),
                    endpoint: second_endpoint,
                },
            ];
            send_network_packets(&sockets, packets).await;

            let mut buffer = [0u8; 64];
            for expected in [b"one".as_slice(), b"three".as_slice()] {
                let (read, source) = first.recv_from(&mut buffer).await.unwrap();
                assert_eq!(source, sockets.v4.local_addr().unwrap());
                assert_eq!(&buffer[..read], expected);
            }
            for expected in [b"two".as_slice(), b"four".as_slice()] {
                let (read, source) = second.recv_from(&mut buffer).await.unwrap();
                assert_eq!(source, sockets.v4.local_addr().unwrap());
                assert_eq!(&buffer[..read], expected);
            }
        });
    }

    #[test]
    fn send_single_delivers_datagram() {
        let runtime = RuntimeBuilder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let endpoint = receiver.local_addr().unwrap();
            let packet = NetworkPacket {
                bytes: Bytes::from_static(b"solo"),
                endpoint,
            };
            let titanium = TitaniumPacer::new();

            send_single(&sender, &packet, &titanium).await;

            let mut buffer = [0u8; 16];
            let (read, _) = receiver.recv_from(&mut buffer).await.unwrap();
            assert_eq!(&buffer[..read], b"solo");
        });
    }

    /// End to end: two engine states (client + responder) handshake, then a
    /// TUN packet pushed through WPACK + HYDRA on one side must come back
    /// out of `decapsulate_packet` on the other side byte-for-byte, in both
    /// directions. This exercises the awgtun IPv4-shim acceptance of HYDRA
    /// datagrams, the demultiplexer, WPACK decoding and the post-decode
    /// AllowedIPs check together.
    #[test]
    fn hydra_wpack_stack_roundtrips_ip_packets_between_engine_peers() {
        use crate::wpack::internet_checksum;

        fn udp_ip(
            src: [u8; 4],
            dst: [u8; 4],
            sport: u16,
            dport: u16,
            payload: &[u8],
        ) -> Vec<u8> {
            let mut packet = vec![0u8; 28 + payload.len()];
            packet[0] = 0x45;
            let total_len = packet.len() as u16;
            packet[2..4].copy_from_slice(&total_len.to_be_bytes());
            packet[8] = 64;
            packet[9] = 17;
            packet[12..16].copy_from_slice(&src);
            packet[16..20].copy_from_slice(&dst);
            packet[20..22].copy_from_slice(&sport.to_be_bytes());
            packet[22..24].copy_from_slice(&dport.to_be_bytes());
            packet[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
            packet[28..].copy_from_slice(payload);
            let checksum = internet_checksum(&packet[..20]);
            packet[10..12].copy_from_slice(&checksum.to_be_bytes());
            let mut pseudo = Vec::new();
            pseudo.extend_from_slice(&src);
            pseudo.extend_from_slice(&dst);
            pseudo.extend_from_slice(&[0, 17]);
            pseudo.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
            pseudo.extend_from_slice(&packet[20..]);
            let checksum = internet_checksum(&pseudo);
            packet[26..28].copy_from_slice(&checksum.to_be_bytes());
            packet
        }

        fn make_state(
            local_private: StaticSecret,
            peer_public: PublicKey,
            local_index: u32,
            endpoint: SocketAddr,
            allowed: &str,
        ) -> Arc<Mutex<EngineState>> {
            let local_public = PublicKey::from(&local_private);
            let local_private_key = local_private.clone();
            let rate_limiter = Arc::new(RateLimiter::new(&local_public, HANDSHAKE_RATE_LIMIT));
            let tunnel = Tunn::new_with_amnezia3(
                local_private,
                peer_public,
                None,
                None,
                local_index,
                Some(Arc::clone(&rate_limiter)),
                Amnezia3Config::default(),
            )
            .unwrap();
            let prefix = IpPrefix::parse(allowed).unwrap();
            Arc::new(Mutex::new(EngineState {
                hydra_enabled: true,
                wpack_enabled: true,
                peers: vec![PeerRuntime {
                    public_key: *peer_public.as_bytes(),
                    endpoint: Some(endpoint),
                    allowed_ips: vec![prefix],
                    amnezia: Amnezia3Config::default(),
                    tunnel,
                    hydra: HydraEndpoint::new(0x1000 + local_index, 1200, true),
                    wpack_tx: WpackEncoder::new(),
                    wpack_rx: WpackDecoder::new(),
                }],
                routes: vec![Route {
                    peer_index: 0,
                    prefix,
                }],
                peer_index_by_key: HashMap::from([(*peer_public.as_bytes(), 0)]),
                peer_index_by_tunnel_index: HashMap::from([(local_index, 0)]),
                local_private_key,
                local_public_key: local_public,
                amnezia: Amnezia3Config::default(),
                rate_limiter,
            }))
        }

        let a_private = StaticSecret::random();
        let a_public = PublicKey::from(&a_private);
        let b_private = StaticSecret::random();
        let b_public = PublicKey::from(&b_private);
        let endpoint_a: SocketAddr = "192.0.2.1:51820".parse().unwrap();
        let endpoint_b: SocketAddr = "192.0.2.2:51820".parse().unwrap();
        let state_a = make_state(a_private.clone(), b_public, 7, endpoint_b, "10.0.0.0/8");
        let state_b = make_state(b_private, a_public, 9, endpoint_a, "10.0.0.0/8");

        let mut out_a = vec![0u8; MAX_PACKET_SIZE];
        let mut out_b = vec![0u8; MAX_PACKET_SIZE];

        // Handshake: A initiates, B responds, A consumes the response.
        let initiation = {
            let mut state = state_a.lock();
            match state.peers[0]
                .tunnel
                .format_handshake_initiation(&mut out_a, false)
            {
                TunnResult::WriteToNetwork(packet) => packet.to_vec(),
                other => panic!("expected handshake initiation, got {other:?}"),
            }
        };
        let response_actions = decapsulate_packet(&state_b, endpoint_a, &initiation, &mut out_b);
        assert_eq!(response_actions.network.len(), 1, "B must answer the handshake");
        let response = response_actions.network[0].bytes.clone();
        let _ = decapsulate_packet(&state_a, endpoint_b, &response, &mut out_a);

        // A -> B over HYDRA+WPACK.
        let ip_ab = udp_ip([10, 0, 0, 2], [10, 0, 0, 1], 51_000, 443, b"hello b packet........");
        push_hydra_packet(&state_a, &ip_ab);
        let packets = drain_hydra_packets(&state_a, &mut out_a);
        assert!(!packets.is_empty(), "A must emit transport datagrams");
        let mut tunnel_bytes = Vec::new();
        for packet in &packets {
            let actions = decapsulate_packet(&state_b, endpoint_a, &packet.bytes, &mut out_b);
            tunnel_bytes.extend(actions.tunnel);
        }
        assert_eq!(tunnel_bytes, vec![Bytes::from(ip_ab)]);

        // B -> A over the same stack (independent stream/table direction).
        let ip_ba = udp_ip([10, 0, 0, 1], [10, 0, 0, 2], 443, 51_000, b"hello a packet, too.");
        push_hydra_packet(&state_b, &ip_ba);
        let packets = drain_hydra_packets(&state_b, &mut out_b);
        assert!(!packets.is_empty(), "B must emit transport datagrams");
        let mut tunnel_bytes = Vec::new();
        for packet in &packets {
            let actions = decapsulate_packet(&state_a, endpoint_b, &packet.bytes, &mut out_a);
            tunnel_bytes.extend(actions.tunnel);
        }
        assert_eq!(tunnel_bytes, vec![Bytes::from(ip_ba)]);
    }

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
            local_public,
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
            peer_public,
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
            local_public,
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
            hydra: HydraEndpoint::new(0x7777, 1200, false),
            wpack_tx: WpackEncoder::new(),
            wpack_rx: WpackDecoder::new(),
        };
        let mut peer_index_by_key = HashMap::new();
        peer_index_by_key.insert(*peer_public.as_bytes(), 0);
        let state = Arc::new(Mutex::new(EngineState {
            hydra_enabled: false,
            wpack_enabled: false,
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
    fn ipv4_and_ipv6_sockets_share_the_selected_listen_port() {
        let ipv4 = bind_udp_socket("0.0.0.0:0".parse().unwrap(), false).unwrap();
        let listen_port = ipv4.local_addr().unwrap().port();
        assert_ne!(listen_port, 0);

        if let Ok(ipv6) = bind_udp_socket(format!("[::]:{listen_port}").parse().unwrap(), true) {
            assert_eq!(ipv6.local_addr().unwrap().port(), listen_port);
        }
    }
}
