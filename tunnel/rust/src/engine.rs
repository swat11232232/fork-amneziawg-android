use crate::config::{parse_userspace_config, select_route, IpPrefix, Route};
use crate::congestion::UdpPacer;
use crate::quic_mimic::{QuicMimicry, adapt_transport_padding};
use crate::rpc::SessionRpcServer;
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
// Bounded egress queue capacities (see Egress). Control traffic gets its
// own queue so handshake/cookie datagrams are never dropped behind a full
// data backlog or delayed by bulk pacing debt.
const EGRESS_CONTROL_CAPACITY: usize = 1024;
const EGRESS_DATA_CAPACITY: usize = 4096;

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
            // Sender-only QUIC-mimicry padding adaptation on this client
            // copy of the config; S1-S4/H1-H4 stay untouched (see
            // quic_mimic::adapt_transport_padding).
            adapt_transport_padding(&mut amnezia);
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
            session: Arc::new(Mutex::new(None)),
            rpc_server: Mutex::new(None),
            rpc_port: AtomicI32::new(-1),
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
        let mimicry_config = self.state.lock().amnezia.clone();
        *self.session.lock() = Some(SessionMetadata::new(peer_count));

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
        let (stop, receiver) = watch::channel(false);
        let (startup_tx, startup_rx) = oneshot::channel();
        let task = runtime.spawn(run_engine(
            Arc::clone(&self.state),
            tun_fd,
            udp4,
            udp6,
            receiver,
            startup_tx,
            mimicry_config,
        ));

        match runtime.block_on(startup_rx) {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                eprintln!("[awg-rust] failed to start tunnel engine: {error}");
                let _ = runtime.block_on(task);
                runtime.shutdown_timeout(Duration::from_secs(2));
                self.session.lock().take();
                return false;
            }
            Err(error) => {
                eprintln!("[awg-rust] tunnel engine exited during startup: {error}");
                let _ = runtime.block_on(task);
                runtime.shutdown_timeout(Duration::from_secs(2));
                self.session.lock().take();
                return false;
            }
        }

        let rpc_server = match runtime.block_on(SessionRpcServer::bind(Arc::clone(&self.session))) {
            Ok(server) => server,
            Err(error) => {
                eprintln!("[awg-rust] failed to start the session RPC server: {error}");
                let _ = stop.send(true);
                let _ = runtime.block_on(task);
                runtime.shutdown_timeout(Duration::from_secs(2));
                self.session.lock().take();
                return false;
            }
        };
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
    pacer: Arc<UdpPacer>,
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

/// Fragment of one encapsulated AWG datagram waiting for the egress sender.
struct EgressDatagram {
    endpoint: SocketAddr,
    bytes: Vec<u8>,
}

/// Bounded, non-blocking egress queues shared by the producers (TUN reader,
/// network decapsulators, timers) and the single egress sender task.
///
/// This replaces the former per-flow HTTP/3-style multiplexer: there are no
/// inner-flow streams, stream IDs, priorities or flow-control windows any
/// more, only two FIFO queues. The control queue carries handshake
/// datagrams (with their AmneziaWG I-packet/junk pre-handshake burst kept
/// together and in order), cookie replies and timer packets; the sender
/// always drains it first and never paces it. The data queue is a plain
/// FIFO of established-session transport datagrams, paced by `UdpPacer` in
/// the sender only. Producers use `try_send` under the engine-state lock,
/// so they never await on pacing or sockets and a full queue drops the
/// newest datagram instead of stalling TUN reads or packet processing.
/// Lock order is always `state` before the queues; the sender never locks
/// `state` at all.
struct Egress {
    control: mpsc::Sender<EgressDatagram>,
    data: mpsc::Sender<EgressDatagram>,
}

impl Egress {
    fn new() -> (Self, mpsc::Receiver<EgressDatagram>, mpsc::Receiver<EgressDatagram>) {
        let (control_tx, control_rx) = mpsc::channel(EGRESS_CONTROL_CAPACITY);
        let (data_tx, data_rx) = mpsc::channel(EGRESS_DATA_CAPACITY);
        (
            Self {
                control: control_tx,
                data: data_tx,
            },
            control_rx,
            data_rx,
        )
    }

    fn push_control_batch(&self, endpoint: SocketAddr, datagrams: Vec<Vec<u8>>) {
        for bytes in datagrams {
            let _ = self.control.try_send(EgressDatagram { endpoint, bytes });
        }
    }

    fn push_datagram(&self, endpoint: SocketAddr, bytes: Vec<u8>) {
        let _ = self.data.try_send(EgressDatagram { endpoint, bytes });
    }

    fn push_data_batch(&self, endpoint: SocketAddr, datagrams: Vec<Vec<u8>>) {
        for bytes in datagrams {
            self.push_datagram(endpoint, bytes);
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
    mimicry_config: Amnezia3Config,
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

    let sockets = SocketSet {
        v4: udp4,
        v6: udp6,
        pacer: Arc::new(UdpPacer::new()),
    };
    let (egress, control_rx, data_rx) = Egress::new();
    let egress = Arc::new(egress);
    let _ = startup.send(Ok(()));
    let tun_write_lock = Arc::new(AsyncMutex::new(()));

    drain_initial_packets(&state, &egress);

    let mut tasks = JoinSet::new();
    tasks.spawn(egress_sender(
        sockets.clone(),
        control_rx,
        data_rx,
        QuicMimicry::new(mimicry_config),
    ));
    tasks.spawn(tun_to_network(
        Arc::clone(&tun),
        Arc::clone(&state),
        Arc::clone(&egress),
        BytesMut::with_capacity(MAX_PACKET_SIZE),
        BytesMut::with_capacity(MAX_PACKET_SIZE),
    ));
    tasks.spawn(network_to_tun(
        Arc::clone(&sockets.v4),
        Arc::clone(&tun),
        Arc::clone(&state),
        Arc::clone(&egress),
        Arc::clone(&tun_write_lock),
        BytesMut::with_capacity(MAX_PACKET_SIZE),
        BytesMut::with_capacity(MAX_PACKET_SIZE),
    ));
    if let Some(udp6) = sockets.v6.as_ref() {
        tasks.spawn(network_to_tun(
            Arc::clone(udp6),
            Arc::clone(&tun),
            Arc::clone(&state),
            Arc::clone(&egress),
            Arc::clone(&tun_write_lock),
            BytesMut::with_capacity(MAX_PACKET_SIZE),
            BytesMut::with_capacity(MAX_PACKET_SIZE),
        ));
    }
    tasks.spawn(tunnel_timers(
        Arc::clone(&state),
        sockets,
        Arc::clone(&egress),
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
    egress: Arc<Egress>,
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

        // Non-blocking handoff into the bounded data egress queue. Pacing
        // and socket writes run in egress_sender, so a pacing delay or a
        // full queue never stops TUN reads here (the excess datagram is
        // dropped by the queue instead, as with a full socket buffer).
        encapsulate_packet(&state, &egress, &input[..read], &mut output[..]);
    }
}

async fn network_to_tun(
    socket: Arc<UdpSocket>,
    tun: Arc<AsyncFd<OwnedFd>>,
    state: Arc<Mutex<EngineState>>,
    egress: Arc<Egress>,
    tun_write_lock: Arc<AsyncMutex<()>>,
    mut input: BytesMut,
    mut output: BytesMut,
) -> io::Result<()> {
    input.resize(MAX_PACKET_SIZE, 0);
    output.resize(MAX_PACKET_SIZE, 0);

    loop {
        let (read, source) = socket.recv_from(&mut input[..]).await?;
        let tunnel_packets = decapsulate_packet(
            &state,
            &egress,
            source,
            &input[..read],
            &mut output[..],
        );

        // Decrypted IP packets go straight to TUN in arrival order (inbound
        // buffering here would only add latency). Outbound replies were queued
        // into the egress queues synchronously inside decapsulate_packet.
        for packet in tunnel_packets {
            write_tun_packet(&tun, &tun_write_lock, &packet).await?;
        }
    }
}

async fn tunnel_timers(
    state: Arc<Mutex<EngineState>>,
    sockets: SocketSet,
    egress: Arc<Egress>,
    mut output: BytesMut,
) -> io::Result<()> {
    output.resize(MAX_PACKET_SIZE, 0);
    let mut interval = time::interval(TIMER_TICK);
    interval.set_missed_tick_behavior(MissedTickBehavior::Skip);

    loop {
        interval.tick().await;
        sockets.pacer.tick(Instant::now());
        update_timers(&state, &sockets, &egress, &mut output[..]);
    }
}

enum EgressNext {
    Control(EgressDatagram),
    Data(EgressDatagram),
    ControlClosed,
    DataClosed,
}

/// The single consumer of the egress queues: drains the control queue
/// first (biased select), then the FIFO data queue, pacing data datagrams
/// here (never on producers) and sending control datagrams unpaced so
/// handshakes, cookie replies and AmneziaWG pre-handshake bursts never sit
/// behind bulk pacing debt. Keeping one sender task also gives a single
/// place where QUIC Short Header mimicry is applied, so packet numbers are
/// assigned in actual wire order. The mimicry itself verifies that a
/// datagram is a transport datagram, so control-queue timer keepalives
/// (transport datagrams) are mimicked too while handshake datagrams pass
/// through byte-identical.
async fn egress_sender(
    sockets: SocketSet,
    mut control_rx: mpsc::Receiver<EgressDatagram>,
    mut data_rx: mpsc::Receiver<EgressDatagram>,
    mut mimicry: QuicMimicry,
) -> io::Result<()> {
    let mut control_closed = false;
    let mut data_closed = false;
    loop {
        if control_closed && data_closed {
            break;
        }
        let next = tokio::select! {
            biased;
            maybe = control_rx.recv(), if !control_closed => {
                match maybe {
                    Some(packet) => EgressNext::Control(packet),
                    None => EgressNext::ControlClosed,
                }
            }
            maybe = data_rx.recv(), if !data_closed => {
                match maybe {
                    Some(packet) => EgressNext::Data(packet),
                    None => EgressNext::DataClosed,
                }
            }
        };
        let (datagram, paced) = match next {
            EgressNext::Control(packet) => (packet, false),
            EgressNext::Data(packet) => (packet, true),
            EgressNext::ControlClosed => {
                control_closed = true;
                continue;
            }
            EgressNext::DataClosed => {
                data_closed = true;
                continue;
            }
        };
        let EgressDatagram { endpoint, mut bytes } = datagram;

        if paced {
            sockets.pacer.wait(endpoint, bytes.len()).await;
        }

        // In-place S4-prefix rewrite; length and AWG framing are unchanged,
        // so pacing accounting above stays exact.
        mimicry.apply(endpoint, &mut bytes);

        let Some(socket) = sockets.for_address(endpoint) else {
            continue;
        };
        match socket.send_to(&bytes, endpoint).await {
            Ok(written) if written == bytes.len() => {}
            Ok(_) => {
                eprintln!("[awg-rust] UDP socket accepted a partial datagram");
                sockets.pacer.on_send_error(endpoint);
            }
            Err(error) => {
                eprintln!("[awg-rust] UDP send failed: {error}");
                sockets.pacer.on_send_error(endpoint);
            }
        }
    }
    Ok(())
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

fn encapsulate_packet(
    state: &Arc<Mutex<EngineState>>,
    egress: &Egress,
    packet: &[u8],
    output: &mut [u8],
) {
    let Some(destination) = Tunn::dst_address(packet) else {
        return;
    };

    let mut state = state.lock();
    let Some(peer_index) = select_route(&state.routes, destination) else {
        return;
    };
    let peer = &mut state.peers[peer_index];
    match peer.tunnel.encapsulate(packet, output) {
        TunnResult::WriteToNetwork(wire) => {
            let wire = wire.to_vec();
            let mut queued = drain_peer_queue(&mut peer.tunnel);
            let Some(endpoint) = peer.endpoint else {
                return;
            };

            if !queued.is_empty() {
                // format_handshake_initiation queued I-packets and junk for
                // this initiation. Push them plus the init together as one
                // ordered control batch so they travel ahead of queued data
                // (awgtun send-order contract: the burst precedes its init).
                queued.push(wire);
                egress.push_control_batch(endpoint, queued);
            } else if is_control_datagram(&peer.amnezia, &wire) {
                // Handshake initiation with Jc=0 and no I1-I5 chains.
                egress.push_control_batch(endpoint, vec![wire]);
            } else {
                // Established-session transport datagram of an inner packet:
                // plain FIFO data egress, paced in the sender task.
                egress.push_datagram(endpoint, wire);
            }
        }
        // TunnResult::Done here means awgtun buffered an inner packet in its
        // pre-session packet_queue while a handshake is in progress (or a
        // control packet is already being retried); keep awgtun semantics and
        // drain it on handshake completion as before.
        _ => {}
    }
}

fn is_control_datagram(config: &Amnezia3Config, datagram: &[u8]) -> bool {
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

fn decapsulate_packet(
    state: &Arc<Mutex<EngineState>>,
    egress: &Egress,
    source: SocketAddr,
    packet: &[u8],
    output: &mut [u8],
) -> Vec<Bytes> {
    let mut state = state.lock();
    if packet.is_empty() {
        // awgtun treats an empty slice as a request to drain its outgoing queue,
        // not as an incoming UDP datagram. Ignore empty network datagrams here.
        return Vec::new();
    }

    let Some((is_transport_packet, message)) = normalize_incoming_packet(packet, &state.amnezia) else {
        return Vec::new();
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
                return Vec::new();
            };
            if end > output.len() {
                return Vec::new();
            }
            if padding > 0 {
                FastRandom.fill_bytes(&mut output[..padding]);
            }
            output[padding..end].copy_from_slice(cookie_reply);
            if let Some(header_protection) = state.amnezia.header_protection() {
                let (prefix, encoded) = output[..end].split_at_mut(padding);
                header_protection.apply(prefix, encoded);
            }
            egress.push_control_batch(source, vec![output[..end].to_vec()]);
            return Vec::new();
        }
        Err(_) => return Vec::new(),
    };

    let Some(peer_index) = select_peer_index(
        &state.local_private_key,
        &state.local_public_key,
        &state.peer_index_by_key,
        &state.peer_index_by_tunnel_index,
        parsed,
    ) else {
        return Vec::new();
    };

    let peer = &mut state.peers[peer_index];
    let mut control_out = Vec::new();
    let mut drain_data = Vec::new();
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
                let response = bytes.to_vec();
                // Keep awgtun's order: queued pre-handshake datagrams first,
                // then this response, and only then subsequent queue drains.
                control_out.extend(drain_peer_queue(&mut peer.tunnel));
                if is_control_datagram(&peer.amnezia, &response) {
                    control_out.push(response);
                } else {
                    drain_data.push(response);
                }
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
        return Vec::new();
    }

    if authenticated && peer.endpoint != Some(source) {
        peer.tunnel.reset_udp_window();
        peer.endpoint = Some(source);
    }
    if !control_out.is_empty() {
        egress.push_control_batch(source, control_out);
    }
    if !drain_data.is_empty() {
        // Non-control transport datagrams produced while draining awgtun's
        // pre-session queue (e.g. after a handshake response): enqueue them
        // on the data egress queue so network_to_tun is not blocked pacing
        // up to 256 queued datagrams before reading UDP again.
        egress.push_data_batch(source, drain_data);
    }
    tunnel_packets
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
    egress: &Egress,
    output: &mut [u8],
) {
    let mut state = state.lock();
    state.rate_limiter.reset_count();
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
            let packet = packet.to_vec();
            let mut queued = drain_peer_queue(&mut peer.tunnel);
            if let Some(endpoint) = endpoint {
                // update_timers emits only handshake initiations (plus their
                // queued I-packets/junk) or keepalives: protocol maintenance
                // belongs on the unpaced control queue, in order.
                queued.push(packet);
                egress.push_control_batch(endpoint, queued);
            }
        }
    }
}

fn drain_initial_packets(state: &Arc<Mutex<EngineState>>, egress: &Egress) {
    let mut state = state.lock();
    for peer in &mut state.peers {
        let queued = drain_peer_queue(&mut peer.tunnel);
        if let Some(endpoint) = peer.endpoint {
            egress.push_control_batch(endpoint, queued);
        }
    }
}

fn drain_peer_queue(tunnel: &mut Tunn) -> Vec<Vec<u8>> {
    let mut packets = Vec::new();
    while let Some(packet) = tunnel.poll_outgoing_packet() {
        packets.push(packet);
    }
    packets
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
        let (egress, mut control_rx, mut data_rx) = Egress::new();
        let egress = Arc::new(egress);
        let tunnel_packets = decapsulate_packet(
            &state,
            &egress,
            attacker_source,
            &cookie,
            &mut output,
        );
        assert_eq!(state.lock().peers[0].endpoint, Some(old_endpoint));
        assert!(tunnel_packets.is_empty());
        assert!(control_rx.try_recv().is_err(), "no control egress expected");
        assert!(data_rx.try_recv().is_err(), "no data egress expected");
    }

    #[test]
    fn handshake_junk_stays_ahead_of_init_on_egress_control_queue() {
        use awgtun::amnezia::JunkConfig;

        let local_private = StaticSecret::random();
        let local_public = PublicKey::from(&local_private);
        let peer_private = StaticSecret::random();
        let peer_public = PublicKey::from(&peer_private);
        let rate_limiter = Arc::new(RateLimiter::new(&local_public, HANDSHAKE_RATE_LIMIT));

        let mut config = Amnezia3Config::default();
        config.junk = JunkConfig::new(3, 64, 128).unwrap();
        let endpoint: SocketAddr = "203.0.113.10:51820".parse().unwrap();
        let tunnel = Tunn::new_with_amnezia3(
            local_private.clone(),
            peer_public.clone(),
            None,
            None,
            42,
            Some(Arc::clone(&rate_limiter)),
            config.clone(),
        )
        .unwrap();
        let peer = PeerRuntime {
            public_key: *peer_public.as_bytes(),
            endpoint: Some(endpoint),
            allowed_ips: vec![IpPrefix::parse("0.0.0.0/0").unwrap()],
            amnezia: config.clone(),
            tunnel,
        };
        let state = Arc::new(Mutex::new(EngineState {
            peers: vec![peer],
            routes: vec![Route {
                peer_index: 0,
                prefix: IpPrefix::parse("0.0.0.0/0").unwrap(),
            }],
            peer_index_by_key: HashMap::from([(*peer_public.as_bytes(), 0)]),
            peer_index_by_tunnel_index: HashMap::from([(42, 0)]),
            local_private_key: local_private,
            local_public_key: local_public,
            amnezia: config.clone(),
            rate_limiter,
        }));

        // Inner IPv4 TCP SYN from 10.0.0.2:40000 to 198.51.100.10:443.
        let mut inner = vec![0u8; 40];
        inner[0] = 0x45;
        inner[2..4].copy_from_slice(&40u16.to_be_bytes());
        inner[8] = 64;
        inner[9] = 6;
        inner[12..16].copy_from_slice(&[10, 0, 0, 2]);
        inner[16..20].copy_from_slice(&[198, 51, 100, 10]);
        inner[20..22].copy_from_slice(&40000u16.to_be_bytes());
        inner[22..24].copy_from_slice(&443u16.to_be_bytes());
        inner[32] = 5 << 4;
        inner[33] = 0x02;

        let (egress, mut control_rx, mut data_rx) = Egress::new();
        let egress = Arc::new(egress);
        let mut output = vec![0u8; MAX_PACKET_SIZE];
        encapsulate_packet(&state, &egress, &inner, &mut output);

        for index in 0..3 {
            let pkt = control_rx
                .try_recv()
                .expect("three junk packets on the control queue");
            assert_eq!(pkt.endpoint, endpoint, "junk {index} endpoint");
            assert!((64..128).contains(&pkt.bytes.len()), "junk size in [jmin, jmax)");
        }
        let init = control_rx
            .try_recv()
            .expect("handshake init after junk on the control queue");
        assert_eq!(init.endpoint, endpoint);
        assert!(
            is_control_datagram(&config, &init.bytes),
            "fourth control datagram must be the handshake initiation"
        );
        assert!(control_rx.try_recv().is_err(), "control queue must be drained");
        assert!(data_rx.try_recv().is_err(), "nothing may use the data queue");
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
