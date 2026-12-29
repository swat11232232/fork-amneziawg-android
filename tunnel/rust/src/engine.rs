use crate::config::{parse_userspace_config, select_route, IpPrefix, Route};
use crate::hydra::{FlowSpec, HydraDatagram, HydraLimits, HydraMux, Priority, inspect_ip_packet};
use crate::pacing::{PacingFeed, RawPacingSample};
use crate::rpc::SessionRpcServer;
use crate::session::SessionMetadata;
use crate::titanium::TitaniumPacer;
use crate::wpack::WpackCodec;
use awgtun::amnezia::{Amnezia3Config, FastRandom, RandomSource};
use awgtun::noise::handshake::parse_handshake_anon;
use awgtun::noise::rate_limiter::RateLimiter;
use awgtun::noise::{Packet, PacketClassifier, Tunn, TunnResult};
use awgtun::x25519::{PublicKey, StaticSecret};
use bytes::BytesMut;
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
use tokio::sync::{Notify, oneshot, watch, Mutex as AsyncMutex};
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
// HYDRA maintenance cadence: retiring idle inner-flow streams.
const HYDRA_MAINTENANCE_INTERVAL: Duration = Duration::from_millis(500);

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

/// HYDRA's shared egress handle: producers push into the multiplexer under a
/// short critical section and never await on socket sends or pacing, so a
/// bulk flow's backlog cannot stall TUN reads, handshake timers, or incoming
/// packet processing. The sender task pops in scheduler order and transmits.
///
/// The WPACK codec pair lives under the same mutex as the multiplexer on
/// purpose: a producer encodes a frame immediately before it is admitted, and
/// the sender decodes a frame immediately after it is popped, both while
/// holding this lock. Queue order then equals encode order equals decode
/// order, which is the one property WPACK's dynamic table needs - the QPACK
/// required-insert-count bookkeeping, adapted to a single ordered queue.
///
/// Lock order is always `state` before this mutex; the sender never locks
/// `state` at all.
struct HydraEgress {
    inner: Mutex<EgressInner>,
    notify: Notify,
}

struct EgressInner {
    mux: HydraMux,
    encoder: WpackCodec,
    decoder: WpackCodec,
}

impl HydraEgress {
    fn new() -> Self {
        Self {
            inner: Mutex::new(EgressInner {
                mux: HydraMux::new(HydraLimits::default()),
                encoder: WpackCodec::new(),
                decoder: WpackCodec::new(),
            }),
            notify: Notify::new(),
        }
    }

    /// Handshake init/response, cookie replies, keepalives, and the
    /// pre-handshake I-packets/junk bundled with their initiation. Never
    /// WPACK-compressed (junk is random by design, control is tiny) and never
    /// paced: the control stream pops ahead of all data streams.
    fn push_control_batch(&self, endpoint: SocketAddr, datagrams: Vec<Vec<u8>>) {
        if datagrams.is_empty() {
            return;
        }
        {
            self.inner.lock().mux.push_control(endpoint, datagrams);
        }
        self.notify.notify_one();
    }

    /// One encapsulated data datagram, stored WPACK-compressed in its flow's
    /// stream queue. `closing` is the inner TCP FIN/RST hint.
    fn push_flow_datagram(
        &self,
        spec: FlowSpec,
        endpoint: SocketAddr,
        bytes: &[u8],
        closing: bool,
    ) {
        {
            let now = Instant::now();
            let mut inner = self.inner.lock();
            let frame = inner.encoder.encode(bytes);
            let _ = inner.mux.push_data(spec, endpoint, frame, closing, now);
        }
        self.notify.notify_one();
    }

    /// A producer-side batch of data datagrams (awgtun's pre-session queue
    /// drain), pushed one stream queue entry at a time in order.
    fn push_flow_batch(&self, spec: FlowSpec, endpoint: SocketAddr, datagrams: Vec<Vec<u8>>) {
        if datagrams.is_empty() {
            return;
        }
        {
            let now = Instant::now();
            let mut inner = self.inner.lock();
            for bytes in datagrams {
                let frame = inner.encoder.encode(&bytes);
                let _ = inner.mux.push_data(spec, endpoint, frame, false, now);
            }
        }
        self.notify.notify_one();
    }

    /// Pops the next datagram in scheduler order, decoding data frames back
    /// to the exact bytes their producer queued. A frame that fails to decode
    /// (internal corruption - never observed, but the decoder is total) is
    /// dropped rather than sent: nothing invalid may reach the wire.
    fn pop_next(&self, now: Instant) -> Option<HydraDatagram> {
        let mut inner = self.inner.lock();
        let datagram = inner.mux.pop_next(now)?;
        if datagram.is_control() {
            return Some(datagram);
        }
        match inner.decoder.decode(&datagram.bytes) {
            Ok(bytes) => {
                datagram.bytes = bytes;
                Some(datagram)
            }
            Err(error) => {
                eprintln!(
                    "[awg-rust] WPACK frame decode failed; dropping the queued datagram: {error}"
                );
                None
            }
        }
    }

    /// Retire idle flow streams.
    fn tick(&self, now: Instant) {
        self.inner.lock().mux.tick(now);
    }

    /// Local GOAWAY: stop opening brand-new flow streams (used on shutdown).
    fn begin_drain(&self) {
        self.inner.lock().mux.begin_drain();
    }

    /// Bytes currently held by admitted data streams, in their stored
    /// (WPACK-compressed) form. Test-visible only.
    #[cfg(test)]
    fn data_pending_bytes(&self) -> usize {
        self.inner.lock().mux.data_pending_bytes()
    }
}

/// The spec for datagrams that cannot be attributed to an inner flow:
/// unparseable packets and awgtun's pre-session queue drain. Urgency follows
/// the RFC 9218 default with incremental sharing, one FIFO per peer.
fn fallback_flow_spec(peer_index: usize) -> FlowSpec {
    FlowSpec::fallback(
        peer_index,
        Priority {
            urgency: 3,
            incremental: true,
        },
    )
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

    let sockets = SocketSet {
        v4: udp4,
        v6: udp6,
        titanium: Arc::new(TitaniumPacer::new()),
        pacing_feed,
    };
    let egress = Arc::new(HydraEgress::new());
    let _ = startup.send(Ok(()));
    let tun_write_lock = Arc::new(AsyncMutex::new(()));

    drain_initial_packets(&state, &egress);

    let mut tasks = JoinSet::new();
    tasks.spawn(hydra_sender(sockets.clone(), Arc::clone(&egress)));
    tasks.spawn(tun_to_network(
        Arc::clone(&tun),
        Arc::clone(&state),
        Arc::clone(&egress),
        BytesMut::with_capacity(MAX_PACKET_SIZE),
        BytesMut::with_capacity(MAX_PACKET_SIZE),
    ));
    tasks.spawn(network_to_tun(
        Arc::clone(&sockets.v4),
        Arc::clone(&sockets.titanium),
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
            Arc::clone(&sockets.titanium),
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

    // GOAWAY analog: new flow streams stop opening from this moment. The
    // tasks below are aborted right after, so this is bookkeeping for a
    // future graceful drain as much as an observable state.
    egress.begin_drain();
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
}

async fn tun_to_network(
    tun: Arc<AsyncFd<OwnedFd>>,
    state: Arc<Mutex<EngineState>>,
    egress: Arc<HydraEgress>,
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

        // Non-blocking handoff into per-flow stream queues. Pacing, WPACK
        // decode and socket writes run in hydra_sender, so one flow's backlog
        // never stops TUN reads of other flows (RFC 9114 stream independence,
        // adapted to UDP egress).
        encapsulate_packet(&state, &egress, &input[..read], &mut output[..]);
    }
}

async fn network_to_tun(
    socket: Arc<UdpSocket>,
    titanium: Arc<TitaniumPacer>,
    tun: Arc<AsyncFd<OwnedFd>>,
    state: Arc<Mutex<EngineState>>,
    egress: Arc<HydraEgress>,
    tun_write_lock: Arc<AsyncMutex<()>>,
    mut input: BytesMut,
    mut output: BytesMut,
) -> io::Result<()> {
    input.resize(MAX_PACKET_SIZE, 0);
    output.resize(MAX_PACKET_SIZE, 0);

    loop {
        let (read, source) = socket.recv_from(&mut input[..]).await?;
        let tunnel_packets =
            decapsulate_packet(&state, &egress, source, &input[..read], &mut output[..]);

        if !tunnel_packets.is_empty() {
            // An authenticated peer datagram arrived. Titanium pairs it with
            // the last datagram it handed to the socket for that endpoint to
            // sample the round trip, so RTT feedback no longer waits for the
            // next handshake (which may be minutes away).
            titanium.on_inbound(source, Instant::now());
        }

        // Decrypted IP packets go straight to TUN in arrival order; inbound
        // user-space buffering would only add latency. Outbound replies were
        // queued into HYDRA synchronously inside decapsulate_packet.
        for packet in tunnel_packets {
            write_tun_packet(&tun, &tun_write_lock, &packet).await?;
        }
    }
}

async fn tunnel_timers(
    state: Arc<Mutex<EngineState>>,
    sockets: SocketSet,
    egress: Arc<HydraEgress>,
    mut output: BytesMut,
) -> io::Result<()> {
    output.resize(MAX_PACKET_SIZE, 0);
    let mut interval = time::interval(TIMER_TICK);
    interval.set_missed_tick_behavior(MissedTickBehavior::Skip);

    loop {
        interval.tick().await;
        let now = Instant::now();
        sockets.titanium.tick(now);
        update_timers(&state, &sockets, &egress, &mut output[..]);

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

/// Encrypts one inner packet and routes the resulting datagram into HYDRA.
///
/// The inner 5-tuple must be read from the *plaintext* packet before
/// encryption hides it - that is the whole key [`crate::hydra`] schedules by.
/// Control traffic (handshakes, cookies) and awgtun's pre-handshake queue
/// drain go to the reserved control stream, with I-packets/junk pushed in the
/// same batch as their initiation so the wire burst stays intact; everything
/// else lands on its inner flow's stream, WPACK-compressed at admission.
fn encapsulate_packet(
    state: &Arc<Mutex<EngineState>>,
    egress: &HydraEgress,
    packet: &[u8],
    output: &mut [u8],
) {
    let Some(destination) = Tunn::dst_address(packet) else {
        return;
    };

    // Inner 5-tuple must be read before encryption hides it from the mux.
    let flow_info = inspect_ip_packet(packet);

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
                // this initiation. Push them plus the init together on the
                // reserved control stream so they travel as one ordered burst
                // ahead of all data streams (awgtun send atomicity contract).
                queued.push(wire);
                egress.push_control_batch(endpoint, queued);
            } else if is_control_packet(&peer.amnezia, &wire) {
                // Handshake initiation with Jc = 0 and no I1-I5 chains, or a
                // timer-triggered response/cookie.
                egress.push_control_batch(endpoint, vec![wire]);
            } else {
                // Established-session transport datagram of an inner flow.
                let (spec, closing) = match &flow_info {
                    Some(info) => (FlowSpec::inner(peer_index, info.key), info.closing),
                    None => (fallback_flow_spec(peer_index), false),
                };
                egress.push_flow_datagram(spec, endpoint, &wire, closing);
            }
        }
        // TunnResult::Done here means awgtun buffered an inner packet in its
        // pre-session packet queue while a handshake is in progress; awgtun
        // drains it during the handshake completion, as before.
        _ => {}
    }
}

/// Decapsulates one incoming datagram. Returns the decrypted packets to write
/// to TUN, in arrival order; any outbound datagrams awgtun produced are queued
/// into HYDRA here (control stream for protocol traffic, data streams for the
/// pre-session queue drain).
fn decapsulate_packet(
    state: &Arc<Mutex<EngineState>>,
    egress: &HydraEgress,
    source: SocketAddr,
    packet: &[u8],
    output: &mut [u8],
) -> Vec<Vec<u8>> {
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
                // Keep awgtun's order: datagrams queued before this response
                // leave first, on the control stream; the response itself
                // follows on control when it is protocol traffic (a handshake
                // response) and on a data stream when it is an encrypted
                // pre-session transport datagram.
                control_out.extend(drain_peer_queue(&mut peer.tunnel));
                if is_control_packet(&peer.amnezia, &response) {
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
                    tunnel_packets.push(bytes.to_vec());
                }
                break;
            }
            TunnResult::WriteToTunnelV6(bytes, source_ip) => {
                accepted = true;
                authenticated = true;
                if source_is_allowed(&peer.allowed_ips, IpAddr::V6(source_ip)) {
                    tunnel_packets.push(bytes.to_vec());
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
        // pre-session queue (typically right after a handshake response):
        // scheduled on a per-peer data stream so the receive path never
        // blocks pacing a backlog before it reads UDP again.
        egress.push_flow_batch(fallback_flow_spec(peer_index), source, drain_data);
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
    egress: &HydraEgress,
    output: &mut [u8],
) {
    let mut state = state.lock();
    state.rate_limiter.reset_count();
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
            let packet = packet.to_vec();
            let mut queued = drain_peer_queue(&mut peer.tunnel);
            if let Some(endpoint) = endpoint {
                // update_timers emits only handshake initiations (plus their
                // queued I-packets/junk) or keepalives: protocol maintenance
                // belongs on the reserved control stream, unpaced, in order.
                queued.push(packet);
                egress.push_control_batch(endpoint, queued);
            }
        }
    }

    sockets.pacing_feed.publish(&pacing_samples);
}

fn drain_initial_packets(state: &Arc<Mutex<EngineState>>, egress: &HydraEgress) {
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

/// Handshake and cookie control traffic must not sit behind a backlog of paced
/// data packets, and it is never batched. Classification is local only; the
/// bytes sent on the wire are unchanged.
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

/// HYDRA's single consumer: it pulls datagrams out of the multiplexer in
/// scheduler order and transmits them over the unchanged protected UDP
/// sockets. One sender task is what makes per-flow FIFO and the priority
/// schedule observable on the wire - whatever popped first, left first.
///
/// Data datagrams reserve a Titanium sending slot here (the pacer answers how
/// long to wait; each datagram leaves through its own `send_to`, which also
/// supplies the waiting when the socket buffer is full). Control-stream
/// datagrams bypass the pacer entirely, so handshakes, cookie replies and
/// AmneziaWG pre-handshake bursts never sit behind bulk pacing debt.
///
/// Every datagram that reaches this function is a decoded WPACK frame - i.e.
/// exactly the bytes the producer queued. Nothing HYDRA or WPACK does may
/// alter what goes on the wire.
async fn hydra_sender(sockets: SocketSet, egress: Arc<HydraEgress>) -> io::Result<()> {
    let mut last_maintenance = Instant::now();
    loop {
        let now = Instant::now();
        if now.saturating_duration_since(last_maintenance) >= HYDRA_MAINTENANCE_INTERVAL {
            egress.tick(now);
            last_maintenance = now;
        }

        let Some(packet) = egress.pop_next(now) else {
            // Queue empty: sleep until a producer notifies us, and use the
            // same wait to keep retiring idle streams while traffic is quiet.
            tokio::select! {
                _ = egress.notify.notified() => {}
                _ = time::sleep(HYDRA_MAINTENANCE_INTERVAL) => {
                    egress.tick(Instant::now());
                }
            }
            continue;
        };

        if !packet.is_control() {
            let delay = sockets
                .titanium
                .reserve(packet.endpoint, packet.bytes.len(), Instant::now());
            if !delay.is_zero() {
                time::sleep(delay).await;
            }
        }

        let Some(socket) = sockets.for_address(packet.endpoint) else {
            continue;
        };

        match socket.send_to(&packet.bytes, packet.endpoint).await {
            Ok(written) if written == packet.bytes.len() => {
                sockets.titanium.on_send(packet.endpoint, Instant::now());
            }
            Ok(_) => {
                eprintln!("[awg-rust] UDP socket accepted a partial datagram");
                sockets.titanium.on_send_error(packet.endpoint);
            }
            Err(error) => {
                eprintln!("[awg-rust] UDP send failed: {error}");
                sockets.titanium.on_send_error(packet.endpoint);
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

pub(crate) fn session_rpc_port(handle: i32) -> i32 {
    find(handle).map_or(-1, |engine| engine.session_rpc_port())
}

fn find(handle: i32) -> Option<Arc<EngineRecord>> {
    engine_registry().lock().get(&handle).cloned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ep(port: u16) -> SocketAddr {
        SocketAddr::from(([203, 0, 113, 1], port))
    }

    /// The HYDRA data path stores what producers hand it WPACK-compressed and
    /// hands the exact original bytes back at pop time - the property that
    /// keeps the wire byte-identical to what awgtun encrypted.
    #[test]
    fn hydra_egress_round_trips_data_through_wpack_and_compresses() {
        let egress = HydraEgress::new();
        let now = Instant::now();

        // A plausible transport datagram: type word, session index, counter,
        // ciphertext-ish payload.
        let mut datagram = vec![0u8; 480];
        datagram[..4].copy_from_slice(&[0x04, 0x00, 0x00, 0x00]);
        datagram[4..8].copy_from_slice(&0x0012_3456u32.to_le_bytes());
        datagram[8..16].copy_from_slice(&7u64.to_le_bytes());
        datagram[16..].fill(0x5c);

        let spec = FlowSpec::fallback(
            0,
            Priority {
                urgency: 3,
                incremental: true,
            },
        );
        egress.push_flow_datagram(spec, ep(51820), &datagram, false);

        // The stored form must be strictly smaller than the raw datagram:
        // this is the whole point of WPACK on the queue path.
        assert!(
            egress.data_pending_bytes() < datagram.len(),
            "stored {} bytes vs raw {} bytes",
            egress.data_pending_bytes(),
            datagram.len()
        );

        let packet = egress.pop_next(now).expect("one queued datagram");
        assert!(!packet.is_control());
        assert_eq!(packet.endpoint.port(), 51820);
        assert_eq!(packet.bytes, datagram);
        assert!(egress.pop_next(now).is_none());
    }

    /// Control traffic keeps its stream, its endpoint, and its order, and is
    /// never WPACK-compressed (what is pushed is what is popped).
    #[test]
    fn hydra_control_batch_round_trips_verbatim_and_in_order() {
        let egress = HydraEgress::new();
        let now = Instant::now();

        let endpoint = ep(51820);
        let batch: Vec<Vec<u8>> = (0..3u8)
            .map(|index| vec![index; HANDSHAKE_INIT_SIZE])
            .collect();
        egress.push_control_batch(endpoint, batch);
        egress.push_flow_datagram(
            FlowSpec::fallback(0, Priority::DEFAULT),
            ep(51821),
            &[0x04, 0x00, 0x00, 0x00, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 9],
            false,
        );

        // The whole control batch pops before the data datagram.
        for index in 0..3u8 {
            let packet = egress.pop_next(now).expect("control datagram");
            assert!(packet.is_control());
            assert_eq!(packet.endpoint, endpoint);
            assert_eq!(packet.bytes, vec![index; HANDSHAKE_INIT_SIZE]);
        }
        let packet = egress.pop_next(now).expect("data datagram");
        assert!(!packet.is_control());
        assert!(egress.pop_next(now).is_none());
    }

    /// With real awgtun AmneziaWG state: a handshake initiation with junk
    /// packets and I-packets must reach HYDRA's control stream as one ordered
    /// burst ahead of every data datagram, preserving awgtun's
    /// drain-before-init contract.
    #[test]
    fn handshake_junk_precedes_init_in_hydra_control_stream() {
        use awgtun::amnezia::JunkConfig;

        let local_private = StaticSecret::random();
        let local_public = PublicKey::from(&local_private);
        let peer_private = StaticSecret::random();
        let peer_public = PublicKey::from(&peer_private);
        let rate_limiter = Arc::new(RateLimiter::new(&local_public, HANDSHAKE_RATE_LIMIT));

        let mut config = Amnezia3Config::default();
        config.junk = JunkConfig::new(3, 64, 128).unwrap();
        let endpoint = ep(51820);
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

        let egress = HydraEgress::new();
        let mut output = vec![0u8; MAX_PACKET_SIZE];
        encapsulate_packet(&state, &egress, &inner, &mut output);

        let now = Instant::now();
        for index in 0..3 {
            let packet = egress.pop_next(now).expect("three junk packets on control");
            assert!(packet.is_control(), "junk {index} must use the control stream");
            assert_eq!(packet.endpoint, endpoint);
            assert!(
                (64..128).contains(&packet.bytes.len()),
                "junk size within [jmin, jmax)"
            );
        }
        let init = egress.pop_next(now).expect("handshake init after junk");
        assert!(init.is_control());
        assert_eq!(init.endpoint, endpoint);
        assert!(
            is_control_packet(&config, &init.bytes),
            "fourth control datagram must be the handshake initiation"
        );
        assert!(egress.pop_next(now).is_none());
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
        let egress = HydraEgress::new();
        let tunnel_packets = decapsulate_packet(
            &state,
            &egress,
            attacker_source,
            &cookie,
            &mut output,
        );
        assert_eq!(state.lock().peers[0].endpoint, Some(old_endpoint));
        assert!(tunnel_packets.is_empty());
        assert!(egress.pop_next(Instant::now()).is_none());
    }

    /// An incoming handshake initiation must produce its response on HYDRA's
    /// control stream - addressed to the source the initiation came from -
    /// even though the engine has no configured endpoint for that peer yet.
    /// That is the property that lets a session come up entirely through the
    /// multiplexer.
    #[test]
    fn handshake_init_response_is_queued_on_the_control_stream() {
        let local_private = StaticSecret::random();
        let local_public = PublicKey::from(&local_private);
        let peer_private = StaticSecret::random();
        let peer_public = PublicKey::from(&peer_private);
        let config = Amnezia3Config::default();

        // The remote peer formats an initiation.
        let mut remote = Tunn::new_with_amnezia3(
            peer_private,
            local_public,
            None,
            None,
            9,
            None,
            config.clone(),
        )
        .unwrap();
        let mut remote_output = vec![0u8; 512];
        let initiation = match remote.format_handshake_initiation(&mut remote_output, false) {
            TunnResult::WriteToNetwork(packet) => packet.to_vec(),
            other => panic!("expected a handshake initiation, got {:?}", other),
        };

        // Engine state with the responder's key but no endpoint configured:
        // exactly what a server-side (or roaming) peer looks like before the
        // first initiation arrives.
        let responder_state = Arc::new(Mutex::new(EngineState {
            peers: vec![PeerRuntime {
                public_key: *peer_public.as_bytes(),
                endpoint: None,
                allowed_ips: Vec::new(),
                amnezia: config.clone(),
                tunnel: Tunn::new_with_amnezia3(
                    local_private.clone(),
                    peer_public,
                    None,
                    None,
                    1,
                    Some(Arc::new(RateLimiter::new(&local_public, HANDSHAKE_RATE_LIMIT))),
                    config.clone(),
                )
                .unwrap(),
            }],
            routes: Vec::new(),
            peer_index_by_key: HashMap::from([(*peer_public.as_bytes(), 0)]),
            peer_index_by_tunnel_index: HashMap::new(),
            local_private_key: local_private,
            local_public_key: local_public,
            amnezia: config.clone(),
            rate_limiter: Arc::new(RateLimiter::new(&local_public, HANDSHAKE_RATE_LIMIT)),
        }));

        let source = ep(51820);
        let egress = HydraEgress::new();
        let mut output = vec![0u8; MAX_PACKET_SIZE];
        let tunnel_packets =
            decapsulate_packet(&responder_state, &egress, source, &initiation, &mut output);
        assert!(tunnel_packets.is_empty(), "an initiation decrypts nothing");

        // The response is protocol traffic: control stream, addressed to the
        // initiation's source.
        let response = egress.pop_next(Instant::now()).expect("response queued");
        assert!(response.is_control());
        assert_eq!(response.endpoint, source);
        assert!(is_control_packet(&config, &response.bytes));
        assert!(egress.pop_next(Instant::now()).is_none());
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
