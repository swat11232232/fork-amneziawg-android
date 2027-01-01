use crate::config::{parse_userspace_config, select_route, IpPrefix, Route};
use crate::hydra::{self, Mux, Received, SendOutcome, Settings as HydraSettings};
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
// HYDRA capability probing. The first probe is immediate, the backoff is
// bounded, and it repeats slowly forever so a peer that gains HYDRA later is
// still promoted. Every probe is an ordinary authenticated data datagram whose
// envelope nothing depends on, so a stock AmneziaWG peer simply discards it.
const HYDRA_PROBE_BACKOFF_MS: [u64; 4] = [500, 1_500, 4_000, 10_000];
const HYDRA_PROBE_REPEAT: Duration = Duration::from_secs(30);
// A confirmed peer is pinged when it has been quiet, so the capability evidence
// stays fresh without a keepalive on every tick ...
const HYDRA_CAPABILITY_PING: Duration = Duration::from_secs(10);
// ... and demoted to plain traffic when it stops answering in HYDRA at all,
// which is what a peer restarted as a stock server looks like.
const HYDRA_CAPABILITY_TIMEOUT: Duration = Duration::from_secs(30);
// The per-peer flow table only accelerates the 5-tuple to stream lookup. A
// tunnel that sees millions of short-lived flows would otherwise grow it until
// the process dies, so it is bounded and simply rebuilt when it fills.
const HYDRA_FLOW_TABLE_LIMIT: usize = 4096;

struct PeerRuntime {
    public_key: [u8; 32],
    endpoint: Option<SocketAddr>,
    allowed_ips: Vec<IpPrefix>,
    amnezia: Amnezia3Config,
    tunnel: Tunn,
    /// Present only when the configuration enabled HYDRA. `None` keeps the
    /// peer on the byte-for-byte compatible data path.
    hydra: Option<PeerHydra>,
}

/// Per-peer HYDRA state: the multiplexer, the flow table that maps an inner
/// flow's 5-tuple to its stream, and the capability state machine.
struct PeerHydra {
    mux: Mux,
    flows: HashMap<hydra::FlowKey, u64>,
    /// Reused datagram buffer, so framing a packet does not allocate.
    scratch: Vec<u8>,
    role: hydra::Role,
    settings: HydraSettings,
    mode: hydra::Mode,
    /// Set only when an envelope has arrived **from** this peer. WireGuard has
    /// no negotiation and silently drops what it does not understand, so the
    /// peer's own envelope is the only evidence of capability there is.
    confirmed: bool,
    probes: u32,
    next_probe_at: Instant,
    last_ping_at: Instant,
    last_envelope_at: Instant,
}

impl PeerHydra {
    fn new(role: hydra::Role, mode: hydra::Mode, settings: HydraSettings, now: Instant) -> Self {
        Self {
            mux: Mux::new(role, settings),
            flows: HashMap::new(),
            scratch: Vec::new(),
            role,
            settings,
            mode,
            confirmed: false,
            probes: 0,
            next_probe_at: now,
            last_ping_at: now,
            last_envelope_at: now,
        }
    }

    /// True when this peer's traffic goes through the multiplexer.
    ///
    /// In auto mode that requires proof from the peer; until then the peer is
    /// on the plain data path, which is what keeps a stock server working.
    fn active(&self) -> bool {
        self.confirmed || self.mode == hydra::Mode::Always
    }

    /// The peer sent an envelope: capability proven, and the evidence refreshed.
    fn confirm(&mut self, now: Instant) {
        self.confirmed = true;
        self.last_envelope_at = now;
    }

    /// Advance the capability state machine: probe an unconfirmed peer, ping a
    /// quiet confirmed one, and demote a confirmed peer that went silent.
    fn tick(&mut self, now: Instant) -> bool {
        if self.mode == hydra::Mode::Always {
            return false;
        }
        if self.confirmed {
            if now.duration_since(self.last_envelope_at) >= HYDRA_CAPABILITY_TIMEOUT {
                // The peer no longer answers in HYDRA. Fall back to the plain
                // path immediately and start probing again, so a restart as a
                // stock server heals instead of black-holing traffic.
                self.confirmed = false;
                self.probes = 0;
                self.last_ping_at = now;
                self.next_probe_at = now;
                // The peer forgot every stream when it went away, so the
                // multiplexer starts from scratch: reusing stream IDs and
                // offsets against a peer that restarted would look like
                // duplicates to it and silently drop our bytes.
                self.flows.clear();
                let mux = Mux::new(self.role, self.settings);
                self.mux = mux;
                return false;
            }
            if now.duration_since(self.last_ping_at) >= HYDRA_CAPABILITY_PING {
                self.mux.send_ping();
                self.last_ping_at = now;
                return true;
            }
            return false;
        }
        if now < self.next_probe_at {
            return false;
        }
        self.mux.send_ping();
        self.probes = self.probes.saturating_add(1);
        let backoff = HYDRA_PROBE_BACKOFF_MS
            .get(self.probes.saturating_sub(1) as usize)
            .map(|millis| Duration::from_millis(*millis))
            .unwrap_or(HYDRA_PROBE_REPEAT);
        self.next_probe_at = now + backoff;
        self.last_ping_at = now;
        true
    }

    /// Assign one inner IP packet to its flow's stream and queue it there.
    ///
    /// Returns [`SendOutcome::Passthrough`] when the packet cannot be framed —
    /// it is oversized for one datagram, or the peer's stream budget is spent —
    /// so the caller can send it as a plain payload instead of dropping it.
    fn push_packet(&mut self, packet: &[u8]) -> SendOutcome {
        let Some((key, priority)) = hydra::classify(packet) else {
            return SendOutcome::Passthrough;
        };
        // `copied()` ends the borrow of the flow table before the match, so the
        // arm that opens a stream can write to it.
        let existing = self.flows.get(&key).copied();
        let stream_id = match existing {
            Some(stream_id) if self.mux.is_open(stream_id) => stream_id,
            _ => match self.mux.open_local_stream(priority) {
                Ok(stream_id) => {
                    if self.flows.len() >= HYDRA_FLOW_TABLE_LIMIT {
                        self.flows.clear();
                    }
                    self.flows.insert(key, stream_id);
                    stream_id
                }
                Err(_) => return SendOutcome::Passthrough,
            },
        };
        match self.mux.send_packet(stream_id, priority, packet) {
            Ok(outcome) => outcome,
            Err(_) => SendOutcome::Passthrough,
        }
    }

    /// Collect every datagram the multiplexer currently wants to send.
    fn drain_datagrams(&mut self, datagrams: &mut Vec<Vec<u8>>) {
        let Self { mux, scratch, .. } = self;
        while let Some(length) = mux.poll_datagram(scratch) {
            datagrams.push(scratch[..length].to_vec());
        }
    }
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
        // Copy out before `parsed.peers` is consumed below.
        let hydra_config = parsed.hydra;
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
                // An Android tunnel is the client half: it opens 0, 4, 8, …
                // and treats the peer's odd IDs as its own.
                hydra: hydra_config.map(|config| {
                    PeerHydra::new(
                        hydra::Role::Client,
                        config.mode,
                        config.settings,
                        Instant::now(),
                    )
                }),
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
    amnezia: Amnezia3Config,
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

    let amnezia = state.lock().amnezia.clone();
    let sockets = SocketSet {
        v4: udp4,
        v6: udp6,
        amnezia,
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

        let packets = encapsulate_packet(&state, &input[..read], &mut output[..]);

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
        let packets = update_timers(&state, &sockets, &mut output[..]);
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
    let PeerRuntime { tunnel, hydra, .. } = peer;
    let mut packets = Vec::new();

    match hydra.as_mut() {
        Some(hydra) if hydra.active() => {
            hydra_encapsulate(hydra, tunnel, packet, output, endpoint, &mut packets)
        }
        // Multiplexer disabled, or an auto-mode peer that has not proven it
        // speaks HYDRA yet: the payload goes to awgtun untouched, byte for byte
        // what the engine sent before HYDRA existed.
        _ => seal_and_queue(tunnel, packet, output, endpoint, &mut packets),
    }

    packets
}

/// Frame one inner packet through the multiplexer and seal everything it
/// produced, in scheduling order.
fn hydra_encapsulate(
    hydra: &mut PeerHydra,
    tunnel: &mut Tunn,
    packet: &[u8],
    output: &mut [u8],
    endpoint: Option<SocketAddr>,
    packets: &mut Vec<NetworkPacket>,
) {
    let passthrough = match hydra.push_packet(packet) {
        SendOutcome::Queued => false,
        SendOutcome::Passthrough => true,
        // Backpressure: dropping is correct for IP traffic, whose own transport
        // retransmits, and it keeps the queue bounded.
        SendOutcome::Dropped => return,
    };
    let mut datagrams = Vec::new();
    hydra.drain_datagrams(&mut datagrams);
    if passthrough {
        // Oversized packet or exhausted stream budget: send it as a plain
        // payload so the peer still receives it.
        seal_and_queue(tunnel, packet, output, endpoint, packets);
    }
    for datagram in datagrams {
        seal_and_queue(tunnel, &datagram, output, endpoint, packets);
    }
}

/// Encapsulate one payload and append everything awgtun produced for it,
/// including whatever its outgoing queue already held.
fn seal_and_queue(
    tunnel: &mut Tunn,
    payload: &[u8],
    output: &mut [u8],
    endpoint: Option<SocketAddr>,
    packets: &mut Vec<NetworkPacket>,
) {
    if let TunnResult::WriteToNetwork(sealed) = tunnel.encapsulate(payload, output) {
        let sealed = Bytes::copy_from_slice(sealed);
        let mut queued = drain_peer_queue(tunnel);
        queued.push(sealed);
        packets.extend(network_packets(endpoint, queued));
    }
}

/// Feed one decapsulated payload to the multiplexer.
///
/// `None` means "this was not a HYDRA envelope, treat it as an ordinary IP
/// packet". `Some(packets)` means it was, and carries the inner packets that
/// were delivered — possibly none, when the datagram held only control frames.
fn hydra_inbound(hydra: Option<&mut PeerHydra>, payload: &[u8]) -> Option<Vec<Bytes>> {
    let hydra = hydra?;
    let frames = hydra::frames_region(payload)?;
    // An envelope arrived from this peer inside an authenticated datagram:
    // that, and only that, is proof the peer speaks HYDRA.
    hydra.confirm(Instant::now());
    let mut received = Vec::new();
    if hydra.mux.receive(frames, &mut received).is_err() {
        // A malformed envelope costs this datagram, not the tunnel.
        return Some(Vec::new());
    }
    let mut packets = Vec::new();
    for event in received {
        match event {
            Received::Packet { data, .. } | Received::Bytes { data, .. } => {
                packets.push(Bytes::from(data));
            }
            _ => {}
        }
    }
    Some(packets)
}

/// Keep the inner packets whose source address the peer is allowed to claim.
fn extend_allowed(packets: &mut Vec<Bytes>, allowed_ips: &[IpPrefix], inner: Vec<Bytes>) {
    for packet in inner {
        if let Some(source) = hydra::ip_source(&packet) {
            if source_is_allowed(allowed_ips, source) {
                packets.push(packet);
            }
        }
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
                match hydra_inbound(peer.hydra.as_mut(), bytes) {
                    Some(inner) => extend_allowed(&mut tunnel_packets, &peer.allowed_ips, inner),
                    None => {
                        if source_is_allowed(&peer.allowed_ips, IpAddr::V4(source_ip)) {
                            tunnel_packets.push(Bytes::copy_from_slice(bytes));
                        }
                    }
                }
                break;
            }
            TunnResult::WriteToTunnelV6(bytes, source_ip) => {
                accepted = true;
                authenticated = true;
                match hydra_inbound(peer.hydra.as_mut(), bytes) {
                    Some(inner) => extend_allowed(&mut tunnel_packets, &peer.allowed_ips, inner),
                    None => {
                        if source_is_allowed(&peer.allowed_ips, IpAddr::V6(source_ip)) {
                            tunnel_packets.push(Bytes::copy_from_slice(bytes));
                        }
                    }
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

        // HYDRA data that was blocked on flow control, or that did not fit the
        // datagram it was queued for, drains on the timer tick.
        {
            let PeerRuntime { tunnel, hydra, .. } = peer;
            if let Some(hydra) = hydra.as_mut() {
                let probed = hydra.tick(Instant::now());
                // Never put HYDRA on the wire for an auto-mode peer that has
                // not answered in HYDRA, except for the probe itself.
                if (probed || hydra.active()) && hydra.mux.has_pending() {
                    let mut datagrams = Vec::new();
                    hydra.drain_datagrams(&mut datagrams);
                    for datagram in datagrams {
                        seal_and_queue(tunnel, &datagram, output, endpoint, &mut packets);
                    }
                }
            }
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

/// Send every datagram the engine produced in this wake-up through the
/// ordinary per-datagram path.
///
/// Control datagrams (handshake, cookie) bypass Titanium's pacing entirely.
/// Data datagrams first ask [`TitaniumPacer::reserve`] how long the caller may
/// wait before sending; if the schedule is in the future the caller sleeps
/// until it, which is also where the waiting lives when the socket buffer is
/// full.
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

/// Send one datagram through the ordinary per-datagram path, waiting for the
/// socket when necessary.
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

    #[test]
    fn the_per_datagram_send_path_delivers() {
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
            // This test exercises the plain data path on purpose: HYDRA stays
            // out of the picture, exactly as it does for a config without it.
            hydra: None,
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
    fn hydra_envelopes_carry_inner_packets_between_two_endpoints() {
        let settings = HydraSettings::new(128, 1 << 20, 1 << 18, 1200);
        let now = Instant::now();
        let mut client =
            PeerHydra::new(hydra::Role::Client, hydra::Mode::Always, settings, now);
        let mut server =
            PeerHydra::new(hydra::Role::Server, hydra::Mode::Always, settings, now);

        let mut packet = vec![0u8; 20 + 8 + 32];
        let total = packet.len() as u16;
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&total.to_be_bytes());
        packet[9] = 17;
        packet[12..16].copy_from_slice(&[10, 0, 0, 1]);
        packet[16..20].copy_from_slice(&[10, 0, 0, 2]);
        packet[20..22].copy_from_slice(&5353u16.to_be_bytes());
        packet[22..24].copy_from_slice(&5353u16.to_be_bytes());

        assert_eq!(client.push_packet(&packet), SendOutcome::Queued);
        let mut datagrams = Vec::new();
        client.drain_datagrams(&mut datagrams);
        assert!(!datagrams.is_empty(), "the multiplexer produced a datagram");

        let mut delivered = Vec::new();
        for datagram in datagrams {
            // Each datagram is a valid AmneziaWG payload: an IP-shaped
            // envelope that `frames_region` recognises.
            assert!(hydra::frames_region(&datagram).is_some());
            if let Some(inner) = hydra_inbound(Some(&mut server), &datagram) {
                delivered.extend(inner);
            }
        }
        assert_eq!(delivered.len(), 1, "exactly one inner packet came back");
        assert_eq!(delivered[0].as_ref(), &packet[..]);

        // The server can answer on the same stream; the client decodes it.
        let mut reply = vec![0u8; 20 + 8 + 8];
        let total = reply.len() as u16;
        reply[0] = 0x45;
        reply[2..4].copy_from_slice(&total.to_be_bytes());
        reply[9] = 17;
        reply[12..16].copy_from_slice(&[10, 0, 0, 2]);
        reply[16..20].copy_from_slice(&[10, 0, 0, 1]);
        reply[20..22].copy_from_slice(&5353u16.to_be_bytes());
        reply[22..24].copy_from_slice(&5353u16.to_be_bytes());
        assert_eq!(server.push_packet(&reply), SendOutcome::Queued);
        let mut answers = Vec::new();
        server.drain_datagrams(&mut answers);
        let mut back = Vec::new();
        for datagram in answers {
            if let Some(inner) = hydra_inbound(Some(&mut client), &datagram) {
                back.extend(inner);
            }
        }
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].as_ref(), &reply[..]);
    }

    #[test]
    fn a_plain_ip_payload_is_not_mistaken_for_a_hydra_envelope() {
        let mut packet = vec![0u8; 40];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&40u16.to_be_bytes());
        packet[9] = 6;
        assert!(hydra::frames_region(&packet).is_none());

        let settings = HydraSettings::new(64, 1 << 20, 1 << 18, 1200);
        let mut peer = PeerHydra::new(
            hydra::Role::Client,
            hydra::Mode::Auto,
            settings,
            Instant::now(),
        );
        assert!(hydra_inbound(Some(&mut peer), &packet).is_none());
        assert!(!peer.active(), "a plain payload is not proof of capability");
    }

    fn udp_probe_packet(source: [u8; 4], destination: [u8; 4]) -> Vec<u8> {
        let mut packet = vec![0u8; 20 + 8 + 16];
        let total = packet.len() as u16;
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&total.to_be_bytes());
        packet[9] = 17;
        packet[12..16].copy_from_slice(&source);
        packet[16..20].copy_from_slice(&destination);
        packet[20..22].copy_from_slice(&5353u16.to_be_bytes());
        packet[22..24].copy_from_slice(&5353u16.to_be_bytes());
        packet
    }

    #[test]
    fn auto_mode_starts_on_the_plain_path_and_probes_once() {
        let now = Instant::now();
        let settings = HydraSettings::new(64, 1 << 20, 1 << 18, 1200);
        let mut peer =
            PeerHydra::new(hydra::Role::Client, hydra::Mode::Auto, settings, now);
        // `encapsulate_packet` only frames traffic for a peer that is
        // `active()`, so until the peer answers, packets take the untouched
        // plain path even though the multiplexer itself would accept them.
        assert!(!peer.active(), "auto mode starts on the plain data path");

        // The first probe is due at once and is a single envelope.
        assert!(peer.tick(now), "the first probe is due immediately");
        let mut datagrams = Vec::new();
        peer.drain_datagrams(&mut datagrams);
        assert_eq!(datagrams.len(), 1);
        assert!(hydra::frames_region(&datagrams[0]).is_some());

        // The next probe waits for the backoff, and the peer stays plain.
        assert!(!peer.tick(now), "the backoff has not elapsed");
        assert!(!peer.active());
    }

    #[test]
    fn a_peer_is_promoted_only_after_it_answers_in_hydra() {
        let now = Instant::now();
        let settings = HydraSettings::new(64, 1 << 20, 1 << 18, 1200);
        let mut client =
            PeerHydra::new(hydra::Role::Client, hydra::Mode::Auto, settings, now);
        let mut server =
            PeerHydra::new(hydra::Role::Server, hydra::Mode::Auto, settings, now);

        assert!(client.tick(now));
        let mut probe = Vec::new();
        client.drain_datagrams(&mut probe);
        assert!(!probe.is_empty());

        let mut inner = Vec::new();
        for datagram in probe {
            if let Some(packets) = hydra_inbound(Some(&mut server), &datagram) {
                inner.extend(packets);
            }
        }
        assert!(inner.is_empty(), "a PING carries no inner packet");
        assert!(server.mux.has_pending(), "HYDRA answers the PING");

        let mut replies = Vec::new();
        server.drain_datagrams(&mut replies);
        assert!(!replies.is_empty());
        assert!(
            !client.active(),
            "the peer has not been heard from yet, so it stays plain"
        );

        for datagram in replies {
            assert!(hydra_inbound(Some(&mut client), &datagram).is_some());
        }
        assert!(client.active(), "the peer's own envelope proves capability");
        assert_eq!(
            client.push_packet(&udp_probe_packet([10, 0, 0, 1], [10, 0, 0, 2])),
            SendOutcome::Queued,
            "a confirmed peer is multiplexed"
        );
    }

    #[test]
    fn a_confirmed_peer_is_pinged_and_then_demoted_when_it_goes_silent() {
        let now = Instant::now();
        let settings = HydraSettings::new(64, 1 << 20, 1 << 18, 1200);
        let mut peer =
            PeerHydra::new(hydra::Role::Client, hydra::Mode::Auto, settings, now);
        peer.confirm(now);
        assert!(peer.active());

        // Quiet but recent evidence: nothing to send yet.
        assert!(!peer.tick(now));
        // After the capability ping interval the peer is pinged.
        assert!(peer.tick(now + HYDRA_CAPABILITY_PING));

        // With no envelope in answer, the peer is demoted to the plain path
        // instead of black-holing the tunnel.
        assert!(!peer.tick(now + HYDRA_CAPABILITY_TIMEOUT + Duration::from_secs(1)));
        assert!(!peer.active());
        assert!(peer.flows.is_empty(), "stream state is reset on demotion");
        assert!(!peer.mux.has_pending(), "a demoted peer queues nothing");
        // ... and it starts probing again, immediately.
        assert!(peer.tick(now + HYDRA_CAPABILITY_TIMEOUT + Duration::from_secs(1)));
    }

    #[test]
    fn always_mode_multiplexes_without_any_probe() {
        let now = Instant::now();
        let settings = HydraSettings::new(64, 1 << 20, 1 << 18, 1200);
        let mut peer =
            PeerHydra::new(hydra::Role::Client, hydra::Mode::Always, settings, now);
        assert!(peer.active());
        assert!(!peer.tick(now), "always mode does not probe");
        assert_eq!(
            peer.push_packet(&udp_probe_packet([10, 0, 0, 1], [10, 0, 0, 2])),
            SendOutcome::Queued
        );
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
