use crate::config::{parse_userspace_config, select_route, IpPrefix, PortRotation, Route};
use crate::congestion::UdpPacer;
use crate::frame::encode_frame;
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
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket as StdUdpSocket};
use std::os::fd::{AsRawFd, IntoRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering};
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
// Datagrams pulled from one UDP socket per readiness cycle. quinn-udp uses
// recvmmsg here, and GRO (when the kernel supports it) may coalesce several
// equal-size datagrams into a single slot; each slot is sized to hold the
// largest datagram or GRO list the kernel can produce.
const UDP_RECV_BATCH: usize = 8;
// Upper bound on the datagrams merged into one GSO send, mirroring quinn's
// own transmit cap so a train cannot outgrow the socket send buffer.
const MAX_GSO_TRAIN: usize = 10;
// Pre-bound local sockets cycled through by port rotation. Every socket is
// bound and handed to VpnService.protect before the engine starts, so a hop
// never has to create (and protect) a descriptor at runtime; all of them
// keep receiving so replies addressed to the previous source port are not
// lost while the server is still roaming to the new one.
const SOCKET_POOL_SIZE: usize = 4;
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

/// One hop target of the port-rotation pool: the IPv4 socket plus its
/// same-port IPv6 companion (absent when the platform has no IPv6).
struct UdpPair {
    v4: StdUdpSocket,
    v6: Option<StdUdpSocket>,
}

pub(crate) struct EngineRecord {
    state: Arc<Mutex<EngineState>>,
    tun_fd: Mutex<Option<OwnedFd>>,
    udp: Mutex<Option<Vec<UdpPair>>>,
    port_rotation: Option<PortRotation>,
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
            });
        }

        // Rotation keeps several pre-bound sockets so a hop can switch the
        // local source port without creating (and protecting) descriptors
        // after the engine starts. The config parser already drops rotation
        // when the user pinned a listen port.
        let pool_size = if parsed.port_rotation.is_some() {
            SOCKET_POOL_SIZE
        } else {
            1
        };
        let mut udp = Vec::with_capacity(pool_size);
        for index in 0..pool_size {
            // The first entry honours listen_port; the rest take ephemeral
            // ports so the pool never collides with itself.
            let requested_port = if index == 0 { parsed.listen_port } else { 0 };
            let v4 = match bind_udp_socket(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), requested_port),
                false,
            ) {
                Ok(socket) => socket,
                // Only the first socket is mandatory; a later failure just
                // leaves a smaller pool.
                Err(_) if index > 0 => break,
                Err(_) => return Err("unable to open IPv4 UDP socket".to_owned()),
            };
            let bound_listen_port = v4
                .local_addr()
                .map_err(|_| "unable to determine UDP listen port".to_owned())?
                .port();

            // Keep the dual-stack sockets on one port: the IPv6 companion
            // mirrors each pool entry's IPv4 port.
            // Android devices without IPv6 support can still use IPv4 peers.
            // If a configured peer requires IPv6, fail early instead of
            // silently bringing up a tunnel that can never send packets to
            // it.
            let v6 = bind_udp_socket(
                SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), bound_listen_port),
                true,
            )
            .ok();
            udp.push(UdpPair { v4, v6 });
        }
        if udp.iter().any(|pair| pair.v6.is_none())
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
            udp: Mutex::new(Some(udp)),
            port_rotation: parsed.port_rotation,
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
        let Some(udp) = self.udp.lock().take() else {
            return false;
        };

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
            udp,
            self.port_rotation,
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
        self.udp
            .lock()
            .as_ref()
            .and_then(|pool| pool.first())
            .map(|pair| pair.v4.as_raw_fd())
            .unwrap_or(-1)
    }

    pub(crate) fn socket_v6_fd(&self) -> RawFd {
        self.udp
            .lock()
            .as_ref()
            .and_then(|pool| pool.first())
            .and_then(|pair| pair.v6.as_ref())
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

/// A UDP socket driven by Tokio readiness, with quinn-udp's offload state
/// (GSO/GRO, ECN and packet-info control messages) applied to the descriptor.
struct AsyncUdpSocket {
    io: UdpSocket,
    state: UdpSocketState,
}

impl AsyncUdpSocket {
    fn new(socket: StdUdpSocket) -> io::Result<Self> {
        // UdpSocketState probes offload support, enables the receive-side
        // control messages and switches the descriptor to non-blocking mode
        // before Tokio takes over readiness registration.
        let state = UdpSocketState::new(UdpSockRef::from(&socket))?;
        let io = UdpSocket::from_std(socket)?;
        Ok(Self { io, state })
    }

    /// The largest GSO train the platform currently accepts; 1 means offload
    /// is unavailable or was disabled after a kernel refusal.
    fn max_gso_segments(&self) -> usize {
        self.state.max_gso_segments()
    }

    /// Receives up to `bufs.len()` datagrams in one syscall. GRO-capable
    /// kernels may coalesce several equal-size datagrams into one slot; each
    /// `RecvMeta` then describes that slot through `len` and `stride`.
    async fn recv(
        &self,
        bufs: &mut [IoSliceMut<'_>],
        metas: &mut [RecvMeta],
    ) -> io::Result<usize> {
        loop {
            self.io.readable().await?;
            match self
                .io
                .try_io(Interest::READABLE, || {
                    self.state.recv(UdpSockRef::from(&self.io), bufs, metas)
                })
            {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                result => return result,
            }
        }
    }

    /// Sends one transmit, waiting for writability instead of failing with
    /// `WouldBlock`.
    async fn send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        loop {
            self.io.writable().await?;
            match self
                .io
                .try_io(Interest::WRITABLE, || {
                    self.state.try_send(UdpSockRef::from(&self.io), transmit)
                })
            {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                result => return result,
            }
        }
    }
}

/// Live sockets for one rotation slot.
#[derive(Clone)]
struct SocketPair {
    v4: Arc<AsyncUdpSocket>,
    v6: Option<Arc<AsyncUdpSocket>>,
}

#[derive(Clone)]
struct SocketSet {
    pool: Vec<SocketPair>,
    // Shared with the hop task: the index of the socket sends go out from.
    // Receives keep running on every pool entry.
    active: Arc<AtomicUsize>,
    amnezia: Amnezia3Config,
    pacer: Arc<UdpPacer>,
}

impl SocketSet {
    fn for_address(&self, address: SocketAddr) -> Option<Arc<AsyncUdpSocket>> {
        let pair = self.pool.get(self.active.load(Ordering::Relaxed))?;
        if address.is_ipv4() {
            Some(Arc::clone(&pair.v4))
        } else {
            pair.v6.as_ref().map(Arc::clone)
        }
    }
}

async fn run_engine(
    state: Arc<Mutex<EngineState>>,
    tun_fd: OwnedFd,
    udp_pool: Vec<UdpPair>,
    port_rotation: Option<PortRotation>,
    mut stop: watch::Receiver<bool>,
    startup: oneshot::Sender<Result<(), String>>,
) {
    // SAFETY: the descriptor is the owned Android VpnService TUN fd that
    // EngineRecord took over from JNI. tun-rs becomes its sole owner and
    // closes it if adoption fails.
    let tun = match unsafe { AsyncDevice::from_fd(tun_fd.into_raw_fd()) } {
        Ok(device) => Arc::new(device),
        Err(error) => {
            let message = format!("failed to register TUN descriptor: {error}");
            eprintln!("[awg-rust] {message}");
            let _ = startup.send(Err(message));
            return;
        }
    };

    let mut pool = Vec::with_capacity(udp_pool.len());
    for pair in udp_pool {
        let v4 = match AsyncUdpSocket::new(pair.v4) {
            Ok(socket) => socket,
            Err(error) => {
                let message = format!("failed to register IPv4 UDP socket: {error}");
                eprintln!("[awg-rust] {message}");
                let _ = startup.send(Err(message));
                return;
            }
        };
        let v6 = match pair.v6 {
            Some(socket) => match AsyncUdpSocket::new(socket) {
                Ok(socket) => Some(socket),
                Err(error) => {
                    let message = format!("failed to register IPv6 UDP socket: {error}");
                    eprintln!("[awg-rust] {message}");
                    let _ = startup.send(Err(message));
                    return;
                }
            },
            None => None,
        };
        pool.push(SocketPair {
            v4: Arc::new(v4),
            v6: v6.map(Arc::new),
        });
    }

    let amnezia = state.lock().amnezia.clone();
    let sockets = SocketSet {
        pool,
        active: Arc::new(AtomicUsize::new(0)),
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
    for pair in &sockets.pool {
        tasks.spawn(network_to_tun(
            Arc::clone(&pair.v4),
            sockets.clone(),
            Arc::clone(&tun),
            Arc::clone(&state),
            Arc::clone(&tun_write_lock),
            BytesMut::with_capacity(MAX_PACKET_SIZE),
        ));
        if let Some(v6) = &pair.v6 {
            tasks.spawn(network_to_tun(
                Arc::clone(v6),
                sockets.clone(),
                Arc::clone(&tun),
                Arc::clone(&state),
                Arc::clone(&tun_write_lock),
                BytesMut::with_capacity(MAX_PACKET_SIZE),
            ));
        }
    }
    tasks.spawn(tunnel_timers(
        Arc::clone(&state),
        sockets.clone(),
        BytesMut::with_capacity(MAX_PACKET_SIZE),
    ));
    if let Some(rotation) = port_rotation.filter(|_| sockets.pool.len() >= 2) {
        tasks.spawn(port_hopper(sockets.clone(), rotation));
    }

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
        let read = tun.recv(&mut input[..]).await?;
        if read == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "TUN closed"));
        }

        let packets = encapsulate_packet(&state, &input[..read], &mut output[..]);
        send_network_packets(&sockets, packets).await;
    }
}

async fn network_to_tun(
    socket: Arc<AsyncUdpSocket>,
    sockets: SocketSet,
    tun: Arc<AsyncDevice>,
    state: Arc<Mutex<EngineState>>,
    tun_write_lock: Arc<AsyncMutex<()>>,
    mut output: BytesMut,
) -> io::Result<()> {
    output.resize(MAX_PACKET_SIZE, 0);
    let mut buffer = vec![0u8; UDP_RECV_BATCH * MAX_PACKET_SIZE];
    let mut metas = [RecvMeta::default(); UDP_RECV_BATCH];

    loop {
        // quinn-udp fills several slots per recvmmsg/GRO cycle; the borrow of
        // `buffer` ends with this block so the datagrams can be read next.
        let received = {
            let mut chunks = buffer.chunks_mut(MAX_PACKET_SIZE).map(IoSliceMut::new);
            let mut bufs: [IoSliceMut<'_>; UDP_RECV_BATCH] =
                std::array::from_fn(|_| chunks.next().expect("one slot per batch entry"));
            socket.recv(&mut bufs, &mut metas).await?
        };

        for index in 0..received {
            let meta = &metas[index];
            let start = index * MAX_PACKET_SIZE;
            // The kernel never reports more than one slot's worth of bytes;
            // clamp anyway so a hostile or buggy source cannot panic the pump.
            let payload = &buffer[start..start + meta.len.min(MAX_PACKET_SIZE)];
            // A GRO list holds equal-size datagrams separated by `stride`,
            // with only the trailing one allowed to be shorter.
            let stride = meta.stride.max(1);
            for datagram in payload.chunks(stride) {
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

async fn write_tun_packet(
    tun: &AsyncDevice,
    write_lock: &AsyncMutex<()>,
    packet: &[u8],
) -> io::Result<()> {
    let _write_guard = write_lock.lock().await;
    let written = tun.send(packet).await?;
    if written != packet.len() {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "TUN accepted a partial IP packet",
        ));
    }
    Ok(())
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

/// Handshake and cookie datagrams bypass the pacing queue. Classification is
/// local only; the bytes sent on the wire are unchanged.
fn is_control_packet(config: &Amnezia3Config, bytes: &[u8]) -> bool {
    PacketClassifier::from_config(config)
        .classify(bytes)
        .is_some_and(|classified| {
            matches!(
                classified.msg_size,
                Some(HANDSHAKE_INIT_SIZE)
                    | Some(HANDSHAKE_RESPONSE_SIZE)
                    | Some(COOKIE_REPLY_SIZE)
            )
        })
}

async fn send_network_packets(sockets: &SocketSet, packets: Vec<NetworkPacket>) {
    let mut index = 0;
    while index < packets.len() {
        let packet = &packets[index];
        let Some(socket) = sockets.for_address(packet.endpoint) else {
            index += 1;
            continue;
        };

        let is_control = is_control_packet(&sockets.amnezia, &packet.bytes);
        let segment_size = packet.bytes.len();

        // Consecutive equal-size datagrams to one endpoint ride a single GSO
        // sendmsg. Control traffic forms its own trains so latency-sensitive
        // handshakes never wait behind paced data packets.
        let mut train_len = 1;
        while train_len < MAX_GSO_TRAIN && index + train_len < packets.len() {
            let next = &packets[index + train_len];
            if next.endpoint != packet.endpoint
                || next.bytes.len() != segment_size
                || is_control_packet(&sockets.amnezia, &next.bytes) != is_control
            {
                break;
            }
            train_len += 1;
        }
        let train_len = train_len.min(socket.max_gso_segments()).max(1);

        let total_bytes: usize = packets[index..index + train_len]
            .iter()
            .map(|queued| queued.bytes.len())
            .sum();

        // A whole train is reserved from the pacer at once: quinn-udp emits
        // its segments back to back, and the reservation keeps the average
        // per-endpoint rate identical to per-packet pacing.
        if !is_control {
            sockets.pacer.wait(packet.endpoint, total_bytes).await;
        }

        let result = if train_len == 1 {
            socket
                .send(&Transmit {
                    destination: packet.endpoint,
                    ecn: None,
                    contents: packet.bytes.as_ref(),
                    segment_size: None,
                    src_ip: None,
                })
                .await
        } else {
            let mut train = Vec::with_capacity(total_bytes);
            for queued in &packets[index..index + train_len] {
                train.extend_from_slice(&queued.bytes);
            }
            socket
                .send(&Transmit {
                    destination: packet.endpoint,
                    ecn: None,
                    contents: train.as_slice(),
                    segment_size: Some(segment_size),
                    src_ip: None,
                })
                .await
        };

        match result {
            Ok(()) => {}
            Err(error) => {
                eprintln!("[awg-rust] UDP send failed: {error}");
                sockets.pacer.on_send_error(packet.endpoint);
            }
        }
        index += train_len;
    }
}

/// Periodically switch the socket sends go out from, so the outer 5-tuple
/// of the tunnel changes and a long-lived flow never stays pinned to one
/// local port. Every pool socket keeps receiving, so replies the server
/// still addresses to the previous source port arrive until it roams to
/// the new one on the first packet sent from it.
///
/// Returns `io::Result` only to share the engine task group's output type;
/// the loop itself never exits.
async fn port_hopper(sockets: SocketSet, rotation: PortRotation) -> io::Result<()> {
    loop {
        // Uniform delay inside the configured window so the hops
        // themselves are not a metronome either.
        let span = rotation
            .max_secs
            .saturating_sub(rotation.min_secs)
            .saturating_add(1);
        let offset = getrandom::u32()
            .map(|sample| u64::from(sample % span))
            .unwrap_or(0);
        let delay = Duration::from_secs(u64::from(rotation.min_secs) + offset);
        time::sleep(delay).await;

        let pool_len = sockets.pool.len();
        let current = sockets.active.load(Ordering::Relaxed);
        let sample = getrandom::u32().unwrap_or(0);
        let next = hop_target(current, pool_len, sample);
        if next != current {
            sockets.active.store(next, Ordering::Relaxed);
            eprintln!("[awg-rust] port rotation: local socket {next}");
        }
    }
}

/// Map an unconstrained random sample onto a pool slot other than
/// `current`. `pool_len < 2` has no other slot, so the active socket stays
/// put.
fn hop_target(current: usize, pool_len: usize, sample: u32) -> usize {
    if pool_len < 2 {
        return current;
    }
    let others = (pool_len - 1) as u32;
    let mut next = (sample % others) as usize;
    if next >= current {
        next += 1;
    }
    next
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

/// Flat list of every UDP descriptor the engine may send from, in pool
/// order. The Java side protects all of them before `awgStart`, which is
/// what lets port rotation switch sockets at runtime without ever sending
/// through an unprotected descriptor.
pub(crate) fn socket_fds(handle: i32) -> Vec<RawFd> {
    let Some(engine) = find(handle) else {
        return Vec::new();
    };
    let udp = engine.udp.lock();
    let Some(pool) = udp.as_ref() else {
        return Vec::new();
    };
    let mut fds = Vec::with_capacity(pool.len() * 2);
    for pair in pool {
        fds.push(pair.v4.as_raw_fd());
        if let Some(v6) = &pair.v6 {
            fds.push(v6.as_raw_fd());
        }
    }
    fds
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
    fn ipv4_and_ipv6_sockets_share_the_selected_listen_port() {
        let ipv4 = bind_udp_socket("0.0.0.0:0".parse().unwrap(), false).unwrap();
        let listen_port = ipv4.local_addr().unwrap().port();
        assert_ne!(listen_port, 0);

        if let Ok(ipv6) = bind_udp_socket(format!("[::]:{listen_port}").parse().unwrap(), true) {
            assert_eq!(ipv6.local_addr().unwrap().port(), listen_port);
        }
    }

    #[test]
    fn hop_target_never_repeats_the_active_socket() {
        for current in 0..SOCKET_POOL_SIZE {
            for sample in 0..64 {
                let next = hop_target(current, SOCKET_POOL_SIZE, sample);
                assert_ne!(next, current);
                assert!(next < SOCKET_POOL_SIZE);
            }
        }
        // A single-slot pool has nowhere to hop.
        assert_eq!(hop_target(0, 1, 42), 0);
        assert_eq!(hop_target(2, 1, 42), 2);
    }
}
