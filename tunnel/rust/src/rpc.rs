use crate::proto::awg::session::v1::{
    GetPeerPacingStatsRequest, GetPeerPacingStatsResponse, GetSessionMetadataRequest,
    PeerPacingStats as RpcPeerPacingStats, SessionMetadata as RpcSessionMetadata, SessionService,
    SessionServiceClient,
};
use crate::session::SessionMetadata;
use connectrpc::client::{ClientConfig, HttpClient};
use connectrpc::{
    ConnectError, RequestContext, Response, Router, Server, ServiceRequest, ServiceResult,
};
use parking_lot::Mutex;
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

/// One raw per-peer counter sample, exactly as reported by awgtun's
/// `Tunn::stats()` on an engine timer tick. The engine publishes these into
/// [`PacingFeed`]; the RPC handler converts them into delivered/elapsed
/// pacing feedback.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct RawPacingSample {
    pub(crate) public_key: [u8; 32],
    pub(crate) endpoint: SocketAddr,
    pub(crate) rx_bytes: u64,
    pub(crate) loss: f32,
    pub(crate) rtt_ms: Option<u32>,
}

/// Shared pacing-data feed backing `SessionService.GetPeerPacingStats`.
///
/// The engine timer publishes the latest raw counters here on every tick.
/// `snapshot` (called from the RPC handler) derives, per peer, the bytes
/// delivered and the time elapsed since the previous RPC call, and advances
/// that baseline. The first call for a peer establishes the baseline and
/// reports zero delivered/elapsed. Publishing never consumes the baseline,
/// and the handler never locks engine state: it only reads this feed.
#[derive(Default)]
pub(crate) struct PacingFeed {
    latest: Mutex<Vec<RawPacingSample>>,
    baseline: Mutex<HashMap<[u8; 32], (u64, Instant)>>,
}

impl PacingFeed {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Replace the latest raw counters. Called by the engine timer task.
    pub(crate) fn publish(&self, samples: Vec<RawPacingSample>) {
        *self.latest.lock() = samples;
    }

    /// Build the RPC response for `now`, advancing the per-peer baseline to
    /// the counters being returned.
    fn snapshot(&self, now: Instant) -> Vec<RpcPeerPacingStats> {
        let latest = self.latest.lock();
        let mut baseline = self.baseline.lock();
        let mut seen = HashSet::with_capacity(latest.len());
        let mut peers = Vec::with_capacity(latest.len());

        for sample in latest.iter() {
            seen.insert(sample.public_key);
            let (delivered_bytes, elapsed) = match baseline.get(&sample.public_key) {
                Some(&(previous_rx, previous_at)) => (
                    sample.rx_bytes.saturating_sub(previous_rx),
                    now.saturating_duration_since(previous_at),
                ),
                None => (0, Duration::ZERO),
            };
            baseline.insert(sample.public_key, (sample.rx_bytes, now));
            peers.push(RpcPeerPacingStats {
                endpoint_ip: sample.endpoint.ip().to_string(),
                endpoint_port: u32::from(sample.endpoint.port()),
                public_key: sample.public_key.to_vec(),
                rx_bytes: sample.rx_bytes,
                delivered_bytes,
                elapsed_ms: elapsed.as_millis().min(u64::MAX as u128) as u64,
                rtt_ms: sample.rtt_ms,
                loss: sample.loss,
                ..Default::default()
            });
        }
        // Drop baselines for peers no longer present (e.g. after roaming to
        // a replacement configuration) so the map cannot grow unboundedly.
        baseline.retain(|public_key, _| seen.contains(public_key));
        peers
    }
}

/// Build the loopback client the in-engine Titanium poller uses to fetch
/// pacing feedback from this same process's RPC server. Returns `None` only
/// if the (internally constructed) loopback URI fails to parse.
pub(crate) fn pacing_client(port: u16) -> Option<SessionServiceClient<HttpClient>> {
    let uri: connectrpc::http::Uri = format!("http://127.0.0.1:{port}").parse().ok()?;
    Some(SessionServiceClient::new(
        HttpClient::plaintext(),
        ClientConfig::new(uri).with_default_timeout(Duration::from_secs(1)),
    ))
}

fn unix_ms_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u64::MAX as u128) as u64
}

pub(crate) struct SessionRpcServer {
    port: u16,
    shutdown: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

impl SessionRpcServer {
    pub(crate) async fn bind(
        session: Arc<Mutex<Option<SessionMetadata>>>,
        pacing: Arc<PacingFeed>,
    ) -> Result<Self, String> {
        let address = SocketAddr::from(([127, 0, 0, 1], 0));
        let bound = Server::bind(address)
            .await
            .map_err(|error| format!("unable to bind the local ConnectRPC listener: {error}"))?;
        let port = bound
            .local_addr()
            .map_err(|error| format!("unable to read the ConnectRPC listener address: {error}"))?
            .port();

        let service = Arc::new(SessionRpcService { session, pacing });
        let router = Router::new().add_service(service);
        let (shutdown, shutdown_rx) = oneshot::channel();
        let serving = bound.serve(router);
        let task = tokio::spawn(async move {
            tokio::select! {
                result = serving => {
                    if let Err(error) = result {
                        eprintln!("[awg-rust] local ConnectRPC server stopped: {error}");
                    }
                }
                _ = shutdown_rx => {}
            }
        });

        Ok(Self {
            port,
            shutdown,
            task,
        })
    }

    pub(crate) fn port(&self) -> u16 {
        self.port
    }

    pub(crate) async fn shutdown(self) {
        let _ = self.shutdown.send(());
        let _ = self.task.await;
    }
}

struct SessionRpcService {
    session: Arc<Mutex<Option<SessionMetadata>>>,
    pacing: Arc<PacingFeed>,
}

impl SessionRpcService {
    fn metadata(&self) -> Result<RpcSessionMetadata, ConnectError> {
        self.session
            .lock()
            .as_ref()
            .map(SessionMetadata::to_rpc_message)
            .ok_or_else(|| ConnectError::unavailable("tunnel session is not active"))
    }

    fn pacing_stats(&self) -> Result<GetPeerPacingStatsResponse, ConnectError> {
        if self.session.lock().is_none() {
            return Err(ConnectError::unavailable("tunnel session is not active"));
        }
        Ok(GetPeerPacingStatsResponse {
            peers: self.pacing.snapshot(Instant::now()),
            sampled_at_unix_ms: unix_ms_now(),
            ..Default::default()
        })
    }
}

#[allow(refining_impl_trait)]
impl SessionService for SessionRpcService {
    async fn get_session_metadata(
        &self,
        _context: RequestContext,
        _request: ServiceRequest<'_, GetSessionMetadataRequest>,
    ) -> ServiceResult<RpcSessionMetadata> {
        Response::ok(self.metadata()?)
    }

    async fn get_peer_pacing_stats(
        &self,
        _context: RequestContext,
        _request: ServiceRequest<'_, GetPeerPacingStatsRequest>,
    ) -> ServiceResult<GetPeerPacingStatsResponse> {
        Response::ok(self.pacing_stats()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn service(session: Option<SessionMetadata>) -> SessionRpcService {
        SessionRpcService {
            session: Arc::new(Mutex::new(session)),
            pacing: Arc::new(PacingFeed::new()),
        }
    }

    #[test]
    fn metadata_handler_maps_the_active_session_to_the_generated_message() {
        let session = SessionMetadata::new(2, [9; 32]);
        let expected = session.to_rpc_message();
        let service = service(Some(session));

        let message = service.metadata().unwrap();
        assert_eq!(message.session_id, expected.session_id);
        assert_eq!(message.created_at_unix_ms, expected.created_at_unix_ms);
        assert_eq!(message.peer_count, expected.peer_count);
        assert_eq!(message.config_sha3_256, expected.config_sha3_256);
    }

    #[test]
    fn metadata_handler_rejects_an_inactive_session() {
        let service = service(None);

        assert!(service.metadata().is_err());
    }

    #[test]
    fn pacing_handler_rejects_an_inactive_session() {
        let service = service(None);

        assert!(service.pacing_stats().is_err());
    }

    #[test]
    fn pacing_snapshot_reports_delivered_and_elapsed_since_the_previous_call() {
        let feed = PacingFeed::new();
        let endpoint: SocketAddr = "192.0.2.1:51820".parse().unwrap();
        let sample = |rx_bytes| RawPacingSample {
            public_key: [1; 32],
            endpoint,
            rx_bytes,
            loss: 0.25,
            rtt_ms: Some(20),
        };
        let t0 = Instant::now();

        feed.publish(vec![sample(1000)]);
        let first = feed.snapshot(t0);
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].endpoint_ip, "192.0.2.1");
        assert_eq!(first[0].endpoint_port, 51820);
        assert_eq!(first[0].public_key, vec![1; 32]);
        assert_eq!(first[0].rx_bytes, 1000);
        // First call only establishes the delivered/elapsed baseline.
        assert_eq!(first[0].delivered_bytes, 0);
        assert_eq!(first[0].elapsed_ms, 0);
        assert_eq!(first[0].rtt_ms, Some(20));
        assert_eq!(first[0].loss, 0.25);

        feed.publish(vec![sample(3000)]);
        let second = feed.snapshot(t0 + Duration::from_millis(200));
        assert_eq!(second[0].delivered_bytes, 2000);
        assert_eq!(second[0].elapsed_ms, 200);

        // A later snapshot with no new publishing still advances elapsed
        // against the unchanged cumulative counter.
        let third = feed.snapshot(t0 + Duration::from_millis(500));
        assert_eq!(third[0].delivered_bytes, 0);
        assert_eq!(third[0].elapsed_ms, 300);
    }
}
