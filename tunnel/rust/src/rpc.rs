use crate::pacing::{DeltaTracker, PacingFeed};
use crate::proto::awg::session::v1::{
    GetPeerPacingStatsRequest, GetPeerPacingStatsResponse, GetSessionMetadataRequest,
    PeerPacingStats as RpcPeerPacingStats, SessionMetadata as RpcSessionMetadata, SessionService,
};
use crate::session::SessionMetadata;
use connectrpc::{
    ConnectError, RequestContext, Response, Router, Server, ServiceRequest, ServiceResult,
};
use parking_lot::Mutex;
use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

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

        let service = Arc::new(SessionRpcService {
            session,
            pacing,
            deltas: Mutex::new(DeltaTracker::new()),
        });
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

/// The external, read-only view of the session.
///
/// This service is the Android UI's API, not Titanium's feedback path: Titanium
/// reads the same [`PacingFeed`] in-process (see `crate::titanium`), so an
/// unpolled or stalled RPC listener can neither delay nor distort pacing. The
/// handler keeps its own [`DeltaTracker`] for the same reason - the
/// delivered/elapsed window a client sees is the window since *that client's*
/// previous call, as the schema promises.
struct SessionRpcService {
    session: Arc<Mutex<Option<SessionMetadata>>>,
    pacing: Arc<PacingFeed>,
    deltas: Mutex<DeltaTracker>,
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
            peers: pacing_snapshot(&self.pacing, &mut self.deltas.lock(), Instant::now()),
            sampled_at_unix_ms: unix_ms_now(),
            ..Default::default()
        })
    }
}

/// Convert the raw feed into one RPC response, advancing `deltas`.
fn pacing_snapshot(
    feed: &PacingFeed,
    deltas: &mut DeltaTracker,
    now: Instant,
) -> Vec<RpcPeerPacingStats> {
    let samples = feed.samples();
    let mut seen = HashSet::with_capacity(samples.len());
    let mut peers = Vec::with_capacity(samples.len());

    for sample in &samples {
        seen.insert(sample.public_key);
        let delta = deltas.observe(sample, now);
        peers.push(RpcPeerPacingStats {
            endpoint_ip: sample.endpoint.ip().to_string(),
            endpoint_port: u32::from(sample.endpoint.port()),
            public_key: sample.public_key.to_vec(),
            rx_bytes: delta.rx_bytes,
            delivered_bytes: delta.delivered_bytes,
            elapsed_ms: delta.elapsed.as_millis().min(u64::MAX as u128) as u64,
            rtt_ms: sample.rtt_ms,
            loss: sample.loss,
            ..Default::default()
        });
    }
    // Drop baselines for peers no longer present (e.g. after roaming to a
    // replacement configuration) so the map cannot grow unboundedly.
    deltas.retain(&seen);
    peers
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
    use crate::pacing::RawPacingSample;
    use std::time::Duration;

    fn service(session: Option<SessionMetadata>) -> SessionRpcService {
        SessionRpcService {
            session: Arc::new(Mutex::new(session)),
            pacing: Arc::new(PacingFeed::new()),
            deltas: Mutex::new(DeltaTracker::new()),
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
        let mut deltas = DeltaTracker::new();
        let endpoint: SocketAddr = "192.0.2.1:51820".parse().unwrap();
        let sample = |rx_bytes| RawPacingSample {
            public_key: [1; 32],
            endpoint,
            rx_bytes,
            loss: 0.25,
            rtt_ms: Some(20),
        };
        let t0 = Instant::now();

        feed.publish(&[sample(1000)]);
        let first = pacing_snapshot(&feed, &mut deltas, t0);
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

        feed.publish(&[sample(3000)]);
        let second = pacing_snapshot(&feed, &mut deltas, t0 + Duration::from_millis(200));
        assert_eq!(second[0].delivered_bytes, 2000);
        assert_eq!(second[0].elapsed_ms, 200);

        // A later snapshot with no new publishing still advances elapsed
        // against the unchanged cumulative counter.
        let third = pacing_snapshot(&feed, &mut deltas, t0 + Duration::from_millis(500));
        assert_eq!(third[0].delivered_bytes, 0);
        assert_eq!(third[0].elapsed_ms, 300);
    }

    #[test]
    fn the_rpc_baseline_cannot_shorten_the_one_titanium_uses() {
        // The RPC handler and Titanium are independent consumers of one feed:
        // the UI polling at 20 Hz must not shrink Titanium's per-tick window.
        let feed = PacingFeed::new();
        let service = service(Some(SessionMetadata::new(1, [0; 32])));
        let mut titanium = DeltaTracker::new();
        let endpoint: SocketAddr = "192.0.2.1:51820".parse().unwrap();

        let t0 = Instant::now();
        feed.publish(&[RawPacingSample {
            public_key: [3; 32],
            endpoint,
            rx_bytes: 1_000,
            loss: 0.0,
            rtt_ms: None,
        }]);
        let _ = service.pacing_stats().unwrap();
        let _ = titanium.observe(&feed.samples()[0], t0);

        feed.publish(&[RawPacingSample {
            public_key: [3; 32],
            endpoint,
            rx_bytes: 101_000,
            loss: 0.0,
            rtt_ms: None,
        }]);
        // UI polls in between, then Titanium takes its own tick 200 ms later.
        let _ = service.pacing_stats().unwrap();
        let delta = titanium.observe(&feed.samples()[0], t0 + Duration::from_millis(200));
        assert_eq!(delta.delivered_bytes, 100_000);
        assert_eq!(delta.elapsed, Duration::from_millis(200));
    }
}
