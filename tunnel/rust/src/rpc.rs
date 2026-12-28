use crate::proto::awg::session::v1::{
    GetSessionMetadataRequest, GetTitaniumStateRequest, GetTitaniumStateResponse,
    ReportPacingSampleRequest, SessionMetadata as RpcSessionMetadata, SessionService,
    TitaniumPeerState as RpcTitaniumPeerState,
};
use crate::session::SessionMetadata;
use crate::titanium::{TitaniumPacer, TitaniumPeerSnapshot};
use connectrpc::{ConnectError, RequestContext, Response, Router, Server, ServiceRequest, ServiceResult};
use parking_lot::Mutex;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

pub(crate) struct SessionRpcServer {
    port: u16,
    shutdown: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

impl SessionRpcServer {
    pub(crate) async fn bind(
        session: Arc<Mutex<Option<SessionMetadata>>>,
        titanium: Arc<TitaniumPacer>,
    ) -> Result<Self, String> {
        let address = SocketAddr::from(([127, 0, 0, 1], 0));
        let bound = Server::bind(address)
            .await
            .map_err(|error| format!("unable to bind the local ConnectRPC listener: {error}"))?;
        let port = bound
            .local_addr()
            .map_err(|error| format!("unable to read the ConnectRPC listener address: {error}"))?
            .port();

        let service = Arc::new(SessionRpcService { session, titanium });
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
    // The same pacer instance the engine packet pumps pace through:
    // ReportPacingSample writes into it and the metadata/state reads below
    // snapshot it, so RPC and the data path always see one Titanium.
    titanium: Arc<TitaniumPacer>,
}

impl SessionRpcService {
    fn require_active_session(&self) -> Result<(), ConnectError> {
        let session = self.session.lock();
        if session.is_none() {
            return Err(ConnectError::unavailable("tunnel session is not active"));
        }
        Ok(())
    }

    fn metadata(&self) -> Result<RpcSessionMetadata, ConnectError> {
        let mut message = {
            let session = self.session.lock();
            let session = session
                .as_ref()
                .ok_or_else(|| ConnectError::unavailable("tunnel session is not active"))?;
            session.to_rpc_message()
        };
        message.titanium_peers = self.titanium_snapshots();
        Ok(message)
    }

    fn titanium_state(&self) -> Result<GetTitaniumStateResponse, ConnectError> {
        self.require_active_session()?;
        Ok(GetTitaniumStateResponse {
            peers: self.titanium_snapshots(),
            ..Default::default()
        })
    }

    fn report_sample(
        &self,
        endpoint: &str,
        delivered_bytes: u64,
        elapsed_ms: u64,
        rtt_ms: u64,
        loss_ppm: u32,
    ) -> Result<RpcTitaniumPeerState, ConnectError> {
        self.require_active_session()?;
        let endpoint: SocketAddr = endpoint.parse().map_err(|_| {
            ConnectError::invalid_argument(
                "endpoint must be a socket address such as 192.0.2.1:51820",
            )
        })?;
        if delivered_bytes > 0 && elapsed_ms == 0 {
            return Err(ConnectError::invalid_argument(
                "elapsed_ms must be positive when delivered_bytes is positive",
            ));
        }
        let rtt = (rtt_ms > 0).then(|| Duration::from_millis(rtt_ms));
        let snapshot = self.titanium.report_sample(
            endpoint,
            delivered_bytes,
            Duration::from_millis(elapsed_ms),
            rtt,
            loss_ppm,
            Instant::now(),
        );
        Ok(rpc_peer_state(snapshot))
    }

    fn titanium_snapshots(&self) -> Vec<RpcTitaniumPeerState> {
        self.titanium
            .snapshot(Instant::now())
            .into_iter()
            .map(rpc_peer_state)
            .collect()
    }
}

fn rpc_peer_state(snapshot: TitaniumPeerSnapshot) -> RpcTitaniumPeerState {
    RpcTitaniumPeerState {
        endpoint: snapshot.endpoint.to_string(),
        state: snapshot.state.rpc_code(),
        pacing_bps: snapshot.pacing_bps,
        bottleneck_bps: snapshot.bottleneck_bps,
        cwnd_bytes: snapshot.cwnd_bytes,
        min_rtt_ms: snapshot.min_rtt.map_or(0, duration_to_ms),
        last_rtt_ms: snapshot.last_rtt.map_or(0, duration_to_ms),
        loss_ppm: snapshot.loss_ppm,
        probe_cycle: snapshot.probe_cycle,
        ..Default::default()
    }
}

fn duration_to_ms(duration: Duration) -> u64 {
    duration.as_millis().min(u64::MAX as u128) as u64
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

    async fn get_titanium_state(
        &self,
        _context: RequestContext,
        _request: ServiceRequest<'_, GetTitaniumStateRequest>,
    ) -> ServiceResult<GetTitaniumStateResponse> {
        Response::ok(self.titanium_state()?)
    }

    async fn report_pacing_sample(
        &self,
        _context: RequestContext,
        request: ServiceRequest<'_, ReportPacingSampleRequest>,
    ) -> ServiceResult<RpcTitaniumPeerState> {
        let state = self.report_sample(
            request.endpoint,
            request.delivered_bytes,
            request.elapsed_ms,
            request.rtt_ms,
            request.loss_ppm,
        )?;
        Response::ok(state)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn service_with(session: Option<SessionMetadata>) -> SessionRpcService {
        SessionRpcService {
            session: Arc::new(Mutex::new(session)),
            titanium: Arc::new(TitaniumPacer::new()),
        }
    }

    #[test]
    fn metadata_handler_maps_the_active_session_to_the_generated_message() {
        let session = SessionMetadata::new(2, [9u8; 32]);
        let expected = session.to_rpc_message();
        let service = service_with(Some(session));

        let message = service.metadata().unwrap();
        assert_eq!(message.session_id, expected.session_id);
        assert_eq!(message.created_at_unix_ms, expected.created_at_unix_ms);
        assert_eq!(message.peer_count, expected.peer_count);
        assert_eq!(message.config_hash.as_slice(), [9u8; 32].as_slice());
        assert!(message.titanium_peers.is_empty());
    }

    #[test]
    fn metadata_handler_rejects_an_inactive_session() {
        let service = service_with(None);

        assert!(service.metadata().is_err());
    }

    #[test]
    fn report_sample_feeds_titanium_and_returns_the_updated_state() {
        let service = service_with(Some(SessionMetadata::new(1, [3u8; 32])));

        let state = service
            .report_sample("192.0.2.1:51820", 4_000_000, 1_000, 20, 0)
            .unwrap();
        assert_eq!(state.endpoint, "192.0.2.1:51820");
        assert_eq!(state.min_rtt_ms, 20);
        assert_eq!(state.last_rtt_ms, 20);
        assert!(state.pacing_bps > 0);

        // The reported endpoint is visible in the Titanium snapshot and in
        // the session metadata reads served from the same pacer.
        let response = service.titanium_state().unwrap();
        assert_eq!(response.peers.len(), 1);
        assert_eq!(response.peers[0].endpoint, "192.0.2.1:51820");

        let metadata = service.metadata().unwrap();
        assert_eq!(metadata.titanium_peers.len(), 1);
    }

    #[test]
    fn report_sample_validates_endpoint_and_elapsed_time() {
        let service = service_with(Some(SessionMetadata::new(1, [3u8; 32])));

        assert!(service
            .report_sample("vpn.example:51820", 1, 1_000, 0, 0)
            .is_err());
        assert!(service
            .report_sample("192.0.2.1:51820", 1_000, 0, 0, 0)
            .is_err());
    }

    #[test]
    fn titanium_handlers_reject_an_inactive_session() {
        let service = service_with(None);

        assert!(service.titanium_state().is_err());
        assert!(service
            .report_sample("192.0.2.1:51820", 1_000, 1_000, 20, 0)
            .is_err());
    }
}
