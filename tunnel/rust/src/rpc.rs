use crate::proto::awg::session::v1::{
    GetSessionMetadataRequest, SessionMetadata as RpcSessionMetadata, SessionService,
};
use crate::session::SessionMetadata;
use connectrpc::{ConnectError, RequestContext, Response, Router, Server, ServiceRequest, ServiceResult};
use parking_lot::Mutex;
use std::net::SocketAddr;
use std::sync::Arc;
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
    ) -> Result<Self, String> {
        let address = SocketAddr::from(([127, 0, 0, 1], 0));
        let bound = Server::bind(address)
            .await
            .map_err(|error| format!("unable to bind the local ConnectRPC listener: {error}"))?;
        let port = bound
            .local_addr()
            .map_err(|error| format!("unable to read the ConnectRPC listener address: {error}"))?
            .port();

        let service = Arc::new(SessionRpcService { session });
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
}

impl SessionRpcService {
    fn metadata(&self) -> Result<RpcSessionMetadata, ConnectError> {
        self.session
            .lock()
            .as_ref()
            .map(SessionMetadata::to_rpc_message)
            .ok_or_else(|| ConnectError::unavailable("tunnel session is not active"))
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_handler_maps_the_active_session_to_the_generated_message() {
        let session = SessionMetadata::new(2);
        let expected = session.to_rpc_message();
        let service = SessionRpcService {
            session: Arc::new(Mutex::new(Some(session))),
        };

        let message = service.metadata().unwrap();
        assert_eq!(message.session_id, expected.session_id);
        assert_eq!(message.created_at_unix_ms, expected.created_at_unix_ms);
        assert_eq!(message.peer_count, expected.peer_count);
    }

    #[test]
    fn metadata_handler_rejects_an_inactive_session() {
        let service = SessionRpcService {
            session: Arc::new(Mutex::new(None)),
        };

        assert!(service.metadata().is_err());
    }
}
