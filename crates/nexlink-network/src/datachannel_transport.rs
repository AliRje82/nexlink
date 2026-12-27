use async_trait::async_trait;
use bytes::Bytes;
use nexlink_tunnel::{FrameTransport, TunnelError};
use tokio::sync::{mpsc, Mutex};

/// Bridges a reliable, ordered WebRTC DataChannel (`nexlink-tunnel`) into `nexlink-tunnel`'s
/// `FrameTransport` trait using bounded Tokio channels for explicit backpressure.
pub struct DataChannelFrameTransport {
    outgoing_tx: mpsc::Sender<Bytes>,
    incoming_rx: Mutex<mpsc::Receiver<Bytes>>,
}

impl DataChannelFrameTransport {
    pub fn new(outgoing_tx: mpsc::Sender<Bytes>, incoming_rx: mpsc::Receiver<Bytes>) -> Self {
        Self {
            outgoing_tx,
            incoming_rx: Mutex::new(incoming_rx),
        }
    }
}

#[async_trait]
impl FrameTransport for DataChannelFrameTransport {
    async fn send_frame(&self, bytes: Bytes) -> Result<(), TunnelError> {
        self.outgoing_tx
            .send(bytes)
            .await
            .map_err(|_| TunnelError::Closed)
    }

    async fn recv_frame(&self) -> Result<Option<Bytes>, TunnelError> {
        let mut rx = self.incoming_rx.lock().await;
        Ok(rx.recv().await)
    }
}
