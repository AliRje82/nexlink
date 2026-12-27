pub mod client;
pub mod host;

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};

use async_trait::async_trait;
use bytes::Bytes;
use nexlink_protocol::{DEFAULT_RDP_LOCAL_PORT, DEFAULT_RDP_TARGET_PORT};
use thiserror::Error;
use tokio::sync::mpsc;

pub use client::TunnelClient;
pub use host::TunnelHost;

/// Default read chunk size for TCP-to-DataChannel forwarding (32 KiB).
/// Comfortably below `MAX_FRAME_PAYLOAD_SIZE` (64 KiB) to keep SCTP messages bounded and responsive.
pub const TCP_READ_CHUNK_SIZE: usize = 32_768;

#[derive(Debug, Error)]
pub enum TunnelError {
    #[error("tunnel configuration rejected: {0}")]
    InvalidConfig(String),

    #[error("target port {0} is not in the approved allowlist")]
    TargetPortDenied(u16),

    #[error("stream limit reached ({0})")]
    StreamLimitReached(usize),

    #[error("transport error: {0}")]
    Transport(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("protocol error: {0}")]
    Protocol(#[from] nexlink_protocol::error::ProtocolError),

    #[error("tunnel timed out")]
    Timeout,

    #[error("tunnel closed")]
    Closed,
}

#[derive(Debug, Clone)]
pub struct TunnelConfig {
    pub local_bind_ip: IpAddr,
    pub local_port: u16,
    pub remote_target_port: u16,
    pub service_name: String,
    pub allowed_target_ports: Vec<u16>,
    pub allow_non_loopback_bind: bool,
    pub max_concurrent_streams: usize,
    /// Bounded mpsc queue capacity per stream/writer for explicit backpressure.
    pub channel_capacity: usize,
    pub connect_timeout: Duration,
}

impl Default for TunnelConfig {
    fn default() -> Self {
        Self {
            local_bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            local_port: DEFAULT_RDP_LOCAL_PORT,
            remote_target_port: DEFAULT_RDP_TARGET_PORT,
            service_name: "rdp".to_owned(),
            allowed_target_ports: vec![DEFAULT_RDP_TARGET_PORT],
            allow_non_loopback_bind: false,
            max_concurrent_streams: 16,
            channel_capacity: 64,
            connect_timeout: Duration::from_secs(10),
        }
    }
}

impl TunnelConfig {
    pub fn validate(&self) -> Result<SocketAddr, TunnelError> {
        if !self.allow_non_loopback_bind && !self.local_bind_ip.is_loopback() {
            return Err(TunnelError::InvalidConfig(format!(
                "refusing to bind tunnel listener to non-loopback address {}",
                self.local_bind_ip
            )));
        }
        if self.remote_target_port == 0 {
            return Err(TunnelError::InvalidConfig(
                "remote_target_port must be non-zero".to_owned(),
            ));
        }
        if self.channel_capacity == 0 {
            return Err(TunnelError::InvalidConfig(
                "channel_capacity must be >= 1".to_owned(),
            ));
        }
        if self.max_concurrent_streams == 0 {
            return Err(TunnelError::InvalidConfig(
                "max_concurrent_streams must be >= 1".to_owned(),
            ));
        }
        Ok(SocketAddr::new(self.local_bind_ip, self.local_port))
    }

    pub fn is_target_port_allowed(&self, port: u16) -> bool {
        port != 0 && self.allowed_target_ports.contains(&port)
    }
}

#[derive(Debug, Default)]
pub struct TunnelStats {
    pub bytes_sent: AtomicU64,
    pub bytes_received: AtomicU64,
    pub active_streams: AtomicUsize,
    pub total_streams: AtomicU64,
    pub malformed_frames: AtomicU64,
    pub last_rtt_ms: AtomicU64,
}

#[derive(Debug, Clone, Default)]
pub struct TunnelStatsSnapshot {
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub active_streams: usize,
    pub total_streams: u64,
    pub malformed_frames: u64,
    pub last_rtt_ms: u64,
}

impl TunnelStats {
    pub fn snapshot(&self) -> TunnelStatsSnapshot {
        TunnelStatsSnapshot {
            bytes_sent: self.bytes_sent.load(Ordering::Relaxed),
            bytes_received: self.bytes_received.load(Ordering::Relaxed),
            active_streams: self.active_streams.load(Ordering::Relaxed),
            total_streams: self.total_streams.load(Ordering::Relaxed),
            malformed_frames: self.malformed_frames.load(Ordering::Relaxed),
            last_rtt_ms: self.last_rtt_ms.load(Ordering::Relaxed),
        }
    }
}

/// Abstract bidirectional framed message transport (backed by a WebRTC DataChannel in production,
/// or bounded in-memory channels in unit tests).
#[async_trait]
pub trait FrameTransport: Send + Sync {
    async fn send_frame(&self, bytes: Bytes) -> Result<(), TunnelError>;
    async fn recv_frame(&self) -> Result<Option<Bytes>, TunnelError>;
}

/// Bounded in-memory paired transport for deterministic tunnel testing.
pub struct MemoryFrameTransport {
    tx: mpsc::Sender<Bytes>,
    rx: tokio::sync::Mutex<mpsc::Receiver<Bytes>>,
}

impl MemoryFrameTransport {
    pub fn pair(capacity: usize) -> (Arc<Self>, Arc<Self>) {
        let (a_tx, b_rx) = mpsc::channel(capacity);
        let (b_tx, a_rx) = mpsc::channel(capacity);
        (
            Arc::new(Self {
                tx: a_tx,
                rx: tokio::sync::Mutex::new(a_rx),
            }),
            Arc::new(Self {
                tx: b_tx,
                rx: tokio::sync::Mutex::new(b_rx),
            }),
        )
    }
}

#[async_trait]
impl FrameTransport for MemoryFrameTransport {
    async fn send_frame(&self, bytes: Bytes) -> Result<(), TunnelError> {
        self.tx.send(bytes).await.map_err(|_| TunnelError::Closed)
    }

    async fn recv_frame(&self) -> Result<Option<Bytes>, TunnelError> {
        let mut rx = self.rx.lock().await;
        Ok(rx.recv().await)
    }
}
