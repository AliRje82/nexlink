use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{atomic::Ordering, Arc},
};

use bytes::Bytes;
use nexlink_protocol::tunnel::{error_codes, OpenStreamPayload, TunnelFrame, TunnelMessageType};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::{mpsc, Mutex},
};
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::{FrameTransport, TunnelConfig, TunnelError, TunnelStats, TCP_READ_CHUNK_SIZE};

/// Home-PC-side TCP tunnel host.
/// Receives framed stream requests from the authenticated peer and connects strictly
/// to `127.0.0.1:<approved_port>` (loopback only, allowlisted ports only).
pub struct TunnelHost {
    config: TunnelConfig,
    transport: Arc<dyn FrameTransport>,
    stats: Arc<TunnelStats>,
}

impl TunnelHost {
    pub fn new(config: TunnelConfig, transport: Arc<dyn FrameTransport>) -> Self {
        Self {
            config,
            transport,
            stats: Arc::new(TunnelStats::default()),
        }
    }

    pub fn stats(&self) -> Arc<TunnelStats> {
        Arc::clone(&self.stats)
    }

    pub async fn run(self: Arc<Self>, cancel: CancellationToken) -> Result<(), TunnelError> {
        let (out_tx, mut out_rx) = mpsc::channel::<Bytes>(self.config.channel_capacity);
        let streams: Arc<Mutex<HashMap<u32, mpsc::Sender<Bytes>>>> =
            Arc::new(Mutex::new(HashMap::new()));

        let transport_write = Arc::clone(&self.transport);
        let cancel_write = cancel.clone();
        let writer_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel_write.cancelled() => break,
                    maybe_frame = out_rx.recv() => {
                        match maybe_frame {
                            Some(bytes) => {
                                if let Err(err) = transport_write.send_frame(bytes).await {
                                    warn!(error = %err, "tunnel host writer closed");
                                    cancel_write.cancel();
                                    break;
                                }
                            }
                            None => break,
                        }
                    }
                }
            }
        });

        loop {
            let raw = tokio::select! {
                _ = cancel.cancelled() => break,
                res = self.transport.recv_frame() => {
                    match res {
                        Ok(Some(bytes)) => bytes,
                        Ok(None) => {
                            debug!("tunnel host transport closed");
                            break;
                        }
                        Err(err) => {
                            warn!(error = %err, "tunnel host receive failed");
                            break;
                        }
                    }
                }
            };

            let frame = match TunnelFrame::decode(&raw) {
                Ok(f) => f,
                Err(err) => {
                    self.stats.malformed_frames.fetch_add(1, Ordering::Relaxed);
                    warn!(error = %err, "rejected malformed frame on tunnel host");
                    continue;
                }
            };

            match frame.msg_type {
                TunnelMessageType::OpenStream => {
                    let req: OpenStreamPayload = match serde_json::from_slice(&frame.payload) {
                        Ok(p) => p,
                        Err(err) => {
                            self.stats.malformed_frames.fetch_add(1, Ordering::Relaxed);
                            send_error(
                                &out_tx,
                                frame.stream_id,
                                error_codes::PROTOCOL_ERROR,
                                format!("invalid OpenStream payload: {err}"),
                            )
                            .await;
                            continue;
                        }
                    };

                    if !self.config.is_target_port_allowed(req.target_port) {
                        warn!(
                            stream_id = frame.stream_id,
                            target_port = req.target_port,
                            "denied unauthorized tunnel target port"
                        );
                        send_error(
                            &out_tx,
                            frame.stream_id,
                            error_codes::TARGET_DENIED,
                            format!("target port {} is not permitted", req.target_port),
                        )
                        .await;
                        continue;
                    }

                    if self.stats.active_streams.load(Ordering::Relaxed)
                        >= self.config.max_concurrent_streams
                    {
                        send_error(
                            &out_tx,
                            frame.stream_id,
                            error_codes::STREAM_LIMIT,
                            "maximum concurrent streams reached",
                        )
                        .await;
                        continue;
                    }

                    let host = Arc::clone(&self);
                    let streams_c = Arc::clone(&streams);
                    let out_tx_c = out_tx.clone();
                    let cancel_c = cancel.clone();
                    let stream_id = frame.stream_id;
                    tokio::spawn(async move {
                        host.open_and_forward(
                            stream_id,
                            req.target_port,
                            streams_c,
                            out_tx_c,
                            cancel_c,
                        )
                        .await;
                    });
                }
                TunnelMessageType::Data => {
                    let len = frame.payload.len() as u64;
                    let maybe_tx = streams.lock().await.get(&frame.stream_id).cloned();
                    if let Some(tx) = maybe_tx {
                        if tx.send(frame.payload).await.is_ok() {
                            self.stats.bytes_received.fetch_add(len, Ordering::Relaxed);
                        } else {
                            streams.lock().await.remove(&frame.stream_id);
                        }
                    }
                }
                TunnelMessageType::CloseStream | TunnelMessageType::Error => {
                    streams.lock().await.remove(&frame.stream_id);
                }
                TunnelMessageType::Ping => {
                    if frame.payload.len() == 8 {
                        let mut arr = [0u8; 8];
                        arr.copy_from_slice(&frame.payload);
                        if let Ok(pong) = TunnelFrame::pong(u64::from_be_bytes(arr)) {
                            if let Ok(encoded) = pong.encode() {
                                let _ = out_tx.try_send(encoded);
                            }
                        }
                    }
                }
                TunnelMessageType::Pong => {}
                TunnelMessageType::StreamAccepted => {
                    self.stats.malformed_frames.fetch_add(1, Ordering::Relaxed);
                }
            }
        }

        streams.lock().await.clear();
        drop(out_tx);
        let _ = writer_task.await;
        Ok(())
    }

    async fn open_and_forward(
        self: Arc<Self>,
        stream_id: u32,
        target_port: u16,
        streams: Arc<Mutex<HashMap<u32, mpsc::Sender<Bytes>>>>,
        out_tx: mpsc::Sender<Bytes>,
        cancel: CancellationToken,
    ) {
        // Hard security rule: ALWAYS connect only to loopback (127.0.0.1).
        let target_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), target_port);
        let tcp_stream = match tokio::time::timeout(
            self.config.connect_timeout,
            TcpStream::connect(target_addr),
        )
        .await
        {
            Ok(Ok(stream)) => stream,
            Ok(Err(err)) => {
                warn!(stream_id, %target_addr, error = %err, "failed to connect local target service");
                send_error(
                    &out_tx,
                    stream_id,
                    error_codes::CONNECT_FAILED,
                    format!("could not connect to local service on port {target_port}"),
                )
                .await;
                return;
            }
            Err(_) => {
                send_error(
                    &out_tx,
                    stream_id,
                    error_codes::TIMEOUT,
                    "local target connect timed out",
                )
                .await;
                return;
            }
        };
        let _ = tcp_stream.set_nodelay(true);

        let (in_tx, mut in_rx) = mpsc::channel::<Bytes>(self.config.channel_capacity);
        streams.lock().await.insert(stream_id, in_tx);
        self.stats.active_streams.fetch_add(1, Ordering::Relaxed);
        self.stats.total_streams.fetch_add(1, Ordering::Relaxed);

        let accepted =
            match TunnelFrame::new(TunnelMessageType::StreamAccepted, stream_id, Bytes::new())
                .and_then(|f| f.encode())
            {
                Ok(b) => b,
                Err(_) => {
                    streams.lock().await.remove(&stream_id);
                    self.stats.active_streams.fetch_sub(1, Ordering::Relaxed);
                    return;
                }
            };
        if out_tx.send(accepted).await.is_err() {
            streams.lock().await.remove(&stream_id);
            self.stats.active_streams.fetch_sub(1, Ordering::Relaxed);
            return;
        }

        let (mut tcp_read, mut tcp_write) = tcp_stream.into_split();
        let cancel_writer = cancel.clone();
        let tcp_writer = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel_writer.cancelled() => break,
                    maybe_data = in_rx.recv() => {
                        match maybe_data {
                            Some(data) => {
                                if tcp_write.write_all(&data).await.is_err() {
                                    break;
                                }
                            }
                            None => break,
                        }
                    }
                }
            }
            let _ = tcp_write.shutdown().await;
        });

        let mut buf = vec![0u8; TCP_READ_CHUNK_SIZE];
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                n_res = tcp_read.read(&mut buf) => {
                    match n_res {
                        Ok(0) => break,
                        Ok(n) => {
                            let chunk = Bytes::copy_from_slice(&buf[..n]);
                            if let Ok(frame) = TunnelFrame::new(TunnelMessageType::Data, stream_id, chunk) {
                                if let Ok(encoded) = frame.encode() {
                                    if out_tx.send(encoded).await.is_err() {
                                        break;
                                    }
                                    self.stats.bytes_sent.fetch_add(n as u64, Ordering::Relaxed);
                                }
                            }
                        }
                        Err(_) => break,
                    }
                }
            }
        }

        // Send ordered CloseStream (TCP half-close EOF) AFTER all Data frames,
        // and keep `streams[stream_id]` open until the remote side closes its write direction.
        if let Ok(close) = TunnelFrame::new(TunnelMessageType::CloseStream, stream_id, Bytes::new())
            .and_then(|f| f.encode())
        {
            let _ = out_tx.send(close).await;
        }
        let _ = tcp_writer.await;
        streams.lock().await.remove(&stream_id);
        self.stats.active_streams.fetch_sub(1, Ordering::Relaxed);
    }
}

async fn send_error(
    out_tx: &mpsc::Sender<Bytes>,
    stream_id: u32,
    code: u16,
    message: impl Into<String>,
) {
    if let Ok(frame) = TunnelFrame::error_frame(stream_id, code, message) {
        if let Ok(encoded) = frame.encode() {
            let _ = out_tx.try_send(encoded);
        }
    }
}
