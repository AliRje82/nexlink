use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{
        atomic::{AtomicU32, Ordering},
        Arc,
    },
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use bytes::Bytes;
use nexlink_protocol::tunnel::{OpenStreamPayload, TunnelFrame, TunnelMessageType};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{mpsc, oneshot, Mutex},
};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::{FrameTransport, TunnelConfig, TunnelError, TunnelStats, TCP_READ_CHUNK_SIZE};

enum OpenWaiter {
    Waiter(oneshot::Sender<Result<(), String>>),
}

/// Laptop-side TCP tunnel client.
/// Listens on a loopback TCP socket (e.g. `127.0.0.1:13389`), multiplexes streams over a
/// `FrameTransport` (WebRTC DataChannel), and enforces bounded queues + backpressure.
pub struct TunnelClient {
    config: TunnelConfig,
    transport: Arc<dyn FrameTransport>,
    stats: Arc<TunnelStats>,
    next_stream_id: AtomicU32,
}

impl TunnelClient {
    pub fn new(
        config: TunnelConfig,
        transport: Arc<dyn FrameTransport>,
    ) -> Result<Self, TunnelError> {
        let _ = config.validate()?;
        Ok(Self {
            config,
            transport,
            stats: Arc::new(TunnelStats::default()),
            next_stream_id: AtomicU32::new(1),
        })
    }

    pub fn stats(&self) -> Arc<TunnelStats> {
        Arc::clone(&self.stats)
    }

    /// Binds the local loopback TCP listener and returns both the bound address and the runner future.
    pub async fn bind(&self) -> Result<TcpListener, TunnelError> {
        let addr: SocketAddr = self.config.validate()?;
        let listener = TcpListener::bind(addr).await?;
        info!(bind_addr = %listener.local_addr()?, target_port = self.config.remote_target_port, "nexlink tunnel client listening");
        Ok(listener)
    }

    pub async fn run_with_listener(
        self: Arc<Self>,
        listener: TcpListener,
        cancel: CancellationToken,
    ) -> Result<(), TunnelError> {
        let (out_tx, mut out_rx) = mpsc::channel::<Bytes>(self.config.channel_capacity);
        let streams: Arc<Mutex<HashMap<u32, mpsc::Sender<Bytes>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let pending_opens: Arc<Mutex<HashMap<u32, OpenWaiter>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let pending_pings: Arc<Mutex<HashMap<u64, Instant>>> = Arc::new(Mutex::new(HashMap::new()));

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
                                    warn!(error = %err, "tunnel client writer closed");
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

        let transport_read = Arc::clone(&self.transport);
        let streams_read = Arc::clone(&streams);
        let pending_opens_read = Arc::clone(&pending_opens);
        let pending_pings_read = Arc::clone(&pending_pings);
        let stats_read = Arc::clone(&self.stats);
        let out_tx_read = out_tx.clone();
        let cancel_read = cancel.clone();
        let reader_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel_read.cancelled() => break,
                    res = transport_read.recv_frame() => {
                        let raw = match res {
                            Ok(Some(bytes)) => bytes,
                            Ok(None) => {
                                debug!("tunnel client transport closed");
                                cancel_read.cancel();
                                break;
                            }
                            Err(err) => {
                                warn!(error = %err, "tunnel client transport receive failed");
                                cancel_read.cancel();
                                break;
                            }
                        };

                        let frame = match TunnelFrame::decode(&raw) {
                            Ok(f) => f,
                            Err(err) => {
                                stats_read.malformed_frames.fetch_add(1, Ordering::Relaxed);
                                warn!(error = %err, "dropped malformed frame on tunnel client");
                                continue;
                            }
                        };

                        match frame.msg_type {
                            TunnelMessageType::StreamAccepted => {
                                if let Some(OpenWaiter::Waiter(tx)) =
                                    pending_opens_read.lock().await.remove(&frame.stream_id)
                                {
                                    let _ = tx.send(Ok(()));
                                }
                            }
                            TunnelMessageType::Data => {
                                let len = frame.payload.len() as u64;
                                let maybe_tx = streams_read.lock().await.get(&frame.stream_id).cloned();
                                if let Some(tx) = maybe_tx {
                                    // Bounded backpressure: wait if local TCP writer lags slightly.
                                    if tx.send(frame.payload).await.is_ok() {
                                        stats_read.bytes_received.fetch_add(len, Ordering::Relaxed);
                                    } else {
                                        streams_read.lock().await.remove(&frame.stream_id);
                                    }
                                }
                            }
                            TunnelMessageType::CloseStream => {
                                streams_read.lock().await.remove(&frame.stream_id);
                                if let Some(OpenWaiter::Waiter(tx)) =
                                    pending_opens_read.lock().await.remove(&frame.stream_id)
                                {
                                    let _ = tx.send(Err("stream closed by peer".to_owned()));
                                }
                            }
                            TunnelMessageType::Error => {
                                let msg = String::from_utf8_lossy(&frame.payload).to_string();
                                streams_read.lock().await.remove(&frame.stream_id);
                                if let Some(OpenWaiter::Waiter(tx)) =
                                    pending_opens_read.lock().await.remove(&frame.stream_id)
                                {
                                    let _ = tx.send(Err(msg));
                                }
                            }
                            TunnelMessageType::Ping => {
                                if frame.payload.len() == 8 {
                                    let mut arr = [0u8; 8];
                                    arr.copy_from_slice(&frame.payload);
                                    if let Ok(pong) = TunnelFrame::pong(u64::from_be_bytes(arr)) {
                                        if let Ok(encoded) = pong.encode() {
                                            let _ = out_tx_read.try_send(encoded);
                                        }
                                    }
                                }
                            }
                            TunnelMessageType::Pong => {
                                if frame.payload.len() == 8 {
                                    let mut arr = [0u8; 8];
                                    arr.copy_from_slice(&frame.payload);
                                    let nonce = u64::from_be_bytes(arr);
                                    if let Some(sent_at) = pending_pings_read.lock().await.remove(&nonce) {
                                        let rtt = sent_at.elapsed().as_millis() as u64;
                                        stats_read.last_rtt_ms.store(rtt, Ordering::Relaxed);
                                    }
                                }
                            }
                            TunnelMessageType::OpenStream => {
                                stats_read.malformed_frames.fetch_add(1, Ordering::Relaxed);
                                warn!("unexpected OpenStream received by tunnel client");
                            }
                        }
                    }
                }
            }
        });

        let mut ping_interval = tokio::time::interval(std::time::Duration::from_secs(15));
        ping_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = ping_interval.tick() => {
                    let nonce = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_nanos() as u64)
                        .unwrap_or(1);
                    pending_pings.lock().await.insert(nonce, Instant::now());
                    if let Ok(frame) = TunnelFrame::ping(nonce) {
                        if let Ok(encoded) = frame.encode() {
                            let _ = out_tx.try_send(encoded);
                        }
                    }
                }
                accept_res = listener.accept() => {
                    let (tcp_stream, peer_addr) = match accept_res {
                        Ok(pair) => pair,
                        Err(err) => {
                            warn!(error = %err, "tunnel client accept error");
                            continue;
                        }
                    };

                    if self.stats.active_streams.load(Ordering::Relaxed) >= self.config.max_concurrent_streams {
                        warn!(%peer_addr, limit = self.config.max_concurrent_streams, "rejecting tunnel TCP connection: stream limit reached");
                        drop(tcp_stream);
                        continue;
                    }

                    let stream_id = self.allocate_stream_id();
                    debug!(stream_id, %peer_addr, target_port = self.config.remote_target_port, "accepted local TCP connection");

                    let client = Arc::clone(&self);
                    let streams_c = Arc::clone(&streams);
                    let pending_c = Arc::clone(&pending_opens);
                    let out_tx_c = out_tx.clone();
                    let cancel_c = cancel.clone();
                    tokio::spawn(async move {
                        client.handle_local_tcp(stream_id, tcp_stream, streams_c, pending_c, out_tx_c, cancel_c).await;
                    });
                }
            }
        }

        // Clean up all pending waiters & active streams on shutdown.
        streams.lock().await.clear();
        pending_opens.lock().await.clear();
        drop(out_tx);
        let _ = writer_task.await;
        let _ = reader_task.await;
        Ok(())
    }

    fn allocate_stream_id(&self) -> u32 {
        loop {
            let id = self.next_stream_id.fetch_add(1, Ordering::Relaxed);
            if id != 0 {
                return id;
            }
        }
    }

    async fn handle_local_tcp(
        self: Arc<Self>,
        stream_id: u32,
        tcp_stream: TcpStream,
        streams: Arc<Mutex<HashMap<u32, mpsc::Sender<Bytes>>>>,
        pending_opens: Arc<Mutex<HashMap<u32, OpenWaiter>>>,
        out_tx: mpsc::Sender<Bytes>,
        cancel: CancellationToken,
    ) {
        let _ = tcp_stream.set_nodelay(true);
        let (wait_tx, wait_rx) = oneshot::channel();
        pending_opens
            .lock()
            .await
            .insert(stream_id, OpenWaiter::Waiter(wait_tx));

        let open_frame = match TunnelFrame::open_stream(
            stream_id,
            &OpenStreamPayload {
                target_port: self.config.remote_target_port,
                service: self.config.service_name.clone(),
            },
        ) {
            Ok(f) => f,
            Err(_) => {
                pending_opens.lock().await.remove(&stream_id);
                return;
            }
        };
        let encoded_open = match open_frame.encode() {
            Ok(b) => b,
            Err(_) => {
                pending_opens.lock().await.remove(&stream_id);
                return;
            }
        };

        if out_tx.send(encoded_open).await.is_err() {
            pending_opens.lock().await.remove(&stream_id);
            return;
        }

        let open_result = tokio::time::timeout(self.config.connect_timeout, wait_rx).await;
        match open_result {
            Ok(Ok(Ok(()))) => {}
            Ok(Ok(Err(reason))) => {
                warn!(stream_id, %reason, "remote tunnel host rejected stream");
                return;
            }
            Ok(Err(_)) | Err(_) => {
                pending_opens.lock().await.remove(&stream_id);
                warn!(stream_id, "timed out waiting for StreamAccepted");
                send_close(&out_tx, stream_id).await;
                return;
            }
        }

        let (in_tx, mut in_rx) = mpsc::channel::<Bytes>(self.config.channel_capacity);
        streams.lock().await.insert(stream_id, in_tx);
        self.stats.active_streams.fetch_add(1, Ordering::Relaxed);
        self.stats.total_streams.fetch_add(1, Ordering::Relaxed);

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
        // and keep `streams[stream_id]` open until the remote side finishes sending response bytes.
        send_close(&out_tx, stream_id).await;
        let _ = tcp_writer.await;
        streams.lock().await.remove(&stream_id);
        self.stats.active_streams.fetch_sub(1, Ordering::Relaxed);
    }
}

async fn send_close(out_tx: &mpsc::Sender<Bytes>, stream_id: u32) {
    if let Ok(frame) = TunnelFrame::new(TunnelMessageType::CloseStream, stream_id, Bytes::new()) {
        if let Ok(encoded) = frame.encode() {
            let _ = out_tx.send(encoded).await;
        }
    }
}
