use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, Instant},
};

use bytes::{Bytes, BytesMut};
use nexlink_protocol::{
    api::IceServerConfig,
    signaling::{IceCandidatePayload, SdpPayload},
};
use rtc::statistics::{
    report::RTCStatsReportEntry,
    stats::{
        ice_candidate::RTCIceCandidateStats,
        ice_candidate_pair::{RTCIceCandidatePairStats, RTCStatsIceCandidatePairState},
    },
    StatsSelector,
};
use tokio::sync::{mpsc, watch, Mutex, RwLock};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};
use uuid::Uuid;
use webrtc::{
    data_channel::{DataChannel, DataChannelEvent, RTCDataChannelInit},
    peer_connection::{
        PeerConnection, PeerConnectionBuilder, PeerConnectionEventHandler, RTCConfigurationBuilder,
        RTCIceCandidateInit, RTCIceConnectionState, RTCIceServer, RTCIceTransportPolicy,
        RTCPeerConnectionIceEvent, RTCPeerConnectionState, RTCSdpType, RTCSessionDescription,
    },
    runtime::default_runtime,
};

use crate::types::{
    classify_candidate_pair, extract_sdp_dtls_fingerprint, is_relay_candidate_line,
    ConnectionPolicy, NetworkDiagnostics, NetworkError, PeerConnectionPhase, TransportPath,
};

/// Dedicated control channel carrying mutual Ed25519 + DTLS peer authentication messages.
pub const CONTROL_CHANNEL_LABEL: &str = "nexlink-control";

/// Dedicated reliable, ordered DataChannel carrying binary TCP tunnel frames.
pub const TUNNEL_CHANNEL_LABEL: &str = "nexlink-tunnel";

/// SCTP DataChannel send-buffer high-water mark (2 MiB) enforcing bounded memory & backpressure.
pub const DATA_CHANNEL_SEND_BUFFER_LIMIT: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct PeerConnectionConfig {
    pub ice_servers: Vec<IceServerConfig>,
    pub policy: ConnectionPolicy,
    pub connect_timeout: Duration,
    pub channel_capacity: usize,
}

impl Default for PeerConnectionConfig {
    fn default() -> Self {
        Self {
            ice_servers: Vec::new(),
            policy: ConnectionPolicy::P2pPreferred,
            connect_timeout: Duration::from_secs(30),
            channel_capacity: 64,
        }
    }
}

#[derive(Debug, Clone)]
pub enum PeerOutgoingSignal {
    Offer(SdpPayload),
    Answer(SdpPayload),
    IceCandidate(IceCandidatePayload),
}

/// Channels wired to the live WebRTC DataChannels and trickle ICE output.
pub struct PeerEvents {
    pub outgoing_signals: mpsc::Receiver<PeerOutgoingSignal>,
    pub control_rx: mpsc::Receiver<String>,
    pub control_tx: mpsc::Sender<String>,
    pub tunnel_rx: mpsc::Receiver<Bytes>,
    pub tunnel_tx: mpsc::Sender<Bytes>,
    pub control_open: watch::Receiver<bool>,
    pub tunnel_open: watch::Receiver<bool>,
}

struct NexLinkPeerHandler {
    policy: ConnectionPolicy,
    signal_tx: mpsc::Sender<PeerOutgoingSignal>,
    diagnostics: Arc<RwLock<NetworkDiagnostics>>,
    control_in_tx: mpsc::Sender<String>,
    tunnel_in_tx: mpsc::Sender<Bytes>,
    control_out_rx: Arc<Mutex<Option<mpsc::Receiver<String>>>>,
    tunnel_out_rx: Arc<Mutex<Option<mpsc::Receiver<Bytes>>>>,
    control_open: watch::Sender<bool>,
    tunnel_open: watch::Sender<bool>,
    cancel: CancellationToken,
}

#[async_trait::async_trait]
impl PeerConnectionEventHandler for NexLinkPeerHandler {
    async fn on_ice_candidate(&self, event: RTCPeerConnectionIceEvent) {
        let Ok(init) = event.candidate.to_json() else {
            return;
        };
        if self.policy == ConnectionPolicy::StrictP2p && is_relay_candidate_line(&init.candidate) {
            debug!("StrictP2p policy suppressed outbound relay ICE candidate");
            return;
        }
        let payload = IceCandidatePayload {
            candidate: init.candidate,
            sdp_mid: init.sdp_mid,
            sdp_mline_index: init.sdp_mline_index,
        };
        let _ = self
            .signal_tx
            .try_send(PeerOutgoingSignal::IceCandidate(payload));
    }

    async fn on_ice_candidate_error(
        &self,
        event: webrtc::peer_connection::RTCPeerConnectionIceErrorEvent,
    ) {
        warn!(
            url = %event.url,
            code = event.error_code,
            text = %event.error_text,
            "ICE candidate error"
        );
    }

    async fn on_ice_connection_state_change(&self, state: RTCIceConnectionState) {
        let label = format!("{state:?}");
        debug!(ice_state = %label, "ICE connection state changed");
        let mut diag = self.diagnostics.write().await;
        diag.ice_state = label;
    }

    async fn on_connection_state_change(&self, state: RTCPeerConnectionState) {
        info!(pc_state = ?state, "PeerConnection state changed");
        let mut diag = self.diagnostics.write().await;
        diag.phase = match state {
            RTCPeerConnectionState::New => PeerConnectionPhase::Gathering,
            RTCPeerConnectionState::Connecting => PeerConnectionPhase::Connecting,
            RTCPeerConnectionState::Connected => PeerConnectionPhase::Connected,
            RTCPeerConnectionState::Disconnected => PeerConnectionPhase::Reconnecting,
            RTCPeerConnectionState::Failed => {
                PeerConnectionPhase::Failed("ICE/DTLS connection failed".to_owned())
            }
            RTCPeerConnectionState::Closed => PeerConnectionPhase::Disconnected,
            _ => diag.phase.clone(),
        };
    }

    async fn on_data_channel(&self, dc: Arc<dyn DataChannel>) {
        let Ok(label) = dc.label().await else {
            return;
        };
        info!(label = %label, "remote DataChannel opened");
        if label == CONTROL_CHANNEL_LABEL {
            let rx = self.control_out_rx.lock().await.take();
            spawn_control_channel_pump(
                dc,
                self.control_in_tx.clone(),
                rx,
                self.control_open.clone(),
                self.cancel.clone(),
            );
        } else if label == TUNNEL_CHANNEL_LABEL {
            let rx = self.tunnel_out_rx.lock().await.take();
            spawn_tunnel_channel_pump(
                dc,
                self.tunnel_in_tx.clone(),
                rx,
                self.tunnel_open.clone(),
                self.cancel.clone(),
            );
        } else {
            warn!(label = %label, "ignoring unexpected DataChannel label");
        }
    }
}

/// Real WebRTC PeerConnection handle built on `webrtc 0.21.5` (`runtime-tokio`, `crypto-ring`).
pub struct PeerHandle {
    pc: Arc<dyn PeerConnection>,
    policy: ConnectionPolicy,
    signal_tx: mpsc::Sender<PeerOutgoingSignal>,
    pub diagnostics: Arc<RwLock<NetworkDiagnostics>>,
    control_out_rx: Arc<Mutex<Option<mpsc::Receiver<String>>>>,
    tunnel_out_rx: Arc<Mutex<Option<mpsc::Receiver<Bytes>>>>,
    control_in_tx: mpsc::Sender<String>,
    tunnel_in_tx: mpsc::Sender<Bytes>,
    control_open: watch::Sender<bool>,
    tunnel_open: watch::Sender<bool>,
    pub cancel: CancellationToken,
}

impl PeerHandle {
    /// Initializes a new WebRTC `PeerConnection` with STUN/TURN configuration,
    /// bounded DataChannel send buffers, and trickle ICE signaling.
    pub async fn new(config: PeerConnectionConfig) -> Result<(Self, PeerEvents), NetworkError> {
        let ice_servers: Vec<RTCIceServer> = config
            .ice_servers
            .iter()
            .filter(|srv| {
                if config.policy == ConnectionPolicy::StrictP2p {
                    srv.urls
                        .iter()
                        .all(|u| !u.to_ascii_lowercase().starts_with("turn"))
                } else {
                    true
                }
            })
            .map(|srv| RTCIceServer {
                urls: srv.urls.clone(),
                username: srv.username.clone().unwrap_or_default(),
                credential: srv.credential.clone().unwrap_or_default(),
            })
            .collect();

        let rtc_config = RTCConfigurationBuilder::new()
            .with_ice_servers(ice_servers)
            .with_ice_transport_policy(RTCIceTransportPolicy::All)
            .build();

        let runtime = default_runtime()
            .ok_or_else(|| NetworkError::WebRtc("default tokio runtime unavailable".to_owned()))?;

        let (signal_tx, signal_rx) = mpsc::channel(64);
        let (control_in_tx, control_in_rx) = mpsc::channel(64);
        let (control_out_tx, control_out_rx) = mpsc::channel(64);
        let (tunnel_in_tx, tunnel_in_rx) = mpsc::channel(config.channel_capacity);
        let (tunnel_out_tx, tunnel_out_rx) = mpsc::channel(config.channel_capacity);

        let control_out_rx = Arc::new(Mutex::new(Some(control_out_rx)));
        let tunnel_out_rx = Arc::new(Mutex::new(Some(tunnel_out_rx)));
        let (control_open_tx, control_open_rx) = watch::channel(false);
        let (tunnel_open_tx, tunnel_open_rx) = watch::channel(false);
        let cancel = CancellationToken::new();

        let diagnostics = Arc::new(RwLock::new(NetworkDiagnostics {
            phase: PeerConnectionPhase::Disconnected,
            policy: config.policy,
            ..Default::default()
        }));

        let handler = Arc::new(NexLinkPeerHandler {
            policy: config.policy,
            signal_tx: signal_tx.clone(),
            diagnostics: Arc::clone(&diagnostics),
            control_in_tx: control_in_tx.clone(),
            tunnel_in_tx: tunnel_in_tx.clone(),
            control_out_rx: Arc::clone(&control_out_rx),
            tunnel_out_rx: Arc::clone(&tunnel_out_rx),
            control_open: control_open_tx.clone(),
            tunnel_open: tunnel_open_tx.clone(),
            cancel: cancel.clone(),
        });

        let pc = PeerConnectionBuilder::new()
            .with_configuration(rtc_config)
            .with_handler(handler)
            .with_runtime(runtime)
            .with_udp_addrs(vec!["0.0.0.0:0".to_owned()])
            .with_data_channel_send_buffer_limit(DATA_CHANNEL_SEND_BUFFER_LIMIT)
            .build()
            .await
            .map_err(|e| NetworkError::WebRtc(e.to_string()))?;

        let handle = Self {
            pc: Arc::new(pc),
            policy: config.policy,
            signal_tx,
            diagnostics,
            control_out_rx,
            tunnel_out_rx,
            control_in_tx,
            tunnel_in_tx,
            control_open: control_open_tx,
            tunnel_open: tunnel_open_tx,
            cancel,
        };

        let events = PeerEvents {
            outgoing_signals: signal_rx,
            control_rx: control_in_rx,
            control_tx: control_out_tx,
            tunnel_rx: tunnel_in_rx,
            tunnel_tx: tunnel_out_tx,
            control_open: control_open_rx,
            tunnel_open: tunnel_open_rx,
        };

        Ok((handle, events))
    }

    /// Initiator creates both reliable, ordered DataChannels (`nexlink-control`, `nexlink-tunnel`)
    /// and generates the local SDP Offer.
    pub async fn create_channels_and_offer(&self) -> Result<SdpPayload, NetworkError> {
        let dc_opts = RTCDataChannelInit {
            ordered: true,
            ..Default::default()
        };

        let control_dc = self
            .pc
            .create_data_channel(CONTROL_CHANNEL_LABEL, Some(dc_opts.clone()))
            .await
            .map_err(|e| NetworkError::WebRtc(e.to_string()))?;
        let control_rx = self.control_out_rx.lock().await.take();
        spawn_control_channel_pump(
            control_dc,
            self.control_in_tx.clone(),
            control_rx,
            self.control_open.clone(),
            self.cancel.clone(),
        );

        let tunnel_dc = self
            .pc
            .create_data_channel(TUNNEL_CHANNEL_LABEL, Some(dc_opts))
            .await
            .map_err(|e| NetworkError::WebRtc(e.to_string()))?;
        let tunnel_rx = self.tunnel_out_rx.lock().await.take();
        spawn_tunnel_channel_pump(
            tunnel_dc,
            self.tunnel_in_tx.clone(),
            tunnel_rx,
            self.tunnel_open.clone(),
            self.cancel.clone(),
        );

        let offer = self
            .pc
            .create_offer(None)
            .await
            .map_err(|e| NetworkError::WebRtc(e.to_string()))?;
        let dtls_fp = extract_sdp_dtls_fingerprint(&offer.sdp);
        self.pc
            .set_local_description(offer.clone())
            .await
            .map_err(|e| NetworkError::WebRtc(e.to_string()))?;

        {
            let mut diag = self.diagnostics.write().await;
            diag.local_dtls_fingerprint = dtls_fp.clone();
            diag.phase = PeerConnectionPhase::Gathering;
        }

        let payload = SdpPayload {
            sdp_type: "offer".to_owned(),
            sdp: offer.sdp,
            dtls_fingerprint: dtls_fp,
            peer_session_id: Some(Uuid::new_v4()),
        };
        let _ = self
            .signal_tx
            .try_send(PeerOutgoingSignal::Offer(payload.clone()));
        Ok(payload)
    }

    /// Responder applies the remote SDP Offer and creates + sets the local SDP Answer.
    pub async fn accept_offer_and_answer(
        &self,
        offer: &SdpPayload,
    ) -> Result<SdpPayload, NetworkError> {
        let remote_fp =
            extract_sdp_dtls_fingerprint(&offer.sdp).ok_or(NetworkError::MissingDtlsFingerprint)?;
        let remote_desc = parse_sdp(RTCSdpType::Offer, &offer.sdp)?;
        self.pc
            .set_remote_description(remote_desc)
            .await
            .map_err(|e| NetworkError::WebRtc(e.to_string()))?;

        let answer = self
            .pc
            .create_answer(None)
            .await
            .map_err(|e| NetworkError::WebRtc(e.to_string()))?;
        let local_fp = extract_sdp_dtls_fingerprint(&answer.sdp);
        self.pc
            .set_local_description(answer.clone())
            .await
            .map_err(|e| NetworkError::WebRtc(e.to_string()))?;

        {
            let mut diag = self.diagnostics.write().await;
            diag.local_dtls_fingerprint = local_fp.clone();
            diag.remote_dtls_fingerprint = Some(remote_fp);
            diag.phase = PeerConnectionPhase::Connecting;
        }

        let payload = SdpPayload {
            sdp_type: "answer".to_owned(),
            sdp: answer.sdp,
            dtls_fingerprint: local_fp,
            peer_session_id: offer.peer_session_id,
        };
        let _ = self
            .signal_tx
            .try_send(PeerOutgoingSignal::Answer(payload.clone()));
        Ok(payload)
    }

    /// Initiator applies the remote SDP Answer.
    pub async fn apply_remote_answer(&self, answer: &SdpPayload) -> Result<(), NetworkError> {
        let remote_fp = extract_sdp_dtls_fingerprint(&answer.sdp)
            .ok_or(NetworkError::MissingDtlsFingerprint)?;
        let remote_desc = parse_sdp(RTCSdpType::Answer, &answer.sdp)?;
        self.pc
            .set_remote_description(remote_desc)
            .await
            .map_err(|e| NetworkError::WebRtc(e.to_string()))?;

        let mut diag = self.diagnostics.write().await;
        diag.remote_dtls_fingerprint = Some(remote_fp);
        diag.phase = PeerConnectionPhase::Connecting;
        Ok(())
    }

    /// Adds a trickled remote ICE candidate, enforcing `StrictP2p` relay filtering.
    pub async fn add_ice_candidate(
        &self,
        candidate: &IceCandidatePayload,
    ) -> Result<(), NetworkError> {
        if self.policy == ConnectionPolicy::StrictP2p
            && is_relay_candidate_line(&candidate.candidate)
        {
            return Err(NetworkError::RelayForbiddenByPolicy);
        }
        let init = RTCIceCandidateInit {
            candidate: candidate.candidate.clone(),
            sdp_mid: candidate.sdp_mid.clone(),
            sdp_mline_index: candidate.sdp_mline_index,
            username_fragment: None,
            url: None,
        };
        self.pc
            .add_ice_candidate(init)
            .await
            .map_err(|e| NetworkError::WebRtc(e.to_string()))
    }

    /// Inspects real WebRTC statistics to determine the actual selected ICE candidate pair
    /// (Direct P2P vs. TURN Relay), RTT, and byte counters.
    pub async fn refresh_stats(&self) -> NetworkDiagnostics {
        let report = self.pc.get_stats(Instant::now(), StatsSelector::None).await;

        let mut local_cands: HashMap<&str, &RTCIceCandidateStats> = HashMap::new();
        let mut remote_cands: HashMap<&str, &RTCIceCandidateStats> = HashMap::new();
        let mut selected_pair: Option<&RTCIceCandidatePairStats> = None;

        for entry in report.iter() {
            match entry {
                RTCStatsReportEntry::LocalCandidate(c) => {
                    local_cands.insert(c.stats.id.as_str(), c);
                }
                RTCStatsReportEntry::RemoteCandidate(c) => {
                    remote_cands.insert(c.stats.id.as_str(), c);
                }
                RTCStatsReportEntry::IceCandidatePair(p) => {
                    let is_better = match selected_pair {
                        None => true,
                        Some(cur) => {
                            (p.nominated && !cur.nominated)
                                || (!cur.nominated
                                    && p.state == RTCStatsIceCandidatePairState::Succeeded
                                    && cur.state != RTCStatsIceCandidatePairState::Succeeded)
                        }
                    };
                    if is_better {
                        selected_pair = Some(p);
                    }
                }
                _ => {}
            }
        }

        let mut diag = self.diagnostics.write().await;
        if let Some(pair) = selected_pair {
            diag.bytes_sent = pair.bytes_sent;
            diag.bytes_received = pair.bytes_received;
            if pair.current_round_trip_time > 0.0 {
                diag.rtt_ms = Some((pair.current_round_trip_time * 1000.0).round() as u64);
            }
            if let (Some(local), Some(remote)) = (
                local_cands.get(pair.local_candidate_id.as_str()),
                remote_cands.get(pair.remote_candidate_id.as_str()),
            ) {
                let l_addr = format!("{}:{}", local.address.as_deref().unwrap_or("?"), local.port);
                let r_addr = format!(
                    "{}:{}",
                    remote.address.as_deref().unwrap_or("?"),
                    remote.port
                );
                diag.path = classify_candidate_pair(
                    &format!("{:?}", local.candidate_type),
                    &format!("{:?}", remote.candidate_type),
                    l_addr,
                    r_addr,
                );
                if diag.policy == ConnectionPolicy::StrictP2p && diag.path.is_relay() {
                    diag.phase = PeerConnectionPhase::Failed(
                        "StrictP2p policy rejected TURN relay candidate pair".to_owned(),
                    );
                }
            } else {
                diag.path = TransportPath::Unknown;
            }
        }
        diag.clone()
    }

    pub async fn mark_peer_authenticated(&self, authenticated: bool) {
        let mut diag = self.diagnostics.write().await;
        diag.peer_authenticated = authenticated;
    }

    pub async fn close(&self) -> Result<(), NetworkError> {
        self.cancel.cancel();
        let res = self
            .pc
            .close()
            .await
            .map_err(|e| NetworkError::WebRtc(e.to_string()));
        let mut diag = self.diagnostics.write().await;
        diag.phase = PeerConnectionPhase::Disconnected;
        res
    }
}

fn parse_sdp(sdp_type: RTCSdpType, sdp: &str) -> Result<RTCSessionDescription, NetworkError> {
    let mut desc = RTCSessionDescription::default();
    desc.sdp_type = sdp_type;
    desc.sdp = sdp.to_owned();
    Ok(desc)
}

fn spawn_control_channel_pump(
    dc: Arc<dyn DataChannel>,
    in_tx: mpsc::Sender<String>,
    out_rx: Option<mpsc::Receiver<String>>,
    open_tx: watch::Sender<bool>,
    cancel: CancellationToken,
) {
    tokio::spawn(async move {
        let mut writer_started = false;
        let mut pending_rx = out_rx;

        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                maybe_ev = dc.poll() => {
                    match maybe_ev {
                        Some(DataChannelEvent::OnOpen) => {
                            let _ = open_tx.send(true);
                            if !writer_started {
                                writer_started = true;
                                if let Some(mut rx) = pending_rx.take() {
                                    let dc_w = Arc::clone(&dc);
                                    let cancel_w = cancel.clone();
                                    tokio::spawn(async move {
                                        loop {
                                            tokio::select! {
                                                _ = cancel_w.cancelled() => break,
                                                msg = rx.recv() => {
                                                    match msg {
                                                        Some(text) => {
                                                            if dc_w.send_text(&text).await.is_err() {
                                                                break;
                                                            }
                                                        }
                                                        None => break,
                                                    }
                                                }
                                            }
                                        }
                                    });
                                }
                            }
                        }
                        Some(DataChannelEvent::OnMessage(msg)) => {
                            if let Ok(text) = String::from_utf8(msg.data.to_vec()) {
                                if in_tx.send(text).await.is_err() {
                                    break;
                                }
                            }
                        }
                        Some(DataChannelEvent::OnClose) | None => break,
                        _ => {}
                    }
                }
            }
        }
    });
}

fn spawn_tunnel_channel_pump(
    dc: Arc<dyn DataChannel>,
    in_tx: mpsc::Sender<Bytes>,
    out_rx: Option<mpsc::Receiver<Bytes>>,
    open_tx: watch::Sender<bool>,
    cancel: CancellationToken,
) {
    tokio::spawn(async move {
        let mut writer_started = false;
        let mut pending_rx = out_rx;

        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                maybe_ev = dc.poll() => {
                    match maybe_ev {
                        Some(DataChannelEvent::OnOpen) => {
                            let _ = open_tx.send(true);
                            if !writer_started {
                                writer_started = true;
                                if let Some(mut rx) = pending_rx.take() {
                                    let dc_w = Arc::clone(&dc);
                                    let cancel_w = cancel.clone();
                                    tokio::spawn(async move {
                                        loop {
                                            tokio::select! {
                                                _ = cancel_w.cancelled() => break,
                                                msg = rx.recv() => {
                                                    match msg {
                                                        Some(bytes) => {
                                                            if dc_w.send(BytesMut::from(bytes.as_ref())).await.is_err() {
                                                                break;
                                                            }
                                                        }
                                                        None => break,
                                                    }
                                                }
                                            }
                                        }
                                    });
                                }
                            }
                        }
                        Some(DataChannelEvent::OnMessage(msg)) => {
                            if in_tx.send(Bytes::from(msg.data.to_vec())).await.is_err() {
                                break;
                            }
                        }
                        Some(DataChannelEvent::OnClose) | None => break,
                        _ => {}
                    }
                }
            }
        }
    });
}
