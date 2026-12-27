use std::{sync::Arc, time::Duration};

use futures_util::{SinkExt, StreamExt};
use nexlink_network::{
    extract_sdp_dtls_fingerprint, run_mutual_peer_auth, DataChannelFrameTransport,
    MutualAuthParams, NetworkDiagnostics, PeerConnectionConfig, PeerHandle, PeerOutgoingSignal,
};
use nexlink_protocol::{
    api::IceServerConfig,
    signaling::{IceCandidatePayload, SdpPayload, SignalingEnvelope, SignalingMessageType},
};
use nexlink_security::DeviceIdentity;
use nexlink_tunnel::{TunnelClient, TunnelConfig, TunnelHost, TunnelStatsSnapshot};
use tokio::sync::{watch, Mutex};
use tokio_tungstenite::{
    connect_async,
    tungstenite::{client::IntoClientRequest, http::HeaderValue, Message as WsMessage},
};
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};
use uuid::Uuid;

use crate::engine::TunnelRole;

pub struct LiveSessionParams {
    pub ws_url: String,
    pub access_token: String,
    pub room_id: Uuid,
    pub session_id: Uuid,
    pub is_initiator: bool,
    pub local_identity: Arc<DeviceIdentity>,
    pub peer_device_id: Uuid,
    pub peer_public_key_b64: String,
    pub ice_servers: Vec<IceServerConfig>,
    pub peer_config: PeerConnectionConfig,
    pub tunnel_enabled: bool,
    pub tunnel_role: TunnelRole,
    pub tunnel_config: TunnelConfig,
    pub cancel: CancellationToken,
}

#[derive(Debug, Clone)]
pub struct LiveSessionUpdate {
    pub network: NetworkDiagnostics,
    pub tunnel_stats: TunnelStatsSnapshot,
    pub tunnel_active: bool,
    pub status: String,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default)]
struct HandshakeBinding {
    local_dtls_fp: Option<String>,
    remote_dtls_fp: Option<String>,
    peer_session_id: Option<Uuid>,
}

impl HandshakeBinding {
    fn is_ready(&self) -> bool {
        self.local_dtls_fp.is_some()
            && self.remote_dtls_fp.is_some()
            && self.peer_session_id.is_some()
    }
}

/// Runs a complete end-to-end authenticated P2P session:
/// 1. Connects to room-scoped WSS signaling (`Authorization: Bearer`).
/// 2. Creates a real `webrtc 0.21.5` `PeerConnection` with STUN/TURN config.
/// 3. Exchanges SDP Offer/Answer and Trickle ICE candidates (caching Offer/ICE for `PeerReady` resend).
/// 4. Runs mutual Ed25519 + DTLS fingerprint auth on `nexlink-control` bound to the shared `peer_session_id`.
/// 5. Only after mutual auth succeeds (and if `tunnel_enabled` is true), starts `TunnelHost` or `TunnelClient`.
/// 6. Periodically updates genuine Direct/Relay path, RTT, and byte stats.
pub async fn run_live_p2p_session(
    params: LiveSessionParams,
    updates: watch::Sender<LiveSessionUpdate>,
) {
    let emit = |status: &str,
                err: Option<String>,
                diag: NetworkDiagnostics,
                stats: TunnelStatsSnapshot,
                active: bool| {
        let _ = updates.send(LiveSessionUpdate {
            network: diag,
            tunnel_stats: stats,
            tunnel_active: active,
            status: status.to_owned(),
            error: err,
        });
    };

    let mut req = match params.ws_url.clone().into_client_request() {
        Ok(r) => r,
        Err(e) => {
            emit(
                "Invalid signaling URL",
                Some(e.to_string()),
                NetworkDiagnostics::default(),
                TunnelStatsSnapshot::default(),
                false,
            );
            return;
        }
    };
    let auth_val = match HeaderValue::from_str(&format!("Bearer {}", params.access_token)) {
        Ok(v) => v,
        Err(e) => {
            emit(
                "Invalid auth header",
                Some(e.to_string()),
                NetworkDiagnostics::default(),
                TunnelStatsSnapshot::default(),
                false,
            );
            return;
        }
    };
    req.headers_mut().insert("Authorization", auth_val);

    let (ws_stream, _) = match connect_async(req).await {
        Ok(pair) => pair,
        Err(e) => {
            emit(
                "Signaling connection failed",
                Some(e.to_string()),
                NetworkDiagnostics::default(),
                TunnelStatsSnapshot::default(),
                false,
            );
            return;
        }
    };
    let (mut ws_tx, mut ws_rx) = ws_stream.split();

    let mut pc_cfg = params.peer_config.clone();
    pc_cfg.ice_servers = params.ice_servers.clone();

    let (pc, mut ev) = match PeerHandle::new(pc_cfg).await {
        Ok(pair) => pair,
        Err(e) => {
            emit(
                "WebRTC init failed",
                Some(e.to_string()),
                NetworkDiagnostics::default(),
                TunnelStatsSnapshot::default(),
                false,
            );
            return;
        }
    };
    let pc = Arc::new(pc);

    // Outgoing WebRTC signaling pump (Offer / Answer / Trickle ICE -> WebSocket).
    let (ws_out_tx, mut ws_out_rx) = tokio::sync::mpsc::channel::<SignalingEnvelope>(128);
    let cancel_ws_w = params.cancel.clone();
    let ws_writer = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = cancel_ws_w.cancelled() => break,
                maybe_env = ws_out_rx.recv() => {
                    match maybe_env {
                        Some(env) => {
                            if let Ok(raw) = env.encode() {
                                if ws_tx.send(WsMessage::Text(raw.into())).await.is_err() {
                                    break;
                                }
                            }
                        }
                        None => break,
                    }
                }
            }
        }
        let _ = ws_tx.close().await;
    });

    // Cache outgoing Offer and local ICE candidates so initiator can resend if responder joins later.
    let cached_offer: Arc<Mutex<Option<SignalingEnvelope>>> = Arc::new(Mutex::new(None));
    let cached_ice: Arc<Mutex<Vec<SignalingEnvelope>>> = Arc::new(Mutex::new(Vec::new()));

    let ws_out_sig = ws_out_tx.clone();
    let cached_offer_out = Arc::clone(&cached_offer);
    let cached_ice_out = Arc::clone(&cached_ice);
    let cancel_sig = params.cancel.clone();
    let room_id = params.room_id;
    let session_id = params.session_id;
    let local_id = params.local_identity.device_id;
    let peer_id = params.peer_device_id;
    let is_initiator = params.is_initiator;
    let outgoing_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = cancel_sig.cancelled() => break,
                maybe_sig = ev.outgoing_signals.recv() => {
                    let Some(sig) = maybe_sig else { break; };
                    let (msg_type, payload) = match sig {
                        PeerOutgoingSignal::Offer(sdp) => {
                            match serde_json::to_value(sdp) {
                                Ok(v) => (SignalingMessageType::SdpOffer, v),
                                Err(_) => continue,
                            }
                        }
                        PeerOutgoingSignal::Answer(sdp) => {
                            match serde_json::to_value(sdp) {
                                Ok(v) => (SignalingMessageType::SdpAnswer, v),
                                Err(_) => continue,
                            }
                        }
                        PeerOutgoingSignal::IceCandidate(cand) => {
                            match serde_json::to_value(cand) {
                                Ok(v) => (SignalingMessageType::IceCandidate, v),
                                Err(_) => continue,
                            }
                        }
                    };
                    let env = SignalingEnvelope::new(
                        session_id,
                        room_id,
                        local_id,
                        Some(peer_id),
                        msg_type,
                        payload,
                    );
                    if is_initiator && msg_type == SignalingMessageType::SdpOffer {
                        *cached_offer_out.lock().await = Some(env.clone());
                    } else if is_initiator && msg_type == SignalingMessageType::IceCandidate {
                        let mut list = cached_ice_out.lock().await;
                        if list.len() < 64 {
                            list.push(env.clone());
                        }
                    }
                    let _ = ws_out_sig.send(env).await;
                }
            }
        }
    });

    let (bind_tx, mut bind_rx) = watch::channel(HandshakeBinding::default());
    if params.is_initiator {
        match pc.create_channels_and_offer().await {
            Ok(offer) => {
                // Always derive fingerprint directly from actual SDP text.
                let local_fp = extract_sdp_dtls_fingerprint(&offer.sdp);
                let _ = bind_tx.send(HandshakeBinding {
                    local_dtls_fp: local_fp,
                    remote_dtls_fp: None,
                    peer_session_id: offer.peer_session_id,
                });
                emit(
                    "Sent SDP offer; waiting for peer answer",
                    None,
                    pc.diagnostics.read().await.clone(),
                    TunnelStatsSnapshot::default(),
                    false,
                );
            }
            Err(e) => {
                emit(
                    "Offer creation failed",
                    Some(e.to_string()),
                    NetworkDiagnostics::default(),
                    TunnelStatsSnapshot::default(),
                    false,
                );
                let _ = pc.close().await;
                ws_writer.abort();
                outgoing_task.abort();
                return;
            }
        }
    } else {
        emit(
            "Connected to signaling; waiting for offer",
            None,
            pc.diagnostics.read().await.clone(),
            TunnelStatsSnapshot::default(),
            false,
        );
    }

    // Incoming WebSocket signaling loop.
    let pc_in = Arc::clone(&pc);
    let bind_tx_in = bind_tx.clone();
    let ws_out_resend = ws_out_tx.clone();
    let cached_offer_in = Arc::clone(&cached_offer);
    let cached_ice_in = Arc::clone(&cached_ice);
    let cancel_in = params.cancel.clone();
    let incoming_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = cancel_in.cancelled() => break,
                maybe_msg = ws_rx.next() => {
                    let Some(Ok(WsMessage::Text(text))) = maybe_msg else {
                        break;
                    };
                    let Ok(env) = SignalingEnvelope::decode_and_validate(&text) else {
                        continue;
                    };
                    match env.msg_type {
                        SignalingMessageType::PeerReady => {
                            if is_initiator {
                                // Resend cached offer + gathered candidates when peer comes online.
                                if let Some(offer_env) = cached_offer_in.lock().await.clone() {
                                    let _ = ws_out_resend.send(offer_env).await;
                                    let cands = cached_ice_in.lock().await.clone();
                                    for c_env in cands {
                                        let _ = ws_out_resend.send(c_env).await;
                                    }
                                }
                            }
                        }
                        SignalingMessageType::SdpOffer => {
                            if let Ok(offer) = serde_json::from_value::<SdpPayload>(env.payload) {
                                let Some(remote_fp) = extract_sdp_dtls_fingerprint(&offer.sdp) else {
                                    warn!("rejected SdpOffer without SHA-256 DTLS fingerprint");
                                    continue;
                                };
                                let Some(shared_sid) = offer.peer_session_id else {
                                    warn!("rejected SdpOffer without peer_session_id");
                                    continue;
                                };
                                if let Ok(answer) = pc_in.accept_offer_and_answer(&offer).await {
                                    let local_fp = extract_sdp_dtls_fingerprint(&answer.sdp);
                                    let _ = bind_tx_in.send(HandshakeBinding {
                                        local_dtls_fp: local_fp,
                                        remote_dtls_fp: Some(remote_fp),
                                        peer_session_id: Some(shared_sid),
                                    });
                                }
                            }
                        }
                        SignalingMessageType::SdpAnswer => {
                            if let Ok(answer) = serde_json::from_value::<SdpPayload>(env.payload) {
                                let Some(remote_fp) = extract_sdp_dtls_fingerprint(&answer.sdp) else {
                                    warn!("rejected SdpAnswer without SHA-256 DTLS fingerprint");
                                    continue;
                                };
                                let expected_sid = bind_tx_in.borrow().peer_session_id;
                                if answer.peer_session_id != expected_sid {
                                    warn!("rejected SdpAnswer with mismatched peer_session_id");
                                    continue;
                                }
                                if pc_in.apply_remote_answer(&answer).await.is_ok() {
                                    let current = bind_tx_in.borrow().clone();
                                    let _ = bind_tx_in.send(HandshakeBinding {
                                        local_dtls_fp: current.local_dtls_fp,
                                        remote_dtls_fp: Some(remote_fp),
                                        peer_session_id: expected_sid,
                                    });
                                }
                            }
                        }
                        SignalingMessageType::IceCandidate => {
                            if let Ok(cand) = serde_json::from_value::<IceCandidatePayload>(env.payload) {
                                let _ = pc_in.add_ice_candidate(&cand).await;
                            }
                        }
                        SignalingMessageType::SessionTermination | SignalingMessageType::PeerDisconnected => {
                            warn!(msg_type = ?env.msg_type, "signaling session ended by peer or server");
                            cancel_in.cancel();
                            break;
                        }
                        _ => {}
                    }
                }
            }
        }
    });

    // Wait for both DataChannels and all DTLS/session bindings.
    let wait_ready = tokio::time::timeout(params.peer_config.connect_timeout, async {
        let _ = ev.control_open.wait_for(|v| *v).await;
        let _ = ev.tunnel_open.wait_for(|v| *v).await;
        let _ = bind_rx.wait_for(HandshakeBinding::is_ready).await;
    })
    .await;

    if wait_ready.is_err() || params.cancel.is_cancelled() {
        emit(
            "WebRTC connection timed out or cancelled",
            Some("peer did not open DataChannels in time".to_owned()),
            pc.refresh_stats().await,
            TunnelStatsSnapshot::default(),
            false,
        );
        let _ = pc.close().await;
        ws_writer.abort();
        outgoing_task.abort();
        incoming_task.abort();
        return;
    }

    let binding = bind_rx.borrow().clone();
    let (Some(local_fp), Some(remote_fp), Some(shared_peer_session_id)) = (
        binding.local_dtls_fp,
        binding.remote_dtls_fp,
        binding.peer_session_id,
    ) else {
        emit(
            "DTLS fingerprint or session binding missing",
            Some("SDP lacked DTLS SHA-256 fingerprint or peer_session_id".to_owned()),
            pc.refresh_stats().await,
            TunnelStatsSnapshot::default(),
            false,
        );
        let _ = pc.close().await;
        ws_writer.abort();
        outgoing_task.abort();
        incoming_task.abort();
        return;
    };

    // Mandatory mutual Ed25519 + DTLS fingerprint authentication before starting the TCP tunnel!
    let auth_params = MutualAuthParams {
        room_id: params.room_id,
        session_id: shared_peer_session_id,
        is_initiator: params.is_initiator,
        local_identity: Arc::clone(&params.local_identity),
        expected_remote_device_id: params.peer_device_id,
        expected_remote_public_key_b64: params.peer_public_key_b64.clone(),
        local_dtls_fingerprint: local_fp,
        expected_remote_dtls_fingerprint: remote_fp,
        timeout: Duration::from_secs(10),
    };
    let control_rx = Mutex::new(ev.control_rx);
    if let Err(err) = run_mutual_peer_auth(&auth_params, &ev.control_tx, &control_rx).await {
        emit(
            "Mutual peer authentication failed",
            Some(err.to_string()),
            pc.refresh_stats().await,
            TunnelStatsSnapshot::default(),
            false,
        );
        let _ = pc.close().await;
        ws_writer.abort();
        outgoing_task.abort();
        incoming_task.abort();
        return;
    }

    pc.mark_peer_authenticated(true).await;

    let (tunnel_stats, tunnel_task, tunnel_active) = if params.tunnel_enabled {
        info!(room_id = %params.room_id, "peer mutually authenticated; launching TCP tunnel");
        let transport = Arc::new(DataChannelFrameTransport::new(ev.tunnel_tx, ev.tunnel_rx));
        match params.tunnel_role {
            TunnelRole::Host => {
                let host = Arc::new(TunnelHost::new(params.tunnel_config.clone(), transport));
                let stats = host.stats();
                let task = tokio::spawn(Arc::clone(&host).run(params.cancel.clone()));
                (Some(stats), Some(task), true)
            }
            TunnelRole::Client => {
                let client = match TunnelClient::new(params.tunnel_config.clone(), transport) {
                    Ok(c) => Arc::new(c),
                    Err(e) => {
                        emit(
                            "Tunnel client config rejected",
                            Some(e.to_string()),
                            pc.refresh_stats().await,
                            TunnelStatsSnapshot::default(),
                            false,
                        );
                        let _ = pc.close().await;
                        ws_writer.abort();
                        outgoing_task.abort();
                        incoming_task.abort();
                        return;
                    }
                };
                let listener = match client.bind().await {
                    Ok(l) => l,
                    Err(e) => {
                        emit(
                            "Failed to bind local RDP listener",
                            Some(e.to_string()),
                            pc.refresh_stats().await,
                            TunnelStatsSnapshot::default(),
                            false,
                        );
                        let _ = pc.close().await;
                        ws_writer.abort();
                        outgoing_task.abort();
                        incoming_task.abort();
                        return;
                    }
                };
                let stats = client.stats();
                let task = tokio::spawn(
                    Arc::clone(&client).run_with_listener(listener, params.cancel.clone()),
                );
                (Some(stats), Some(task), true)
            }
        }
    } else {
        info!(room_id = %params.room_id, "peer mutually authenticated; TCP tunnel disabled by settings");
        (None, None, false)
    };

    let mut stats_interval = tokio::time::interval(Duration::from_secs(2));
    stats_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = params.cancel.cancelled() => break,
            _ = stats_interval.tick() => {
                let diag = pc.refresh_stats().await;
                let tstats = tunnel_stats
                    .as_ref()
                    .map(|s| s.snapshot())
                    .unwrap_or_default();
                emit(&format!("Connected ({})", diag.path.label()), None, diag, tstats, tunnel_active);
            }
        }
    }

    if let Some(task) = tunnel_task {
        let _ = task.await;
    }
    let _ = pc.close().await;
    ws_writer.abort();
    outgoing_task.abort();
    incoming_task.abort();
    let final_stats = tunnel_stats
        .as_ref()
        .map(|s| s.snapshot())
        .unwrap_or_default();
    emit(
        "Disconnected",
        None,
        pc.diagnostics.read().await.clone(),
        final_stats,
        false,
    );
}
