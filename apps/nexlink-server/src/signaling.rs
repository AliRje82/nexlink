use std::time::Duration;

use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        Query, State,
    },
    http::HeaderMap,
    response::Response,
};
use futures_util::{SinkExt, StreamExt};
use nexlink_protocol::signaling::{
    SignalingEnvelope, SignalingErrorPayload, SignalingMessageType, MAX_SIGNALING_MESSAGE_BYTES,
};
use serde::Deserialize;
use sqlx::Row;
use tokio::sync::mpsc;
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::{
    auth::{authenticate_token, extract_bearer_token, AuthenticatedSession},
    error::AppError,
    state::{AppState, ConnectedPeer},
};

#[derive(Debug, Deserialize)]
pub struct SignalingQuery {
    pub room_id: Uuid,
    /// Optional token fallback for WebSocket clients unable to attach Authorization headers.
    /// Never logged.
    pub token: Option<String>,
}

pub async fn ws_signaling_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<SignalingQuery>,
    ws: WebSocketUpgrade,
) -> Result<Response, AppError> {
    let raw_token = extract_bearer_token(&headers)
        .or(query.token.as_deref())
        .ok_or_else(|| {
            AppError::unauthorized("missing_token", "signaling requires a valid bearer token")
        })?;

    let session = authenticate_token(&state.pool, raw_token).await?;

    // Validate active approved membership in the requested room before upgrading.
    let member_ok = sqlx::query(
        r#"
        SELECT rm.status, r.state
        FROM room_members rm
        INNER JOIN rooms r ON r.id = rm.room_id
        WHERE rm.room_id = $1
          AND rm.device_id = $2
          AND rm.status = 'approved'
          AND r.state = 'active'
          AND r.closed_at IS NULL
          AND r.expires_at > NOW()
        "#,
    )
    .bind(query.room_id)
    .bind(session.device_id)
    .fetch_optional(&state.pool)
    .await?;

    if member_ok.is_none() {
        return Err(AppError::forbidden(
            "signaling_forbidden",
            "device must be an approved member of an active room to signal",
        ));
    }

    let room_id = query.room_id;
    Ok(ws
        .max_message_size(MAX_SIGNALING_MESSAGE_BYTES)
        .on_upgrade(move |socket| handle_signaling_socket(state, session, room_id, socket)))
}

async fn handle_signaling_socket(
    state: AppState,
    session: AuthenticatedSession,
    room_id: Uuid,
    socket: WebSocket,
) {
    let (mut ws_tx, mut ws_rx) = socket.split();
    let (out_tx, mut out_rx) = mpsc::channel::<String>(64);

    let peer = ConnectedPeer {
        session_id: session.session_id,
        device_id: session.device_id,
        tx: out_tx.clone(),
    };
    state.signaling.register(room_id, peer).await;
    info!(room_id = %room_id, device_id = %session.device_id, session_id = %session.session_id, "signaling peer connected");

    // Notify other approved peer that we are ready on signaling.
    let ready = SignalingEnvelope::new(
        session.session_id,
        room_id,
        session.device_id,
        None,
        SignalingMessageType::PeerReady,
        serde_json::json!({ "device_id": session.device_id }),
    );
    state
        .signaling
        .broadcast_except(room_id, session.device_id, &ready)
        .await;

    let shutdown = state.shutdown.clone();
    let writer_task = tokio::spawn(async move {
        let mut keepalive = tokio::time::interval_at(
            tokio::time::Instant::now() + Duration::from_secs(25),
            Duration::from_secs(25),
        );
        keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => break,
                _ = keepalive.tick() => {
                    if ws_tx.send(Message::Ping(Vec::new().into())).await.is_err() {
                        break;
                    }
                }
                maybe_msg = out_rx.recv() => {
                    match maybe_msg {
                        Some(text) => {
                            if ws_tx.send(Message::Text(text.into())).await.is_err() {
                                break;
                            }
                        }
                        None => break,
                    }
                }
            }
        }
        let _ = ws_tx.close().await;
    });

    while let Some(frame_res) = ws_rx.next().await {
        let text = match frame_res {
            Ok(Message::Text(t)) => t.to_string(),
            Ok(Message::Ping(_)) | Ok(Message::Pong(_)) => continue,
            Ok(Message::Close(_)) => break,
            Ok(Message::Binary(_)) => {
                send_ws_error(
                    &out_tx,
                    &session,
                    room_id,
                    "binary_unsupported",
                    "use JSON text envelopes",
                );
                continue;
            }
            Err(err) => {
                debug!(error = %err, "signaling socket error");
                break;
            }
        };

        let rate_key = format!("ws:{}:{}", room_id, session.device_id);
        if !state.rate_limiter.check(&rate_key) {
            send_ws_error(
                &out_tx,
                &session,
                room_id,
                "rate_limited",
                "signaling rate limit exceeded",
            );
            continue;
        }

        let mut env = match SignalingEnvelope::decode_and_validate(&text) {
            Ok(e) => e,
            Err(err) => {
                send_ws_error(
                    &out_tx,
                    &session,
                    room_id,
                    "invalid_envelope",
                    &err.to_string(),
                );
                continue;
            }
        };

        // Never trust client-supplied sender_device_id, room_id, or session_id.
        if env.sender_device_id != session.device_id {
            warn!(
                claimed = %env.sender_device_id,
                actual = %session.device_id,
                room_id = %room_id,
                "rejected spoofed signaling sender_device_id"
            );
            send_ws_error(
                &out_tx,
                &session,
                room_id,
                "sender_mismatch",
                "sender_device_id does not match authenticated session",
            );
            continue;
        }
        if env.room_id != room_id {
            send_ws_error(
                &out_tx,
                &session,
                room_id,
                "room_mismatch",
                "message room_id does not match socket room",
            );
            continue;
        }
        env.sender_device_id = session.device_id;
        env.session_id = session.session_id;
        env.room_id = room_id;

        if env.msg_type == SignalingMessageType::Ping {
            let pong = SignalingEnvelope::new(
                session.session_id,
                room_id,
                Uuid::nil(),
                Some(session.device_id),
                SignalingMessageType::Pong,
                serde_json::json!({}),
            );
            if let Ok(raw) = pong.encode() {
                let _ = out_tx.try_send(raw);
            }
            continue;
        }

        // Re-check room status & sender membership on EVERY routed message (including broadcasts).
        let Some(recipient_id) = env.recipient_device_id else {
            if !verify_active_member(&state, room_id, session.device_id).await {
                send_ws_error(
                    &out_tx,
                    &session,
                    room_id,
                    "unauthorized_sender",
                    "sender is no longer an approved member of this active room",
                );
                continue;
            }
            state
                .signaling
                .broadcast_except(room_id, session.device_id, &env)
                .await;
            continue;
        };

        let valid_pair = verify_active_pair(&state, room_id, session.device_id, recipient_id).await;
        if !valid_pair {
            send_ws_error(
                &out_tx,
                &session,
                room_id,
                "unauthorized_pair",
                "recipient is not an approved member of this active room",
            );
            continue;
        }

        if !state
            .signaling
            .send_to_peer(room_id, recipient_id, &env)
            .await
        {
            send_ws_error(
                &out_tx,
                &session,
                room_id,
                "peer_offline",
                "recipient peer is not currently connected",
            );
        }
    }

    state
        .signaling
        .unregister(room_id, session.device_id, session.session_id)
        .await;

    let disconnected = SignalingEnvelope::new(
        session.session_id,
        room_id,
        session.device_id,
        None,
        SignalingMessageType::PeerDisconnected,
        serde_json::json!({ "device_id": session.device_id }),
    );
    state
        .signaling
        .broadcast_except(room_id, session.device_id, &disconnected)
        .await;

    drop(out_tx);
    let _ = writer_task.await;
    info!(room_id = %room_id, device_id = %session.device_id, "signaling peer disconnected");
}

async fn verify_active_member(state: &AppState, room_id: Uuid, device_id: Uuid) -> bool {
    let res = sqlx::query(
        r#"
        SELECT 1
        FROM room_members rm
        INNER JOIN rooms r ON r.id = rm.room_id
        INNER JOIN devices d ON d.id = rm.device_id
        WHERE rm.room_id = $1
          AND rm.device_id = $2
          AND rm.status = 'approved'
          AND d.revoked_at IS NULL
          AND r.state = 'active'
          AND r.closed_at IS NULL
          AND r.expires_at > NOW()
        "#,
    )
    .bind(room_id)
    .bind(device_id)
    .fetch_optional(&state.pool)
    .await;

    matches!(res, Ok(Some(_)))
}

async fn verify_active_pair(
    state: &AppState,
    room_id: Uuid,
    sender_id: Uuid,
    recipient_id: Uuid,
) -> bool {
    if sender_id == recipient_id {
        return false;
    }
    let res = sqlx::query(
        r#"
        SELECT COUNT(*) AS cnt
        FROM room_members rm
        INNER JOIN rooms r ON r.id = rm.room_id
        INNER JOIN devices d ON d.id = rm.device_id
        WHERE rm.room_id = $1
          AND rm.device_id IN ($2, $3)
          AND rm.status = 'approved'
          AND d.revoked_at IS NULL
          AND r.state = 'active'
          AND r.closed_at IS NULL
          AND r.expires_at > NOW()
        "#,
    )
    .bind(room_id)
    .bind(sender_id)
    .bind(recipient_id)
    .fetch_one(&state.pool)
    .await;

    match res {
        Ok(row) => row.try_get::<i64, _>("cnt").unwrap_or(0) == 2,
        Err(_) => false,
    }
}

fn send_ws_error(
    tx: &mpsc::Sender<String>,
    session: &AuthenticatedSession,
    room_id: Uuid,
    code: &str,
    message: &str,
) {
    let payload = serde_json::to_value(SignalingErrorPayload {
        code: code.to_owned(),
        message: message.to_owned(),
    })
    .unwrap_or_default();
    let env = SignalingEnvelope::new(
        session.session_id,
        room_id,
        Uuid::nil(),
        Some(session.device_id),
        SignalingMessageType::Error,
        payload,
    );
    if let Ok(raw) = env.encode() {
        let _ = tx.try_send(raw);
    }
}
