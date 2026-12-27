use std::{net::SocketAddr, sync::Arc, time::Duration};

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use futures_util::{SinkExt, StreamExt};
use nexlink_protocol::{
    api::{
        ApproveDeviceRequest, ApproveDeviceResponse, AuthChallengeRequest, AuthChallengeResponse,
        AuthVerifyRequest, AuthVerifyResponse, CreateRoomRequest, CreateRoomResponse,
        HealthResponse, JoinRoomRequest, JoinRoomResponse, MemberStatus, RegisterDeviceRequest,
        RevokeDeviceRequest, RoomDetailsResponse, RoomState, TurnCredentialsResponse,
    },
    signaling::{SignalingEnvelope, SignalingMessageType, MAX_SIGNALING_MESSAGE_BYTES},
};
use nexlink_security::DeviceIdentity;
use nexlink_server::{
    config::ServerConfig,
    rate_limit::RateLimiter,
    routes::build_router,
    state::{AppState, SignalingHub},
};
use reqwest::{Client, StatusCode};
use sqlx::postgres::PgPoolOptions;
use tokio_tungstenite::{
    connect_async,
    tungstenite::{client::IntoClientRequest, http::HeaderValue, Message as WsMessage},
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

async fn spawn_test_server(
    database_url: String,
) -> Result<(SocketAddr, CancellationToken, sqlx::PgPool), Box<dyn std::error::Error>> {
    let pool = PgPoolOptions::new()
        .max_connections(16)
        .acquire_timeout(Duration::from_secs(10))
        .connect(&database_url)
        .await?;

    sqlx::migrate!("../../migrations").run(&pool).await?;

    let config = ServerConfig {
        bind_addr: "127.0.0.1:0".parse()?,
        public_url: "http://127.0.0.1".to_owned(),
        database_url,
        turn_realm: "nexlink.test".to_owned(),
        stun_urls: vec!["stun:127.0.0.1:3478".to_owned()],
        turn_urls: vec!["turn:127.0.0.1:3478?transport=udp".to_owned()],
        turn_shared_secret: Some("test-only-turn-secret-32-bytes-long!".to_owned()),
        turn_credential_ttl_seconds: 300,
        invitation_ttl_seconds: 600,
        session_ttl_seconds: 3600,
        auth_challenge_ttl_seconds: 120,
        room_default_ttl_seconds: 3600,
        rate_limit_per_minute: 300,
        allowed_origins: vec![],
    };

    let shutdown = CancellationToken::new();
    let state = AppState {
        pool: pool.clone(),
        config: Arc::new(config),
        rate_limiter: Arc::new(RateLimiter::new(300)),
        signaling: Arc::new(SignalingHub::new()),
        shutdown: shutdown.clone(),
    };

    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;

    let sd = shutdown.clone();
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move { sd.cancelled().await })
        .await;
    });

    Ok((addr, shutdown, pool))
}

async fn register_and_auth(
    http: &Client,
    base: &str,
    id: &DeviceIdentity,
) -> Result<AuthVerifyResponse, Box<dyn std::error::Error>> {
    let reg = http
        .post(format!("{base}/api/v1/auth/register"))
        .json(&RegisterDeviceRequest {
            device_id: id.device_id,
            name: id.name.clone(),
            os_info: id.os_info.clone(),
            public_key_b64: id.public_key_b64(),
        })
        .send()
        .await?;
    assert_eq!(reg.status(), StatusCode::CREATED);

    let ch: AuthChallengeResponse = http
        .post(format!("{base}/api/v1/auth/challenge"))
        .json(&AuthChallengeRequest {
            device_id: id.device_id,
        })
        .send()
        .await?
        .json()
        .await?;

    let nonce: [u8; 32] = BASE64
        .decode(&ch.nonce_b64)?
        .try_into()
        .map_err(|_| "bad nonce")?;
    let sig = id.sign_auth_challenge(ch.challenge_id, &nonce);

    let verify = http
        .post(format!("{base}/api/v1/auth/verify"))
        .json(&AuthVerifyRequest {
            device_id: id.device_id,
            challenge_id: ch.challenge_id,
            signature_b64: sig,
            room_id: None,
        })
        .send()
        .await?;
    assert_eq!(verify.status(), StatusCode::OK);
    Ok(verify.json().await?)
}

async fn connect_ws(
    addr: SocketAddr,
    room_id: Uuid,
    token: &str,
) -> Result<
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
    tokio_tungstenite::tungstenite::Error,
> {
    let url = format!("ws://{addr}/api/v1/signaling?room_id={room_id}");
    let mut req = url.into_client_request()?;
    req.headers_mut().insert(
        "Authorization",
        HeaderValue::from_str(&format!("Bearer {token}")).map_err(|_| {
            tokio_tungstenite::tungstenite::Error::Protocol(
                tokio_tungstenite::tungstenite::error::ProtocolError::InvalidHeader(
                    axum::http::header::AUTHORIZATION,
                ),
            )
        })?,
    );
    let (ws, _) = connect_async(req).await?;
    Ok(ws)
}

async fn recv_ws_text(
    ws: &mut tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
) -> Result<String, Box<dyn std::error::Error>> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let msg = tokio::time::timeout_at(deadline, ws.next())
            .await?
            .ok_or("websocket closed")??;
        match msg {
            WsMessage::Text(t) => return Ok(t.to_string()),
            WsMessage::Ping(_) | WsMessage::Pong(_) => continue,
            other => return Err(format!("unexpected ws message: {other:?}").into()),
        }
    }
}

#[tokio::test]
async fn full_server_postgres_websocket_security_and_concurrency(
) -> Result<(), Box<dyn std::error::Error>> {
    let Ok(database_url) = std::env::var("DATABASE_URL") else {
        eprintln!("SKIPPING server_integration: DATABASE_URL not set");
        return Ok(());
    };

    let (addr, shutdown, _pool) = spawn_test_server(database_url).await?;
    let base = format!("http://{addr}");
    let http = Client::builder().timeout(Duration::from_secs(10)).build()?;

    // 1. Health & Readiness
    let health: HealthResponse = http
        .get(format!("{base}/health"))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(health.status, "ok");
    let ready: HealthResponse = http
        .get(format!("{base}/ready"))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(ready.status, "ready");

    // 2. Register & authenticate 3 devices
    let dev_a = DeviceIdentity::generate("HomePC", "Windows 11");
    let dev_b = DeviceIdentity::generate("Laptop", "Windows 11");
    let dev_c = DeviceIdentity::generate("Intruder", "Linux");

    let auth_a = register_and_auth(&http, &base, &dev_a).await?;
    let auth_b = register_and_auth(&http, &base, &dev_b).await?;
    let auth_c = register_and_auth(&http, &base, &dev_c).await?;

    // Duplicate registration must fail with 409 Conflict
    let dup = http
        .post(format!("{base}/api/v1/auth/register"))
        .json(&RegisterDeviceRequest {
            device_id: dev_a.device_id,
            name: "Clone".to_owned(),
            os_info: "Windows 11".to_owned(),
            public_key_b64: dev_a.public_key_b64(),
        })
        .send()
        .await?;
    assert_eq!(dup.status(), StatusCode::CONFLICT);

    // 3. Invalid signature must permanently consume challenge (prevent retry oracle / replay)
    let bad_ch: AuthChallengeResponse = http
        .post(format!("{base}/api/v1/auth/challenge"))
        .json(&AuthChallengeRequest {
            device_id: dev_a.device_id,
        })
        .send()
        .await?
        .json()
        .await?;
    let bad_nonce: [u8; 32] = BASE64
        .decode(&bad_ch.nonce_b64)?
        .try_into()
        .map_err(|_| "bad nonce")?;
    let wrong_sig = dev_b.sign_auth_challenge(bad_ch.challenge_id, &bad_nonce);
    let r1 = http
        .post(format!("{base}/api/v1/auth/verify"))
        .json(&AuthVerifyRequest {
            device_id: dev_a.device_id,
            challenge_id: bad_ch.challenge_id,
            signature_b64: wrong_sig,
            room_id: None,
        })
        .send()
        .await?;
    assert_eq!(r1.status(), StatusCode::UNAUTHORIZED);

    // Now even the CORRECT signature for that burned challenge must be rejected!
    let good_sig = dev_a.sign_auth_challenge(bad_ch.challenge_id, &bad_nonce);
    let r2 = http
        .post(format!("{base}/api/v1/auth/verify"))
        .json(&AuthVerifyRequest {
            device_id: dev_a.device_id,
            challenge_id: bad_ch.challenge_id,
            signature_b64: good_sig,
            room_id: None,
        })
        .send()
        .await?;
    assert_eq!(r2.status(), StatusCode::UNAUTHORIZED);

    // 4. Create Room & check 256-bit invitation
    let room: CreateRoomResponse = http
        .post(format!("{base}/api/v1/rooms"))
        .bearer_auth(&auth_a.access_token)
        .json(&CreateRoomRequest {
            name: Some("Integration RDP Room".to_owned()),
            ttl_seconds: Some(600),
            invitation_ttl_seconds: Some(300),
        })
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(room.state, RoomState::WaitingForPeer);
    assert!(room.invitation_code.len() >= 43);

    // Bad invitation rejected
    let bad_join = http
        .post(format!("{base}/api/v1/rooms/join"))
        .bearer_auth(&auth_b.access_token)
        .json(&JoinRoomRequest {
            invitation_code: "x".repeat(43),
        })
        .send()
        .await?;
    assert_eq!(bad_join.status(), StatusCode::UNAUTHORIZED);

    // 5. Concurrent join race: B and C race on the exact same single-use invitation!
    let h1 = http.clone();
    let h2 = http.clone();
    let b1 = base.clone();
    let b2 = base.clone();
    let tok_b = auth_b.access_token.clone();
    let tok_c = auth_c.access_token.clone();
    let inv1 = room.invitation_code.clone();
    let inv2 = room.invitation_code.clone();

    let (jb, jc) = tokio::join!(
        async move {
            h1.post(format!("{b1}/api/v1/rooms/join"))
                .bearer_auth(tok_b)
                .json(&JoinRoomRequest {
                    invitation_code: inv1,
                })
                .send()
                .await
        },
        async move {
            h2.post(format!("{b2}/api/v1/rooms/join"))
                .bearer_auth(tok_c)
                .json(&JoinRoomRequest {
                    invitation_code: inv2,
                })
                .send()
                .await
        }
    );
    let jb = jb?;
    let jc = jc?;
    let statuses = [jb.status(), jc.status()];
    let ok_count = statuses.iter().filter(|s| **s == StatusCode::OK).count();
    assert_eq!(
        ok_count, 1,
        "exactly one concurrent join may succeed: {statuses:?}"
    );

    let (winner_dev, winner_auth, loser_auth, join_resp): (
        &DeviceIdentity,
        &AuthVerifyResponse,
        &AuthVerifyResponse,
        JoinRoomResponse,
    ) = if jb.status() == StatusCode::OK {
        (&dev_b, &auth_b, &auth_c, jb.json().await?)
    } else {
        (&dev_c, &auth_c, &auth_b, jc.json().await?)
    };
    assert_eq!(join_resp.state, RoomState::PendingApproval);
    assert_eq!(join_resp.member_status, MemberStatus::PendingApproval);

    // Third device (loser) cannot read the room
    let unauth_get = http
        .get(format!("{base}/api/v1/rooms/{}", room.room_id))
        .bearer_auth(&loser_auth.access_token)
        .send()
        .await?;
    assert_eq!(unauth_get.status(), StatusCode::FORBIDDEN);

    // Winner cannot self-approve
    let self_app = http
        .post(format!("{base}/api/v1/rooms/approve"))
        .bearer_auth(&winner_auth.access_token)
        .json(&ApproveDeviceRequest {
            room_id: room.room_id,
            device_id: winner_dev.device_id,
            approve: true,
        })
        .send()
        .await?;
    assert_eq!(self_app.status(), StatusCode::FORBIDDEN);

    // 6. Owner fetches room and checks SAS matches joiner's SAS
    let details: RoomDetailsResponse = http
        .get(format!("{base}/api/v1/rooms/{}", room.room_id))
        .bearer_auth(&auth_a.access_token)
        .send()
        .await?
        .json()
        .await?;
    let peer_member = details
        .members
        .iter()
        .find(|m| m.device_id == winner_dev.device_id)
        .ok_or("missing joined member")?;
    assert_eq!(
        peer_member.verification_sas.as_deref(),
        Some(join_resp.verification_sas.as_str())
    );

    // Owner approves peer
    let approved: ApproveDeviceResponse = http
        .post(format!("{base}/api/v1/rooms/approve"))
        .bearer_auth(&auth_a.access_token)
        .json(&ApproveDeviceRequest {
            room_id: room.room_id,
            device_id: winner_dev.device_id,
            approve: true,
        })
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(approved.state, RoomState::Active);

    // 7. Ephemeral TURN credentials issued and bound to device ID
    let turn: TurnCredentialsResponse = http
        .get(format!("{base}/api/v1/turn/credentials"))
        .bearer_auth(&auth_a.access_token)
        .send()
        .await?
        .json()
        .await?;
    let turn_entry = turn
        .ice_servers
        .iter()
        .find(|s| s.username.is_some())
        .ok_or("missing TURN entry")?;
    assert!(turn_entry
        .username
        .as_deref()
        .is_some_and(|u| u.ends_with(&dev_a.device_id.to_string())));

    // 8. WebSocket signaling security & message routing
    assert!(connect_ws(addr, room.room_id, "invalid-token")
        .await
        .is_err());
    assert!(connect_ws(addr, room.room_id, &loser_auth.access_token)
        .await
        .is_err());

    let mut ws_a = connect_ws(addr, room.room_id, &auth_a.access_token).await?;
    let mut ws_b = connect_ws(addr, room.room_id, &winner_auth.access_token).await?;

    // Drain initial PeerReady notification on A (ignoring WS control pings)
    let ready_text = recv_ws_text(&mut ws_a).await?;
    assert!(ready_text.contains("peer_ready"), "got: {ready_text}");

    // Spoofed sender_device_id MUST be rejected
    let spoof = SignalingEnvelope::new(
        auth_a.session_id,
        room.room_id,
        winner_dev.device_id, // SPOOFED!
        Some(winner_dev.device_id),
        SignalingMessageType::IceCandidate,
        serde_json::json!({"candidate": "x", "sdp_mid": "0", "sdp_mline_index": 0}),
    );
    ws_a.send(WsMessage::Text(spoof.encode()?.into())).await?;
    let err_text = recv_ws_text(&mut ws_a).await?;
    assert!(err_text.contains("sender_mismatch"), "got: {err_text}");

    // Valid SDP offer routes from A -> B
    let valid_offer = SignalingEnvelope::new(
        auth_a.session_id,
        room.room_id,
        dev_a.device_id,
        Some(winner_dev.device_id),
        SignalingMessageType::SdpOffer,
        serde_json::json!({"sdp_type": "offer", "sdp": "v=0", "dtls_fingerprint": null}),
    );
    ws_a.send(WsMessage::Text(valid_offer.encode()?.into()))
        .await?;
    let routed_text = recv_ws_text(&mut ws_b).await?;
    assert!(routed_text.contains("sdp_offer"), "got: {routed_text}");

    // Oversized WS payload rejected cleanly (does not crash server)
    let big = "a".repeat(MAX_SIGNALING_MESSAGE_BYTES + 1024);
    let _ = ws_a.send(WsMessage::Text(big.into())).await;

    // 9. Revoking peer closes room, terminates signaling, and prevents re-auth!
    let rev = http
        .post(format!("{base}/api/v1/devices/revoke"))
        .bearer_auth(&auth_a.access_token)
        .json(&RevokeDeviceRequest {
            device_id: winner_dev.device_id,
            room_id: Some(room.room_id),
        })
        .send()
        .await?;
    assert_eq!(rev.status(), StatusCode::OK);

    // Revoked peer cannot request a new auth challenge
    let reauth = http
        .post(format!("{base}/api/v1/auth/challenge"))
        .json(&AuthChallengeRequest {
            device_id: winner_dev.device_id,
        })
        .send()
        .await?;
    assert_eq!(reauth.status(), StatusCode::UNAUTHORIZED);

    // Old room-bound session is invalidated immediately on peer revocation (401)
    let old_room_sess = http
        .get(format!("{base}/api/v1/rooms/{}", room.room_id))
        .bearer_auth(&auth_a.access_token)
        .send()
        .await?;
    assert_eq!(old_room_sess.status(), StatusCode::UNAUTHORIZED);

    // Owner A re-authenticates with a fresh session and verifies room is closed
    let ch_a2: AuthChallengeResponse = http
        .post(format!("{base}/api/v1/auth/challenge"))
        .json(&AuthChallengeRequest {
            device_id: dev_a.device_id,
        })
        .send()
        .await?
        .json()
        .await?;
    let n_a2: [u8; 32] = BASE64
        .decode(&ch_a2.nonce_b64)?
        .try_into()
        .map_err(|_| "bad nonce")?;
    let auth_a2: AuthVerifyResponse = http
        .post(format!("{base}/api/v1/auth/verify"))
        .json(&AuthVerifyRequest {
            device_id: dev_a.device_id,
            challenge_id: ch_a2.challenge_id,
            signature_b64: dev_a.sign_auth_challenge(ch_a2.challenge_id, &n_a2),
            room_id: None,
        })
        .send()
        .await?
        .json()
        .await?;

    let room_after: RoomDetailsResponse = http
        .get(format!("{base}/api/v1/rooms/{}", room.room_id))
        .bearer_auth(&auth_a2.access_token)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(room_after.state, RoomState::Closed);

    // 10. Verify DELETE room works cleanly on a fresh room
    let room2: CreateRoomResponse = http
        .post(format!("{base}/api/v1/rooms"))
        .bearer_auth(&auth_a2.access_token)
        .json(&CreateRoomRequest {
            name: Some("Delete Me".to_owned()),
            ttl_seconds: Some(600),
            invitation_ttl_seconds: Some(300),
        })
        .send()
        .await?
        .json()
        .await?;
    let del = http
        .delete(format!("{base}/api/v1/rooms/{}", room2.room_id))
        .bearer_auth(&auth_a2.access_token)
        .send()
        .await?;
    assert_eq!(del.status(), StatusCode::NO_CONTENT);

    shutdown.cancel();
    Ok(())
}
