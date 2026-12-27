use std::{net::SocketAddr, sync::Arc, time::Duration};

use nexlink_core::{
    api_client::ApiClient,
    p2p_session::{run_live_p2p_session, LiveSessionParams, LiveSessionUpdate},
    TunnelRole,
};
use nexlink_network::PeerConnectionConfig;
use nexlink_security::DeviceIdentity;
use nexlink_server::{
    config::ServerConfig,
    rate_limit::RateLimiter,
    routes::build_router,
    state::{AppState, SignalingHub},
};
use nexlink_tunnel::TunnelConfig;
use sqlx::postgres::PgPoolOptions;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
};
use tokio_util::sync::CancellationToken;

/// End-to-end validation test simulating two independent devices (Home PC + Laptop)
/// connecting through the REAL `nexlink-server` + PostgreSQL 16 + WebSocket signaling,
/// proving:
/// - Independent server auth `session_id`s no longer break mutual peer auth (`peer_session_id` fix).
/// - Initiator connecting BEFORE Responder still establishes cleanly (`PeerReady` Offer resend fix).
/// - Genuine WebRTC P2P DataChannels open (`Direct P2P` path detected, not relay).
/// - Mutual Ed25519 + SDP DTLS fingerprint authentication succeeds.
/// - Loopback TCP tunnel forwards real bidirectional traffic end-to-end.
#[tokio::test]
async fn end_to_end_two_peers_via_real_server_and_webrtc() -> Result<(), Box<dyn std::error::Error>>
{
    let Ok(database_url) = std::env::var("DATABASE_URL") else {
        eprintln!("SKIPPING core_e2e: DATABASE_URL not set");
        return Ok(());
    };

    // 1. Start real Axum server backed by PostgreSQL 16
    let pool = PgPoolOptions::new()
        .max_connections(8)
        .connect(&database_url)
        .await?;
    sqlx::migrate!("../../migrations").run(&pool).await?;

    let shutdown = CancellationToken::new();
    let cfg = ServerConfig {
        bind_addr: "127.0.0.1:0".parse()?,
        public_url: "http://127.0.0.1".to_owned(),
        database_url,
        turn_realm: "nexlink.test".to_owned(),
        stun_urls: vec![],
        turn_urls: vec![],
        turn_shared_secret: None,
        turn_credential_ttl_seconds: 600,
        invitation_ttl_seconds: 600,
        session_ttl_seconds: 3600,
        auth_challenge_ttl_seconds: 120,
        room_default_ttl_seconds: 3600,
        rate_limit_per_minute: 300,
        allowed_origins: vec![],
    };
    let state = AppState {
        pool,
        config: Arc::new(cfg),
        rate_limiter: Arc::new(RateLimiter::new(300)),
        signaling: Arc::new(SignalingHub::new()),
        shutdown: shutdown.clone(),
    };
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_addr: SocketAddr = listener.local_addr()?;
    let sd = shutdown.clone();
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            build_router(state).into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move { sd.cancelled().await })
        .await;
    });

    let base_url = format!("http://{server_addr}");

    // 2. Register & authenticate Home PC (owner) and Laptop (initiator) — DIFFERENT session_ids!
    let host_id = Arc::new(DeviceIdentity::generate("HomePC", "Windows 11"));
    let client_id = Arc::new(DeviceIdentity::generate("Laptop", "Windows 11"));

    let mut host_api = ApiClient::new(&base_url)?;
    host_api.register_device(&host_id).await?;
    let host_auth = host_api.authenticate_device(&host_id, None).await?;

    let mut client_api = ApiClient::new(&base_url)?;
    client_api.register_device(&client_id).await?;
    let client_auth = client_api.authenticate_device(&client_id, None).await?;
    assert_ne!(host_auth.session_id, client_auth.session_id);

    // 3. Create room, join, approve
    let room = host_api.create_room(Some("E2E Test".to_owned())).await?;
    let joined = client_api.join_room(room.invitation_code).await?;
    host_api
        .approve_device(room.room_id, client_id.device_id, true)
        .await?;

    // 4. Local loopback echo service simulating RDP target
    let echo_listener = TcpListener::bind("127.0.0.1:0").await?;
    let echo_port = echo_listener.local_addr()?.port();
    let echo_task = tokio::spawn(async move {
        if let Ok((mut sock, _)) = echo_listener.accept().await {
            let mut buf = vec![0u8; 16_384];
            while let Ok(n) = sock.read(&mut buf).await {
                if n == 0 || sock.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
        }
    });

    // Reserve a free loopback port for client tunnel listener
    let temp = TcpListener::bind("127.0.0.1:0").await?;
    let client_listen_port = temp.local_addr()?.port();
    drop(temp);

    let ws_url = format!(
        "ws://{server_addr}/api/v1/signaling?room_id={}",
        room.room_id
    );
    let cancel = CancellationToken::new();

    let init_upd = LiveSessionUpdate {
        network: Default::default(),
        tunnel_stats: Default::default(),
        tunnel_active: false,
        status: "init".to_owned(),
        error: None,
    };
    let (client_upd_tx, mut client_upd_rx) = watch::channel(init_upd.clone());
    let (host_upd_tx, mut host_upd_rx) = watch::channel(init_upd);

    // 5. Deliberately start INITIATOR FIRST (before Host joins signaling!) to test PeerReady resend.
    let client_params = LiveSessionParams {
        ws_url: ws_url.clone(),
        access_token: client_api
            .access_token_exposed()
            .ok_or("missing client token")?
            .to_owned(),
        room_id: room.room_id,
        session_id: client_auth.session_id,
        is_initiator: true,
        local_identity: Arc::clone(&client_id),
        peer_device_id: host_id.device_id,
        peer_public_key_b64: joined.owner_public_key_b64,
        ice_servers: vec![],
        peer_config: PeerConnectionConfig::default(),
        tunnel_enabled: true,
        tunnel_role: TunnelRole::Client,
        tunnel_config: TunnelConfig {
            local_port: client_listen_port,
            remote_target_port: echo_port,
            allowed_target_ports: vec![echo_port],
            ..Default::default()
        },
        cancel: cancel.clone(),
    };
    let client_task = tokio::spawn(run_live_p2p_session(client_params, client_upd_tx));

    tokio::time::sleep(Duration::from_millis(300)).await;

    let host_params = LiveSessionParams {
        ws_url,
        access_token: host_api
            .access_token_exposed()
            .ok_or("missing host token")?
            .to_owned(),
        room_id: room.room_id,
        session_id: host_auth.session_id,
        is_initiator: false,
        local_identity: Arc::clone(&host_id),
        peer_device_id: client_id.device_id,
        peer_public_key_b64: client_id.public_key_b64(),
        ice_servers: vec![],
        peer_config: PeerConnectionConfig::default(),
        tunnel_enabled: true,
        tunnel_role: TunnelRole::Host,
        tunnel_config: TunnelConfig {
            remote_target_port: echo_port,
            allowed_target_ports: vec![echo_port],
            ..Default::default()
        },
        cancel: cancel.clone(),
    };
    let host_task = tokio::spawn(run_live_p2p_session(host_params, host_upd_tx));

    // Wait for BOTH sides to complete mutual Ed25519+DTLS auth and activate the TCP tunnel
    tokio::time::timeout(Duration::from_secs(20), async {
        let _ = client_upd_rx
            .wait_for(|u| u.tunnel_active || u.error.is_some())
            .await;
        let _ = host_upd_rx
            .wait_for(|u| u.tunnel_active || u.error.is_some())
            .await;
    })
    .await
    .map_err(|_| "timed out waiting for live P2P session")?;

    let c_state = client_upd_rx.borrow().clone();
    let h_state = host_upd_rx.borrow().clone();
    assert!(c_state.error.is_none(), "client error: {:?}", c_state.error);
    assert!(h_state.error.is_none(), "host error: {:?}", h_state.error);
    assert!(c_state.network.peer_authenticated);
    assert!(h_state.network.peer_authenticated);
    assert!(!c_state.network.path.is_relay());
    println!(
        "E2E LIVE PATH: {:?} (local_auth={}, remote_auth={})",
        c_state.network.path,
        c_state.network.peer_authenticated,
        h_state.network.peer_authenticated
    );

    // 6. Send 128 KiB over the client's loopback TCP listener -> real WebRTC -> Host -> echo server
    let mut tcp = TcpStream::connect(format!("127.0.0.1:{client_listen_port}")).await?;
    let payload: Vec<u8> = (0..(128 * 1024)).map(|i| (i % 241) as u8).collect();
    let expected_len = payload.len();
    let (mut rd, mut wr) = tcp.split();
    let (_, received) = tokio::try_join!(
        async move {
            wr.write_all(&payload).await?;
            wr.shutdown().await
        },
        async move {
            let mut out = Vec::with_capacity(expected_len);
            rd.read_to_end(&mut out).await?;
            Ok::<Vec<u8>, std::io::Error>(out)
        }
    )?;
    assert_eq!(received.len(), expected_len);
    assert_eq!(received[0], 0);
    assert_eq!(received[expected_len - 1], ((expected_len - 1) % 241) as u8);

    cancel.cancel();
    shutdown.cancel();
    let _ = client_task.await;
    let _ = host_task.await;
    let _ = echo_task.await;
    Ok(())
}
