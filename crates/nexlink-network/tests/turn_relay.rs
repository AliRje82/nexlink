use std::{sync::Arc, time::Duration};

use nexlink_network::{
    extract_sdp_dtls_fingerprint, is_relay_candidate_line, run_mutual_peer_auth, ConnectionPolicy,
    DataChannelFrameTransport, MutualAuthParams, NetworkError, PeerConnectionConfig, PeerHandle,
    PeerOutgoingSignal,
};
use nexlink_protocol::api::IceServerConfig;
use nexlink_security::{generate_turn_rest_credentials, DeviceIdentity};
use nexlink_tunnel::{TunnelClient, TunnelConfig, TunnelHost};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Mutex,
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

/// Validates real coturn TURN relay allocation using ephemeral HMAC-SHA1 credentials,
/// forces relay-only ICE exchange (simulating blocked direct UDP / symmetric NAT),
/// verifies mutual Ed25519 + DTLS auth, verifies `TransportPath::Relay` is honestly reported
/// (never as Direct P2P), and forwards 64 KiB through the real TURN relay.
///
/// Requires `NEXLINK_TEST_TURN_URL` and `NEXLINK_TEST_TURN_SECRET`; skips cleanly when unset.
#[tokio::test]
async fn real_coturn_relay_fallback_and_strict_p2p_rejection(
) -> Result<(), Box<dyn std::error::Error>> {
    let (Ok(turn_url), Ok(turn_secret)) = (
        std::env::var("NEXLINK_TEST_TURN_URL"),
        std::env::var("NEXLINK_TEST_TURN_SECRET"),
    ) else {
        eprintln!("SKIPPING turn_relay: NEXLINK_TEST_TURN_URL / NEXLINK_TEST_TURN_SECRET not set");
        return Ok(());
    };

    let id_a = Arc::new(DeviceIdentity::generate("Laptop", "Windows 11"));
    let id_b = Arc::new(DeviceIdentity::generate("HomePC", "Windows 11"));

    let cred_a = generate_turn_rest_credentials(&turn_secret, id_a.device_id, 300)?;
    let cred_b = generate_turn_rest_credentials(&turn_secret, id_b.device_id, 300)?;

    // Part 1: Verify StrictP2p explicitly rejects relay candidates.
    let (strict_pc, _) = PeerHandle::new(PeerConnectionConfig {
        ice_servers: vec![IceServerConfig {
            urls: vec![turn_url.clone()],
            username: Some(cred_a.username.clone()),
            credential: Some(cred_a.credential.clone()),
        }],
        policy: ConnectionPolicy::StrictP2p,
        ..Default::default()
    })
    .await?;
    let fake_relay = nexlink_protocol::signaling::IceCandidatePayload {
        candidate:
            "candidate:1 1 UDP 16777215 127.0.0.1 49152 typ relay raddr 127.0.0.1 rport 5000"
                .to_owned(),
        sdp_mid: Some("0".to_owned()),
        sdp_mline_index: Some(0),
    };
    let reject = strict_pc.add_ice_candidate(&fake_relay).await;
    assert!(
        matches!(reject, Err(NetworkError::RelayForbiddenByPolicy)),
        "expected RelayForbiddenByPolicy, got: {reject:?}"
    );
    strict_pc.close().await?;

    // Part 2: Real P2pPreferred relay fallback through coturn (forward ONLY `typ relay` candidates).
    let (pc_a, mut ev_a) = PeerHandle::new(PeerConnectionConfig {
        ice_servers: vec![IceServerConfig {
            urls: vec![turn_url.clone()],
            username: Some(cred_a.username),
            credential: Some(cred_a.credential),
        }],
        policy: ConnectionPolicy::P2pPreferred,
        connect_timeout: Duration::from_secs(20),
        channel_capacity: 64,
    })
    .await?;
    let (pc_b, mut ev_b) = PeerHandle::new(PeerConnectionConfig {
        ice_servers: vec![IceServerConfig {
            urls: vec![turn_url],
            username: Some(cred_b.username),
            credential: Some(cred_b.credential),
        }],
        policy: ConnectionPolicy::P2pPreferred,
        connect_timeout: Duration::from_secs(20),
        channel_capacity: 64,
    })
    .await?;
    let pc_a = Arc::new(pc_a);
    let pc_b = Arc::new(pc_b);

    let (relay_seen_tx, mut relay_seen_rx) = tokio::sync::watch::channel(0u32);
    let pc_b_ice = Arc::clone(&pc_b);
    let seen_a = relay_seen_tx.clone();
    let fwd_a = tokio::spawn(async move {
        while let Some(sig) = ev_a.outgoing_signals.recv().await {
            if let PeerOutgoingSignal::IceCandidate(c) = sig {
                println!("CAND A: {}", c.candidate);
                if is_relay_candidate_line(&c.candidate) {
                    seen_a.send_modify(|n| *n += 1);
                    let _ = pc_b_ice.add_ice_candidate(&c).await;
                }
            }
        }
    });

    let pc_a_ice = Arc::clone(&pc_a);
    let seen_b = relay_seen_tx.clone();
    let fwd_b = tokio::spawn(async move {
        while let Some(sig) = ev_b.outgoing_signals.recv().await {
            if let PeerOutgoingSignal::IceCandidate(c) = sig {
                println!("CAND B: {}", c.candidate);
                if is_relay_candidate_line(&c.candidate) {
                    seen_b.send_modify(|n| *n += 1);
                    let _ = pc_a_ice.add_ice_candidate(&c).await;
                }
            }
        }
    });

    let offer = pc_a.create_channels_and_offer().await?;
    let answer = pc_b.accept_offer_and_answer(&offer).await?;
    pc_a.apply_remote_answer(&answer).await?;

    let fp_a = extract_sdp_dtls_fingerprint(&offer.sdp).ok_or("missing offer fp")?;
    let fp_b = extract_sdp_dtls_fingerprint(&answer.sdp).ok_or("missing answer fp")?;
    let sid = offer.peer_session_id.ok_or("missing sid")?;

    // Wait for both relay allocations and both DataChannels
    tokio::time::timeout(Duration::from_secs(20), async {
        let _ = relay_seen_rx.wait_for(|n| *n >= 2).await;
        let _ = ev_a.control_open.wait_for(|v| *v).await;
        let _ = ev_b.control_open.wait_for(|v| *v).await;
        let _ = ev_a.tunnel_open.wait_for(|v| *v).await;
        let _ = ev_b.tunnel_open.wait_for(|v| *v).await;
    })
    .await
    .map_err(|_| "timed out waiting for coturn TURN relay DataChannels")?;

    let room_id = Uuid::new_v4();
    let rx_a = Mutex::new(ev_a.control_rx);
    let rx_b = Mutex::new(ev_b.control_rx);
    let params_a = MutualAuthParams {
        room_id,
        session_id: sid,
        is_initiator: true,
        local_identity: Arc::clone(&id_a),
        expected_remote_device_id: id_b.device_id,
        expected_remote_public_key_b64: id_b.public_key_b64(),
        local_dtls_fingerprint: fp_a.clone(),
        expected_remote_dtls_fingerprint: fp_b.clone(),
        timeout: Duration::from_secs(10),
    };
    let params_b = MutualAuthParams {
        room_id,
        session_id: sid,
        is_initiator: false,
        local_identity: Arc::clone(&id_b),
        expected_remote_device_id: id_a.device_id,
        expected_remote_public_key_b64: id_a.public_key_b64(),
        local_dtls_fingerprint: fp_b,
        expected_remote_dtls_fingerprint: fp_a,
        timeout: Duration::from_secs(10),
    };
    let (ra, rb) = tokio::join!(
        run_mutual_peer_auth(&params_a, &ev_a.control_tx, &rx_a),
        run_mutual_peer_auth(&params_b, &ev_b.control_tx, &rx_b)
    );
    ra?;
    rb?;

    // Inspect real selected ICE candidate pair: MUST be honestly reported as TURN Relay!
    let stats_a = pc_a.refresh_stats().await;
    println!("TURN SELECTED PATH: {:?}", stats_a.path);
    assert!(
        stats_a.path.is_relay(),
        "expected TransportPath::Relay, got {:?}",
        stats_a.path
    );
    assert_eq!(stats_a.path.label(), "TURN Relay");

    // Forward 64 KiB TCP payload through the real coturn TURN relay!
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

    let cancel = CancellationToken::new();
    let host = Arc::new(TunnelHost::new(
        TunnelConfig {
            allowed_target_ports: vec![echo_port],
            remote_target_port: echo_port,
            ..Default::default()
        },
        Arc::new(DataChannelFrameTransport::new(
            ev_b.tunnel_tx,
            ev_b.tunnel_rx,
        )),
    ));
    let client = Arc::new(TunnelClient::new(
        TunnelConfig {
            local_port: 0,
            remote_target_port: echo_port,
            allowed_target_ports: vec![echo_port],
            ..Default::default()
        },
        Arc::new(DataChannelFrameTransport::new(
            ev_a.tunnel_tx,
            ev_a.tunnel_rx,
        )),
    )?);
    let listener = client.bind().await?;
    let addr = listener.local_addr()?;

    let host_task = tokio::spawn(Arc::clone(&host).run(cancel.clone()));
    let client_task = tokio::spawn(Arc::clone(&client).run_with_listener(listener, cancel.clone()));

    let mut tcp = TcpStream::connect(addr).await?;
    let payload: Vec<u8> = (0..(64 * 1024)).map(|i| (i % 239) as u8).collect();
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

    cancel.cancel();
    let _ = host_task.await;
    let _ = client_task.await;
    let _ = echo_task.await;
    pc_a.close().await?;
    pc_b.close().await?;
    fwd_a.abort();
    fwd_b.abort();
    Ok(())
}
