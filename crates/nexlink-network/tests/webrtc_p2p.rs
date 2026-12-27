use std::{sync::Arc, time::Duration};

use nexlink_network::{
    run_mutual_peer_auth, DataChannelFrameTransport, MutualAuthParams, PeerConnectionConfig,
    PeerHandle, PeerOutgoingSignal,
};
use nexlink_security::DeviceIdentity;
use nexlink_tunnel::{TunnelClient, TunnelConfig, TunnelHost};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Mutex,
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

/// End-to-end test spinning up TWO real `webrtc 0.21.5` PeerConnections,
/// exchanging SDP Offer/Answer + Trickle ICE, opening `nexlink-control` and `nexlink-tunnel`,
/// executing mutual Ed25519 + DTLS fingerprint authentication, inspecting real ICE stats
/// (verifying Direct P2P), and forwarding TCP traffic through the real encrypted WebRTC DataChannel.
#[tokio::test]
async fn real_webrtc_p2p_mutual_auth_and_tcp_tunnel() -> Result<(), Box<dyn std::error::Error>> {
    let (pc_a, mut ev_a) = PeerHandle::new(PeerConnectionConfig::default()).await?;
    let (pc_b, mut ev_b) = PeerHandle::new(PeerConnectionConfig::default()).await?;
    let pc_a = Arc::new(pc_a);
    let pc_b = Arc::new(pc_b);

    // Forward Trickle ICE candidates in both directions.
    let pc_b_ice = Arc::clone(&pc_b);
    let fwd_a = tokio::spawn(async move {
        while let Some(sig) = ev_a.outgoing_signals.recv().await {
            if let PeerOutgoingSignal::IceCandidate(cand) = sig {
                let _ = pc_b_ice.add_ice_candidate(&cand).await;
            }
        }
    });

    let pc_a_ice = Arc::clone(&pc_a);
    let fwd_b = tokio::spawn(async move {
        while let Some(sig) = ev_b.outgoing_signals.recv().await {
            if let PeerOutgoingSignal::IceCandidate(cand) = sig {
                let _ = pc_a_ice.add_ice_candidate(&cand).await;
            }
        }
    });

    // Real SDP Offer / Answer exchange.
    let offer = pc_a.create_channels_and_offer().await?;
    let answer = pc_b.accept_offer_and_answer(&offer).await?;
    pc_a.apply_remote_answer(&answer).await?;

    let fp_a = nexlink_network::extract_sdp_dtls_fingerprint(&offer.sdp)
        .ok_or("missing offer DTLS fingerprint")?;
    let fp_b = nexlink_network::extract_sdp_dtls_fingerprint(&answer.sdp)
        .ok_or("missing answer DTLS fingerprint")?;
    let shared_peer_session_id = offer
        .peer_session_id
        .ok_or("missing offer peer_session_id")?;
    assert_eq!(answer.peer_session_id, Some(shared_peer_session_id));

    // Wait for both real DataChannels to open on both peers (race-free watch channel).
    tokio::time::timeout(Duration::from_secs(15), async {
        let _ = ev_a.control_open.wait_for(|v| *v).await;
        let _ = ev_b.control_open.wait_for(|v| *v).await;
        let _ = ev_a.tunnel_open.wait_for(|v| *v).await;
        let _ = ev_b.tunnel_open.wait_for(|v| *v).await;
    })
    .await
    .map_err(|_| "timed out waiting for WebRTC DataChannels to open")?;

    // Run mutual Ed25519 + DTLS fingerprint authentication over the real `nexlink-control` DataChannel.
    let id_a = Arc::new(DeviceIdentity::generate("Laptop", "Windows 11"));
    let id_b = Arc::new(DeviceIdentity::generate("HomePC", "Windows 11"));
    let room_id = Uuid::new_v4();

    let rx_a = Mutex::new(ev_a.control_rx);
    let rx_b = Mutex::new(ev_b.control_rx);
    let params_a = MutualAuthParams {
        room_id,
        session_id: shared_peer_session_id,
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
        session_id: shared_peer_session_id,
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

    pc_a.mark_peer_authenticated(true).await;
    pc_b.mark_peer_authenticated(true).await;

    // Verify real selected ICE candidate pair reports Direct P2P (no TURN configured).
    let stats_a = pc_a.refresh_stats().await;
    assert!(stats_a.peer_authenticated);
    assert!(!stats_a.path.is_relay());

    // Start local echo server on HomePC side simulating RDP target service.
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

    // Bridge real WebRTC `nexlink-tunnel` DataChannels into `nexlink-tunnel`.
    let transport_a = Arc::new(DataChannelFrameTransport::new(
        ev_a.tunnel_tx,
        ev_a.tunnel_rx,
    ));
    let transport_b = Arc::new(DataChannelFrameTransport::new(
        ev_b.tunnel_tx,
        ev_b.tunnel_rx,
    ));

    let cancel = CancellationToken::new();
    let host = Arc::new(TunnelHost::new(
        TunnelConfig {
            allowed_target_ports: vec![echo_port],
            remote_target_port: echo_port,
            ..Default::default()
        },
        transport_b,
    ));
    let client = Arc::new(TunnelClient::new(
        TunnelConfig {
            local_port: 0,
            remote_target_port: echo_port,
            allowed_target_ports: vec![echo_port],
            ..Default::default()
        },
        transport_a,
    )?);

    let local_listener = client.bind().await?;
    let local_addr = local_listener.local_addr()?;

    let host_task = tokio::spawn(Arc::clone(&host).run(cancel.clone()));
    let client_task =
        tokio::spawn(Arc::clone(&client).run_with_listener(local_listener, cancel.clone()));

    // Forward 256 KiB through real WebRTC DTLS/SCTP DataChannel!
    let mut tcp = TcpStream::connect(local_addr).await?;
    let payload: Vec<u8> = (0..(256 * 1024)).map(|i| (i % 253) as u8).collect();
    let expected_len = payload.len();

    let (mut rd, mut wr) = tcp.split();
    let (_, received) = tokio::try_join!(
        async move {
            wr.write_all(&payload).await?;
            wr.shutdown().await
        },
        async move {
            let mut buf = Vec::with_capacity(expected_len);
            rd.read_to_end(&mut buf).await?;
            Ok::<Vec<u8>, std::io::Error>(buf)
        }
    )?;
    assert_eq!(received.len(), expected_len);
    assert_eq!(received[0], 0);
    assert_eq!(received[expected_len - 1], ((expected_len - 1) % 253) as u8);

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
