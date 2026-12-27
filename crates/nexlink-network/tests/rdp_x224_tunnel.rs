use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use nexlink_network::{
    extract_sdp_dtls_fingerprint, run_mutual_peer_auth, DataChannelFrameTransport,
    MutualAuthParams, PeerConnectionConfig, PeerHandle, PeerOutgoingSignal,
};
use nexlink_protocol::{DEFAULT_RDP_LOCAL_PORT, DEFAULT_RDP_TARGET_PORT};
use nexlink_security::DeviceIdentity;
use nexlink_tunnel::{TunnelClient, TunnelConfig, TunnelHost};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Mutex,
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

/// Sends a standard RFC/MS-RDPBCGR X.224 Connection Request TPDU (19 bytes) through
/// `127.0.0.1:13389` -> real WebRTC DataChannel -> `TunnelHost` -> local Windows RDP (`127.0.0.1:3389`),
/// verifies a genuine X.224 Connection Confirm (`0x03 0x00 ... 0xD0`) comes back,
/// closes the RDP socket, and reconnects TWICE more on the exact same WebRTC DataChannel
/// to prove closing RDP does not corrupt the session and reconnecting works without restart.
///
/// Skips cleanly if local RDP (TCP 3389) is not listening on the host.
#[tokio::test]
async fn real_windows_rdp_x224_handshake_over_webrtc_tunnel(
) -> Result<(), Box<dyn std::error::Error>> {
    if TcpStream::connect(("127.0.0.1", DEFAULT_RDP_TARGET_PORT))
        .await
        .is_err()
    {
        eprintln!("SKIPPING: local Windows RDP is not listening on 127.0.0.1:3389");
        return Ok(());
    }

    let connect_started = Instant::now();
    let (pc_a, mut ev_a) = PeerHandle::new(PeerConnectionConfig::default()).await?;
    let (pc_b, mut ev_b) = PeerHandle::new(PeerConnectionConfig::default()).await?;
    let pc_a = Arc::new(pc_a);
    let pc_b = Arc::new(pc_b);

    let pc_b_ice = Arc::clone(&pc_b);
    let fwd_a = tokio::spawn(async move {
        while let Some(sig) = ev_a.outgoing_signals.recv().await {
            if let PeerOutgoingSignal::IceCandidate(c) = sig {
                let _ = pc_b_ice.add_ice_candidate(&c).await;
            }
        }
    });
    let pc_a_ice = Arc::clone(&pc_a);
    let fwd_b = tokio::spawn(async move {
        while let Some(sig) = ev_b.outgoing_signals.recv().await {
            if let PeerOutgoingSignal::IceCandidate(c) = sig {
                let _ = pc_a_ice.add_ice_candidate(&c).await;
            }
        }
    });

    let offer = pc_a.create_channels_and_offer().await?;
    let answer = pc_b.accept_offer_and_answer(&offer).await?;
    pc_a.apply_remote_answer(&answer).await?;

    let fp_a = extract_sdp_dtls_fingerprint(&offer.sdp).ok_or("missing offer fp")?;
    let fp_b = extract_sdp_dtls_fingerprint(&answer.sdp).ok_or("missing answer fp")?;
    let sid = offer.peer_session_id.ok_or("missing sid")?;

    tokio::time::timeout(Duration::from_secs(15), async {
        let _ = ev_a.control_open.wait_for(|v| *v).await;
        let _ = ev_b.control_open.wait_for(|v| *v).await;
        let _ = ev_a.tunnel_open.wait_for(|v| *v).await;
        let _ = ev_b.tunnel_open.wait_for(|v| *v).await;
    })
    .await?;

    let id_a = Arc::new(DeviceIdentity::generate("Laptop", "Windows 11"));
    let id_b = Arc::new(DeviceIdentity::generate("HomePC", "Windows 11"));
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
    let establish_ms = connect_started.elapsed().as_millis();

    let client_port = if TcpListener::bind(("127.0.0.1", DEFAULT_RDP_LOCAL_PORT))
        .await
        .is_ok()
    {
        DEFAULT_RDP_LOCAL_PORT
    } else {
        0
    };

    let cancel = CancellationToken::new();
    let host = Arc::new(TunnelHost::new(
        TunnelConfig::default(),
        Arc::new(DataChannelFrameTransport::new(
            ev_b.tunnel_tx,
            ev_b.tunnel_rx,
        )),
    ));
    let client = Arc::new(TunnelClient::new(
        TunnelConfig {
            local_port: client_port,
            ..Default::default()
        },
        Arc::new(DataChannelFrameTransport::new(
            ev_a.tunnel_tx,
            ev_a.tunnel_rx,
        )),
    )?);

    let listener = client.bind().await?;
    let bound_addr = listener.local_addr()?;
    assert!(
        bound_addr.ip().is_loopback(),
        "RDP tunnel listener MUST be loopback-only, got {bound_addr}"
    );

    let host_task = tokio::spawn(Arc::clone(&host).run(cancel.clone()));
    let client_task = tokio::spawn(Arc::clone(&client).run_with_listener(listener, cancel.clone()));

    let x224_req: [u8; 19] = [
        0x03, 0x00, 0x00, 0x13, // TPKT header (version 3, length 19)
        0x0e, // X.224 length indicator (14)
        0xe0, // X.224 CR (Connection Request)
        0x00, 0x00, // DST-REF
        0x00, 0x00, // SRC-REF
        0x00, // Class 0
        0x01, 0x00, 0x08, 0x00, // RDP_NEG_REQ header (length 8)
        0x03, 0x00, 0x00, 0x00, // requestedProtocols = TLS (0x01) | CredSSP/NLA (0x02)
    ];

    // Connect, verify X.224 CC, close, and reconnect 3 times on the SAME WebRTC session.
    for attempt in 1..=3 {
        let t0 = Instant::now();
        let mut rdp_sock = TcpStream::connect(bound_addr).await?;
        rdp_sock.write_all(&x224_req).await?;

        let mut resp = [0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(5), rdp_sock.read(&mut resp)).await??;
        assert!(
            n >= 11,
            "attempt {attempt}: expected X.224 CC, got {n} bytes"
        );
        assert_eq!(resp[0], 0x03, "attempt {attempt}: expected TPKT version 3");
        assert_eq!(resp[5], 0xd0, "attempt {attempt}: expected X.224 CC (0xD0)");
        let attempt_ms = t0.elapsed().as_millis();
        println!(
            "RDP X.224 ATTEMPT {attempt}/3 OK: listener={bound_addr}, reply_len={n}, latency_ms={attempt_ms}, tpkt={:02x?}",
            &resp[..n.min(19)]
        );
        rdp_sock.shutdown().await?;
        drop(rdp_sock);
        tokio::time::sleep(Duration::from_millis(150)).await;
    }

    // Verify all 3 streams opened and cleaned up cleanly back to 0 active streams.
    let c_stats = client.stats().snapshot();
    let h_stats = host.stats().snapshot();
    assert_eq!(c_stats.total_streams, 3);
    assert_eq!(c_stats.active_streams, 0);
    assert_eq!(h_stats.active_streams, 0);

    let net_stats = pc_a.refresh_stats().await;
    println!(
        "METRICS: establish_ms={establish_ms}, rtt_ms={:?}, dc_bytes_sent={}, dc_bytes_recv={}, tunnel_streams={}/{}, path={:?}",
        net_stats.rtt_ms,
        net_stats.bytes_sent,
        net_stats.bytes_received,
        c_stats.total_streams,
        c_stats.active_streams,
        net_stats.path
    );

    cancel.cancel();
    let _ = host_task.await;
    let _ = client_task.await;
    pc_a.close().await?;
    pc_b.close().await?;
    fwd_a.abort();
    fwd_b.abort();
    Ok(())
}

/// Measures raw loopback TCP throughput over a real encrypted WebRTC DataChannel (4 MiB echo).
#[tokio::test]
async fn measure_webrtc_tcp_throughput_4mib() -> Result<(), Box<dyn std::error::Error>> {
    let (pc_a, mut ev_a) = PeerHandle::new(PeerConnectionConfig::default()).await?;
    let (pc_b, mut ev_b) = PeerHandle::new(PeerConnectionConfig::default()).await?;
    let pc_a = Arc::new(pc_a);
    let pc_b = Arc::new(pc_b);

    let pc_b_ice = Arc::clone(&pc_b);
    let fwd_a = tokio::spawn(async move {
        while let Some(sig) = ev_a.outgoing_signals.recv().await {
            if let PeerOutgoingSignal::IceCandidate(c) = sig {
                let _ = pc_b_ice.add_ice_candidate(&c).await;
            }
        }
    });
    let pc_a_ice = Arc::clone(&pc_a);
    let fwd_b = tokio::spawn(async move {
        while let Some(sig) = ev_b.outgoing_signals.recv().await {
            if let PeerOutgoingSignal::IceCandidate(c) = sig {
                let _ = pc_a_ice.add_ice_candidate(&c).await;
            }
        }
    });

    let offer = pc_a.create_channels_and_offer().await?;
    let answer = pc_b.accept_offer_and_answer(&offer).await?;
    pc_a.apply_remote_answer(&answer).await?;

    tokio::time::timeout(Duration::from_secs(15), async {
        let _ = ev_a.tunnel_open.wait_for(|v| *v).await;
        let _ = ev_b.tunnel_open.wait_for(|v| *v).await;
    })
    .await?;

    let echo_listener = TcpListener::bind("127.0.0.1:0").await?;
    let echo_port = echo_listener.local_addr()?.port();
    let echo_task = tokio::spawn(async move {
        if let Ok((mut sock, _)) = echo_listener.accept().await {
            let mut buf = vec![0u8; 32_768];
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

    let total_bytes = 4 * 1024 * 1024;
    let payload = vec![0x5Au8; total_bytes];
    let t0 = Instant::now();
    let mut tcp = TcpStream::connect(addr).await?;
    let (mut rd, mut wr) = tcp.split();
    let (_, received) = tokio::try_join!(
        async move {
            wr.write_all(&payload).await?;
            wr.shutdown().await
        },
        async move {
            let mut out = Vec::with_capacity(total_bytes);
            rd.read_to_end(&mut out).await?;
            Ok::<Vec<u8>, std::io::Error>(out)
        }
    )?;
    let elapsed = t0.elapsed();
    assert_eq!(received.len(), total_bytes);
    let roundtrip_mib_s = (total_bytes as f64 * 2.0) / (1024.0 * 1024.0) / elapsed.as_secs_f64();
    let stats = pc_a.refresh_stats().await;
    println!(
        "THROUGHPUT (4 MiB echoed = 8 MiB total): elapsed={:.3}s, rate={roundtrip_mib_s:.2} MiB/s, rtt_ms={:?}, path={:?}",
        elapsed.as_secs_f64(),
        stats.rtt_ms,
        stats.path
    );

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
