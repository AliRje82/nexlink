use std::sync::Arc;

use bytes::Bytes;
use nexlink_protocol::tunnel::{OpenStreamPayload, TunnelFrame, TunnelMessageType};
use nexlink_tunnel::{
    FrameTransport, MemoryFrameTransport, TunnelClient, TunnelConfig, TunnelHost,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn tunnel_forwards_large_bidirectional_tcp_payload() -> Result<(), Box<dyn std::error::Error>>
{
    // Local echo server simulating RDP service on loopback.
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

    let (client_transport, host_transport) = MemoryFrameTransport::pair(64);

    let host_cfg = TunnelConfig {
        allowed_target_ports: vec![echo_port],
        remote_target_port: echo_port,
        ..Default::default()
    };
    let client_cfg = TunnelConfig {
        local_port: 0,
        remote_target_port: echo_port,
        allowed_target_ports: vec![echo_port],
        ..Default::default()
    };

    let cancel = CancellationToken::new();
    let host = Arc::new(TunnelHost::new(host_cfg, host_transport));
    let client = Arc::new(TunnelClient::new(client_cfg, client_transport)?);
    let local_listener = client.bind().await?;
    let local_addr = local_listener.local_addr()?;

    let host_task = tokio::spawn(Arc::clone(&host).run(cancel.clone()));
    let client_task =
        tokio::spawn(Arc::clone(&client).run_with_listener(local_listener, cancel.clone()));

    let mut tcp = TcpStream::connect(local_addr).await?;
    let payload: Vec<u8> = (0..(1024 * 1024)).map(|i| (i % 251) as u8).collect();
    let expected = payload.clone();

    let (mut rd, mut wr) = tcp.split();
    let write_fut = async move {
        wr.write_all(&payload).await?;
        wr.shutdown().await
    };
    let read_fut = async move {
        let mut received = Vec::with_capacity(expected.len());
        rd.read_to_end(&mut received).await?;
        Ok::<Vec<u8>, std::io::Error>(received)
    };
    let (_, received) = tokio::try_join!(write_fut, read_fut)?;
    assert_eq!(received.len(), 1024 * 1024);
    assert_eq!(received[0], 0);
    assert_eq!(received[1024], (1024 % 251) as u8);
    assert_eq!(
        received[received.len() - 1],
        ((1024 * 1024 - 1) % 251) as u8
    );

    assert!(client.stats().snapshot().bytes_sent >= 1024 * 1024);
    assert!(client.stats().snapshot().bytes_received >= 1024 * 1024);

    cancel.cancel();
    let _ = host_task.await;
    let _ = client_task.await;
    let _ = echo_task.await;
    Ok(())
}

#[tokio::test]
async fn tunnel_host_rejects_disallowed_port_and_malformed_frames(
) -> Result<(), Box<dyn std::error::Error>> {
    let (client_transport, host_transport) = MemoryFrameTransport::pair(16);
    let host_cfg = TunnelConfig {
        allowed_target_ports: vec![3389],
        ..Default::default()
    };
    let cancel = CancellationToken::new();
    let host = Arc::new(TunnelHost::new(host_cfg, host_transport));
    let host_task = tokio::spawn(Arc::clone(&host).run(cancel.clone()));

    // 1. Send malformed garbage bytes.
    client_transport
        .send_frame(Bytes::from_static(b"not-a-valid-frame"))
        .await?;

    // 2. Request unauthorized port 22 (SSH not in allowlist).
    let open = TunnelFrame::open_stream(
        1,
        &OpenStreamPayload {
            target_port: 22,
            service: "ssh".to_owned(),
        },
    )?;
    client_transport.send_frame(open.encode()?).await?;

    let resp_raw = client_transport
        .recv_frame()
        .await?
        .ok_or("expected error frame")?;
    let resp = TunnelFrame::decode(&resp_raw)?;
    assert_eq!(resp.msg_type, TunnelMessageType::Error);
    assert_eq!(resp.stream_id, 1);
    assert!(host.stats().snapshot().malformed_frames >= 1);

    cancel.cancel();
    let _ = host_task.await;
    Ok(())
}

#[test]
fn tunnel_client_refuses_non_loopback_bind_by_default() {
    let (transport, _) = MemoryFrameTransport::pair(4);
    let cfg = TunnelConfig {
        local_bind_ip: "0.0.0.0"
            .parse()
            .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
        ..Default::default()
    };
    assert!(TunnelClient::new(cfg, transport).is_err());
}
