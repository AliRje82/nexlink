# NexLink

**Secure, self-hosted, cross-platform peer-to-peer networking in Rust.**

NexLink connects two computers (Windows or Linux) directly over an encrypted **WebRTC DataChannel** coordinated by a self-hosted control plane server (`Axum` + `PostgreSQL` + `coturn`). Its first use case is secure private **Windows Remote Desktop (RDP)** access without exposing port `3389` to the public internet.

```text
Laptop:  mstsc /v:127.0.0.1:13389
               │
               ▼
       NexLink Tunnel Client
               │  (WebRTC DataChannel — DTLS + Ed25519 Mutual Auth)
               │  Direct P2P preferred; TURN relay only as explicit fallback
               ▼
       NexLink Tunnel Host
               │
               ▼
Home PC: 127.0.0.1:3389 (Windows RDP)
```

> **Note:** The central server is strictly a **control plane** (authentication, device identity, 2-device room management, signaling, and short-lived TURN credential issuance). It never proxies application payloads.

## Status & Milestones

See the [Milestones & Verification Report](docs/testing.md) for an exact breakdown of what is implemented and verified vs. what requires external hosts / Docker daemon.

## Workspace Layout

```text
nexlink/
├── Cargo.toml                  Workspace manifest (unsafe forbidden, unwrap/expect denied)
├── migrations/                 PostgreSQL SQLx migrations (hard 2-device room invariants)
├── deployment/                 Docker Compose, Dockerfile.server, coturn, Caddy reverse proxy
├── crates/
│   ├── nexlink-protocol/       REST DTOs, WS signaling envelopes, binary tunnel framing, handshake transcript
│   ├── nexlink-security/       Ed25519 identity, OS keyring abstraction, SAS, 256-bit invitations, TURN HMAC creds
│   ├── nexlink-room/           2-device room state machine & membership/invitation rules
│   ├── nexlink-tunnel/         Bounded binary TCP-over-DataChannel tunnel (loopback & port allowlist)
│   ├── nexlink-network/        WebRTC PeerConnection (webrtc 0.21, ring), ICE/STUN/TURN, mutual peer auth
│   └── nexlink-core/           Shared config, HTTPS REST client, async engine orchestrator for GUI
├── apps/
│   ├── nexlink-server/         Axum control plane + PostgreSQL + room-scoped WebSocket signaling
│   └── nexlink-desktop/        egui / eframe desktop application (Windows & Linux)
└── docs/                       Architecture, protocol, threat model, security, deployment, ADRs
```

## Quick Start

### 1. Build & Test

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

### 2. Self-Hosted Server (Docker Compose)

```sh
cp .env.example .env
# Edit .env with strong random passwords, TURN_SHARED_SECRET, and your domain
cd deployment
docker compose up -d --build
```

See [docs/deployment.md](docs/deployment.md) for TLS, firewall, and UDP port requirements.

### 3. Desktop Application

```sh
cargo run -p nexlink-desktop
```

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
