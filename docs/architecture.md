# NexLink Architecture

## High-Level Topology

```mermaid
flowchart LR
    subgraph Laptop["Laptop (Windows / Linux)"]
        RDPClient["RDP Client (mstsc /v:127.0.0.1:13389)"]
        TClient["nexlink-tunnel Client"]
        NW_L["nexlink-network (WebRTC)"]
        RDPClient --> TClient --> NW_L
    end

    subgraph ControlPlane["Self-Hosted Control Plane"]
        Proxy["Caddy (HTTPS / WSS)"]
        API["nexlink-server (Axum)"]
        DB[("PostgreSQL (private)")]
        TURN["coturn (TURN/STUN fallback)"]
        Proxy --> API --> DB
    end

    subgraph HomePC["Home PC (Windows / Linux)"]
        NW_H["nexlink-network (WebRTC)"]
        THost["nexlink-tunnel Host"]
        RDPServer["Windows RDP (127.0.0.1:3389)"]
        NW_H --> THost --> RDPServer
    end

    NW_L -. "HTTPS / WSS Signaling" .-> Proxy
    NW_H -. "HTTPS / WSS Signaling" .-> Proxy
    NW_L <== "Direct P2P (DTLS + Ed25519)" ==> NW_H
    NW_L -. "Explicit TURN Relay Fallback" .- TURN .- NW_H
```

## Crate Dependency Graph

```mermaid
flowchart TD
    desktop["apps/nexlink-desktop"] --> core["nexlink-core"]
    server["apps/nexlink-server"] --> room["nexlink-room"]
    server --> security["nexlink-security"]
    server --> protocol["nexlink-protocol"]
    core --> network["nexlink-network"]
    core --> tunnel["nexlink-tunnel"]
    core --> room
    core --> security
    core --> protocol
    network --> tunnel
    network --> security
    network --> protocol
    tunnel --> protocol
    room --> security
    room --> protocol
    security --> protocol
```

## Key Architectural Guarantees

1. **Control Plane / Data Plane Separation**: `nexlink-server` handles registration, authentication, rooms, invitations, signaling, and temporary TURN credential minting. Normal TCP traffic never touches the API server.
2. **Hard 2-Device Room Invariant**: Enforced both in `nexlink-room` and at the PostgreSQL layer via `slot SMALLINT CHECK (slot IN (1, 2))` and `UNIQUE (room_id, slot)`.
3. **Genuine Direct vs. Relay Reporting**: `nexlink-network` classifies the selected ICE candidate pair (`host`/`srflx`/`prflx` vs. `relay`). Relay connections are never reported as Direct P2P.
4. **Mutual Identity Binding**: DTLS secures the peer transport while a signed Ed25519 handshake on `nexlink-control` binds both device IDs, room ID, session ID, DTLS fingerprints, and fresh nonces.
5. **GUI Isolation**: `nexlink-desktop` communicates with `nexlink-core` strictly via bounded Tokio `mpsc` commands and a `watch` snapshot channel — zero blocking network calls on the UI thread.
