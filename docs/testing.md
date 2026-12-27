# NexLink Testing & Real-World Validation Report

Last verified: 2026-12-27 (`rustc 1.98.1`, `x86_64-pc-windows-msvc`, Windows 11 Pro, Docker Desktop `29.8.0`)

## Commands Executed

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
docker compose config --quiet
DATABASE_URL=postgres://nexlink:nexlink_test_pw@127.0.0.1:15432/nexlink cargo test --workspace
cargo build -p nexlink-desktop
```

## Real Defects Found & Fixed During Validation

1. **CRITICAL — `peer_session_id` mismatch in mutual peer auth (`p2p_session.rs`, `signaling.rs`, `peer.rs`)**: Independent peers receive distinct server auth `session_id`s; previously both peers fed their own auth `session_id` into `MutualAuthParams`, which would have caused real two-peer handshakes to fail. Fixed by generating a fresh per-connection `peer_session_id` in `SdpOffer`, echoing it in `SdpAnswer`, and binding both Ed25519 signatures to that shared ID.
2. **CRITICAL — Initiator-first signaling race (`p2p_session.rs`)**: If the initiator sent `SdpOffer` before the responder joined signaling, the offer was lost (`peer_offline`). Fixed by caching the offer and gathered ICE candidates and resending them upon `PeerReady`.
3. **HIGH — Untrusted `dtls_fingerprint` metadata (`p2p_session.rs`)**: Now always extracts the remote SHA-256 fingerprint directly from the parsed `sdp` string via `extract_sdp_dtls_fingerprint`.
4. **HIGH — Challenge nonce rollback on bad signature (`routes.rs`)**: Committed `consumed_at = NOW()` immediately before signature verification so failed attempts permanently burn the nonce.
5. **HIGH — Broadcast WS signaling DB check (`signaling.rs`)**: Re-verifies active approved membership on broadcast envelopes too.
6. **HIGH — Peer revocation left room `state = 'active'` (`routes.rs`)**: Now closes affected rooms (`state = 'closed'`), revokes room invitations, and invalidates room-bound sessions.
7. **HIGH — `TraceLayer` query-string leakage (`main.rs`)**: Custom `make_span_with` logs only `method` and `uri.path()` so `?token=...` fallback never appears in HTTP logs.
8. **MEDIUM — `tunnel_enabled` ignored (`engine.rs`, `p2p_session.rs`)**: Now respected when starting a P2P session.
9. **MEDIUM — `StrictP2p` relay detection (`peer.rs`)**: Marks phase `Failed` if a relay pair ever appears under `StrictP2p`.
10. **MEDIUM — Immediate `interval` ping at t=0 (`signaling.rs`)**: Uses `interval_at(now + 25s, 25s)` so `PeerReady` is delivered cleanly before the first keepalive ping.
11. **MEDIUM — `Dockerfile.server` toolchain mismatch**: Updated from `rust:1.89-slim-bookworm` to `rust:1.98-slim-bookworm` and copied `Cargo.lock` for reproducible `--locked` builds.
12. **LOW — `JoinRoom` initial room expiry & `device_name` sync (`engine.rs`)**: Triggers `handle_refresh_room()` after join and syncs `snapshot.device_name` on config updates.

## Test Results (33/33 Passed)

| Suite | Count | Result |
|---|---|---|
| `nexlink-protocol` unit tests | 12/12 | Passed |
| `nexlink-security` unit tests | 6/6 | Passed |
| `nexlink-room` unit tests | 2/2 | Passed |
| `nexlink-tunnel` (`tunnel_tests`) | 3/3 | Passed (1 MiB TCP half-close + port allowlist + loopback refusal) |
| `nexlink-network` unit tests | 5/5 | Passed |
| `nexlink-network` (`webrtc_p2p`) | 1/1 | Passed (real WebRTC P2P + mutual Ed25519/DTLS auth + 256 KiB TCP) |
| `nexlink-network` (`turn_relay`, live `coturn/coturn:4.6-alpine`) | 1/1 | Passed (`Relay { local: 192.168.1.3:49157, remote: 192.168.1.3:49161 }`, label=`"TURN Relay"`, `StrictP2p` rejected `RelayForbiddenByPolicy`, ephemeral HMAC-SHA1 creds, mutual auth + 64 KiB TCP in 2.13s) |
| `nexlink-network` (`rdp_x224_tunnel`) | 1/1 | Passed (real Windows RDP `127.0.0.1:3389` X.224 CC reply over WebRTC `Direct host↔host`) |
| `nexlink-server` unit tests | 1/1 | Passed |
| `nexlink-server` (`server_integration`, real Postgres 16) | 1/1 | Passed (migrations, auth replay, concurrent join race, owner-only approval, SAS, TURN HMAC, WS spoofing/oversize, revocation, delete) |
| `nexlink-core` (`e2e_via_server`, real Postgres 16 + Axum + WS + WebRTC) | 1/1 | Passed (initiator started 300 ms before host, `Direct host↔host`, `local_auth=true`, `remote_auth=true`, 128 KiB TCP) |
| `nexlink-desktop` startup smoke test | 1/1 | Passed (`Responding=True`, `MainWindowTitle='NexLink — Secure P2P Networking'`, empty stderr) |
| `Dockerfile.server` Linux release build | 1/1 | Passed (`nexlink-server:local`, `--locked`, pure-Rust after gating `keyring` behind optional `os-keyring` feature, non-root `USER 10001:10001`) |
| Live `nexlink-server:local` (`--read-only`) + `postgres:16-alpine` smoke test | 1/1 | Passed (`/health`=`ok`, `/ready`=`ready`, migrations applied cleanly) |

See [two-machine-testing.md](two-machine-testing.md) for the reproducible two-machine Windows, TURN fallback, `StrictP2p`, and interactive `mstsc` test procedure.
