# NexLink Two-Machine Networking & RDP Test Procedure (Phase 4)

This runbook documents the exact steps to verify real cross-network WebRTC P2P, TURN relay fallback, `StrictP2p` behavior, and interactive Windows RDP (`mstsc`) between two independent Windows computers.

> **Status:** Single-host validation (real Axum + PostgreSQL 16 + WebSocket + WebRTC DataChannel + mutual Ed25519/DTLS auth + real Windows RDP X.224 handshake on `127.0.0.1:3389`) has been executed locally. Cross-machine scenarios below require two physical/cloud hosts and a reachable TURN server.

## Prerequisites

- **Server**: Linux VPS with public IPv4, DNS record (e.g., `nexlink.example.com`), Docker Compose stack running (`api`, `postgres`, `coturn`, `reverse-proxy`).
  - Open ports: `80/tcp`, `443/tcp+udp`, `3478/tcp+udp`, `5349/tcp` (if TURNS configured), `49152-49252/udp`.
  - Confirm `5432/tcp` is NOT exposed externally.
- **Machine A (Home PC)**: Windows 11 with Remote Desktop enabled (NLA on).
  - Run `nexlink-desktop.exe` (or `cargo run --release -p nexlink-desktop`).
  - Optionally restrict Windows Firewall rule for TCP/UDP `3389` so RDP is not reachable from the public internet or LAN.
- **Machine B (Laptop)**: Windows 10/11 with `mstsc.exe`.
  - Run `nexlink-desktop.exe`.

## Optional Host Firewall Hardening (Machine A)

Do **not** expose TCP/UDP `3389` to the public internet. If you access Machine A exclusively through NexLink, disable inbound public/LAN RDP rules (loopback `127.0.0.1:3389` remains reachable by `TunnelHost`):

```powershell
# Inspect current rules first (read-only)
Get-NetFirewallRule -DisplayGroup "Remote Desktop" | Select-Object DisplayName, Enabled, Direction, Action

# Optional (run as Administrator to block external/LAN RDP directly):
Disable-NetFirewallRule -DisplayGroup "Remote Desktop"
```

## Automated Diagnostics Capture

Run [collect-diagnostics.ps1](../scripts/collect-diagnostics.ps1) on each machine to capture OS, CPU/RAM, network interfaces, RDP NLA / firewall status (Host), loopback `13389` listener check (Client), and `nexlink-desktop.exe` CPU/RAM usage:

```powershell
# Machine A (Home PC)
.\scripts\collect-diagnostics.ps1 -Role Host -OutputFile host-diagnostics.txt

# Machine B (Laptop)
.\scripts\collect-diagnostics.ps1 -Role Client -OutputFile client-diagnostics.txt
```

## Recording Evidence

On both machines, set logging to include ICE candidate-pair selection:

```powershell
$env:RUST_LOG="info,nexlink_network=debug,nexlink_core=debug,nexlink_tunnel=debug"
.\nexlink-desktop.exe
```

In the **Connection** screen of `nexlink-desktop`, record:
1. `Connection Phase` (`Connected`)
2. `ICE State`
3. `Path Type`: **MUST** read `Direct P2P` only when neither candidate is `relay`, and `TURN Relay` whenever either candidate is `relay`.
4. `local_addr` / `remote_addr` and candidate types (`host`, `srflx`, `prflx`, `relay`) from the debug log or `NetworkDiagnostics`.
5. `Encryption` (`DTLS + Ed25519 Mutual Auth Verified`)
6. `RTT` and `Bytes Sent / Received`

## Test Matrix

| # | Scenario | Network Setup | Policy | Expected Path | Expected Result |
|---|---|---|---|---|---|
| 1 | Same LAN | Machine A & B on same Wi-Fi/Ethernet | `P2pPreferred` | `Direct P2P` (`host` ↔ `host`) | Connected; `mstsc /v:127.0.0.1:13389` opens desktop |
| 2 | Different Wi-Fi | Machine A on home Wi-Fi, B on separate ISP Wi-Fi | `P2pPreferred` | `Direct P2P` (`srflx`/`prflx`) or `TURN Relay` if symmetric NAT | Connected; record exact candidate pair types |
| 3 | Home → Mobile Hotspot | Machine A on home NAT, B tethered via cellular hotspot | `P2pPreferred` | `Direct P2P` (cone NAT) or `TURN Relay` (symmetric NAT/CGNAT) | Connected; **never** misreport `relay` as Direct |
| 4 | Forced TURN Fallback | Block direct UDP between A & B (or test with relay-only coturn) | `P2pPreferred` | `TURN Relay` (`relay` candidate present) | Connected via `coturn`; UI displays **`TURN Relay`** |
| 5 | `StrictP2p` Failure | Same blocked-UDP setup as #4 | `StrictP2p` | No connection (`RelayForbiddenByPolicy` / timeout) | Fails cleanly; does **not** fall back to TURN |
| 6 | Reconnect & Disconnect | Active RDP session; click `Disconnect`, then `Connect P2P & Start Tunnel` | `P2pPreferred` | Same as scenario | Old TCP listener closes cleanly; new session connects with fresh `peer_session_id` |

## Interactive RDP Verification

1. On **Machine A (Home PC)**:
   - Dashboard → **Check Server Health** → **Register & Authenticate**
   - **Create Room** → copy the single-use invitation code
2. On **Machine B (Laptop)**:
   - Dashboard → **Check Server Health** → **Register & Authenticate**
   - **Join Room** → paste invitation code → note 6-digit **Verification SAS**
3. On **Machine A (Home PC)**:
   - **Device Approval** → **Refresh Room** → verify SAS matches Machine B → **Approve Device**
4. On both machines:
   - **Connection** → click **Connect P2P & Start Tunnel**
   - Wait for `Connected (Direct P2P)` or `Connected (TURN Relay)` and `DTLS + Ed25519 Mutual Auth Verified`
5. Verify loopback-only binding on **Machine B**:
   ```powershell
   Get-NetTCPConnection -LocalPort 13389 -State Listen | Select-Object LocalAddress, LocalPort
   ```
   Expected: `LocalAddress` is `127.0.0.1` (never `0.0.0.0`).
6. Launch Windows Remote Desktop on **Machine B**:
   ```powershell
   mstsc /v:127.0.0.1:13389
   ```
   Sign in to Machine A, verify interactive mouse/keyboard/display, clipboard, and reconnect behavior.
