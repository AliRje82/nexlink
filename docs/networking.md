# NexLink Networking & NAT Traversal

## Connection Policy

- **`P2pPreferred` (default)**: WebRTC gathers host, STUN (`srflx`), and ephemeral TURN (`relay`) candidates. ICE performs connectivity checks and prefers direct paths (`host` / `srflx` / `prflx`), using `relay` only when direct traversal fails.
- **`StrictP2p`**: Rejects TURN relay candidates; fails explicitly rather than relaying traffic.

## Honest Path Reporting

`nexlink_network::classify_candidate_pair` inspects the actual selected ICE candidate pair:
- If either `local_candidate_type` or `remote_candidate_type` is `relay`, the UI and diagnostics report **`TURN Relay`**.
- Only non-relay pairs (`host`, `srflx`, `prflx`) are reported as **`Direct P2P`**.

## Ephemeral TURN Credentials

Desktop binaries never contain static TURN secrets. Authenticated clients request short-lived credentials from `GET /api/v1/turn/credentials`. The server derives:
- `username = "<unix_expiry>:<device_id>"`
- `credential = Base64(HMAC-SHA1(TURN_SHARED_SECRET, username))`

This matches coturn's `use-auth-secret` specification.

## Real-World Testing Matrix

The following scenarios must be tested on real separate networks before claiming broad NAT/CGNAT support:

- Same LAN (Wi-Fi / Ethernet)
- Different Wi-Fi networks
- Home NAT to mobile hotspot (symmetric NAT / CGNAT)
- Windows ↔ Windows, Linux ↔ Linux, Windows ↔ Linux
- IPv4 and IPv6
- Forced TURN fallback (`relay`-only) vs. Direct P2P
