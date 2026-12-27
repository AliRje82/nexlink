# NexLink Security Architecture

## Cryptographic Primitives

NexLink uses only established, audited Rust libraries — no custom cryptography:

- **Device identity & signatures**: `ed25519-dalek` (Ed25519).
- **Hashing & fingerprints**: `sha2` (SHA-256) with domain separation prefixes (`nexlink-device-fp-v1\0`, `nexlink-token-v1\0`, `nexlink-sas-v1\0`, `nexlink-peer-handshake-v1\0`, `nexlink-auth-challenge-v1\0`).
- **TURN temporary credentials**: `hmac` + `sha1` (RFC 5766 / coturn `use-auth-secret` standard).
- **Constant-time comparisons**: `subtle`.
- **Memory hygiene**: `zeroize` and `secrecy`.
- **Transport encryption**: HTTPS/WSS (`rustls` with `ring`) for control plane; WebRTC DTLS (`webrtc` with `crypto-ring`) for peer data plane.

## Secure Key Storage

- **Windows**: Windows Credential Manager via `keyring` (`windows-native`).
- **Linux**: Secret Service (GNOME Keyring / KWallet over D-Bus) via `keyring` (`sync-secret-service`).
- **Fallback behavior**: If OS secure storage is unavailable, NexLink refuses to write plaintext private keys to disk and falls back only to an explicit ephemeral in-memory identity with a visible warning in the UI.

## RDP Hardening Checklist

1. Configure Windows Firewall on the Home PC to block inbound TCP/UDP `3389` from the public/LAN interfaces if only NexLink access is desired, allowing loopback traffic.
2. Enable Network Level Authentication (NLA) on Windows RDP.
3. Keep `local_bind_ip` set to `127.0.0.1` on the Laptop.
4. Keep `allowed_target_ports` restricted strictly to `[3389]` until additional services (e.g., SSH) are explicitly approved.
