# NexLink Threat Model

## Protected Assets

1. Device Ed25519 private keys.
2. Room membership authorization and invitation tokens.
3. Confidentiality, integrity, and mutual authenticity of P2P TCP tunnel traffic (e.g., RDP).
4. Control plane availability and database integrity.
5. Host loopback services (preventing unintended public exposure or SSRF/pivoting).

## Threats & Mitigations

| Threat | Mitigation |
|---|---|
| Malicious or compromised signaling server substitutes peer key / DTLS cert | Mutual Ed25519 handshake on `nexlink-control` binds `room_id`, `session_id`, both `device_id`s, both DTLS fingerprints, and fresh nonces. First-time pairing displays a symmetric 6-digit SAS code for human verification. |
| Brute-forcing room invitations | Invitations carry 256 bits of CSPRNG entropy (`OsRng`), expire, default to single-use, are stored only as SHA-256 hashes, and endpoints are rate-limited. |
| Unauthorized 3rd device joins a room | Database `CHECK (slot IN (1, 2))` + `UNIQUE (room_id, slot)` + `FOR UPDATE` row locking reject concurrent races and any 3rd device. |
| Auth replay attack | Challenges are single-use (`consumed_at = NOW()` atomically in SQL) with short expiration (`120s`). |
| Sender spoofing on WebSocket signaling | Server derives `sender_device_id` and `session_id` exclusively from the authenticated session token and rejects mismatches. |
| Memory exhaustion via forged tunnel frame length | Binary decoder validates `payload_len <= 65_536` and exact length before allocating; bounded `mpsc` channels enforce backpressure. |
| Arbitrary port / internal network pivoting | `TunnelHost` always connects strictly to `127.0.0.1:<port>` and checks `allowed_target_ports` (`[3389]` default). `TunnelClient` refuses non-loopback binds by default. |
| TURN open-relay / SSRF abuse | `coturn` uses `use-auth-secret` ephemeral HMAC-SHA1 credentials and `denied-peer-ip` rules blocking loopback and RFC1918/ULA private ranges. |
| Private key exposure on disk | Private keys are stored via OS credential vaults (Windows Credential Manager / Linux Secret Service) and zeroized in memory. No silent plaintext fallback. |
| Sensitive values leaking into logs | Raw invitation codes, bearer tokens, private keys, and challenge signatures are never logged. |

## Residual Risks / Out of Scope

- Endpoint compromise (malware running as the same OS user on either laptop or Home PC).
- Denial of service at the network/ISP edge (requires external firewall / DDoS mitigation).
- OS keyring availability on headless Linux servers (requires explicit future protected-file fallback with user-supplied passphrase / DPAPI / systemd `LoadCredentialEncrypted`).
