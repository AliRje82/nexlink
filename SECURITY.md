# Security Policy

## Supported Versions

NexLink is currently in active pre-1.0 development. Security fixes are applied to the latest commit on the default branch.

## Reporting a Vulnerability

Please **do not** open a public issue for suspected security vulnerabilities.

Instead, report vulnerabilities privately to the maintainers with:

- A clear description of the issue and affected component/crate.
- Steps to reproduce or a proof of concept.
- Potential impact (authentication bypass, identity substitution, relay abuse, DoS, etc.).

## Security Design Highlights

- **Device identity**: Ed25519 keypairs generated locally; private keys never leave the device and are stored in OS-native credential storage where available.
- **Mutual peer auth**: Signed handshake binding `room_id`, `session_id`, both `device_id`s, and both WebRTC DTLS certificate fingerprints.
- **Zero central payload proxying**: The control server never proxies normal application traffic; TURN is only used as an explicit fallback with short-lived HMAC credentials.
- **Tunnel hardening**: Loopback-only binding and explicit target port allowlist (TCP `3389` RDP by default).
- **No plaintext secrets**: Invitation tokens are stored as SHA-256 hashes; logs never print private keys, tokens, or raw invitation codes.
