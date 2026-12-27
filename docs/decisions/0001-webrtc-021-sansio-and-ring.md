# ADR 0001: Use `webrtc` 0.21 with `runtime-tokio` and `crypto-ring`

- Status: Accepted
- Date: 2026-12-27

## Context

NexLink requires cross-platform (Windows and Linux) WebRTC DataChannel support in pure Rust with ICE, STUN, TURN, DTLS, and SCTP.

On crates.io as of late 2026:
- `webrtc` `0.21.x` is the latest stable series built atop the sans-I/O `rtc` core with an async `PeerConnection` driver.
- `webrtc` `0.22.0-alpha.x` is a pre-release series.
- The Windows development host has MSVC Build Tools 2022 installed, without `cmake`, `clang`, `nasm`, or `perl`.

## Decision

1. Pin the stable `webrtc = "0.21"` release (avoiding alpha pre-releases).
2. Enable `runtime-tokio` and `crypto-ring` (and disable `aws-lc-rs` / OpenSSL) so builds remain self-contained across Windows and Linux without requiring external C/CMake/Perl toolchains.
3. Wrap `webrtc` strictly inside `crates/nexlink-network` so upstream API changes before `webrtc 1.0` stay isolated from `nexlink-tunnel`, `nexlink-core`, and `nexlink-desktop`.

## Consequences

- Clean, reproducible builds on Windows MSVC and Linux.
- Explicit async event polling for DataChannels and PeerConnection state changes.
- DTLS certificate fingerprints and selected ICE candidate pair types (`host`, `srflx`, `prflx`, `relay`) are inspected directly to report genuine Direct vs. Relay path status.
