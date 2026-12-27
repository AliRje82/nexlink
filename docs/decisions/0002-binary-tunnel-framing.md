# ADR 0002: Binary TCP Tunnel Framing Protocol (v1)

- Status: Accepted
- Date: 2026-12-27

## Context

NexLink forwards local TCP traffic (starting with Windows RDP on TCP `3389`) over a reliable, ordered WebRTC DataChannel. Multiple logical TCP streams should be supported without redesigning the wire format.

## Decision

Use a fixed 10-byte big-endian header followed by a bounded payload:

| Offset | Size | Field | Description |
|---|---|---|---|
| `0` | 1 byte | `version` | Protocol version (`1`) |
| `1` | 1 byte | `msg_type` | `OpenStream=1`, `StreamAccepted=2`, `Data=3`, `CloseStream=4`, `Error=5`, `Ping=6`, `Pong=7` |
| `2` | 4 bytes | `stream_id` | Unsigned big-endian stream identifier (`0` reserved for control/ping/pong) |
| `6` | 4 bytes | `payload_len` | Unsigned big-endian payload byte count (`<= MAX_FRAME_PAYLOAD_SIZE`) |
| `10` | `payload_len` | `payload` | Message-specific payload |

Default limits:
- `MAX_FRAME_PAYLOAD_SIZE = 65_536` bytes (64 KiB, well aligned with WebRTC SCTP message sizing).
- Bounded Tokio channels (`mpsc`) between TCP tasks and the DataChannel writer prevent unbounded buffering and provide natural backpressure.
- Strict header validation rejects unknown versions, unknown message types, invalid `stream_id` rules, trailing garbage, and oversized `payload_len` before allocating payload buffers.

## Consequences

- Safe against memory-exhaustion attacks from malformed length prefixes.
- Zero external framing dependencies; easy to fuzz and unit test.
- Forward-compatible with multiplexed TCP streams (e.g., RDP + SSH concurrently) and version negotiation.
