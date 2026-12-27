# NexLink Wire Protocol (v1)

## 1. WebSocket Signaling Envelope

All signaling messages sent on `WS /api/v1/signaling?room_id=<uuid>` are UTF-8 JSON objects capped at `65,536` bytes (`MAX_SIGNALING_MESSAGE_BYTES`):

```json
{
  "version": 1,
  "message_id": "uuid",
  "session_id": "uuid",
  "room_id": "uuid",
  "sender_device_id": "uuid",
  "recipient_device_id": "uuid | null",
  "msg_type": "sdp_offer | sdp_answer | ice_candidate | peer_ready | peer_disconnected | session_termination | error | ping | pong",
  "payload": {}
}
```

Server rules:
- `sender_device_id`, `session_id`, and `room_id` are verified against the authenticated session and never blindly trusted.
- Every routed message re-checks that both sender and recipient are `approved`, non-revoked members of the active, unexpired room.

## 2. Mutual Peer Authentication (`nexlink-control` DataChannel)

```mermaid
sequenceDiagram
    participant I as Initiator
    participant R as Responder
    I->>R: Hello(ver, room_id, session_id, dev_I, dtls_fp_I, nonce_I)
    R->>I: Hello(ver, room_id, session_id, dev_R, dtls_fp_R, nonce_R)
    Note over I,R: Verify room, session, expected device_id, and active SDP DTLS fingerprint
    I->>R: Auth(ver, room_id, session_id, dev_I, Ed25519_Sign(transcript, "initiator"))
    R->>I: Auth(ver, room_id, session_id, dev_R, Ed25519_Sign(transcript, "responder"))
    Note over I,R: Verify remote Ed25519 signature against registered public key
    I->>R: Confirmed(dev_I, session_id)
    R->>I: Confirmed(dev_R, session_id)
```

Canonical transcript domain separator: `nexlink-peer-handshake-v1\0`.

## 3. Binary TCP Tunnel Framing (`nexlink-tunnel` DataChannel)

Fixed 10-byte big-endian header followed by `payload_len` bytes (`<= 65,536`):

| Offset | Size | Field |
|---|---|---|
| `0` | 1 | `version` (`1`) |
| `1` | 1 | `msg_type` (`1=OpenStream`, `2=StreamAccepted`, `3=Data`, `4=CloseStream`, `5=Error`, `6=Ping`, `7=Pong`) |
| `2` | 4 | `stream_id` (big-endian `u32`; `0` reserved for `Ping`/`Pong` and connection-level errors) |
| `6` | 4 | `payload_len` (big-endian `u32`; max `65,536`) |
| `10` | `N` | `payload` |

### Frame Validation Rules
- Frames shorter than 10 bytes are rejected.
- Unknown `version` or `msg_type` values are rejected.
- `payload_len > 65,536` is rejected before any buffer allocation.
- Exact byte count must equal `10 + payload_len`.
- Stream messages (`OpenStream`, `StreamAccepted`, `Data`, `CloseStream`) require `stream_id != 0`.
- Control messages (`Ping`, `Pong`) require `stream_id == 0`.
