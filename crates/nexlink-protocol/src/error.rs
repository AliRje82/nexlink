use thiserror::Error;

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("unsupported protocol version: {0}")]
    UnsupportedVersion(u8),

    #[error("unknown tunnel message type: {0}")]
    UnknownTunnelMessageType(u8),

    #[error("frame too short: got {actual} bytes, need at least {expected}")]
    FrameTooShort { actual: usize, expected: usize },

    #[error("frame payload length {len} exceeds maximum {max}")]
    PayloadTooLarge { len: usize, max: usize },

    #[error("frame length mismatch: header claims {expected} payload bytes, got {actual}")]
    FrameLengthMismatch { expected: usize, actual: usize },

    #[error("invalid stream_id {stream_id} for message type {msg_type:?}")]
    InvalidStreamId { stream_id: u32, msg_type: u8 },

    #[error("invalid payload encoding: {0}")]
    InvalidPayload(String),

    #[error("signaling message exceeds maximum size of {max} bytes (got {actual})")]
    SignalingMessageTooLarge { actual: usize, max: usize },

    #[error("signaling validation failed: {0}")]
    InvalidSignalingMessage(String),

    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
}
