use bytes::{Buf, BufMut, Bytes, BytesMut};
use serde::{Deserialize, Serialize};

use crate::{error::ProtocolError, PROTOCOL_VERSION};

/// Fixed binary header size in bytes:
/// - version: u8 (1)
/// - msg_type: u8 (1)
/// - stream_id: u32 BE (4)
/// - payload_len: u32 BE (4)
pub const FRAME_HEADER_SIZE: usize = 10;

/// Maximum payload size per binary tunnel frame (64 KiB).
pub const MAX_FRAME_PAYLOAD_SIZE: usize = 65_536;

/// Control stream ID reserved for connection-level frames (Ping / Pong).
pub const CONTROL_STREAM_ID: u32 = 0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TunnelMessageType {
    OpenStream = 1,
    StreamAccepted = 2,
    Data = 3,
    CloseStream = 4,
    Error = 5,
    Ping = 6,
    Pong = 7,
}

impl TunnelMessageType {
    pub fn from_byte(value: u8) -> Result<Self, ProtocolError> {
        match value {
            1 => Ok(Self::OpenStream),
            2 => Ok(Self::StreamAccepted),
            3 => Ok(Self::Data),
            4 => Ok(Self::CloseStream),
            5 => Ok(Self::Error),
            6 => Ok(Self::Ping),
            7 => Ok(Self::Pong),
            other => Err(ProtocolError::UnknownTunnelMessageType(other)),
        }
    }

    pub fn is_control(self) -> bool {
        matches!(self, Self::Ping | Self::Pong)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelFrame {
    pub version: u8,
    pub msg_type: TunnelMessageType,
    pub stream_id: u32,
    pub payload: Bytes,
}

impl TunnelFrame {
    pub fn new(
        msg_type: TunnelMessageType,
        stream_id: u32,
        payload: Bytes,
    ) -> Result<Self, ProtocolError> {
        let frame = Self {
            version: PROTOCOL_VERSION,
            msg_type,
            stream_id,
            payload,
        };
        frame.validate()?;
        Ok(frame)
    }

    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.version != PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion(self.version));
        }
        if self.payload.len() > MAX_FRAME_PAYLOAD_SIZE {
            return Err(ProtocolError::PayloadTooLarge {
                len: self.payload.len(),
                max: MAX_FRAME_PAYLOAD_SIZE,
            });
        }
        if self.msg_type.is_control() && self.stream_id != CONTROL_STREAM_ID {
            return Err(ProtocolError::InvalidStreamId {
                stream_id: self.stream_id,
                msg_type: self.msg_type as u8,
            });
        }
        if !self.msg_type.is_control()
            && self.msg_type != TunnelMessageType::Error
            && self.stream_id == CONTROL_STREAM_ID
        {
            return Err(ProtocolError::InvalidStreamId {
                stream_id: self.stream_id,
                msg_type: self.msg_type as u8,
            });
        }
        Ok(())
    }

    /// Encodes the frame into a big-endian byte buffer after strict validation.
    pub fn encode(&self) -> Result<Bytes, ProtocolError> {
        self.validate()?;
        let payload_len =
            u32::try_from(self.payload.len()).map_err(|_| ProtocolError::PayloadTooLarge {
                len: self.payload.len(),
                max: MAX_FRAME_PAYLOAD_SIZE,
            })?;

        let mut buf = BytesMut::with_capacity(FRAME_HEADER_SIZE + self.payload.len());
        buf.put_u8(self.version);
        buf.put_u8(self.msg_type as u8);
        buf.put_u32(self.stream_id);
        buf.put_u32(payload_len);
        buf.put_slice(&self.payload);
        Ok(buf.freeze())
    }

    /// Strictly decodes a single complete binary frame (as delivered by a WebRTC DataChannel message).
    /// Rejects truncated, oversized, malformed, or trailing-byte frames without unbounded allocation.
    pub fn decode(raw: &[u8]) -> Result<Self, ProtocolError> {
        if raw.len() < FRAME_HEADER_SIZE {
            return Err(ProtocolError::FrameTooShort {
                actual: raw.len(),
                expected: FRAME_HEADER_SIZE,
            });
        }

        let mut cursor = raw;
        let version = cursor.get_u8();
        if version != PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion(version));
        }

        let msg_type_raw = cursor.get_u8();
        let msg_type = TunnelMessageType::from_byte(msg_type_raw)?;
        let stream_id = cursor.get_u32();
        let payload_len = cursor.get_u32() as usize;

        if payload_len > MAX_FRAME_PAYLOAD_SIZE {
            return Err(ProtocolError::PayloadTooLarge {
                len: payload_len,
                max: MAX_FRAME_PAYLOAD_SIZE,
            });
        }

        let remaining = cursor.len();
        if remaining != payload_len {
            return Err(ProtocolError::FrameLengthMismatch {
                expected: payload_len,
                actual: remaining,
            });
        }

        let frame = Self {
            version,
            msg_type,
            stream_id,
            payload: Bytes::copy_from_slice(&cursor[..payload_len]),
        };
        frame.validate()?;
        Ok(frame)
    }

    pub fn open_stream(stream_id: u32, payload: &OpenStreamPayload) -> Result<Self, ProtocolError> {
        let encoded = serde_json::to_vec(payload)?;
        Self::new(
            TunnelMessageType::OpenStream,
            stream_id,
            Bytes::from(encoded),
        )
    }

    pub fn error_frame(
        stream_id: u32,
        code: u16,
        message: impl Into<String>,
    ) -> Result<Self, ProtocolError> {
        let payload = TunnelErrorPayload {
            code,
            message: message.into(),
        };
        let encoded = serde_json::to_vec(&payload)?;
        Self::new(TunnelMessageType::Error, stream_id, Bytes::from(encoded))
    }

    pub fn ping(nonce: u64) -> Result<Self, ProtocolError> {
        Self::new(
            TunnelMessageType::Ping,
            CONTROL_STREAM_ID,
            Bytes::copy_from_slice(&nonce.to_be_bytes()),
        )
    }

    pub fn pong(nonce: u64) -> Result<Self, ProtocolError> {
        Self::new(
            TunnelMessageType::Pong,
            CONTROL_STREAM_ID,
            Bytes::copy_from_slice(&nonce.to_be_bytes()),
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenStreamPayload {
    pub target_port: u16,
    pub service: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelErrorPayload {
    pub code: u16,
    pub message: String,
}

pub mod error_codes {
    pub const TARGET_DENIED: u16 = 4030;
    pub const CONNECT_FAILED: u16 = 5020;
    pub const STREAM_LIMIT: u16 = 4290;
    pub const PROTOCOL_ERROR: u16 = 4000;
    pub const TIMEOUT: u16 = 5040;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_roundtrip_data() -> Result<(), Box<dyn std::error::Error>> {
        let payload = Bytes::from_static(b"hello rdp tunnel");
        let frame = TunnelFrame::new(TunnelMessageType::Data, 42, payload.clone())?;
        let encoded = frame.encode()?;
        assert_eq!(encoded.len(), FRAME_HEADER_SIZE + payload.len());
        let decoded = TunnelFrame::decode(&encoded)?;
        assert_eq!(decoded, frame);
        Ok(())
    }

    #[test]
    fn frame_rejects_oversized_length_header() {
        let mut buf = BytesMut::with_capacity(FRAME_HEADER_SIZE);
        buf.put_u8(PROTOCOL_VERSION);
        buf.put_u8(TunnelMessageType::Data as u8);
        buf.put_u32(1);
        buf.put_u32((MAX_FRAME_PAYLOAD_SIZE as u32) + 1);
        let err = TunnelFrame::decode(&buf);
        assert!(matches!(err, Err(ProtocolError::PayloadTooLarge { .. })));
    }

    #[test]
    fn frame_rejects_u32_max_without_panicking() {
        let mut buf = BytesMut::with_capacity(FRAME_HEADER_SIZE);
        buf.put_u8(PROTOCOL_VERSION);
        buf.put_u8(TunnelMessageType::Data as u8);
        buf.put_u32(1);
        buf.put_u32(u32::MAX);
        let err = TunnelFrame::decode(&buf);
        assert!(matches!(err, Err(ProtocolError::PayloadTooLarge { .. })));
    }

    #[test]
    fn frame_rejects_length_mismatch() {
        let mut buf = BytesMut::with_capacity(FRAME_HEADER_SIZE + 2);
        buf.put_u8(PROTOCOL_VERSION);
        buf.put_u8(TunnelMessageType::Data as u8);
        buf.put_u32(1);
        buf.put_u32(10);
        buf.put_slice(b"hi");
        let err = TunnelFrame::decode(&buf);
        assert!(matches!(
            err,
            Err(ProtocolError::FrameLengthMismatch {
                expected: 10,
                actual: 2
            })
        ));
    }

    #[test]
    fn frame_rejects_unknown_version_and_type() {
        let bad_ver = [99u8, 3, 0, 0, 0, 1, 0, 0, 0, 0];
        assert!(matches!(
            TunnelFrame::decode(&bad_ver),
            Err(ProtocolError::UnsupportedVersion(99))
        ));

        let bad_type = [PROTOCOL_VERSION, 200, 0, 0, 0, 1, 0, 0, 0, 0];
        assert!(matches!(
            TunnelFrame::decode(&bad_type),
            Err(ProtocolError::UnknownTunnelMessageType(200))
        ));
    }

    #[test]
    fn frame_rejects_invalid_stream_ids() {
        assert!(matches!(
            TunnelFrame::new(TunnelMessageType::Ping, 7, Bytes::new()),
            Err(ProtocolError::InvalidStreamId { .. })
        ));
        assert!(matches!(
            TunnelFrame::new(TunnelMessageType::OpenStream, 0, Bytes::new()),
            Err(ProtocolError::InvalidStreamId { .. })
        ));
    }

    #[test]
    fn frame_rejects_truncated_header() {
        let short = [1u8, 2, 3, 4];
        assert!(matches!(
            TunnelFrame::decode(&short),
            Err(ProtocolError::FrameTooShort {
                actual: 4,
                expected: 10
            })
        ));
    }
}
