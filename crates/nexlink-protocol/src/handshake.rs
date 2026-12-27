use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::PROTOCOL_VERSION;

/// Messages exchanged on the dedicated `nexlink-control` WebRTC DataChannel
/// to cryptographically authenticate both peers before enabling the tunnel.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PeerHandshakeMessage {
    Hello {
        protocol_version: u8,
        room_id: Uuid,
        session_id: Uuid,
        device_id: Uuid,
        /// Lowercase colon-normalized SHA-256 DTLS certificate fingerprint from the local PeerConnection.
        dtls_fingerprint: String,
        /// Base64-encoded 32-byte fresh handshake nonce.
        nonce_b64: String,
    },
    Auth {
        protocol_version: u8,
        room_id: Uuid,
        session_id: Uuid,
        device_id: Uuid,
        /// Base64-encoded 64-byte Ed25519 signature over the canonical mutual transcript.
        signature_b64: String,
    },
    Confirmed {
        device_id: Uuid,
        session_id: Uuid,
    },
    Reject {
        reason: String,
    },
}

/// Canonical transcript fields bound by both peers' Ed25519 signatures.
/// Binds room_id, session_id, both device_ids, both DTLS fingerprints, and both fresh nonces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandshakeTranscript {
    pub protocol_version: u8,
    pub room_id: Uuid,
    pub session_id: Uuid,
    pub initiator_device_id: Uuid,
    pub responder_device_id: Uuid,
    pub initiator_dtls_fingerprint: String,
    pub responder_dtls_fingerprint: String,
    pub initiator_nonce: [u8; 32],
    pub responder_nonce: [u8; 32],
}

impl HandshakeTranscript {
    pub fn canonical_bytes(&self, signer_role: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(b"nexlink-peer-handshake-v1\0");
        out.push(self.protocol_version);
        out.extend_from_slice(signer_role.as_bytes());
        out.push(0);
        out.extend_from_slice(self.room_id.as_bytes());
        out.extend_from_slice(self.session_id.as_bytes());
        out.extend_from_slice(self.initiator_device_id.as_bytes());
        out.extend_from_slice(self.responder_device_id.as_bytes());
        out.extend_from_slice(self.initiator_dtls_fingerprint.as_bytes());
        out.push(0);
        out.extend_from_slice(self.responder_dtls_fingerprint.as_bytes());
        out.push(0);
        out.extend_from_slice(&self.initiator_nonce);
        out.extend_from_slice(&self.responder_nonce);
        out
    }

    pub fn version_matches(&self) -> bool {
        self.protocol_version == PROTOCOL_VERSION
    }
}

/// Normalizes a DTLS fingerprint string (`sha-256 AA:BB:...`) to lowercase hex with colons removed.
pub fn normalize_dtls_fingerprint(raw: &str) -> String {
    let trimmed = raw.trim();
    let without_prefix = trimmed
        .strip_prefix("sha-256 ")
        .or_else(|| trimmed.strip_prefix("SHA-256 "))
        .or_else(|| trimmed.strip_prefix("sha-256:"))
        .unwrap_or(trimmed);
    without_prefix
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_dtls_fingerprints_consistently() {
        assert_eq!(
            normalize_dtls_fingerprint("sha-256 AA:BB:CC:11"),
            "aabbcc11"
        );
        assert_eq!(
            normalize_dtls_fingerprint("SHA-256 aa:bb:cc:11 "),
            "aabbcc11"
        );
        assert_eq!(normalize_dtls_fingerprint("AA:bb:CC:11"), "aabbcc11");
    }

    #[test]
    fn transcript_differs_by_role_and_fingerprint() {
        let base = HandshakeTranscript {
            protocol_version: PROTOCOL_VERSION,
            room_id: Uuid::new_v4(),
            session_id: Uuid::new_v4(),
            initiator_device_id: Uuid::new_v4(),
            responder_device_id: Uuid::new_v4(),
            initiator_dtls_fingerprint: "aa11".to_owned(),
            responder_dtls_fingerprint: "bb22".to_owned(),
            initiator_nonce: [1u8; 32],
            responder_nonce: [2u8; 32],
        };
        assert_ne!(
            base.canonical_bytes("initiator"),
            base.canonical_bytes("responder")
        );

        let mut tampered = base.clone();
        tampered.responder_dtls_fingerprint = "cc33".to_owned();
        assert_ne!(
            base.canonical_bytes("initiator"),
            tampered.canonical_bytes("initiator")
        );
    }
}
