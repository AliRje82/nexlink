use std::{sync::Arc, time::Duration};

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use nexlink_protocol::{
    handshake::{normalize_dtls_fingerprint, HandshakeTranscript, PeerHandshakeMessage},
    PROTOCOL_VERSION,
};
use nexlink_security::{generate_auth_nonce, verify_handshake_signature, DeviceIdentity};
use tokio::sync::{mpsc, Mutex};
use tracing::{info, warn};
use uuid::Uuid;

use crate::types::NetworkError;

/// Parameters for mutual Ed25519 + DTLS fingerprint peer authentication over `nexlink-control`.
#[derive(Clone)]
pub struct MutualAuthParams {
    pub room_id: Uuid,
    pub session_id: Uuid,
    pub is_initiator: bool,
    pub local_identity: Arc<DeviceIdentity>,
    pub expected_remote_device_id: Uuid,
    pub expected_remote_public_key_b64: String,
    pub local_dtls_fingerprint: String,
    pub expected_remote_dtls_fingerprint: String,
    pub timeout: Duration,
}

/// Executes the mutual authenticated peer handshake over a control message channel.
///
/// Security guarantees:
/// - Verifies protocol version, room_id, session_id, and expected remote device_id.
/// - Verifies the remote peer's claimed DTLS fingerprint matches the active SDP DTLS fingerprint.
/// - Verifies the remote peer's Ed25519 signature over the canonical transcript binding both
///   identities, both DTLS fingerprints, and both fresh 32-byte nonces.
/// - Prevents the signaling server from silently substituting a device identity or MITM cert.
pub async fn run_mutual_peer_auth(
    params: &MutualAuthParams,
    tx: &mpsc::Sender<String>,
    rx: &Mutex<mpsc::Receiver<String>>,
) -> Result<(), NetworkError> {
    let local_fp = normalize_dtls_fingerprint(&params.local_dtls_fingerprint);
    let expected_remote_fp = normalize_dtls_fingerprint(&params.expected_remote_dtls_fingerprint);
    if local_fp.is_empty() || expected_remote_fp.is_empty() {
        return Err(NetworkError::MissingDtlsFingerprint);
    }

    let local_nonce = generate_auth_nonce();
    let hello = PeerHandshakeMessage::Hello {
        protocol_version: PROTOCOL_VERSION,
        room_id: params.room_id,
        session_id: params.session_id,
        device_id: params.local_identity.device_id,
        dtls_fingerprint: local_fp.clone(),
        nonce_b64: BASE64.encode(local_nonce),
    };
    send_msg(tx, &hello).await?;

    let remote_hello = recv_msg(rx, params.timeout).await?;
    let (remote_device_id, remote_fp, remote_nonce) = match remote_hello {
        PeerHandshakeMessage::Hello {
            protocol_version,
            room_id,
            session_id,
            device_id,
            dtls_fingerprint,
            nonce_b64,
        } => {
            if protocol_version != PROTOCOL_VERSION {
                send_reject(tx, "unsupported protocol version").await;
                return Err(NetworkError::PeerAuthFailed(format!(
                    "unsupported protocol version {protocol_version}"
                )));
            }
            if room_id != params.room_id || session_id != params.session_id {
                send_reject(tx, "room or session mismatch").await;
                return Err(NetworkError::PeerAuthFailed(
                    "remote Hello room_id or session_id mismatch".to_owned(),
                ));
            }
            if device_id != params.expected_remote_device_id {
                send_reject(tx, "unexpected device identity").await;
                return Err(NetworkError::PeerAuthFailed(format!(
                    "expected remote device {}, got {device_id}",
                    params.expected_remote_device_id
                )));
            }
            let norm_fp = normalize_dtls_fingerprint(&dtls_fingerprint);
            if norm_fp != expected_remote_fp {
                send_reject(tx, "DTLS fingerprint mismatch").await;
                return Err(NetworkError::PeerAuthFailed(
                    "remote DTLS fingerprint does not match active connection".to_owned(),
                ));
            }
            let decoded = BASE64.decode(&nonce_b64).map_err(|_| {
                NetworkError::PeerAuthFailed("invalid remote nonce base64".to_owned())
            })?;
            let nonce: [u8; 32] = decoded.try_into().map_err(|_| {
                NetworkError::PeerAuthFailed("remote nonce must be 32 bytes".to_owned())
            })?;
            (device_id, norm_fp, nonce)
        }
        PeerHandshakeMessage::Reject { reason } => {
            return Err(NetworkError::PeerAuthFailed(format!(
                "peer rejected handshake: {reason}"
            )));
        }
        _ => {
            send_reject(tx, "expected Hello").await;
            return Err(NetworkError::PeerAuthFailed(
                "unexpected handshake message; expected Hello".to_owned(),
            ));
        }
    };

    let (
        initiator_id,
        responder_id,
        initiator_fp,
        responder_fp,
        initiator_nonce,
        responder_nonce,
        local_role,
        remote_role,
    ) = if params.is_initiator {
        (
            params.local_identity.device_id,
            remote_device_id,
            local_fp,
            remote_fp,
            local_nonce,
            remote_nonce,
            "initiator",
            "responder",
        )
    } else {
        (
            remote_device_id,
            params.local_identity.device_id,
            remote_fp,
            local_fp,
            remote_nonce,
            local_nonce,
            "responder",
            "initiator",
        )
    };

    let transcript = HandshakeTranscript {
        protocol_version: PROTOCOL_VERSION,
        room_id: params.room_id,
        session_id: params.session_id,
        initiator_device_id: initiator_id,
        responder_device_id: responder_id,
        initiator_dtls_fingerprint: initiator_fp,
        responder_dtls_fingerprint: responder_fp,
        initiator_nonce,
        responder_nonce,
    };

    let local_sig = params
        .local_identity
        .sign_handshake(&transcript, local_role);
    let auth_msg = PeerHandshakeMessage::Auth {
        protocol_version: PROTOCOL_VERSION,
        room_id: params.room_id,
        session_id: params.session_id,
        device_id: params.local_identity.device_id,
        signature_b64: local_sig,
    };
    send_msg(tx, &auth_msg).await?;

    let remote_auth = recv_msg(rx, params.timeout).await?;
    match remote_auth {
        PeerHandshakeMessage::Auth {
            protocol_version,
            room_id,
            session_id,
            device_id,
            signature_b64,
        } => {
            if protocol_version != PROTOCOL_VERSION
                || room_id != params.room_id
                || session_id != params.session_id
                || device_id != params.expected_remote_device_id
            {
                send_reject(tx, "Auth envelope mismatch").await;
                return Err(NetworkError::PeerAuthFailed(
                    "remote Auth fields do not match session".to_owned(),
                ));
            }
            verify_handshake_signature(
                &params.expected_remote_public_key_b64,
                &transcript,
                remote_role,
                &signature_b64,
            )
            .map_err(|_| {
                NetworkError::PeerAuthFailed(
                    "remote Ed25519 signature verification failed".to_owned(),
                )
            })?;
        }
        PeerHandshakeMessage::Reject { reason } => {
            return Err(NetworkError::PeerAuthFailed(format!(
                "peer rejected Auth: {reason}"
            )));
        }
        _ => {
            send_reject(tx, "expected Auth").await;
            return Err(NetworkError::PeerAuthFailed(
                "unexpected handshake message; expected Auth".to_owned(),
            ));
        }
    }

    let confirmed = PeerHandshakeMessage::Confirmed {
        device_id: params.local_identity.device_id,
        session_id: params.session_id,
    };
    send_msg(tx, &confirmed).await?;

    match recv_msg(rx, params.timeout).await? {
        PeerHandshakeMessage::Confirmed {
            device_id,
            session_id,
        } if device_id == params.expected_remote_device_id && session_id == params.session_id => {
            info!(
                room_id = %params.room_id,
                remote_device_id = %params.expected_remote_device_id,
                "mutual Ed25519 + DTLS peer authentication succeeded"
            );
            Ok(())
        }
        PeerHandshakeMessage::Reject { reason } => Err(NetworkError::PeerAuthFailed(format!(
            "peer rejected confirmation: {reason}"
        ))),
        _ => {
            warn!("unexpected message while awaiting peer handshake confirmation");
            Err(NetworkError::PeerAuthFailed(
                "expected Confirmed message from peer".to_owned(),
            ))
        }
    }
}

async fn send_msg(
    tx: &mpsc::Sender<String>,
    msg: &PeerHandshakeMessage,
) -> Result<(), NetworkError> {
    let encoded = serde_json::to_string(msg)
        .map_err(|e| NetworkError::PeerAuthFailed(format!("encode failed: {e}")))?;
    tx.send(encoded).await.map_err(|_| NetworkError::Closed)
}

async fn send_reject(tx: &mpsc::Sender<String>, reason: &str) {
    let _ = send_msg(
        tx,
        &PeerHandshakeMessage::Reject {
            reason: reason.to_owned(),
        },
    )
    .await;
}

async fn recv_msg(
    rx: &Mutex<mpsc::Receiver<String>>,
    timeout: Duration,
) -> Result<PeerHandshakeMessage, NetworkError> {
    let raw = tokio::time::timeout(timeout, async {
        let mut guard = rx.lock().await;
        guard.recv().await
    })
    .await
    .map_err(|_| NetworkError::Timeout)?
    .ok_or(NetworkError::Closed)?;

    serde_json::from_str(&raw)
        .map_err(|e| NetworkError::PeerAuthFailed(format!("invalid handshake JSON: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn mutual_peer_auth_succeeds_for_valid_pair() -> Result<(), Box<dyn std::error::Error>> {
        let a = Arc::new(DeviceIdentity::generate("HomePC", "Windows 11"));
        let b = Arc::new(DeviceIdentity::generate("Laptop", "Linux"));
        let room_id = Uuid::new_v4();
        let session_id = Uuid::new_v4();

        let (a_tx, b_rx) = mpsc::channel(8);
        let (b_tx, a_rx) = mpsc::channel(8);
        let a_rx = Mutex::new(a_rx);
        let b_rx = Mutex::new(b_rx);

        let params_a = MutualAuthParams {
            room_id,
            session_id,
            is_initiator: true,
            local_identity: Arc::clone(&a),
            expected_remote_device_id: b.device_id,
            expected_remote_public_key_b64: b.public_key_b64(),
            local_dtls_fingerprint: "sha-256 AA:BB:CC:11".to_owned(),
            expected_remote_dtls_fingerprint: "sha-256 DD:EE:FF:22".to_owned(),
            timeout: Duration::from_secs(5),
        };
        let params_b = MutualAuthParams {
            room_id,
            session_id,
            is_initiator: false,
            local_identity: Arc::clone(&b),
            expected_remote_device_id: a.device_id,
            expected_remote_public_key_b64: a.public_key_b64(),
            local_dtls_fingerprint: "sha-256 DD:EE:FF:22".to_owned(),
            expected_remote_dtls_fingerprint: "sha-256 AA:BB:CC:11".to_owned(),
            timeout: Duration::from_secs(5),
        };

        let (ra, rb) = tokio::join!(
            run_mutual_peer_auth(&params_a, &a_tx, &a_rx),
            run_mutual_peer_auth(&params_b, &b_tx, &b_rx)
        );
        ra?;
        rb?;
        Ok(())
    }

    #[tokio::test]
    async fn mutual_peer_auth_rejects_mitm_dtls_fingerprint(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let a = Arc::new(DeviceIdentity::generate("HomePC", "Windows 11"));
        let b = Arc::new(DeviceIdentity::generate("Laptop", "Linux"));
        let room_id = Uuid::new_v4();
        let session_id = Uuid::new_v4();

        let (a_tx, b_rx) = mpsc::channel(8);
        let (b_tx, a_rx) = mpsc::channel(8);
        let a_rx = Mutex::new(a_rx);
        let b_rx = Mutex::new(b_rx);

        let params_a = MutualAuthParams {
            room_id,
            session_id,
            is_initiator: true,
            local_identity: Arc::clone(&a),
            expected_remote_device_id: b.device_id,
            expected_remote_public_key_b64: b.public_key_b64(),
            local_dtls_fingerprint: "sha-256 AA:BB:CC:11".to_owned(),
            expected_remote_dtls_fingerprint: "sha-256 99:99:99:99".to_owned(), // Mismatch!
            timeout: Duration::from_secs(5),
        };
        let params_b = MutualAuthParams {
            room_id,
            session_id,
            is_initiator: false,
            local_identity: Arc::clone(&b),
            expected_remote_device_id: a.device_id,
            expected_remote_public_key_b64: a.public_key_b64(),
            local_dtls_fingerprint: "sha-256 DD:EE:FF:22".to_owned(),
            expected_remote_dtls_fingerprint: "sha-256 AA:BB:CC:11".to_owned(),
            timeout: Duration::from_secs(5),
        };

        let (ra, rb) = tokio::join!(
            run_mutual_peer_auth(&params_a, &a_tx, &a_rx),
            run_mutual_peer_auth(&params_b, &b_tx, &b_rx)
        );
        assert!(ra.is_err());
        assert!(rb.is_err());
        Ok(())
    }
}
