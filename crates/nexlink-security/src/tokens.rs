use base64::{
    engine::general_purpose::{STANDARD as BASE64, URL_SAFE_NO_PAD},
    Engine as _,
};
use chrono::{DateTime, Duration, Utc};
use hmac::{Hmac, Mac};
use rand::{rngs::OsRng, RngCore};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::error::SecurityError;

/// Invitation tokens carry 256 bits (32 bytes) of OS CSPRNG entropy.
pub const INVITATION_ENTROPY_BYTES: usize = 32;

/// Generates a URL-safe 256-bit random invitation token.
/// Callers must store only `hash_secret_token(&code)` server-side and never log the raw value.
pub fn generate_invitation_code() -> String {
    let mut bytes = [0u8; INVITATION_ENTROPY_BYTES];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Generates a URL-safe 256-bit random session bearer token.
pub fn generate_session_token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Generates a fresh 32-byte CSPRNG nonce.
pub fn generate_auth_nonce() -> [u8; 32] {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    bytes
}

/// Computes SHA-256 hex digest of a secret token for safe database storage.
pub fn hash_secret_token(raw_token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"nexlink-token-v1\0");
    hasher.update(raw_token.as_bytes());
    hex::encode(hasher.finalize())
}

/// Constant-time comparison of two hex digest strings.
pub fn constant_time_eq_hex(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

/// Time-limited coturn `use-auth-secret` credential pair.
#[derive(Debug, Clone)]
pub struct TurnRestCredential {
    pub username: String,
    pub credential: String,
    pub ttl_seconds: u64,
    pub expires_at: DateTime<Utc>,
}

/// Generates ephemeral TURN credentials compatible with coturn's `use-auth-secret` REST API.
pub fn generate_turn_rest_credentials(
    shared_secret: &str,
    device_id: Uuid,
    ttl_seconds: u64,
) -> Result<TurnRestCredential, SecurityError> {
    if shared_secret.trim().is_empty() {
        return Err(SecurityError::Encoding(
            "TURN shared secret must not be empty".to_owned(),
        ));
    }
    let clamped_ttl = ttl_seconds.clamp(60, 86_400);
    let expires_at = Utc::now() + Duration::seconds(clamped_ttl as i64);
    let username = format!("{}:{}", expires_at.timestamp(), device_id);

    let mut mac = Hmac::<Sha1>::new_from_slice(shared_secret.as_bytes())
        .map_err(|e| SecurityError::Encoding(e.to_string()))?;
    mac.update(username.as_bytes());
    let credential = BASE64.encode(mac.finalize().into_bytes());

    Ok(TurnRestCredential {
        username,
        credential,
        ttl_seconds: clamped_ttl,
        expires_at,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invitation_code_has_256_bits_entropy_and_is_unique() {
        let a = generate_invitation_code();
        let b = generate_invitation_code();
        assert_ne!(a, b);
        assert_eq!(a.len(), 43); // base64url no-pad of 32 bytes
        assert_ne!(hash_secret_token(&a), a);
        assert!(constant_time_eq_hex(
            &hash_secret_token(&a),
            &hash_secret_token(&a)
        ));
    }

    #[test]
    fn turn_credentials_are_time_limited_and_bound_to_device(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let dev = Uuid::new_v4();
        let creds = generate_turn_rest_credentials("test-secret-key-32-bytes-long!!!", dev, 600)?;
        assert!(creds.username.ends_with(&dev.to_string()));
        assert!(!creds.credential.is_empty());
        assert_eq!(creds.ttl_seconds, 600);
        Ok(())
    }
}
