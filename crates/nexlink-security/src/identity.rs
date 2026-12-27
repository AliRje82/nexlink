use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use nexlink_protocol::handshake::HandshakeTranscript;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroize;

use crate::{error::SecurityError, keystore::KeyStore};

/// Local device cryptographic identity.
/// The private key is held in memory only as an `ed25519_dalek::SigningKey` (zeroized on drop)
/// and must never be transmitted to the server.
pub struct DeviceIdentity {
    pub device_id: Uuid,
    pub name: String,
    pub os_info: String,
    signing_key: SigningKey,
}

#[derive(Serialize, Deserialize)]
struct StoredIdentityPayload {
    device_id: Uuid,
    name: String,
    os_info: String,
    /// Base64-encoded 32-byte Ed25519 seed. Never written to plaintext disk files.
    seed_b64: String,
}

impl DeviceIdentity {
    /// Generates a brand-new Ed25519 device identity using the OS CSPRNG.
    pub fn generate(name: impl Into<String>, os_info: impl Into<String>) -> Self {
        let signing_key = SigningKey::generate(&mut OsRng);
        Self {
            device_id: Uuid::new_v4(),
            name: name.into(),
            os_info: os_info.into(),
            signing_key,
        }
    }

    pub fn from_seed_bytes(
        device_id: Uuid,
        name: impl Into<String>,
        os_info: impl Into<String>,
        seed: &[u8; 32],
    ) -> Self {
        Self {
            device_id,
            name: name.into(),
            os_info: os_info.into(),
            signing_key: SigningKey::from_bytes(seed),
        }
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.verifying_key().to_bytes()
    }

    pub fn public_key_b64(&self) -> String {
        BASE64.encode(self.public_key_bytes())
    }

    pub fn public_key_fingerprint(&self) -> String {
        compute_public_key_fingerprint(&self.public_key_bytes())
    }

    pub fn short_fingerprint(&self) -> String {
        format_fingerprint_short(&self.public_key_fingerprint())
    }

    /// Persists the identity inside the provided `KeyStore` (OS keyring in production).
    pub fn save_to_keystore(
        &self,
        store: &dyn KeyStore,
        account: &str,
    ) -> Result<(), SecurityError> {
        let mut seed = self.signing_key.to_bytes();
        let mut seed_b64 = BASE64.encode(seed);
        seed.zeroize();

        let payload = StoredIdentityPayload {
            device_id: self.device_id,
            name: self.name.clone(),
            os_info: self.os_info.clone(),
            seed_b64: seed_b64.clone(),
        };
        seed_b64.zeroize();

        let mut json =
            serde_json::to_string(&payload).map_err(|e| SecurityError::Encoding(e.to_string()))?;
        let result = store.store_secret(account, &json);
        json.zeroize();
        result
    }

    /// Loads an existing identity from the `KeyStore`.
    pub fn load_from_keystore(store: &dyn KeyStore, account: &str) -> Result<Self, SecurityError> {
        let mut json = store.load_secret(account)?;
        let parsed: Result<StoredIdentityPayload, _> = serde_json::from_str(&json);
        json.zeroize();
        let mut payload = parsed.map_err(|e| SecurityError::Encoding(e.to_string()))?;

        let decoded = BASE64
            .decode(&payload.seed_b64)
            .map_err(|e| SecurityError::InvalidPrivateKey(e.to_string()))?;
        payload.seed_b64.zeroize();

        let mut seed: [u8; 32] = decoded
            .try_into()
            .map_err(|_| SecurityError::InvalidPrivateKey("expected 32-byte seed".to_owned()))?;
        let identity =
            Self::from_seed_bytes(payload.device_id, payload.name, payload.os_info, &seed);
        seed.zeroize();
        Ok(identity)
    }

    /// Loads an existing identity or generates and securely saves a new one.
    /// Fails safely if secure storage is unavailable (never falls back to plaintext files).
    pub fn load_or_create(
        store: &dyn KeyStore,
        account: &str,
        default_name: impl Into<String>,
        os_info: impl Into<String>,
    ) -> Result<Self, SecurityError> {
        match Self::load_from_keystore(store, account) {
            Ok(id) => Ok(id),
            Err(SecurityError::KeyNotFound) => {
                let id = Self::generate(default_name, os_info);
                id.save_to_keystore(store, account)?;
                Ok(id)
            }
            Err(err) => Err(err),
        }
    }

    /// Signs a server-issued authentication challenge.
    pub fn sign_auth_challenge(&self, challenge_id: Uuid, nonce: &[u8; 32]) -> String {
        let msg = canonical_auth_challenge_bytes(self.device_id, challenge_id, nonce);
        let sig = self.signing_key.sign(&msg);
        BASE64.encode(sig.to_bytes())
    }

    /// Signs the canonical mutual peer handshake transcript for the given role (`"initiator"` or `"responder"`).
    pub fn sign_handshake(&self, transcript: &HandshakeTranscript, signer_role: &str) -> String {
        let msg = transcript.canonical_bytes(signer_role);
        let sig = self.signing_key.sign(&msg);
        BASE64.encode(sig.to_bytes())
    }
}

pub fn canonical_auth_challenge_bytes(
    device_id: Uuid,
    challenge_id: Uuid,
    nonce: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(96);
    out.extend_from_slice(b"nexlink-auth-challenge-v1\0");
    out.extend_from_slice(device_id.as_bytes());
    out.extend_from_slice(challenge_id.as_bytes());
    out.extend_from_slice(nonce);
    out
}

pub fn parse_public_key_b64(public_key_b64: &str) -> Result<VerifyingKey, SecurityError> {
    let bytes = BASE64
        .decode(public_key_b64)
        .map_err(|e| SecurityError::InvalidPublicKey(e.to_string()))?;
    parse_public_key_bytes(&bytes)
}

pub fn parse_public_key_bytes(bytes: &[u8]) -> Result<VerifyingKey, SecurityError> {
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| SecurityError::InvalidPublicKey("expected 32-byte key".to_owned()))?;
    VerifyingKey::from_bytes(&arr).map_err(|e| SecurityError::InvalidPublicKey(e.to_string()))
}

pub fn verify_signature_bytes(
    public_key: &[u8],
    message: &[u8],
    signature_b64: &str,
) -> Result<(), SecurityError> {
    let vk = parse_public_key_bytes(public_key)?;
    let sig_bytes = BASE64
        .decode(signature_b64)
        .map_err(|_| SecurityError::InvalidSignature)?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| SecurityError::InvalidSignature)?;
    let sig = Signature::from_bytes(&sig_arr);
    vk.verify(message, &sig)
        .map_err(|_| SecurityError::InvalidSignature)
}

pub fn verify_auth_challenge_signature(
    public_key: &[u8],
    device_id: Uuid,
    challenge_id: Uuid,
    nonce: &[u8],
    signature_b64: &str,
) -> Result<(), SecurityError> {
    let nonce_arr: [u8; 32] = nonce
        .try_into()
        .map_err(|_| SecurityError::InvalidNonceLength(nonce.len()))?;
    let msg = canonical_auth_challenge_bytes(device_id, challenge_id, &nonce_arr);
    verify_signature_bytes(public_key, &msg, signature_b64)
}

pub fn verify_handshake_signature(
    expected_public_key_b64: &str,
    transcript: &HandshakeTranscript,
    signer_role: &str,
    signature_b64: &str,
) -> Result<(), SecurityError> {
    let vk = parse_public_key_b64(expected_public_key_b64)?;
    let msg = transcript.canonical_bytes(signer_role);
    verify_signature_bytes(vk.as_bytes(), &msg, signature_b64)
}

/// Computes the lowercase SHA-256 hex fingerprint of a 32-byte Ed25519 public key.
pub fn compute_public_key_fingerprint(public_key: &[u8; 32]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"nexlink-device-fp-v1\0");
    hasher.update(public_key);
    hex::encode(hasher.finalize())
}

/// Formats a hex fingerprint into a readable grouped short form (e.g. `AB12-CD34-EF56-7890`).
pub fn format_fingerprint_short(fp_hex: &str) -> String {
    let upper: String = fp_hex
        .chars()
        .take(16)
        .map(|c| c.to_ascii_uppercase())
        .collect();
    upper
        .as_bytes()
        .chunks(4)
        .filter_map(|c| std::str::from_utf8(c).ok())
        .collect::<Vec<_>>()
        .join("-")
}

/// Derives a symmetric 6-digit Short Authentication String (SAS) for human visual verification
/// during first-time device approval. Order-independent across both devices.
pub fn derive_sas_code(
    room_id: Uuid,
    device_a: Uuid,
    pubkey_a: &[u8; 32],
    device_b: Uuid,
    pubkey_b: &[u8; 32],
) -> String {
    let mut first = (device_a, pubkey_a);
    let mut second = (device_b, pubkey_b);
    if first.0 > second.0 {
        std::mem::swap(&mut first, &mut second);
    }

    let mut hasher = Sha256::new();
    hasher.update(b"nexlink-sas-v1\0");
    hasher.update(room_id.as_bytes());
    hasher.update(first.0.as_bytes());
    hasher.update(first.1);
    hasher.update(second.0.as_bytes());
    hasher.update(second.1);
    let digest = hasher.finalize();

    let num = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]) % 1_000_000;
    format!("{:03}-{:03}", num / 1000, num % 1000)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keystore::InMemoryKeyStore;
    use nexlink_protocol::PROTOCOL_VERSION;

    #[test]
    fn identity_roundtrips_through_keystore() -> Result<(), Box<dyn std::error::Error>> {
        let store = InMemoryKeyStore::new();
        let original = DeviceIdentity::generate("HomePC", "Windows 11");
        original.save_to_keystore(&store, "default")?;

        let loaded = DeviceIdentity::load_from_keystore(&store, "default")?;
        assert_eq!(loaded.device_id, original.device_id);
        assert_eq!(loaded.public_key_bytes(), original.public_key_bytes());
        assert_eq!(
            loaded.public_key_fingerprint(),
            original.public_key_fingerprint()
        );
        Ok(())
    }

    #[test]
    fn auth_challenge_signature_verifies_and_rejects_tampering(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let id = DeviceIdentity::generate("Laptop", "Linux");
        let other = DeviceIdentity::generate("Mallory", "Linux");
        let challenge_id = Uuid::new_v4();
        let nonce = [0x42u8; 32];

        let sig = id.sign_auth_challenge(challenge_id, &nonce);
        verify_auth_challenge_signature(
            &id.public_key_bytes(),
            id.device_id,
            challenge_id,
            &nonce,
            &sig,
        )?;

        assert!(verify_auth_challenge_signature(
            &other.public_key_bytes(),
            id.device_id,
            challenge_id,
            &nonce,
            &sig
        )
        .is_err());

        let bad_nonce = [0x43u8; 32];
        assert!(verify_auth_challenge_signature(
            &id.public_key_bytes(),
            id.device_id,
            challenge_id,
            &bad_nonce,
            &sig
        )
        .is_err());
        Ok(())
    }

    #[test]
    fn handshake_signature_binds_dtls_fingerprint() -> Result<(), Box<dyn std::error::Error>> {
        let a = DeviceIdentity::generate("A", "Windows");
        let b = DeviceIdentity::generate("B", "Linux");
        let transcript = HandshakeTranscript {
            protocol_version: PROTOCOL_VERSION,
            room_id: Uuid::new_v4(),
            session_id: Uuid::new_v4(),
            initiator_device_id: a.device_id,
            responder_device_id: b.device_id,
            initiator_dtls_fingerprint: "deadbeef01".to_owned(),
            responder_dtls_fingerprint: "cafebabe02".to_owned(),
            initiator_nonce: [1u8; 32],
            responder_nonce: [2u8; 32],
        };

        let sig_a = a.sign_handshake(&transcript, "initiator");
        verify_handshake_signature(&a.public_key_b64(), &transcript, "initiator", &sig_a)?;

        let mut mitm = transcript.clone();
        mitm.responder_dtls_fingerprint = "0000000099".to_owned();
        assert!(
            verify_handshake_signature(&a.public_key_b64(), &mitm, "initiator", &sig_a).is_err()
        );
        Ok(())
    }

    #[test]
    fn sas_is_symmetric_across_both_devices() {
        let room_id = Uuid::new_v4();
        let a = DeviceIdentity::generate("A", "Windows");
        let b = DeviceIdentity::generate("B", "Linux");
        let s1 = derive_sas_code(
            room_id,
            a.device_id,
            &a.public_key_bytes(),
            b.device_id,
            &b.public_key_bytes(),
        );
        let s2 = derive_sas_code(
            room_id,
            b.device_id,
            &b.public_key_bytes(),
            a.device_id,
            &a.public_key_bytes(),
        );
        assert_eq!(s1, s2);
        assert_eq!(s1.len(), 7);
    }
}
