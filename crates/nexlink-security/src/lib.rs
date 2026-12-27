pub mod error;
pub mod identity;
pub mod keystore;
pub mod tokens;

pub use error::SecurityError;
pub use identity::{
    compute_public_key_fingerprint, derive_sas_code, format_fingerprint_short,
    verify_auth_challenge_signature, verify_handshake_signature, verify_signature_bytes,
    DeviceIdentity,
};
#[cfg(feature = "os-keyring")]
pub use keystore::OsKeyringStore;
pub use keystore::{InMemoryKeyStore, KeyStore, KEYRING_SERVICE_NAME};
pub use tokens::{
    constant_time_eq_hex, generate_auth_nonce, generate_invitation_code, generate_session_token,
    generate_turn_rest_credentials, hash_secret_token, TurnRestCredential,
    INVITATION_ENTROPY_BYTES,
};
