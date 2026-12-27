use thiserror::Error;

#[derive(Debug, Error)]
pub enum SecurityError {
    #[error("invalid public key encoding: {0}")]
    InvalidPublicKey(String),

    #[error("invalid private key encoding: {0}")]
    InvalidPrivateKey(String),

    #[error("invalid signature encoding or verification failed")]
    InvalidSignature,

    #[error("invalid nonce length: expected 32 bytes, got {0}")]
    InvalidNonceLength(usize),

    #[error("dtls fingerprint mismatch: expected {expected}, actual {actual}")]
    DtlsFingerprintMismatch { expected: String, actual: String },

    #[error("peer device identity mismatch: expected {expected}, actual {actual}")]
    PeerIdentityMismatch { expected: String, actual: String },

    #[error("OS secure credential storage unavailable: {0}")]
    SecureStorageUnavailable(String),

    #[error("key not found in secure storage")]
    KeyNotFound,

    #[error("secret encoding error: {0}")]
    Encoding(String),
}
