use std::{collections::HashMap, sync::Mutex};

use zeroize::Zeroize;

use crate::error::SecurityError;

/// Default service namespace used in Windows Credential Manager and Linux Secret Service.
pub const KEYRING_SERVICE_NAME: &str = "io.nexlink.desktop";

/// Abstraction over platform-native secure secret storage.
/// Implementations must never silently downgrade to plaintext files.
pub trait KeyStore: Send + Sync {
    fn store_secret(&self, account: &str, secret: &str) -> Result<(), SecurityError>;
    fn load_secret(&self, account: &str) -> Result<String, SecurityError>;
    fn delete_secret(&self, account: &str) -> Result<(), SecurityError>;
}

/// OS-native credential vault backed by `keyring`:
/// - Windows: Windows Credential Manager
/// - Linux: Secret Service (GNOME Keyring / KWallet via D-Bus)
#[cfg(feature = "os-keyring")]
pub struct OsKeyringStore {
    service: String,
}

#[cfg(feature = "os-keyring")]
impl OsKeyringStore {
    pub fn new(service: impl Into<String>) -> Self {
        Self {
            service: service.into(),
        }
    }

    fn entry(&self, account: &str) -> Result<keyring::Entry, SecurityError> {
        keyring::Entry::new(&self.service, account)
            .map_err(|e| SecurityError::SecureStorageUnavailable(e.to_string()))
    }
}

#[cfg(feature = "os-keyring")]
impl Default for OsKeyringStore {
    fn default() -> Self {
        Self::new(KEYRING_SERVICE_NAME)
    }
}

#[cfg(feature = "os-keyring")]
impl KeyStore for OsKeyringStore {
    fn store_secret(&self, account: &str, secret: &str) -> Result<(), SecurityError> {
        let entry = self.entry(account)?;
        entry
            .set_password(secret)
            .map_err(|e| SecurityError::SecureStorageUnavailable(e.to_string()))
    }

    fn load_secret(&self, account: &str) -> Result<String, SecurityError> {
        let entry = self.entry(account)?;
        entry.get_password().map_err(|e| match e {
            keyring::Error::NoEntry => SecurityError::KeyNotFound,
            other => SecurityError::SecureStorageUnavailable(other.to_string()),
        })
    }

    fn delete_secret(&self, account: &str) -> Result<(), SecurityError> {
        let entry = self.entry(account)?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(other) => Err(SecurityError::SecureStorageUnavailable(other.to_string())),
        }
    }
}

/// Ephemeral in-memory key store for unit tests and explicitly ephemeral runs.
#[derive(Default)]
pub struct InMemoryKeyStore {
    entries: Mutex<HashMap<String, String>>,
}

impl InMemoryKeyStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl KeyStore for InMemoryKeyStore {
    fn store_secret(&self, account: &str, secret: &str) -> Result<(), SecurityError> {
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| SecurityError::SecureStorageUnavailable("lock poisoned".to_owned()))?;
        guard.insert(account.to_owned(), secret.to_owned());
        Ok(())
    }

    fn load_secret(&self, account: &str) -> Result<String, SecurityError> {
        let guard = self
            .entries
            .lock()
            .map_err(|_| SecurityError::SecureStorageUnavailable("lock poisoned".to_owned()))?;
        guard
            .get(account)
            .cloned()
            .ok_or(SecurityError::KeyNotFound)
    }

    fn delete_secret(&self, account: &str) -> Result<(), SecurityError> {
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| SecurityError::SecureStorageUnavailable("lock poisoned".to_owned()))?;
        if let Some(mut val) = guard.remove(account) {
            val.zeroize();
        }
        Ok(())
    }
}

impl Drop for InMemoryKeyStore {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.entries.lock() {
            for val in guard.values_mut() {
                val.zeroize();
            }
            guard.clear();
        }
    }
}
