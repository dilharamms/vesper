use crate::error::StorageError;
use crate::redaction::SecretString;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// Environment variable allowing KMS / OS keychain wrappers to inject a 32-byte base64 key.
pub const MASTER_KEY_ENV_VAR: &str = "VESPER_MASTER_KEY";

/// Nonce length in bytes for AES-256-GCM (96-bit).
pub const GCM_NONCE_LEN: usize = 12;

/// Zeroizing 256-bit master encryption key.
#[derive(Clone)]
pub struct MasterKey(Zeroizing<[u8; 32]>);

impl MasterKey {
    /// Generates a cryptographically random 256-bit key using the OS CSPRNG.
    #[must_use]
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        OsRng.fill_bytes(&mut bytes);
        Self(Zeroizing::new(bytes))
    }

    /// Constructs a master key from raw 32-byte material.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Decodes a base64-encoded 32-byte master key.
    pub fn from_base64(encoded: &str) -> Result<Self, StorageError> {
        let decoded = BASE64
            .decode(encoded.trim())
            .map_err(|e| StorageError::InvalidKeyMaterial(format!("invalid base64 key: {e}")))?;
        let arr: [u8; 32] = decoded.try_into().map_err(|v: Vec<u8>| {
            StorageError::InvalidKeyMaterial(format!("expected 32-byte key, got {} bytes", v.len()))
        })?;
        Ok(Self::from_bytes(arr))
    }

    /// Encodes the key as base64 inside a zeroizing buffer (for writing to secure key stores).
    #[must_use]
    pub fn to_base64(&self) -> Zeroizing<String> {
        Zeroizing::new(BASE64.encode(self.0.as_ref()))
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterKey([REDACTED])")
    }
}

/// Port for wrapping/unwrapping the vault master key (OS keychain, KMS, or local keyfile).
pub trait MasterKeyProvider: Send + Sync {
    fn master_key(&self) -> Result<MasterKey, StorageError>;
}

/// In-memory key provider primarily for deterministic tests or externally unlocked KMS sessions.
#[derive(Debug, Clone)]
pub struct StaticMasterKeyProvider {
    key: MasterKey,
}

impl StaticMasterKeyProvider {
    #[must_use]
    pub fn new(key: MasterKey) -> Self {
        Self { key }
    }
}

impl MasterKeyProvider for StaticMasterKeyProvider {
    fn master_key(&self) -> Result<MasterKey, StorageError> {
        Ok(self.key.clone())
    }
}

/// Reads the master key from `VESPER_MASTER_KEY`, or loads/generates a local keyfile.
#[derive(Debug, Clone)]
pub struct FileOrEnvMasterKeyProvider {
    key_path: PathBuf,
}

impl FileOrEnvMasterKeyProvider {
    #[must_use]
    pub fn new(key_path: impl Into<PathBuf>) -> Self {
        Self {
            key_path: key_path.into(),
        }
    }

    #[must_use]
    pub fn key_path(&self) -> &Path {
        &self.key_path
    }

    /// Initializes the keyfile if absent, returning the loaded or newly generated key.
    pub fn load_or_create(&self) -> Result<MasterKey, StorageError> {
        if let Ok(env_val) = std::env::var(MASTER_KEY_ENV_VAR) {
            if !env_val.trim().is_empty() {
                return MasterKey::from_base64(&env_val);
            }
        }

        if self.key_path.exists() {
            let content = Zeroizing::new(fs::read_to_string(&self.key_path)?);
            return MasterKey::from_base64(&content);
        }

        if let Some(parent) = self.key_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let generated = MasterKey::generate();
        let encoded = generated.to_base64();
        fs::write(&self.key_path, encoded.as_bytes())?;
        Ok(generated)
    }
}

impl MasterKeyProvider for FileOrEnvMasterKeyProvider {
    fn master_key(&self) -> Result<MasterKey, StorageError> {
        self.load_or_create()
    }
}

/// Encrypted payload produced by [`VaultCipher`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedBlob {
    pub nonce: [u8; GCM_NONCE_LEN],
    pub ciphertext: Vec<u8>,
}

/// AES-256-GCM authenticated encryption engine with per-record random 96-bit nonces and AAD.
pub struct VaultCipher {
    key: MasterKey,
}

impl fmt::Debug for VaultCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultCipher")
            .field("key", &"[REDACTED]")
            .finish()
    }
}

impl VaultCipher {
    #[must_use]
    pub fn new(key: MasterKey) -> Self {
        Self { key }
    }

    /// Encrypts `plaintext` with a fresh random 96-bit nonce and binds `aad` via AEAD.
    pub fn encrypt(
        &self,
        aad: &[u8],
        plaintext: &SecretString,
    ) -> Result<EncryptedBlob, StorageError> {
        let cipher = Aes256Gcm::new_from_slice(self.key.as_bytes())
            .map_err(|e| StorageError::Crypto(format!("cipher init failed: {e}")))?;

        let mut nonce_bytes = [0u8; GCM_NONCE_LEN];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext.expose_secret().as_bytes(),
                    aad,
                },
            )
            .map_err(|_| StorageError::Crypto("AES-256-GCM encryption failed".to_owned()))?;

        Ok(EncryptedBlob {
            nonce: nonce_bytes,
            ciphertext,
        })
    }

    /// Decrypts and authenticates `blob` with expected `aad`. Fails closed on any tampering.
    pub fn decrypt(&self, aad: &[u8], blob: &EncryptedBlob) -> Result<SecretString, StorageError> {
        let cipher = Aes256Gcm::new_from_slice(self.key.as_bytes())
            .map_err(|e| StorageError::Crypto(format!("cipher init failed: {e}")))?;
        let nonce = Nonce::from_slice(&blob.nonce);

        let plaintext_bytes = Zeroizing::new(
            cipher
                .decrypt(
                    nonce,
                    Payload {
                        msg: blob.ciphertext.as_slice(),
                        aad,
                    },
                )
                .map_err(|_| {
                    StorageError::Crypto(
                        "AES-256-GCM authentication or decryption failed (tampered or wrong key/AAD)"
                            .to_owned(),
                    )
                })?,
        );

        let plaintext = String::from_utf8(plaintext_bytes.to_vec())
            .map_err(|e| StorageError::Crypto(format!("decrypted secret is not UTF-8: {e}")))?;
        Ok(SecretString::new(plaintext))
    }
}
