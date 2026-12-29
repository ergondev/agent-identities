use std::collections::HashMap;
use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::CoreError;
use crate::model::{validate_identifier, validate_no_control_chars};

/// Current binary envelope format version.
pub const ENVELOPE_VERSION: u8 = 1;

/// Length of an XChaCha20-Poly1305 symmetric key in bytes.
pub const KEY_LEN: usize = 32;

/// Length of an XChaCha20-Poly1305 extended nonce in bytes.
pub const NONCE_LEN: usize = 24;

/// Zeroizing wrapper for a 256-bit symmetric key.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct KeyMaterial([u8; KEY_LEN]);

impl KeyMaterial {
    /// Construct key material from raw 32-byte key.
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    /// Generate a cryptographically random 32-byte key.
    pub fn generate() -> Self {
        let mut bytes = [0u8; KEY_LEN];
        rand::thread_rng().fill_bytes(&mut bytes);
        Self(bytes)
    }

    /// Decode a base64-encoded 32-byte key, zeroizing temporary buffers on drop.
    pub fn from_base64(encoded: &str) -> Result<Self, CoreError> {
        let trimmed = encoded.trim();
        let raw = Zeroizing::new(
            BASE64
                .decode(trimmed)
                .map_err(|_| CoreError::Encryption("invalid base64 key encoding".to_string()))?,
        );
        if raw.len() != KEY_LEN {
            return Err(CoreError::Encryption(format!(
                "key must be exactly {KEY_LEN} bytes, got {}",
                raw.len()
            )));
        }
        let mut arr = [0u8; KEY_LEN];
        arr.copy_from_slice(&raw);
        Ok(Self(arr))
    }

    /// Encode this key as base64. Callers must protect the resulting string.
    pub fn to_base64(&self) -> String {
        BASE64.encode(self.0)
    }

    /// Borrow the raw key bytes.
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    /// Constant-time comparison against another key.
    pub fn ct_eq(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&other.0))
    }
}

impl fmt::Debug for KeyMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeyMaterial([REDACTED])")
    }
}

/// Encrypted secret envelope persisted at rest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedEnvelope {
    pub version: u8,
    pub kid: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

/// Build domain-separated Additional Authenticated Data (AAD) binding an envelope
/// to a specific `(account_id, field, generation)` tuple.
///
/// Length-prefixed encoding prevents delimiter ambiguity attacks.
pub fn build_aad(account_id: &str, field: &str, generation: u64) -> Vec<u8> {
    let mut aad =
        Vec::with_capacity(19 + account_id.len() + field.len() + std::mem::size_of::<u64>() + 8);
    aad.extend_from_slice(b"agent-identities-v1");
    let id_bytes = account_id.as_bytes();
    aad.extend_from_slice(&(id_bytes.len() as u32).to_be_bytes());
    aad.extend_from_slice(id_bytes);
    let field_bytes = field.as_bytes();
    aad.extend_from_slice(&(field_bytes.len() as u32).to_be_bytes());
    aad.extend_from_slice(field_bytes);
    aad.extend_from_slice(&generation.to_be_bytes());
    aad
}

/// Versioned keyring supporting seamless AEAD key rotation using XChaCha20-Poly1305.
pub struct EnvelopeKeyring {
    active_kid: String,
    keys: HashMap<String, KeyMaterial>,
}

impl fmt::Debug for EnvelopeKeyring {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut kids: Vec<&str> = self.keys.keys().map(String::as_str).collect();
        kids.sort_unstable();
        f.debug_struct("EnvelopeKeyring")
            .field("active_kid", &self.active_kid)
            .field("key_ids", &kids)
            .finish()
    }
}

impl EnvelopeKeyring {
    /// Create a keyring with a single active key.
    pub fn new(active_kid: impl Into<String>, key: KeyMaterial) -> Result<Self, CoreError> {
        let active_kid = active_kid.into();
        validate_identifier("kid", &active_kid)?;
        let mut keys = HashMap::new();
        keys.insert(active_kid.clone(), key);
        Ok(Self { active_kid, keys })
    }

    /// Generate a fresh single-key keyring.
    pub fn generate(active_kid: impl Into<String>) -> Result<Self, CoreError> {
        Self::new(active_kid, KeyMaterial::generate())
    }

    /// Add an inactive or rotation key to the keyring.
    ///
    /// Rejects inserting an existing `kid` with different key bytes to prevent
    /// silent key overwrite during rotation.
    pub fn insert_key(
        &mut self,
        kid: impl Into<String>,
        key: KeyMaterial,
    ) -> Result<(), CoreError> {
        let kid = kid.into();
        validate_identifier("kid", &kid)?;
        if let Some(existing) = self.keys.get(&kid)
            && !existing.ct_eq(&key)
        {
            return Err(CoreError::KeyConflict { kid });
        }
        self.keys.insert(kid, key);
        Ok(())
    }

    /// Promote an existing key in the keyring to be the active encryption key.
    pub fn set_active_kid(&mut self, kid: &str) -> Result<(), CoreError> {
        validate_identifier("kid", kid)?;
        if !self.keys.contains_key(kid) {
            return Err(CoreError::UnknownKeyId {
                kid: kid.to_string(),
            });
        }
        self.active_kid = kid.to_string();
        Ok(())
    }

    /// Return the currently active key identifier.
    pub fn active_kid(&self) -> &str {
        &self.active_kid
    }

    /// Return all known key identifiers (sorted).
    pub fn key_ids(&self) -> Vec<&str> {
        let mut ids: Vec<&str> = self.keys.keys().map(String::as_str).collect();
        ids.sort_unstable();
        ids
    }

    /// Encrypt plaintext bytes bound to `(account_id, field, generation)` using the active key.
    pub fn encrypt(
        &self,
        account_id: &str,
        field: &str,
        generation: u64,
        plaintext: &[u8],
    ) -> Result<EncryptedEnvelope, CoreError> {
        validate_no_control_chars("account_id", account_id)?;
        validate_no_control_chars("field", field)?;

        let key = self
            .keys
            .get(&self.active_kid)
            .ok_or_else(|| CoreError::UnknownKeyId {
                kid: self.active_kid.clone(),
            })?;
        let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
        let mut nonce_bytes = [0u8; NONCE_LEN];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);
        let nonce = XNonce::from_slice(&nonce_bytes);
        let aad = build_aad(account_id, field, generation);

        let ciphertext = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| CoreError::Encryption("AEAD encryption failed".to_string()))?;

        Ok(EncryptedEnvelope {
            version: ENVELOPE_VERSION,
            kid: self.active_kid.clone(),
            nonce_b64: BASE64.encode(nonce_bytes),
            ciphertext_b64: BASE64.encode(ciphertext),
        })
    }

    /// Encrypt a UTF-8 string secret bound to `(account_id, field, generation)`.
    pub fn encrypt_str(
        &self,
        account_id: &str,
        field: &str,
        generation: u64,
        plaintext: &str,
    ) -> Result<EncryptedEnvelope, CoreError> {
        self.encrypt(account_id, field, generation, plaintext.as_bytes())
    }

    /// Decrypt an envelope verifying its version, key id, nonce, and domain-separated AAD.
    pub fn decrypt(
        &self,
        account_id: &str,
        field: &str,
        generation: u64,
        envelope: &EncryptedEnvelope,
    ) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        if envelope.version != ENVELOPE_VERSION {
            return Err(CoreError::UnsupportedEnvelopeVersion {
                version: envelope.version,
            });
        }
        let key = self
            .keys
            .get(&envelope.kid)
            .ok_or_else(|| CoreError::UnknownKeyId {
                kid: envelope.kid.clone(),
            })?;
        let nonce_raw = BASE64
            .decode(envelope.nonce_b64.trim())
            .map_err(|_| CoreError::Decryption("invalid nonce encoding".to_string()))?;
        if nonce_raw.len() != NONCE_LEN {
            return Err(CoreError::Decryption(format!(
                "invalid nonce length: expected {NONCE_LEN}, got {}",
                nonce_raw.len()
            )));
        }
        let ciphertext = BASE64
            .decode(envelope.ciphertext_b64.trim())
            .map_err(|_| CoreError::Decryption("invalid ciphertext encoding".to_string()))?;

        let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
        let nonce = XNonce::from_slice(&nonce_raw);
        let aad = build_aad(account_id, field, generation);

        let plaintext = cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ciphertext.as_slice(),
                    aad: &aad,
                },
            )
            .map_err(|_| {
                CoreError::Decryption(
                    "AEAD authentication failed (wrong key, corrupted ciphertext, or AAD mismatch)"
                        .to_string(),
                )
            })?;

        Ok(Zeroizing::new(plaintext))
    }

    /// Decrypt an envelope into a zeroizing UTF-8 string.
    pub fn decrypt_str(
        &self,
        account_id: &str,
        field: &str,
        generation: u64,
        envelope: &EncryptedEnvelope,
    ) -> Result<Zeroizing<String>, CoreError> {
        let mut bytes = self.decrypt(account_id, field, generation, envelope)?;
        let owned = std::mem::take(&mut *bytes);
        let s = String::from_utf8(owned).map_err(|e| {
            let mut bad = e.into_bytes();
            bad.zeroize();
            CoreError::Decryption("decrypted secret is not valid UTF-8".to_string())
        })?;
        Ok(Zeroizing::new(s))
    }

    /// Authenticate and, if needed, re-encrypt an envelope under the active key id
    /// while preserving its AAD binding.
    ///
    /// Returns `(envelope, was_reencrypted)`.
    pub fn reencrypt(
        &self,
        account_id: &str,
        field: &str,
        generation: u64,
        envelope: &EncryptedEnvelope,
    ) -> Result<(EncryptedEnvelope, bool), CoreError> {
        let plaintext = self.decrypt(account_id, field, generation, envelope)?;
        if envelope.kid == self.active_kid && envelope.version == ENVELOPE_VERSION {
            return Ok((envelope.clone(), false));
        }
        let new_env = self.encrypt(account_id, field, generation, &plaintext)?;
        Ok((new_env, true))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_aad_separation() {
        let keyring = EnvelopeKeyring::generate("k1").unwrap();
        let env = keyring
            .encrypt_str("acct-1", "refresh_token", 1, "super-secret-value")
            .unwrap();

        let dec = keyring
            .decrypt_str("acct-1", "refresh_token", 1, &env)
            .unwrap();
        assert_eq!(dec.as_str(), "super-secret-value");

        assert!(
            keyring
                .decrypt_str("acct-2", "refresh_token", 1, &env)
                .is_err()
        );
        assert!(
            keyring
                .decrypt_str("acct-1", "access_token", 1, &env)
                .is_err()
        );
        assert!(
            keyring
                .decrypt_str("acct-1", "refresh_token", 2, &env)
                .is_err()
        );
    }

    #[test]
    fn key_rotation_reencrypts_to_active_kid_and_rejects_conflicting_kid() {
        let k1 = KeyMaterial::generate();
        let mut keyring = EnvelopeKeyring::new("k1", k1.clone()).unwrap();
        // Same kid with same key bytes is idempotent
        assert!(keyring.insert_key("k1", k1).is_ok());
        // Same kid with different key bytes must fail (M5)
        let err = keyring
            .insert_key("k1", KeyMaterial::generate())
            .unwrap_err();
        assert!(matches!(err, CoreError::KeyConflict { .. }));

        let old_env = keyring
            .encrypt_str("acct-1", "refresh_token", 3, "tok-v3")
            .unwrap();
        assert_eq!(old_env.kid, "k1");

        keyring.insert_key("k2", KeyMaterial::generate()).unwrap();
        keyring.set_active_kid("k2").unwrap();

        let (new_env, changed) = keyring
            .reencrypt("acct-1", "refresh_token", 3, &old_env)
            .unwrap();
        assert!(changed);
        assert_eq!(new_env.kid, "k2");

        // Second reencrypt still authenticates and returns unchanged (L8)
        let (_, changed_again) = keyring
            .reencrypt("acct-1", "refresh_token", 3, &new_env)
            .unwrap();
        assert!(!changed_again);

        // Tampered envelope on active kid must fail authentication (L8)
        let mut tampered = new_env.clone();
        tampered.ciphertext_b64 = BASE64.encode(b"tampered-bytes");
        assert!(
            keyring
                .reencrypt("acct-1", "refresh_token", 3, &tampered)
                .is_err()
        );

        let dec = keyring
            .decrypt_str("acct-1", "refresh_token", 3, &new_env)
            .unwrap();
        assert_eq!(dec.as_str(), "tok-v3");
    }

    #[test]
    fn debug_redacts_key_material() {
        let key = KeyMaterial::generate();
        let dbg = format!("{key:?}");
        assert_eq!(dbg, "KeyMaterial([REDACTED])");
        assert!(!dbg.contains(&key.to_base64()));
    }
}
