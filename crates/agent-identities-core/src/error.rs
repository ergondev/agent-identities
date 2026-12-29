use thiserror::Error;

/// Errors produced by core domain validation, envelope encryption, and JSON parsing.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error("validation failed for field '{field}': {reason}")]
    Validation { field: &'static str, reason: String },

    #[error("invalid URL for field '{field}': {reason}")]
    InvalidUrl { field: &'static str, reason: String },

    #[error("JSON parse error: {0}")]
    JsonParse(String),

    #[error("duplicate JSON key '{key}' is not allowed")]
    DuplicateJsonKey { key: String },

    #[error("envelope encryption error: {0}")]
    Encryption(String),

    #[error("envelope decryption error: {0}")]
    Decryption(String),

    #[error("unknown encryption key id '{kid}'")]
    UnknownKeyId { kid: String },

    #[error("key id '{kid}' already registered with different key material")]
    KeyConflict { kid: String },

    #[error("unsupported envelope version: {version}")]
    UnsupportedEnvelopeVersion { version: u8 },

    #[error("key rotation error: {0}")]
    KeyRotation(String),
}

/// Errors produced by [`crate::AccountStore`] implementations.
#[derive(Debug, Error)]
pub enum StoreError {
    #[error("account '{account_id}' not found")]
    NotFound { account_id: String },

    #[error("account '{account_id}' already exists")]
    AlreadyExists { account_id: String },

    #[error("conflict on account '{account_id}': {reason}")]
    Conflict { account_id: String, reason: String },

    #[error("store write outcome is indeterminate (in_doubt) for account '{account_id}': {reason}")]
    InDoubt { account_id: String, reason: String },

    #[error("serialization error: {0}")]
    Serialization(String),

    #[error("backend error: {0}")]
    Backend(String),
}

/// Errors produced by [`crate::RotationCoordinator`].
#[derive(Debug, Error)]
pub enum RotationError {
    #[error("account '{account_id}' not found")]
    NotFound { account_id: String },

    #[error("account '{account_id}' scheme '{scheme}' is not rotatable")]
    NotRotatable { account_id: String, scheme: String },

    #[error("auth plugin for account '{account_id}' scheme '{scheme}' is not configured: {reason}")]
    NotConfigured {
        account_id: String,
        scheme: String,
        reason: String,
    },

    #[error("account '{account_id}' is in state '{state}' and cannot be rotated automatically")]
    InvalidState { account_id: String, state: String },

    #[error("no auth plugin registered for scheme '{scheme}'")]
    UnsupportedScheme { scheme: String },

    #[error("account '{account_id}' requires manual recovery: {reason}")]
    RecoveryNeeded { account_id: String, reason: String },

    #[error("upstream refresh failed for account '{account_id}': {reason}")]
    UpstreamFailed { account_id: String, reason: String },

    #[error("store error: {0}")]
    Store(#[from] StoreError),

    #[error("core error: {0}")]
    Core(#[from] CoreError),
}
