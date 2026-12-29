use async_trait::async_trait;
use chrono::{DateTime, Utc};

use crate::envelope::EncryptedEnvelope;
use crate::error::StoreError;
use crate::model::{AuditEvent, ConnectedAccount};

/// Convenience result alias for store operations.
pub type StoreResult<T> = Result<T, StoreError>;

/// Write-ahead request to enter `pending_rotation` using compare-and-swap on `expected_generation`.
///
/// The store durably allocates the monotonic `fencing_token` inside the same transaction.
#[derive(Debug, Clone)]
pub struct BeginRotationRequest {
    pub account_id: String,
    pub expected_generation: u64,
    pub rotation_id: String,
    pub idempotency_key: String,
    pub started_at: DateTime<Utc>,
}

/// Durable commit request completing a write-ahead rotation.
#[derive(Debug, Clone)]
pub struct CommitRotationRequest {
    pub account_id: String,
    pub expected_generation: u64,
    pub new_generation: u64,
    pub rotation_id: String,
    pub idempotency_key: String,
    pub expected_fencing_token: u64,
    pub encrypted_access_token: EncryptedEnvelope,
    pub encrypted_refresh_token: Option<EncryptedEnvelope>,
    pub encrypted_client_secret: Option<EncryptedEnvelope>,
    pub encrypted_cookie_header: Option<EncryptedEnvelope>,
    pub encrypted_csrf_token: Option<EncryptedEnvelope>,
    pub access_token_expires_at: Option<DateTime<Utc>>,
    pub completed_at: DateTime<Utc>,
}

/// Result of a CAS envelope re-encryption update (used during keyring rotation).
#[derive(Debug, Clone)]
pub struct UpdateEnvelopesCasRequest {
    pub account_id: String,
    pub expected_generation: u64,
    pub expected_fencing_token: u64,
    pub expected_rotation_state: crate::model::RotationState,
    pub expected_pending_rotation_id: Option<String>,
    pub encrypted_access_token: Option<EncryptedEnvelope>,
    pub encrypted_refresh_token: Option<EncryptedEnvelope>,
    pub encrypted_client_secret: Option<EncryptedEnvelope>,
    pub encrypted_cookie_header: Option<EncryptedEnvelope>,
    pub encrypted_csrf_token: Option<EncryptedEnvelope>,
    pub updated_at: DateTime<Utc>,
}

/// Non-secret receipt stored in `idempotency_keys` (never caches encrypted refresh tokens).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct RotationCommitReceipt {
    pub account_id: String,
    pub rotation_id: String,
    pub token_generation: u64,
    pub completed_at: DateTime<Utc>,
}

/// Pluggable durable account persistence contract.
#[async_trait]
pub trait AccountStore: Send + Sync {
    async fn get_account(&self, account_id: &str) -> StoreResult<Option<ConnectedAccount>>;

    /// Insert a brand-new account. Must return [`StoreError::AlreadyExists`] if the ID exists.
    async fn insert_account(&self, account: &ConnectedAccount) -> StoreResult<()>;

    async fn upsert_account(&self, account: &ConnectedAccount) -> StoreResult<()>;

    /// Atomically transition an `Active` account at `expected_generation` into `PendingRotation`,
    /// durably incrementing `fencing_token` inside the transaction.
    async fn begin_rotation(&self, req: &BeginRotationRequest) -> StoreResult<ConnectedAccount>;

    /// Atomically commit rotated token envelopes, increment `token_generation`, and return to `Active`.
    ///
    /// Enforces CAS on `account_id`, `expected_generation`, `rotation_state = 'pending_rotation'`,
    /// `pending_rotation_id = rotation_id`, and `fencing_token = expected_fencing_token`.
    /// Must be idempotent for a repeated `(account_id, idempotency_key)` without storing tokens in
    /// the idempotency table.
    async fn commit_rotation(&self, req: &CommitRotationRequest) -> StoreResult<ConnectedAccount>;

    /// Conditionally mark an in-flight `PendingRotation` account as `RecoveryNeeded`.
    ///
    /// Implementations must NOT overwrite an account that has already moved to another generation
    /// or `rotation_id` / state.
    async fn mark_recovery_needed(
        &self,
        account_id: &str,
        expected_generation: u64,
        expected_rotation_id: &str,
        reason: &str,
        updated_at: DateTime<Utc>,
    ) -> StoreResult<bool>;

    /// Atomically replace re-encrypted envelopes only if generation, state, fencing token, and
    /// pending rotation ID still match.
    async fn update_envelopes_cas(&self, req: &UpdateEnvelopesCasRequest) -> StoreResult<()>;

    /// Revoke an account, wipe all encrypted secret envelopes, and purge idempotency records.
    async fn revoke_account(
        &self,
        account_id: &str,
        updated_at: DateTime<Utc>,
    ) -> StoreResult<ConnectedAccount>;

    async fn record_audit_event(&self, event: &AuditEvent) -> StoreResult<()>;

    async fn list_accounts(&self) -> StoreResult<Vec<ConnectedAccount>>;

    /// Delete an account and purge all associated idempotency records.
    async fn delete_account(&self, account_id: &str) -> StoreResult<bool>;
}
