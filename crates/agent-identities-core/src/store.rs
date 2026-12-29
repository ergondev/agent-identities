use async_trait::async_trait;
use chrono::{DateTime, Utc};

use crate::envelope::EncryptedEnvelope;
use crate::error::StoreError;
use crate::model::{AuditEvent, ConnectedAccount};

/// Convenience result alias for store operations.
pub type StoreResult<T> = Result<T, StoreError>;

/// Write-ahead request to enter `pending_rotation` using compare-and-swap on `expected_generation`.
#[derive(Debug, Clone)]
pub struct BeginRotationRequest {
    pub account_id: String,
    pub expected_generation: u64,
    pub rotation_id: String,
    pub idempotency_key: String,
    pub fencing_token: u64,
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
    pub fencing_token: u64,
    pub encrypted_access_token: EncryptedEnvelope,
    pub encrypted_refresh_token: Option<EncryptedEnvelope>,
    pub access_token_expires_at: Option<DateTime<Utc>>,
    pub completed_at: DateTime<Utc>,
}

/// Pluggable durable account persistence contract.
#[async_trait]
pub trait AccountStore: Send + Sync {
    async fn get_account(&self, account_id: &str) -> StoreResult<Option<ConnectedAccount>>;

    async fn upsert_account(&self, account: &ConnectedAccount) -> StoreResult<()>;

    /// Atomically transition an `Active` account at `expected_generation` into `PendingRotation`.
    async fn begin_rotation(&self, req: &BeginRotationRequest) -> StoreResult<ConnectedAccount>;

    /// Atomically commit rotated token envelopes, increment `token_generation`, and return to `Active`.
    ///
    /// Implementations must be idempotent for a repeated `(account_id, idempotency_key)`.
    async fn commit_rotation(&self, req: &CommitRotationRequest) -> StoreResult<ConnectedAccount>;

    /// Mark an account as `RecoveryNeeded` so no further blind rotations are attempted.
    async fn mark_recovery_needed(
        &self,
        account_id: &str,
        reason: &str,
        updated_at: DateTime<Utc>,
    ) -> StoreResult<()>;

    async fn record_audit_event(&self, event: &AuditEvent) -> StoreResult<()>;

    async fn list_accounts(&self) -> StoreResult<Vec<ConnectedAccount>>;

    async fn delete_account(&self, account_id: &str) -> StoreResult<bool>;
}
