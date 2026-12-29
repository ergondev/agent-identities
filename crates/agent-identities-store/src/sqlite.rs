use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

use agent_identities_core::{
    AccountStore, AuditEvent, BeginRotationRequest, CommitRotationRequest, ConnectedAccount,
    RotationCommitReceipt, RotationMetadata, RotationState, StoreError, StoreResult,
    UpdateEnvelopesCasRequest,
};

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS accounts (
    account_id TEXT PRIMARY KEY,
    payload_json TEXT NOT NULL,
    token_generation INTEGER NOT NULL,
    fencing_token INTEGER NOT NULL DEFAULT 0,
    rotation_state TEXT NOT NULL,
    pending_rotation_id TEXT,
    last_rotation_id TEXT,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS idempotency_keys (
    account_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    rotation_id TEXT NOT NULL,
    token_generation INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (account_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS audit_events (
    event_id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    detail TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_events_account ON audit_events (account_id, created_at);
"#;

const MAX_BUSY_RETRIES: u32 = 3;

/// Embedded SQLite [`AccountStore`] configured with WAL mode, `foreign_keys = ON`,
/// `synchronous = FULL`, and `BEGIN IMMEDIATE` transactions.
#[derive(Clone)]
pub struct SqliteAccountStore {
    conn: Arc<Mutex<Connection>>,
}

impl SqliteAccountStore {
    /// Open or create a SQLite database file at `path`.
    pub fn open(path: impl AsRef<Path>) -> StoreResult<Self> {
        let conn = Connection::open(path)
            .map_err(|e| StoreError::Backend(format!("failed to open sqlite db: {e}")))?;
        Self::init(conn)
    }

    /// Create an isolated in-memory SQLite database (useful for tests).
    pub fn open_in_memory() -> StoreResult<Self> {
        let conn = Connection::open_in_memory()
            .map_err(|e| StoreError::Backend(format!("failed to open in-memory sqlite db: {e}")))?;
        Self::init(conn)
    }

    fn init(conn: Connection) -> StoreResult<Self> {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA foreign_keys = ON;
             PRAGMA synchronous = FULL;
             PRAGMA busy_timeout = 5000;",
        )
        .map_err(|e| StoreError::Backend(format!("failed to configure sqlite pragmas: {e}")))?;
        conn.execute_batch(SCHEMA_SQL)
            .map_err(|e| StoreError::Backend(format!("failed to initialize sqlite schema: {e}")))?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    fn lock_conn(&self) -> StoreResult<std::sync::MutexGuard<'_, Connection>> {
        self.conn
            .lock()
            .map_err(|_| StoreError::Backend("sqlite mutex poisoned".to_string()))
    }

    /// Execute a closure inside a `BEGIN IMMEDIATE` transaction with bounded busy retry (M3).
    fn with_immediate_tx<F, T>(&self, mut f: F) -> StoreResult<T>
    where
        F: FnMut(&rusqlite::Transaction<'_>) -> StoreResult<T>,
    {
        let mut attempt = 0u32;
        loop {
            let retry = {
                let mut conn = self.lock_conn()?;
                match conn.transaction_with_behavior(TransactionBehavior::Immediate) {
                    Ok(tx) => {
                        let result = f(&tx)?;
                        tx.commit().map_err(|e| {
                            StoreError::Backend(format!("sqlite commit failed: {e}"))
                        })?;
                        return Ok(result);
                    }
                    Err(rusqlite::Error::SqliteFailure(err, _))
                        if err.code == rusqlite::ErrorCode::DatabaseBusy
                            && attempt < MAX_BUSY_RETRIES =>
                    {
                        true
                    }
                    Err(e) => {
                        return Err(StoreError::Backend(format!(
                            "sqlite BEGIN IMMEDIATE failed: {e}"
                        )));
                    }
                }
            };
            if retry {
                attempt += 1;
                std::thread::sleep(Duration::from_millis(15 * u64::from(attempt)));
            }
        }
    }
}

#[async_trait]
impl AccountStore for SqliteAccountStore {
    async fn get_account(&self, account_id: &str) -> StoreResult<Option<ConnectedAccount>> {
        let conn = self.lock_conn()?;
        let row: Option<String> = conn
            .query_row(
                "SELECT payload_json FROM accounts WHERE account_id = ?1",
                params![account_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| StoreError::Backend(format!("sqlite get_account failed: {e}")))?;

        match row {
            Some(json) => {
                let acct: ConnectedAccount = serde_json::from_str(&json)
                    .map_err(|e| StoreError::Serialization(e.to_string()))?;
                Ok(Some(acct))
            }
            None => Ok(None),
        }
    }

    async fn insert_account(&self, account: &ConnectedAccount) -> StoreResult<()> {
        let json =
            serde_json::to_string(account).map_err(|e| StoreError::Serialization(e.to_string()))?;
        let pending_id = account
            .pending_rotation
            .as_ref()
            .map(|p| p.rotation_id.as_str());
        self.with_immediate_tx(|tx| {
            let exists: bool = tx
                .query_row(
                    "SELECT 1 FROM accounts WHERE account_id = ?1",
                    params![account.account_id],
                    |_| Ok(true),
                )
                .optional()
                .map_err(|e| StoreError::Backend(e.to_string()))?
                .unwrap_or(false);
            if exists {
                return Err(StoreError::AlreadyExists {
                    account_id: account.account_id.clone(),
                });
            }
            tx.execute(
                "INSERT INTO accounts
                 (account_id, payload_json, token_generation, fencing_token, rotation_state, pending_rotation_id, last_rotation_id, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    account.account_id,
                    json,
                    account.token_generation as i64,
                    account.fencing_token as i64,
                    account.rotation_state.as_str(),
                    pending_id,
                    account.last_rotation_id.as_deref(),
                    account.updated_at.to_rfc3339(),
                ],
            )
            .map_err(|e| StoreError::Backend(format!("sqlite insert_account failed: {e}")))?;
            Ok(())
        })
    }

    async fn upsert_account(&self, account: &ConnectedAccount) -> StoreResult<()> {
        let mut to_store = account.clone();
        self.with_immediate_tx(|tx| {
            let existing_fencing: Option<i64> = tx
                .query_row(
                    "SELECT fencing_token FROM accounts WHERE account_id = ?1",
                    params![account.account_id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| StoreError::Backend(e.to_string()))?;

            // Preserve the caller's token_generation so AEAD AAD stays valid;
            // only advance fencing_token monotonically on conflict.
            if let Some(existing_fencing) = existing_fencing {
                to_store.fencing_token = (existing_fencing as u64)
                    .max(account.fencing_token)
                    .saturating_add(1);
            }

            let json = serde_json::to_string(&to_store)
                .map_err(|e| StoreError::Serialization(e.to_string()))?;
            let pending_id = to_store
                .pending_rotation
                .as_ref()
                .map(|p| p.rotation_id.as_str());

            tx.execute(
                "INSERT INTO accounts
                 (account_id, payload_json, token_generation, fencing_token, rotation_state, pending_rotation_id, last_rotation_id, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(account_id) DO UPDATE SET
                    payload_json = excluded.payload_json,
                    token_generation = excluded.token_generation,
                    fencing_token = MAX(accounts.fencing_token, excluded.fencing_token) + 1,
                    rotation_state = excluded.rotation_state,
                    pending_rotation_id = excluded.pending_rotation_id,
                    last_rotation_id = excluded.last_rotation_id,
                    updated_at = excluded.updated_at",
                params![
                    to_store.account_id,
                    json,
                    to_store.token_generation as i64,
                    to_store.fencing_token.saturating_sub(1) as i64,
                    to_store.rotation_state.as_str(),
                    pending_id,
                    to_store.last_rotation_id.as_deref(),
                    to_store.updated_at.to_rfc3339(),
                ],
            )
            .map_err(|e| StoreError::Backend(format!("sqlite upsert_account failed: {e}")))?;
            Ok(())
        })
    }

    async fn begin_rotation(&self, req: &BeginRotationRequest) -> StoreResult<ConnectedAccount> {
        self.with_immediate_tx(|tx| {
            let existing: Option<String> = tx
                .query_row(
                    "SELECT payload_json FROM accounts WHERE account_id = ?1",
                    params![req.account_id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| StoreError::Backend(format!("sqlite query failed: {e}")))?;

            let json = existing.ok_or_else(|| StoreError::NotFound {
                account_id: req.account_id.clone(),
            })?;
            let mut acct: ConnectedAccount = serde_json::from_str(&json)
                .map_err(|e| StoreError::Serialization(e.to_string()))?;

            if acct.token_generation != req.expected_generation
                || acct.rotation_state != RotationState::Active
            {
                return Err(StoreError::Conflict {
                    account_id: req.account_id.clone(),
                    reason: format!(
                        "expected Active generation {}, found {} generation {}",
                        req.expected_generation, acct.rotation_state, acct.token_generation
                    ),
                });
            }

            // H6: Allocate monotonic fencing_token durably inside the store.
            let next_fencing = acct.fencing_token.saturating_add(1);
            acct.fencing_token = next_fencing;
            acct.rotation_state = RotationState::PendingRotation;
            acct.pending_rotation = Some(RotationMetadata {
                rotation_id: req.rotation_id.clone(),
                idempotency_key: req.idempotency_key.clone(),
                fencing_token: next_fencing,
                started_at: req.started_at,
                last_error_reason: None,
            });
            acct.updated_at = req.started_at;

            let new_json = serde_json::to_string(&acct)
                .map_err(|e| StoreError::Serialization(e.to_string()))?;
            let updated = tx
                .execute(
                    "UPDATE accounts
                     SET payload_json = ?1, fencing_token = ?2, rotation_state = 'pending_rotation',
                         pending_rotation_id = ?3, updated_at = ?4
                     WHERE account_id = ?5 AND token_generation = ?6 AND rotation_state = 'active'",
                    params![
                        new_json,
                        next_fencing as i64,
                        req.rotation_id,
                        acct.updated_at.to_rfc3339(),
                        req.account_id,
                        req.expected_generation as i64,
                    ],
                )
                .map_err(|e| StoreError::Backend(format!("sqlite update failed: {e}")))?;

            if updated != 1 {
                return Err(StoreError::Conflict {
                    account_id: req.account_id.clone(),
                    reason: "CAS update affected 0 rows".to_string(),
                });
            }
            Ok(acct)
        })
    }

    async fn commit_rotation(&self, req: &CommitRotationRequest) -> StoreResult<ConnectedAccount> {
        self.with_immediate_tx(|tx| {
            // H8 + L6: Idempotency lookup scoped by (account_id, idempotency_key).
            // Stores ONLY non-secret receipt metadata (never cached tokens).
            let cached: Option<(String, i64)> = tx
                .query_row(
                    "SELECT rotation_id, token_generation FROM idempotency_keys
                     WHERE account_id = ?1 AND idempotency_key = ?2",
                    params![req.account_id, req.idempotency_key],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(|e| {
                    StoreError::Backend(format!("sqlite idempotency lookup failed: {e}"))
                })?;

            if let Some((cached_rot_id, _cached_gen)) = cached {
                if cached_rot_id != req.rotation_id {
                    return Err(StoreError::Conflict {
                        account_id: req.account_id.clone(),
                        reason: format!(
                            "idempotency key already used by rotation '{cached_rot_id}'"
                        ),
                    });
                }
                let existing: Option<String> = tx
                    .query_row(
                        "SELECT payload_json FROM accounts WHERE account_id = ?1",
                        params![req.account_id],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(|e| StoreError::Backend(e.to_string()))?;
                let json = existing.ok_or_else(|| StoreError::NotFound {
                    account_id: req.account_id.clone(),
                })?;
                let acct: ConnectedAccount = serde_json::from_str(&json)
                    .map_err(|e| StoreError::Serialization(e.to_string()))?;
                if acct.last_rotation_id.as_deref() != Some(req.rotation_id.as_str()) {
                    return Err(StoreError::Conflict {
                        account_id: req.account_id.clone(),
                        reason: "account was superseded by a newer rotation".to_string(),
                    });
                }
                return Ok(acct);
            }

            let existing: Option<String> = tx
                .query_row(
                    "SELECT payload_json FROM accounts WHERE account_id = ?1",
                    params![req.account_id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| StoreError::Backend(format!("sqlite query failed: {e}")))?;

            let json = existing.ok_or_else(|| StoreError::NotFound {
                account_id: req.account_id.clone(),
            })?;
            let mut acct: ConnectedAccount =
                serde_json::from_str(&json).map_err(|e| StoreError::Serialization(e.to_string()))?;

            let pending_id = acct.pending_rotation.as_ref().map(|p| p.rotation_id.as_str());
            if acct.token_generation != req.expected_generation
                || acct.rotation_state != RotationState::PendingRotation
                || acct.fencing_token != req.expected_fencing_token
                || pending_id != Some(req.rotation_id.as_str())
            {
                return Err(StoreError::Conflict {
                    account_id: req.account_id.clone(),
                    reason: format!(
                        "CAS mismatch (expected gen={}, state=pending_rotation, fencing={}, rotation_id={})",
                        req.expected_generation, req.expected_fencing_token, req.rotation_id
                    ),
                });
            }

            acct.token_generation = req.new_generation;
            acct.rotation_state = RotationState::Active;
            acct.encrypted_access_token = Some(req.encrypted_access_token.clone());
            acct.encrypted_refresh_token = req.encrypted_refresh_token.clone();
            acct.encrypted_client_secret = req.encrypted_client_secret.clone();
            acct.encrypted_cookie_header = req.encrypted_cookie_header.clone();
            acct.encrypted_csrf_token = req.encrypted_csrf_token.clone();
            acct.access_token_expires_at = req.access_token_expires_at;
            acct.pending_rotation = None;
            acct.last_rotation_id = Some(req.rotation_id.clone());
            acct.updated_at = req.completed_at;

            let new_json =
                serde_json::to_string(&acct).map_err(|e| StoreError::Serialization(e.to_string()))?;
            let updated = tx
                .execute(
                    "UPDATE accounts
                     SET payload_json = ?1, token_generation = ?2, rotation_state = 'active',
                         pending_rotation_id = NULL, last_rotation_id = ?3, updated_at = ?4
                     WHERE account_id = ?5
                       AND token_generation = ?6
                       AND rotation_state = 'pending_rotation'
                       AND pending_rotation_id = ?7
                       AND fencing_token = ?8",
                    params![
                        new_json,
                        acct.token_generation as i64,
                        req.rotation_id,
                        acct.updated_at.to_rfc3339(),
                        req.account_id,
                        req.expected_generation as i64,
                        req.rotation_id,
                        req.expected_fencing_token as i64,
                    ],
                )
                .map_err(|e| {
                    StoreError::Backend(format!("sqlite commit_rotation update failed: {e}"))
                })?;

            if updated != 1 {
                return Err(StoreError::Conflict {
                    account_id: req.account_id.clone(),
                    reason: "CAS commit affected 0 rows".to_string(),
                });
            }

            let receipt = RotationCommitReceipt {
                account_id: req.account_id.clone(),
                rotation_id: req.rotation_id.clone(),
                token_generation: req.new_generation,
                completed_at: req.completed_at,
            };
            tx.execute(
                "INSERT INTO idempotency_keys
                 (account_id, idempotency_key, rotation_id, token_generation, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    receipt.account_id,
                    req.idempotency_key,
                    receipt.rotation_id,
                    receipt.token_generation as i64,
                    receipt.completed_at.to_rfc3339(),
                ],
            )
            .map_err(|e| StoreError::Backend(format!("sqlite idempotency insert failed: {e}")))?;

            Ok(acct)
        })
    }

    async fn mark_recovery_needed(
        &self,
        account_id: &str,
        expected_generation: u64,
        expected_rotation_id: &str,
        reason: &str,
        updated_at: DateTime<Utc>,
    ) -> StoreResult<bool> {
        self.with_immediate_tx(|tx| {
            let existing: Option<String> = tx
                .query_row(
                    "SELECT payload_json FROM accounts
                     WHERE account_id = ?1
                       AND token_generation = ?2
                       AND rotation_state = 'pending_rotation'
                       AND pending_rotation_id = ?3",
                    params![account_id, expected_generation as i64, expected_rotation_id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| StoreError::Backend(format!("sqlite query failed: {e}")))?;

            let Some(json) = existing else {
                return Ok(false);
            };
            let mut acct: ConnectedAccount = serde_json::from_str(&json)
                .map_err(|e| StoreError::Serialization(e.to_string()))?;
            acct.rotation_state = RotationState::RecoveryNeeded;
            if let Some(ref mut pending) = acct.pending_rotation {
                pending.last_error_reason = Some(reason.to_string());
            }
            acct.updated_at = updated_at;

            let new_json = serde_json::to_string(&acct)
                .map_err(|e| StoreError::Serialization(e.to_string()))?;
            let changed = tx
                .execute(
                    "UPDATE accounts
                     SET payload_json = ?1, rotation_state = 'recovery_needed', updated_at = ?2
                     WHERE account_id = ?3
                       AND token_generation = ?4
                       AND rotation_state = 'pending_rotation'
                       AND pending_rotation_id = ?5",
                    params![
                        new_json,
                        updated_at.to_rfc3339(),
                        account_id,
                        expected_generation as i64,
                        expected_rotation_id,
                    ],
                )
                .map_err(|e| {
                    StoreError::Backend(format!("sqlite mark_recovery_needed failed: {e}"))
                })?;
            Ok(changed == 1)
        })
    }

    async fn update_envelopes_cas(&self, req: &UpdateEnvelopesCasRequest) -> StoreResult<()> {
        self.with_immediate_tx(|tx| {
            let existing: Option<String> = tx
                .query_row(
                    "SELECT payload_json FROM accounts WHERE account_id = ?1",
                    params![req.account_id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| StoreError::Backend(e.to_string()))?;
            let json = existing.ok_or_else(|| StoreError::NotFound {
                account_id: req.account_id.clone(),
            })?;
            let mut acct: ConnectedAccount = serde_json::from_str(&json)
                .map_err(|e| StoreError::Serialization(e.to_string()))?;

            let pending_id = acct
                .pending_rotation
                .as_ref()
                .map(|p| p.rotation_id.clone());
            if acct.token_generation != req.expected_generation
                || acct.fencing_token != req.expected_fencing_token
                || acct.rotation_state != req.expected_rotation_state
                || pending_id != req.expected_pending_rotation_id
            {
                return Err(StoreError::Conflict {
                    account_id: req.account_id.clone(),
                    reason: "concurrent account modification during keyring rotation".to_string(),
                });
            }

            acct.encrypted_access_token = req.encrypted_access_token.clone();
            acct.encrypted_refresh_token = req.encrypted_refresh_token.clone();
            acct.encrypted_client_secret = req.encrypted_client_secret.clone();
            acct.encrypted_cookie_header = req.encrypted_cookie_header.clone();
            acct.encrypted_csrf_token = req.encrypted_csrf_token.clone();
            acct.updated_at = req.updated_at;

            let new_json = serde_json::to_string(&acct)
                .map_err(|e| StoreError::Serialization(e.to_string()))?;
            let updated = tx
                .execute(
                    "UPDATE accounts SET payload_json = ?1, updated_at = ?2
                     WHERE account_id = ?3
                       AND token_generation = ?4
                       AND fencing_token = ?5
                       AND rotation_state = ?6
                       AND (pending_rotation_id IS ?7)",
                    params![
                        new_json,
                        req.updated_at.to_rfc3339(),
                        req.account_id,
                        req.expected_generation as i64,
                        req.expected_fencing_token as i64,
                        req.expected_rotation_state.as_str(),
                        req.expected_pending_rotation_id,
                    ],
                )
                .map_err(|e| StoreError::Backend(e.to_string()))?;
            if updated != 1 {
                return Err(StoreError::Conflict {
                    account_id: req.account_id.clone(),
                    reason: "CAS envelope update affected 0 rows".to_string(),
                });
            }
            Ok(())
        })
    }

    async fn revoke_account(
        &self,
        account_id: &str,
        updated_at: DateTime<Utc>,
    ) -> StoreResult<ConnectedAccount> {
        self.with_immediate_tx(|tx| {
            let existing: Option<String> = tx
                .query_row(
                    "SELECT payload_json FROM accounts WHERE account_id = ?1",
                    params![account_id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| StoreError::Backend(e.to_string()))?;
            let json = existing.ok_or_else(|| StoreError::NotFound {
                account_id: account_id.to_string(),
            })?;
            let mut acct: ConnectedAccount = serde_json::from_str(&json)
                .map_err(|e| StoreError::Serialization(e.to_string()))?;

            acct.rotation_state = RotationState::Revoked;
            acct.fencing_token = acct.fencing_token.saturating_add(1);
            acct.encrypted_access_token = None;
            acct.encrypted_refresh_token = None;
            acct.encrypted_client_secret = None;
            acct.encrypted_cookie_header = None;
            acct.encrypted_csrf_token = None;
            acct.pending_rotation = None;
            acct.updated_at = updated_at;

            let new_json = serde_json::to_string(&acct)
                .map_err(|e| StoreError::Serialization(e.to_string()))?;
            tx.execute(
                "UPDATE accounts
                 SET payload_json = ?1, fencing_token = ?2, rotation_state = 'revoked',
                     pending_rotation_id = NULL, updated_at = ?3
                 WHERE account_id = ?4",
                params![
                    new_json,
                    acct.fencing_token as i64,
                    updated_at.to_rfc3339(),
                    account_id,
                ],
            )
            .map_err(|e| StoreError::Backend(e.to_string()))?;

            // H8: Purge idempotency entries on revoke.
            tx.execute(
                "DELETE FROM idempotency_keys WHERE account_id = ?1",
                params![account_id],
            )
            .map_err(|e| StoreError::Backend(e.to_string()))?;

            Ok(acct)
        })
    }

    async fn record_audit_event(&self, event: &AuditEvent) -> StoreResult<()> {
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO audit_events (event_id, account_id, event_type, detail, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                event.event_id,
                event.account_id,
                event.event_type,
                event.detail,
                event.created_at.to_rfc3339(),
            ],
        )
        .map_err(|e| StoreError::Backend(format!("sqlite record_audit_event failed: {e}")))?;
        Ok(())
    }

    async fn list_accounts(&self) -> StoreResult<Vec<ConnectedAccount>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare("SELECT payload_json FROM accounts ORDER BY account_id ASC")
            .map_err(|e| StoreError::Backend(format!("sqlite prepare failed: {e}")))?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(|e| StoreError::Backend(format!("sqlite list_accounts failed: {e}")))?;

        let mut out = Vec::new();
        for row in rows {
            let json = row.map_err(|e| StoreError::Backend(e.to_string()))?;
            let acct: ConnectedAccount = serde_json::from_str(&json)
                .map_err(|e| StoreError::Serialization(e.to_string()))?;
            out.push(acct);
        }
        Ok(out)
    }

    async fn delete_account(&self, account_id: &str) -> StoreResult<bool> {
        self.with_immediate_tx(|tx| {
            // H8: Purge idempotency entries on delete.
            tx.execute(
                "DELETE FROM idempotency_keys WHERE account_id = ?1",
                params![account_id],
            )
            .map_err(|e| StoreError::Backend(e.to_string()))?;
            let deleted = tx
                .execute(
                    "DELETE FROM accounts WHERE account_id = ?1",
                    params![account_id],
                )
                .map_err(|e| StoreError::Backend(format!("sqlite delete_account failed: {e}")))?;
            Ok(deleted > 0)
        })
    }
}
