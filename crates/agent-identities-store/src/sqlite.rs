use std::path::Path;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use rusqlite::{Connection, OptionalExtension, params};

use agent_identities_core::{
    AccountStore, AuditEvent, BeginRotationRequest, CommitRotationRequest, ConnectedAccount,
    RotationMetadata, RotationState, StoreError, StoreResult,
};

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS accounts (
    account_id TEXT PRIMARY KEY,
    payload_json TEXT NOT NULL,
    token_generation INTEGER NOT NULL,
    rotation_state TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS idempotency_keys (
    idempotency_key TEXT PRIMARY KEY,
    account_id TEXT NOT NULL,
    response_json TEXT NOT NULL,
    created_at TEXT NOT NULL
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

/// Embedded SQLite [`AccountStore`] configured with WAL mode, `foreign_keys = ON`,
/// and `synchronous = FULL` for durable single-node deployments.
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

    async fn upsert_account(&self, account: &ConnectedAccount) -> StoreResult<()> {
        let json =
            serde_json::to_string(account).map_err(|e| StoreError::Serialization(e.to_string()))?;
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO accounts (account_id, payload_json, token_generation, rotation_state, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(account_id) DO UPDATE SET
                payload_json = excluded.payload_json,
                token_generation = excluded.token_generation,
                rotation_state = excluded.rotation_state,
                updated_at = excluded.updated_at",
            params![
                account.account_id,
                json,
                account.token_generation as i64,
                account.rotation_state.as_str(),
                account.updated_at.to_rfc3339(),
            ],
        )
        .map_err(|e| StoreError::Backend(format!("sqlite upsert_account failed: {e}")))?;
        Ok(())
    }

    async fn begin_rotation(&self, req: &BeginRotationRequest) -> StoreResult<ConnectedAccount> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|e| StoreError::Backend(format!("sqlite begin tx failed: {e}")))?;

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

        acct.rotation_state = RotationState::PendingRotation;
        acct.pending_rotation = Some(RotationMetadata {
            rotation_id: req.rotation_id.clone(),
            idempotency_key: req.idempotency_key.clone(),
            fencing_token: req.fencing_token,
            started_at: req.started_at,
            last_error_reason: None,
        });
        acct.updated_at = req.started_at;

        let new_json =
            serde_json::to_string(&acct).map_err(|e| StoreError::Serialization(e.to_string()))?;
        let updated = tx
            .execute(
                "UPDATE accounts SET payload_json = ?1, rotation_state = ?2, updated_at = ?3
                 WHERE account_id = ?4 AND token_generation = ?5 AND rotation_state = 'active'",
                params![
                    new_json,
                    acct.rotation_state.as_str(),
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

        tx.commit()
            .map_err(|e| StoreError::Backend(format!("sqlite commit failed: {e}")))?;
        Ok(acct)
    }

    async fn commit_rotation(&self, req: &CommitRotationRequest) -> StoreResult<ConnectedAccount> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|e| StoreError::Backend(format!("sqlite begin tx failed: {e}")))?;

        // Idempotency replay check
        let cached: Option<String> = tx
            .query_row(
                "SELECT response_json FROM idempotency_keys WHERE idempotency_key = ?1",
                params![req.idempotency_key],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| StoreError::Backend(format!("sqlite idempotency lookup failed: {e}")))?;

        if let Some(json) = cached {
            let acct: ConnectedAccount = serde_json::from_str(&json)
                .map_err(|e| StoreError::Serialization(e.to_string()))?;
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

        if acct.token_generation != req.expected_generation
            || acct.rotation_state != RotationState::PendingRotation
        {
            return Err(StoreError::Conflict {
                account_id: req.account_id.clone(),
                reason: format!(
                    "expected PendingRotation generation {}, found {} generation {}",
                    req.expected_generation, acct.rotation_state, acct.token_generation
                ),
            });
        }

        acct.token_generation = req.new_generation;
        acct.rotation_state = RotationState::Active;
        acct.encrypted_access_token = Some(req.encrypted_access_token.clone());
        acct.encrypted_refresh_token = req.encrypted_refresh_token.clone();
        acct.access_token_expires_at = req.access_token_expires_at;
        acct.pending_rotation = None;
        acct.updated_at = req.completed_at;

        let new_json =
            serde_json::to_string(&acct).map_err(|e| StoreError::Serialization(e.to_string()))?;
        let updated = tx
            .execute(
                "UPDATE accounts
                 SET payload_json = ?1, token_generation = ?2, rotation_state = 'active', updated_at = ?3
                 WHERE account_id = ?4 AND token_generation = ?5 AND rotation_state = 'pending_rotation'",
                params![
                    new_json,
                    acct.token_generation as i64,
                    acct.updated_at.to_rfc3339(),
                    req.account_id,
                    req.expected_generation as i64,
                ],
            )
            .map_err(|e| StoreError::Backend(format!("sqlite commit_rotation update failed: {e}")))?;

        if updated != 1 {
            return Err(StoreError::Conflict {
                account_id: req.account_id.clone(),
                reason: "CAS commit affected 0 rows".to_string(),
            });
        }

        tx.execute(
            "INSERT INTO idempotency_keys (idempotency_key, account_id, response_json, created_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                req.idempotency_key,
                req.account_id,
                new_json,
                req.completed_at.to_rfc3339(),
            ],
        )
        .map_err(|e| StoreError::Backend(format!("sqlite idempotency insert failed: {e}")))?;

        tx.commit()
            .map_err(|e| StoreError::Backend(format!("sqlite commit failed: {e}")))?;
        Ok(acct)
    }

    async fn mark_recovery_needed(
        &self,
        account_id: &str,
        reason: &str,
        updated_at: DateTime<Utc>,
    ) -> StoreResult<()> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|e| StoreError::Backend(format!("sqlite begin tx failed: {e}")))?;

        let existing: Option<String> = tx
            .query_row(
                "SELECT payload_json FROM accounts WHERE account_id = ?1",
                params![account_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| StoreError::Backend(format!("sqlite query failed: {e}")))?;

        let json = existing.ok_or_else(|| StoreError::NotFound {
            account_id: account_id.to_string(),
        })?;
        let mut acct: ConnectedAccount =
            serde_json::from_str(&json).map_err(|e| StoreError::Serialization(e.to_string()))?;
        acct.rotation_state = RotationState::RecoveryNeeded;
        if let Some(ref mut pending) = acct.pending_rotation {
            pending.last_error_reason = Some(reason.to_string());
        } else {
            acct.pending_rotation = Some(RotationMetadata {
                rotation_id: String::new(),
                idempotency_key: String::new(),
                fencing_token: 0,
                started_at: updated_at,
                last_error_reason: Some(reason.to_string()),
            });
        }
        acct.updated_at = updated_at;

        let new_json =
            serde_json::to_string(&acct).map_err(|e| StoreError::Serialization(e.to_string()))?;
        tx.execute(
            "UPDATE accounts SET payload_json = ?1, rotation_state = 'recovery_needed', updated_at = ?2
             WHERE account_id = ?3",
            params![new_json, updated_at.to_rfc3339(), account_id],
        )
        .map_err(|e| StoreError::Backend(format!("sqlite mark_recovery_needed failed: {e}")))?;

        tx.commit()
            .map_err(|e| StoreError::Backend(format!("sqlite commit failed: {e}")))?;
        Ok(())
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
        let conn = self.lock_conn()?;
        let deleted = conn
            .execute(
                "DELETE FROM accounts WHERE account_id = ?1",
                params![account_id],
            )
            .map_err(|e| StoreError::Backend(format!("sqlite delete_account failed: {e}")))?;
        Ok(deleted > 0)
    }
}
