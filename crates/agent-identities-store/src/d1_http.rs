use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use agent_identities_core::{
    AccountStore, AuditEvent, BeginRotationRequest, CommitRotationRequest, ConnectedAccount,
    RotationMetadata, RotationState, SecretString, StoreError, StoreResult,
    UpdateEnvelopesCasRequest, validate_endpoint_url, validate_no_control_chars,
};

/// Default HTTP header inspected for indeterminate write outcomes.
pub const DEFAULT_OUTCOME_HEADER: &str = "x-sql-outcome";

/// Configuration for the vendor-neutral D1-compatible HTTP SQL API store.
#[derive(Clone, Debug)]
pub struct D1HttpConfig {
    pub base_url: String,
    pub database_id: String,
    pub bearer_token: Option<SecretString>,
    pub timeout: Duration,
    pub allow_loopback_http: bool,
    /// Optional HTTP response header indicating indeterminate outcome (value `"unknown"`).
    pub outcome_header: Option<String>,
}

impl D1HttpConfig {
    pub fn new(base_url: impl Into<String>, database_id: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            database_id: database_id.into(),
            bearer_token: None,
            timeout: Duration::from_secs(10),
            allow_loopback_http: false,
            outcome_header: Some(DEFAULT_OUTCOME_HEADER.to_string()),
        }
    }

    pub fn with_bearer_token(mut self, token: SecretString) -> Self {
        self.bearer_token = Some(token);
        self
    }

    pub fn with_loopback_http(mut self, allow: bool) -> Self {
        self.allow_loopback_http = allow;
        self
    }

    pub fn with_outcome_header(mut self, header: impl Into<String>) -> Self {
        self.outcome_header = Some(header.into());
        self
    }
}

/// Validate `database_id` (alphanumeric, `-`, `_`; no `/` or `..`). (L5)
fn validate_database_id(db_id: &str) -> StoreResult<()> {
    validate_no_control_chars("database_id", db_id)
        .map_err(|e| StoreError::Backend(e.to_string()))?;
    if db_id.is_empty()
        || db_id.len() > 128
        || db_id.contains("..")
        || !db_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(StoreError::Backend(
            "database_id must be 1..=128 ASCII alphanumeric, '-', or '_' characters".to_string(),
        ));
    }
    Ok(())
}

#[derive(Debug, Serialize)]
struct D1QueryRequest {
    sql: String,
    params: Vec<Value>,
}

#[derive(Debug, Deserialize)]
struct D1QueryEnvelope {
    #[serde(default)]
    success: bool,
    #[serde(default)]
    result: Vec<D1StatementResult>,
    #[serde(default)]
    errors: Vec<D1ErrorItem>,
}

#[derive(Debug, Deserialize)]
struct D1StatementResult {
    #[serde(default)]
    results: Vec<Value>,
    #[serde(default)]
    meta: D1Meta,
}

#[derive(Debug, Default, Deserialize)]
struct D1Meta {
    #[serde(default)]
    changes: u64,
}

#[derive(Debug, Deserialize)]
struct D1ErrorItem {
    #[serde(default)]
    message: String,
}

/// Vendor-neutral D1-compatible HTTP SQL API [`AccountStore`].
///
/// Sends SQL statements to `POST {base_url}/v1/databases/{database_id}/query` with:
/// - Redirects disabled (`Policy::none()`) (M8)
/// - `Idempotency-Key` header on every write operation
/// - Explicit handling of `502`/`503`/`504`, configurable `outcome_header: unknown`,
///   and transport timeouts returning [`StoreError::InDoubt`] (H9, M9)
#[derive(Clone)]
pub struct D1HttpAccountStore {
    client: reqwest::Client,
    query_url: String,
    bearer_token: Option<SecretString>,
    outcome_header: Option<String>,
}

impl D1HttpAccountStore {
    pub fn new(config: D1HttpConfig) -> StoreResult<Self> {
        let base =
            validate_endpoint_url("d1_base_url", &config.base_url, config.allow_loopback_http)
                .map_err(|e| StoreError::Backend(e.to_string()))?;
        validate_database_id(&config.database_id)?;

        let trimmed = base.as_str().trim_end_matches('/');
        let query_url = format!("{trimmed}/v1/databases/{}/query", config.database_id);
        let client = reqwest::Client::builder()
            .timeout(config.timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| StoreError::Backend(format!("failed to build HTTP client: {e}")))?;

        Ok(Self {
            client,
            query_url,
            bearer_token: config.bearer_token,
            outcome_header: config.outcome_header,
        })
    }

    async fn execute_query(
        &self,
        account_id_for_err: &str,
        sql: &str,
        params: Vec<Value>,
        idempotency_key: Option<&str>,
    ) -> StoreResult<D1StatementResult> {
        let mut req = self.client.post(&self.query_url).json(&D1QueryRequest {
            sql: sql.to_string(),
            params,
        });

        if let Some(ref token) = self.bearer_token {
            req = req.bearer_auth(token.expose_secret());
        }
        if let Some(key) = idempotency_key {
            req = req.header("Idempotency-Key", key);
        }

        let is_write = idempotency_key.is_some();
        let resp = req.send().await.map_err(|e| {
            if is_write {
                StoreError::InDoubt {
                    account_id: account_id_for_err.to_string(),
                    reason: format!("transport failure during write: {e}"),
                }
            } else {
                StoreError::Backend(format!("D1 HTTP request failed: {e}"))
            }
        })?;

        let status = resp.status();
        let outcome_unknown = self
            .outcome_header
            .as_deref()
            .and_then(|hdr| resp.headers().get(hdr))
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.eq_ignore_ascii_case("unknown"));

        let body_text = match resp.text().await {
            Ok(text) => text,
            Err(e) => {
                if is_write {
                    return Err(StoreError::InDoubt {
                        account_id: account_id_for_err.to_string(),
                        reason: format!("truncated response body during write: {e}"),
                    });
                }
                return Err(StoreError::Backend(format!(
                    "failed reading D1 response body: {e}"
                )));
            }
        };

        // M9: Map ANY HTTP 5xx on writes and configured outcome_header=unknown to InDoubt.
        if outcome_unknown
            || (is_write && status.is_server_error())
            || (status == StatusCode::SERVICE_UNAVAILABLE && body_text.contains("in_doubt"))
        {
            return Err(StoreError::InDoubt {
                account_id: account_id_for_err.to_string(),
                reason: format!("HTTP {status} indeterminate outcome"),
            });
        }

        if !status.is_success() {
            return Err(StoreError::Backend(format!(
                "D1 HTTP error status {status}"
            )));
        }

        let envelope: D1QueryEnvelope = serde_json::from_str(&body_text).map_err(|e| {
            if is_write {
                StoreError::InDoubt {
                    account_id: account_id_for_err.to_string(),
                    reason: format!("unparseable D1 write response JSON: {e}"),
                }
            } else {
                StoreError::Serialization(format!("invalid D1 response JSON: {e}"))
            }
        })?;
        if !envelope.success {
            let msg = envelope
                .errors
                .into_iter()
                .map(|e| e.message)
                .collect::<Vec<_>>()
                .join("; ");
            if msg.contains("in_doubt") {
                return Err(StoreError::InDoubt {
                    account_id: account_id_for_err.to_string(),
                    reason: msg,
                });
            }
            return Err(StoreError::Backend(format!("D1 query failed: {msg}")));
        }

        Ok(envelope
            .result
            .into_iter()
            .next()
            .unwrap_or(D1StatementResult {
                results: Vec::new(),
                meta: D1Meta::default(),
            }))
    }
}

#[async_trait]
impl AccountStore for D1HttpAccountStore {
    async fn get_account(&self, account_id: &str) -> StoreResult<Option<ConnectedAccount>> {
        let res = self
            .execute_query(
                account_id,
                "SELECT payload_json FROM accounts WHERE account_id = ?1",
                vec![Value::String(account_id.to_string())],
                None,
            )
            .await?;

        let Some(row) = res.results.into_iter().next() else {
            return Ok(None);
        };
        let payload = row
            .get("payload_json")
            .and_then(Value::as_str)
            .ok_or_else(|| StoreError::Serialization("missing payload_json column".to_string()))?;
        let acct: ConnectedAccount =
            serde_json::from_str(payload).map_err(|e| StoreError::Serialization(e.to_string()))?;
        Ok(Some(acct))
    }

    async fn insert_account(&self, account: &ConnectedAccount) -> StoreResult<()> {
        let json =
            serde_json::to_string(account).map_err(|e| StoreError::Serialization(e.to_string()))?;
        let pending_id = account
            .pending_rotation
            .as_ref()
            .map(|p| Value::String(p.rotation_id.clone()))
            .unwrap_or(Value::Null);
        let idem = format!("insert-{}-{}", account.account_id, Uuid::new_v4());
        let res = self
            .execute_query(
                &account.account_id,
                "INSERT OR IGNORE INTO accounts
                 (account_id, payload_json, token_generation, fencing_token, rotation_state, pending_rotation_id, last_rotation_id, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                vec![
                    Value::String(account.account_id.clone()),
                    Value::String(json),
                    Value::Number(account.token_generation.into()),
                    Value::Number(account.fencing_token.into()),
                    Value::String(account.rotation_state.as_str().to_string()),
                    pending_id,
                    account
                        .last_rotation_id
                        .clone()
                        .map(Value::String)
                        .unwrap_or(Value::Null),
                    Value::String(account.updated_at.to_rfc3339()),
                ],
                Some(&idem),
            )
            .await?;
        if res.meta.changes == 0 {
            return Err(StoreError::AlreadyExists {
                account_id: account.account_id.clone(),
            });
        }
        Ok(())
    }

    async fn upsert_account(&self, account: &ConnectedAccount) -> StoreResult<()> {
        let json =
            serde_json::to_string(account).map_err(|e| StoreError::Serialization(e.to_string()))?;
        let pending_id = account
            .pending_rotation
            .as_ref()
            .map(|p| Value::String(p.rotation_id.clone()))
            .unwrap_or(Value::Null);
        let idem = format!("upsert-{}-{}", account.account_id, Uuid::new_v4());
        // Preserve excluded.token_generation so AEAD AAD stays valid; only advance
        // fencing_token monotonically inside SQL on conflict.
        self.execute_query(
            &account.account_id,
            "INSERT INTO accounts
             (account_id, payload_json, token_generation, fencing_token, rotation_state, pending_rotation_id, last_rotation_id, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(account_id) DO UPDATE SET
                payload_json = json_set(
                    excluded.payload_json,
                    '$.fencing_token', MAX(accounts.fencing_token, excluded.fencing_token) + 1
                ),
                token_generation = excluded.token_generation,
                fencing_token = MAX(accounts.fencing_token, excluded.fencing_token) + 1,
                rotation_state = excluded.rotation_state,
                pending_rotation_id = excluded.pending_rotation_id,
                last_rotation_id = excluded.last_rotation_id,
                updated_at = excluded.updated_at",
            vec![
                Value::String(account.account_id.clone()),
                Value::String(json),
                Value::Number(account.token_generation.into()),
                Value::Number(account.fencing_token.into()),
                Value::String(account.rotation_state.as_str().to_string()),
                pending_id,
                account
                    .last_rotation_id
                    .clone()
                    .map(Value::String)
                    .unwrap_or(Value::Null),
                Value::String(account.updated_at.to_rfc3339()),
            ],
            Some(&idem),
        )
        .await?;
        Ok(())
    }

    async fn begin_rotation(&self, req: &BeginRotationRequest) -> StoreResult<ConnectedAccount> {
        let mut acct =
            self.get_account(&req.account_id)
                .await?
                .ok_or_else(|| StoreError::NotFound {
                    account_id: req.account_id.clone(),
                })?;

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

        let prev_fencing = acct.fencing_token;
        let next_fencing = prev_fencing.saturating_add(1);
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

        let new_json =
            serde_json::to_string(&acct).map_err(|e| StoreError::Serialization(e.to_string()))?;

        let begin_idem = format!("{}-begin", req.idempotency_key);
        let res = self
            .execute_query(
                &req.account_id,
                "UPDATE accounts
                 SET payload_json = ?1, fencing_token = ?2, rotation_state = 'pending_rotation',
                     pending_rotation_id = ?3, updated_at = ?4
                 WHERE account_id = ?5
                   AND token_generation = ?6
                   AND rotation_state = 'active'
                   AND fencing_token = ?7",
                vec![
                    Value::String(new_json),
                    Value::Number(next_fencing.into()),
                    Value::String(req.rotation_id.clone()),
                    Value::String(acct.updated_at.to_rfc3339()),
                    Value::String(req.account_id.clone()),
                    Value::Number(req.expected_generation.into()),
                    Value::Number(prev_fencing.into()),
                ],
                Some(&begin_idem),
            )
            .await?;

        if res.meta.changes != 1 {
            return Err(StoreError::Conflict {
                account_id: req.account_id.clone(),
                reason: "CAS begin_rotation affected 0 rows".to_string(),
            });
        }
        Ok(acct)
    }

    async fn commit_rotation(&self, req: &CommitRotationRequest) -> StoreResult<ConnectedAccount> {
        let mut acct =
            self.get_account(&req.account_id)
                .await?
                .ok_or_else(|| StoreError::NotFound {
                    account_id: req.account_id.clone(),
                })?;

        // M9: Idempotent replay check verifies last_rotation_id so rotation A never claims success after rotation B won.
        if acct.token_generation == req.new_generation
            && acct.rotation_state == RotationState::Active
            && acct.fencing_token == req.expected_fencing_token
            && acct.last_rotation_id.as_deref() == Some(req.rotation_id.as_str())
        {
            return Ok(acct);
        }

        let pending_id = acct
            .pending_rotation
            .as_ref()
            .map(|p| p.rotation_id.as_str());
        if acct.token_generation != req.expected_generation
            || acct.rotation_state != RotationState::PendingRotation
            || acct.fencing_token != req.expected_fencing_token
            || pending_id != Some(req.rotation_id.as_str())
        {
            return Err(StoreError::Conflict {
                account_id: req.account_id.clone(),
                reason: format!(
                    "expected PendingRotation gen={}, fencing={}, rotation_id={}",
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

        let res = self
            .execute_query(
                &req.account_id,
                "UPDATE accounts
                 SET payload_json = ?1, token_generation = ?2, rotation_state = 'active',
                     pending_rotation_id = NULL, last_rotation_id = ?3, updated_at = ?4
                 WHERE account_id = ?5
                   AND token_generation = ?6
                   AND rotation_state = 'pending_rotation'
                   AND pending_rotation_id = ?7
                   AND fencing_token = ?8",
                vec![
                    Value::String(new_json),
                    Value::Number(acct.token_generation.into()),
                    Value::String(req.rotation_id.clone()),
                    Value::String(acct.updated_at.to_rfc3339()),
                    Value::String(req.account_id.clone()),
                    Value::Number(req.expected_generation.into()),
                    Value::String(req.rotation_id.clone()),
                    Value::Number(req.expected_fencing_token.into()),
                ],
                Some(&req.idempotency_key),
            )
            .await?;

        if res.meta.changes != 1 {
            return Err(StoreError::Conflict {
                account_id: req.account_id.clone(),
                reason: "CAS commit_rotation affected 0 rows".to_string(),
            });
        }
        Ok(acct)
    }

    async fn mark_recovery_needed(
        &self,
        account_id: &str,
        expected_generation: u64,
        expected_rotation_id: &str,
        reason: &str,
        updated_at: DateTime<Utc>,
    ) -> StoreResult<bool> {
        let Some(mut acct) = self.get_account(account_id).await? else {
            return Ok(false);
        };
        let matches = acct.token_generation == expected_generation
            && acct.rotation_state == RotationState::PendingRotation
            && acct
                .pending_rotation
                .as_ref()
                .is_some_and(|p| p.rotation_id == expected_rotation_id);
        if !matches {
            return Ok(false);
        }

        acct.rotation_state = RotationState::RecoveryNeeded;
        if let Some(ref mut pending) = acct.pending_rotation {
            pending.last_error_reason = Some(reason.to_string());
        }
        acct.updated_at = updated_at;

        let new_json =
            serde_json::to_string(&acct).map_err(|e| StoreError::Serialization(e.to_string()))?;
        let idem = format!("recovery-{account_id}-{}", Uuid::new_v4());

        // H7: Conditional UPDATE guarded by generation, rotation_state, and pending_rotation_id.
        let res = self
            .execute_query(
                account_id,
                "UPDATE accounts
                 SET payload_json = ?1, rotation_state = 'recovery_needed', updated_at = ?2
                 WHERE account_id = ?3
                   AND token_generation = ?4
                   AND rotation_state = 'pending_rotation'
                   AND pending_rotation_id = ?5",
                vec![
                    Value::String(new_json),
                    Value::String(updated_at.to_rfc3339()),
                    Value::String(account_id.to_string()),
                    Value::Number(expected_generation.into()),
                    Value::String(expected_rotation_id.to_string()),
                ],
                Some(&idem),
            )
            .await?;
        Ok(res.meta.changes == 1)
    }

    async fn update_envelopes_cas(&self, req: &UpdateEnvelopesCasRequest) -> StoreResult<()> {
        let mut acct =
            self.get_account(&req.account_id)
                .await?
                .ok_or_else(|| StoreError::NotFound {
                    account_id: req.account_id.clone(),
                })?;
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
                reason: "concurrent modification during keyring rotation".to_string(),
            });
        }

        acct.encrypted_access_token = req.encrypted_access_token.clone();
        acct.encrypted_refresh_token = req.encrypted_refresh_token.clone();
        acct.encrypted_client_secret = req.encrypted_client_secret.clone();
        acct.encrypted_cookie_header = req.encrypted_cookie_header.clone();
        acct.encrypted_csrf_token = req.encrypted_csrf_token.clone();
        acct.updated_at = req.updated_at;

        let new_json =
            serde_json::to_string(&acct).map_err(|e| StoreError::Serialization(e.to_string()))?;
        let idem = format!("rekey-{}-{}", req.account_id, Uuid::new_v4());
        let pending_param = req
            .expected_pending_rotation_id
            .clone()
            .map(Value::String)
            .unwrap_or(Value::Null);

        let res = self
            .execute_query(
                &req.account_id,
                "UPDATE accounts SET payload_json = ?1, updated_at = ?2
                 WHERE account_id = ?3
                   AND token_generation = ?4
                   AND fencing_token = ?5
                   AND rotation_state = ?6
                   AND (pending_rotation_id IS ?7)",
                vec![
                    Value::String(new_json),
                    Value::String(req.updated_at.to_rfc3339()),
                    Value::String(req.account_id.clone()),
                    Value::Number(req.expected_generation.into()),
                    Value::Number(req.expected_fencing_token.into()),
                    Value::String(req.expected_rotation_state.as_str().to_string()),
                    pending_param,
                ],
                Some(&idem),
            )
            .await?;
        if res.meta.changes != 1 {
            return Err(StoreError::Conflict {
                account_id: req.account_id.clone(),
                reason: "CAS update_envelopes affected 0 rows".to_string(),
            });
        }
        Ok(())
    }

    async fn revoke_account(
        &self,
        account_id: &str,
        updated_at: DateTime<Utc>,
    ) -> StoreResult<ConnectedAccount> {
        let mut acct = self
            .get_account(account_id)
            .await?
            .ok_or_else(|| StoreError::NotFound {
                account_id: account_id.to_string(),
            })?;
        acct.rotation_state = RotationState::Revoked;
        acct.fencing_token = acct.fencing_token.saturating_add(1);
        acct.encrypted_access_token = None;
        acct.encrypted_refresh_token = None;
        acct.encrypted_client_secret = None;
        acct.encrypted_cookie_header = None;
        acct.encrypted_csrf_token = None;
        acct.pending_rotation = None;
        acct.updated_at = updated_at;

        let new_json =
            serde_json::to_string(&acct).map_err(|e| StoreError::Serialization(e.to_string()))?;
        let idem = format!("revoke-{account_id}-{}", Uuid::new_v4());
        self.execute_query(
            account_id,
            "UPDATE accounts
             SET payload_json = ?1, fencing_token = ?2, rotation_state = 'revoked',
                 pending_rotation_id = NULL, updated_at = ?3
             WHERE account_id = ?4",
            vec![
                Value::String(new_json),
                Value::Number(acct.fencing_token.into()),
                Value::String(updated_at.to_rfc3339()),
                Value::String(account_id.to_string()),
            ],
            Some(&idem),
        )
        .await?;
        Ok(acct)
    }

    async fn record_audit_event(&self, event: &AuditEvent) -> StoreResult<()> {
        let idem = format!("audit-{}", event.event_id);
        self.execute_query(
            &event.account_id,
            "INSERT INTO audit_events (event_id, account_id, event_type, detail, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            vec![
                Value::String(event.event_id.clone()),
                Value::String(event.account_id.clone()),
                Value::String(event.event_type.clone()),
                Value::String(event.detail.clone()),
                Value::String(event.created_at.to_rfc3339()),
            ],
            Some(&idem),
        )
        .await?;
        Ok(())
    }

    async fn list_accounts(&self) -> StoreResult<Vec<ConnectedAccount>> {
        let res = self
            .execute_query(
                "*",
                "SELECT payload_json FROM accounts ORDER BY account_id ASC",
                vec![],
                None,
            )
            .await?;
        let mut out = Vec::with_capacity(res.results.len());
        for row in res.results {
            let payload = row
                .get("payload_json")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    StoreError::Serialization("missing payload_json column".to_string())
                })?;
            let acct: ConnectedAccount = serde_json::from_str(payload)
                .map_err(|e| StoreError::Serialization(e.to_string()))?;
            out.push(acct);
        }
        Ok(out)
    }

    async fn delete_account(&self, account_id: &str) -> StoreResult<bool> {
        // M9: Fresh UUID idempotency key per delete call.
        let idem = format!("delete-{account_id}-{}", Uuid::new_v4());
        let res = self
            .execute_query(
                account_id,
                "DELETE FROM accounts WHERE account_id = ?1",
                vec![Value::String(account_id.to_string())],
                Some(&idem),
            )
            .await?;
        Ok(res.meta.changes > 0)
    }
}
