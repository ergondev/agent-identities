use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use agent_identities_core::{
    AccountStore, AuditEvent, BeginRotationRequest, CommitRotationRequest, ConnectedAccount,
    RotationMetadata, RotationState, SecretString, StoreError, StoreResult, validate_endpoint_url,
};

/// Configuration for the vendor-neutral D1-compatible HTTP SQL API store.
#[derive(Clone, Debug)]
pub struct D1HttpConfig {
    pub base_url: String,
    pub database_id: String,
    pub bearer_token: Option<SecretString>,
    pub timeout: Duration,
    pub allow_loopback_http: bool,
}

impl D1HttpConfig {
    pub fn new(base_url: impl Into<String>, database_id: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            database_id: database_id.into(),
            bearer_token: None,
            timeout: Duration::from_secs(10),
            allow_loopback_http: false,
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
/// - `Idempotency-Key` header on every write operation
/// - Explicit handling of `503` `in_doubt`, `x-hoard-outcome: unknown`, and transport timeouts
///   returning [`StoreError::InDoubt`] so callers fail closed and mark `RecoveryNeeded`
#[derive(Clone)]
pub struct D1HttpAccountStore {
    client: reqwest::Client,
    query_url: String,
    bearer_token: Option<SecretString>,
}

impl D1HttpAccountStore {
    pub fn new(config: D1HttpConfig) -> StoreResult<Self> {
        let base =
            validate_endpoint_url("d1_base_url", &config.base_url, config.allow_loopback_http)
                .map_err(|e| StoreError::Backend(e.to_string()))?;

        let trimmed = base.as_str().trim_end_matches('/');
        let query_url = format!("{trimmed}/v1/databases/{}/query", config.database_id);
        let client = reqwest::Client::builder()
            .timeout(config.timeout)
            .build()
            .map_err(|e| StoreError::Backend(format!("failed to build HTTP client: {e}")))?;

        Ok(Self {
            client,
            query_url,
            bearer_token: config.bearer_token,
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
            if is_write && (e.is_timeout() || e.is_request() || e.is_body()) {
                StoreError::InDoubt {
                    account_id: account_id_for_err.to_string(),
                    reason: format!("transport failure during write: {e}"),
                }
            } else {
                StoreError::Backend(format!("D1 HTTP request failed: {e}"))
            }
        })?;

        let status = resp.status();
        let outcome_unknown = resp
            .headers()
            .get("x-hoard-outcome")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.eq_ignore_ascii_case("unknown"));

        let body_text = resp.text().await.unwrap_or_else(|_| String::new());

        if outcome_unknown
            || (status == StatusCode::SERVICE_UNAVAILABLE
                && (is_write || body_text.contains("in_doubt")))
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

        let envelope: D1QueryEnvelope = serde_json::from_str(&body_text)
            .map_err(|e| StoreError::Serialization(format!("invalid D1 response JSON: {e}")))?;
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

    async fn upsert_account(&self, account: &ConnectedAccount) -> StoreResult<()> {
        let json =
            serde_json::to_string(account).map_err(|e| StoreError::Serialization(e.to_string()))?;
        let idem = format!(
            "upsert-{}-{}",
            account.account_id,
            account.updated_at.timestamp_nanos_opt().unwrap_or(0)
        );
        self.execute_query(
            &account.account_id,
            "INSERT INTO accounts (account_id, payload_json, token_generation, rotation_state, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(account_id) DO UPDATE SET
                payload_json = excluded.payload_json,
                token_generation = excluded.token_generation,
                rotation_state = excluded.rotation_state,
                updated_at = excluded.updated_at",
            vec![
                Value::String(account.account_id.clone()),
                Value::String(json),
                Value::Number(account.token_generation.into()),
                Value::String(account.rotation_state.as_str().to_string()),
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

        let begin_idem = format!("{}-begin", req.idempotency_key);
        let res = self
            .execute_query(
                &req.account_id,
                "UPDATE accounts SET payload_json = ?1, rotation_state = 'pending_rotation', updated_at = ?2
                 WHERE account_id = ?3 AND token_generation = ?4 AND rotation_state = 'active'",
                vec![
                    Value::String(new_json),
                    Value::String(acct.updated_at.to_rfc3339()),
                    Value::String(req.account_id.clone()),
                    Value::Number(req.expected_generation.into()),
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

        let res = self
            .execute_query(
                &req.account_id,
                "UPDATE accounts
                 SET payload_json = ?1, token_generation = ?2, rotation_state = 'active', updated_at = ?3
                 WHERE account_id = ?4 AND token_generation = ?5 AND rotation_state = 'pending_rotation'",
                vec![
                    Value::String(new_json),
                    Value::Number(acct.token_generation.into()),
                    Value::String(acct.updated_at.to_rfc3339()),
                    Value::String(req.account_id.clone()),
                    Value::Number(req.expected_generation.into()),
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
        reason: &str,
        updated_at: DateTime<Utc>,
    ) -> StoreResult<()> {
        let mut acct = self
            .get_account(account_id)
            .await?
            .ok_or_else(|| StoreError::NotFound {
                account_id: account_id.to_string(),
            })?;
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
        let idem = format!(
            "recovery-{account_id}-{}",
            updated_at.timestamp_nanos_opt().unwrap_or(0)
        );

        self.execute_query(
            account_id,
            "UPDATE accounts SET payload_json = ?1, rotation_state = 'recovery_needed', updated_at = ?2
             WHERE account_id = ?3",
            vec![
                Value::String(new_json),
                Value::String(updated_at.to_rfc3339()),
                Value::String(account_id.to_string()),
            ],
            Some(&idem),
        )
        .await?;
        Ok(())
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
        let idem = format!("delete-{account_id}");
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
