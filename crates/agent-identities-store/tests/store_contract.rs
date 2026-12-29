use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, Ordering};

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::post;
use axum::{Json, Router};
use chrono::Utc;
use rusqlite::{Connection, params_from_iter, types::Value as SqlValue};
use serde_json::{Map, Value, json};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

use agent_identities_core::{
    AccountStore, AuthScheme, BeginRotationRequest, CommitRotationRequest, ConnectedAccount,
    CustodyMode, EnvelopeKeyring, RotationState, StoreError, UpdateEnvelopesCasRequest,
};
use agent_identities_store::{D1HttpAccountStore, D1HttpConfig, SqliteAccountStore};

const MOCK_D1_SCHEMA: &str = r#"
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

CREATE TABLE IF NOT EXISTS audit_events (
    event_id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    detail TEXT NOT NULL,
    created_at TEXT NOT NULL
);
"#;

fn sample_account(keyring: &EnvelopeKeyring, id: &str) -> ConnectedAccount {
    let now = Utc::now();
    ConnectedAccount {
        account_id: id.to_string(),
        provider: "example".to_string(),
        display_name: "Test Account".to_string(),
        scheme: AuthScheme::OAuth2Rotating,
        custody_mode: CustodyMode::ProxyOnly,
        rotation_state: RotationState::Active,
        token_generation: 1,
        fencing_token: 0,
        allowed_upstreams: vec!["https://api.example.com".to_string()],
        granted_scopes: vec!["read".to_string()],
        metadata: BTreeMap::new(),
        token_endpoint: Some("https://auth.example.com/token".to_string()),
        client_id: Some("client-1".to_string()),
        encrypted_access_token: Some(keyring.encrypt_str(id, "access_token", 1, "acc-1").unwrap()),
        encrypted_refresh_token: Some(
            keyring
                .encrypt_str(id, "refresh_token", 1, "ref-1")
                .unwrap(),
        ),
        encrypted_client_secret: Some(
            keyring
                .encrypt_str(id, "client_secret", 1, "client-sec-1")
                .unwrap(),
        ),
        encrypted_cookie_header: None,
        encrypted_csrf_token: None,
        access_token_expires_at: Some(now + chrono::Duration::minutes(10)),
        pending_rotation: None,
        last_rotation_id: None,
        created_at: now,
        updated_at: now,
    }
}

async fn run_contract_suite(store: &dyn AccountStore) {
    let keyring = EnvelopeKeyring::generate("k1").unwrap();
    let acct = sample_account(&keyring, "acct-contract");

    // Insert & duplicate reject (M6)
    store.insert_account(&acct).await.unwrap();
    let dup = store.insert_account(&acct).await.unwrap_err();
    assert!(matches!(dup, StoreError::AlreadyExists { .. }));

    let loaded = store.get_account("acct-contract").await.unwrap().unwrap();
    assert_eq!(loaded.account_id, "acct-contract");
    assert_eq!(loaded.token_generation, 1);

    // List
    let all = store.list_accounts().await.unwrap();
    assert_eq!(all.len(), 1);

    // Begin rotation (store allocates monotonic fencing_token, H6)
    let started_at = Utc::now();
    let pending = store
        .begin_rotation(&BeginRotationRequest {
            account_id: "acct-contract".to_string(),
            expected_generation: 1,
            rotation_id: "rot-1".to_string(),
            idempotency_key: "idem-rot-1".to_string(),
            started_at,
        })
        .await
        .unwrap();
    assert_eq!(pending.rotation_state, RotationState::PendingRotation);
    assert_eq!(pending.fencing_token, 1);

    // Second concurrent begin must conflict
    let conflict = store
        .begin_rotation(&BeginRotationRequest {
            account_id: "acct-contract".to_string(),
            expected_generation: 1,
            rotation_id: "rot-2".to_string(),
            idempotency_key: "idem-rot-2".to_string(),
            started_at: Utc::now(),
        })
        .await
        .unwrap_err();
    assert!(matches!(conflict, StoreError::Conflict { .. }));

    // Commit with wrong fencing_token must conflict (H6)
    let wrong_fencing = store
        .commit_rotation(&CommitRotationRequest {
            account_id: "acct-contract".to_string(),
            expected_generation: 1,
            new_generation: 2,
            rotation_id: "rot-1".to_string(),
            idempotency_key: "idem-rot-1".to_string(),
            expected_fencing_token: 999,
            encrypted_access_token: keyring
                .encrypt_str("acct-contract", "access_token", 2, "acc-2")
                .unwrap(),
            encrypted_refresh_token: Some(
                keyring
                    .encrypt_str("acct-contract", "refresh_token", 2, "ref-2")
                    .unwrap(),
            ),
            encrypted_client_secret: Some(
                keyring
                    .encrypt_str("acct-contract", "client_secret", 2, "client-sec-1")
                    .unwrap(),
            ),
            encrypted_cookie_header: None,
            encrypted_csrf_token: None,
            access_token_expires_at: None,
            completed_at: Utc::now(),
        })
        .await
        .unwrap_err();
    assert!(matches!(wrong_fencing, StoreError::Conflict { .. }));

    // Commit with matching fencing_token & rotation_id succeeds and persists retained envelope
    let commit_req = CommitRotationRequest {
        account_id: "acct-contract".to_string(),
        expected_generation: 1,
        new_generation: 2,
        rotation_id: "rot-1".to_string(),
        idempotency_key: "idem-rot-1".to_string(),
        expected_fencing_token: pending.fencing_token,
        encrypted_access_token: keyring
            .encrypt_str("acct-contract", "access_token", 2, "acc-2")
            .unwrap(),
        encrypted_refresh_token: Some(
            keyring
                .encrypt_str("acct-contract", "refresh_token", 2, "ref-2")
                .unwrap(),
        ),
        encrypted_client_secret: Some(
            keyring
                .encrypt_str("acct-contract", "client_secret", 2, "client-sec-1")
                .unwrap(),
        ),
        encrypted_cookie_header: None,
        encrypted_csrf_token: None,
        access_token_expires_at: None,
        completed_at: Utc::now(),
    };
    let committed = store.commit_rotation(&commit_req).await.unwrap();
    assert_eq!(committed.token_generation, 2);
    assert_eq!(committed.rotation_state, RotationState::Active);
    assert_eq!(committed.last_rotation_id.as_deref(), Some("rot-1"));
    let dec_secret = keyring
        .decrypt_str(
            "acct-contract",
            "client_secret",
            2,
            committed.encrypted_client_secret.as_ref().unwrap(),
        )
        .unwrap();
    assert_eq!(dec_secret.as_str(), "client-sec-1");

    // Idempotent replay with matching rotation_id succeeds (H8/M9)
    let replayed = store.commit_rotation(&commit_req).await.unwrap();
    assert_eq!(replayed.token_generation, 2);

    // Replay with mismatched rotation_id MUST conflict (Medium #3)
    let mut wrong_rot_replay = commit_req.clone();
    wrong_rot_replay.rotation_id = "rot-other".to_string();
    let mismatch_err = store.commit_rotation(&wrong_rot_replay).await.unwrap_err();
    assert!(matches!(mismatch_err, StoreError::Conflict { .. }));

    // Upsert conflict (simulating --force with envelopes encrypted at caller's token_generation)
    // must preserve token_generation AAD, bump fencing_token, allow decrypt/rotate/keyring rotate,
    // and reject stale update_envelopes_cas with the old fencing_token.
    let mut overwrite = sample_account(&keyring, "acct-contract");
    overwrite.token_generation = 3;
    overwrite.fencing_token = 0;
    overwrite.encrypted_access_token = Some(
        keyring
            .encrypt_str("acct-contract", "access_token", 3, "acc-3")
            .unwrap(),
    );
    overwrite.encrypted_refresh_token = Some(
        keyring
            .encrypt_str("acct-contract", "refresh_token", 3, "ref-3")
            .unwrap(),
    );
    overwrite.encrypted_client_secret = Some(
        keyring
            .encrypt_str("acct-contract", "client_secret", 3, "client-sec-3")
            .unwrap(),
    );
    store.upsert_account(&overwrite).await.unwrap();
    let after_upsert = store.get_account("acct-contract").await.unwrap().unwrap();
    assert_eq!(after_upsert.token_generation, 3);
    assert!(
        after_upsert.fencing_token > committed.fencing_token,
        "expected fencing_token > {} after conflict upsert, got {}",
        committed.fencing_token,
        after_upsert.fencing_token
    );

    // Every encrypted field must decrypt cleanly with the preserved token_generation AAD.
    assert_eq!(
        keyring
            .decrypt_str(
                "acct-contract",
                "access_token",
                after_upsert.token_generation,
                after_upsert.encrypted_access_token.as_ref().unwrap()
            )
            .unwrap()
            .as_str(),
        "acc-3"
    );
    assert_eq!(
        keyring
            .decrypt_str(
                "acct-contract",
                "refresh_token",
                after_upsert.token_generation,
                after_upsert.encrypted_refresh_token.as_ref().unwrap()
            )
            .unwrap()
            .as_str(),
        "ref-3"
    );
    assert_eq!(
        keyring
            .decrypt_str(
                "acct-contract",
                "client_secret",
                after_upsert.token_generation,
                after_upsert.encrypted_client_secret.as_ref().unwrap()
            )
            .unwrap()
            .as_str(),
        "client-sec-3"
    );

    // Rotate gen 3 -> 4 cleanly after conflicting upsert.
    let pending_3 = store
        .begin_rotation(&BeginRotationRequest {
            account_id: "acct-contract".to_string(),
            expected_generation: 3,
            rotation_id: "rot-3".to_string(),
            idempotency_key: "idem-rot-3".to_string(),
            started_at: Utc::now(),
        })
        .await
        .unwrap();
    let rotated_4 = store
        .commit_rotation(&CommitRotationRequest {
            account_id: "acct-contract".to_string(),
            expected_generation: 3,
            new_generation: 4,
            rotation_id: "rot-3".to_string(),
            idempotency_key: "idem-rot-3".to_string(),
            expected_fencing_token: pending_3.fencing_token,
            encrypted_access_token: keyring
                .encrypt_str("acct-contract", "access_token", 4, "acc-4")
                .unwrap(),
            encrypted_refresh_token: Some(
                keyring
                    .encrypt_str("acct-contract", "refresh_token", 4, "ref-4")
                    .unwrap(),
            ),
            encrypted_client_secret: Some(
                keyring
                    .encrypt_str("acct-contract", "client_secret", 4, "client-sec-3")
                    .unwrap(),
            ),
            encrypted_cookie_header: None,
            encrypted_csrf_token: None,
            access_token_expires_at: None,
            completed_at: Utc::now(),
        })
        .await
        .unwrap();
    assert_eq!(rotated_4.token_generation, 4);

    // Keyring rotate (k1 -> k2) must re-encrypt and decrypt every field cleanly.
    let mut kr_with_k2 = keyring;
    let k2_material = agent_identities_core::KeyMaterial::generate();
    kr_with_k2.insert_key("k2", k2_material).unwrap();
    kr_with_k2.set_active_kid("k2").unwrap();
    let (new_acc, _) = kr_with_k2
        .reencrypt(
            "acct-contract",
            "access_token",
            4,
            rotated_4.encrypted_access_token.as_ref().unwrap(),
        )
        .unwrap();
    let (new_ref, _) = kr_with_k2
        .reencrypt(
            "acct-contract",
            "refresh_token",
            4,
            rotated_4.encrypted_refresh_token.as_ref().unwrap(),
        )
        .unwrap();
    let (new_sec, _) = kr_with_k2
        .reencrypt(
            "acct-contract",
            "client_secret",
            4,
            rotated_4.encrypted_client_secret.as_ref().unwrap(),
        )
        .unwrap();
    store
        .update_envelopes_cas(&UpdateEnvelopesCasRequest {
            account_id: "acct-contract".to_string(),
            expected_generation: 4,
            expected_fencing_token: rotated_4.fencing_token,
            expected_rotation_state: RotationState::Active,
            expected_pending_rotation_id: None,
            encrypted_access_token: Some(new_acc),
            encrypted_refresh_token: Some(new_ref),
            encrypted_client_secret: Some(new_sec),
            encrypted_cookie_header: None,
            encrypted_csrf_token: None,
            updated_at: Utc::now(),
        })
        .await
        .unwrap();
    let rekeyed = store.get_account("acct-contract").await.unwrap().unwrap();
    assert_eq!(
        kr_with_k2
            .decrypt_str(
                "acct-contract",
                "access_token",
                4,
                rekeyed.encrypted_access_token.as_ref().unwrap()
            )
            .unwrap()
            .as_str(),
        "acc-4"
    );
    assert_eq!(
        kr_with_k2
            .decrypt_str(
                "acct-contract",
                "refresh_token",
                4,
                rekeyed.encrypted_refresh_token.as_ref().unwrap()
            )
            .unwrap()
            .as_str(),
        "ref-4"
    );
    assert_eq!(
        kr_with_k2
            .decrypt_str(
                "acct-contract",
                "client_secret",
                4,
                rekeyed.encrypted_client_secret.as_ref().unwrap()
            )
            .unwrap()
            .as_str(),
        "client-sec-3"
    );

    // CAS envelope update with stale generation OR stale fencing_token must fail (H7)
    let stale_rekey = store
        .update_envelopes_cas(&UpdateEnvelopesCasRequest {
            account_id: "acct-contract".to_string(),
            expected_generation: 4,
            expected_fencing_token: committed.fencing_token,
            expected_rotation_state: RotationState::Active,
            expected_pending_rotation_id: None,
            encrypted_access_token: None,
            encrypted_refresh_token: None,
            encrypted_client_secret: None,
            encrypted_cookie_header: None,
            encrypted_csrf_token: None,
            updated_at: Utc::now(),
        })
        .await
        .unwrap_err();
    assert!(matches!(stale_rekey, StoreError::Conflict { .. }));

    // Conditional mark_recovery_needed does NOT clobber Active account (H7)
    let marked = store
        .mark_recovery_needed("acct-contract", 1, "rot-1", "stale error", Utc::now())
        .await
        .unwrap();
    assert!(!marked);
    let still_active = store.get_account("acct-contract").await.unwrap().unwrap();
    assert_eq!(still_active.rotation_state, RotationState::Active);

    // Revoke wipes secrets
    let revoked = store
        .revoke_account("acct-contract", Utc::now())
        .await
        .unwrap();
    assert_eq!(revoked.rotation_state, RotationState::Revoked);
    assert!(revoked.encrypted_refresh_token.is_none());

    // Delete
    assert!(store.delete_account("acct-contract").await.unwrap());
    assert!(store.get_account("acct-contract").await.unwrap().is_none());
}

/// Real SQLite-backed mock D1 HTTP server that executes the exact SQL & CAS clauses
/// emitted by `D1HttpAccountStore`.
#[derive(Clone)]
struct MockD1State {
    conn: Arc<Mutex<Connection>>,
    seen_idempotency_keys: Arc<Mutex<Vec<String>>>,
    /// 0 = normal, 500 = return HTTP 500, 503 = return 503 in_doubt, 299 = return truncated 200 JSON.
    fault_mode: Arc<AtomicU16>,
}

fn json_to_sql(v: &Value) -> SqlValue {
    match v {
        Value::Null => SqlValue::Null,
        Value::Bool(b) => SqlValue::Integer(i64::from(*b)),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                SqlValue::Integer(i)
            } else if let Some(u) = n.as_u64() {
                SqlValue::Integer(u as i64)
            } else {
                SqlValue::Real(n.as_f64().unwrap_or(0.0))
            }
        }
        Value::String(s) => SqlValue::Text(s.clone()),
        other => SqlValue::Text(other.to_string()),
    }
}

fn sql_to_json(v: rusqlite::types::ValueRef<'_>) -> Value {
    match v {
        rusqlite::types::ValueRef::Null => Value::Null,
        rusqlite::types::ValueRef::Integer(i) => json!(i),
        rusqlite::types::ValueRef::Real(f) => json!(f),
        rusqlite::types::ValueRef::Text(bytes) => {
            Value::String(String::from_utf8_lossy(bytes).to_string())
        }
        rusqlite::types::ValueRef::Blob(_) => Value::Null,
    }
}

async fn mock_d1_query(
    State(state): State<MockD1State>,
    Path(_db_id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    let sql = body.get("sql").and_then(Value::as_str).unwrap_or("");
    let upper = sql.trim_start().to_ascii_uppercase();
    let is_write = !upper.starts_with("SELECT");

    if let Some(key) = headers.get("Idempotency-Key").and_then(|v| v.to_str().ok()) {
        state
            .seen_idempotency_keys
            .lock()
            .await
            .push(key.to_string());
    }

    if is_write {
        match state.fault_mode.load(Ordering::SeqCst) {
            503 => {
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    [("x-sql-outcome", "unknown")],
                    Json(json!({
                        "success": false,
                        "errors": [{ "message": "in_doubt: write outcome unknown" }]
                    })),
                )
                    .into_response();
            }
            500 => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({
                        "success": false,
                        "errors": [{ "message": "internal server error" }]
                    })),
                )
                    .into_response();
            }
            299 => {
                return (StatusCode::OK, "{\"success\":true,\"result\":[{\"res").into_response();
            }
            _ => {}
        }
    }

    let sql_params: Vec<SqlValue> = body
        .get("params")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().map(json_to_sql).collect())
        .unwrap_or_default();

    let conn = state.conn.lock().await;
    if upper.starts_with("SELECT") {
        let mut stmt = match conn.prepare(sql) {
            Ok(s) => s,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "success": false, "errors": [{ "message": e.to_string() }] })),
                )
                    .into_response();
            }
        };
        let col_names: Vec<String> = stmt.column_names().iter().map(|s| s.to_string()).collect();
        let rows_iter = stmt
            .query_map(params_from_iter(sql_params), |row| {
                let mut map = Map::new();
                for (idx, name) in col_names.iter().enumerate() {
                    map.insert(name.clone(), sql_to_json(row.get_ref(idx)?));
                }
                Ok(Value::Object(map))
            })
            .unwrap();
        let rows: Vec<Value> = rows_iter.map(Result::unwrap).collect();
        return (
            StatusCode::OK,
            [("x-sql-outcome", "committed")],
            Json(json!({
                "success": true,
                "result": [{ "results": rows, "meta": { "changes": 0 } }]
            })),
        )
            .into_response();
    }

    match conn.execute(sql, params_from_iter(sql_params)) {
        Ok(changes) => (
            StatusCode::OK,
            [("x-sql-outcome", "committed")],
            Json(json!({
                "success": true,
                "result": [{ "results": [], "meta": { "changes": changes } }]
            })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "success": false, "errors": [{ "message": e.to_string() }] })),
        )
            .into_response(),
    }
}

async fn start_mock_d1() -> (String, MockD1State) {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch(MOCK_D1_SCHEMA).unwrap();
    let state = MockD1State {
        conn: Arc::new(Mutex::new(conn)),
        seen_idempotency_keys: Arc::new(Mutex::new(Vec::new())),
        fault_mode: Arc::new(AtomicU16::new(0)),
    };
    let app = Router::new()
        .route("/v1/databases/{db_id}/query", post(mock_d1_query))
        .with_state(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}"), state)
}

#[tokio::test]
async fn sqlite_store_passes_contract_suite() {
    let store = SqliteAccountStore::open_in_memory().unwrap();
    run_contract_suite(&store).await;
}

#[tokio::test]
async fn d1_http_store_passes_contract_suite_and_propagates_idempotency_and_in_doubt() {
    let (base_url, mock) = start_mock_d1().await;
    // Reject invalid database_id (L5)
    assert!(
        D1HttpAccountStore::new(
            D1HttpConfig::new(base_url.clone(), "../evil").with_loopback_http(true)
        )
        .is_err()
    );

    let store =
        D1HttpAccountStore::new(D1HttpConfig::new(base_url, "test-db").with_loopback_http(true))
            .unwrap();

    run_contract_suite(&store).await;

    let keys = mock.seen_idempotency_keys.lock().await.clone();
    assert!(keys.iter().any(|k| k == "idem-rot-1"));
    assert!(keys.iter().any(|k| k == "idem-rot-1-begin"));

    let keyring = EnvelopeKeyring::generate("k1").unwrap();
    let acct = sample_account(&keyring, "acct-indoubt");
    store.insert_account(&acct).await.unwrap();

    // 503 with x-sql-outcome: unknown -> InDoubt
    // 500 on write -> InDoubt (Medium #5)
    // Truncated 200 JSON on write -> InDoubt (Medium #5)
    for mode in [503u16, 500u16, 299u16] {
        mock.fault_mode.store(mode, Ordering::SeqCst);
        let err = store
            .begin_rotation(&BeginRotationRequest {
                account_id: "acct-indoubt".to_string(),
                expected_generation: 1,
                rotation_id: format!("rot-indoubt-{mode}"),
                idempotency_key: format!("idem-indoubt-{mode}"),
                started_at: Utc::now(),
            })
            .await
            .unwrap_err();
        assert!(
            matches!(err, StoreError::InDoubt { .. }),
            "expected InDoubt for fault mode {mode}, got {err:?}"
        );
    }
}
