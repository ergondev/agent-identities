use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::post;
use axum::{Json, Router};
use chrono::Utc;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

use agent_identities_core::{
    AccountStore, AuthScheme, BeginRotationRequest, CommitRotationRequest, ConnectedAccount,
    CustodyMode, EnvelopeKeyring, RotationState, StoreError,
};
use agent_identities_store::{D1HttpAccountStore, D1HttpConfig, SqliteAccountStore};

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
        allowed_upstreams: vec!["https://api.example.com".to_string()],
        metadata: BTreeMap::new(),
        token_endpoint: Some("https://auth.example.com/token".to_string()),
        client_id: Some("client-1".to_string()),
        encrypted_access_token: Some(keyring.encrypt_str(id, "access_token", 1, "acc-1").unwrap()),
        encrypted_refresh_token: Some(
            keyring
                .encrypt_str(id, "refresh_token", 1, "ref-1")
                .unwrap(),
        ),
        encrypted_client_secret: None,
        encrypted_cookie_header: None,
        encrypted_csrf_token: None,
        access_token_expires_at: None,
        pending_rotation: None,
        created_at: now,
        updated_at: now,
    }
}

async fn run_contract_suite(store: &dyn AccountStore) {
    let keyring = EnvelopeKeyring::generate("k1").unwrap();
    let acct = sample_account(&keyring, "acct-contract");

    // Insert & read
    store.upsert_account(&acct).await.unwrap();
    let loaded = store.get_account("acct-contract").await.unwrap().unwrap();
    assert_eq!(loaded.account_id, "acct-contract");
    assert_eq!(loaded.token_generation, 1);

    // List
    let all = store.list_accounts().await.unwrap();
    assert_eq!(all.len(), 1);

    // Begin rotation (CAS)
    let started_at = Utc::now();
    let pending = store
        .begin_rotation(&BeginRotationRequest {
            account_id: "acct-contract".to_string(),
            expected_generation: 1,
            rotation_id: "rot-1".to_string(),
            idempotency_key: "idem-rot-1".to_string(),
            fencing_token: 42,
            started_at,
        })
        .await
        .unwrap();
    assert_eq!(pending.rotation_state, RotationState::PendingRotation);

    // Second concurrent begin must conflict
    let conflict = store
        .begin_rotation(&BeginRotationRequest {
            account_id: "acct-contract".to_string(),
            expected_generation: 1,
            rotation_id: "rot-2".to_string(),
            idempotency_key: "idem-rot-2".to_string(),
            fencing_token: 43,
            started_at: Utc::now(),
        })
        .await
        .unwrap_err();
    assert!(matches!(conflict, StoreError::Conflict { .. }));

    // Commit rotation
    let committed = store
        .commit_rotation(&CommitRotationRequest {
            account_id: "acct-contract".to_string(),
            expected_generation: 1,
            new_generation: 2,
            rotation_id: "rot-1".to_string(),
            idempotency_key: "idem-rot-1".to_string(),
            fencing_token: 42,
            encrypted_access_token: keyring
                .encrypt_str("acct-contract", "access_token", 2, "acc-2")
                .unwrap(),
            encrypted_refresh_token: Some(
                keyring
                    .encrypt_str("acct-contract", "refresh_token", 2, "ref-2")
                    .unwrap(),
            ),
            access_token_expires_at: None,
            completed_at: Utc::now(),
        })
        .await
        .unwrap();
    assert_eq!(committed.token_generation, 2);
    assert_eq!(committed.rotation_state, RotationState::Active);

    // Mark recovery needed
    store
        .mark_recovery_needed("acct-contract", "manual check", Utc::now())
        .await
        .unwrap();
    let rec = store.get_account("acct-contract").await.unwrap().unwrap();
    assert_eq!(rec.rotation_state, RotationState::RecoveryNeeded);

    // Delete
    assert!(store.delete_account("acct-contract").await.unwrap());
    assert!(store.get_account("acct-contract").await.unwrap().is_none());
}

#[derive(Clone)]
struct MockD1State {
    sqlite: SqliteAccountStore,
    seen_idempotency_keys: Arc<Mutex<Vec<String>>>,
    force_in_doubt: Arc<AtomicBool>,
}

async fn mock_d1_query(
    State(state): State<MockD1State>,
    Path(_db_id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    let sql = body.get("sql").and_then(Value::as_str).unwrap_or("");
    let is_write = !sql.trim_start().to_ascii_uppercase().starts_with("SELECT");

    if let Some(key) = headers.get("Idempotency-Key").and_then(|v| v.to_str().ok()) {
        state
            .seen_idempotency_keys
            .lock()
            .await
            .push(key.to_string());
    }

    if is_write && state.force_in_doubt.load(Ordering::SeqCst) {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            [("x-hoard-outcome", "unknown")],
            Json(json!({
                "success": false,
                "errors": [{ "message": "in_doubt: write outcome unknown" }]
            })),
        );
    }

    let params = body
        .get("params")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let upper = sql.trim_start().to_ascii_uppercase();
    if upper.starts_with("SELECT") {
        let accounts = if params.is_empty() {
            state.sqlite.list_accounts().await.unwrap()
        } else {
            let id = params[0].as_str().unwrap_or("");
            state
                .sqlite
                .get_account(id)
                .await
                .unwrap()
                .into_iter()
                .collect()
        };
        let rows: Vec<Value> = accounts
            .into_iter()
            .map(|a| json!({ "payload_json": serde_json::to_string(&a).unwrap() }))
            .collect();
        return (
            StatusCode::OK,
            [("x-hoard-outcome", "committed")],
            Json(json!({
                "success": true,
                "result": [{ "results": rows, "meta": { "changes": 0 } }]
            })),
        );
    }

    if upper.starts_with("INSERT INTO ACCOUNTS") {
        let payload = params[1].as_str().unwrap();
        let acct: ConnectedAccount = serde_json::from_str(payload).unwrap();
        state.sqlite.upsert_account(&acct).await.unwrap();
        return (
            StatusCode::OK,
            [("x-hoard-outcome", "committed")],
            Json(json!({
                "success": true,
                "result": [{ "results": [], "meta": { "changes": 1 } }]
            })),
        );
    }

    if upper.starts_with("UPDATE ACCOUNTS") {
        let payload = params[0].as_str().unwrap();
        let acct: ConnectedAccount = serde_json::from_str(payload).unwrap();
        state.sqlite.upsert_account(&acct).await.unwrap();
        return (
            StatusCode::OK,
            [("x-hoard-outcome", "committed")],
            Json(json!({
                "success": true,
                "result": [{ "results": [], "meta": { "changes": 1 } }]
            })),
        );
    }

    if upper.starts_with("DELETE FROM ACCOUNTS") {
        let id = params[0].as_str().unwrap();
        let deleted = state.sqlite.delete_account(id).await.unwrap();
        return (
            StatusCode::OK,
            [("x-hoard-outcome", "committed")],
            Json(json!({
                "success": true,
                "result": [{ "results": [], "meta": { "changes": if deleted { 1 } else { 0 } } }]
            })),
        );
    }

    (
        StatusCode::OK,
        [("x-hoard-outcome", "committed")],
        Json(json!({
            "success": true,
            "result": [{ "results": [], "meta": { "changes": 1 } }]
        })),
    )
}

async fn start_mock_d1() -> (String, MockD1State) {
    let state = MockD1State {
        sqlite: SqliteAccountStore::open_in_memory().unwrap(),
        seen_idempotency_keys: Arc::new(Mutex::new(Vec::new())),
        force_in_doubt: Arc::new(AtomicBool::new(false)),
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
    let store =
        D1HttpAccountStore::new(D1HttpConfig::new(base_url, "test-db").with_loopback_http(true))
            .unwrap();

    run_contract_suite(&store).await;

    let keys = mock.seen_idempotency_keys.lock().await.clone();
    assert!(keys.iter().any(|k| k == "idem-rot-1"));
    assert!(keys.iter().any(|k| k == "idem-rot-1-begin"));

    // Verify 503 in_doubt / x-hoard-outcome: unknown returns StoreError::InDoubt
    let keyring = EnvelopeKeyring::generate("k1").unwrap();
    let acct = sample_account(&keyring, "acct-indoubt");
    store.upsert_account(&acct).await.unwrap();

    mock.force_in_doubt.store(true, Ordering::SeqCst);
    let err = store
        .begin_rotation(&BeginRotationRequest {
            account_id: "acct-indoubt".to_string(),
            expected_generation: 1,
            rotation_id: "rot-indoubt".to_string(),
            idempotency_key: "idem-indoubt".to_string(),
            fencing_token: 99,
            started_at: Utc::now(),
        })
        .await
        .unwrap_err();
    assert!(matches!(err, StoreError::InDoubt { .. }));
}
