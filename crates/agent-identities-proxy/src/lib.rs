use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::json;
use thiserror::Error;
use url::Url;
use uuid::Uuid;

use agent_identities_core::{
    AccessLease, AccountStore, AuthScheme, ConnectedAccount, CustodyMode, EnvelopeKeyring,
    RotationState, SecretString, validate_endpoint_url, validate_no_control_chars,
};

/// Default maximum request body size forwarded by the proxy (4 MiB).
pub const DEFAULT_MAX_BODY_BYTES: usize = 4 * 1024 * 1024;

/// Default upstream request timeout.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Default maximum allowed TTL for issued short-lived access leases (15 minutes).
pub const DEFAULT_MAX_LEASE_TTL_SECS: i64 = 900;

/// Hop-by-hop and caller-spoofable headers always stripped before proxying upstream.
const STRIPPED_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "authorization",
    "cookie",
    "x-csrf-token",
    "x-api-key",
    "host",
    "content-length",
];

/// Configuration for [`ProxyState`] and the HTTP router.
#[derive(Debug, Clone)]
pub struct ProxyConfig {
    pub max_body_bytes: usize,
    pub request_timeout: Duration,
    pub max_lease_ttl_secs: i64,
    pub allow_loopback_http: bool,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            max_lease_ttl_secs: DEFAULT_MAX_LEASE_TTL_SECS,
            allow_loopback_http: false,
        }
    }
}

/// Shared state for the auth reverse proxy router.
#[derive(Clone)]
pub struct ProxyState {
    pub store: Arc<dyn AccountStore>,
    pub keyring: Arc<EnvelopeKeyring>,
    pub config: ProxyConfig,
    pub client: reqwest::Client,
}

impl ProxyState {
    pub fn new(
        store: Arc<dyn AccountStore>,
        keyring: Arc<EnvelopeKeyring>,
        config: ProxyConfig,
    ) -> Result<Self, ProxyError> {
        let client = reqwest::Client::builder()
            .timeout(config.request_timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| ProxyError::Upstream(format!("failed to construct HTTP client: {e}")))?;
        Ok(Self {
            store,
            keyring,
            config,
            client,
        })
    }
}

#[derive(Debug, Error)]
pub enum ProxyError {
    #[error("account '{0}' not found")]
    NotFound(String),

    #[error("account '{account_id}' is not active (state={state})")]
    AccountNotActive { account_id: String, state: String },

    #[error("upstream target is not permitted by account allowlist")]
    UpstreamNotAllowed,

    #[error("invalid header value: {0}")]
    InvalidHeader(String),

    #[error("lease issuance is forbidden for proxy_only account '{0}'")]
    LeaseForbidden(String),

    #[error("request payload exceeds maximum allowed size")]
    PayloadTooLarge,

    #[error("bad request: {0}")]
    BadRequest(String),

    #[error("upstream error: {0}")]
    Upstream(String),

    #[error("internal error: {0}")]
    Internal(String),
}

impl IntoResponse for ProxyError {
    fn into_response(self) -> Response {
        let status = match self {
            Self::NotFound(_) => StatusCode::NOT_FOUND,
            Self::AccountNotActive { .. } => StatusCode::CONFLICT,
            Self::UpstreamNotAllowed | Self::LeaseForbidden(_) => StatusCode::FORBIDDEN,
            Self::PayloadTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            Self::BadRequest(_) | Self::InvalidHeader(_) => StatusCode::BAD_REQUEST,
            Self::Upstream(_) => StatusCode::BAD_GATEWAY,
            Self::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        };
        (status, axum::Json(json!({ "error": self.to_string() }))).into_response()
    }
}

/// Request payload for `POST /v1/accounts/{account_id}/lease`.
#[derive(Debug, Deserialize)]
pub struct LeaseRequest {
    #[serde(default)]
    pub ttl_seconds: Option<i64>,
    #[serde(default)]
    pub scopes: Vec<String>,
}

/// Lease response returned by the proxy lease endpoint.
///
/// Contains a short-lived access token only when `custody_mode == ShortLivedLease`.
/// Refresh tokens are NEVER returned.
#[derive(Debug, Serialize)]
pub struct LeaseResponse {
    pub lease_id: String,
    pub account_id: String,
    pub token_generation: u64,
    pub token_type: &'static str,
    pub access_token: String,
    pub expires_at: String,
    pub scopes: Vec<String>,
}

/// Build the `axum::Router` for the universal auth proxy and lease API.
pub fn build_router(state: ProxyState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/accounts", get(list_accounts))
        .route("/v1/accounts/{account_id}", get(get_account_summary))
        .route("/v1/accounts/{account_id}/lease", post(issue_lease))
        .route("/v1/proxy/{account_id}", any(proxy_request))
        .with_state(state)
}

async fn healthz() -> impl IntoResponse {
    axum::Json(json!({ "status": "ok" }))
}

async fn list_accounts(State(state): State<ProxyState>) -> Result<Response, ProxyError> {
    let accounts = state
        .store
        .list_accounts()
        .await
        .map_err(|e| ProxyError::Internal(e.to_string()))?;
    let summaries: Vec<_> = accounts.iter().map(ConnectedAccount::summary).collect();
    Ok(axum::Json(json!({ "accounts": summaries })).into_response())
}

async fn get_account_summary(
    State(state): State<ProxyState>,
    Path(account_id): Path<String>,
) -> Result<Response, ProxyError> {
    let acct = state
        .store
        .get_account(&account_id)
        .await
        .map_err(|e| ProxyError::Internal(e.to_string()))?
        .ok_or(ProxyError::NotFound(account_id))?;
    Ok(axum::Json(acct.summary()).into_response())
}

/// Issue a short-lived access lease strictly honoring `custody_mode == ShortLivedLease`.
async fn issue_lease(
    State(state): State<ProxyState>,
    Path(account_id): Path<String>,
    axum::Json(req): axum::Json<LeaseRequest>,
) -> Result<Response, ProxyError> {
    let acct = state
        .store
        .get_account(&account_id)
        .await
        .map_err(|e| ProxyError::Internal(e.to_string()))?
        .ok_or_else(|| ProxyError::NotFound(account_id.clone()))?;

    if acct.custody_mode != CustodyMode::ShortLivedLease {
        return Err(ProxyError::LeaseForbidden(account_id));
    }
    if acct.rotation_state != RotationState::Active {
        return Err(ProxyError::AccountNotActive {
            account_id,
            state: acct.rotation_state.to_string(),
        });
    }

    let requested_ttl = req.ttl_seconds.unwrap_or(300).max(1);
    let effective_ttl = requested_ttl.min(state.config.max_lease_ttl_secs);
    let now = Utc::now();
    let mut expires_at = now + chrono::Duration::seconds(effective_ttl);
    if let Some(tok_exp) = acct.access_token_expires_at
        && tok_exp < expires_at
    {
        expires_at = tok_exp;
    }

    let env = acct
        .encrypted_access_token
        .as_ref()
        .ok_or_else(|| ProxyError::BadRequest("account has no active access token".to_string()))?;
    let plain = state
        .keyring
        .decrypt_str(&acct.account_id, "access_token", acct.token_generation, env)
        .map_err(|_| ProxyError::Internal("failed to decrypt access token".to_string()))?;
    let secret = SecretString::new(plain.as_str())
        .map_err(|_| ProxyError::Internal("stored access token failed validation".to_string()))?;

    let lease = AccessLease::new(
        Uuid::new_v4().to_string(),
        acct.account_id.clone(),
        acct.token_generation,
        secret,
        expires_at,
        req.scopes,
    );

    let resp = LeaseResponse {
        lease_id: lease.lease_id.clone(),
        account_id: lease.account_id.clone(),
        token_generation: lease.token_generation,
        token_type: "Bearer",
        access_token: lease.expose_access_token().unwrap_or_default().to_string(),
        expires_at: lease.expires_at.to_rfc3339(),
        scopes: lease.scopes.clone(),
    };

    Ok(axum::Json(resp).into_response())
}

/// Reverse-proxy a request to an allowlisted upstream URL passed via `X-Target-URL`,
/// stripping caller auth headers and injecting the account's active credential.
async fn proxy_request(
    State(state): State<ProxyState>,
    Path(account_id): Path<String>,
    method: Method,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, ProxyError> {
    let target_raw = headers
        .get("x-target-url")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            ProxyError::BadRequest("missing required X-Target-URL header".to_string())
        })?;

    let target_url =
        validate_endpoint_url("x-target-url", target_raw, state.config.allow_loopback_http)
            .map_err(|e| ProxyError::BadRequest(e.to_string()))?;

    let acct = state
        .store
        .get_account(&account_id)
        .await
        .map_err(|e| ProxyError::Internal(e.to_string()))?
        .ok_or_else(|| ProxyError::NotFound(account_id.clone()))?;

    if acct.rotation_state != RotationState::Active {
        return Err(ProxyError::AccountNotActive {
            account_id,
            state: acct.rotation_state.to_string(),
        });
    }

    if !is_upstream_allowed(&acct, &target_url) {
        return Err(ProxyError::UpstreamNotAllowed);
    }

    let body_bytes = to_bytes(body, state.config.max_body_bytes)
        .await
        .map_err(|_| ProxyError::PayloadTooLarge)?;

    let mut out_headers = HeaderMap::new();
    for (name, value) in &headers {
        let lower = name.as_str().to_ascii_lowercase();
        if lower == "x-target-url" || STRIPPED_HEADERS.contains(&lower.as_str()) {
            continue;
        }
        out_headers.append(name.clone(), value.clone());
    }

    // Inject active auth material safely (CRLF-checked).
    inject_account_auth(&state.keyring, &acct, &mut out_headers)?;

    let reqwest_method = reqwest::Method::from_bytes(method.as_str().as_bytes())
        .map_err(|e| ProxyError::BadRequest(format!("invalid HTTP method: {e}")))?;

    let upstream_resp = state
        .client
        .request(reqwest_method, target_url)
        .headers(out_headers)
        .body(body_bytes.to_vec())
        .send()
        .await
        .map_err(|e| ProxyError::Upstream(format!("upstream request failed: {e}")))?;

    let status =
        StatusCode::from_u16(upstream_resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let mut resp_headers = HeaderMap::new();
    for (name, value) in upstream_resp.headers() {
        let lower = name.as_str().to_ascii_lowercase();
        if STRIPPED_HEADERS.contains(&lower.as_str()) {
            continue;
        }
        resp_headers.append(name.clone(), value.clone());
    }
    let resp_body = upstream_resp
        .bytes()
        .await
        .map_err(|e| ProxyError::Upstream(format!("failed reading upstream response: {e}")))?;

    let mut response = Response::new(Body::from(resp_body));
    *response.status_mut() = status;
    *response.headers_mut() = resp_headers;
    Ok(response)
}

fn is_upstream_allowed(acct: &ConnectedAccount, target: &Url) -> bool {
    acct.allowed_upstreams.iter().any(|allowed_raw| {
        let Ok(allowed) = Url::parse(allowed_raw) else {
            return false;
        };
        allowed.scheme() == target.scheme()
            && allowed.host_str() == target.host_str()
            && allowed.port_or_known_default() == target.port_or_known_default()
            && target.path().starts_with(allowed.path())
    })
}

fn set_checked_header(
    headers: &mut HeaderMap,
    name: &'static str,
    value: &str,
) -> Result<(), ProxyError> {
    validate_no_control_chars("injected_header", value)
        .map_err(|_| ProxyError::InvalidHeader("control characters forbidden".to_string()))?;
    let header_name = HeaderName::from_static(name);
    let header_value = HeaderValue::from_str(value)
        .map_err(|_| ProxyError::InvalidHeader("invalid header encoding".to_string()))?;
    headers.insert(header_name, header_value);
    Ok(())
}

fn inject_account_auth(
    keyring: &EnvelopeKeyring,
    acct: &ConnectedAccount,
    headers: &mut HeaderMap,
) -> Result<(), ProxyError> {
    match acct.scheme {
        AuthScheme::CookieCsrf => {
            if let Some(ref env) = acct.encrypted_cookie_header {
                let cookie = keyring
                    .decrypt_str(
                        &acct.account_id,
                        "cookie_header",
                        acct.token_generation,
                        env,
                    )
                    .map_err(|_| ProxyError::Internal("failed to decrypt cookie".to_string()))?;
                set_checked_header(headers, "cookie", cookie.as_str())?;
            }
            if let Some(ref env) = acct.encrypted_csrf_token {
                let csrf = keyring
                    .decrypt_str(&acct.account_id, "csrf_token", acct.token_generation, env)
                    .map_err(|_| {
                        ProxyError::Internal("failed to decrypt csrf token".to_string())
                    })?;
                set_checked_header(headers, "x-csrf-token", csrf.as_str())?;
            }
        }
        AuthScheme::ApiKey => {
            let env = acct
                .encrypted_access_token
                .as_ref()
                .ok_or_else(|| ProxyError::BadRequest("account missing api key".to_string()))?;
            let key = keyring
                .decrypt_str(&acct.account_id, "access_token", acct.token_generation, env)
                .map_err(|_| ProxyError::Internal("failed to decrypt api key".to_string()))?;
            let bearer = format!("Bearer {}", key.as_str());
            set_checked_header(headers, "authorization", &bearer)?;
            set_checked_header(headers, "x-api-key", key.as_str())?;
        }
        _ => {
            let env = acct.encrypted_access_token.as_ref().ok_or_else(|| {
                ProxyError::BadRequest("account missing access token".to_string())
            })?;
            let tok = keyring
                .decrypt_str(&acct.account_id, "access_token", acct.token_generation, env)
                .map_err(|_| ProxyError::Internal("failed to decrypt access token".to_string()))?;
            let bearer = format!("Bearer {}", tok.as_str());
            set_checked_header(headers, "authorization", &bearer)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_identities_store::SqliteAccountStore;
    use axum::routing::get;
    use std::collections::BTreeMap;
    use tokio::net::TcpListener;

    async fn start_echo_upstream() -> String {
        let app = Router::new().route(
            "/echo",
            get(|headers: HeaderMap| async move {
                let auth = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                let cookie = headers
                    .get("cookie")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                axum::Json(json!({ "authorization": auth, "cookie": cookie }))
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        format!("http://{addr}")
    }

    async fn start_proxy(store: Arc<dyn AccountStore>, keyring: Arc<EnvelopeKeyring>) -> String {
        let state = ProxyState::new(
            store,
            keyring,
            ProxyConfig {
                allow_loopback_http: true,
                ..ProxyConfig::default()
            },
        )
        .unwrap();
        let app = build_router(state);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        format!("http://{addr}")
    }

    fn seed(
        keyring: &EnvelopeKeyring,
        id: &str,
        custody: CustodyMode,
        upstream: String,
    ) -> ConnectedAccount {
        let now = Utc::now();
        ConnectedAccount {
            account_id: id.to_string(),
            provider: "example".to_string(),
            display_name: "Proxy Test".to_string(),
            scheme: AuthScheme::OAuth2Rotating,
            custody_mode: custody,
            rotation_state: RotationState::Active,
            token_generation: 1,
            allowed_upstreams: vec![upstream],
            metadata: BTreeMap::new(),
            token_endpoint: None,
            client_id: None,
            encrypted_access_token: Some(
                keyring
                    .encrypt_str(id, "access_token", 1, "real-proxy-token")
                    .unwrap(),
            ),
            encrypted_refresh_token: Some(
                keyring
                    .encrypt_str(id, "refresh_token", 1, "never-leak-refresh")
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

    #[tokio::test]
    async fn proxy_injects_auth_strips_spoofed_headers_and_enforces_allowlist() {
        let upstream = start_echo_upstream().await;
        let keyring = Arc::new(EnvelopeKeyring::generate("k1").unwrap());
        let store = Arc::new(SqliteAccountStore::open_in_memory().unwrap());
        store
            .upsert_account(&seed(
                &keyring,
                "acct-1",
                CustodyMode::ProxyOnly,
                upstream.clone(),
            ))
            .await
            .unwrap();

        let proxy = start_proxy(store, keyring).await;
        let client = reqwest::Client::new();

        // Allowed upstream gets injected Bearer token; spoofed Cookie/Authorization are stripped.
        let resp = client
            .get(format!("{proxy}/v1/proxy/acct-1"))
            .header("X-Target-URL", format!("{upstream}/echo"))
            .header("Authorization", "Bearer spoofed")
            .header("Cookie", "spoof=1")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["authorization"], "Bearer real-proxy-token");
        assert_eq!(body["cookie"], "");

        // Disallowed upstream is rejected with 403.
        let denied = client
            .get(format!("{proxy}/v1/proxy/acct-1"))
            .header("X-Target-URL", "http://127.0.0.1:9/evil")
            .send()
            .await
            .unwrap();
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn lease_endpoint_respects_custody_mode() {
        let keyring = Arc::new(EnvelopeKeyring::generate("k1").unwrap());
        let store = Arc::new(SqliteAccountStore::open_in_memory().unwrap());
        store
            .upsert_account(&seed(
                &keyring,
                "acct-proxy-only",
                CustodyMode::ProxyOnly,
                "https://api.example.com".to_string(),
            ))
            .await
            .unwrap();
        store
            .upsert_account(&seed(
                &keyring,
                "acct-lease",
                CustodyMode::ShortLivedLease,
                "https://api.example.com".to_string(),
            ))
            .await
            .unwrap();

        let proxy = start_proxy(store, keyring).await;
        let client = reqwest::Client::new();

        let forbidden = client
            .post(format!("{proxy}/v1/accounts/acct-proxy-only/lease"))
            .json(&json!({ "ttl_seconds": 60 }))
            .send()
            .await
            .unwrap();
        assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

        let ok = client
            .post(format!("{proxy}/v1/accounts/acct-lease/lease"))
            .json(&json!({ "ttl_seconds": 120, "scopes": ["read"] }))
            .send()
            .await
            .unwrap();
        assert_eq!(ok.status(), StatusCode::OK);
        let body: serde_json::Value = ok.json().await.unwrap();
        assert_eq!(body["access_token"], "real-proxy-token");
        assert!(body.get("refresh_token").is_none());
    }
}
