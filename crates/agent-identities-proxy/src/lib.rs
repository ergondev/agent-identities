use std::collections::HashSet;
use std::fmt;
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
use subtle::ConstantTimeEq;
use thiserror::Error;
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

use agent_identities_core::{
    AccessLease, AccountStore, AuthScheme, ConnectedAccount, CustodyMode, EnvelopeKeyring,
    RotationState, SecretString, validate_endpoint_url, validate_no_control_chars,
};

/// Default maximum request body size forwarded by the proxy (4 MiB).
pub const DEFAULT_MAX_BODY_BYTES: usize = 4 * 1024 * 1024;

/// Default maximum upstream response body size read by the proxy (16 MiB). (M11)
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// Default upstream request timeout.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Default maximum allowed TTL for issued short-lived access leases (15 minutes).
pub const DEFAULT_MAX_LEASE_TTL_SECS: i64 = 900;

/// Hop-by-hop, forwarded, and caller-spoofable headers always stripped. (M10)
const STRIPPED_REQUEST_HEADERS: &[&str] = &[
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
    "x-xsrf-token",
    "x-api-key",
    "x-auth-token",
    "x-goog-api-key",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "x-forwarded-port",
    "x-forwarded-prefix",
    "x-real-ip",
    "x-original-url",
    "x-rewrite-url",
    "x-http-method",
    "x-http-method-override",
    "x-method-override",
    "forwarded",
    "proxy-connection",
    "host",
    "content-length",
];

/// Headers always stripped from upstream responses. (H4)
const STRIPPED_RESPONSE_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "set-cookie",
    "set-cookie2",
    "content-length",
];

/// Configuration for [`ProxyState`] and the HTTP router.
#[derive(Clone)]
pub struct ProxyConfig {
    pub max_body_bytes: usize,
    pub max_response_bytes: usize,
    pub request_timeout: Duration,
    pub max_lease_ttl_secs: i64,
    pub allow_loopback_http: bool,
    /// Caller bearer tokens required on all proxy and lease endpoints (H1).
    pub caller_tokens: Vec<SecretString>,
    /// Allowed `Host` header hostnames (without port) to block DNS rebinding (H1).
    /// When empty, defaults to loopback hosts (`127.0.0.1`, `localhost`, `[::1]`, `::1`).
    pub allowed_hosts: Vec<String>,
}

impl fmt::Debug for ProxyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyConfig")
            .field("max_body_bytes", &self.max_body_bytes)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("request_timeout", &self.request_timeout)
            .field("max_lease_ttl_secs", &self.max_lease_ttl_secs)
            .field("allow_loopback_http", &self.allow_loopback_http)
            .field("caller_token_count", &self.caller_tokens.len())
            .field("allowed_hosts", &self.allowed_hosts)
            .finish()
    }
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            max_lease_ttl_secs: DEFAULT_MAX_LEASE_TTL_SECS,
            allow_loopback_http: false,
            caller_tokens: Vec::new(),
            allowed_hosts: vec![
                "127.0.0.1".to_string(),
                "localhost".to_string(),
                "::1".to_string(),
                "[::1]".to_string(),
            ],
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
    /// Construct proxy state. Requires at least one caller bearer token (H1).
    pub fn new(
        store: Arc<dyn AccountStore>,
        keyring: Arc<EnvelopeKeyring>,
        config: ProxyConfig,
    ) -> Result<Self, ProxyError> {
        if config.caller_tokens.is_empty() {
            return Err(ProxyError::BadRequest(
                "at least one caller bearer token must be configured".to_string(),
            ));
        }
        let client = reqwest::Client::builder()
            .timeout(config.request_timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| ProxyError::Upstream("failed to construct HTTP client".to_string()))?;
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
    #[error("unauthorized")]
    Unauthorized,

    #[error("forbidden host header")]
    ForbiddenHost,

    #[error("account '{0}' not found")]
    NotFound(String),

    #[error("account '{account_id}' is not active (state={state})")]
    AccountNotActive { account_id: String, state: String },

    #[error("upstream target is not permitted by account allowlist")]
    UpstreamNotAllowed,

    #[error("HTTP method is not allowed")]
    MethodNotAllowed,

    #[error("invalid header value")]
    InvalidHeader,

    #[error("lease issuance is forbidden for account '{0}'")]
    LeaseForbidden(String),

    #[error("request payload exceeds maximum allowed size")]
    PayloadTooLarge,

    #[error("bad request: {0}")]
    BadRequest(String),

    #[error("upstream error: {0}")]
    Upstream(String),

    #[error("internal error")]
    Internal,
}

impl IntoResponse for ProxyError {
    fn into_response(self) -> Response {
        let status = match self {
            Self::Unauthorized => StatusCode::UNAUTHORIZED,
            Self::NotFound(_) => StatusCode::NOT_FOUND,
            Self::AccountNotActive { .. } => StatusCode::CONFLICT,
            Self::ForbiddenHost | Self::UpstreamNotAllowed | Self::LeaseForbidden(_) => {
                StatusCode::FORBIDDEN
            }
            Self::MethodNotAllowed => StatusCode::METHOD_NOT_ALLOWED,
            Self::PayloadTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            Self::BadRequest(_) | Self::InvalidHeader => StatusCode::BAD_REQUEST,
            Self::Upstream(_) => StatusCode::BAD_GATEWAY,
            Self::Internal => StatusCode::INTERNAL_SERVER_ERROR,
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
/// Contains a short-lived access token only when `custody_mode == ShortLivedLease`
/// and the scheme is non-static. Refresh tokens are NEVER returned.
#[derive(Serialize)]
pub struct LeaseResponse {
    pub lease_id: String,
    pub account_id: String,
    pub token_generation: u64,
    pub token_type: &'static str,
    pub access_token: String,
    pub expires_at: String,
    pub scopes: Vec<String>,
}

// L1: Custom redacted Debug preventing accidental token leakage in logs.
impl fmt::Debug for LeaseResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LeaseResponse")
            .field("lease_id", &self.lease_id)
            .field("account_id", &self.account_id)
            .field("token_generation", &self.token_generation)
            .field("token_type", &self.token_type)
            .field("access_token", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .field("scopes", &self.scopes)
            .finish()
    }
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

/// Default loopback host allowlist used when `allowed_hosts` is empty.
const DEFAULT_LOOPBACK_HOSTS: &[&str] = &["127.0.0.1", "localhost", "::1", "[::1]"];

/// Validate `Host` header against `allowed_hosts` (or loopback defaults if empty)
/// and authenticate caller bearer token (H1).
fn authorize_request(state: &ProxyState, headers: &HeaderMap) -> Result<(), ProxyError> {
    let host_raw = headers
        .get("host")
        .and_then(|v| v.to_str().ok())
        .ok_or(ProxyError::ForbiddenHost)?;
    let hostname = extract_hostname(host_raw);
    let host_ok = if state.config.allowed_hosts.is_empty() {
        DEFAULT_LOOPBACK_HOSTS
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(hostname))
    } else {
        state
            .config
            .allowed_hosts
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(hostname))
    };
    if !host_ok {
        return Err(ProxyError::ForbiddenHost);
    }

    let auth_header = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .ok_or(ProxyError::Unauthorized)?;
    let presented = auth_header
        .strip_prefix("Bearer ")
        .or_else(|| auth_header.strip_prefix("bearer "))
        .ok_or(ProxyError::Unauthorized)?;

    let mut matched = 0u8;
    for expected in &state.config.caller_tokens {
        let eq = presented
            .as_bytes()
            .ct_eq(expected.expose_secret().as_bytes());
        matched |= eq.unwrap_u8();
    }
    if matched == 0 {
        return Err(ProxyError::Unauthorized);
    }
    Ok(())
}

fn extract_hostname(host_header: &str) -> &str {
    let trimmed = host_header.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        rest.split(']').next().unwrap_or(trimmed)
    } else {
        trimmed.split(':').next().unwrap_or(trimmed)
    }
}

async fn list_accounts(
    State(state): State<ProxyState>,
    headers: HeaderMap,
) -> Result<Response, ProxyError> {
    authorize_request(&state, &headers)?;
    let accounts = state
        .store
        .list_accounts()
        .await
        .map_err(|_| ProxyError::Internal)?;
    let summaries: Vec<_> = accounts.iter().map(ConnectedAccount::summary).collect();
    Ok(axum::Json(json!({ "accounts": summaries })).into_response())
}

async fn get_account_summary(
    State(state): State<ProxyState>,
    Path(account_id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ProxyError> {
    authorize_request(&state, &headers)?;
    let acct = state
        .store
        .get_account(&account_id)
        .await
        .map_err(|_| ProxyError::Internal)?
        .ok_or(ProxyError::NotFound(account_id))?;
    Ok(axum::Json(acct.summary()).into_response())
}

/// Issue a short-lived access lease strictly honoring `custody_mode`, scheme, expiry, and scopes (H5).
async fn issue_lease(
    State(state): State<ProxyState>,
    Path(account_id): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, ProxyError> {
    // Authenticate caller & Host header BEFORE parsing JSON body so unauthenticated
    // bad JSON returns 401/403 instead of 400.
    authorize_request(&state, &headers)?;
    let body_bytes = to_bytes(body, 64 * 1024)
        .await
        .map_err(|_| ProxyError::PayloadTooLarge)?;
    let req: LeaseRequest = serde_json::from_slice(&body_bytes)
        .map_err(|_| ProxyError::BadRequest("invalid lease request JSON".to_string()))?;

    let acct = state
        .store
        .get_account(&account_id)
        .await
        .map_err(|_| ProxyError::Internal)?
        .ok_or_else(|| ProxyError::NotFound(account_id.clone()))?;

    if acct.custody_mode != CustodyMode::ShortLivedLease || acct.scheme.is_static_lease_forbidden()
    {
        return Err(ProxyError::LeaseForbidden(account_id));
    }
    if acct.rotation_state != RotationState::Active {
        return Err(ProxyError::AccountNotActive {
            account_id,
            state: acct.rotation_state.to_string(),
        });
    }

    // H5: Require a known, future access_token_expires_at whose actual remaining lifetime
    // does not exceed max_lease_ttl_secs (never return a long-lived token with a short label).
    let now = Utc::now();
    let tok_exp = acct
        .access_token_expires_at
        .ok_or_else(|| ProxyError::LeaseForbidden(account_id.clone()))?;
    if tok_exp <= now {
        return Err(ProxyError::AccountNotActive {
            account_id,
            state: "expired".to_string(),
        });
    }
    let remaining_secs = (tok_exp - now).num_seconds();
    if remaining_secs > state.config.max_lease_ttl_secs {
        return Err(ProxyError::LeaseForbidden(account_id));
    }
    let requested_ttl = req.ttl_seconds.unwrap_or(300).max(1);
    let effective_ttl = requested_ttl.min(state.config.max_lease_ttl_secs);
    let max_allowed_exp = now + chrono::Duration::seconds(effective_ttl);
    let expires_at = tok_exp.min(max_allowed_exp);

    // H5: Without upstream token downscoping, reject any caller scope set that does not
    // exactly match the account's granted scopes.
    let granted_scopes: Vec<String> = if req.scopes.is_empty() {
        acct.granted_scopes.clone()
    } else {
        let requested_set: HashSet<&str> = req.scopes.iter().map(String::as_str).collect();
        let granted_set: HashSet<&str> = acct.granted_scopes.iter().map(String::as_str).collect();
        if requested_set != granted_set {
            return Err(ProxyError::LeaseForbidden(account_id));
        }
        acct.granted_scopes.clone()
    };

    let env = acct
        .encrypted_access_token
        .as_ref()
        .ok_or_else(|| ProxyError::BadRequest("account has no active access token".to_string()))?;
    let plain = state
        .keyring
        .decrypt_str(&acct.account_id, "access_token", acct.token_generation, env)
        .map_err(|_| ProxyError::Internal)?;
    let secret = SecretString::new(plain.as_str()).map_err(|_| ProxyError::Internal)?;

    let lease = AccessLease::new(
        Uuid::new_v4().to_string(),
        acct.account_id.clone(),
        acct.token_generation,
        secret,
        expires_at,
        granted_scopes,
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

fn is_method_allowed(method: &Method) -> bool {
    matches!(
        *method,
        Method::GET
            | Method::HEAD
            | Method::POST
            | Method::PUT
            | Method::PATCH
            | Method::DELETE
            | Method::OPTIONS
    )
}

/// Extract the raw path component strictly after a leading `http://` or `https://`
/// scheme prefix and before `?` or `#`. Rejects single-slash URLs (`http:/HOST/...`)
/// so a `://` inside the query/fragment can never hide the real path. (H3)
fn raw_path_component(target_raw: &str) -> Result<&str, ProxyError> {
    let without_scheme =
        if target_raw.len() >= 8 && target_raw[..8].eq_ignore_ascii_case("https://") {
            &target_raw[8..]
        } else if target_raw.len() >= 7 && target_raw[..7].eq_ignore_ascii_case("http://") {
            &target_raw[7..]
        } else {
            return Err(ProxyError::UpstreamNotAllowed);
        };
    let path_start = without_scheme
        .find(['/', '?', '#'])
        .map_or("", |idx| &without_scheme[idx..]);
    Ok(path_start.split(['?', '#']).next().unwrap_or(path_start))
}

fn contains_forbidden_path_encoding(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    lower.contains("%2f")
        || lower.contains("%5c")
        || lower.contains('\\')
        || lower.contains("%00")
        || lower.contains("%2e")
        || lower.contains("%25")
        || lower.contains(';')
        || lower.contains("%3b")
}

/// Reject ambiguous/traversal path tokens before allowlist matching (H3).
fn validate_target_path(target_raw: &str, target: &Url) -> Result<(), ProxyError> {
    let raw_path = raw_path_component(target_raw)?;
    if contains_forbidden_path_encoding(raw_path) || contains_forbidden_path_encoding(target.path())
    {
        return Err(ProxyError::UpstreamNotAllowed);
    }
    for seg in raw_path.split('/').chain(target.path().split('/')) {
        if seg == "." || seg == ".." {
            return Err(ProxyError::UpstreamNotAllowed);
        }
    }
    Ok(())
}

/// Reverse-proxy a request to an allowlisted upstream URL passed via `X-Target-URL`.
async fn proxy_request(
    State(state): State<ProxyState>,
    Path(account_id): Path<String>,
    method: Method,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, ProxyError> {
    authorize_request(&state, &headers)?;

    // H4: Reject TRACE, CONNECT, and unknown methods.
    if !is_method_allowed(&method) {
        return Err(ProxyError::MethodNotAllowed);
    }

    let target_raw = headers
        .get("x-target-url")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            ProxyError::BadRequest("missing required X-Target-URL header".to_string())
        })?;

    // Check raw scheme prefix and path before URL parsing so single-slash bypasses
    // (e.g. `http:/host/...?u=://x`) are always rejected with 403.
    let _ = raw_path_component(target_raw)?;
    let target_url =
        validate_endpoint_url("x-target-url", target_raw, state.config.allow_loopback_http)
            .map_err(|_| ProxyError::BadRequest("invalid X-Target-URL".to_string()))?;
    validate_target_path(target_raw, &target_url)?;

    let acct = state
        .store
        .get_account(&account_id)
        .await
        .map_err(|_| ProxyError::Internal)?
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

    // M10: Collect dynamic hop-by-hop header names listed in the request's Connection header.
    let mut dynamic_strip: HashSet<String> = HashSet::new();
    for conn_val in headers.get_all("connection") {
        if let Ok(s) = conn_val.to_str() {
            for token in s.split(',') {
                let name = token.trim().to_ascii_lowercase();
                if !name.is_empty() {
                    dynamic_strip.insert(name);
                }
            }
        }
    }

    let mut out_headers = HeaderMap::new();
    for (name, value) in &headers {
        let lower = name.as_str().to_ascii_lowercase();
        if lower == "x-target-url"
            || STRIPPED_REQUEST_HEADERS.contains(&lower.as_str())
            || dynamic_strip.contains(&lower)
        {
            continue;
        }
        out_headers.append(name.clone(), value.clone());
    }

    inject_account_auth(&state.keyring, &acct, &mut out_headers)?;

    let reqwest_method = reqwest::Method::from_bytes(method.as_str().as_bytes())
        .map_err(|_| ProxyError::MethodNotAllowed)?;

    let upstream_resp = state
        .client
        .request(reqwest_method, target_url)
        .headers(out_headers)
        .body(body_bytes.to_vec())
        .send()
        .await
        .map_err(|_| ProxyError::Upstream("upstream request failed".to_string()))?;

    let status =
        StatusCode::from_u16(upstream_resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let mut resp_headers = HeaderMap::new();
    for (name, value) in upstream_resp.headers() {
        let lower = name.as_str().to_ascii_lowercase();
        if STRIPPED_RESPONSE_HEADERS.contains(&lower.as_str()) {
            continue;
        }
        resp_headers.append(name.clone(), value.clone());
    }

    // M11: True streaming cap on upstream response body size (never buffer oversized bodies).
    if let Some(len) = upstream_resp.content_length()
        && len > state.config.max_response_bytes as u64
    {
        return Err(ProxyError::Upstream(
            "upstream response exceeded maximum allowed size".to_string(),
        ));
    }
    let mut upstream_resp = upstream_resp;
    let mut resp_buf: Vec<u8> = Vec::new();
    while let Some(chunk) = upstream_resp
        .chunk()
        .await
        .map_err(|_| ProxyError::Upstream("failed reading upstream response".to_string()))?
    {
        if resp_buf.len().saturating_add(chunk.len()) > state.config.max_response_bytes {
            return Err(ProxyError::Upstream(
                "upstream response exceeded maximum allowed size".to_string(),
            ));
        }
        resp_buf.extend_from_slice(&chunk);
    }

    let mut response = Response::new(Body::from(resp_buf));
    *response.status_mut() = status;
    *response.headers_mut() = resp_headers;
    Ok(response)
}

/// Strict segment-boundary allowlist matching (H3).
fn is_upstream_allowed(acct: &ConnectedAccount, target: &Url) -> bool {
    let target_path = target.path();
    acct.allowed_upstreams.iter().any(|allowed_raw| {
        let Ok(allowed) = Url::parse(allowed_raw) else {
            return false;
        };
        if allowed.scheme() != target.scheme()
            || allowed.host_str() != target.host_str()
            || allowed.port_or_known_default() != target.port_or_known_default()
        {
            return false;
        }
        let prefix = allowed.path().trim_end_matches('/');
        if prefix.is_empty() {
            true
        } else {
            target_path == prefix
                || target_path
                    .strip_prefix(prefix)
                    .is_some_and(|rest| rest.starts_with('/'))
        }
    })
}

fn set_checked_header(
    headers: &mut HeaderMap,
    name: &'static str,
    value: &str,
) -> Result<(), ProxyError> {
    validate_no_control_chars("injected_header", value).map_err(|_| ProxyError::InvalidHeader)?;
    let header_name = HeaderName::from_static(name);
    let header_value = HeaderValue::from_str(value).map_err(|_| ProxyError::InvalidHeader)?;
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
                    .map_err(|_| ProxyError::Internal)?;
                set_checked_header(headers, "cookie", cookie.as_str())?;
            }
            if let Some(ref env) = acct.encrypted_csrf_token {
                let csrf = keyring
                    .decrypt_str(&acct.account_id, "csrf_token", acct.token_generation, env)
                    .map_err(|_| ProxyError::Internal)?;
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
                .map_err(|_| ProxyError::Internal)?;
            let bearer = Zeroizing::new(format!("Bearer {}", key.as_str()));
            set_checked_header(headers, "authorization", &bearer)?;
            set_checked_header(headers, "x-api-key", key.as_str())?;
        }
        _ => {
            let env = acct.encrypted_access_token.as_ref().ok_or_else(|| {
                ProxyError::BadRequest("account missing access token".to_string())
            })?;
            let tok = keyring
                .decrypt_str(&acct.account_id, "access_token", acct.token_generation, env)
                .map_err(|_| ProxyError::Internal)?;
            let bearer = Zeroizing::new(format!("Bearer {}", tok.as_str()));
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

    const TEST_CALLER_TOKEN: &str = "test-caller-token-123";

    async fn start_echo_upstream() -> String {
        let app = Router::new()
            .route(
                "/api/echo",
                get(|headers: HeaderMap| async move {
                    let auth = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    let cookie = headers
                        .get("cookie")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    let custom = headers
                        .get("x-custom-hop")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    let xff = headers
                        .get("x-forwarded-for")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    (
                        StatusCode::OK,
                        [("set-cookie", "session=leak-me; HttpOnly")],
                        axum::Json(json!({
                            "authorization": auth,
                            "cookie": cookie,
                            "x_custom_hop": custom,
                            "x_forwarded_for": xff,
                        })),
                    )
                }),
            )
            .route("/api2/secret", get(|| async { "should-be-blocked" }));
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
                caller_tokens: vec![SecretString::new(TEST_CALLER_TOKEN).unwrap()],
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
        scheme: AuthScheme,
        custody: CustodyMode,
        upstream: String,
        expires_at: Option<chrono::DateTime<Utc>>,
    ) -> ConnectedAccount {
        let now = Utc::now();
        ConnectedAccount {
            account_id: id.to_string(),
            provider: "example".to_string(),
            display_name: "Proxy Test".to_string(),
            scheme,
            custody_mode: custody,
            rotation_state: RotationState::Active,
            token_generation: 1,
            fencing_token: 0,
            allowed_upstreams: vec![upstream],
            granted_scopes: vec!["read".to_string()],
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
            access_token_expires_at: expires_at,
            pending_rotation: None,
            last_rotation_id: None,
            created_at: now,
            updated_at: now,
        }
    }

    #[tokio::test]
    async fn proxy_requires_caller_token_and_checks_host_header() {
        let keyring = Arc::new(EnvelopeKeyring::generate("k1").unwrap());
        let store = Arc::new(SqliteAccountStore::open_in_memory().unwrap());

        // Refuses empty caller_tokens (H1)
        assert!(ProxyState::new(store.clone(), keyring.clone(), ProxyConfig::default()).is_err());

        let proxy = start_proxy(store, keyring).await;
        let client = reqwest::Client::new();

        // Missing auth -> 401
        let unauth = client
            .get(format!("{proxy}/v1/accounts"))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        // Wrong Host header -> 403 (DNS rebinding guard)
        let bad_host = client
            .get(format!("{proxy}/v1/accounts"))
            .bearer_auth(TEST_CALLER_TOKEN)
            .header("Host", "evil.example.com")
            .send()
            .await
            .unwrap();
        assert_eq!(bad_host.status(), StatusCode::FORBIDDEN);

        // Unauthenticated malformed JSON on lease endpoint must return 401, not 400.
        let bad_json_unauth = client
            .post(format!("{proxy}/v1/accounts/acct-1/lease"))
            .header("content-type", "application/json")
            .body("{not-json")
            .send()
            .await
            .unwrap();
        assert_eq!(bad_json_unauth.status(), StatusCode::UNAUTHORIZED);

        // Empty allowed_hosts still defaults to loopback instead of disabling the Host check.
        let loopback_only = ProxyState::new(
            Arc::new(SqliteAccountStore::open_in_memory().unwrap()),
            Arc::new(EnvelopeKeyring::generate("k1").unwrap()),
            ProxyConfig {
                allow_loopback_http: true,
                caller_tokens: vec![SecretString::new(TEST_CALLER_TOKEN).unwrap()],
                allowed_hosts: Vec::new(),
                ..ProxyConfig::default()
            },
        )
        .unwrap();
        let app = build_router(loopback_only);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let evil_host = client
            .get(format!("http://{addr}/v1/accounts"))
            .bearer_auth(TEST_CALLER_TOKEN)
            .header("Host", "attacker.example")
            .send()
            .await
            .unwrap();
        assert_eq!(evil_host.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn proxy_enforces_allowlist_segment_boundary_and_strips_headers_and_cookies() {
        let upstream = start_echo_upstream().await;
        let keyring = Arc::new(EnvelopeKeyring::generate("k1").unwrap());
        let store = Arc::new(SqliteAccountStore::open_in_memory().unwrap());
        store
            .upsert_account(&seed(
                &keyring,
                "acct-1",
                AuthScheme::OAuth2Rotating,
                CustodyMode::ProxyOnly,
                format!("{upstream}/api"),
                Some(Utc::now() + chrono::Duration::hours(1)),
            ))
            .await
            .unwrap();

        let proxy = start_proxy(store, keyring).await;
        let client = reqwest::Client::new();

        // Allowed path injects token, strips spoofed/Connection/forwarded headers & Set-Cookie (H4, M10)
        let resp = client
            .get(format!("{proxy}/v1/proxy/acct-1"))
            .bearer_auth(TEST_CALLER_TOKEN)
            .header("X-Target-URL", format!("{upstream}/api/echo"))
            .header("Cookie", "spoof=1")
            .header("X-Forwarded-For", "1.2.3.4")
            .header("Connection", "x-custom-hop")
            .header("x-custom-hop", "strip-me")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(resp.headers().get("set-cookie").is_none());
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["authorization"], "Bearer real-proxy-token");
        assert_eq!(body["cookie"], "");
        assert_eq!(body["x_custom_hop"], "");
        assert_eq!(body["x_forwarded_for"], "");

        // Segment bypass `/api2/secret` must be 403 (H3)
        let seg_bypass = client
            .get(format!("{proxy}/v1/proxy/acct-1"))
            .bearer_auth(TEST_CALLER_TOKEN)
            .header("X-Target-URL", format!("{upstream}/api2/secret"))
            .send()
            .await
            .unwrap();
        assert_eq!(seg_bypass.status(), StatusCode::FORBIDDEN);

        // Encoded slash `%2f` in path must be 403 (H3)
        let encoded_bypass = client
            .get(format!("{proxy}/v1/proxy/acct-1"))
            .bearer_auth(TEST_CALLER_TOKEN)
            .header("X-Target-URL", format!("{upstream}/api%2f..%2fsecret"))
            .send()
            .await
            .unwrap();
        assert_eq!(encoded_bypass.status(), StatusCode::FORBIDDEN);

        // Double-encoded dot/slash, path-param dot segments, and single-slash scheme bypasses must be 403 (H3)
        let host_port = upstream.trim_start_matches("http://");
        for bad_path in [
            format!("{upstream}/api/%252e%252e/secret"),
            format!("{upstream}/api/%25%32%65/secret"),
            format!("{upstream}/api/..;/secret"),
            format!("{upstream}/api/..%3b/secret"),
            format!("{upstream}/api/.;/secret"),
            format!("http:/{host_port}/api/..%2fsecret?u=://x"),
            format!("http:/{host_port}/api/%252e%252e%252fsecret?u=://x"),
            format!("http:/{host_port}/api/..%5csecret#://x"),
        ] {
            let r = client
                .get(format!("{proxy}/v1/proxy/acct-1"))
                .bearer_auth(TEST_CALLER_TOKEN)
                .header("X-Target-URL", bad_path)
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::FORBIDDEN);
        }

        // Encoded slash in query string MUST be allowed (H3)
        let qs_ok = client
            .get(format!("{proxy}/v1/proxy/acct-1"))
            .bearer_auth(TEST_CALLER_TOKEN)
            .header(
                "X-Target-URL",
                format!("{upstream}/api/echo?redirect=https%3A%2F%2Fexample.com"),
            )
            .send()
            .await
            .unwrap();
        assert_eq!(qs_ok.status(), StatusCode::OK);

        // TRACE method must be 405 (H4)
        let trace = client
            .request(Method::TRACE, format!("{proxy}/v1/proxy/acct-1"))
            .bearer_auth(TEST_CALLER_TOKEN)
            .header("X-Target-URL", format!("{upstream}/api/echo"))
            .send()
            .await
            .unwrap();
        assert_eq!(trace.status(), StatusCode::METHOD_NOT_ALLOWED);
    }

    #[tokio::test]
    async fn lease_endpoint_enforces_custody_scheme_expiry_and_scopes() {
        let keyring = Arc::new(EnvelopeKeyring::generate("k1").unwrap());
        let store = Arc::new(SqliteAccountStore::open_in_memory().unwrap());
        let bounded_future = Some(Utc::now() + chrono::Duration::minutes(10));
        let too_long_future = Some(Utc::now() + chrono::Duration::hours(24));

        store
            .upsert_account(&seed(
                &keyring,
                "acct-po",
                AuthScheme::OAuth2Rotating,
                CustodyMode::ProxyOnly,
                "https://api.example.com".to_string(),
                bounded_future,
            ))
            .await
            .unwrap();
        store
            .upsert_account(&seed(
                &keyring,
                "acct-apikey",
                AuthScheme::ApiKey,
                CustodyMode::ShortLivedLease,
                "https://api.example.com".to_string(),
                bounded_future,
            ))
            .await
            .unwrap();
        store
            .upsert_account(&seed(
                &keyring,
                "acct-noexp",
                AuthScheme::OAuth2Rotating,
                CustodyMode::ShortLivedLease,
                "https://api.example.com".to_string(),
                None,
            ))
            .await
            .unwrap();
        store
            .upsert_account(&seed(
                &keyring,
                "acct-longlived",
                AuthScheme::OAuth2Rotating,
                CustodyMode::ShortLivedLease,
                "https://api.example.com".to_string(),
                too_long_future,
            ))
            .await
            .unwrap();
        store
            .upsert_account(&seed(
                &keyring,
                "acct-lease",
                AuthScheme::OAuth2Rotating,
                CustodyMode::ShortLivedLease,
                "https://api.example.com".to_string(),
                bounded_future,
            ))
            .await
            .unwrap();

        let proxy = start_proxy(store, keyring).await;
        let client = reqwest::Client::new();

        for denied_id in ["acct-po", "acct-apikey", "acct-noexp", "acct-longlived"] {
            let resp = client
                .post(format!("{proxy}/v1/accounts/{denied_id}/lease"))
                .bearer_auth(TEST_CALLER_TOKEN)
                .json(&json!({ "ttl_seconds": 60 }))
                .send()
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::FORBIDDEN,
                "expected 403 for {denied_id}"
            );
        }

        // Caller requests mismatched scope set ["read", "admin"] -> 403 (Medium #2 / H5).
        let scope_mismatch = client
            .post(format!("{proxy}/v1/accounts/acct-lease/lease"))
            .bearer_auth(TEST_CALLER_TOKEN)
            .json(&json!({ "ttl_seconds": 120, "scopes": ["read", "admin"] }))
            .send()
            .await
            .unwrap();
        assert_eq!(scope_mismatch.status(), StatusCode::FORBIDDEN);

        // Exact scope match succeeds.
        let ok = client
            .post(format!("{proxy}/v1/accounts/acct-lease/lease"))
            .bearer_auth(TEST_CALLER_TOKEN)
            .json(&json!({ "ttl_seconds": 120, "scopes": ["read"] }))
            .send()
            .await
            .unwrap();
        assert_eq!(ok.status(), StatusCode::OK);
        let body: serde_json::Value = ok.json().await.unwrap();
        assert_eq!(body["access_token"], "real-proxy-token");
        assert_eq!(body["scopes"], json!(["read"]));
        assert!(body.get("refresh_token").is_none());
    }

    #[tokio::test]
    async fn proxy_streams_and_aborts_oversized_response() {
        let app = Router::new().route("/api/big", get(|| async { vec![b'x'; 2048] }));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let upstream = format!("http://{addr}");

        let keyring = Arc::new(EnvelopeKeyring::generate("k1").unwrap());
        let store = Arc::new(SqliteAccountStore::open_in_memory().unwrap());
        store
            .upsert_account(&seed(
                &keyring,
                "acct-big",
                AuthScheme::OAuth2Rotating,
                CustodyMode::ProxyOnly,
                format!("{upstream}/api"),
                Some(Utc::now() + chrono::Duration::minutes(10)),
            ))
            .await
            .unwrap();

        let state = ProxyState::new(
            store,
            keyring,
            ProxyConfig {
                allow_loopback_http: true,
                max_response_bytes: 512,
                caller_tokens: vec![SecretString::new(TEST_CALLER_TOKEN).unwrap()],
                ..ProxyConfig::default()
            },
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let paddr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, build_router(state)).await.unwrap();
        });

        let resp = reqwest::Client::new()
            .get(format!("http://{paddr}/v1/proxy/acct-big"))
            .bearer_auth(TEST_CALLER_TOKEN)
            .header("X-Target-URL", format!("{upstream}/api/big"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    }
}
