use std::collections::{BTreeMap, HashSet};
use std::fmt;

use chrono::{DateTime, Utc};
use serde::de::{self, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use url::Url;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::envelope::EncryptedEnvelope;
use crate::error::CoreError;

/// Redacted, zeroizing wrapper for secret strings (tokens, API keys, cookies, assertions).
///
/// Its `Debug` implementation always emits `[REDACTED]` so secrets cannot leak into logs
/// or error formatting.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct SecretString(String);

impl SecretString {
    pub fn new(value: impl Into<String>) -> Result<Self, CoreError> {
        let s = value.into();
        if s.is_empty() {
            return Err(CoreError::Validation {
                field: "secret",
                reason: "secret value must not be empty".to_string(),
            });
        }
        validate_no_control_chars("secret", &s)?;
        Ok(Self(s))
    }

    /// Borrow the underlying secret string explicitly at use sites.
    pub fn expose_secret(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString([REDACTED])")
    }
}

/// Supported authentication schemes for connected accounts.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthScheme {
    OAuth2Rotating,
    OAuth2Static,
    OidcFederated,
    SamlSso,
    CookieCsrf,
    ApiKey,
    Mtls,
    BrokerCredentials,
    CustomPlugin(String),
}

impl AuthScheme {
    pub fn as_key(&self) -> String {
        match self {
            Self::OAuth2Rotating => "oauth2_rotating".to_string(),
            Self::OAuth2Static => "oauth2_static".to_string(),
            Self::OidcFederated => "oidc_federated".to_string(),
            Self::SamlSso => "saml_sso".to_string(),
            Self::CookieCsrf => "cookie_csrf".to_string(),
            Self::ApiKey => "api_key".to_string(),
            Self::Mtls => "mtls".to_string(),
            Self::BrokerCredentials => "broker_credentials".to_string(),
            Self::CustomPlugin(name) => format!("custom:{name}"),
        }
    }

    /// Returns `true` for schemes that support write-ahead refresh token rotation.
    pub fn is_rotatable(&self) -> bool {
        matches!(
            self,
            Self::OAuth2Rotating | Self::OidcFederated | Self::CustomPlugin(_)
        )
    }

    /// Returns `true` for static/long-lived schemes that must never be handed out as leases.
    pub fn is_static_lease_forbidden(&self) -> bool {
        matches!(
            self,
            Self::ApiKey | Self::Mtls | Self::CookieCsrf | Self::BrokerCredentials
        )
    }
}

impl fmt::Display for AuthScheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.as_key())
    }
}

/// Controls whether callers may request short-lived access leases or must use proxy-only access.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CustodyMode {
    /// Agents may only reach upstreams through the auth proxy; no tokens are ever returned.
    #[default]
    ProxyOnly,
    /// Agents may request strictly bounded short-lived access leases (never refresh tokens).
    ShortLivedLease,
}

/// Lifecycle and rotation state of a connected account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RotationState {
    #[default]
    Active,
    PendingRotation,
    RecoveryNeeded,
    Revoked,
    Expired,
}

impl RotationState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::PendingRotation => "pending_rotation",
            Self::RecoveryNeeded => "recovery_needed",
            Self::Revoked => "revoked",
            Self::Expired => "expired",
        }
    }
}

impl fmt::Display for RotationState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Metadata persisted during an in-flight write-ahead refresh token rotation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotationMetadata {
    pub rotation_id: String,
    pub idempotency_key: String,
    pub fencing_token: u64,
    pub started_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error_reason: Option<String>,
}

/// Full persisted connected-account record.
///
/// Secret fields are always stored as [`EncryptedEnvelope`] values bound to
/// `(account_id, field, token_generation)` via AEAD AAD.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectedAccount {
    pub account_id: String,
    pub provider: String,
    pub display_name: String,
    pub scheme: AuthScheme,
    pub custody_mode: CustodyMode,
    pub rotation_state: RotationState,
    pub token_generation: u64,
    #[serde(default)]
    pub fencing_token: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_rotation_id: Option<String>,
    pub allowed_upstreams: Vec<String>,
    #[serde(default)]
    pub granted_scopes: Vec<String>,
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_endpoint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encrypted_access_token: Option<EncryptedEnvelope>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encrypted_refresh_token: Option<EncryptedEnvelope>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encrypted_client_secret: Option<EncryptedEnvelope>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encrypted_cookie_header: Option<EncryptedEnvelope>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encrypted_csrf_token: Option<EncryptedEnvelope>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access_token_expires_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pending_rotation: Option<RotationMetadata>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl ConnectedAccount {
    /// Validate invariants across account identifiers, URLs, and metadata.
    pub fn validate(&self, allow_loopback_http: bool) -> Result<(), CoreError> {
        validate_identifier("account_id", &self.account_id)?;
        validate_identifier("provider", &self.provider)?;
        validate_no_control_chars("display_name", &self.display_name)?;
        if self.display_name.trim().is_empty() {
            return Err(CoreError::Validation {
                field: "display_name",
                reason: "display_name must not be empty".to_string(),
            });
        }
        if let Some(ref endpoint) = self.token_endpoint {
            validate_endpoint_url("token_endpoint", endpoint, allow_loopback_http)?;
        }
        if let Some(ref cid) = self.client_id {
            validate_no_control_chars("client_id", cid)?;
        }
        for upstream in &self.allowed_upstreams {
            validate_endpoint_url("allowed_upstreams", upstream, allow_loopback_http)?;
        }
        for scope in &self.granted_scopes {
            validate_no_control_chars("granted_scopes", scope)?;
        }
        for (k, v) in &self.metadata {
            validate_no_control_chars("metadata.key", k)?;
            validate_no_control_chars("metadata.value", v)?;
        }
        if let AuthScheme::CustomPlugin(ref name) = self.scheme {
            validate_identifier("custom_plugin", name)?;
        }
        Ok(())
    }

    /// Produce a non-secret summary suitable for API, CLI, and MCP responses.
    pub fn summary(&self) -> AccountSummary {
        AccountSummary {
            account_id: self.account_id.clone(),
            provider: self.provider.clone(),
            display_name: self.display_name.clone(),
            scheme: self.scheme.clone(),
            custody_mode: self.custody_mode,
            rotation_state: self.rotation_state,
            token_generation: self.token_generation,
            allowed_upstreams: self.allowed_upstreams.clone(),
            granted_scopes: self.granted_scopes.clone(),
            access_token_expires_at: self.access_token_expires_at,
            updated_at: self.updated_at,
        }
    }
}

/// Safe public view of a connected account containing no secret material or envelopes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountSummary {
    pub account_id: String,
    pub provider: String,
    pub display_name: String,
    pub scheme: AuthScheme,
    pub custody_mode: CustodyMode,
    pub rotation_state: RotationState,
    pub token_generation: u64,
    pub allowed_upstreams: Vec<String>,
    #[serde(default)]
    pub granted_scopes: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access_token_expires_at: Option<DateTime<Utc>>,
    pub updated_at: DateTime<Utc>,
}

/// Short-lived access lease issued only for accounts configured with [`CustodyMode::ShortLivedLease`].
///
/// Never carries a refresh token or long-lived credential.
#[derive(Clone, Serialize, Deserialize)]
pub struct AccessLease {
    pub lease_id: String,
    pub account_id: String,
    pub token_generation: u64,
    #[serde(serialize_with = "serialize_redacted_placeholder", skip_deserializing)]
    token_redacted: &'static str,
    #[serde(skip)]
    access_token: Option<SecretString>,
    pub expires_at: DateTime<Utc>,
    #[serde(default)]
    pub scopes: Vec<String>,
}

fn serialize_redacted_placeholder<S>(value: &&'static str, serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    serializer.serialize_str(value)
}

impl AccessLease {
    pub fn new(
        lease_id: String,
        account_id: String,
        token_generation: u64,
        access_token: SecretString,
        expires_at: DateTime<Utc>,
        scopes: Vec<String>,
    ) -> Self {
        Self {
            lease_id,
            account_id,
            token_generation,
            token_redacted: "[REDACTED]",
            access_token: Some(access_token),
            expires_at,
            scopes,
        }
    }

    /// Explicitly expose the short-lived access token when injecting or delivering a lease.
    pub fn expose_access_token(&self) -> Option<&str> {
        self.access_token.as_ref().map(SecretString::expose_secret)
    }

    /// Return a JSON payload suitable for redacted CLI/MCP output.
    pub fn redacted_metadata(&self) -> serde_json::Value {
        serde_json::json!({
            "lease_id": self.lease_id,
            "account_id": self.account_id,
            "token_generation": self.token_generation,
            "access_token": "[REDACTED]",
            "expires_at": self.expires_at,
            "scopes": self.scopes,
        })
    }
}

impl fmt::Debug for AccessLease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccessLease")
            .field("lease_id", &self.lease_id)
            .field("account_id", &self.account_id)
            .field("token_generation", &self.token_generation)
            .field("access_token", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .field("scopes", &self.scopes)
            .finish()
    }
}

/// Federated identity assertion (e.g., OIDC ID token or SAML assertion reference).
#[derive(Clone, Serialize, Deserialize)]
pub struct FederatedAssertion {
    pub issuer: String,
    pub subject: String,
    pub audience: String,
    pub expires_at: DateTime<Utc>,
    #[serde(skip)]
    assertion_value: Option<SecretString>,
}

impl FederatedAssertion {
    pub fn new(
        issuer: String,
        subject: String,
        audience: String,
        expires_at: DateTime<Utc>,
        assertion_value: SecretString,
    ) -> Self {
        Self {
            issuer,
            subject,
            audience,
            expires_at,
            assertion_value: Some(assertion_value),
        }
    }

    pub fn expose_assertion(&self) -> Option<&str> {
        self.assertion_value
            .as_ref()
            .map(SecretString::expose_secret)
    }
}

impl fmt::Debug for FederatedAssertion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FederatedAssertion")
            .field("issuer", &self.issuer)
            .field("subject", &self.subject)
            .field("audience", &self.audience)
            .field("expires_at", &self.expires_at)
            .field("assertion_value", &"[REDACTED]")
            .finish()
    }
}

/// Append-only audit event recording account lifecycle and rotation transitions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub event_id: String,
    pub account_id: String,
    pub event_type: String,
    pub detail: String,
    pub created_at: DateTime<Utc>,
}

/// Reject ASCII control characters, CRLF, and NUL bytes.
pub fn validate_no_control_chars(field: &'static str, value: &str) -> Result<(), CoreError> {
    if value.chars().any(|c| c.is_control()) {
        return Err(CoreError::Validation {
            field,
            reason: "contains forbidden control characters, CRLF, or NUL".to_string(),
        });
    }
    Ok(())
}

/// Validate a strict identifier (`[A-Za-z0-9._:-]+`, max 128 chars, no control chars).
pub fn validate_identifier(field: &'static str, value: &str) -> Result<(), CoreError> {
    validate_no_control_chars(field, value)?;
    if value.is_empty() || value.len() > 128 {
        return Err(CoreError::Validation {
            field,
            reason: "must be between 1 and 128 characters".to_string(),
        });
    }
    if !value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':'))
    {
        return Err(CoreError::Validation {
            field,
            reason: "must contain only ASCII alphanumeric characters or '.', '_', '-', ':'"
                .to_string(),
        });
    }
    Ok(())
}

/// Validate an endpoint URL.
///
/// Only `https://` URLs are allowed by default. Loopback `http://127.0.0.1`,
/// `http://localhost`, and `http://[::1]` are permitted only when
/// `allow_loopback_http` is `true`.
pub fn validate_endpoint_url(
    field: &'static str,
    raw: &str,
    allow_loopback_http: bool,
) -> Result<Url, CoreError> {
    validate_no_control_chars(field, raw)?;
    let parsed = Url::parse(raw).map_err(|e| CoreError::InvalidUrl {
        field,
        reason: e.to_string(),
    })?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(CoreError::InvalidUrl {
            field,
            reason: "embedded URL credentials are not allowed".to_string(),
        });
    }
    let host = parsed.host_str().ok_or_else(|| CoreError::InvalidUrl {
        field,
        reason: "URL must include a host".to_string(),
    })?;
    match parsed.scheme() {
        "https" => Ok(parsed),
        "http" if allow_loopback_http && is_loopback_host(host) => Ok(parsed),
        "http" => Err(CoreError::InvalidUrl {
            field,
            reason: "plain http:// is disallowed (only https:// or loopback dev mode)".to_string(),
        }),
        other => Err(CoreError::InvalidUrl {
            field,
            reason: format!("unsupported URL scheme '{other}'"),
        }),
    }
}

fn is_loopback_host(host: &str) -> bool {
    matches!(host, "127.0.0.1" | "localhost" | "::1" | "[::1]")
}

/// Parse JSON while rejecting duplicate object keys at every nesting depth.
pub fn parse_json_no_duplicate_keys<T>(input: &str) -> Result<T, CoreError>
where
    T: for<'de> Deserialize<'de>,
{
    let mut de = serde_json::Deserializer::from_str(input);
    let value = UniqueJsonValue::deserialize(&mut de).map_err(|e| {
        let msg = e.to_string();
        if let Some(rest) = msg.strip_prefix("duplicate key: ") {
            let key = rest.split(" at line ").next().unwrap_or(rest);
            CoreError::DuplicateJsonKey {
                key: key.to_string(),
            }
        } else {
            CoreError::JsonParse(msg)
        }
    })?;
    de.end().map_err(|e| CoreError::JsonParse(e.to_string()))?;
    serde_json::from_value(value.0).map_err(|e| CoreError::JsonParse(e.to_string()))
}

struct UniqueJsonValue(serde_json::Value);

impl<'de> Deserialize<'de> for UniqueJsonValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct UniqueVisitor;

        impl<'de> Visitor<'de> for UniqueVisitor {
            type Value = serde_json::Value;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("any valid JSON value with unique object keys")
            }

            fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
                Ok(serde_json::Value::Bool(v))
            }

            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
                Ok(serde_json::Value::Number(v.into()))
            }

            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
                Ok(serde_json::Value::Number(v.into()))
            }

            fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                serde_json::Number::from_f64(v)
                    .map(serde_json::Value::Number)
                    .ok_or_else(|| E::custom("non-finite float"))
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(serde_json::Value::String(v.to_string()))
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(serde_json::Value::String(v))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(serde_json::Value::Null)
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(serde_json::Value::Null)
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: de::SeqAccess<'de>,
            {
                let mut items = Vec::new();
                while let Some(elem) = seq.next_element::<UniqueJsonValue>()? {
                    items.push(elem.0);
                }
                Ok(serde_json::Value::Array(items))
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut seen = HashSet::new();
                let mut obj = serde_json::Map::new();
                while let Some((key, val)) = map.next_entry::<String, UniqueJsonValue>()? {
                    if !seen.insert(key.clone()) {
                        return Err(de::Error::custom(format!("duplicate key: {key}")));
                    }
                    obj.insert(key, val.0);
                }
                Ok(serde_json::Value::Object(obj))
            }
        }

        deserializer
            .deserialize_any(UniqueVisitor)
            .map(UniqueJsonValue)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_string_redacts_debug_and_rejects_control_chars() {
        let s = SecretString::new("tok_super_secret").unwrap();
        assert_eq!(format!("{s:?}"), "SecretString([REDACTED])");
        assert!(!format!("{s:?}").contains("tok_super_secret"));

        assert!(SecretString::new("bad\r\nheader").is_err());
        assert!(SecretString::new("bad\0nul").is_err());
        assert!(SecretString::new("").is_err());
    }

    #[test]
    fn url_validation_enforces_https() {
        assert!(
            validate_endpoint_url("endpoint", "https://api.example.com/oauth/token", false).is_ok()
        );
        assert!(
            validate_endpoint_url("endpoint", "http://api.example.com/oauth/token", false).is_err()
        );
        assert!(validate_endpoint_url("endpoint", "http://127.0.0.1:8080/token", false).is_err());
        assert!(validate_endpoint_url("endpoint", "http://127.0.0.1:8080/token", true).is_ok());
        assert!(validate_endpoint_url("endpoint", "http://localhost:3000/token", true).is_ok());
        assert!(
            validate_endpoint_url("endpoint", "https://user:pass@example.com/token", false)
                .is_err()
        );
    }

    #[test]
    fn parse_json_rejects_duplicate_keys() {
        let dup = r#"{"account_id":"a","account_id":"b"}"#;
        let err = parse_json_no_duplicate_keys::<serde_json::Value>(dup).unwrap_err();
        assert!(matches!(err, CoreError::DuplicateJsonKey { key } if key == "account_id"));

        let nested_dup = r#"{"outer":{"x":1,"x":2}}"#;
        assert!(parse_json_no_duplicate_keys::<serde_json::Value>(nested_dup).is_err());

        let clean = r#"{"outer":{"x":1,"y":2}}"#;
        assert!(parse_json_no_duplicate_keys::<serde_json::Value>(clean).is_ok());
    }
}
