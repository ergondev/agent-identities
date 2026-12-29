use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use thiserror::Error;

use crate::model::{AuthScheme, ConnectedAccount, SecretString};

/// Inputs passed to an [`AuthPlugin`] during a refresh or token exchange.
#[derive(Debug)]
pub struct RefreshRequest<'a> {
    pub account: &'a ConnectedAccount,
    pub current_refresh_token: Option<&'a SecretString>,
    pub client_secret: Option<&'a SecretString>,
    pub rotation_id: &'a str,
    pub idempotency_key: &'a str,
}

/// Result returned by an upstream [`AuthPlugin::refresh`] call.
#[derive(Debug)]
pub struct RefreshOutcome {
    pub access_token: SecretString,
    /// Present when the upstream issued a new single-use rotating refresh token.
    pub new_refresh_token: Option<SecretString>,
    pub expires_at: Option<DateTime<Utc>>,
}

/// Failure modes returned by an upstream [`AuthPlugin`].
#[derive(Debug, Error)]
pub enum UpstreamRefreshError {
    #[error("permanent upstream rejection: {0}")]
    Permanent(String),

    #[error("transient upstream failure: {0}")]
    Transient(String),

    #[error("indeterminate upstream outcome (possible token consumption): {0}")]
    Indeterminate(String),
}

/// Pluggable authentication protocol adapter.
#[async_trait]
pub trait AuthPlugin: Send + Sync {
    /// Scheme handled by this plugin.
    fn scheme(&self) -> AuthScheme;

    /// Pre-flight check invoked BEFORE entering `PendingRotation`.
    ///
    /// Stub or unconfigured plugins return `Err(reason)` so callers fail fast
    /// without mutating store state.
    fn can_refresh(&self, _account: &ConnectedAccount) -> Result<(), String> {
        Ok(())
    }

    /// Perform an access-token refresh or credential renewal against the upstream provider.
    async fn refresh(
        &self,
        request: RefreshRequest<'_>,
    ) -> Result<RefreshOutcome, UpstreamRefreshError>;
}

/// Registry mapping [`AuthScheme`] keys to concrete [`AuthPlugin`] implementations.
#[derive(Default)]
pub struct PluginRegistry {
    plugins: HashMap<String, Arc<dyn AuthPlugin>>,
}

impl PluginRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a registry pre-populated with all built-in reference plugins.
    pub fn with_defaults() -> Self {
        let mut reg = Self::new();
        reg.register(Arc::new(OAuth2RotatingPlugin));
        reg.register(Arc::new(ApiKeyPlugin));
        reg.register(Arc::new(CookieCsrfPlugin));
        reg.register(Arc::new(FederatedOidcPlugin));
        reg.register(Arc::new(BrokerCredentialsPlugin));
        reg
    }

    pub fn register(&mut self, plugin: Arc<dyn AuthPlugin>) {
        self.plugins.insert(plugin.scheme().as_key(), plugin);
    }

    pub fn get(&self, scheme: &AuthScheme) -> Option<Arc<dyn AuthPlugin>> {
        self.plugins.get(&scheme.as_key()).cloned()
    }

    pub fn registered_schemes(&self) -> Vec<String> {
        let mut keys: Vec<String> = self.plugins.keys().cloned().collect();
        keys.sort_unstable();
        keys
    }
}

/// Reference plugin for single-use rotating OAuth 2.0 refresh tokens.
///
/// Production deployments replace or wrap this with an HTTP token-endpoint adapter.
pub struct OAuth2RotatingPlugin;

#[async_trait]
impl AuthPlugin for OAuth2RotatingPlugin {
    fn scheme(&self) -> AuthScheme {
        AuthScheme::OAuth2Rotating
    }

    fn can_refresh(&self, _account: &ConnectedAccount) -> Result<(), String> {
        Err("OAuth2RotatingPlugin requires a configured upstream HTTP adapter".to_string())
    }

    async fn refresh(
        &self,
        _request: RefreshRequest<'_>,
    ) -> Result<RefreshOutcome, UpstreamRefreshError> {
        Err(UpstreamRefreshError::Permanent(
            "OAuth2RotatingPlugin requires a configured upstream HTTP adapter".to_string(),
        ))
    }
}

/// Reference plugin for static API keys (no upstream refresh required).
pub struct ApiKeyPlugin;

#[async_trait]
impl AuthPlugin for ApiKeyPlugin {
    fn scheme(&self) -> AuthScheme {
        AuthScheme::ApiKey
    }

    fn can_refresh(&self, _account: &ConnectedAccount) -> Result<(), String> {
        Err("api_key accounts do not support refresh rotation".to_string())
    }

    async fn refresh(
        &self,
        _request: RefreshRequest<'_>,
    ) -> Result<RefreshOutcome, UpstreamRefreshError> {
        Err(UpstreamRefreshError::Permanent(
            "api_key accounts do not support refresh rotation".to_string(),
        ))
    }
}

/// Reference plugin for session cookie + CSRF header authentication.
pub struct CookieCsrfPlugin;

#[async_trait]
impl AuthPlugin for CookieCsrfPlugin {
    fn scheme(&self) -> AuthScheme {
        AuthScheme::CookieCsrf
    }

    fn can_refresh(&self, _account: &ConnectedAccount) -> Result<(), String> {
        Err("cookie_csrf session renewal requires an external interactive refresh flow".to_string())
    }

    async fn refresh(
        &self,
        _request: RefreshRequest<'_>,
    ) -> Result<RefreshOutcome, UpstreamRefreshError> {
        Err(UpstreamRefreshError::Permanent(
            "cookie_csrf session renewal requires an external interactive refresh flow".to_string(),
        ))
    }
}

/// Reference plugin for OIDC federated identity assertions.
pub struct FederatedOidcPlugin;

#[async_trait]
impl AuthPlugin for FederatedOidcPlugin {
    fn scheme(&self) -> AuthScheme {
        AuthScheme::OidcFederated
    }

    fn can_refresh(&self, _account: &ConnectedAccount) -> Result<(), String> {
        Err(
            "oidc_federated assertion exchange requires a configured federation adapter"
                .to_string(),
        )
    }

    async fn refresh(
        &self,
        _request: RefreshRequest<'_>,
    ) -> Result<RefreshOutcome, UpstreamRefreshError> {
        Err(UpstreamRefreshError::Permanent(
            "oidc_federated assertion exchange requires a configured federation adapter"
                .to_string(),
        ))
    }
}

/// Reference plugin for external `agent-broker` delegated credentials.
pub struct BrokerCredentialsPlugin;

#[async_trait]
impl AuthPlugin for BrokerCredentialsPlugin {
    fn scheme(&self) -> AuthScheme {
        AuthScheme::BrokerCredentials
    }

    fn can_refresh(&self, _account: &ConnectedAccount) -> Result<(), String> {
        Err("broker_credentials renewal requires a configured agent-broker client".to_string())
    }

    async fn refresh(
        &self,
        _request: RefreshRequest<'_>,
    ) -> Result<RefreshOutcome, UpstreamRefreshError> {
        Err(UpstreamRefreshError::Permanent(
            "broker_credentials renewal requires a configured agent-broker client".to_string(),
        ))
    }
}
