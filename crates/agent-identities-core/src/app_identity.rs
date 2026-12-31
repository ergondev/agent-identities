//! Vendor-neutral multi-platform application identity model, validation, and broker traits.

use std::collections::BTreeSet;
use std::fmt;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::{CoreError, StoreError};
use crate::model::{
    AccessLease, CustodyMode, SecretString, validate_identifier, validate_no_control_chars,
};
use crate::store::StoreResult;

/// Canonical schema identifier for `AppIdentityV1` documents.
pub const APP_IDENTITY_SCHEMA_V1: &str = "agent-identities.app-identity.v1";

/// Error marker emitted when plaintext secret material is requested or exposed improperly.
pub const DENY_NEVER_PRINT: &str = "DENY_NEVER_PRINT";

/// Maximum length for opaque credential and signing certificate reference URIs.
pub const MAX_SECRET_REF_LEN: usize = 512;

/// Maximum length for repository identifiers (`<org>/<repo>`).
pub const MAX_REPOSITORY_LEN: usize = 256;

/// Fail-closed allowlist of opaque URI schemes permitted for `credentialRef` and `signingCertRefs`.
pub const DEFAULT_ALLOWED_REF_SCHEMES: &[&str] =
    &["vault", "keychain", "secret", "kms", "sm", "op", "env"];

/// Supported distribution store ecosystems for an application identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DistributionStore {
    GooglePlay,
    Apple,
    Steam,
    EpicGames,
}

impl DistributionStore {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::GooglePlay => "google_play",
            Self::Apple => "apple",
            Self::Steam => "steam",
            Self::EpicGames => "epic_games",
        }
    }

    /// Returns `true` if the target platform belongs to this distribution store.
    pub fn supports_platform(self, platform: TargetPlatform) -> bool {
        match self {
            Self::GooglePlay => matches!(platform, TargetPlatform::Android),
            Self::Apple => matches!(
                platform,
                TargetPlatform::Ios
                    | TargetPlatform::Ipados
                    | TargetPlatform::Macos
                    | TargetPlatform::Tvos
                    | TargetPlatform::Visionos
                    | TargetPlatform::Watchos
            ),
            Self::Steam | Self::EpicGames => matches!(
                platform,
                TargetPlatform::Windows | TargetPlatform::Linux | TargetPlatform::Macos
            ),
        }
    }
}

impl fmt::Display for DistributionStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Supported target platforms across distribution stores.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetPlatform {
    Android,
    Ios,
    Ipados,
    Macos,
    Tvos,
    Visionos,
    Watchos,
    Windows,
    Linux,
}

impl TargetPlatform {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Android => "android",
            Self::Ios => "ios",
            Self::Ipados => "ipados",
            Self::Macos => "macos",
            Self::Tvos => "tvos",
            Self::Visionos => "visionos",
            Self::Watchos => "watchos",
            Self::Windows => "windows",
            Self::Linux => "linux",
        }
    }
}

impl fmt::Display for TargetPlatform {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Lifecycle state for an [`AppIdentityV1`] record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AppIdentityState {
    #[default]
    Active,
    Rotating,
    Revoked,
}

impl AppIdentityState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Rotating => "rotating",
            Self::Revoked => "revoked",
        }
    }
}

impl fmt::Display for AppIdentityState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Distribution target configuration for a single `(store, platform)` pair.
///
/// Its `Debug` implementation strictly redacts `credential_ref` and `signing_cert_refs`
/// using [`DENY_NEVER_PRINT`] markers.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DistributionTargetV1 {
    pub store: DistributionStore,
    pub platform: TargetPlatform,
    pub app_identifier: String,
    pub custody_mode: CustodyMode,
    pub credential_ref: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signing_cert_refs: Vec<String>,
    #[serde(default)]
    pub enabled: bool,
}

impl DistributionTargetV1 {
    /// Validate store/platform compatibility, identifiers, and opaque reference URIs.
    pub fn validate(&self) -> Result<(), CoreError> {
        if !self.store.supports_platform(self.platform) {
            return Err(CoreError::Validation {
                field: "targets.platform",
                reason: format!(
                    "platform '{}' is not valid for store '{}'",
                    self.platform, self.store
                ),
            });
        }
        validate_identifier("targets.appIdentifier", &self.app_identifier)?;
        validate_opaque_ref_uri("targets.credentialRef", &self.credential_ref)?;
        let mut seen = BTreeSet::new();
        for cert_ref in &self.signing_cert_refs {
            validate_opaque_ref_uri("targets.signingCertRefs", cert_ref)?;
            if !seen.insert(cert_ref.as_str()) {
                return Err(CoreError::Validation {
                    field: "targets.signingCertRefs",
                    reason: "duplicate signing certificate reference".to_string(),
                });
            }
        }
        Ok(())
    }
}

impl fmt::Debug for DistributionTargetV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_certs: Vec<&str> = self
            .signing_cert_refs
            .iter()
            .map(|_| DENY_NEVER_PRINT)
            .collect();
        f.debug_struct("DistributionTargetV1")
            .field("store", &self.store)
            .field("platform", &self.platform)
            .field("app_identifier", &self.app_identifier)
            .field("custody_mode", &self.custody_mode)
            .field("credential_ref", &DENY_NEVER_PRINT)
            .field("signing_cert_refs", &redacted_certs)
            .field("enabled", &self.enabled)
            .finish()
    }
}

/// Vendor-neutral multi-platform application identity record (`agent-identities.app-identity.v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AppIdentityV1 {
    pub schema_version: String,
    pub app_id: String,
    pub repository: String,
    pub namespace: String,
    pub display_name: String,
    pub custody_mode: CustodyMode,
    pub state: AppIdentityState,
    pub generation: u64,
    #[serde(default)]
    pub targets: Vec<DistributionTargetV1>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl AppIdentityV1 {
    /// Expected namespace string derived from `repository`.
    pub fn expected_namespace(repository: &str) -> String {
        format!("app:{repository}")
    }

    /// Validate all schema, namespace, custody mode, and per-target invariants.
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.schema_version != APP_IDENTITY_SCHEMA_V1 {
            return Err(CoreError::Validation {
                field: "schemaVersion",
                reason: format!("expected '{APP_IDENTITY_SCHEMA_V1}'"),
            });
        }
        validate_identifier("appId", &self.app_id)?;
        validate_repository("repository", &self.repository)?;

        let expected_ns = Self::expected_namespace(&self.repository);
        if self.namespace != expected_ns {
            return Err(CoreError::Validation {
                field: "namespace",
                reason: format!("namespace must equal '{expected_ns}'"),
            });
        }

        validate_no_control_chars("displayName", &self.display_name)?;
        if self.display_name.trim().is_empty() {
            return Err(CoreError::Validation {
                field: "displayName",
                reason: "displayName must not be empty".to_string(),
            });
        }

        if self.generation == 0 {
            return Err(CoreError::Validation {
                field: "generation",
                reason: "generation must be >= 1".to_string(),
            });
        }

        let mut seen_pairs = BTreeSet::new();
        for target in &self.targets {
            target.validate()?;
            if !seen_pairs.insert((target.store, target.platform)) {
                return Err(CoreError::Validation {
                    field: "targets",
                    reason: format!(
                        "duplicate target for store '{}' and platform '{}'",
                        target.store, target.platform
                    ),
                });
            }
            if self.custody_mode == CustodyMode::ProxyOnly
                && target.custody_mode == CustodyMode::ShortLivedLease
            {
                return Err(CoreError::Validation {
                    field: "targets.custodyMode",
                    reason: "target cannot widen app custodyMode from proxy_only to short_lived_lease"
                        .to_string(),
                });
            }
        }
        Ok(())
    }

    /// Begin a rotation cycle. Only valid from [`AppIdentityState::Active`].
    pub fn begin_rotation(&mut self, at: DateTime<Utc>) -> Result<(), CoreError> {
        if self.state != AppIdentityState::Active {
            return Err(CoreError::Validation {
                field: "state",
                reason: format!(
                    "cannot begin rotation from state '{}'; expected 'active'",
                    self.state
                ),
            });
        }
        self.state = AppIdentityState::Rotating;
        self.updated_at = at;
        Ok(())
    }

    /// Commit an in-flight rotation, incrementing `generation` and returning to `Active`.
    pub fn commit_rotation(&mut self, at: DateTime<Utc>) -> Result<u64, CoreError> {
        if self.state != AppIdentityState::Rotating {
            return Err(CoreError::Validation {
                field: "state",
                reason: format!(
                    "cannot commit rotation from state '{}'; expected 'rotating'",
                    self.state
                ),
            });
        }
        self.generation = self.generation.checked_add(1).ok_or_else(|| {
            CoreError::KeyRotation("app identity generation overflow".to_string())
        })?;
        self.state = AppIdentityState::Active;
        self.updated_at = at;
        Ok(self.generation)
    }

    /// Revoke the application identity, incrementing `generation` and disabling all targets.
    ///
    /// Revocation is terminal and idempotent-rejected if already revoked.
    pub fn revoke(&mut self, at: DateTime<Utc>) -> Result<u64, CoreError> {
        if self.state == AppIdentityState::Revoked {
            return Err(CoreError::Validation {
                field: "state",
                reason: "app identity is already revoked".to_string(),
            });
        }
        self.generation = self.generation.checked_add(1).ok_or_else(|| {
            CoreError::KeyRotation("app identity generation overflow".to_string())
        })?;
        self.state = AppIdentityState::Revoked;
        for target in &mut self.targets {
            target.enabled = false;
        }
        self.updated_at = at;
        Ok(self.generation)
    }
}

/// Request to obtain signing material or a short-lived signing lease for a target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SigningMaterialRequest {
    pub app_id: String,
    pub namespace: String,
    pub store: DistributionStore,
    pub platform: TargetPlatform,
    pub requested_generation: u64,
    pub ttl_seconds: Option<u64>,
}

/// Opaque signing material handle returned by [`SigningMaterialBroker`].
///
/// Always redacts the underlying handle or token material in `Debug` output with
/// [`DENY_NEVER_PRINT`].
#[derive(Clone)]
pub struct SigningMaterialHandle {
    pub handle_id: String,
    pub app_id: String,
    pub store: DistributionStore,
    pub platform: TargetPlatform,
    pub generation: u64,
    pub custody_mode: CustodyMode,
    pub expires_at: DateTime<Utc>,
    material: Option<SecretString>,
    pub lease: Option<AccessLease>,
}

impl SigningMaterialHandle {
    pub fn proxy_only(
        handle_id: String,
        app_id: String,
        store: DistributionStore,
        platform: TargetPlatform,
        generation: u64,
        expires_at: DateTime<Utc>,
    ) -> Self {
        Self {
            handle_id,
            app_id,
            store,
            platform,
            generation,
            custody_mode: CustodyMode::ProxyOnly,
            expires_at,
            material: None,
            lease: None,
        }
    }

    /// Attach a short-lived signing lease and material to a handle.
    pub fn with_lease(mut self, material: SecretString, lease: AccessLease) -> Self {
        self.custody_mode = CustodyMode::ShortLivedLease;
        self.material = Some(material);
        self.lease = Some(lease);
        self
    }

    /// Explicitly expose short-lived signing material only when custody mode allows it.
    pub fn expose_material(&self) -> Option<&str> {
        if self.custody_mode != CustodyMode::ShortLivedLease {
            return None;
        }
        self.material.as_ref().map(SecretString::expose_secret)
    }
}

impl fmt::Debug for SigningMaterialHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningMaterialHandle")
            .field("handle_id", &self.handle_id)
            .field("app_id", &self.app_id)
            .field("store", &self.store)
            .field("platform", &self.platform)
            .field("generation", &self.generation)
            .field("custody_mode", &self.custody_mode)
            .field("expires_at", &self.expires_at)
            .field("material", &DENY_NEVER_PRINT)
            .field("lease", &self.lease.as_ref().map(|_| DENY_NEVER_PRINT))
            .finish()
    }
}

/// Pluggable persistence contract for [`AppIdentityV1`] records.
#[async_trait]
pub trait AppIdentityStore: Send + Sync {
    async fn get_app_identity(&self, app_id: &str) -> StoreResult<Option<AppIdentityV1>>;

    async fn get_by_namespace(&self, namespace: &str) -> StoreResult<Option<AppIdentityV1>>;

    async fn insert_app_identity(&self, identity: &AppIdentityV1) -> StoreResult<()>;

    async fn update_app_identity_cas(
        &self,
        expected_generation: u64,
        identity: &AppIdentityV1,
    ) -> StoreResult<()>;

    async fn revoke_app_identity(
        &self,
        app_id: &str,
        expected_generation: u64,
        updated_at: DateTime<Utc>,
    ) -> StoreResult<AppIdentityV1>;

    async fn list_app_identities(&self) -> StoreResult<Vec<AppIdentityV1>>;
}

/// Pluggable broker for obtaining signing material or proxy handles without exposing raw keys.
#[async_trait]
pub trait SigningMaterialBroker: Send + Sync {
    async fn acquire_signing_material(
        &self,
        req: &SigningMaterialRequest,
    ) -> Result<SigningMaterialHandle, StoreError>;

    async fn revoke_handle(&self, handle_id: &str) -> StoreResult<bool>;
}

/// Validate a repository slug of the form `<org>/<repo>`.
pub fn validate_repository(field: &'static str, value: &str) -> Result<(), CoreError> {
    validate_no_control_chars(field, value)?;
    if value.is_empty() || value.len() > MAX_REPOSITORY_LEN {
        return Err(CoreError::Validation {
            field,
            reason: format!("must be between 1 and {MAX_REPOSITORY_LEN} characters"),
        });
    }
    let Some((org, repo)) = value.split_once('/') else {
        return Err(CoreError::Validation {
            field,
            reason: "repository must have the form '<org>/<repo>'".to_string(),
        });
    };
    if org.is_empty() || repo.is_empty() || repo.contains('/') {
        return Err(CoreError::Validation {
            field,
            reason: "repository must contain exactly one '/' with non-empty org and repo"
                .to_string(),
        });
    }
    let valid_part = |part: &str| {
        part.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            && !part.starts_with('.')
    };
    if !valid_part(org) || !valid_part(repo) {
        return Err(CoreError::Validation {
            field,
            reason: "repository segments must contain only ASCII alphanumeric, '-', '_', '.'"
                .to_string(),
        });
    }
    Ok(())
}

/// Strictly validate an opaque `credentialRef` or `signingCertRefs` URI.
///
/// Rejects control chars, whitespace, userinfo (`@`), query strings (`?`), fragments (`#`),
/// and non-allowlisted schemes.
pub fn validate_opaque_ref_uri(field: &'static str, raw: &str) -> Result<(), CoreError> {
    validate_no_control_chars(field, raw)?;
    if raw.len() < 3 || raw.len() > MAX_SECRET_REF_LEN {
        return Err(CoreError::InvalidUrl {
            field,
            reason: format!("URI length must be between 3 and {MAX_SECRET_REF_LEN} bytes"),
        });
    }
    if raw.chars().any(char::is_whitespace) {
        return Err(CoreError::InvalidUrl {
            field,
            reason: "URI must not contain whitespace".to_string(),
        });
    }
    let Some((scheme, rest)) = raw.split_once("://") else {
        return Err(CoreError::InvalidUrl {
            field,
            reason: "URI must use an opaque '<scheme>://<path>' format".to_string(),
        });
    };
    if !DEFAULT_ALLOWED_REF_SCHEMES.contains(&scheme) {
        return Err(CoreError::InvalidUrl {
            field,
            reason: format!("unsupported opaque reference scheme '{scheme}'"),
        });
    }
    if rest.is_empty() {
        return Err(CoreError::InvalidUrl {
            field,
            reason: "URI path must not be empty".to_string(),
        });
    }
    if rest.contains(['@', '?', '#']) {
        return Err(CoreError::InvalidUrl {
            field,
            reason: "URI must not contain userinfo ('@'), query ('?'), or fragment ('#')"
                .to_string(),
        });
    }
    if !rest
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b':'))
    {
        return Err(CoreError::InvalidUrl {
            field,
            reason: "URI path contains forbidden characters".to_string(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn sample_time() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 31, 12, 0, 0).unwrap()
    }

    fn make_target(
        store: DistributionStore,
        platform: TargetPlatform,
        app_identifier: &str,
        custody_mode: CustodyMode,
    ) -> DistributionTargetV1 {
        DistributionTargetV1 {
            store,
            platform,
            app_identifier: app_identifier.to_string(),
            custody_mode,
            credential_ref: format!("vault://app/acme-widgets/{}/{}", store, platform),
            signing_cert_refs: vec![format!("kms://org/acme/signing/{}/cert", store)],
            enabled: true,
        }
    }

    #[test]
    fn valid_multi_platform_ios_and_macos() {
        let app = AppIdentityV1 {
            schema_version: APP_IDENTITY_SCHEMA_V1.to_string(),
            app_id: "acme-desktop-suite".to_string(),
            repository: "acme/widgets".to_string(),
            namespace: "app:acme/widgets".to_string(),
            display_name: "Acme Widgets".to_string(),
            custody_mode: CustodyMode::ProxyOnly,
            state: AppIdentityState::Active,
            generation: 1,
            targets: vec![
                make_target(
                    DistributionStore::Apple,
                    TargetPlatform::Ios,
                    "com.acme.widgets.ios",
                    CustodyMode::ProxyOnly,
                ),
                make_target(
                    DistributionStore::Apple,
                    TargetPlatform::Macos,
                    "com.acme.widgets.macos",
                    CustodyMode::ProxyOnly,
                ),
            ],
            created_at: sample_time(),
            updated_at: sample_time(),
        };
        assert!(app.validate().is_ok());
    }

    #[test]
    fn valid_multi_platform_android_ios_tvos_and_reserved_stores() {
        let app = AppIdentityV1 {
            schema_version: APP_IDENTITY_SCHEMA_V1.to_string(),
            app_id: "acme-media".to_string(),
            repository: "acme/media-player".to_string(),
            namespace: "app:acme/media-player".to_string(),
            display_name: "Acme Media Player".to_string(),
            custody_mode: CustodyMode::ShortLivedLease,
            state: AppIdentityState::Active,
            generation: 1,
            targets: vec![
                make_target(
                    DistributionStore::GooglePlay,
                    TargetPlatform::Android,
                    "com.acme.media",
                    CustodyMode::ShortLivedLease,
                ),
                make_target(
                    DistributionStore::Apple,
                    TargetPlatform::Ios,
                    "com.acme.media.ios",
                    CustodyMode::ProxyOnly,
                ),
                make_target(
                    DistributionStore::Apple,
                    TargetPlatform::Tvos,
                    "com.acme.media.tvos",
                    CustodyMode::ProxyOnly,
                ),
                make_target(
                    DistributionStore::Steam,
                    TargetPlatform::Linux,
                    "acme-media-steam",
                    CustodyMode::ProxyOnly,
                ),
                make_target(
                    DistributionStore::EpicGames,
                    TargetPlatform::Windows,
                    "acme-media-epic",
                    CustodyMode::ProxyOnly,
                ),
            ],
            created_at: sample_time(),
            updated_at: sample_time(),
        };
        assert!(app.validate().is_ok());
    }

    #[test]
    fn rejects_invalid_namespace_and_store_platform_mismatch() {
        let mut app = AppIdentityV1 {
            schema_version: APP_IDENTITY_SCHEMA_V1.to_string(),
            app_id: "acme-app".to_string(),
            repository: "acme/app".to_string(),
            namespace: "app:acme/other".to_string(),
            display_name: "Acme App".to_string(),
            custody_mode: CustodyMode::ProxyOnly,
            state: AppIdentityState::Active,
            generation: 1,
            targets: vec![make_target(
                DistributionStore::GooglePlay,
                TargetPlatform::Ios,
                "com.acme.app",
                CustodyMode::ProxyOnly,
            )],
            created_at: sample_time(),
            updated_at: sample_time(),
        };
        assert!(app.validate().is_err());

        app.namespace = "app:acme/app".to_string();
        assert!(app.validate().is_err());

        app.targets[0].store = DistributionStore::Apple;
        assert!(app.validate().is_ok());
    }

    #[test]
    fn rejects_target_custody_widening() {
        let app = AppIdentityV1 {
            schema_version: APP_IDENTITY_SCHEMA_V1.to_string(),
            app_id: "acme-app".to_string(),
            repository: "acme/app".to_string(),
            namespace: "app:acme/app".to_string(),
            display_name: "Acme App".to_string(),
            custody_mode: CustodyMode::ProxyOnly,
            state: AppIdentityState::Active,
            generation: 1,
            targets: vec![make_target(
                DistributionStore::Apple,
                TargetPlatform::Visionos,
                "com.acme.app.vision",
                CustodyMode::ShortLivedLease,
            )],
            created_at: sample_time(),
            updated_at: sample_time(),
        };
        assert!(app.validate().is_err());
    }

    #[test]
    fn rejects_bad_opaque_ref_uris() {
        for bad in [
            "https://example.com/secret",
            "vault://user:pass@acme/secret",
            "vault://acme/secret?version=1",
            "vault://acme/secret#frag",
            "vault://acme/secret\nnewline",
            "kms://",
            "secret://acme/with space",
        ] {
            assert!(
                validate_opaque_ref_uri("credentialRef", bad).is_err(),
                "expected URI to be rejected: {bad:?}"
            );
        }
        assert!(validate_opaque_ref_uri("credentialRef", "vault://acme/apps/my-app:key").is_ok());
        assert!(validate_opaque_ref_uri("signingCertRefs", "kms://acme/certs/dist-2026").is_ok());
    }

    #[test]
    fn debug_output_redacts_secrets_with_deny_never_print() {
        let target = DistributionTargetV1 {
            store: DistributionStore::Apple,
            platform: TargetPlatform::Watchos,
            app_identifier: "com.acme.watch".to_string(),
            custody_mode: CustodyMode::ProxyOnly,
            credential_ref: "vault://secret/super-sensitive-cred".to_string(),
            signing_cert_refs: vec!["kms://secret/private-signing-cert".to_string()],
            enabled: true,
        };
        let dbg = format!("{target:?}");
        assert!(!dbg.contains("super-sensitive-cred"));
        assert!(!dbg.contains("private-signing-cert"));
        assert!(dbg.contains(DENY_NEVER_PRINT));

        let lease = AccessLease::new(
            "lease-1".to_string(),
            "acct-1".to_string(),
            2,
            SecretString::new("tok_do_not_print").unwrap(),
            sample_time(),
            vec!["release:upload".to_string()],
        );
        let handle = SigningMaterialHandle::proxy_only(
            "handle-1".to_string(),
            "acme-app".to_string(),
            DistributionStore::Apple,
            TargetPlatform::Ios,
            2,
            sample_time(),
        )
        .with_lease(SecretString::new("p12_do_not_print").unwrap(), lease);
        let handle_dbg = format!("{handle:?}");
        assert!(!handle_dbg.contains("tok_do_not_print"));
        assert!(!handle_dbg.contains("p12_do_not_print"));
        assert!(handle_dbg.contains(DENY_NEVER_PRINT));
    }

    #[test]
    fn rotation_and_revocation_state_transitions() {
        let t0 = sample_time();
        let t1 = Utc.with_ymd_and_hms(2026, 12, 31, 13, 0, 0).unwrap();
        let t2 = Utc.with_ymd_and_hms(2026, 12, 31, 14, 0, 0).unwrap();

        let mut app = AppIdentityV1 {
            schema_version: APP_IDENTITY_SCHEMA_V1.to_string(),
            app_id: "acme-app".to_string(),
            repository: "acme/app".to_string(),
            namespace: "app:acme/app".to_string(),
            display_name: "Acme App".to_string(),
            custody_mode: CustodyMode::ProxyOnly,
            state: AppIdentityState::Active,
            generation: 1,
            targets: vec![make_target(
                DistributionStore::Apple,
                TargetPlatform::Ipados,
                "com.acme.ipad",
                CustodyMode::ProxyOnly,
            )],
            created_at: t0,
            updated_at: t0,
        };

        assert!(app.commit_rotation(t1).is_err());
        app.begin_rotation(t1).unwrap();
        assert_eq!(app.state, AppIdentityState::Rotating);
        assert!(app.begin_rotation(t1).is_err());

        let new_gen = app.commit_rotation(t2).unwrap();
        assert_eq!(new_gen, 2);
        assert_eq!(app.state, AppIdentityState::Active);
        assert_eq!(app.generation, 2);

        let revoked_gen = app.revoke(t2).unwrap();
        assert_eq!(revoked_gen, 3);
        assert_eq!(app.state, AppIdentityState::Revoked);
        assert!(!app.targets[0].enabled);

        assert!(app.begin_rotation(t2).is_err());
        assert!(app.commit_rotation(t2).is_err());
        assert!(app.revoke(t2).is_err());
    }
}
