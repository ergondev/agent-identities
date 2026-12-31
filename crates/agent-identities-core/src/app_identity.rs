//! Vendor-neutral multi-platform application identity model, validation, and broker traits.
//!
//! Note: `agent-identities` validates reference URI syntax, traversal safety, and shared
//! `org:<org>/<name>` certificate references. Enforcement that app-scoped secret references
//! stay bound to `secretNamespace` (`app:<repository>`) is performed by `agent-broker`.

use std::collections::BTreeSet;
use std::fmt;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::{CoreError, StoreError};
use crate::model::{AccessLease, CustodyMode, SecretString, validate_no_control_chars};
use crate::store::StoreResult;

/// Canonical schema identifier for `AppIdentityV1` documents.
pub const APP_IDENTITY_SCHEMA_V1: &str = "agent-foundry.app-identity.v1";

/// Error marker emitted when plaintext secret material is requested or exposed improperly.
pub const DENY_NEVER_PRINT: &str = "DENY_NEVER_PRINT";

/// Maximum length for opaque credential reference URIs.
pub const MAX_SECRET_REF_LEN: usize = 512;

/// Maximum length for repository identifiers (`<org>/<repo>`).
pub const MAX_REPOSITORY_LEN: usize = 200;

/// Maximum length for `appIdentityId`.
pub const MAX_APP_IDENTITY_ID_LEN: usize = 64;

/// Maximum length for `approvalRef`.
pub const MAX_APPROVAL_REF_LEN: usize = 128;

/// Maximum length for `appIdentifier`.
pub const MAX_APP_IDENTIFIER_LEN: usize = 128;

/// Maximum number of `distributionTargets` per `AppIdentityV1`.
pub const MAX_DISTRIBUTION_TARGETS: usize = 16;

/// Maximum number of `signingCertRefs` per `DistributionTargetV1`.
pub const MAX_SIGNING_CERT_REFS: usize = 16;

/// Maximum permitted generation (`2^53 - 1`, IEEE-754 safe integer).
pub const MAX_GENERATION: u64 = 9_007_199_254_740_991;

/// Fail-closed allowlist of opaque URI schemes permitted for `credentialRef`.
pub const DEFAULT_ALLOWED_REF_SCHEMES: &[&str] =
    &["vault", "keychain", "secret", "kms", "sm", "op", "env"];

/// Supported distribution store vendors for an application identity.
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

    /// Returns `true` if the target platform belongs to this distribution vendor.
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
            Self::Steam => matches!(
                platform,
                TargetPlatform::Windows | TargetPlatform::Linux | TargetPlatform::Macos
            ),
            Self::EpicGames => matches!(
                platform,
                TargetPlatform::Windows
                    | TargetPlatform::Linux
                    | TargetPlatform::Macos
                    | TargetPlatform::Android
                    | TargetPlatform::Ios
            ),
        }
    }

    /// Return the required [`PermissionTemplate`] for this vendor.
    pub fn required_permission_template(self) -> PermissionTemplate {
        match self {
            Self::GooglePlay => PermissionTemplate::AndroidAppReleaseFull,
            Self::Apple => PermissionTemplate::ApplePerAppKeySharedOrgCert,
            Self::Steam => PermissionTemplate::SteamDepotUpload,
            Self::EpicGames => PermissionTemplate::EpicGamesBuildUpload,
        }
    }
}

impl fmt::Display for DistributionStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Permission template bound to a distribution vendor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PermissionTemplate {
    AndroidAppReleaseFull,
    ApplePerAppKeySharedOrgCert,
    SteamDepotUpload,
    EpicGamesBuildUpload,
}

impl PermissionTemplate {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AndroidAppReleaseFull => "android_app_release_full",
            Self::ApplePerAppKeySharedOrgCert => "apple_per_app_key_shared_org_cert",
            Self::SteamDepotUpload => "steam_depot_upload",
            Self::EpicGamesBuildUpload => "epic_games_build_upload",
        }
    }
}

impl fmt::Display for PermissionTemplate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Supported target platforms across distribution vendors.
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

/// Lifecycle status for an [`AppIdentityV1`] record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AppIdentityState {
    #[default]
    PendingBootstrap,
    Active,
    Rotating,
    Revoked,
}

impl AppIdentityState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PendingBootstrap => "pending_bootstrap",
            Self::Active => "active",
            Self::Rotating => "rotating",
            Self::Revoked => "revoked",
        }
    }

    /// Returns `true` if transitioning from `self` to `next` is permitted.
    ///
    /// `Revoked` is terminal and may never transition back to `Active`, `PendingBootstrap`,
    /// or `Rotating`.
    pub fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::PendingBootstrap, Self::Active | Self::Revoked)
                | (Self::Active, Self::Rotating | Self::Revoked)
                | (Self::Rotating, Self::Active | Self::Revoked)
        )
    }
}

impl fmt::Display for AppIdentityState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

fn is_false(v: &bool) -> bool {
    !*v
}

/// Distribution target configuration for a vendor and one or more platforms.
///
/// Matches the canonical `agent-foundry.app-identity.v1` JSON Schema without extra store
/// metadata fields. Its `Debug` implementation strictly redacts `credential_ref` and
/// `signing_cert_refs` using [`DENY_NEVER_PRINT`] markers.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DistributionTargetV1 {
    pub vendor: DistributionStore,
    pub platforms: Vec<TargetPlatform>,
    pub app_identifier: String,
    pub permission_template: PermissionTemplate,
    pub credential_ref: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signing_cert_refs: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub direct_distribution: bool,
}

impl DistributionTargetV1 {
    /// Validate vendor/platform/template compatibility, identifiers, and reference URIs.
    ///
    /// Note: Enforcement that app-scoped credential references stay bound to the owning
    /// project namespace (`app:<repository>`) is performed by `agent-broker`.
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.platforms.is_empty() || self.platforms.len() > 9 {
            return Err(CoreError::Validation {
                field: "distributionTargets.platforms",
                reason: "platforms must contain between 1 and 9 entries".to_string(),
            });
        }
        let mut seen_platforms = BTreeSet::new();
        for platform in &self.platforms {
            if !self.vendor.supports_platform(*platform) {
                return Err(CoreError::Validation {
                    field: "distributionTargets.platforms",
                    reason: format!(
                        "platform '{}' is not valid for vendor '{}'",
                        platform, self.vendor
                    ),
                });
            }
            if !seen_platforms.insert(*platform) {
                return Err(CoreError::Validation {
                    field: "distributionTargets.platforms",
                    reason: "duplicate platform in distributionTarget".to_string(),
                });
            }
        }

        if self.permission_template != self.vendor.required_permission_template() {
            return Err(CoreError::Validation {
                field: "distributionTargets.permissionTemplate",
                reason: format!(
                    "permissionTemplate does not match required template for vendor '{}'",
                    self.vendor
                ),
            });
        }

        if self.direct_distribution && !self.platforms.contains(&TargetPlatform::Macos) {
            return Err(CoreError::Validation {
                field: "distributionTargets.directDistribution",
                reason: "directDistribution requires 'macos' in platforms".to_string(),
            });
        }

        validate_app_identifier("distributionTargets.appIdentifier", &self.app_identifier)?;
        validate_opaque_ref_uri("distributionTargets.credentialRef", &self.credential_ref)?;

        if self.signing_cert_refs.len() > MAX_SIGNING_CERT_REFS {
            return Err(CoreError::Validation {
                field: "distributionTargets.signingCertRefs",
                reason: format!(
                    "signingCertRefs must contain at most {MAX_SIGNING_CERT_REFS} items"
                ),
            });
        }
        let mut seen_certs = BTreeSet::new();
        for cert_ref in &self.signing_cert_refs {
            validate_signing_cert_ref("distributionTargets.signingCertRefs", cert_ref)?;
            if !seen_certs.insert(cert_ref.as_str()) {
                return Err(CoreError::Validation {
                    field: "distributionTargets.signingCertRefs",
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
            .field("vendor", &self.vendor)
            .field("platforms", &self.platforms)
            .field("app_identifier", &self.app_identifier)
            .field("permission_template", &self.permission_template)
            .field("direct_distribution", &self.direct_distribution)
            .field("credential_ref", &DENY_NEVER_PRINT)
            .field("signing_cert_refs", &redacted_certs)
            .finish()
    }
}

/// Vendor-neutral multi-platform application identity record (`agent-foundry.app-identity.v1`).
///
/// Strictly matches the canonical JSON Schema with zero store-metadata fields on the wire.
/// Store CAS metadata (`generation`, `created_at`, `updated_at`) lives in [`StoredAppIdentityRecord`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AppIdentityV1 {
    pub schema_version: String,
    pub app_identity_id: String,
    pub repository: String,
    pub secret_namespace: String,
    #[serde(default)]
    pub distribution_targets: Vec<DistributionTargetV1>,
    #[serde(default)]
    pub custody_mode: CustodyMode,
    #[serde(default)]
    pub status: AppIdentityState,
    pub approval_ref: String,
}

impl AppIdentityV1 {
    /// Expected namespace string derived from `repository`.
    pub fn expected_namespace(repository: &str) -> String {
        format!("app:{repository}")
    }

    /// Validate all schema, namespace, approval, custody mode, and per-target invariants.
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.schema_version != APP_IDENTITY_SCHEMA_V1 {
            return Err(CoreError::Validation {
                field: "schemaVersion",
                reason: format!("expected '{APP_IDENTITY_SCHEMA_V1}'"),
            });
        }
        validate_app_identity_id("appIdentityId", &self.app_identity_id)?;
        validate_repository("repository", &self.repository)?;

        let expected_ns = Self::expected_namespace(&self.repository);
        if self.secret_namespace != expected_ns {
            return Err(CoreError::Validation {
                field: "secretNamespace",
                reason: format!("secretNamespace must equal '{expected_ns}'"),
            });
        }

        validate_approval_ref("approvalRef", &self.approval_ref)?;

        if self.distribution_targets.is_empty()
            || self.distribution_targets.len() > MAX_DISTRIBUTION_TARGETS
        {
            return Err(CoreError::Validation {
                field: "distributionTargets",
                reason: format!(
                    "distributionTargets must contain between 1 and {MAX_DISTRIBUTION_TARGETS} targets"
                ),
            });
        }

        let mut seen_pairs = BTreeSet::new();
        for target in &self.distribution_targets {
            target.validate()?;
            if target.vendor == DistributionStore::Apple
                && self.custody_mode != CustodyMode::ProxyOnly
            {
                return Err(CoreError::Validation {
                    field: "custodyMode",
                    reason: "app identities with Apple targets must use custodyMode 'proxy_only'"
                        .to_string(),
                });
            }
            for platform in &target.platforms {
                if !seen_pairs.insert((target.vendor, *platform)) {
                    return Err(CoreError::Validation {
                        field: "distributionTargets",
                        reason: format!(
                            "duplicate target for vendor '{}' and platform '{}'",
                            target.vendor, platform
                        ),
                    });
                }
            }
        }
        Ok(())
    }

    /// Ensure an incoming replacement state cannot transition out of `Revoked`.
    pub fn validate_transition_to(&self, next: AppIdentityState) -> Result<(), CoreError> {
        if !self.status.can_transition_to(next) {
            return Err(CoreError::Validation {
                field: "status",
                reason: format!(
                    "invalid state transition from '{}' to '{}'",
                    self.status, next
                ),
            });
        }
        Ok(())
    }
}

/// Persisted wrapper around [`AppIdentityV1`] carrying store CAS metadata outside the wire schema.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredAppIdentityRecord {
    pub identity: AppIdentityV1,
    pub generation: u64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl StoredAppIdentityRecord {
    /// Construct a new stored record at generation 1.
    pub fn new(identity: AppIdentityV1, at: DateTime<Utc>) -> Self {
        Self {
            identity,
            generation: 1,
            created_at: at,
            updated_at: at,
        }
    }

    /// Validate both the inner [`AppIdentityV1`] document and store CAS generation bounds.
    pub fn validate(&self) -> Result<(), CoreError> {
        self.identity.validate()?;
        if self.generation == 0 || self.generation > MAX_GENERATION {
            return Err(CoreError::Validation {
                field: "generation",
                reason: format!("generation must be in 1..={MAX_GENERATION}"),
            });
        }
        Ok(())
    }

    /// Activate a `PendingBootstrap` identity after validating the full record and bumping
    /// `generation`. Rejects `Rotating -> Active`, `Active -> Active`, and `Revoked -> Active`.
    pub fn activate(&mut self, at: DateTime<Utc>) -> Result<u64, CoreError> {
        self.validate()?;
        if self.identity.status != AppIdentityState::PendingBootstrap {
            return Err(CoreError::Validation {
                field: "status",
                reason: format!(
                    "cannot activate from status '{}'; expected 'pending_bootstrap'",
                    self.identity.status
                ),
            });
        }
        let next = next_generation(self.generation)?;
        self.identity.status = AppIdentityState::Active;
        self.generation = next;
        self.updated_at = at;
        Ok(self.generation)
    }

    /// Begin a rotation cycle. Only valid from [`AppIdentityState::Active`].
    ///
    /// Increments `generation` so concurrent CAS updates cannot both start rotation.
    pub fn begin_rotation(&mut self, at: DateTime<Utc>) -> Result<u64, CoreError> {
        if self.identity.status != AppIdentityState::Active {
            return Err(CoreError::Validation {
                field: "status",
                reason: format!(
                    "cannot begin rotation from status '{}'; expected 'active'",
                    self.identity.status
                ),
            });
        }
        self.generation = next_generation(self.generation)?;
        self.identity.status = AppIdentityState::Rotating;
        self.updated_at = at;
        Ok(self.generation)
    }

    /// Commit an in-flight rotation, incrementing `generation` and returning to `Active`.
    pub fn commit_rotation(&mut self, at: DateTime<Utc>) -> Result<u64, CoreError> {
        if self.identity.status != AppIdentityState::Rotating {
            return Err(CoreError::Validation {
                field: "status",
                reason: format!(
                    "cannot commit rotation from status '{}'; expected 'rotating'",
                    self.identity.status
                ),
            });
        }
        self.generation = next_generation(self.generation)?;
        self.identity.status = AppIdentityState::Active;
        self.updated_at = at;
        Ok(self.generation)
    }

    /// Abort an in-flight rotation, incrementing `generation` and returning to `Active`.
    pub fn abort_rotation(&mut self, at: DateTime<Utc>) -> Result<u64, CoreError> {
        if self.identity.status != AppIdentityState::Rotating {
            return Err(CoreError::Validation {
                field: "status",
                reason: format!(
                    "cannot abort rotation from status '{}'; expected 'rotating'",
                    self.identity.status
                ),
            });
        }
        self.generation = next_generation(self.generation)?;
        self.identity.status = AppIdentityState::Active;
        self.updated_at = at;
        Ok(self.generation)
    }

    /// Revoke the application identity and increment `generation`.
    ///
    /// Sets `status = Revoked` *before* incrementing `generation` so a generation cap/overflow
    /// error can never leave the identity active.
    pub fn revoke(&mut self, at: DateTime<Utc>) -> Result<u64, CoreError> {
        if self.identity.status == AppIdentityState::Revoked {
            return Err(CoreError::Validation {
                field: "status",
                reason: "app identity is already revoked".to_string(),
            });
        }
        self.identity.status = AppIdentityState::Revoked;
        self.updated_at = at;
        self.generation = next_generation(self.generation)?;
        Ok(self.generation)
    }
}

fn next_generation(current: u64) -> Result<u64, CoreError> {
    let next = current
        .checked_add(1)
        .ok_or_else(|| CoreError::KeyRotation("app identity generation overflow".to_string()))?;
    if next > MAX_GENERATION {
        return Err(CoreError::KeyRotation(format!(
            "app identity generation exceeds maximum {MAX_GENERATION}"
        )));
    }
    Ok(next)
}

/// Request to obtain signing material or a short-lived signing lease for a target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SigningMaterialRequest {
    pub app_identity_id: String,
    pub secret_namespace: String,
    pub vendor: DistributionStore,
    pub platform: TargetPlatform,
    pub app_identifier: String,
    pub requested_generation: u64,
    pub ttl_seconds: Option<u64>,
}

impl SigningMaterialRequest {
    /// Validate that this request targets an authorised `(vendor, platform, app_identifier)`
    /// entry on `identity` and matches its `app_identity_id` and `secret_namespace`.
    pub fn validate_against<'a>(
        &self,
        identity: &'a AppIdentityV1,
    ) -> Result<&'a DistributionTargetV1, CoreError> {
        validate_app_identifier("appIdentifier", &self.app_identifier)?;
        if self.app_identity_id != identity.app_identity_id {
            return Err(CoreError::Validation {
                field: "appIdentityId",
                reason: "request appIdentityId does not match identity".to_string(),
            });
        }
        if self.secret_namespace != identity.secret_namespace {
            return Err(CoreError::Validation {
                field: "secretNamespace",
                reason: "request secretNamespace does not match identity".to_string(),
            });
        }
        let target = identity
            .distribution_targets
            .iter()
            .find(|t| t.vendor == self.vendor && t.platforms.contains(&self.platform))
            .ok_or_else(|| CoreError::Validation {
                field: "distributionTargets",
                reason: "no matching distribution target for vendor and platform".to_string(),
            })?;
        if target.app_identifier != self.app_identifier {
            return Err(CoreError::Validation {
                field: "appIdentifier",
                reason: "request appIdentifier does not match target appIdentifier".to_string(),
            });
        }
        Ok(target)
    }
}

/// Opaque signing material handle returned by [`SigningMaterialBroker`].
///
/// All fields are private to prevent custody-mode widening. Always redacts the underlying
/// handle or token material in `Debug` output with [`DENY_NEVER_PRINT`].
#[derive(Clone)]
pub struct SigningMaterialHandle {
    handle_id: String,
    app_identity_id: String,
    vendor: DistributionStore,
    platform: TargetPlatform,
    generation: u64,
    custody_mode: CustodyMode,
    expires_at: DateTime<Utc>,
    material: Option<SecretString>,
    lease: Option<AccessLease>,
}

impl SigningMaterialHandle {
    /// Construct a `ProxyOnly` handle. Fails if `target_custody_mode` is not `ProxyOnly`.
    pub fn proxy_only(
        target_custody_mode: CustodyMode,
        handle_id: String,
        app_identity_id: String,
        vendor: DistributionStore,
        platform: TargetPlatform,
        generation: u64,
        expires_at: DateTime<Utc>,
    ) -> Result<Self, CoreError> {
        if target_custody_mode != CustodyMode::ProxyOnly {
            return Err(CoreError::Validation {
                field: "custodyMode",
                reason: "proxy_only handle requires target custodyMode 'proxy_only'".to_string(),
            });
        }
        Ok(Self {
            handle_id,
            app_identity_id,
            vendor,
            platform,
            generation,
            custody_mode: CustodyMode::ProxyOnly,
            expires_at,
            material: None,
            lease: None,
        })
    }

    /// Construct a `ShortLivedLease` handle. Fails if `vendor` is [`DistributionStore::Apple`],
    /// if `target_custody_mode` is `ProxyOnly`, or if the lease expiry exceeds `expires_at`.
    #[allow(clippy::too_many_arguments)]
    pub fn short_lived_lease(
        target_custody_mode: CustodyMode,
        handle_id: String,
        app_identity_id: String,
        vendor: DistributionStore,
        platform: TargetPlatform,
        generation: u64,
        expires_at: DateTime<Utc>,
        material: SecretString,
        lease: AccessLease,
    ) -> Result<Self, CoreError> {
        if vendor == DistributionStore::Apple {
            return Err(CoreError::Validation {
                field: "vendor",
                reason: "Apple targets must remain proxy_only and cannot use short_lived_lease"
                    .to_string(),
            });
        }
        if target_custody_mode != CustodyMode::ShortLivedLease {
            return Err(CoreError::Validation {
                field: "custodyMode",
                reason: "cannot widen custodyMode from 'proxy_only' to 'short_lived_lease'"
                    .to_string(),
            });
        }
        if lease.expires_at > expires_at {
            return Err(CoreError::Validation {
                field: "lease.expiresAt",
                reason: "lease expiry must not exceed handle expiresAt".to_string(),
            });
        }
        Ok(Self {
            handle_id,
            app_identity_id,
            vendor,
            platform,
            generation,
            custody_mode: CustodyMode::ShortLivedLease,
            expires_at,
            material: Some(material),
            lease: Some(lease),
        })
    }

    pub fn handle_id(&self) -> &str {
        &self.handle_id
    }

    pub fn app_identity_id(&self) -> &str {
        &self.app_identity_id
    }

    pub fn vendor(&self) -> DistributionStore {
        self.vendor
    }

    pub fn platform(&self) -> TargetPlatform {
        self.platform
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn custody_mode(&self) -> CustodyMode {
        self.custody_mode
    }

    pub fn expires_at(&self) -> DateTime<Utc> {
        self.expires_at
    }

    pub fn lease(&self) -> Option<&AccessLease> {
        self.lease.as_ref()
    }

    /// Explicitly expose short-lived signing material only when custody mode allows it
    /// and the handle has not expired at `now`.
    pub fn expose_material(&self, now: DateTime<Utc>) -> Option<&str> {
        if self.custody_mode != CustodyMode::ShortLivedLease {
            return None;
        }
        if now >= self.expires_at {
            return None;
        }
        if let Some(lease) = &self.lease
            && now >= lease.expires_at
        {
            return None;
        }
        self.material.as_ref().map(SecretString::expose_secret)
    }
}

impl fmt::Debug for SigningMaterialHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningMaterialHandle")
            .field("handle_id", &self.handle_id)
            .field("app_identity_id", &self.app_identity_id)
            .field("vendor", &self.vendor)
            .field("platform", &self.platform)
            .field("generation", &self.generation)
            .field("custody_mode", &self.custody_mode)
            .field("expires_at", &self.expires_at)
            .field("material", &DENY_NEVER_PRINT)
            .field("lease", &self.lease.as_ref().map(|_| DENY_NEVER_PRINT))
            .finish()
    }
}

/// Pluggable persistence contract for [`StoredAppIdentityRecord`] entries.
#[async_trait]
pub trait AppIdentityStore: Send + Sync {
    async fn get_app_identity(
        &self,
        app_identity_id: &str,
    ) -> StoreResult<Option<StoredAppIdentityRecord>>;

    async fn get_by_namespace(
        &self,
        secret_namespace: &str,
    ) -> StoreResult<Option<StoredAppIdentityRecord>>;

    async fn insert_app_identity(&self, record: &StoredAppIdentityRecord) -> StoreResult<()>;

    async fn update_app_identity_cas(
        &self,
        expected_generation: u64,
        record: &StoredAppIdentityRecord,
    ) -> StoreResult<()>;

    async fn revoke_app_identity(
        &self,
        app_identity_id: &str,
        expected_generation: u64,
        updated_at: DateTime<Utc>,
    ) -> StoreResult<StoredAppIdentityRecord>;

    async fn list_app_identities(&self) -> StoreResult<Vec<StoredAppIdentityRecord>>;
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

/// Validate `appIdentityId` against `^[a-z0-9][a-z0-9._-]{0,63}$`.
pub fn validate_app_identity_id(field: &'static str, value: &str) -> Result<(), CoreError> {
    if value.is_empty() || value.len() > MAX_APP_IDENTITY_ID_LEN {
        return Err(CoreError::Validation {
            field,
            reason: format!("must be between 1 and {MAX_APP_IDENTITY_ID_LEN} characters"),
        });
    }
    let bytes = value.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return Err(CoreError::Validation {
            field,
            reason: "must start with lowercase ASCII letter or digit".to_string(),
        });
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(CoreError::Validation {
            field,
            reason: "must contain only lowercase ASCII letters, digits, '.', '_', '-'".to_string(),
        });
    }
    if value.contains("..") {
        return Err(CoreError::Validation {
            field,
            reason: "must not contain '..' traversal".to_string(),
        });
    }
    Ok(())
}

/// Validate `approvalRef` (required, non-empty, no leading/trailing whitespace, no forbidden chars).
pub fn validate_approval_ref(field: &'static str, value: &str) -> Result<(), CoreError> {
    validate_no_control_chars(field, value)?;
    if value.is_empty() || value.len() > MAX_APPROVAL_REF_LEN {
        return Err(CoreError::Validation {
            field,
            reason: format!("must be between 1 and {MAX_APPROVAL_REF_LEN} characters"),
        });
    }
    if value.trim() != value || value.chars().any(is_zero_width_or_bidi) {
        return Err(CoreError::Validation {
            field,
            reason: "must not have leading/trailing whitespace or zero-width/bidi characters"
                .to_string(),
        });
    }
    Ok(())
}

/// Validate `appIdentifier` against `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$` without `..`.
pub fn validate_app_identifier(field: &'static str, value: &str) -> Result<(), CoreError> {
    validate_no_control_chars(field, value)?;
    if value.is_empty() || value.len() > MAX_APP_IDENTIFIER_LEN {
        return Err(CoreError::Validation {
            field,
            reason: format!("must be between 1 and {MAX_APP_IDENTIFIER_LEN} characters"),
        });
    }
    let bytes = value.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(CoreError::Validation {
            field,
            reason: "must start with an ASCII letter or digit".to_string(),
        });
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(CoreError::Validation {
            field,
            reason: "must contain only ASCII letters, digits, '.', '_', '-'".to_string(),
        });
    }
    if value.contains("..") {
        return Err(CoreError::Validation {
            field,
            reason: "must not contain '..' traversal".to_string(),
        });
    }
    Ok(())
}

/// Validate a canonical lowercase repository slug matching `^[a-z0-9._-]+/[a-z0-9._-]+$`.
pub fn validate_repository(field: &'static str, value: &str) -> Result<(), CoreError> {
    validate_no_control_chars(field, value)?;
    if value.len() < 3 || value.len() > MAX_REPOSITORY_LEN {
        return Err(CoreError::Validation {
            field,
            reason: format!("must be between 3 and {MAX_REPOSITORY_LEN} characters"),
        });
    }
    if !value.is_ascii() || value.chars().any(is_zero_width_or_bidi) {
        return Err(CoreError::Validation {
            field,
            reason: "repository must contain only lowercase ASCII characters".to_string(),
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
    let valid_segment = |part: &str| {
        part != "."
            && part != ".."
            && !part.contains("..")
            && part.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
            })
    };
    if !valid_segment(org) || !valid_segment(repo) {
        return Err(CoreError::Validation {
            field,
            reason: "repository segments must match lowercase '[a-z0-9._-]+' without traversal"
                .to_string(),
        });
    }
    Ok(())
}

/// Validate a shared certificate reference strictly matching `org:<org>/<name>`.
///
/// Rejects uppercase scheme/org/name, trailing `/`, `..`, `%`, `@`, `?`, `#`, non-ASCII,
/// control chars, whitespace, and zero-width/bidi chars without echoing the input.
pub fn validate_signing_cert_ref(field: &'static str, raw: &str) -> Result<(), CoreError> {
    validate_no_control_chars(field, raw)?;
    if raw.len() < 7 || raw.len() > 204 {
        return Err(CoreError::Validation {
            field,
            reason: "signingCertRef length must be between 7 and 204 bytes".to_string(),
        });
    }
    if !raw.is_ascii()
        || raw
            .chars()
            .any(|c| c.is_whitespace() || is_zero_width_or_bidi(c))
    {
        return Err(CoreError::Validation {
            field,
            reason: "signingCertRef contains forbidden characters".to_string(),
        });
    }
    let Some(rest) = raw.strip_prefix("org:") else {
        return Err(CoreError::Validation {
            field,
            reason: "signingCertRef must use strict 'org:<org>/<name>' format".to_string(),
        });
    };
    let Some((org, name)) = rest.split_once('/') else {
        return Err(CoreError::Validation {
            field,
            reason: "signingCertRef must have the form 'org:<org>/<name>'".to_string(),
        });
    };
    if org.is_empty() || name.is_empty() || name.contains('/') {
        return Err(CoreError::Validation {
            field,
            reason: "signingCertRef must contain exactly two segments".to_string(),
        });
    }
    if !org
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(CoreError::Validation {
            field,
            reason: "signingCertRef org segment must be lowercase ASCII".to_string(),
        });
    }
    if name == "."
        || name == ".."
        || name.starts_with('.')
        || name.contains("..")
        || !name.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')
        })
    {
        return Err(CoreError::Validation {
            field,
            reason: "signingCertRef name segment contains forbidden characters or traversal"
                .to_string(),
        });
    }
    Ok(())
}

/// Strictly validate an opaque `credentialRef` URI.
///
/// Rejects control chars, whitespace, zero-width/bidi chars, non-ASCII, userinfo (`@`),
/// query strings (`?`), fragments (`#`), percent-encoding (`%`), empty/`.`/`..` path segments,
/// and non-allowlisted schemes. Never echoes the rejected scheme or URI value in error text.
pub fn validate_opaque_ref_uri(field: &'static str, raw: &str) -> Result<(), CoreError> {
    validate_no_control_chars(field, raw)?;
    if raw.len() < 3 || raw.len() > MAX_SECRET_REF_LEN {
        return Err(CoreError::InvalidUrl {
            field,
            reason: format!("URI length must be between 3 and {MAX_SECRET_REF_LEN} bytes"),
        });
    }
    if !raw.is_ascii()
        || raw
            .chars()
            .any(|c| c.is_whitespace() || is_zero_width_or_bidi(c))
    {
        return Err(CoreError::InvalidUrl {
            field,
            reason: "URI contains forbidden characters".to_string(),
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
            reason: "unsupported opaque reference scheme".to_string(),
        });
    }
    if rest.is_empty() {
        return Err(CoreError::InvalidUrl {
            field,
            reason: "URI path must not be empty".to_string(),
        });
    }
    if rest.contains(['@', '?', '#', '%', '\\']) {
        return Err(CoreError::InvalidUrl {
            field,
            reason:
                "URI must not contain userinfo, query, fragment, percent-encoding, or backslash"
                    .to_string(),
        });
    }
    if rest.starts_with('/') || rest.ends_with('/') {
        return Err(CoreError::InvalidUrl {
            field,
            reason: "URI path must not start or end with '/'".to_string(),
        });
    }
    for segment in rest.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." || segment.contains("..") {
            return Err(CoreError::InvalidUrl {
                field,
                reason: "URI path contains empty or traversal segment".to_string(),
            });
        }
        if !segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
        {
            return Err(CoreError::InvalidUrl {
                field,
                reason: "URI path contains forbidden characters".to_string(),
            });
        }
    }
    Ok(())
}

fn is_zero_width_or_bidi(c: char) -> bool {
    matches!(
        c,
        '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn sample_time() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 31, 12, 0, 0).unwrap()
    }

    fn make_target(
        vendor: DistributionStore,
        platforms: Vec<TargetPlatform>,
        app_identifier: &str,
    ) -> DistributionTargetV1 {
        DistributionTargetV1 {
            vendor,
            platforms,
            app_identifier: app_identifier.to_string(),
            permission_template: vendor.required_permission_template(),
            credential_ref: format!("vault://app/acme-widgets/{vendor}/key"),
            signing_cert_refs: vec!["org:acme/apple-distribution-cert".to_string()],
            direct_distribution: false,
        }
    }

    fn make_app(
        custody_mode: CustodyMode,
        status: AppIdentityState,
        targets: Vec<DistributionTargetV1>,
    ) -> AppIdentityV1 {
        AppIdentityV1 {
            schema_version: APP_IDENTITY_SCHEMA_V1.to_string(),
            app_identity_id: "acme-desktop-suite".to_string(),
            repository: "acme/widgets".to_string(),
            secret_namespace: "app:acme/widgets".to_string(),
            distribution_targets: targets,
            custody_mode,
            status,
            approval_ref: "mo-955iys".to_string(),
        }
    }

    fn make_record(
        custody_mode: CustodyMode,
        status: AppIdentityState,
        targets: Vec<DistributionTargetV1>,
    ) -> StoredAppIdentityRecord {
        StoredAppIdentityRecord::new(make_app(custody_mode, status, targets), sample_time())
    }

    #[test]
    fn valid_multi_platform_ios_macos_and_epic_mobile() {
        let app = make_app(
            CustodyMode::ProxyOnly,
            AppIdentityState::Active,
            vec![
                make_target(
                    DistributionStore::Apple,
                    vec![TargetPlatform::Ios, TargetPlatform::Macos],
                    "com.acme.widgets",
                ),
                make_target(
                    DistributionStore::EpicGames,
                    vec![
                        TargetPlatform::Windows,
                        TargetPlatform::Macos,
                        TargetPlatform::Linux,
                        TargetPlatform::Android,
                        TargetPlatform::Ios,
                    ],
                    "acme-widgets-epic",
                ),
            ],
        );
        assert!(app.validate().is_ok());
    }

    #[test]
    fn default_status_is_pending_bootstrap_and_activate_validates_and_bumps_generation() {
        assert_eq!(
            AppIdentityState::default(),
            AppIdentityState::PendingBootstrap
        );
        let t1 = Utc.with_ymd_and_hms(2026, 12, 31, 13, 0, 0).unwrap();
        let mut record = make_record(
            CustodyMode::ProxyOnly,
            AppIdentityState::PendingBootstrap,
            vec![make_target(
                DistributionStore::GooglePlay,
                vec![TargetPlatform::Android],
                "com.acme.widgets",
            )],
        );
        record.identity.approval_ref = "   ".to_string();
        assert!(record.activate(t1).is_err());
        assert_eq!(record.identity.status, AppIdentityState::PendingBootstrap);
        assert_eq!(record.generation, 1);

        // Zero-target activation must be rejected.
        record.identity.approval_ref = "mo-955iys".to_string();
        record.identity.distribution_targets.clear();
        assert!(record.activate(t1).is_err());
        assert_eq!(record.identity.status, AppIdentityState::PendingBootstrap);
        assert_eq!(record.generation, 1);

        // Valid PendingBootstrap -> Active bumps generation.
        record.identity.distribution_targets.push(make_target(
            DistributionStore::GooglePlay,
            vec![TargetPlatform::Android],
            "com.acme.widgets",
        ));
        let next_gen = record.activate(t1).unwrap();
        assert_eq!(next_gen, 2);
        assert_eq!(record.generation, 2);
        assert_eq!(record.identity.status, AppIdentityState::Active);
        assert_eq!(record.updated_at, t1);

        // Rotating -> activate() must be rejected.
        let g3 = record.begin_rotation(t1).unwrap();
        assert_eq!(g3, 3);
        assert!(record.activate(t1).is_err());
        assert_eq!(record.identity.status, AppIdentityState::Rotating);
        assert_eq!(record.generation, 3);
    }

    #[test]
    fn rejects_invalid_namespace_vendor_platform_and_target_bounds() {
        let mut app = make_app(
            CustodyMode::ProxyOnly,
            AppIdentityState::Active,
            vec![make_target(
                DistributionStore::GooglePlay,
                vec![TargetPlatform::Ios],
                "com.acme.app",
            )],
        );
        app.secret_namespace = "app:acme/other".to_string();
        assert!(app.validate().is_err());

        app.secret_namespace = "app:acme/widgets".to_string();
        assert!(app.validate().is_err());

        app.distribution_targets.clear();
        assert!(app.validate().is_err());

        app.distribution_targets = (0..17)
            .map(|i| {
                make_target(
                    DistributionStore::GooglePlay,
                    vec![TargetPlatform::Android],
                    &format!("com.acme.app.{i}"),
                )
            })
            .collect();
        assert!(app.validate().is_err());
    }

    #[test]
    fn rejects_apple_short_lived_lease_and_validates_revoked_canonical_apple() {
        // Apple-only identity with ShortLivedLease must be rejected.
        let apple_lease = make_app(
            CustodyMode::ShortLivedLease,
            AppIdentityState::Active,
            vec![make_target(
                DistributionStore::Apple,
                vec![TargetPlatform::Visionos],
                "com.acme.app.vision",
            )],
        );
        assert!(apple_lease.validate().is_err());

        // Mixed Android + Apple identity with ShortLivedLease must be rejected.
        let mixed_lease = make_app(
            CustodyMode::ShortLivedLease,
            AppIdentityState::Active,
            vec![
                make_target(
                    DistributionStore::GooglePlay,
                    vec![TargetPlatform::Android],
                    "com.acme.app.android",
                ),
                make_target(
                    DistributionStore::Apple,
                    vec![TargetPlatform::Ios],
                    "com.acme.app.ios",
                ),
            ],
        );
        assert!(mixed_lease.validate().is_err());

        // Canonical revoked Apple spatial identity (no `enabled`, `generation`, `createdAt`, `updatedAt`, or target `custodyMode`).
        let revoked_json = serde_json::json!({
            "schemaVersion": "agent-foundry.app-identity.v1",
            "appIdentityId": "acme-spatial-suite",
            "repository": "acme/spatial",
            "secretNamespace": "app:acme/spatial",
            "distributionTargets": [{
                "vendor": "apple",
                "platforms": ["visionos"],
                "appIdentifier": "com.acme.spatial",
                "permissionTemplate": "apple_per_app_key_shared_org_cert",
                "credentialRef": "vault://app/acme-spatial/apple/key",
                "signingCertRefs": ["org:acme/apple-distribution-cert"]
            }],
            "custodyMode": "proxy_only",
            "status": "revoked",
            "approvalRef": "mo-955iys"
        });
        let revoked: AppIdentityV1 = serde_json::from_value(revoked_json).unwrap();
        assert_eq!(revoked.status, AppIdentityState::Revoked);
        assert!(revoked.validate().is_ok());
    }

    #[test]
    fn enforces_lowercase_repository_namespace_and_strict_app_identifier() {
        for bad_repo in ["Acme/widgets", "acme/Widgets", "acme/../other", "acme/"] {
            assert!(
                validate_repository("repository", bad_repo).is_err(),
                "expected repository to be rejected: {bad_repo:?}"
            );
        }
        assert!(validate_repository("repository", "acme.org/my_app-1").is_ok());

        for bad_id in [
            "",
            "*",
            "com.acme/*",
            "com.acme/app",
            "com.acme..app",
            "com.\u{0430}cme.app",
            ".com.acme.app",
            &"a".repeat(129),
        ] {
            assert!(
                validate_app_identifier("appIdentifier", bad_id).is_err(),
                "expected appIdentifier to be rejected: {bad_id:?}"
            );
        }
        assert!(validate_app_identifier("appIdentifier", "com.acme.app_1-beta").is_ok());
    }

    #[test]
    fn validates_signing_material_request_app_identifier() {
        let app = make_app(
            CustodyMode::ProxyOnly,
            AppIdentityState::Active,
            vec![make_target(
                DistributionStore::Apple,
                vec![TargetPlatform::Ios],
                "com.acme.widgets",
            )],
        );
        let ok_req = SigningMaterialRequest {
            app_identity_id: app.app_identity_id.clone(),
            secret_namespace: app.secret_namespace.clone(),
            vendor: DistributionStore::Apple,
            platform: TargetPlatform::Ios,
            app_identifier: "com.acme.widgets".to_string(),
            requested_generation: 1,
            ttl_seconds: Some(300),
        };
        assert!(ok_req.validate_against(&app).is_ok());

        let mut bad_req = ok_req;
        bad_req.app_identifier = "com.acme.other".to_string();
        assert!(bad_req.validate_against(&app).is_err());
    }

    #[test]
    fn rejects_bad_opaque_ref_uris_and_does_not_echo_scheme() {
        for bad in [
            "https://example.com/secret",
            "sk-live-secret://acme/key",
            "vault://user:pass@acme/secret",
            "vault://acme/secret?version=1",
            "vault://acme/secret#frag",
            "vault://acme/secret\nnewline",
            "kms://",
            "vault://acme/",
            "vault://acme//key",
            "vault://acme/./key",
            "vault://acme/../other/key",
            "vault://acme/%2e%2e/other/key",
            "vault://acme/%2E%2E/other/key",
            "vault://\u{0430}cme/secret",
            "vault://acme/secret\u{200B}",
            "secret://acme/with space",
        ] {
            let err = validate_opaque_ref_uri("credentialRef", bad).unwrap_err();
            let msg = err.to_string();
            assert!(
                !msg.contains("sk-live-secret") && !msg.contains("https"),
                "error echoed rejected scheme: {msg}"
            );
        }
        assert!(validate_opaque_ref_uri("credentialRef", "vault://acme/apps/my-app:key").is_ok());
        assert!(validate_signing_cert_ref("signingCertRefs", "org:acme/apple-dist-cert").is_ok());
        for bad_cert in [
            "ORG:acme/cert",
            "org:ACME/cert",
            "org:acme/cert/",
            "org:acme/cert/child",
            "org:acme/../cert",
            "org:\u{0430}cme/cert",
            "org:acme/cert\u{200B}",
        ] {
            assert!(
                validate_signing_cert_ref("signingCertRefs", bad_cert).is_err(),
                "expected cert ref to be rejected: {bad_cert:?}"
            );
        }
    }

    #[test]
    fn handle_prevents_widening_rejects_apple_lease_and_redacts_debug() {
        let t0 = sample_time();
        let t1 = Utc.with_ymd_and_hms(2026, 12, 31, 13, 0, 0).unwrap();
        let lease = AccessLease::new(
            "lease-1".to_string(),
            "acct-1".to_string(),
            2,
            SecretString::new("tok_do_not_print").unwrap(),
            t1,
            vec!["release:upload".to_string()],
        );

        // Cannot construct short_lived_lease handle for ProxyOnly target.
        let widened = SigningMaterialHandle::short_lived_lease(
            CustodyMode::ProxyOnly,
            "handle-1".to_string(),
            "acme-app".to_string(),
            DistributionStore::GooglePlay,
            TargetPlatform::Android,
            2,
            t1,
            SecretString::new("p12_do_not_print").unwrap(),
            lease.clone(),
        );
        assert!(widened.is_err());

        // Apple MUST reject short_lived_lease even when target custody mode is ShortLivedLease.
        let apple_lease = SigningMaterialHandle::short_lived_lease(
            CustodyMode::ShortLivedLease,
            "handle-2".to_string(),
            "acme-app".to_string(),
            DistributionStore::Apple,
            TargetPlatform::Ios,
            2,
            t1,
            SecretString::new("p12_do_not_print").unwrap(),
            lease.clone(),
        );
        assert!(apple_lease.is_err());

        // Non-Apple target (GooglePlay/Android) may use short_lived_lease, checks expiry, redacts debug.
        let handle = SigningMaterialHandle::short_lived_lease(
            CustodyMode::ShortLivedLease,
            "handle-3".to_string(),
            "acme-app".to_string(),
            DistributionStore::GooglePlay,
            TargetPlatform::Android,
            2,
            t1,
            SecretString::new("play_do_not_print").unwrap(),
            lease,
        )
        .unwrap();

        assert_eq!(handle.expose_material(t0), Some("play_do_not_print"));
        assert_eq!(handle.expose_material(t1), None);

        let handle_dbg = format!("{handle:?}");
        assert!(!handle_dbg.contains("tok_do_not_print"));
        assert!(!handle_dbg.contains("play_do_not_print"));
        assert!(handle_dbg.contains(DENY_NEVER_PRINT));
    }

    #[test]
    fn rotation_abort_and_revocation_state_transitions() {
        let t1 = Utc.with_ymd_and_hms(2026, 12, 31, 13, 0, 0).unwrap();
        let t2 = Utc.with_ymd_and_hms(2026, 12, 31, 14, 0, 0).unwrap();

        let mut record = make_record(
            CustodyMode::ProxyOnly,
            AppIdentityState::Active,
            vec![make_target(
                DistributionStore::Apple,
                vec![TargetPlatform::Ipados],
                "com.acme.ipad",
            )],
        );

        assert!(record.commit_rotation(t1).is_err());
        let g2 = record.begin_rotation(t1).unwrap();
        assert_eq!(g2, 2);
        assert_eq!(record.identity.status, AppIdentityState::Rotating);
        assert!(record.begin_rotation(t1).is_err());

        let g3 = record.abort_rotation(t1).unwrap();
        assert_eq!(g3, 3);
        assert_eq!(record.identity.status, AppIdentityState::Active);

        let g4 = record.begin_rotation(t1).unwrap();
        assert_eq!(g4, 4);
        let g5 = record.commit_rotation(t2).unwrap();
        assert_eq!(g5, 5);
        assert_eq!(record.identity.status, AppIdentityState::Active);

        // Revoke even when generation is at MAX_GENERATION must still set Revoked.
        record.generation = MAX_GENERATION;
        assert!(record.revoke(t2).is_err());
        assert_eq!(record.identity.status, AppIdentityState::Revoked);

        assert!(
            record
                .identity
                .validate_transition_to(AppIdentityState::Active)
                .is_err()
        );
        assert!(record.begin_rotation(t2).is_err());
        assert!(record.commit_rotation(t2).is_err());
        assert!(record.abort_rotation(t2).is_err());
        assert!(record.revoke(t2).is_err());
    }

    #[test]
    fn serde_matches_agent_foundry_schema_v1_with_no_extra_fields() {
        let app = make_app(
            CustodyMode::ProxyOnly,
            AppIdentityState::PendingBootstrap,
            vec![make_target(
                DistributionStore::Apple,
                vec![TargetPlatform::Macos],
                "com.acme.widgets",
            )],
        );
        let json = serde_json::to_value(&app).unwrap();
        assert_eq!(json["schemaVersion"], "agent-foundry.app-identity.v1");
        assert_eq!(json["appIdentityId"], "acme-desktop-suite");
        assert_eq!(json["secretNamespace"], "app:acme/widgets");
        assert_eq!(json["approvalRef"], "mo-955iys");
        assert_eq!(json["status"], "pending_bootstrap");
        assert!(json.get("generation").is_none());
        assert!(json.get("createdAt").is_none());
        assert!(json.get("updatedAt").is_none());

        let target_json = &json["distributionTargets"][0];
        assert_eq!(target_json["vendor"], "apple");
        assert_eq!(
            target_json["permissionTemplate"],
            "apple_per_app_key_shared_org_cert"
        );
        assert!(target_json.get("enabled").is_none());
        assert!(target_json.get("custodyMode").is_none());

        let roundtrip: AppIdentityV1 = serde_json::from_value(json).unwrap();
        assert_eq!(roundtrip, app);
    }
}
