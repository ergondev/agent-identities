pub mod envelope;
pub mod error;
pub mod model;
pub mod plugin;
pub mod rotation;
pub mod store;

pub use envelope::{ENVELOPE_VERSION, EncryptedEnvelope, EnvelopeKeyring, KeyMaterial, build_aad};
pub use error::{CoreError, RotationError, StoreError};
pub use model::{
    AccessLease, AccountSummary, AuditEvent, AuthScheme, ConnectedAccount, CustodyMode,
    FederatedAssertion, RotationMetadata, RotationState, SecretString,
    parse_json_no_duplicate_keys, validate_endpoint_url, validate_identifier,
    validate_no_control_chars,
};
pub use plugin::{
    ApiKeyPlugin, AuthPlugin, BrokerCredentialsPlugin, CookieCsrfPlugin, FederatedOidcPlugin,
    OAuth2RotatingPlugin, PluginRegistry, RefreshOutcome, RefreshRequest, UpstreamRefreshError,
};
pub use rotation::{RotationCoordinator, RotationResult};
pub use store::{
    AccountStore, BeginRotationRequest, CommitRotationRequest, RotationCommitReceipt, StoreResult,
    UpdateEnvelopesCasRequest,
};
