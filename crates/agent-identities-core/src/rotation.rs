use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::envelope::EnvelopeKeyring;
use crate::error::{RotationError, StoreError};
use crate::model::{AuditEvent, ConnectedAccount, RotationState, SecretString};
use crate::plugin::{PluginRegistry, RefreshRequest, UpstreamRefreshError};
use crate::store::{AccountStore, BeginRotationRequest, CommitRotationRequest};

/// Default timeout for upstream `AuthPlugin::refresh` calls.
pub const DEFAULT_REFRESH_TIMEOUT: Duration = Duration::from_secs(30);

/// Summary returned after a successful refresh rotation.
#[derive(Debug, Clone)]
pub struct RotationResult {
    pub account_id: String,
    pub previous_generation: u64,
    pub new_generation: u64,
    pub rotation_id: String,
    pub idempotency_key: String,
    pub coalesced: bool,
}

/// Write-ahead coordinator for single-use rotating refresh tokens.
///
/// Protocol:
/// 1. Acquire a per-account mutex so concurrent refreshes coalesce instead of racing.
/// 2. Re-read the account; if `observed_generation` is already satisfied, return coalesced.
/// 3. Verify the account is `Active` and its scheme is rotatable (`NotRotatable` otherwise).
/// 4. Decrypt current secret envelopes BEFORE entering `PendingRotation` so a missing or wrong
///    master key never strands the account.
/// 5. Persist `PendingRotation` (with store-allocated monotonic `fencing_token`, `rotation_id`,
///    and `idempotency_key`) before contacting the upstream provider.
/// 6. Invoke `AuthPlugin::refresh(...)` with a bounded timeout.
/// 7. Durably commit the new encrypted tokens + incremented `token_generation` + `Active` state
///    using CAS on `(account_id, generation, rotation_state, pending_rotation_id, fencing_token)`.
/// 8. If the upstream outcome is indeterminate, times out, or store commit fails/`in_doubt`,
///    conditionally mark `RecoveryNeeded` for that exact `(generation, rotation_id)` and fail closed.
pub struct RotationCoordinator {
    store: Arc<dyn AccountStore>,
    keyring: Arc<EnvelopeKeyring>,
    plugins: Arc<PluginRegistry>,
    locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    refresh_timeout: Duration,
}

impl RotationCoordinator {
    pub fn new(
        store: Arc<dyn AccountStore>,
        keyring: Arc<EnvelopeKeyring>,
        plugins: Arc<PluginRegistry>,
    ) -> Self {
        Self {
            store,
            keyring,
            plugins,
            locks: Mutex::new(HashMap::new()),
            refresh_timeout: DEFAULT_REFRESH_TIMEOUT,
        }
    }

    pub fn with_refresh_timeout(mut self, timeout: Duration) -> Self {
        self.refresh_timeout = timeout;
        self
    }

    async fn account_lock(&self, account_id: &str) -> Arc<Mutex<()>> {
        let mut map = self.locks.lock().await;
        map.entry(account_id.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    /// Rotate an account's credentials using the write-ahead commit protocol.
    pub async fn rotate(
        &self,
        account_id: &str,
        observed_generation: Option<u64>,
    ) -> Result<RotationResult, RotationError> {
        let lock = self.account_lock(account_id).await;
        let _guard = lock.lock().await;

        let account =
            self.store
                .get_account(account_id)
                .await?
                .ok_or_else(|| RotationError::NotFound {
                    account_id: account_id.to_string(),
                })?;

        // Thundering-herd coalescing: another waiter already completed a rotation.
        if let Some(obs) = observed_generation
            && account.rotation_state == RotationState::Active
            && account.token_generation > obs
        {
            return Ok(RotationResult {
                account_id: account.account_id,
                previous_generation: obs,
                new_generation: account.token_generation,
                rotation_id: String::new(),
                idempotency_key: String::new(),
                coalesced: true,
            });
        }

        // M2: Reject non-rotatable schemes BEFORE entering PendingRotation.
        if !account.scheme.is_rotatable() {
            return Err(RotationError::NotRotatable {
                account_id: account.account_id,
                scheme: account.scheme.as_key(),
            });
        }

        if account.rotation_state != RotationState::Active {
            return Err(RotationError::InvalidState {
                account_id: account.account_id,
                state: account.rotation_state.to_string(),
            });
        }

        let plugin =
            self.plugins
                .get(&account.scheme)
                .ok_or_else(|| RotationError::UnsupportedScheme {
                    scheme: account.scheme.as_key(),
                })?;

        // M2: Pre-flight plugin readiness check BEFORE mutating store state.
        if let Err(reason) = plugin.can_refresh(&account) {
            return Err(RotationError::NotConfigured {
                account_id: account.account_id,
                scheme: account.scheme.as_key(),
                reason,
            });
        }

        // M1 + High #1: Decrypt all retained secret envelopes BEFORE calling begin_rotation
        // so a missing/wrong master key never strands the account and retained envelopes can
        // be re-encrypted under the incremented token_generation AAD on commit.
        let current_refresh_token = self.decrypt_optional_secret(
            &account,
            "refresh_token",
            account.encrypted_refresh_token.as_ref(),
        )?;
        let client_secret = self.decrypt_optional_secret(
            &account,
            "client_secret",
            account.encrypted_client_secret.as_ref(),
        )?;
        let cookie_header = self.decrypt_optional_secret(
            &account,
            "cookie_header",
            account.encrypted_cookie_header.as_ref(),
        )?;
        let csrf_token = self.decrypt_optional_secret(
            &account,
            "csrf_token",
            account.encrypted_csrf_token.as_ref(),
        )?;

        let prev_generation = account.token_generation;
        let new_generation = prev_generation.saturating_add(1);
        let rotation_id = Uuid::new_v4().to_string();
        let idempotency_key = format!(
            "rot-{}-{}-{}",
            account.account_id, prev_generation, rotation_id
        );
        let started_at = Utc::now();

        // Step 1: Write-ahead persistence of PendingRotation (store allocates monotonic fencing_token).
        let begin_req = BeginRotationRequest {
            account_id: account.account_id.clone(),
            expected_generation: prev_generation,
            rotation_id: rotation_id.clone(),
            idempotency_key: idempotency_key.clone(),
            started_at,
        };
        let pending_account = match self.store.begin_rotation(&begin_req).await {
            Ok(acct) => acct,
            Err(StoreError::InDoubt { reason, .. }) => {
                let msg = format!("begin_rotation outcome indeterminate: {reason}");
                let _ = self
                    .store
                    .mark_recovery_needed(
                        account_id,
                        prev_generation,
                        &rotation_id,
                        &msg,
                        Utc::now(),
                    )
                    .await;
                return Err(RotationError::RecoveryNeeded {
                    account_id: account_id.to_string(),
                    reason: msg,
                });
            }
            Err(e) => return Err(RotationError::Store(e)),
        };

        let fencing_token = pending_account.fencing_token;

        // Step 2: Call upstream AuthPlugin::refresh with bounded timeout (M1).
        let refresh_res = tokio::time::timeout(
            self.refresh_timeout,
            plugin.refresh(RefreshRequest {
                account: &pending_account,
                current_refresh_token: current_refresh_token.as_ref(),
                client_secret: client_secret.as_ref(),
                rotation_id: &rotation_id,
                idempotency_key: &idempotency_key,
            }),
        )
        .await;

        let outcome = match refresh_res {
            Ok(Ok(o)) => o,
            Err(_elapsed) => {
                let msg = "upstream refresh timed out; outcome indeterminate".to_string();
                let _ = self
                    .store
                    .mark_recovery_needed(
                        account_id,
                        prev_generation,
                        &rotation_id,
                        &msg,
                        Utc::now(),
                    )
                    .await;
                let _ = self
                    .store
                    .record_audit_event(&AuditEvent {
                        event_id: Uuid::new_v4().to_string(),
                        account_id: account_id.to_string(),
                        event_type: "rotation_recovery_needed".to_string(),
                        detail: msg.clone(),
                        created_at: Utc::now(),
                    })
                    .await;
                return Err(RotationError::RecoveryNeeded {
                    account_id: account_id.to_string(),
                    reason: msg,
                });
            }
            Ok(Err(UpstreamRefreshError::Indeterminate(reason))) => {
                let msg = format!("upstream refresh outcome indeterminate: {reason}");
                let _ = self
                    .store
                    .mark_recovery_needed(
                        account_id,
                        prev_generation,
                        &rotation_id,
                        &msg,
                        Utc::now(),
                    )
                    .await;
                let _ = self
                    .store
                    .record_audit_event(&AuditEvent {
                        event_id: Uuid::new_v4().to_string(),
                        account_id: account_id.to_string(),
                        event_type: "rotation_recovery_needed".to_string(),
                        detail: msg.clone(),
                        created_at: Utc::now(),
                    })
                    .await;
                return Err(RotationError::RecoveryNeeded {
                    account_id: account_id.to_string(),
                    reason: msg,
                });
            }
            Ok(Err(UpstreamRefreshError::Permanent(reason)))
            | Ok(Err(UpstreamRefreshError::Transient(reason))) => {
                let msg = "upstream refresh failed after pending_rotation".to_string();
                let _ = self
                    .store
                    .mark_recovery_needed(
                        account_id,
                        prev_generation,
                        &rotation_id,
                        &msg,
                        Utc::now(),
                    )
                    .await;
                return Err(RotationError::UpstreamFailed {
                    account_id: account_id.to_string(),
                    reason,
                });
            }
        };

        // Encrypt new token material under the new generation AAD.
        let encrypted_access_token = self.keyring.encrypt_str(
            account_id,
            "access_token",
            new_generation,
            outcome.access_token.expose_secret(),
        )?;
        let encrypted_refresh_token = match outcome.new_refresh_token {
            Some(ref rt) => Some(self.keyring.encrypt_str(
                account_id,
                "refresh_token",
                new_generation,
                rt.expose_secret(),
            )?),
            None => match current_refresh_token {
                Some(ref rt) => Some(self.keyring.encrypt_str(
                    account_id,
                    "refresh_token",
                    new_generation,
                    rt.expose_secret(),
                )?),
                None => None,
            },
        };

        // High #1: Re-encrypt every retained envelope under the new generation AAD.
        let encrypted_client_secret = match client_secret {
            Some(ref s) => Some(self.keyring.encrypt_str(
                account_id,
                "client_secret",
                new_generation,
                s.expose_secret(),
            )?),
            None => None,
        };
        let encrypted_cookie_header = match cookie_header {
            Some(ref s) => Some(self.keyring.encrypt_str(
                account_id,
                "cookie_header",
                new_generation,
                s.expose_secret(),
            )?),
            None => None,
        };
        let encrypted_csrf_token = match csrf_token {
            Some(ref s) => Some(self.keyring.encrypt_str(
                account_id,
                "csrf_token",
                new_generation,
                s.expose_secret(),
            )?),
            None => None,
        };

        // Step 3: Durably commit new envelopes + generation + Active state with full fencing CAS.
        let commit_req = CommitRotationRequest {
            account_id: account_id.to_string(),
            expected_generation: prev_generation,
            new_generation,
            rotation_id: rotation_id.clone(),
            idempotency_key: idempotency_key.clone(),
            expected_fencing_token: fencing_token,
            encrypted_access_token,
            encrypted_refresh_token,
            encrypted_client_secret,
            encrypted_cookie_header,
            encrypted_csrf_token,
            access_token_expires_at: outcome.expires_at,
            completed_at: Utc::now(),
        };

        match self.store.commit_rotation(&commit_req).await {
            Ok(_) => {
                let _ = self
                    .store
                    .record_audit_event(&AuditEvent {
                        event_id: Uuid::new_v4().to_string(),
                        account_id: account_id.to_string(),
                        event_type: "rotation_committed".to_string(),
                        detail: format!(
                            "generation {prev_generation} -> {new_generation} (rotation_id={rotation_id})"
                        ),
                        created_at: Utc::now(),
                    })
                    .await;
                Ok(RotationResult {
                    account_id: account_id.to_string(),
                    previous_generation: prev_generation,
                    new_generation,
                    rotation_id,
                    idempotency_key,
                    coalesced: false,
                })
            }
            Err(store_err) => {
                let msg = format!(
                    "commit_rotation failed after upstream refresh (rotation_id={rotation_id}): {store_err}"
                );
                let _ = self
                    .store
                    .mark_recovery_needed(
                        account_id,
                        prev_generation,
                        &rotation_id,
                        &msg,
                        Utc::now(),
                    )
                    .await;
                let _ = self
                    .store
                    .record_audit_event(&AuditEvent {
                        event_id: Uuid::new_v4().to_string(),
                        account_id: account_id.to_string(),
                        event_type: "rotation_recovery_needed".to_string(),
                        detail: msg.clone(),
                        created_at: Utc::now(),
                    })
                    .await;
                Err(RotationError::RecoveryNeeded {
                    account_id: account_id.to_string(),
                    reason: msg,
                })
            }
        }
    }

    fn decrypt_optional_secret(
        &self,
        account: &ConnectedAccount,
        field: &str,
        envelope: Option<&crate::envelope::EncryptedEnvelope>,
    ) -> Result<Option<SecretString>, RotationError> {
        let Some(env) = envelope else {
            return Ok(None);
        };
        let plain =
            self.keyring
                .decrypt_str(&account.account_id, field, account.token_generation, env)?;
        Ok(Some(SecretString::new(plain.as_str())?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AuthScheme, CustodyMode, RotationMetadata};
    use crate::plugin::{AuthPlugin, RefreshOutcome};
    use crate::store::{StoreResult, UpdateEnvelopesCasRequest};
    use async_trait::async_trait;
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    struct InMemoryStore {
        accounts: Mutex<HashMap<String, ConnectedAccount>>,
        events: Mutex<Vec<AuditEvent>>,
        fail_commit_in_doubt: AtomicBool,
    }

    impl InMemoryStore {
        fn new(account: ConnectedAccount) -> Self {
            let mut m = HashMap::new();
            m.insert(account.account_id.clone(), account);
            Self {
                accounts: Mutex::new(m),
                events: Mutex::new(Vec::new()),
                fail_commit_in_doubt: AtomicBool::new(false),
            }
        }
    }

    #[async_trait]
    impl AccountStore for InMemoryStore {
        async fn get_account(&self, account_id: &str) -> StoreResult<Option<ConnectedAccount>> {
            Ok(self.accounts.lock().await.get(account_id).cloned())
        }

        async fn insert_account(&self, account: &ConnectedAccount) -> StoreResult<()> {
            let mut map = self.accounts.lock().await;
            if map.contains_key(&account.account_id) {
                return Err(StoreError::AlreadyExists {
                    account_id: account.account_id.clone(),
                });
            }
            map.insert(account.account_id.clone(), account.clone());
            Ok(())
        }

        async fn upsert_account(&self, account: &ConnectedAccount) -> StoreResult<()> {
            self.accounts
                .lock()
                .await
                .insert(account.account_id.clone(), account.clone());
            Ok(())
        }

        async fn begin_rotation(
            &self,
            req: &BeginRotationRequest,
        ) -> StoreResult<ConnectedAccount> {
            let mut map = self.accounts.lock().await;
            let acct = map
                .get_mut(&req.account_id)
                .ok_or_else(|| StoreError::NotFound {
                    account_id: req.account_id.clone(),
                })?;
            if acct.token_generation != req.expected_generation
                || acct.rotation_state != RotationState::Active
            {
                return Err(StoreError::Conflict {
                    account_id: req.account_id.clone(),
                    reason: "generation or state mismatch".to_string(),
                });
            }
            acct.fencing_token = acct.fencing_token.saturating_add(1);
            acct.rotation_state = RotationState::PendingRotation;
            acct.pending_rotation = Some(RotationMetadata {
                rotation_id: req.rotation_id.clone(),
                idempotency_key: req.idempotency_key.clone(),
                fencing_token: acct.fencing_token,
                started_at: req.started_at,
                last_error_reason: None,
            });
            acct.updated_at = req.started_at;
            Ok(acct.clone())
        }

        async fn commit_rotation(
            &self,
            req: &CommitRotationRequest,
        ) -> StoreResult<ConnectedAccount> {
            if self.fail_commit_in_doubt.load(Ordering::SeqCst) {
                return Err(StoreError::InDoubt {
                    account_id: req.account_id.clone(),
                    reason: "simulated crash before commit".to_string(),
                });
            }
            let mut map = self.accounts.lock().await;
            let acct = map
                .get_mut(&req.account_id)
                .ok_or_else(|| StoreError::NotFound {
                    account_id: req.account_id.clone(),
                })?;
            let pending_id = acct
                .pending_rotation
                .as_ref()
                .map(|p| p.rotation_id.as_str());
            if acct.token_generation != req.expected_generation
                || acct.rotation_state != RotationState::PendingRotation
                || acct.fencing_token != req.expected_fencing_token
                || pending_id != Some(req.rotation_id.as_str())
            {
                return Err(StoreError::Conflict {
                    account_id: req.account_id.clone(),
                    reason: "CAS fencing mismatch".to_string(),
                });
            }
            acct.token_generation = req.new_generation;
            acct.last_rotation_id = Some(req.rotation_id.clone());
            acct.rotation_state = RotationState::Active;
            acct.encrypted_access_token = Some(req.encrypted_access_token.clone());
            acct.encrypted_refresh_token = req.encrypted_refresh_token.clone();
            acct.encrypted_client_secret = req.encrypted_client_secret.clone();
            acct.encrypted_cookie_header = req.encrypted_cookie_header.clone();
            acct.encrypted_csrf_token = req.encrypted_csrf_token.clone();
            acct.access_token_expires_at = req.access_token_expires_at;
            acct.pending_rotation = None;
            acct.updated_at = req.completed_at;
            Ok(acct.clone())
        }

        async fn mark_recovery_needed(
            &self,
            account_id: &str,
            expected_generation: u64,
            expected_rotation_id: &str,
            reason: &str,
            updated_at: chrono::DateTime<Utc>,
        ) -> StoreResult<bool> {
            let mut map = self.accounts.lock().await;
            if let Some(acct) = map.get_mut(account_id) {
                let matches = acct.token_generation == expected_generation
                    && acct.rotation_state == RotationState::PendingRotation
                    && acct
                        .pending_rotation
                        .as_ref()
                        .is_some_and(|p| p.rotation_id == expected_rotation_id);
                if !matches {
                    return Ok(false);
                }
                acct.rotation_state = RotationState::RecoveryNeeded;
                if let Some(ref mut pending) = acct.pending_rotation {
                    pending.last_error_reason = Some(reason.to_string());
                }
                acct.updated_at = updated_at;
                return Ok(true);
            }
            Ok(false)
        }

        async fn update_envelopes_cas(&self, _req: &UpdateEnvelopesCasRequest) -> StoreResult<()> {
            Ok(())
        }

        async fn revoke_account(
            &self,
            account_id: &str,
            updated_at: chrono::DateTime<Utc>,
        ) -> StoreResult<ConnectedAccount> {
            let mut map = self.accounts.lock().await;
            let acct = map
                .get_mut(account_id)
                .ok_or_else(|| StoreError::NotFound {
                    account_id: account_id.to_string(),
                })?;
            acct.rotation_state = RotationState::Revoked;
            acct.encrypted_access_token = None;
            acct.encrypted_refresh_token = None;
            acct.updated_at = updated_at;
            Ok(acct.clone())
        }

        async fn record_audit_event(&self, event: &AuditEvent) -> StoreResult<()> {
            self.events.lock().await.push(event.clone());
            Ok(())
        }

        async fn list_accounts(&self) -> StoreResult<Vec<ConnectedAccount>> {
            Ok(self.accounts.lock().await.values().cloned().collect())
        }

        async fn delete_account(&self, account_id: &str) -> StoreResult<bool> {
            Ok(self.accounts.lock().await.remove(account_id).is_some())
        }
    }

    struct CountingOAuthPlugin {
        calls: AtomicU64,
        delay: Duration,
    }

    #[async_trait]
    impl AuthPlugin for CountingOAuthPlugin {
        fn scheme(&self) -> AuthScheme {
            AuthScheme::OAuth2Rotating
        }

        async fn refresh(
            &self,
            _request: RefreshRequest<'_>,
        ) -> Result<RefreshOutcome, UpstreamRefreshError> {
            let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
            if !self.delay.is_zero() {
                tokio::time::sleep(self.delay).await;
            }
            Ok(RefreshOutcome {
                access_token: SecretString::new(format!("access-{n}")).unwrap(),
                new_refresh_token: Some(SecretString::new(format!("refresh-{n}")).unwrap()),
                expires_at: Some(Utc::now() + chrono::Duration::hours(1)),
            })
        }
    }

    fn seed_account(keyring: &EnvelopeKeyring, scheme: AuthScheme) -> ConnectedAccount {
        let now = Utc::now();
        ConnectedAccount {
            account_id: "acct-1".to_string(),
            provider: "example".to_string(),
            display_name: "Example Account".to_string(),
            scheme,
            custody_mode: CustodyMode::ProxyOnly,
            rotation_state: RotationState::Active,
            token_generation: 1,
            fencing_token: 0,
            last_rotation_id: None,
            allowed_upstreams: vec!["https://api.example.com".to_string()],
            granted_scopes: vec!["read".to_string()],
            metadata: BTreeMap::new(),
            token_endpoint: Some("https://auth.example.com/token".to_string()),
            client_id: Some("client-123".to_string()),
            encrypted_access_token: Some(
                keyring
                    .encrypt_str("acct-1", "access_token", 1, "acc-0")
                    .unwrap(),
            ),
            encrypted_refresh_token: Some(
                keyring
                    .encrypt_str("acct-1", "refresh_token", 1, "ref-0")
                    .unwrap(),
            ),
            encrypted_client_secret: None,
            encrypted_cookie_header: None,
            encrypted_csrf_token: None,
            access_token_expires_at: Some(now + chrono::Duration::hours(1)),
            pending_rotation: None,
            created_at: now,
            updated_at: now,
        }
    }

    #[tokio::test]
    async fn crash_after_provider_before_commit_marks_recovery_needed() {
        let keyring = Arc::new(EnvelopeKeyring::generate("k1").unwrap());
        let store = Arc::new(InMemoryStore::new(seed_account(
            &keyring,
            AuthScheme::OAuth2Rotating,
        )));
        store.fail_commit_in_doubt.store(true, Ordering::SeqCst);

        let plugin = Arc::new(CountingOAuthPlugin {
            calls: AtomicU64::new(0),
            delay: Duration::ZERO,
        });
        let mut plugins = PluginRegistry::new();
        plugins.register(plugin.clone());

        let coord = RotationCoordinator::new(store.clone(), keyring.clone(), Arc::new(plugins));
        let err = coord.rotate("acct-1", Some(1)).await.unwrap_err();
        assert!(matches!(err, RotationError::RecoveryNeeded { .. }));
        assert_eq!(plugin.calls.load(Ordering::SeqCst), 1);

        let acct = store.get_account("acct-1").await.unwrap().unwrap();
        assert_eq!(acct.rotation_state, RotationState::RecoveryNeeded);
        assert_eq!(acct.token_generation, 1);

        let err2 = coord.rotate("acct-1", Some(1)).await.unwrap_err();
        assert!(matches!(err2, RotationError::InvalidState { .. }));
        assert_eq!(plugin.calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn concurrent_refreshes_coalesce_to_single_upstream_call() {
        let keyring = Arc::new(EnvelopeKeyring::generate("k1").unwrap());
        let store = Arc::new(InMemoryStore::new(seed_account(
            &keyring,
            AuthScheme::OAuth2Rotating,
        )));

        let plugin = Arc::new(CountingOAuthPlugin {
            calls: AtomicU64::new(0),
            delay: Duration::from_millis(50),
        });
        let mut plugins = PluginRegistry::new();
        plugins.register(plugin.clone());

        let coord = Arc::new(RotationCoordinator::new(
            store.clone(),
            keyring.clone(),
            Arc::new(plugins),
        ));

        let mut handles = Vec::new();
        for _ in 0..8 {
            let c = coord.clone();
            handles.push(tokio::spawn(
                async move { c.rotate("acct-1", Some(1)).await },
            ));
        }

        let mut fresh = 0usize;
        let mut coalesced = 0usize;
        for h in handles {
            let res = h.await.unwrap().unwrap();
            assert_eq!(res.new_generation, 2);
            if res.coalesced {
                coalesced += 1;
            } else {
                fresh += 1;
            }
        }

        assert_eq!(plugin.calls.load(Ordering::SeqCst), 1);
        assert_eq!(fresh, 1);
        assert_eq!(coalesced, 7);
    }

    #[tokio::test]
    async fn wrong_key_and_non_rotatable_scheme_fail_before_begin_rotation() {
        // M1: wrong key must NOT strand account in PendingRotation
        let seed_kr = EnvelopeKeyring::generate("k1").unwrap();
        let wrong_kr = Arc::new(EnvelopeKeyring::generate("k2").unwrap());
        let store = Arc::new(InMemoryStore::new(seed_account(
            &seed_kr,
            AuthScheme::OAuth2Rotating,
        )));
        let mut plugins = PluginRegistry::new();
        plugins.register(Arc::new(CountingOAuthPlugin {
            calls: AtomicU64::new(0),
            delay: Duration::ZERO,
        }));
        let coord = RotationCoordinator::new(store.clone(), wrong_kr, Arc::new(plugins));
        assert!(matches!(
            coord.rotate("acct-1", Some(1)).await,
            Err(RotationError::Core(_))
        ));
        let acct = store.get_account("acct-1").await.unwrap().unwrap();
        assert_eq!(acct.rotation_state, RotationState::Active);

        // M2: ApiKey scheme must return NotRotatable without entering PendingRotation
        let store2 = Arc::new(InMemoryStore::new(seed_account(
            &seed_kr,
            AuthScheme::ApiKey,
        )));
        let plugins2 = Arc::new(PluginRegistry::with_defaults());
        let coord2 = RotationCoordinator::new(store2.clone(), Arc::new(seed_kr), plugins2);
        assert!(matches!(
            coord2.rotate("acct-1", Some(1)).await,
            Err(RotationError::NotRotatable { .. })
        ));
        let acct2 = store2.get_account("acct-1").await.unwrap().unwrap();
        assert_eq!(acct2.rotation_state, RotationState::Active);
    }

    #[tokio::test]
    async fn upstream_timeout_marks_recovery_needed() {
        let keyring = Arc::new(EnvelopeKeyring::generate("k1").unwrap());
        let store = Arc::new(InMemoryStore::new(seed_account(
            &keyring,
            AuthScheme::OAuth2Rotating,
        )));
        let mut plugins = PluginRegistry::new();
        plugins.register(Arc::new(CountingOAuthPlugin {
            calls: AtomicU64::new(0),
            delay: Duration::from_millis(200),
        }));
        let coord = RotationCoordinator::new(store.clone(), keyring, Arc::new(plugins))
            .with_refresh_timeout(Duration::from_millis(30));

        let err = coord.rotate("acct-1", Some(1)).await.unwrap_err();
        assert!(matches!(err, RotationError::RecoveryNeeded { .. }));
        let acct = store.get_account("acct-1").await.unwrap().unwrap();
        assert_eq!(acct.rotation_state, RotationState::RecoveryNeeded);
    }

    #[tokio::test]
    async fn stub_plugin_fails_before_begin_rotation_with_not_configured() {
        let keyring = Arc::new(EnvelopeKeyring::generate("k1").unwrap());
        let store = Arc::new(InMemoryStore::new(seed_account(
            &keyring,
            AuthScheme::OAuth2Rotating,
        )));
        let plugins = Arc::new(PluginRegistry::with_defaults());
        let coord = RotationCoordinator::new(store.clone(), keyring, plugins);

        let err = coord.rotate("acct-1", Some(1)).await.unwrap_err();
        assert!(matches!(err, RotationError::NotConfigured { .. }));
        let acct = store.get_account("acct-1").await.unwrap().unwrap();
        assert_eq!(acct.rotation_state, RotationState::Active);
        assert_eq!(acct.fencing_token, 0);
    }

    #[tokio::test]
    async fn retained_envelopes_reencrypt_across_multiple_rotations_and_keyring_rotate() {
        let k1 = crate::envelope::KeyMaterial::generate();
        let mut kr = EnvelopeKeyring::new("k1", k1.clone()).unwrap();
        let mut acct = seed_account(&kr, AuthScheme::OAuth2Rotating);
        acct.encrypted_client_secret = Some(
            kr.encrypt_str("acct-1", "client_secret", 1, "cs-secret")
                .unwrap(),
        );
        acct.encrypted_cookie_header = Some(
            kr.encrypt_str("acct-1", "cookie_header", 1, "sid=abc")
                .unwrap(),
        );
        acct.encrypted_csrf_token = Some(
            kr.encrypt_str("acct-1", "csrf_token", 1, "csrf-xyz")
                .unwrap(),
        );

        let keyring = Arc::new(EnvelopeKeyring::new("k1", k1).unwrap());
        let store = Arc::new(InMemoryStore::new(acct));
        let mut plugins = PluginRegistry::new();
        plugins.register(Arc::new(CountingOAuthPlugin {
            calls: AtomicU64::new(0),
            delay: Duration::ZERO,
        }));
        let coord = RotationCoordinator::new(store.clone(), keyring, Arc::new(plugins));

        // Rotate gen 1 -> 2 -> 3
        let r1 = coord.rotate("acct-1", Some(1)).await.unwrap();
        assert_eq!(r1.new_generation, 2);
        let r2 = coord.rotate("acct-1", Some(2)).await.unwrap();
        assert_eq!(r2.new_generation, 3);

        let after = store.get_account("acct-1").await.unwrap().unwrap();
        assert_eq!(after.token_generation, 3);
        assert_eq!(
            after.last_rotation_id.as_deref(),
            Some(r2.rotation_id.as_str())
        );

        // Re-encrypt every retained envelope under a new key id k2
        kr.insert_key("k2", crate::envelope::KeyMaterial::generate())
            .unwrap();
        kr.set_active_kid("k2").unwrap();
        let (re_cs, changed_cs) = kr
            .reencrypt(
                "acct-1",
                "client_secret",
                3,
                after.encrypted_client_secret.as_ref().unwrap(),
            )
            .unwrap();
        assert!(changed_cs);
        assert_eq!(
            kr.decrypt_str("acct-1", "client_secret", 3, &re_cs)
                .unwrap()
                .as_str(),
            "cs-secret"
        );
        assert_eq!(
            kr.decrypt_str(
                "acct-1",
                "cookie_header",
                3,
                after.encrypted_cookie_header.as_ref().unwrap(),
            )
            .unwrap()
            .as_str(),
            "sid=abc"
        );
        assert_eq!(
            kr.decrypt_str(
                "acct-1",
                "csrf_token",
                3,
                after.encrypted_csrf_token.as_ref().unwrap(),
            )
            .unwrap()
            .as_str(),
            "csrf-xyz"
        );
    }
}
