use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use chrono::Utc;
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::envelope::EnvelopeKeyring;
use crate::error::{RotationError, StoreError};
use crate::model::{AuditEvent, ConnectedAccount, RotationState, SecretString};
use crate::plugin::{PluginRegistry, RefreshRequest, UpstreamRefreshError};
use crate::store::{AccountStore, BeginRotationRequest, CommitRotationRequest};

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
/// 2. Re-read the account; if `min_generation` is already satisfied, return a coalesced result.
/// 3. Persist `PendingRotation` (with `rotation_id`, `idempotency_key`, `fencing_token`) before
///    contacting the upstream provider.
/// 4. Invoke `AuthPlugin::refresh(...)`.
/// 5. Durably commit the new encrypted tokens + incremented `token_generation` + `Active` state.
/// 6. If the upstream outcome is indeterminate or the store commit fails/is `in_doubt`, mark
///    `RecoveryNeeded` and fail closed so a consumed single-use refresh token is never silently lost.
pub struct RotationCoordinator {
    store: Arc<dyn AccountStore>,
    keyring: Arc<EnvelopeKeyring>,
    plugins: Arc<PluginRegistry>,
    locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    fencing_counter: AtomicU64,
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
            fencing_counter: AtomicU64::new(1),
        }
    }

    async fn account_lock(&self, account_id: &str) -> Arc<Mutex<()>> {
        let mut map = self.locks.lock().await;
        map.entry(account_id.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    /// Rotate an account's credentials using the write-ahead commit protocol.
    ///
    /// If `observed_generation` is `Some(g)` and the stored account is already at a generation
    /// strictly greater than `g` (in `Active` state), the caller is coalesced onto the already
    /// completed rotation without hitting the upstream provider again.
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

        let prev_generation = account.token_generation;
        let new_generation = prev_generation.saturating_add(1);
        let rotation_id = Uuid::new_v4().to_string();
        let idempotency_key = format!(
            "rot-{}-{}-{}",
            account.account_id, prev_generation, rotation_id
        );
        let fencing_token = self.fencing_counter.fetch_add(1, Ordering::SeqCst);
        let started_at = Utc::now();

        // Step 1: Write-ahead persistence of PendingRotation BEFORE calling upstream.
        let begin_req = BeginRotationRequest {
            account_id: account.account_id.clone(),
            expected_generation: prev_generation,
            rotation_id: rotation_id.clone(),
            idempotency_key: idempotency_key.clone(),
            fencing_token,
            started_at,
        };
        let pending_account = match self.store.begin_rotation(&begin_req).await {
            Ok(acct) => acct,
            Err(StoreError::InDoubt { reason, .. }) => {
                let msg = format!("begin_rotation outcome indeterminate: {reason}");
                let _ = self
                    .store
                    .mark_recovery_needed(account_id, &msg, Utc::now())
                    .await;
                return Err(RotationError::RecoveryNeeded {
                    account_id: account_id.to_string(),
                    reason: msg,
                });
            }
            Err(e) => return Err(RotationError::Store(e)),
        };

        // Decrypt current refresh token and client secret (if present) using current generation AAD.
        let current_refresh_token = self.decrypt_optional_secret(
            &pending_account,
            "refresh_token",
            pending_account.encrypted_refresh_token.as_ref(),
        )?;
        let client_secret = self.decrypt_optional_secret(
            &pending_account,
            "client_secret",
            pending_account.encrypted_client_secret.as_ref(),
        )?;

        // Step 2: Call upstream AuthPlugin::refresh.
        let refresh_res = plugin
            .refresh(RefreshRequest {
                account: &pending_account,
                current_refresh_token: current_refresh_token.as_ref(),
                client_secret: client_secret.as_ref(),
                rotation_id: &rotation_id,
                idempotency_key: &idempotency_key,
            })
            .await;

        let outcome = match refresh_res {
            Ok(o) => o,
            Err(UpstreamRefreshError::Indeterminate(reason)) => {
                let msg = format!("upstream refresh outcome indeterminate: {reason}");
                let _ = self
                    .store
                    .mark_recovery_needed(account_id, &msg, Utc::now())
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
            Err(UpstreamRefreshError::Permanent(reason))
            | Err(UpstreamRefreshError::Transient(reason)) => {
                // Fail closed: remain/mark RecoveryNeeded until reconciled if a pending rotation exists.
                let msg = format!("upstream refresh failed after pending_rotation: {reason}");
                let _ = self
                    .store
                    .mark_recovery_needed(account_id, &msg, Utc::now())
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

        // Step 3: Durably commit new envelopes + generation + Active state.
        let commit_req = CommitRotationRequest {
            account_id: account_id.to_string(),
            expected_generation: prev_generation,
            new_generation,
            rotation_id: rotation_id.clone(),
            idempotency_key: idempotency_key.clone(),
            fencing_token,
            encrypted_access_token,
            encrypted_refresh_token,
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
                // Critical invariant: provider already consumed the old refresh token.
                // Never silently drop or overwrite — mark RecoveryNeeded and fail closed.
                let msg = format!(
                    "commit_rotation failed after upstream refresh (rotation_id={rotation_id}): {store_err}"
                );
                let _ = self
                    .store
                    .mark_recovery_needed(account_id, &msg, Utc::now())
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
    use crate::store::StoreResult;
    use async_trait::async_trait;
    use std::collections::BTreeMap;
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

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
            acct.rotation_state = RotationState::PendingRotation;
            acct.pending_rotation = Some(RotationMetadata {
                rotation_id: req.rotation_id.clone(),
                idempotency_key: req.idempotency_key.clone(),
                fencing_token: req.fencing_token,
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
            acct.token_generation = req.new_generation;
            acct.rotation_state = RotationState::Active;
            acct.encrypted_access_token = Some(req.encrypted_access_token.clone());
            acct.encrypted_refresh_token = req.encrypted_refresh_token.clone();
            acct.access_token_expires_at = req.access_token_expires_at;
            acct.pending_rotation = None;
            acct.updated_at = req.completed_at;
            Ok(acct.clone())
        }

        async fn mark_recovery_needed(
            &self,
            account_id: &str,
            reason: &str,
            updated_at: chrono::DateTime<Utc>,
        ) -> StoreResult<()> {
            let mut map = self.accounts.lock().await;
            if let Some(acct) = map.get_mut(account_id) {
                acct.rotation_state = RotationState::RecoveryNeeded;
                if let Some(ref mut pending) = acct.pending_rotation {
                    pending.last_error_reason = Some(reason.to_string());
                }
                acct.updated_at = updated_at;
            }
            Ok(())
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

    fn seed_account(keyring: &EnvelopeKeyring) -> ConnectedAccount {
        let now = Utc::now();
        ConnectedAccount {
            account_id: "acct-1".to_string(),
            provider: "example".to_string(),
            display_name: "Example Account".to_string(),
            scheme: AuthScheme::OAuth2Rotating,
            custody_mode: CustodyMode::ProxyOnly,
            rotation_state: RotationState::Active,
            token_generation: 1,
            allowed_upstreams: vec!["https://api.example.com".to_string()],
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
            access_token_expires_at: None,
            pending_rotation: None,
            created_at: now,
            updated_at: now,
        }
    }

    #[tokio::test]
    async fn crash_after_provider_before_commit_marks_recovery_needed() {
        let keyring = Arc::new(EnvelopeKeyring::generate("k1").unwrap());
        let store = Arc::new(InMemoryStore::new(seed_account(&keyring)));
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

        // Subsequent automatic rotation must fail closed.
        let err2 = coord.rotate("acct-1", Some(1)).await.unwrap_err();
        assert!(matches!(err2, RotationError::InvalidState { .. }));
        assert_eq!(plugin.calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn concurrent_refreshes_coalesce_to_single_upstream_call() {
        let keyring = Arc::new(EnvelopeKeyring::generate("k1").unwrap());
        let store = Arc::new(InMemoryStore::new(seed_account(&keyring)));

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
}
