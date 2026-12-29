use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use clap::{Parser, Subcommand, ValueEnum};
use serde_json::json;
use tokio::net::TcpListener;
use uuid::Uuid;

use agent_identities_core::{
    AccessLease, AccountStore, AuthScheme, ConnectedAccount, CustodyMode, EnvelopeKeyring,
    KeyMaterial, PluginRegistry, RotationCoordinator, RotationState, SecretString,
    UpdateEnvelopesCasRequest,
};
use agent_identities_proxy::{ProxyConfig, ProxyState, build_router};
use agent_identities_store::SqliteAccountStore;

#[derive(Parser)]
#[command(
    name = "agent-identities",
    version,
    about = "Universal connected accounts, rotating OAuth refresh tokens, federated identity, and auth proxy for AI agents"
)]
struct Cli {
    /// Path to the SQLite account store database.
    #[arg(
        long,
        env = "AGENT_IDENTITIES_DB",
        default_value = "agent-identities.sqlite3"
    )]
    db: PathBuf,

    /// Active key identifier for AEAD envelope encryption.
    #[arg(long, env = "AGENT_IDENTITIES_KEY_ID", default_value = "k1")]
    key_id: String,

    /// Base64-encoded 32-byte master key. Required for mutating and serving commands.
    #[arg(long, env = "AGENT_IDENTITIES_MASTER_KEY", hide_env_values = true)]
    master_key: Option<String>,

    /// Path to a file containing the base64-encoded 32-byte master key.
    #[arg(long)]
    master_key_file: Option<PathBuf>,

    /// Allow loopback http:// URLs for local development.
    #[arg(long, default_value_t = false)]
    allow_loopback_http: bool,

    #[command(subcommand)]
    command: Commands,
}

// L1: Redacted Debug preventing master key leakage.
impl fmt::Debug for Cli {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Cli")
            .field("db", &self.db)
            .field("key_id", &self.key_id)
            .field(
                "master_key",
                &self.master_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("master_key_file", &self.master_key_file)
            .field("allow_loopback_http", &self.allow_loopback_http)
            .finish()
    }
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Manage connected accounts.
    Account {
        #[command(subcommand)]
        command: AccountCommands,
    },
    /// Issue a short-lived access lease (redacted output by default).
    Lease {
        #[command(subcommand)]
        command: LeaseCommands,
    },
    /// Trigger a write-ahead refresh token rotation for an account.
    Rotate {
        /// Account identifier to rotate.
        account_id: String,
    },
    /// Run the universal auth reverse proxy.
    Proxy {
        #[command(subcommand)]
        command: ProxyCommands,
    },
    /// Re-encrypt stored account envelopes under a new active key id.
    Keyring {
        #[command(subcommand)]
        command: KeyringCommands,
    },
}

#[derive(clap::Args)]
struct AccountAddArgs {
    #[arg(long)]
    account_id: String,
    #[arg(long)]
    provider: String,
    #[arg(long)]
    display_name: String,
    #[arg(long, value_enum, default_value_t = SchemeArg::Oauth2Rotating)]
    scheme: SchemeArg,
    #[arg(long, value_enum, default_value_t = CustodyArg::ProxyOnly)]
    custody_mode: CustodyArg,
    #[arg(long = "upstream")]
    allowed_upstreams: Vec<String>,
    #[arg(long = "scope")]
    granted_scopes: Vec<String>,
    #[arg(long)]
    token_endpoint: Option<String>,
    #[arg(long)]
    client_id: Option<String>,
    #[arg(long, env = "AGENT_IDENTITIES_ACCESS_TOKEN", hide_env_values = true)]
    access_token: Option<String>,
    #[arg(long, env = "AGENT_IDENTITIES_REFRESH_TOKEN", hide_env_values = true)]
    refresh_token: Option<String>,
    /// RFC 3339 expiry timestamp for the initial access token.
    #[arg(long)]
    access_token_expires_at: Option<String>,
    /// Explicitly allow overwriting an existing account.
    #[arg(long, default_value_t = false)]
    force: bool,
}

impl fmt::Debug for AccountAddArgs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountAddArgs")
            .field("account_id", &self.account_id)
            .field("provider", &self.provider)
            .field("display_name", &self.display_name)
            .field("scheme", &self.scheme)
            .field("custody_mode", &self.custody_mode)
            .field("allowed_upstreams", &self.allowed_upstreams)
            .field("granted_scopes", &self.granted_scopes)
            .field("token_endpoint", &self.token_endpoint)
            .field("client_id", &self.client_id)
            .field(
                "access_token",
                &self.access_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("access_token_expires_at", &self.access_token_expires_at)
            .field("force", &self.force)
            .finish()
    }
}

#[derive(Debug, Subcommand)]
enum AccountCommands {
    /// List all connected accounts (non-secret summaries).
    List,
    /// Fetch a single connected account summary.
    Get { account_id: String },
    /// Register a new connected account (refuses overwrite unless `--force` is set).
    Add(Box<AccountAddArgs>),
    /// Revoke a connected account, wiping encrypted tokens and purging idempotency keys.
    Revoke { account_id: String },
}

#[derive(Debug, Subcommand)]
enum LeaseCommands {
    /// Request a short-lived access lease for a `short_lived_lease` account.
    Issue {
        account_id: String,
        #[arg(long, default_value_t = 300)]
        ttl_seconds: i64,
        #[arg(long = "scope")]
        scopes: Vec<String>,
        /// Explicitly reveal the short-lived access token in stdout.
        #[arg(long, default_value_t = false)]
        reveal: bool,
    },
}

#[derive(Subcommand)]
enum ProxyCommands {
    /// Serve the HTTP auth proxy and lease API.
    Serve {
        #[arg(long, default_value = "127.0.0.1:8787")]
        bind: String,
        #[arg(long, default_value_t = 900)]
        max_lease_ttl_secs: i64,
        /// Caller bearer token required for proxy and lease endpoints (H1, H2).
        #[arg(long, env = "AGENT_IDENTITIES_PROXY_TOKEN", hide_env_values = true)]
        proxy_token: Option<String>,
        /// Additional allowed Host header hostnames (without port).
        #[arg(long = "allowed-host")]
        allowed_hosts: Vec<String>,
    },
}

impl fmt::Debug for ProxyCommands {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Serve {
                bind,
                max_lease_ttl_secs,
                proxy_token,
                allowed_hosts,
            } => f
                .debug_struct("Serve")
                .field("bind", bind)
                .field("max_lease_ttl_secs", max_lease_ttl_secs)
                .field("proxy_token", &proxy_token.as_ref().map(|_| "[REDACTED]"))
                .field("allowed_hosts", allowed_hosts)
                .finish(),
        }
    }
}

#[derive(Subcommand)]
enum KeyringCommands {
    /// Re-encrypt all persisted envelopes from the active master key to `--new-key-id`.
    Rotate {
        #[arg(long)]
        new_key_id: String,
        #[arg(long, env = "AGENT_IDENTITIES_NEW_MASTER_KEY", hide_env_values = true)]
        new_key: String,
    },
}

impl fmt::Debug for KeyringCommands {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rotate { new_key_id, .. } => f
                .debug_struct("Rotate")
                .field("new_key_id", new_key_id)
                .field("new_key", &"[REDACTED]")
                .finish(),
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum SchemeArg {
    Oauth2Rotating,
    Oauth2Static,
    OidcFederated,
    SamlSso,
    CookieCsrf,
    ApiKey,
    Mtls,
    BrokerCredentials,
}

impl From<SchemeArg> for AuthScheme {
    fn from(v: SchemeArg) -> Self {
        match v {
            SchemeArg::Oauth2Rotating => Self::OAuth2Rotating,
            SchemeArg::Oauth2Static => Self::OAuth2Static,
            SchemeArg::OidcFederated => Self::OidcFederated,
            SchemeArg::SamlSso => Self::SamlSso,
            SchemeArg::CookieCsrf => Self::CookieCsrf,
            SchemeArg::ApiKey => Self::ApiKey,
            SchemeArg::Mtls => Self::Mtls,
            SchemeArg::BrokerCredentials => Self::BrokerCredentials,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CustodyArg {
    ProxyOnly,
    ShortLivedLease,
}

impl From<CustodyArg> for CustodyMode {
    fn from(v: CustodyArg) -> Self {
        match v {
            CustodyArg::ProxyOnly => Self::ProxyOnly,
            CustodyArg::ShortLivedLease => Self::ShortLivedLease,
        }
    }
}

/// M4: Require an explicit master key from `--master-key` / env or `--master-key-file`.
fn load_required_keyring(
    key_id: &str,
    master_key: Option<&str>,
    master_key_file: Option<&PathBuf>,
) -> Result<EnvelopeKeyring, String> {
    let key = if let Some(b64) = master_key {
        KeyMaterial::from_base64(b64).map_err(|e| e.to_string())?
    } else if let Some(path) = master_key_file {
        let contents =
            fs::read_to_string(path).map_err(|e| format!("failed to read master key file: {e}"))?;
        KeyMaterial::from_base64(&contents).map_err(|e| e.to_string())?
    } else {
        return Err(
            "missing master key: set AGENT_IDENTITIES_MASTER_KEY or pass --master-key-file"
                .to_string(),
        );
    };
    EnvelopeKeyring::new(key_id, key).map_err(|e| e.to_string())
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    if let Err(err) = run().await {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), String> {
    let cli = Cli::parse();
    let store = Arc::new(SqliteAccountStore::open(&cli.db).map_err(|e| e.to_string())?);

    match cli.command {
        Commands::Account { command } => match command {
            AccountCommands::List => {
                let accounts = store.list_accounts().await.map_err(|e| e.to_string())?;
                let summaries: Vec<_> = accounts.iter().map(ConnectedAccount::summary).collect();
                println!(
                    "{}",
                    serde_json::to_string_pretty(&summaries).map_err(|e| e.to_string())?
                );
            }
            AccountCommands::Get { account_id } => {
                let acct = store
                    .get_account(&account_id)
                    .await
                    .map_err(|e| e.to_string())?
                    .ok_or_else(|| format!("account '{account_id}' not found"))?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&acct.summary()).map_err(|e| e.to_string())?
                );
            }
            AccountCommands::Add(args) => {
                let AccountAddArgs {
                    account_id,
                    provider,
                    display_name,
                    scheme,
                    custody_mode,
                    allowed_upstreams,
                    granted_scopes,
                    token_endpoint,
                    client_id,
                    access_token,
                    refresh_token,
                    access_token_expires_at,
                    force,
                } = *args;
                let keyring = load_required_keyring(
                    &cli.key_id,
                    cli.master_key.as_deref(),
                    cli.master_key_file.as_ref(),
                )?;
                let existing = if force {
                    store
                        .get_account(&account_id)
                        .await
                        .map_err(|e| e.to_string())?
                } else {
                    None
                };
                let token_generation = existing
                    .as_ref()
                    .map_or(1, |a| a.token_generation.saturating_add(1));
                let now = Utc::now();
                let parsed_expiry = match access_token_expires_at {
                    Some(raw) => Some(
                        DateTime::parse_from_rfc3339(&raw)
                            .map_err(|e| format!("invalid --access-token-expires-at: {e}"))?
                            .with_timezone(&Utc),
                    ),
                    None => None,
                };
                let encrypted_access_token = match access_token {
                    Some(ref tok) => Some(
                        keyring
                            .encrypt_str(&account_id, "access_token", token_generation, tok)
                            .map_err(|e| e.to_string())?,
                    ),
                    None => None,
                };
                let encrypted_refresh_token = match refresh_token {
                    Some(ref tok) => Some(
                        keyring
                            .encrypt_str(&account_id, "refresh_token", token_generation, tok)
                            .map_err(|e| e.to_string())?,
                    ),
                    None => None,
                };
                let acct = ConnectedAccount {
                    account_id,
                    provider,
                    display_name,
                    scheme: scheme.into(),
                    custody_mode: custody_mode.into(),
                    rotation_state: RotationState::Active,
                    token_generation,
                    fencing_token: existing.as_ref().map_or(0, |a| a.fencing_token),
                    allowed_upstreams,
                    granted_scopes,
                    metadata: BTreeMap::new(),
                    token_endpoint,
                    client_id,
                    encrypted_access_token,
                    encrypted_refresh_token,
                    encrypted_client_secret: None,
                    encrypted_cookie_header: None,
                    encrypted_csrf_token: None,
                    access_token_expires_at: parsed_expiry,
                    pending_rotation: None,
                    last_rotation_id: None,
                    created_at: existing.as_ref().map_or(now, |a| a.created_at),
                    updated_at: now,
                };
                acct.validate(cli.allow_loopback_http)
                    .map_err(|e| e.to_string())?;
                // M6: Refuse to overwrite existing accounts unless --force is explicitly passed.
                if force {
                    store
                        .upsert_account(&acct)
                        .await
                        .map_err(|e| e.to_string())?;
                } else {
                    store
                        .insert_account(&acct)
                        .await
                        .map_err(|e| e.to_string())?;
                }
                println!(
                    "{}",
                    serde_json::to_string_pretty(&acct.summary()).map_err(|e| e.to_string())?
                );
            }
            AccountCommands::Revoke { account_id } => {
                // H8: Wipes secret envelopes and purges idempotency keys atomically.
                let acct = store
                    .revoke_account(&account_id, Utc::now())
                    .await
                    .map_err(|e| e.to_string())?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&acct.summary()).map_err(|e| e.to_string())?
                );
            }
        },
        Commands::Lease { command } => match command {
            LeaseCommands::Issue {
                account_id,
                ttl_seconds,
                scopes,
                reveal,
            } => {
                let keyring = load_required_keyring(
                    &cli.key_id,
                    cli.master_key.as_deref(),
                    cli.master_key_file.as_ref(),
                )?;
                let acct = store
                    .get_account(&account_id)
                    .await
                    .map_err(|e| e.to_string())?
                    .ok_or_else(|| format!("account '{account_id}' not found"))?;
                // M7 + H5: Enforce custody_mode, active state, non-static scheme, expiry, and scopes.
                if acct.custody_mode != CustodyMode::ShortLivedLease
                    || acct.scheme.is_static_lease_forbidden()
                {
                    return Err(format!(
                        "lease issuance forbidden for account '{account_id}'"
                    ));
                }
                if acct.rotation_state != RotationState::Active {
                    return Err(format!(
                        "account '{account_id}' is not active (state={})",
                        acct.rotation_state
                    ));
                }
                let now = Utc::now();
                let tok_exp = acct.access_token_expires_at.ok_or_else(|| {
                    "account access token has no bounded expiry timestamp".to_string()
                })?;
                if tok_exp <= now {
                    return Err("account access token has expired".to_string());
                }
                const MAX_LEASE_TTL_SECS: i64 = 900;
                let remaining_secs = (tok_exp - now).num_seconds();
                if remaining_secs > MAX_LEASE_TTL_SECS {
                    return Err(format!(
                        "account access token remaining lifetime ({remaining_secs}s) exceeds maximum lease TTL ({MAX_LEASE_TTL_SECS}s)"
                    ));
                }
                let clamped_ttl = ttl_seconds.clamp(1, MAX_LEASE_TTL_SECS);
                let expires_at = tok_exp.min(now + chrono::Duration::seconds(clamped_ttl));
                let effective_scopes: Vec<String> = if scopes.is_empty() {
                    acct.granted_scopes.clone()
                } else {
                    let requested_set: HashSet<&str> = scopes.iter().map(String::as_str).collect();
                    let granted_set: HashSet<&str> =
                        acct.granted_scopes.iter().map(String::as_str).collect();
                    if requested_set != granted_set {
                        return Err(format!(
                            "requested scopes do not exactly match account '{account_id}' granted scopes"
                        ));
                    }
                    acct.granted_scopes.clone()
                };

                let env = acct
                    .encrypted_access_token
                    .as_ref()
                    .ok_or_else(|| "account has no access token".to_string())?;
                let plain = keyring
                    .decrypt_str(&acct.account_id, "access_token", acct.token_generation, env)
                    .map_err(|e| e.to_string())?;
                let secret = SecretString::new(plain.as_str()).map_err(|e| e.to_string())?;
                let lease = AccessLease::new(
                    Uuid::new_v4().to_string(),
                    acct.account_id.clone(),
                    acct.token_generation,
                    secret,
                    expires_at,
                    effective_scopes,
                );
                let out = if reveal {
                    json!({
                        "lease_id": lease.lease_id,
                        "account_id": lease.account_id,
                        "token_generation": lease.token_generation,
                        "access_token": lease.expose_access_token(),
                        "expires_at": lease.expires_at,
                        "scopes": lease.scopes,
                    })
                } else {
                    lease.redacted_metadata()
                };
                println!(
                    "{}",
                    serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
                );
            }
        },
        Commands::Rotate { account_id } => {
            let keyring = Arc::new(load_required_keyring(
                &cli.key_id,
                cli.master_key.as_deref(),
                cli.master_key_file.as_ref(),
            )?);
            let plugins = Arc::new(PluginRegistry::with_defaults());
            let coordinator = RotationCoordinator::new(store, keyring, plugins);
            let res = coordinator
                .rotate(&account_id, None)
                .await
                .map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "account_id": res.account_id,
                    "previous_generation": res.previous_generation,
                    "new_generation": res.new_generation,
                    "rotation_id": res.rotation_id,
                    "coalesced": res.coalesced,
                }))
                .map_err(|e| e.to_string())?
            );
        }
        Commands::Proxy { command } => match command {
            ProxyCommands::Serve {
                bind,
                max_lease_ttl_secs,
                proxy_token,
                mut allowed_hosts,
            } => {
                let keyring = Arc::new(load_required_keyring(
                    &cli.key_id,
                    cli.master_key.as_deref(),
                    cli.master_key_file.as_ref(),
                )?);
                let token_raw = proxy_token.ok_or_else(|| {
                    "missing proxy caller token: set AGENT_IDENTITIES_PROXY_TOKEN or pass --proxy-token"
                        .to_string()
                })?;
                let caller_token = SecretString::new(token_raw).map_err(|e| e.to_string())?;

                let addr: SocketAddr = bind
                    .parse()
                    .map_err(|e| format!("invalid --bind address '{bind}': {e}"))?;
                if !addr.ip().is_loopback() {
                    tracing::warn!("binding proxy to non-loopback address {addr}");
                }
                if allowed_hosts.is_empty() {
                    if addr.ip().is_loopback() {
                        allowed_hosts = vec![
                            "127.0.0.1".to_string(),
                            "localhost".to_string(),
                            "::1".to_string(),
                            "[::1]".to_string(),
                        ];
                    } else {
                        allowed_hosts = vec![addr.ip().to_string()];
                    }
                }

                let state = ProxyState::new(
                    store,
                    keyring,
                    ProxyConfig {
                        max_lease_ttl_secs,
                        allow_loopback_http: cli.allow_loopback_http,
                        caller_tokens: vec![caller_token],
                        allowed_hosts,
                        ..ProxyConfig::default()
                    },
                )
                .map_err(|e| e.to_string())?;
                let app = build_router(state);
                let listener = TcpListener::bind(&addr).await.map_err(|e| e.to_string())?;
                tracing::info!("agent-identities proxy listening on {addr}");
                axum::serve(listener, app)
                    .await
                    .map_err(|e| e.to_string())?;
            }
        },
        Commands::Keyring { command } => match command {
            KeyringCommands::Rotate {
                new_key_id,
                new_key,
            } => {
                let mut kr = load_required_keyring(
                    &cli.key_id,
                    cli.master_key.as_deref(),
                    cli.master_key_file.as_ref(),
                )?;
                let km = KeyMaterial::from_base64(&new_key).map_err(|e| e.to_string())?;
                kr.insert_key(&new_key_id, km).map_err(|e| e.to_string())?;
                kr.set_active_kid(&new_key_id).map_err(|e| e.to_string())?;

                let accounts = store.list_accounts().await.map_err(|e| e.to_string())?;
                if let Some(pending) = accounts
                    .iter()
                    .find(|a| a.rotation_state == RotationState::PendingRotation)
                {
                    return Err(format!(
                        "cannot rotate keyring while account '{}' is in pending_rotation state",
                        pending.account_id
                    ));
                }
                let mut rotated_envelopes = 0usize;
                for acct in accounts {
                    let mut changed = false;
                    let id = acct.account_id.clone();
                    let generation = acct.token_generation;
                    let mut new_access = acct.encrypted_access_token.clone();
                    let mut new_refresh = acct.encrypted_refresh_token.clone();
                    let mut new_client = acct.encrypted_client_secret.clone();
                    let mut new_cookie = acct.encrypted_cookie_header.clone();
                    let mut new_csrf = acct.encrypted_csrf_token.clone();

                    macro_rules! reenc_field {
                        ($slot:expr, $field_name:expr) => {
                            if let Some(ref env) = $slot {
                                let (new_env, did_change) = kr
                                    .reencrypt(&id, $field_name, generation, env)
                                    .map_err(|e| e.to_string())?;
                                if did_change {
                                    $slot = Some(new_env);
                                    changed = true;
                                    rotated_envelopes += 1;
                                }
                            }
                        };
                    }

                    reenc_field!(new_access, "access_token");
                    reenc_field!(new_refresh, "refresh_token");
                    reenc_field!(new_client, "client_secret");
                    reenc_field!(new_cookie, "cookie_header");
                    reenc_field!(new_csrf, "csrf_token");

                    if changed {
                        // H7: CAS update so keyring rotation never clobbers a concurrent rotation/revoke.
                        store
                            .update_envelopes_cas(&UpdateEnvelopesCasRequest {
                                account_id: id,
                                expected_generation: generation,
                                expected_fencing_token: acct.fencing_token,
                                expected_rotation_state: acct.rotation_state,
                                expected_pending_rotation_id: acct
                                    .pending_rotation
                                    .as_ref()
                                    .map(|p| p.rotation_id.clone()),
                                encrypted_access_token: new_access,
                                encrypted_refresh_token: new_refresh,
                                encrypted_client_secret: new_client,
                                encrypted_cookie_header: new_cookie,
                                encrypted_csrf_token: new_csrf,
                                updated_at: Utc::now(),
                            })
                            .await
                            .map_err(|e| e.to_string())?;
                    }
                }
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "active_key_id": new_key_id,
                        "reencrypted_envelopes": rotated_envelopes,
                    }))
                    .map_err(|e| e.to_string())?
                );
            }
        },
    }

    Ok(())
}
