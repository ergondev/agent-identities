use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use chrono::Utc;
use clap::{Parser, Subcommand, ValueEnum};
use serde_json::json;
use tokio::net::TcpListener;
use uuid::Uuid;

use agent_identities_core::{
    AccessLease, AccountStore, AuthScheme, ConnectedAccount, CustodyMode, EnvelopeKeyring,
    KeyMaterial, PluginRegistry, RotationCoordinator, RotationState, SecretString,
};
use agent_identities_proxy::{ProxyConfig, ProxyState, build_router};
use agent_identities_store::SqliteAccountStore;

#[derive(Debug, Parser)]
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

    /// Base64-encoded 32-byte master key (ephemeral key generated only if omitted for local inspection).
    #[arg(long, env = "AGENT_IDENTITIES_MASTER_KEY")]
    master_key: Option<String>,

    /// Allow loopback http:// URLs for local development.
    #[arg(long, default_value_t = false)]
    allow_loopback_http: bool,

    #[command(subcommand)]
    command: Commands,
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

#[derive(Debug, Subcommand)]
enum AccountCommands {
    /// List all connected accounts (non-secret summaries).
    List,
    /// Fetch a single connected account summary.
    Get { account_id: String },
    /// Register or update a connected account.
    Add {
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
        #[arg(long)]
        token_endpoint: Option<String>,
        #[arg(long)]
        client_id: Option<String>,
        #[arg(long)]
        access_token: Option<String>,
        #[arg(long)]
        refresh_token: Option<String>,
    },
    /// Revoke a connected account so it can no longer proxy or issue leases.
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

#[derive(Debug, Subcommand)]
enum ProxyCommands {
    /// Serve the HTTP auth proxy and lease API.
    Serve {
        #[arg(long, default_value = "127.0.0.1:8787")]
        bind: String,
        #[arg(long, default_value_t = 900)]
        max_lease_ttl_secs: i64,
    },
}

#[derive(Debug, Subcommand)]
enum KeyringCommands {
    /// Re-encrypt all persisted envelopes from `--old-key` to `--new-key-id` / `--new-key`.
    Rotate {
        #[arg(long)]
        new_key_id: String,
        #[arg(long)]
        new_key: String,
    },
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

fn load_keyring(key_id: &str, master_key: Option<&str>) -> Result<EnvelopeKeyring, String> {
    let key = match master_key {
        Some(b64) => KeyMaterial::from_base64(b64).map_err(|e| e.to_string())?,
        None => KeyMaterial::generate(),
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
    let keyring = Arc::new(load_keyring(&cli.key_id, cli.master_key.as_deref())?);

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
            AccountCommands::Add {
                account_id,
                provider,
                display_name,
                scheme,
                custody_mode,
                allowed_upstreams,
                token_endpoint,
                client_id,
                access_token,
                refresh_token,
            } => {
                let now = Utc::now();
                let encrypted_access_token = match access_token {
                    Some(ref tok) => Some(
                        keyring
                            .encrypt_str(&account_id, "access_token", 1, tok)
                            .map_err(|e| e.to_string())?,
                    ),
                    None => None,
                };
                let encrypted_refresh_token = match refresh_token {
                    Some(ref tok) => Some(
                        keyring
                            .encrypt_str(&account_id, "refresh_token", 1, tok)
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
                    token_generation: 1,
                    allowed_upstreams,
                    metadata: BTreeMap::new(),
                    token_endpoint,
                    client_id,
                    encrypted_access_token,
                    encrypted_refresh_token,
                    encrypted_client_secret: None,
                    encrypted_cookie_header: None,
                    encrypted_csrf_token: None,
                    access_token_expires_at: None,
                    pending_rotation: None,
                    created_at: now,
                    updated_at: now,
                };
                acct.validate(cli.allow_loopback_http)
                    .map_err(|e| e.to_string())?;
                store
                    .upsert_account(&acct)
                    .await
                    .map_err(|e| e.to_string())?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&acct.summary()).map_err(|e| e.to_string())?
                );
            }
            AccountCommands::Revoke { account_id } => {
                let mut acct = store
                    .get_account(&account_id)
                    .await
                    .map_err(|e| e.to_string())?
                    .ok_or_else(|| format!("account '{account_id}' not found"))?;
                acct.rotation_state = RotationState::Revoked;
                acct.encrypted_access_token = None;
                acct.encrypted_refresh_token = None;
                acct.encrypted_cookie_header = None;
                acct.encrypted_csrf_token = None;
                acct.updated_at = Utc::now();
                store
                    .upsert_account(&acct)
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
                let acct = store
                    .get_account(&account_id)
                    .await
                    .map_err(|e| e.to_string())?
                    .ok_or_else(|| format!("account '{account_id}' not found"))?;
                if acct.custody_mode != CustodyMode::ShortLivedLease {
                    return Err(format!(
                        "lease issuance forbidden for proxy_only account '{account_id}'"
                    ));
                }
                let env = acct
                    .encrypted_access_token
                    .as_ref()
                    .ok_or_else(|| "account has no access token".to_string())?;
                let plain = keyring
                    .decrypt_str(&acct.account_id, "access_token", acct.token_generation, env)
                    .map_err(|e| e.to_string())?;
                let secret = SecretString::new(plain.as_str()).map_err(|e| e.to_string())?;
                let clamped_ttl = ttl_seconds.clamp(1, 900);
                let lease = AccessLease::new(
                    Uuid::new_v4().to_string(),
                    acct.account_id.clone(),
                    acct.token_generation,
                    secret,
                    Utc::now() + chrono::Duration::seconds(clamped_ttl),
                    scopes,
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
            } => {
                let state = ProxyState::new(
                    store,
                    keyring,
                    ProxyConfig {
                        max_lease_ttl_secs,
                        allow_loopback_http: cli.allow_loopback_http,
                        ..ProxyConfig::default()
                    },
                )
                .map_err(|e| e.to_string())?;
                let app = build_router(state);
                let listener = TcpListener::bind(&bind).await.map_err(|e| e.to_string())?;
                tracing::info!("agent-identities proxy listening on {bind}");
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
                let mut kr = load_keyring(&cli.key_id, cli.master_key.as_deref())?;
                let km = KeyMaterial::from_base64(&new_key).map_err(|e| e.to_string())?;
                kr.insert_key(&new_key_id, km).map_err(|e| e.to_string())?;
                kr.set_active_kid(&new_key_id).map_err(|e| e.to_string())?;

                let accounts = store.list_accounts().await.map_err(|e| e.to_string())?;
                let mut rotated_envelopes = 0usize;
                for mut acct in accounts {
                    let mut changed = false;
                    let id = acct.account_id.clone();
                    let generation = acct.token_generation;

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

                    reenc_field!(acct.encrypted_access_token, "access_token");
                    reenc_field!(acct.encrypted_refresh_token, "refresh_token");
                    reenc_field!(acct.encrypted_client_secret, "client_secret");
                    reenc_field!(acct.encrypted_cookie_header, "cookie_header");
                    reenc_field!(acct.encrypted_csrf_token, "csrf_token");

                    if changed {
                        acct.updated_at = Utc::now();
                        store
                            .upsert_account(&acct)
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
