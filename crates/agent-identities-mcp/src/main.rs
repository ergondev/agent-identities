use std::env;
use std::io::{self, BufRead, Write};
use std::sync::Arc;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use agent_identities_core::{
    AccountStore, ConnectedAccount, CustodyMode, RotationState, parse_json_no_duplicate_keys,
};
use agent_identities_store::SqliteAccountStore;

/// Maximum stdio JSON-RPC line size accepted by the MCP server (1 MiB). (M11)
const MAX_LINE_BYTES: usize = 1024 * 1024;

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    #[allow(dead_code)]
    jsonrpc: String,
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Debug, Serialize)]
struct JsonRpcResponse {
    jsonrpc: &'static str,
    id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<Value>,
}

fn tool_definitions() -> Value {
    json!({
        "tools": [
            {
                "name": "account_list",
                "description": "List connected account summaries without exposing any tokens or secrets.",
                "inputSchema": {
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                }
            },
            {
                "name": "account_status",
                "description": "Inspect a connected account's rotation state, custody mode, and generation.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "account_id": { "type": "string" }
                    },
                    "required": ["account_id"],
                    "additionalProperties": false
                }
            },
            {
                "name": "lease_request",
                "description": "Request metadata for a short-lived access lease. Refused for proxy_only accounts and static schemes. Never returns refresh tokens or raw secrets.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "account_id": { "type": "string" },
                        "ttl_seconds": { "type": "integer", "minimum": 1, "maximum": 900 }
                    },
                    "required": ["account_id"],
                    "additionalProperties": false
                }
            },
            {
                "name": "proxy_endpoint",
                "description": "Return the configured auth proxy endpoint URL for an account.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "account_id": { "type": "string" }
                    },
                    "required": ["account_id"],
                    "additionalProperties": false
                }
            }
        ]
    })
}

async fn handle_tool_call(
    store: &dyn AccountStore,
    proxy_base_url: &str,
    name: &str,
    args: &Value,
) -> Result<Value, String> {
    match name {
        "account_list" => {
            let accounts = store
                .list_accounts()
                .await
                .map_err(|_| "store error".to_string())?;
            let summaries: Vec<_> = accounts.iter().map(ConnectedAccount::summary).collect();
            Ok(json!({ "accounts": summaries }))
        }
        "account_status" => {
            let id = args
                .get("account_id")
                .and_then(Value::as_str)
                .ok_or_else(|| "missing account_id".to_string())?;
            let acct = store
                .get_account(id)
                .await
                .map_err(|_| "store error".to_string())?
                .ok_or_else(|| format!("account '{id}' not found"))?;
            Ok(serde_json::to_value(acct.summary()).map_err(|e| e.to_string())?)
        }
        "lease_request" => {
            let id = args
                .get("account_id")
                .and_then(Value::as_str)
                .ok_or_else(|| "missing account_id".to_string())?;
            let ttl = args
                .get("ttl_seconds")
                .and_then(Value::as_i64)
                .unwrap_or(300)
                .clamp(1, 900);
            let acct = store
                .get_account(id)
                .await
                .map_err(|_| "store error".to_string())?
                .ok_or_else(|| format!("account '{id}' not found"))?;
            if acct.custody_mode != CustodyMode::ShortLivedLease
                || acct.scheme.is_static_lease_forbidden()
            {
                return Err(format!(
                    "lease_request refused: account '{id}' does not allow lease custody"
                ));
            }
            if acct.rotation_state != RotationState::Active {
                return Err(format!(
                    "lease_request refused: account '{id}' is in state '{}'",
                    acct.rotation_state
                ));
            }
            let now = Utc::now();
            if let Some(tok_exp) = acct.access_token_expires_at
                && tok_exp <= now
            {
                return Err(format!(
                    "lease_request refused: account '{id}' access token has expired"
                ));
            }
            let expires_at = now + chrono::Duration::seconds(ttl);
            Ok(json!({
                "lease_id": Uuid::new_v4().to_string(),
                "account_id": acct.account_id,
                "token_generation": acct.token_generation,
                "access_token": "[REDACTED]",
                "expires_at": expires_at.to_rfc3339(),
                "note": "Raw tokens are never exposed over MCP; obtain short-lived leases via the authenticated proxy endpoint."
            }))
        }
        "proxy_endpoint" => {
            let id = args
                .get("account_id")
                .and_then(Value::as_str)
                .ok_or_else(|| "missing account_id".to_string())?;
            let acct = store
                .get_account(id)
                .await
                .map_err(|_| "store error".to_string())?
                .ok_or_else(|| format!("account '{id}' not found"))?;
            let base = proxy_base_url.trim_end_matches('/');
            Ok(json!({
                "account_id": acct.account_id,
                "proxy_url": format!("{base}/v1/proxy/{}", acct.account_id),
                "custody_mode": acct.custody_mode,
                "allowed_upstreams": acct.allowed_upstreams,
            }))
        }
        other => Err(format!("unknown tool '{other}'")),
    }
}

/// Read one bounded line using `fill_buf`/`consume` so oversized lines are discarded
/// up to `\n` without unbounded allocation. (M11)
fn read_bounded_line<R: BufRead>(reader: &mut R, max_bytes: usize) -> io::Result<Option<Vec<u8>>> {
    let mut buf = Vec::new();
    let mut oversized = false;
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            if oversized {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "request line exceeds maximum size",
                ));
            }
            if buf.is_empty() {
                return Ok(None);
            }
            return Ok(Some(buf));
        }

        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            let chunk_len = nl_pos + 1;
            if oversized || buf.len().saturating_add(chunk_len) > max_bytes {
                reader.consume(chunk_len);
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "request line exceeds maximum size",
                ));
            }
            buf.extend_from_slice(&available[..chunk_len]);
            reader.consume(chunk_len);
            return Ok(Some(buf));
        }

        let chunk_len = available.len();
        if !oversized {
            if buf.len().saturating_add(chunk_len) > max_bytes {
                oversized = true;
                buf.clear();
            } else {
                buf.extend_from_slice(available);
            }
        }
        reader.consume(chunk_len);
    }
}

#[tokio::main]
async fn main() {
    let db_path =
        env::var("AGENT_IDENTITIES_DB").unwrap_or_else(|_| "agent-identities.sqlite3".to_string());
    let proxy_base_url = env::var("AGENT_IDENTITIES_PROXY_URL")
        .unwrap_or_else(|_| "http://127.0.0.1:8787".to_string());

    let store = match SqliteAccountStore::open(&db_path) {
        Ok(s) => Arc::new(s),
        Err(e) => {
            eprintln!("failed to open store: {e}");
            std::process::exit(1);
        }
    };

    let stdin = io::stdin();
    let mut reader = stdin.lock();
    let mut stdout = io::stdout();

    loop {
        let line_bytes = match read_bounded_line(&mut reader, MAX_LINE_BYTES) {
            Ok(Some(b)) => b,
            Ok(None) => break,
            Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                let err_resp = JsonRpcResponse {
                    jsonrpc: "2.0",
                    id: Value::Null,
                    result: None,
                    error: Some(json!({ "code": -32600, "message": "request line too large" })),
                };
                let _ = writeln!(stdout, "{}", serde_json::to_string(&err_resp).unwrap());
                let _ = stdout.flush();
                continue;
            }
            Err(e) => {
                eprintln!("stdin read error: {e}");
                break;
            }
        };

        // M11: Handle invalid UTF-8 gracefully instead of terminating the server.
        let Ok(line) = std::str::from_utf8(&line_bytes) else {
            let err_resp = JsonRpcResponse {
                jsonrpc: "2.0",
                id: Value::Null,
                result: None,
                error: Some(json!({ "code": -32700, "message": "invalid UTF-8 in request" })),
            };
            let _ = writeln!(stdout, "{}", serde_json::to_string(&err_resp).unwrap());
            let _ = stdout.flush();
            continue;
        };

        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let req: JsonRpcRequest = match parse_json_no_duplicate_keys(trimmed) {
            Ok(r) => r,
            Err(_) => {
                let err_resp = JsonRpcResponse {
                    jsonrpc: "2.0",
                    id: Value::Null,
                    result: None,
                    error: Some(json!({ "code": -32700, "message": "invalid JSON request" })),
                };
                let _ = writeln!(stdout, "{}", serde_json::to_string(&err_resp).unwrap());
                let _ = stdout.flush();
                continue;
            }
        };

        let Some(id) = req.id else {
            continue;
        };

        let resp = match req.method.as_str() {
            "initialize" => JsonRpcResponse {
                jsonrpc: "2.0",
                id,
                result: Some(json!({
                    "protocolVersion": "2024-11-05",
                    "serverInfo": {
                        "name": "agent-identities-mcp",
                        "version": env!("CARGO_PKG_VERSION"),
                    },
                    "capabilities": {
                        "tools": {}
                    }
                })),
                error: None,
            },
            "tools/list" => JsonRpcResponse {
                jsonrpc: "2.0",
                id,
                result: Some(tool_definitions()),
                error: None,
            },
            "tools/call" => {
                let tool_name = req.params.get("name").and_then(Value::as_str).unwrap_or("");
                let args = req
                    .params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                match handle_tool_call(store.as_ref(), &proxy_base_url, tool_name, &args).await {
                    Ok(payload) => JsonRpcResponse {
                        jsonrpc: "2.0",
                        id,
                        result: Some(json!({
                            "content": [{
                                "type": "text",
                                "text": serde_json::to_string_pretty(&payload).unwrap_or_default()
                            }]
                        })),
                        error: None,
                    },
                    Err(msg) => JsonRpcResponse {
                        jsonrpc: "2.0",
                        id,
                        result: Some(json!({
                            "isError": true,
                            "content": [{
                                "type": "text",
                                "text": msg
                            }]
                        })),
                        error: None,
                    },
                }
            }
            _ => JsonRpcResponse {
                jsonrpc: "2.0",
                id,
                result: None,
                error: Some(json!({ "code": -32601, "message": "method not found" })),
            },
        };

        let _ = writeln!(stdout, "{}", serde_json::to_string(&resp).unwrap());
        let _ = stdout.flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_identities_core::{AuthScheme, EnvelopeKeyring};
    use std::collections::BTreeMap;

    #[tokio::test]
    async fn mcp_never_exposes_secrets_and_enforces_custody_mode() {
        let store = SqliteAccountStore::open_in_memory().unwrap();
        let keyring = EnvelopeKeyring::generate("k1").unwrap();
        let now = Utc::now();
        let proxy_only = ConnectedAccount {
            account_id: "acct-po".to_string(),
            provider: "example".to_string(),
            display_name: "PO".to_string(),
            scheme: AuthScheme::OAuth2Rotating,
            custody_mode: CustodyMode::ProxyOnly,
            rotation_state: RotationState::Active,
            token_generation: 1,
            fencing_token: 0,
            allowed_upstreams: vec!["https://api.example.com".to_string()],
            granted_scopes: vec!["read".to_string()],
            metadata: BTreeMap::new(),
            token_endpoint: None,
            client_id: None,
            encrypted_access_token: Some(
                keyring
                    .encrypt_str("acct-po", "access_token", 1, "secret-tok")
                    .unwrap(),
            ),
            encrypted_refresh_token: Some(
                keyring
                    .encrypt_str("acct-po", "refresh_token", 1, "secret-ref")
                    .unwrap(),
            ),
            encrypted_client_secret: None,
            encrypted_cookie_header: None,
            encrypted_csrf_token: None,
            access_token_expires_at: None,
            pending_rotation: None,
            last_rotation_id: None,
            created_at: now,
            updated_at: now,
        };
        store.upsert_account(&proxy_only).await.unwrap();

        let err = handle_tool_call(
            &store,
            "http://127.0.0.1:8787",
            "lease_request",
            &json!({ "account_id": "acct-po" }),
        )
        .await
        .unwrap_err();
        assert!(err.contains("refused"));

        let list = handle_tool_call(&store, "http://127.0.0.1:8787", "account_list", &json!({}))
            .await
            .unwrap();
        let dumped = list.to_string();
        assert!(!dumped.contains("secret-tok"));
        assert!(!dumped.contains("secret-ref"));
    }

    #[test]
    fn bounded_line_rejects_oversized_input() {
        let big = format!("{}\n{{\"ok\":true}}\n", "a".repeat(128));
        let mut cur = io::Cursor::new(big.as_bytes());
        assert_eq!(
            read_bounded_line(&mut cur, 64).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        // Subsequent line framing remains intact after discarding oversized line.
        assert_eq!(
            read_bounded_line(&mut cur, 64).unwrap().unwrap(),
            b"{\"ok\":true}\n"
        );
    }

    #[tokio::test]
    async fn mcp_lease_request_rejects_expired_account() {
        let store = SqliteAccountStore::open_in_memory().unwrap();
        let now = Utc::now();
        let expired = ConnectedAccount {
            account_id: "acct-exp".to_string(),
            provider: "example".to_string(),
            display_name: "Expired".to_string(),
            scheme: AuthScheme::OAuth2Rotating,
            custody_mode: CustodyMode::ShortLivedLease,
            rotation_state: RotationState::Active,
            token_generation: 1,
            fencing_token: 0,
            allowed_upstreams: vec!["https://api.example.com".to_string()],
            granted_scopes: vec!["read".to_string()],
            metadata: BTreeMap::new(),
            token_endpoint: None,
            client_id: None,
            encrypted_access_token: None,
            encrypted_refresh_token: None,
            encrypted_client_secret: None,
            encrypted_cookie_header: None,
            encrypted_csrf_token: None,
            access_token_expires_at: Some(now - chrono::Duration::minutes(5)),
            pending_rotation: None,
            last_rotation_id: None,
            created_at: now,
            updated_at: now,
        };
        store.upsert_account(&expired).await.unwrap();
        let err = handle_tool_call(
            &store,
            "http://127.0.0.1:8787",
            "lease_request",
            &json!({ "account_id": "acct-exp" }),
        )
        .await
        .unwrap_err();
        assert!(err.contains("expired"));
    }
}
