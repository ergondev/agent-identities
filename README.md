<p align="center">
  <img src="./favicon.svg" alt="agent-identities icon" width="96" height="96" />
</p>

# agent-identities

Universal connected accounts, single-use rotating OAuth refresh tokens, federated identity, and an auth reverse proxy for AI agents.

## Architecture

`agent-identities` separates credential custody from agent workloads. Agents talk to upstream APIs through the auth proxy (or receive strictly bounded short-lived access leases when an account allows `short_lived_lease` custody). Agents never receive refresh tokens or long-lived secrets.

```text
Agent Workload
  ├── MCP (agent-identities-mcp)  ──► safe summaries & proxy endpoint metadata
  └── HTTP Proxy (/v1/proxy/{id}) ──► allowlist check + header strip + credential inject
                                          │
                                          ▼
                             RotationCoordinator (write-ahead)
                                          │
                                          ▼
                         AccountStore (SQLite | D1-compatible HTTP SQL API)
```

## Workspace Crates

- `crates/agent-identities-core`: AEAD envelope encryption (`XChaCha20-Poly1305` with versioned `kid` keyring and `(account_id, field, generation)` AAD separation), domain model, strict validation, duplicate-key JSON rejection, pluggable `AuthPlugin` trait with reference plugins, `AccountStore` contract, and write-ahead `RotationCoordinator`.
- `crates/agent-identities-store`: Durable `AccountStore` backends:
  - `SqliteAccountStore` (embedded `rusqlite` bundled, WAL mode, `foreign_keys = ON`, `synchronous = FULL`).
  - `D1HttpAccountStore` (vendor-neutral D1-compatible HTTP SQL API with `Idempotency-Key` headers, redirects disabled, and explicit `502`/`503`/`504` / configurable `x-sql-outcome: unknown` handling returning `StoreError::InDoubt`).
- `crates/agent-identities-proxy`: `axum`-based reverse proxy and short-lived access lease API with per-account `allowed_upstreams` allowlists, hop-by-hop and spoofed auth header stripping, CRLF rejection, body size limits, and `custody_mode` enforcement.
- `crates/agent-identities-cli`: `agent-identities` binary for `account list|get|add|revoke`, `lease issue` (redacted by default), `rotate`, `proxy serve`, and `keyring rotate`.
- `crates/agent-identities-mcp`: `agent-identities-mcp` stdio JSON-RPC server exposing `account_list`, `account_status`, `lease_request` (respecting `custody_mode`, redacted), and `proxy_endpoint`.

## Security Invariants

1. **Envelope encryption at rest:** Every secret field is encrypted with `XChaCha20-Poly1305`, random 24-byte nonces, versioned `kid` keyring rotation, and length-prefixed AAD binding `(account_id, field, generation)`. Key and secret wrappers zeroize on drop.
2. **Write-ahead rotating refresh protocol:** `RotationCoordinator` persists `PendingRotation` (with `rotation_id`, `idempotency_key`, and `fencing_token`) before calling the upstream provider. Concurrent refresh requests coalesce onto a single upstream call. Indeterminate upstream or store outcomes (`StoreError::InDoubt`) transition to `RecoveryNeeded` and fail closed.
3. **No secret leakage:** `SecretString`, `KeyMaterial`, `AccessLease`, and `FederatedAssertion` redact values in `Debug` output. Proxy and MCP endpoints never return refresh tokens.
4. **Strict input validation:** Control characters, CRLF, NUL bytes, embedded URL credentials, plain non-loopback `http://` URLs, and duplicate JSON object keys are rejected.
5. **External integration:** Supports delegated credentials via `agent-broker` and external approval authorities through pluggable `AuthPlugin` implementations.

## Quickstart

```bash
# Build and test
cargo test --workspace

# Generate a 32-byte base64 master key
export AGENT_IDENTITIES_MASTER_KEY="$(openssl rand -base64 32)"
export AGENT_IDENTITIES_DB="./agent-identities.sqlite3"

# Register a proxy-only account
cargo run -p agent-identities-cli -- account add \
  --account-id demo-api \
  --provider example \
  --display-name "Demo API" \
  --scheme oauth2-rotating \
  --custody-mode proxy-only \
  --upstream https://api.example.com

# List accounts
cargo run -p agent-identities-cli -- account list

# Start the auth proxy (requires caller bearer token)
export AGENT_IDENTITIES_PROXY_TOKEN="$(openssl rand -base64 32)"
cargo run -p agent-identities-cli -- proxy serve --bind 127.0.0.1:8787
```

## License

MIT License. See [LICENSE](LICENSE).
