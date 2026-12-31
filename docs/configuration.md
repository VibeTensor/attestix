# Configuration

Attestix is configured via environment variables. No config file is needed for basic usage.

## Environment Variables

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `ATTESTIX_DATA_DIR` | No | `~/.attestix` | Directory for JSON storage files |
| `BASE_NETWORK` | No | `sepolia` | `sepolia` or `mainnet` |
| `BASE_RPC_URL` | No | Public endpoint of the network | Base L2 RPC endpoint |
| `EVM_PRIVATE_KEY` | For blockchain | - | Private key that pays for and signs anchors |
| `ATTESTIX_KEY_PASSWORD` | No | - | Encrypts new signing and DID keys, and the private log keys in `.log_keys.json`, at rest. `ATTESTIX_KEY_PASSPHRASE` is accepted as an alias |
| `ATTESTIX_DURABILITY` | No | `safe` | `fast` defers writes to disk until `flush()` or exit; one writer process only |
| `ATTESTIX_STATUS_LIST_URL` | Before issuing VC 2.0 | `http://127.0.0.1:8000/v1/status-lists/revocation` | Public URL of `GET /v1/status-lists/revocation`, written into every VC 2.0 credential. After a change, earlier URLs are served with `?url=` |
| `ATTESTIX_LOG_PRIVATE` | No | off | `1` encrypts action-log free text and exact times at rest under a per-agent key (`.log_keys.json`) |
| `ATTESTIX_LOG_REDACT` | No | on | `0` turns off redaction of secrets and personal data in action-log summaries |
| `ATTESTIX_LOG_REDACT_PATTERNS` | No | `[]` | JSON list of extra redaction regular expressions |
| `ATTESTIX_ALLOW_UNKNOWN_DELEGATORS` | No | off | `1` signs root delegations for agent ids that are not registered identities |
| `ATTESTIX_STORAGE` | No | `file` | Storage backend: `file`, `memory`, `sqlite`, `postgres`, `s3`, `azure`, `gcs` ([Storage](storage.md)); an unknown value is an error |
| `ATTESTIX_STORAGE_URL` | No | none | Storage URL for the backend (overrides `[storage] url`); may hold a Postgres password, unlike the config file |
| `ATTESTIX_SIGNER` | No | `inprocess` | Only `inprocess` is supported; any other value stops startup with an error |
| `DEFAULT_EXPIRY_DAYS` | No | `365` | Default lifetime of an identity |
| `UNIVERSAL_RESOLVER_URL` | No | `https://dev.uniresolver.io/1.0/identifiers/` | Resolver for DID methods other than `did:key` and `did:web` |

The REST API also reads these:

| Variable | Default | Description |
|----------|---------|-------------|
| `ATTESTIX_API_KEY` | - | Required bearer key |
| `ATTESTIX_ALLOW_NO_AUTH` | off | Allows running without a key, for local use |
| `ATTESTIX_API_HOST`, `ATTESTIX_API_PORT` | `127.0.0.1`, `8000` | Listen address |
| `CORS_ORIGINS` | `*` | Allowed browser origins, separated by commas |
| `RATE_LIMIT_MAX`, `RATE_LIMIT_WINDOW` | `60`, `60` | Requests per client and window in seconds |
| `TRUSTED_PROXIES` | - | Proxies whose forwarded client address is used |

## Setting Environment Variables

=== "Linux/macOS"

    ```bash
    export ATTESTIX_DATA_DIR=/var/lib/attestix
    python -m attestix.main
    ```

=== "Windows"

    ```powershell
    $env:ATTESTIX_DATA_DIR = "C:\attestix-data"
    python -m attestix.main
    ```

=== ".env file"

    Attestix loads a `.env` file from its package directory (the folder that
    contains `attestix/config.py`), not from the current directory. Set
    `ATTESTIX_DATA_DIR` in the process environment: it is read before `.env`.

## Storage Configuration

By default, Attestix stores all data in JSON files under `ATTESTIX_DATA_DIR` (default `~/.attestix`):

```
attestix/
  main.py
  identities.json        # Created on first identity creation
  credentials.json       # Created on first credential issuance
  compliance.json        # Created on first compliance profile
  provenance.json        # Created on first provenance record
  reputation.json        # Created on first interaction recording
  delegations.json       # Created on first delegation
  .signing_key.json      # Created on first run (DO NOT SHARE)
  .keypairs.json         # Created on first DID key generation (DO NOT SHARE)
```

To use a custom directory:

```bash
export ATTESTIX_DATA_DIR=/var/lib/attestix
```

All JSON files will be created in that directory instead.

## Signing Key Management

On first run, Attestix generates an Ed25519 keypair and stores it in `.signing_key.json`. The default signer uses this key for supported signed artifacts. Audit-chain hashes and stored metadata are not proof that every record has an independent signature.

**Important:** Back up `.signing_key.json` securely. If you lose it, you cannot create new artifacts that chain to the same DID.

The default key lives under `ATTESTIX_DATA_DIR`. `ATTESTIX_KEY_FILE` is not a supported configuration variable. Review the public signer interface for explicit signer/key selection, and validate custody and restoration before deployment.

## Blockchain Configuration

Blockchain anchoring is optional. To enable it, you need a funded wallet on Base L2.

### Base Sepolia (Testnet)

```bash
export BASE_NETWORK=sepolia
export EVM_PRIVATE_KEY=your_private_key_hex
```

### Base Mainnet

```bash
export BASE_NETWORK=mainnet
export EVM_PRIVATE_KEY=your_private_key_hex
```

!!! warning "Wallet Security"
    The `EVM_PRIVATE_KEY` is a private key that controls funds. Never commit it to version control. Use environment variables or a secrets manager.

### Gas Estimation

Use `estimate_anchor_cost` to check costs before anchoring:

```
estimate_anchor_cost(artifact_type="identity")
```

Returns estimated gas in ETH at current gas prices.

## MCP Client Configuration

### Claude Code

Add to `~/.claude.json` (macOS/Linux) or `%USERPROFILE%\.claude.json` (Windows):

```json
{
  "mcpServers": {
    "attestix": {
      "type": "stdio",
      "command": "python",
      "args": ["-m", "attestix.main"]
    }
  }
}
```

### Claude Desktop

Add to `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "attestix": {
      "command": "python",
      "args": ["-m", "attestix.main"]
    }
  }
}
```

### Any MCP Client

Attestix communicates over stdio using the MCP protocol. Start the server with:

```bash
python -m attestix.main
```

Connect your MCP client to the process's stdin/stdout.

## Multi-Instance Setup

Supported JSON operations use a shared storage lock across threads and processes. The lock provides isolation, not rollback of multi-collection writes or distributed deployment acceptance. Validate filesystem locking, storage durability, key custody, recovery and instance lifecycle before sharing a data directory. Keep development and production data/keys separate.

The default REST surface is single-tenant. Non-default `X-Attestix-Tenant` headers are rejected; do not present that header as a multi-tenant authorization boundary. Configure `ATTESTIX_API_KEY` through an approved runtime secret channel; no-auth mode is for isolated development/tests only.

## Docker

### Running Attestix

The repository `Dockerfile` runs the REST API on port 8080 as UID 10001, with keys and records in `/data`. A fresh named volume at `/data` is writable without a manual `chown`.

```bash
docker build -t attestix .
docker run -p 8080:8080 -v attestix-data:/data -e ATTESTIX_API_KEY=... attestix
# MCP server over stdio, same volume:
docker run --rm -i -v attestix-data:/data attestix attestix mcp
```

### Running the Test Suite

The project includes `Dockerfile.test` which runs the full test suite in a clean container:

```bash
docker build -f Dockerfile.test -t attestix-bench . && docker run --rm attestix-bench
```

This validates:

- Unit, end-to-end and conformance tests (RFC 8032, W3C VC, W3C DID, UCAN, MCP, performance)
- Performance thresholds for all cryptographic and service operations

Signing keys are stored locally by the default signer. Protect permissions, versioned backups and recovery access; a key replacement changes issuer identity. Source configuration and a green health response do not demonstrate production custody.
