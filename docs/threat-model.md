# Threat model

This page states what Attestix protects, what it assumes and what it leaves to
the operator. No independent security audit has been done.

## Assets

| Asset | Where it lives |
|-------|----------------|
| Signing key of the server identity | `.signing_key.json` in the data directory |
| Keys of DIDs created with the DID tools | `.keypairs.json` in the data directory |
| Records and audit chains | JSON files in the data directory |
| Wallet key for anchoring (optional) | `EVM_PRIVATE_KEY` in the environment |

## Trust boundaries

| Boundary | Trusted | Not trusted |
|----------|---------|-------------|
| MCP (stdio) | The client process that starts the server. It can call every tool. | Content that reaches the model from outside, such as web pages and mail |
| REST API | Callers that hold the API key. All of them share one tenant. | Every other network client |
| Data directory | The operating system user that runs Attestix, and administrators | Other local users |
| Received credentials and bundles | Nothing until the signature is checked and the issuer is accepted by your policy | The sender |
| Fetched DID documents and agent cards | The host named in the DID or URL, for its own data | Addresses inside your network |

## What signatures and hash chains show

- A valid signature shows that the holder of a key signed those exact bytes. It
  does not show that the claims are true or that the issuer deserves trust.
- A hash chain shows a change inside the recorded sequence. Someone who holds
  the data directory and the signing key can write a new, consistent chain. The
  removal of the newest entries is visible only against a copy or checkpoint
  kept elsewhere.
- Timestamps come from the local clock.
- Attestix records what callers report. It cannot show that nothing was left out.

## Threats and handling

| Threat | Handling | Left to the operator |
|--------|----------|----------------------|
| Forged or altered credential | Ed25519 signature bound to the stated issuer | Decide which issuers to accept |
| Forged or widened delegation chain | Each link is signed by the server key, its delegator must be the audience of the parent, and its capabilities must be within the parent, at creation and at verification | Pass `expected_audience` to `verify_delegation`. JavaScript callers pass `trustedIssuers` |
| Revoked item made valid again | Revoked ids are kept after `purge_agent_data` and checked across every stored copy | Keep backups of the data directory |
| Replayed presentation | Challenge and domain are compared when the caller passes the expected values | Create a fresh challenge and accept it once |
| Stolen signing key | Optional encryption at rest. Key files are owner-only on Linux and macOS | File permissions, backups, a new identity after a compromise. There is no key rotation yet. |
| Prompt injection that leads an agent to call a tool | None: an MCP tool call acts with the authority of the client | Ask for approval in the client, and expose only the tools an agent needs |
| Requests to internal addresses | Address checks, a pinned IP, no redirects, a size limit | Egress rules on the host |
| Request floods | Rate limit per client address in the REST API | A reverse proxy with TLS and limits |
| Tampered store or input | A corrupt store raises `StorageCorruptionError`; JSON with repeated keys is refused | Backups, and file permissions on the data directory |
| Tampered dependency or release | Hash-pinned locks, CI actions pinned by commit, published hashes checked after release, signed build provenance for PyPI files (releases after 0.5.1), SBOM | Pin versions and hashes |

## Out of scope

- An attacker with administrator rights on the host or the operator's account
- Multi-tenant isolation in the default REST server
- Legal conformity of the recorded evidence
