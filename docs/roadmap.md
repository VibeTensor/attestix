# Roadmap

The project vision: every AI agent gets a verifiable identity and records evidence that a reviewer with the trusted key can check offline.

## Phase 1 - Identity & Trust (Complete)

MCP tools for cross-protocol agent identity.

| Module | What it does |
|--------|-------------|
| Identity | Unified Agent Identity Tokens (UAITs) bridging MCP OAuth, A2A Agent Cards, DIDs, and API keys. Local erasure of an agent's records |
| Agent Cards | Parse, generate, and discover Google A2A-compatible agent cards |
| DID | Create and resolve W3C Decentralized Identifiers (did:key, did:web, Universal Resolver) |
| Delegation | Capability delegation with EdDSA-signed JWT tokens, revocation |
| Reputation | Local recency-weighted score (0.0-1.0) over recorded interactions, with category breakdown and 30-day half-life decay |

**Key decisions:**
- Ed25519 for all cryptographic operations (same as SSH and Signal)
- JSON file storage with file locking - no database dependency
- All records cryptographically signed at creation time
- Server signing key auto-generated on first run
- SSRF protection on all URL-fetching operations
- Hash-chained audit trail with SHA-256, so an edited or removed middle entry is detected
- 91 internal standards tests covering RFC 8032, W3C VC, W3C DID, UCAN, and MCP

## Phase 2 - EU AI Act evidence records (implemented)

MCP tools that record evidence for an EU AI Act assessment. Software records evidence; it cannot make a system compliant.

| Module | What it does |
|--------|-------------|
| Compliance | Records the risk tier and Annex III point your team assigns, the provider's own Article 43 assessment, and drafts an Annex V declaration for the provider to complete |
| Credentials | W3C Verifiable Credentials (VC Data Model 1.1) with Ed25519Signature2020 proofs, external verification, Verifiable Presentations |
| Provenance | Training-data provenance record (supports Article 10), model lineage (supports Article 11), hash-chained audit trail (supports Article 12) |

**Key decisions:**
- VC Data Model 1.1 (widely supported, stable specification)
- Records the provider's own Article 43 assessment. Annex III points 2 to 8 are routed to internal control (Annex VI). Point 1 asks for a notified-body record
- Declaration generation issues a W3C Verifiable Credential marked as a draft for provider review
- Mutable fields excluded from signature payloads (revocation doesn't break signatures)
- External VP and credential verification for reviewers who hold the trusted key
- Articles 9, 72 and 73 are listed as open items and cannot yet be recorded

**EU AI Act timeline:**
- 2 August 2026 - general application, with role-specific exceptions; see the current EU timeline
- 2 December 2027 - Chapter III Sections 1-3 apply to Annex III high-risk systems
- 2 August 2028 - specified Annex I high-risk systems embedded in regulated products

## Phase 3 - Blockchain Anchoring (Complete, optional)

Optional MCP tools that anchor hashes on chain. Everything works offline without them. The default network is the Base Sepolia testnet.

| Module | What it does |
|--------|-------------|
| Blockchain | Anchor identity and credential hashes to Base L2 testnet via EAS, Merkle batch anchoring, cost estimation |

**Tools:**
- `anchor_identity` - Anchor a UAIT hash on-chain
- `anchor_credential` - Anchor a VC hash via EAS
- `anchor_audit_batch` - Merkle-root a batch of audit entries
- `verify_anchor` - Check on-chain anchor for any artifact
- `get_anchor_status` - Retrieve all on-chain anchors for an agent
- `estimate_anchor_cost` - Gas estimation before anchoring

## Released since the first roadmap

- REST API server mode (the `api` extra), in addition to MCP stdio
- JavaScript SDK (npm `attestix` 0.5.1) and Go, Rust, Java and R verifier SDKs (0.4.4) for offline credential and delegation checks
- LangChain, OpenAI Agents SDK and CrewAI integrations
- Storage and signer interfaces. No database or KMS adapter ships yet
- Evidence notes: Attestix records can feed parts of NIST AI RMF, ISO/IEC 42001 and ISO/IEC 27001 reviews. No control mapping, no certification

## Phase 4 - Standards alignment (Planned)

Align Attestix records with open standards instead of adding new formats. Regulator crosswalks for the UAE and India are on the roadmap; today findings can be mapped to them by hand. Hosted features (workspaces, roles, managed keys, hosted storage) belong to Attestix Cloud, which is in development.

## What we will not build

- ERC-8004 identity NFTs, an Agent Name Service on `.eth`, or Polygon ID zero-knowledge credentials
- Multi-chain anchoring on Solana, Cosmos or Polkadot

## Version Plan

| Version | Phase | Target |
|---------|-------|--------|
| 0.1.0 | Phase 1 + 2 | First tagged version |
| 0.2.0 | Phase 3 | First PyPI release. Blockchain anchoring (testnet), internal security review, standards tests (284 tests) |
| 0.3.0 | Phase 3.5 | Real LangChain/OpenAI Agents/CrewAI integrations, CI/CD, security hardening (358 tests, 1 skipped on Windows) |
| 0.4.0 | Released | Canonical packaging and storage/signing interfaces |
| 0.4.1 | Released | Optional post-quantum signing and security hardening |
| 0.5.0 | Released | Verification hardening and dependency updates |
| 0.5.1 | Released | v0.5 released across six languages |
| 0.5.2 | Released | Security patch release across six languages |
| 0.6.0 | Released | VC 2.0 by default, signed log checkpoints, private logs, portable anchoring, OSCAL and CycloneDX export, native attestix-core |
| 0.6.1 | Released | Strict Ed25519 verification and VC 2.0 integer range checks |
| 0.7.0 | Released | Pre-action check with signed decision records and single-use approvals, delegation v2, shared policy ledger on Postgres and object storage, key providers; needs attestix-core 0.2.0 |
| 1.0.0 | Stable | Stable API and verification profile, with an independent security review |

Timeline reviewed October 11, 2026 against [Regulation (EU) 2026/1744, Article 1(40)](https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=OJ:L_202601744). Chapter III Sections 1-3 apply to Annex III high-risk systems from December 2, 2027 and Annex I high-risk products from August 2, 2028. Article 50 transparency duties generally apply from August 2, 2026. Obligations depend on operator role, system classification, and transitional provisions. Signed evidence supports assessment; it does not establish legal conformity.

See the [European Commission's current AI Act timeline](https://digital-strategy.ec.europa.eu/en/policies/regulatory-framework-ai) and [Regulation (EU) 2026/1744](https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX:32026R1744). Applicability depends on the system and operator role.
