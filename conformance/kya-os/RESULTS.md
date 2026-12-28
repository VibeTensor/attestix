# KYA-OS conformance results for Attestix

Suite: DIF KYA-OS conformance 1.18.0 (MIT), repo commit 554c2ce, fullVectorSetHash sha256:2203c5d0cf559bde05084d8eefbcd7cc82ff0f8df09435318e2161084b7c2463, coreVectorSetHash sha256:a3e8668c53c4f1e2b14f5f08f5daa843b2a56e75ee8a6b23be6a9f8698dd9bf5.

Run on 28 December 2026 with `run.sh` in a throwaway node:22 container. `0.5.2` is attestix 0.5.2 from PyPI; `0.6.0` is the 0.6.0 wheel built from this branch with the attestix-core 0.1.0 native wheel. Raw runner output is kept out of the repository. An earlier run of this file (0.5.1 and a pre-release branch build) reported one pass fewer in each column: both accepted the negative vector `did-web/id-mismatch`, which 0.5.2 and later reject because `resolve_did` now refuses a did:web document whose `id` is not the requested DID.

## How to read this

The KYA-OS runner feeds each vector to a verifier and checks accept or reject. `attestix-adapter.ts` wires the methods Attestix has a verifier for (did:key, did:web, status lists) to the installed Attestix through `bridge.py`. Every other method throws, so its vectors count as misses, never as lucky rejections. Delegation chains and audit integrity are not wired on purpose: those code paths are out of scope for this change. The two optional workload-identity methods are left out, so the runner skips them, as the KYA-OS rules allow.

A negative vector "passes" when the verifier rejects it. On 0.5.2 no positive status-list vector passes (0 of 19), so its 38 status-list rejections do not show real support (0.5.x leaves `credentialStatus` unsigned and does not read lists); count positive vectors to see real support.

## Verifier direction (KYA-OS vectors into Attestix)

| Category | Vectors | 0.5.2 | 0.6.0 | Note |
|---|---:|---:|---:|---|
| did:key and did:web resolution | 6 | 6 (2 of 2 positive) | 6 (2 of 2 positive) | network stubbed by `bridge.py` |
| status-list | 57 | 38 (0 of 19 positive) | 57 (19 of 19 positive) | VC 1.1 and 2.0, StatusList2021 and Bitstring, key relationships, validity windows, list keepers, pinned root |
| delegation-chain | 31 | 0 | 0 | not wired (out of scope) |
| audit-integrity | 7 | 0 | 0 | not wired (out of scope) |
| signed-proof | 103 | 0 | 0 | KYA-OS session and request proofs: not implemented |
| card-proof | 12 | 0 | 0 | org.kya-os/proof.v1: not implemented |
| entity-card | 290 | 0 | 0 | Entity Card: not implemented |
| did-webvh-resolution | 31 | 0 | 0 | not implemented |
| negotiation | 8 | 0 | 0 | MCP extension negotiation: not implemented |
| agent-deployment | 51 | skipped | skipped | optional profile |
| workload-identity | 71 | skipped | skipped | optional profile |
| **Total (all tiers)** | **667** | **44 pass, 501 miss, 122 skipped** | **63 pass, 482 miss, 122 skipped** | |
| **Core tier** | **86** | **15** | **20** | |

Attestix is not KYA-OS Core Conformant. Do not claim it: Core needs all 86.

## Issuer direction (Attestix credentials into KYA-OS's Python verifier)

`issuer_check.py` issues credentials with the installed Attestix and checks them with KYA-OS `conformance/status_list.py` (its own JCS and Ed25519 code).

| Case | Expected | 0.5.2 | 0.6.0 |
|---|---|---|---|
| I1 VC 1.1 credential (the 0.5.x default; legacy suite since 0.6.0), signature | fail | fail | fail (legacy suite unchanged) |
| I2 VC 2.0, Ed25519Signature2020, signature over `credentialStatus` | pass | n/a | pass |
| I3 same, active bit in the signed public list | pass | n/a | pass |
| I4 same, `statusListIndex` edited | fail | n/a | fail |
| I5 same, after revocation (new list) | fail | n/a | fail |
| I6 VC 2.0 with `eddsa-jcs-2022` | pass | n/a | **miss**: KYA-OS's status-list verifier reads Ed25519Signature2020 only |

The `eddsa-jcs-2022` proofs reproduce the W3C vc-di-eddsa test vector byte for byte (`rust/attestix-vc` test `w3c_eddsa_jcs_2022_vector_verifies_and_reproduces`). The W3C VC 2.0, vc-di-eddsa and Bitstring Status List test suites were not run: they need a VC-API HTTP shim.
