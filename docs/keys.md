# Signing keys

Attestix signs identities, credentials, delegations, audit logs and checkpoints through one contract, the KeyProvider (Rust crate `crates/attestix-keys`, Python `attestix.signing`). This page says which providers exist, which algorithm each uses, where the key bytes live, how rotation works, and what is not done yet.

## Algorithm identifiers

These names are stable. The policy-delegation branch (`attestix/services/chain_delegation.py`, release 0.7.0) uses the same field `alg`, the same names `EdDSA` and `ES256`, the same raw low-S `r || s` ES256 encoding and the same did:key multicodecs, so a signer from this page can sign its tokens.

| `alg` | Algorithm | Public key bytes | Signature bytes | Use |
|---|---|---|---|---|
| `EdDSA` | Ed25519, strict RFC 8032 | 32 | 64 | default, every purpose |
| `ES256` | ECDSA P-256 with SHA-256 | 33 (SEC1 compressed) | 64, raw `r` then `s`, low S | every purpose; VC 2.0 as `ecdsa-jcs-2019` |
| `ES256K` | ECDSA secp256k1 with SHA-256 | 33 | 64, raw, low S | anchoring only |
| `ML-DSA-65` | FIPS 204 ML-DSA-65, pure, empty context (RFC 9964) | 1952 | 3309 | opt-in |
| `attestix-hybrid-EdDSA+ML-DSA-65-v1` | Ed25519 and ML-DSA-65, Attestix construction | 32 + 1952 | 64 + 3309 | opt-in, log, checkpoints, delegation |
| `attestix-hybrid-ES256+ML-DSA-65-v1` | P-256 and ML-DSA-65, Attestix construction | 33 + 1952 | 64 + 3309 | opt-in, log, checkpoints, delegation |

Sources and naming:

1. `EdDSA` and `ES256` are the JOSE names (RFC 8037, RFC 7518). `ML-DSA-65` is the JOSE `alg` of [RFC 9964](https://datatracker.ietf.org/doc/draft-ietf-cose-dilithium/) (formerly draft-ietf-cose-dilithium-11), Section 8.1.4.2; Section 5 requires the empty context, which is what Attestix uses. ML-DSA key ids follow its JWK thumbprint (kty `AKP`, members `alg`, `kty`, `pub`, Section 6).
2. The hybrids are not the IETF composite signatures, so they do not use IETF names. [draft-ietf-jose-pq-composite-sigs-07](https://datatracker.ietf.org/doc/draft-ietf-jose-pq-composite-sigs/) (23 November 2026, Table 4, Section 5.1) names `ML-DSA-65-ES256` and defines no ML-DSA-65 with Ed25519 (only `ML-DSA-44-Ed25519`). Its construction is that of [RFC 10073](https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-sigs/) (formerly draft-ietf-lamps-pq-composite-sigs-19), Sections 2.1, 2.2 and 3.2: `M' := Prefix || Label || len(ctx) || ctx || PH(M)` with the prefix `CompositeAlgorithmSignatures2025`, ML-DSA signs `M'` with the label as its context, the classical algorithm signs `M'`, and the ML-DSA signature comes first, with ECDSA in DER. Attestix signs the message itself with both algorithms (no prefix, label or prehash, ML-DSA context empty), puts the classical signature first and writes ECDSA as raw `r || s`. The two are not byte-compatible, hence `attestix-hybrid-...-v1`.
3. `EdDSA+ML-DSA-65` and `ES256+ML-DSA-65`, written by 0.7.0 development builds, are read as aliases of the two hybrid labels.
4. The VC suites of the v1.1 conformance vectors (PR #279), `mldsa65-jcs-2026` and `hybrid-ed25519-mldsa65-jcs-2026`, keep their names; they are VC proof suites, not `alg` values.

Rules:

1. A hybrid signature is the classical signature followed by the ML-DSA-65 signature over the same bytes. It verifies only when both halves verify; one half alone is invalid.
2. Signatures in JSON records are base64url with padding, as for Ed25519 since 0.3.0. Delegation JWS segments are base64url without padding.
3. `alg` is written next to the signer DID on new records signed with anything other than EdDSA: `issuer.alg` on identity tokens, `alg` on audit log entries, the JWS header `alg` on delegations, and every key history entry. Records without `alg` are EdDSA, forever, so 0.6 records and new EdDSA records stay byte-identical.
4. The key decides the algorithm. A verifier takes the algorithm from the trusted key (its length and type), checks that a written `alg` matches, and never switches to another algorithm.
5. A verifier that does not support an algorithm reports it as `unsupported`, never as valid (`attestix.auth.crypto.signature_status`; the audit trail check lists "Unsupported signature algorithm").
6. Checkpoint records (`attestix.checkpoint/v1`) have a fixed field set, so they carry no `alg`; the signer DID names the key and the key history gives the algorithm. The C2SP deployment log note is Ed25519 only, and anchoring refuses another log key.
7. did:key multicodecs: `0xed` Ed25519, `0x1200` P-256, `0xe7` secp256k1, `0x1211` ML-DSA-65 (draft in the multicodec table). A hybrid key has no did:key of its own: it is named by its classical did:key, and the key history carries the whole key.
8. Key ids are RFC 7638 JWK thumbprints (ML-DSA: the `AKP` form of draft-ietf-cose-dilithium; hybrids: SHA-256 of the whole key).

## NIST status (dated)

On 30 December 2026 NIST deprecated Ed25519 and ECDSA P-256 signatures. Under NIST guidance, new signatures with them are disallowed from 1 January 2028; verifying signatures made before then stays allowed as legacy use. This is NIST guidance for those who follow it, not a statement about the security of existing records.

| `alg` | Status under the NIST transition (as of 1 January 2027) | Attestix plan |
|---|---|---|
| `EdDSA` (default) | deprecated; new signatures disallowed from 1 January 2028; verify allowed (legacy) | still the 0.7.0 default |
| `ES256` | the same as `EdDSA` | unchanged in 0.7.0 |
| `ES256K` | not a NIST-approved curve | anchoring only (EVM) |
| `ML-DSA-65` | approved (FIPS 204), named by NIST as the default parameter set | opt-in in 0.7.0; planned as the default for new keys in 0.8.0 |
| `attestix-hybrid-*-v1` | allowed as a dual signature while one half is approved; Attestix construction, not the IETF composite format | frozen; IETF-construction composites planned for 0.8.0 |

Planned: 0.7.1 adds an opt-in `nist-2027` profile that warns when a new signature uses an algorithm disallowed after the cut-off; 0.8.0 makes ML-DSA-65 the default for new keys. The ML-DSA implementation in attestix-core is the RustCrypto `ml-dsa` crate 0.1.3, which has not been independently audited (below).

Withdrawn: the 0.4.1 notes said hybrid attestations "stay verifiable after a quantum break". That overstated what ships: it would need an audited implementation and trusted time evidence that 0.4.1 did not produce. Attestix makes no such claim.

## The `[pqc]` extra (experimental)

`pip install attestix[pqc]` installs `dilithium-py` for the older module `attestix.auth.pqc` (since 0.4.1). The authors of dilithium-py state it must not be used for cryptographic applications. The extra is EXPERIMENTAL: `attestix.auth.pqc` emits an `ExperimentalCryptoWarning` on first use, and it must not protect real data. Its suite ids (`mldsa65-jcs-2026`, `hybrid-ed25519-mldsa65-jcs-2026`) and its base58btc ML-DSA did:key are Attestix-specific, not registered names, and become read-only (verify only) from 0.8.0. For ML-DSA-65 keys use the key providers on this page (`ML-DSA-65` through the Rust core). The test suite also uses dilithium-py as an independent cross-check of the Rust implementation.

## Choosing a provider

A provider is named by a reference, per purpose. Purposes keep keys apart: `log` (audit events, action logs, checkpoints), `delegation`, `credentials` (identity tokens, compliance records, verifiable credentials), `anchoring`. With no configuration every purpose uses the one 0.6 key file, as before.

```toml
# ~/.attestix/attestix.toml
[keys]
provider = "local"                 # default for every purpose
password = "env:ATTESTIX_KEY_PASSWORD"
history_root = "did:key:z6Mk..."   # optional pin of the first key history entry

[keys.delegation]
provider = "vault-transit://attestix-delegation"
addr = "https://vault.example:8200"
token = "env:VAULT_TOKEN"

[keys.log]
provider = "azurekv://my-vault/keys/attestix-log"
pq = "local"                       # opt-in hybrid: ES256 (Key Vault) + ML-DSA-65 (local file)
```

Selection for a purpose, first match wins: `ATTESTIX_SIGNER_<PURPOSE>`, `[keys.<purpose>]`, `ATTESTIX_SIGNER`, `[keys]`, `local`. `ATTESTIX_SIGNER_<PURPOSE>_PQ` or `pq` adds the ML-DSA-65 half. Secrets are references (`env:NAME`), never literal values. An unknown table key or provider is an error. There is no fallback: if a provider cannot sign, signing fails.

## Providers

| Reference | Algorithms | Where the private key lives | Tested with |
|---|---|---|---|
| `local`, `local:PATH` | EdDSA, ES256, ES256K, ML-DSA-65 | a key file, decrypted into process memory | unit and contract tests |
| `vault-transit://KEY` | EdDSA (`ed25519`), ES256 (`ecdsa-p256`); wrap via Transit encrypt | inside Vault; Attestix sends the message and gets a signature | Vault 1.18 dev server |
| `pkcs11:TOKEN/LABEL` | EdDSA (`CKM_EDDSA`), ES256 (`CKM_ECDSA` over SHA-256) | inside the token; keys made by Attestix are sensitive and not extractable | SoftHSM 2.6.1 |
| `azurekv://VAULT/keys/NAME` | ES256 only | inside Key Vault (EC-HSM keys inside its HSMs) | lowkey-vault 7.4.38 emulator and an SDK-level stub |
| `awskms://KEY` | EdDSA, ES256, ML-DSA-65 | inside AWS KMS | moto server (ES256 only), stub (ML-DSA-65) |
| `gcpkms://NAME` | EdDSA, ES256, ML-DSA-65 | inside Cloud KMS | SDK-level stub |
| `inprocess` | EdDSA | the 0.6 key file through the 0.6 code | existing suite |

Notes per provider:

1. Local key files. New files with a password use the v2 format: Argon2id (m = 64 MiB, t = 3, p = 1) with a random 16-byte salt, XChaCha20-Poly1305, and the algorithm, DID and public key bound as associated data. The 0.6 formats (plaintext `private_key_b64`, and `private_key_encrypted`, Fernet under PBKDF2 with a fixed salt) still load. `attestix keys upgrade` rewrites a file in v2 only after the new file decrypts to the same key; it is a no-op on a v2 file. Without a password only the 0.6 plaintext EdDSA format is written, with the 0.6 warning. Back the file up before upgrading; the old copy is not kept, because a plaintext copy would defeat the upgrade.
2. Vault Transit. The key version is pinned when the provider is opened, so a rotation inside Vault does not change the signing key or DID; rotate in Attestix. `hardware` is reported false (Vault managed keys on an HSM are not detected).
3. PKCS#11. What the device offers is printed by the tests: SoftHSM 2.6.1 offers `CKM_EDDSA`, `CKM_EC_EDWARDS_KEY_PAIR_GEN`, `CKM_ECDSA`, `CKM_EC_KEY_PAIR_GEN`. Other devices vary, especially for EdDSA (PKCS#11 3.0). `hardware` is the slot's own hardware flag, false for SoftHSM. ML-DSA through PKCS#11 is not supported.
4. Azure Key Vault has no Ed25519 or ML-DSA keys ([about keys](https://learn.microsoft.com/en-us/azure/key-vault/keys/about-keys), [key types](https://learn.microsoft.com/en-us/azure/key-vault/keys/about-keys-details), [Managed HSM keys](https://learn.microsoft.com/en-us/azure/key-vault/managed-hsm/about-keys-details); EC curves P-256, P-384, P-521, P-256K; Key Vault signs a digest the caller computes). The services use a native P-256 key with ES256. A wrapped Ed25519 mode is not provided: it would put the Ed25519 key in process memory and adds little now that verifiers accept ES256. For post-quantum, use a hybrid with a local ML-DSA-65 key (`pq = "local"`); that half is in process memory, not in Key Vault.
5. AWS KMS. Ed25519 is key spec `ECC_NIST_EDWARDS25519`, signing algorithm `ED25519_SHA_512`, which requires `MessageType: RAW`; ML-DSA-65 is key spec `ML_DSA_65` with `ML_DSA_SHAKE_256`; RAW messages are 1 to 4096 bytes ([key specs](https://docs.aws.amazon.com/kms/latest/developerguide/asymmetric-key-specs.html), [Sign](https://docs.aws.amazon.com/kms/latest/APIReference/API_Sign.html), [GetPublicKey](https://docs.aws.amazon.com/kms/latest/APIReference/API_GetPublicKey.html), [EdDSA announcement, 7 Nov 2025](https://aws.amazon.com/about-aws/whats-new/2025/11/aws-kms-edwards-curve-digital-signature-algorithm)). moto supports neither Ed25519 nor ML-DSA, so only ES256 ran against an emulator; Ed25519 and ML-DSA-65 are coded to the documentation and checked with a stub.
6. GCP Cloud KMS. `EC_SIGN_ED25519` signs raw data; `EC_SIGN_P256_SHA256` a SHA-256 digest; `PQ_SIGN_ML_DSA_65` raw data, software protection level only, public key read in the `NIST_PQC` format ([algorithms](https://docs.cloud.google.com/kms/docs/algorithms)). Preview or GA status was not stated on that page. Tested with an SDK-level stub only.
7. Every cloud signature is verified against the key's public key before it is returned, and ECDSA signatures are converted to raw low-S form.

## Rotation and the key history

`DATA_DIR/key_history.json` is a published, append-only list of entries: key id, DID, `alg`, public key, provider, purposes, `valid_from`, and the key it supersedes. Each rotation entry is signed by the outgoing and the incoming key and chained to the previous entry by SHA-256. A key is valid for a purpose from its `valid_from` until a later entry supersedes it for that purpose.

```bash
attestix keys show                       # the key each purpose signs with
attestix keys rotate --purpose delegation --to vault-transit://attestix-delegation-2
attestix keys history                    # verified entries with derived valid_to
```

Then point the purpose's configuration at the new reference; until then signing for that purpose refuses to run with a key the history no longer lists as current.

Verifiers that check "signed by this server" (identity tokens, delegations, action logs, checkpoints, presentations) take the key that the history lists for the record's DID, purpose and own time. So rotation and a provider change keep old records valid, a key of one purpose is refused for another, a key used outside its window is refused, and a history whose signatures or chain do not verify is refused. Without a history file only the current key is accepted, as in 0.6. Credentials signed by another issuer are checked against their own did:key as before.

## X.509-rooted keys (did:x509)

`attestix_core.keys.x509_resolve(did, chain, roots, time)` resolves a [did:x509](https://github.com/microsoft/did-x509/blob/main/specification.md) (method version 0, a DRAFT; no DIF-hosted copy was found). It requires a CA certificate in the chain matching the DID fingerprint (sha256, sha384 or sha512), validates the chain with rustls-webpki to one of the verifier's own trust roots at the given time (the root the chain brings is not trusted by itself), applies the `subject`, `san` (email, dns, uri) and `eku` policies to the leaf, and returns a DID document with the leaf key (P-256 or Ed25519) as a `JsonWebKey`, with `authentication` and `assertionMethod` only when the leaf may sign. The `fulcio-issuer` policy is not supported. Revocation (CRL, OCSP) is not checked yet.

### Rooting an operator key in an Indian licensed CA (design)

Facts below are from the CCA's primary documents: [Interoperability Guidelines for DSCs (CCA-IOG) v4.1, 16 June 2026](https://cca.gov.in/sites/files/pdf/guidelines/CCA-IOG.pdf) (its page footers say version 4.0), [Security Requirements for Crypto Devices (CCA-CRYPTO) v2.4, 14 Aug 2026](https://cca.gov.in/sites/files/pdf/guidelines/CCA-CRYPTO.pdf), [RCAI](https://cca.gov.in/rcai.html) and the [licensed CA list](https://cca.gov.in/licensed_ca.html).

1. Trust chain. The Root Certifying Authority of India (RCAI), run by the CCA, is the root of trust; it signs the public keys of licensed CAs (rcai.html; IOG foreword). A CA may issue end entity certificates through a sub-CA certificate it issues (IOG, organizational guidelines).
2. Algorithms. IOG allows RSA 2048 for CA, sub-CA and end user keys, and ECDSA P-256 for sub-CA and end user keys (IOG field definitions, page 15). EdDSA is not listed, so a CCA-rooted operator key is P-256 (or RSA, which Attestix does not sign with).
3. The flow. (a) Generate a non-extractable P-256 key in an HSM through PKCS#11 (`pkcs11:TOKEN/LABEL`). (b) Make a CSR for it with the organisation's verified details. (c) A licensed CA issues an Organisational Document Signer Certificate, the IOG profile for "organisational software applications for operating automatically to authenticate documents/information attributed to the organisation" (IOG Annexure II, page 68). (d) Publish `did:x509:0:sha256:<fingerprint of the licensed CA or sub-CA certificate>::subject:O:<organisation>` (plus `eku` if the certificate carries one). (e) Verifiers add the RCAI certificate to their own roots; Attestix never takes the root from the artifact.
4. Why a personal Class 3 DSC cannot root the key. A DSC is an end entity certificate: IOG requires `CA=False` in basic constraints for end user certificates and forbids `keyCertSign` and `cRLSign` in their key usage (IOG pages 23 to 24 and 31 to 32), so it cannot issue a certificate for the operator key. Class 2 and Class 3 subscriber keys sit in a crypto device validated to FIPS 140-2/3 Level 2 or higher (CCA-CRYPTO, introduction), which also means the DSC key cannot sign every log entry unattended.
5. The alternative with a DSC: a DSC-signed endorsement. The person signs, with the DSC on the token, a statement naming the operator key (its did:key or key id, purpose and validity). A verifier that trusts that person checks the DSC signature (RSA today, which Attestix does not verify yet) and then the operator key as usual. This binds a person to the key; it does not make the key part of the CA hierarchy.
6. Not verified: whether a licensed CA will issue a document signer certificate for a key it did not generate, and its CSR and audit requirements; certificate policy OIDs to pin (CCA-CP was not read); revocation endpoints. This design is not a statement about legal effect under the IT Act.

## Post-quantum signing

ML-DSA-65 uses the RustCrypto [`ml-dsa`](https://github.com/RustCrypto/signatures/tree/master/ml-dsa) crate 0.1.3 (FIPS 204 final). Its README says: "The implementation contained in this crate has never been independently audited!" The alternative, [`fips204`](https://github.com/integritychain/fips204) 0.5.2, states source-level constant-time signing but no audit either. `ml-dsa` was chosen because it is maintained by the RustCrypto organisation that already supplies the curve crates used here, handled a published advisory (GHSA-5x2r-hc65-25f9 / CVE-2026-24850), and offers FIPS 204 `KeyGen_internal` from a 32-byte seed and deterministic signing, which reproduce the committed vectors byte for byte.

Checked against: the Attestix v1.1 PQ vectors (`spec/verify/v1.1`, made with dilithium-py; 7 of 7 signature vectors pass, the seed reproduces the public key and a deterministic signature) and a vendored subset of [Wycheproof](https://github.com/C2SP/wycheproof) at commit `cb2308fa39a7451e03405ef4796d62dc9924d82d` (`attestix-core/testdata/wycheproof`: 56 of 56 verify cases, 29 of 29 deterministic sign-from-seed cases). Python tests cross-check with dilithium-py in both directions.

Local ML-DSA-65 signing is deterministic (FIPS 204 optional variant). Hybrid mode is off unless `pq` is set for a purpose. Credentials stay EdDSA (see limits).

ML-KEM (FIPS 203) for wrapping private-mode payload keys at rest: not built. The payload keys are symmetric and wrapped under a password-derived key, which a quantum computer does not break faster than by Grover's square-root speed-up, so the case for ML-KEM is "harvest now, decrypt later" only for keys wrapped to a public key, which Attestix does not do today. Add ML-KEM when payload keys are wrapped to a recipient's public key (for example a KMS or an auditor), as a hybrid with X25519.

## Limits

1. VC 2.0 credentials and status lists are signed with `eddsa-jcs-2022` for an EdDSA key and `ecdsa-jcs-2019` ([W3C vc-di-ecdsa](https://www.w3.org/TR/vc-di-ecdsa/); checked against its [P-256 test vectors](https://github.com/w3c/vc-di-ecdsa/tree/ffa5f74f88f3ba50fcbd11f7bbd358ba5c804ae6/TestVectors/ecdsa-jcs-2019-p256)) for an ES256 key. VC 1.1 and presentations are `Ed25519Signature2020` only and need an EdDSA key; hybrid and ML-DSA credential keys are refused. As vc-di-ecdsa does not require low S, credential verification accepts both S forms, unlike the other ES256 checks.
2. The key history file alone does not show that its newest entries were removed. Pin `history_root` and publish or anchor the file. A record's time is what its signer wrote, so a leaked old key can still sign backdated records.
3. Delegation `iat` is whole seconds, so in the second of a rotation both keys are accepted.
4. Local keys, the ML-DSA-65 half of an Azure hybrid, and any key the `inprocess` provider loads are in process memory.
5. The verifier SDKs in other languages do not yet read ES256, ML-DSA-65, hybrids or the key history.
6. The legacy functions `attestix.auth.crypto.load_or_create_signing_key` and `InProcessSigner()` read the 0.6 formats only; after `attestix keys upgrade` use `select_signer`.
