# Attestix Verifier Conformance Suite (v1.1, post-quantum)

v1.1 adds vectors for the two post-quantum suites in `attestix/auth/pqc.py`. It is additive and opt-in:

- [`../v1/vectors.json`](../v1/vectors.json) is unchanged and still required. A v1.1-conformant port passes v1 AND [`vectors.json`](./vectors.json) here.
- The new vectors live in a separate file with new `kind` values, so existing ports that vendor v1 and reject unknown kinds (for example the Rust suite panics on an unknown kind, the JS suite pins `attestix_version`) keep passing untouched.
- The canonical form, the VC signing payload (strip `proof` and `credentialStatus`) and the Ed25519 rules are exactly those in [`../v1/README.md`](../v1/README.md).

Status: Core can sign and verify these suites (`attestix.auth.pqc`, `[pqc]` extra), but VC issuance in Core does not yet emit ML-DSA or hybrid proofs. The `proof` object in the vectors (`type: DataIntegrityProof`, `cryptosuite: <suite>`) is informative; the normative contract is the byte-level algorithm below.

## Suites

| cryptosuite | algorithm | proofValue |
|---|---|---|
| `mldsa65-jcs-2026` | FIPS 204 ML-DSA-65 | base64url, no padding, of the 3309-byte signature (always 4412 chars) |
| `hybrid-ed25519-mldsa65-jcs-2026` | Ed25519 AND ML-DSA-65 | `<ed25519>~<mldsa65>` |

ML-DSA-65 parameters: pure ML-DSA (not HashML-DSA, not the `_internal` API), context string empty (`ctx` = zero bytes), public key 1952 bytes, signature 3309 bytes. The vectors are signed with the FIPS 204 deterministic variant (`rnd` = 32 zero bytes) so the file is reproducible; verification does not depend on the variant, so ports MUST also accept hedged signatures.

## Verify algorithms

Let `msg = canonicalize(vc without "proof" and "credentialStatus")` (v1 README section 1). `verify = signature_valid AND not_expired AND not_revoked`, as in v1.

`mldsa65-jcs-2026`:

1. `sig = base64url_decode(proofValue)`; reject if it is not exactly 3309 bytes.
2. `signature_valid = ML-DSA-65.Verify(pk, msg, sig, ctx = "")`.

`hybrid-ed25519-mldsa65-jcs-2026`:

1. Split `proofValue` on `~`. There MUST be exactly one `~`; zero or more than one is invalid. Do not split by length.
2. Left half = Ed25519, right half = ML-DSA-65. The order is fixed; a swapped proof is invalid.
3. Ed25519 half: base64url WITH padding, 88 chars, decodes to 64 bytes (same encoding as v1 `proofValue`). ML-DSA half: base64url without padding, decodes to 3309 bytes.
4. `signature_valid = Ed25519.Verify(ed_pk, msg, ed_sig) AND ML-DSA-65.Verify(mldsa_pk, msg, mldsa_sig, ctx = "")`. Both halves sign the SAME `msg`. Never accept one half alone (anti-stripping).

`~` is outside both base64 alphabets, so it can never appear inside a half. Ports SHOULD decode base64url strictly (reject whitespace or other non-alphabet characters). Note that the Python reference decoder is lenient here: it ignores non-alphabet characters, so it accepts a trailing extra `~` or embedded whitespace, and it raises instead of returning false on an unpadded Ed25519 half. No vector depends on that leniency.

Key binding: Core has no hybrid key-binding format yet. The hybrid vectors put the Ed25519 did:key in `issuer.id` and `proof.verificationMethod`, and give both raw keys explicitly (`ed25519_pubkey_raw_hex`, `mldsa65_pubkey_raw_hex`). Ports take the keys from those fields.

## did:key for ML-DSA-65

`did:key:z` + base58btc(`0x91 0x24` || raw 1952-byte public key). `0x91 0x24` is the unsigned varint of multicodec `0x1211` (`mldsa-65-pub`, status `draft` in the multiformats table). Decoding strips `did:key:z`, base58btc-decodes, requires the `0x9124` prefix (reject `0xed01` and anything else) and returns the remaining 1952 bytes. Verification method = `<did>#<multibase>` as in v1.

## The 8 vectors

| id | kind | asserts |
|---|---|---|
| `didkey-mldsa65-001` | did_key_decode_mldsa65 | `0x9124 || raw1952` base58btc decodes to the raw key |
| `vc-mldsa65-valid-001` | verify_credential_mldsa65 | valid ML-DSA-65 VC, verify **true** |
| `vc-mldsa65-tampered-001` | verify_credential_mldsa65 | claim changed after signing, verify **false** |
| `vc-hybrid-valid-001` | verify_credential_hybrid | both halves valid, verify **true** |
| `vc-hybrid-ed25519-corrupt-001` | verify_credential_hybrid | Ed25519 sig byte 0 XOR 0x01, verify **false** |
| `vc-hybrid-mldsa65-corrupt-001` | verify_credential_hybrid | ML-DSA sig byte 0 XOR 0x01, verify **false** |
| `vc-hybrid-swapped-001` | verify_credential_hybrid | `<mldsa65>~<ed25519>`, verify **false** |
| `vc-hybrid-no-separator-001` | verify_credential_hybrid | halves concatenated without `~`, verify **false** |

Every vector carries `canonical_bytes_hex` (except the did:key one), the raw public key(s) as hex and `now_reference`. ML-DSA vectors also carry `signature_b64url`; hybrid vectors carry `proof_value`. Top level: `ed25519_seed_hex`, `mldsa65_seed_hex` (FIPS 204 `xi` for `ML-DSA.KeyGen_internal`), both DIDs and raw keys, and an `algorithms` block. `expirationDate` is 2100-01-01, so the result does not depend on the wall clock.

## Recommended FIPS 204 libraries

Checked against each project's official repository or docs on 2026-12-06.

| Port | Library | ML-DSA-65 | Status |
|---|---|---|---|
| Python, Pro | `dilithium-py` via `attestix[pqc]` (the reference) | `ML_DSA_65.verify(pk, m, sig, ctx=b"")` | verified (generates these vectors) |
| JS / TS | `@noble/post-quantum` (paulmillr/noble-post-quantum), 0.7.1 | `ml_dsa65.verify(sig, msg, publicKey)` | verified, all 8 vectors pass and `keygen(xi)` plus deterministic `sign` reproduce the committed bytes |
| Go | `github.com/cloudflare/circl/sign/mldsa/mldsa65` | `mldsa65.Verify(pk, msg, ctx, sig)` | verified in source (FIPS 204); vectors not run (no Go toolchain here) |
| Java | Bouncy Castle `bcprov-jdk18on` >= 1.79 (`MLDSAParameterSpec.ml_dsa_65`, JCA name `ML-DSA-65`); JDK 24+ also ships ML-DSA natively (JEP 497) | `Signature.getInstance("ML-DSA-65")` | verified in source; vectors not run |
| Rust | RustCrypto `ml-dsa` crate (RustCrypto/signatures), 0.1.2 | `MlDsa65` | verified in source (FIPS 204 final); vectors not run. The crate states it has not been independently audited |
| R | none found. `openssl` (jeroen/openssl) has no ML-DSA binding | n/a | UNVERIFIED. Options: OpenSSL >= 3.5 CLI (ships ML-DSA) or the Python reference via `reticulate` |

All of these must be used with an empty context string and the pure (non-prehash) API.

## Regenerating

```bash
pip install -e ".[pqc]"
python spec/verify/v1.1/generate_vectors.py
```

`tests/unit/test_pq_conformance_vectors.py` regenerates the vectors in memory and asserts the result is byte-identical to the committed `vectors.json`.
