# Attestix Ed25519 policy vectors (v1)

`vectors.json` holds the Ed25519 key and signature policy that every Attestix SDK must apply. It is a separate set from `spec/verify/v1`, which SDKs vendor unchanged and which some of them read with a closed list of kinds.

The policy is strict RFC 8032 verification (cofactorless, the ed25519-dalek `verify_strict` verdict) plus a public key check:

1. A public key A is refused when its y coordinate (the 32 bytes read little-endian, top bit cleared) is p = 2^255 - 19 or more, or is the y of one of the 8 small-order points: 0, 1, p - 1, 2707385501144840649318225287225658788936804267575313519463743609750303402022, or p minus that number. The x sign bit does not matter.
2. A signature is refused when R is small-order or non-canonically encoded, or when S >= L.
3. A did:key whose key fails rule 1 is refused when it is decoded, so no verifier reaches the signature check with it.

Regenerate with `python spec/verify/ed25519-policy/generate_vectors.py`. Expected verdicts come from the Python reference (`attestix.auth.crypto.verify_ed25519`), and the generator asserts that every vector in a refused category is invalid. `tests/unit/test_ed25519_policy_vectors.py` runs the set through the Python verifier.

## Format

Top level: `spec`, `version`, `attestix_version`, `now_reference` (use it as the verification time for credentials), `vector_count`, `vectors`. Each vector has `id`, `kind`, `input` and `expected`.

| kind | input | expected |
|---|---|---|
| `verify_credential` | a W3C VC 1.1 credential with an `Ed25519Signature2020` proof (padded base64url `proofValue` over the canonical credential without `proof` and `credentialStatus`, as in v1) | `signature_valid`, `verify` (overall verdict). An SDK that refuses the issuer did:key with an error counts as `signature_valid: false`. |
| `did_key_refused` | `did` | `refused: true`, `reason` (`small-order` or `non-canonical`): decoding must fail |
| `did_key_decode` | `did` | `pubkey_raw_hex`: decoding must succeed |
| `ed25519_verify` | `pubkey_hex`, `msg_hex`, `sig_hex` | `valid` |

`ed25519_verify` vectors also carry `category` and `source` (`suite`, `id`, `note`).

## Vectors and expected verdicts

1. `vc-forged-identity-001`: issuer did:key of the identity point, proof with R = identity and S = 0, no `credentialStatus`. Anyone can make it. INVALID.
2. `vc-forged-noncanonical-002`: the same with the identity point encoded as y = p + 1. INVALID.
3. `vc-honest-003`: a credential signed by the fixed issuer key of `spec/verify/v1`. VALID.
4. `didkey-*-001` to `-005`: the identity point, the identity point with the sign bit set, an order-8 point, the order-2 point and the y = p + 1 encoding. All refused at decode.
5. `didkey-honest-006`: the fixed issuer did:key. Decodes.
6. `ed25519_verify` categories: `small_order_A`, `small_order_R`, `small_order_A_and_R`, `non_canonical_A`, `non_canonical_R` and `s_ge_L` are all INVALID; `honest` is VALID; `mixed_order` (keys or R with a small-order component that are not themselves small-order) follows the cofactorless verdict given in `expected`. Honest signers never produce mixed-order signatures, and a cofactored verifier can disagree on them.

## Sources and licences

Vectors with `source.suite` other than `derived` are copied unchanged (hex fields; CCTV messages hex-encoded from their UTF-8 text) from `tests/fixtures/ed25519_policy/vectors.json`, which takes them from:

1. Wycheproof, https://github.com/C2SP/wycheproof at cb2308fa39a7451e03405ef4796d62dc9924d82d, `testvectors_v1/ed25519_test.json` (sha256 ea80ffebac085e21cb9d3e903e7fa2b448d96702da5b31f061d0b83b430b74b3), by tcId. Licence: Apache License 2.0, Copyright Google LLC.
2. CCTV, https://github.com/C2SP/CCTV at b88c4b206254ac543df240097e0f1fcc6a664821, `ed25519/ed25519vectors.json` (sha256 b38e84caf3e7e89170ff520292dbeae421b0a794c27408ce5ce973018fe3d7f9), by index. Licence: BSD 3-Clause, Copyright 2019 Google LLC, 2022 Filippo Valsorda; full text in `LICENSE-CCTV` next to this file.
3. ed25519-speccheck, https://github.com/novifinancial/ed25519-speccheck at 65519336fda78a3d016e947df6d82848aca0c9da, `cases.json` (sha256 08e47a36d9aead288664930505584f353fff113ab854f2800db1e4f5b3540450), `id` is the case index. Licence: Apache License 2.0.

`derived` vectors and the credentials are made by the generator from the fixed seed of `spec/verify/v1` and are part of Attestix (Apache License 2.0).
