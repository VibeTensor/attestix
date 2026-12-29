# Ed25519 policy vectors

`vectors.json` holds 249 Ed25519 verification vectors copied unchanged (hex fields; CCTV messages hex-encoded from their UTF-8 text) from three public suites. It is used by `tests/unit/test_ed25519_strict_policy.py` to hold every Python verify path to the verdict of `attestix_core.ed25519_verify` (ed25519-dalek `verify_strict`).

1. Wycheproof, https://github.com/C2SP/wycheproof at cb2308fa39a7451e03405ef4796d62dc9924d82d, `testvectors_v1/ed25519_test.json` (sha256 ea80ffebac085e21cb9d3e903e7fa2b448d96702da5b31f061d0b83b430b74b3): tcId 152-180 (small-order and mixed-order public keys). Licence: Apache License 2.0, Copyright Google LLC.
2. CCTV, https://github.com/C2SP/CCTV at b88c4b206254ac543df240097e0f1fcc6a664821, `ed25519/ed25519vectors.json` (sha256 b38e84caf3e7e89170ff520292dbeae421b0a794c27408ce5ce973018fe3d7f9): the 208 vectors (of 914) that OpenSSL 4.1.1 accepts, i.e. every vector on which the OpenSSL and strict policies can differ, plus the ones both accept. Licence: BSD 3-Clause, Copyright 2019 Google LLC, 2022 Filippo Valsorda; full text in `LICENSE-CCTV`.
3. ed25519-speccheck, https://github.com/novifinancial/ed25519-speccheck at 65519336fda78a3d016e947df6d82848aca0c9da, `cases.json` (sha256 08e47a36d9aead288664930505584f353fff113ab854f2800db1e4f5b3540450): all 12 cases, `id` is the case index. Licence: Apache License 2.0.
