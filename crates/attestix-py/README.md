# attestix-core

Native core for [Attestix](https://github.com/VibeTensor/attestix), built from Rust with PyO3. Install `attestix`, which depends on it; this package has no command of its own.

- `attestix_core`: RFC 9162 Merkle proofs, signed log checkpoints, DSSE envelopes, log privacy helpers.
- `attestix_core.anchor`: portable anchoring (none, witness, RFC 3161, EVM) and receipt verification.
- `attestix_core.vc`: RFC 8785 JCS, `eddsa-jcs-2022` Data Integrity proofs, Bitstring Status List.
- `attestix_core.export`: OSCAL 1.2 and CycloneDX 1.7 evidence documents.

One abi3 wheel per platform serves Python 3.11 and later. Apache-2.0.
