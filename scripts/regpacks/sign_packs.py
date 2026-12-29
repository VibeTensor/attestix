"""Sign every built-in regulation pack with the release key.

The Ed25519 seed (hex) is read from ATTESTIX_PACK_SIGNING_SEED and never
written to disk. Release: fetch it from the key vault into the environment of
this one process, run this, commit the .sig files.

    python scripts/regpacks/sign_packs.py
"""

import os
import sys

from attestix.auth.crypto import private_key_from_bytes, public_key_to_did_key
from attestix.packs.loader import BUILTIN_SIGNER_DID, DATA_DIR, sign_pack
from attestix.signing import InProcessSigner


def main() -> int:
    seed = bytes.fromhex(os.environ.pop("ATTESTIX_PACK_SIGNING_SEED"))
    key = private_key_from_bytes(seed)
    did = public_key_to_did_key(key.public_key())
    if did != BUILTIN_SIGNER_DID:
        print(f"seed belongs to {did}, not the pinned {BUILTIN_SIGNER_DID}", file=sys.stderr)
        return 1
    signer = InProcessSigner(private_key=key, did=did)
    for path in sorted(DATA_DIR.glob("*.json")):
        print("signed", sign_pack(path, signer).name)
    return 0


if __name__ == "__main__":
    sys.exit(main())
