"""Load, validate, sign and verify regulation packs.

Schema validation, canonical bytes and signature checks run in the Rust core
(``attestix_core.regpack``). Signing goes through the pluggable Attestix
``Signer``, as for in-toto envelopes (``attestix.audit.intoto``).

A built-in pack ships as ``data/<id>.json`` plus ``data/<id>.json.sig``, a DSSE
envelope over the pack's canonical bytes, signed by the Attestix release key
:data:`BUILTIN_SIGNER_DID`. Loading refuses a built-in pack whose signature is
missing or does not verify, so an edited pack file fails loudly.
"""

import base64
import os
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Iterable, List, Optional, Sequence

from attestix.auth.crypto import did_key_to_public_key, public_key_to_bytes, strict_json_loads

DATA_DIR = Path(__file__).parent / "data"
SIG_SUFFIX = ".sig"
#: Public key of the Attestix regulation-pack release key. The private half is
#: kept in the VibeTensor key vault, never in the repository.
BUILTIN_SIGNER_DID = "did:key:z6MkgALTkCTQwjwRubohHKr1uVNTWg2Ssn7DR4C2wpJVcxmm"
#: Extra trusted signer DIDs (comma separated) for packs an operator signs.
TRUSTED_ENV = "ATTESTIX_PACK_TRUSTED_DIDS"


class PackError(ValueError):
    """A pack is malformed, unsigned, or its signature does not verify."""


def _regpack():
    try:
        from attestix_core import regpack
    except ImportError as e:  # pragma: no cover - depends on the installed wheel
        raise PackError(
            "regulation packs need an attestix-core wheel with the regpack module (0.2.0 or later)"
        ) from e
    return regpack


@dataclass(frozen=True)
class Pack:
    data: dict
    digest: str
    path: Optional[Path] = None
    signed_by: Optional[str] = None
    _index: dict = field(default_factory=dict, compare=False, repr=False)

    @property
    def id(self) -> str:
        return self.data["id"]

    @property
    def version(self) -> str:
        return self.data["version"]

    @property
    def title(self) -> str:
        return self.data["title"]

    @property
    def items(self) -> List[dict]:
        return self.data["items"]

    def item(self, item_id: str) -> dict:
        if not self._index:
            self._index.update({i["id"]: i for i in self.items})
        return self._index[item_id]

    def source(self, source_id: str) -> dict:
        return next(s for s in self.data["sources"] if s["id"] == source_id)

    def table(self, name: str):
        return self.data.get("tables", {})[name]

    def summary(self) -> dict:
        return {
            "id": self.id, "version": self.version, "title": self.title,
            "kind": self.data["kind"], "binding": self.data["binding"],
            "jurisdiction": self.data["jurisdiction"], "items": len(self.items),
            "last_reviewed": self.data["last_reviewed"], "digest": self.digest,
            "signed_by": self.signed_by,
        }


def trusted_dids(extra: Iterable[str] = ()) -> List[str]:
    env = [d.strip() for d in os.environ.get(TRUSTED_ENV, "").split(",") if d.strip()]
    return [BUILTIN_SIGNER_DID, *env, *extra]


def parse_pack(text: str, envelope: Optional[str] = None, dids: Sequence[str] = ()) -> Pack:
    """Validate pack text; when ``envelope`` is given, require a signature by one of ``dids``."""
    regpack = _regpack()
    try:
        _, _, _, digest = regpack.validate(text)
    except ValueError as e:
        raise PackError(f"invalid regulation pack:\n{e}") from None
    signer = None
    if envelope is not None:
        errors = []
        for did in dids:
            try:
                regpack.verify(text, envelope, public_key_to_bytes(did_key_to_public_key(did)))
                signer = did
                break
            except ValueError as e:
                errors.append(f"{did}: {e}")
        if signer is None:
            raise PackError("pack signature does not verify under a trusted key: " + "; ".join(errors))
    return Pack(data=strict_json_loads(text), digest=digest, signed_by=signer)


@lru_cache(maxsize=64)
def _load_cached(path: str, mtime: float, sig_mtime: float, dids: tuple, require_signature: bool) -> Pack:
    p = Path(path)
    sig = p.with_name(p.name + SIG_SUFFIX)
    envelope = sig.read_text(encoding="utf-8") if sig.exists() else None
    if envelope is None and require_signature:
        raise PackError(f"pack {p.name} has no signature file {sig.name}")
    pack = parse_pack(p.read_text(encoding="ascii"), envelope, dids)
    return Pack(data=pack.data, digest=pack.digest, path=p, signed_by=pack.signed_by)


def _resolve(ref: str) -> Path:
    p = Path(ref)
    if p.suffix == ".json" and p.exists():
        return p
    builtin = DATA_DIR / f"{ref}.json"
    if builtin.exists():
        return builtin
    raise PackError(f"unknown regulation pack {ref!r}; built-in packs: {', '.join(builtin_ids())}")


def load_pack(ref: str, dids: Iterable[str] = (), require_signature: bool = True) -> Pack:
    """Load a built-in pack by id, or a pack file by path, and check its signature."""
    p = _resolve(ref).resolve()
    sig = p.with_name(p.name + SIG_SUFFIX)
    return _load_cached(
        str(p), p.stat().st_mtime, sig.stat().st_mtime if sig.exists() else 0.0,
        tuple(trusted_dids(dids)), require_signature,
    )


def builtin_ids() -> List[str]:
    return sorted(p.stem for p in DATA_DIR.glob("*.json"))


def list_packs() -> List[Pack]:
    return [load_pack(i) for i in builtin_ids()]


def sign_pack(path: Path, signer) -> Path:
    """Write ``<path>.sig``: a DSSE envelope over the pack, signed by ``signer``."""
    regpack = _regpack()
    path = Path(path)
    text = path.read_text(encoding="ascii")
    import attestix_core

    try:
        payload = regpack.signing_payload(text)
    except ValueError as e:
        raise PackError(f"invalid regulation pack:\n{e}") from None
    sig = signer.sign_bytes(attestix_core.dsse_pae(regpack.PAYLOAD_TYPE, payload))
    import json

    envelope = {
        "payloadType": regpack.PAYLOAD_TYPE,
        "payload": base64.b64encode(payload).decode("ascii"),
        "signatures": [{"keyid": signer.did, "sig": base64.b64encode(sig).decode("ascii")}],
    }
    out = path.with_name(path.name + SIG_SUFFIX)
    out.write_text(json.dumps(envelope, indent=2) + "\n", encoding="ascii", newline="\n")
    return out
