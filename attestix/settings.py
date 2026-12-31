"""One config file for pluggable modules: ``attestix.toml`` (design V1.1, pattern 8).

Location: ``ATTESTIX_CONFIG`` or ``DATA_DIR/attestix.toml``. One table per module
(``[storage]``, ``[keys]``). Secrets are never written in the file, only
references such as ``env:NAME``. An unknown table or key is an error, never a
silent fallback. Anchoring keeps its own ``anchoring.toml`` (0.6.x format).
"""

import os
import tomllib
from pathlib import Path
from typing import Iterable, Optional

CONFIG_ENV = "ATTESTIX_CONFIG"
KNOWN_SECTIONS = ("storage", "keys")


class SettingsError(ValueError):
    """The config file or an environment override is invalid."""


def config_path() -> Path:
    from attestix import config as _config

    return Path(os.environ.get(CONFIG_ENV) or _config.DATA_DIR / "attestix.toml")


def load(path: Optional[Path] = None) -> dict:
    """The whole file; ``{}`` when the default file does not exist."""
    p = Path(path) if path else config_path()
    if not p.exists():
        if path or os.environ.get(CONFIG_ENV):
            raise SettingsError(f"config file {p} does not exist")
        return {}
    try:
        data = tomllib.loads(p.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as e:
        raise SettingsError(f"{p} is not valid TOML: {e}") from e
    unknown = sorted(set(data) - set(KNOWN_SECTIONS))
    if unknown:
        raise SettingsError(f"{p}: unknown table(s) {unknown}; known: {list(KNOWN_SECTIONS)}")
    return data


def section(name: str, allowed: Iterable[str], path: Optional[Path] = None) -> dict:
    """One table, with every key checked against ``allowed``."""
    if name not in KNOWN_SECTIONS:
        raise SettingsError(f"unknown section {name!r}")
    table = load(path).get(name, {})
    if not isinstance(table, dict):
        raise SettingsError(f"[{name}] must be a table")
    unknown = sorted(set(table) - set(allowed))
    if unknown:
        raise SettingsError(f"[{name}]: unknown key(s) {unknown}; allowed: {sorted(allowed)}")
    return table


def resolve_ref(value: str, what: str) -> str:
    """Resolve a secret reference. Only ``env:NAME`` is supported; a missing
    variable is an error. The resolved value must never be logged."""
    if not isinstance(value, str) or not value.startswith("env:"):
        raise SettingsError(f"{what} must be a reference like env:NAME, not a literal value")
    name = value[4:]
    secret = os.environ.get(name)
    if not name or secret is None:
        raise SettingsError(f"{what}: environment variable {name or '(empty)'} is not set")
    return secret


if __name__ == "__main__":  # smallest self-check: python -m attestix.settings
    import tempfile

    with tempfile.TemporaryDirectory() as d:
        f = Path(d) / "attestix.toml"
        f.write_text('[storage]\nbackend = "sqlite"\n', encoding="utf-8")
        assert section("storage", {"backend"}, f) == {"backend": "sqlite"}
        for bad in ('[nope]\n', '[storage]\nbogus = 1\n'):
            f.write_text(bad, encoding="utf-8")
            try:
                section("storage", {"backend"}, f)
                raise AssertionError(bad)
            except SettingsError:
                pass
        os.environ["ATTESTIX_SETTINGS_SELFTEST"] = "s3cret"
        assert resolve_ref("env:ATTESTIX_SETTINGS_SELFTEST", "x") == "s3cret"
        for bad in ("s3cret", "env:ATTESTIX_SETTINGS_MISSING"):
            try:
                resolve_ref(bad, "x")
                raise AssertionError(bad)
            except SettingsError:
                pass
    print("settings self-check OK")
