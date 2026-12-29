"""Regulation packs: versioned, signed data files that map regulations and
standards to the Attestix records that support evidence for them.

    from attestix.packs import load_pack, gap_report
    report = gap_report(load_pack("eu-ai-act"), agent_id="attestix:...")

Packs list what Attestix can record and what it cannot. A report shows which
records are present; it never says an obligation is met.
"""

from attestix.packs.gap import build_records, check_passes, gap_report, report_markdown
from attestix.packs.loader import (
    BUILTIN_SIGNER_DID,
    Pack,
    PackError,
    builtin_ids,
    list_packs,
    load_pack,
    parse_pack,
    sign_pack,
)
from attestix.packs.oscal import to_oscal

__all__ = [
    "BUILTIN_SIGNER_DID", "Pack", "PackError", "build_records", "builtin_ids", "check_passes",
    "gap_report", "list_packs", "load_pack", "parse_pack", "report_markdown", "sign_pack", "to_oscal",
]
