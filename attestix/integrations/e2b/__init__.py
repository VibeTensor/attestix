"""E2B sandbox integration for Attestix.

Runs agent commands inside an isolated E2B sandbox, records each command in
the Attestix hash-chained log, and exports an evidence directory that can be
verified offline with :func:`verify_evidence` (or the bundle alone with
``attestix import --verify-only bundle.tar.gz``).

Install with the opt-in extra and set ``E2B_API_KEY``::

    pip install 'attestix[e2b]'
"""

from attestix.integrations.e2b.runner import (
    E2BEvidenceRunner,
    E2BNotConfigured,
    e2b_available,
    verify_evidence,
)

__all__ = ["E2BEvidenceRunner", "E2BNotConfigured", "e2b_available", "verify_evidence"]
