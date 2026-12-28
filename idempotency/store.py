"""Legacy shim for :mod:`attestix.idempotency.store`.

This module is deprecated and may be removed in Attestix 0.7.0. Update to::

    from attestix.idempotency.store import ...
"""

from attestix.idempotency.store import *  # noqa: F401, F403
