"""Legacy shim for :mod:`attestix.idempotency.middleware`.

This module is deprecated and may be removed in Attestix 0.7.0. Update to::

    from attestix.idempotency.middleware import ...
"""

from attestix.idempotency.middleware import *  # noqa: F401, F403
