"""Legacy shim for :mod:`attestix.api.routers.compliance`.

This module is deprecated and will be removed in Attestix 0.8.0. Update to::

    from attestix.api.routers.compliance import router
"""

from attestix.api.routers.compliance import *  # noqa: F401, F403
