"""Legacy shim for :mod:`attestix.api.routers.provenance`.

This module is deprecated and may be removed in Attestix 0.7.0. Update to::

    from attestix.api.routers.provenance import router
"""

from attestix.api.routers.provenance import *  # noqa: F401, F403
