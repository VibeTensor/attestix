"""In-memory :class:`Repository` for tests and ephemeral / smoke deployments.

The object-storage repository over in-process blobs, so ``memory`` runs the
same conformance suite (and the same conditional-write code) as S3, Azure Blob
and GCS without a network. Data lives as long as the process.
"""

from attestix.storage.partitioned import MemoryBlobs, ObjectRepository
from attestix.storage.repository import DEFAULT_TENANT


class MemoryRepository(ObjectRepository):
    """Volatile, process-local persistence satisfying the Repository contract."""

    def __init__(self, *, tenant_id: str = DEFAULT_TENANT) -> None:
        super().__init__(MemoryBlobs(), name="memory", tenant_id=tenant_id)
