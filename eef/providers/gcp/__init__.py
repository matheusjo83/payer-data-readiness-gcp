"""Google Cloud reference implementation of the EEF provider interface (ADR 0015).

GCP is the first implementation, not the universal architecture. Offline only in kit 1.0:
collectors read sanitized fixtures; live collection raises LiveCollectionNotAuthorized.
"""

ADAPTER_VERSION = "1.0.0"   # eef.providers.gcp (eef/GOVERNANCE.md §1)
REQUIRES_KIT = "1.0"        # kit line this adapter is written for
