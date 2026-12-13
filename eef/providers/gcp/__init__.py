"""Google Cloud reference implementation of the EEF provider interface (ADR 0015).

GCP is the first implementation, not the universal architecture. Offline only in kit 1.0:
collectors read sanitized fixtures; live collection raises LiveCollectionNotAuthorized.
"""
