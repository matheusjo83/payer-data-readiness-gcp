"""GCP sensitive-value pattern pack for eef.core.sanitize.Sanitizer.

Provenance: the regular expressions are copied from this repository's
tools/security/patterns.py (REPLACE), kinds service-account, sql-connection, run-url,
oauth-token, api-key, hmac-id, billing-account, sa-key-field, signed-url, project-path and
project-number. They are copied, not imported, so the EEF transfer kit stays self-contained;
tests/test_eef_gcp.py fails if the two drift apart. The neutral rules (e-mail, JWT, PEM, GitHub
token, IPv4, local paths) live in eef.core.sanitize. One addition, not in tools/security:
`resource uuid` (budget, operation and similar ids).
"""

import re

PACK = {
    "service account e-mail": re.compile(
        r"\b[a-z0-9][a-z0-9-]{0,62}@(?:[a-z][a-z0-9-]{4,28}[a-z0-9]\.iam|developer|cloudservices|"
        r"cloudbuild|gcp-sa-[a-z0-9-]+\.iam)\.gserviceaccount\.com\b"),
    "Cloud SQL connection name": re.compile(
        r"\b[a-z][a-z0-9-]{4,28}[a-z0-9]:(?:us|europe|asia|australia|northamerica|southamerica|me|africa)"
        r"-[a-z]+[0-9]:[a-z][a-z0-9-]{0,97}\b"),
    "Cloud Run or Functions URL": re.compile(
        r"\b[a-z0-9-]+(?:-[a-z0-9]{10}-[a-z]{2})?\.a\.run\.app\b|\b[a-z0-9-]+\.run\.app\b"
        r"|\b[a-z0-9-]+\.cloudfunctions\.net\b"),
    "Google OAuth access token": re.compile(r"\bya29\.[0-9A-Za-z_-]{20,}"),
    "Google API key": re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    "GCS HMAC access ID": re.compile(r"\bGOOG1[0-9A-Z]{20,}\b"),
    "billing account ID": re.compile(r"\b[0-9A-F]{6}-[0-9A-F]{6}-[0-9A-F]{6}\b"),
    "service account key file field": re.compile(r"\"private_key_id\"\s*:\s*\"[0-9a-f]{20,}\""),
    "signed URL signature": re.compile(r"[?&]X-Goog-Signature=[0-9a-f]{16,}"),
    "project number in a resource path": re.compile(r"(?<=projects/)(?!(\d)\1+(?![0-9]))[0-9]{6,}(?![0-9])"),
    "12-digit number (possible project number)": re.compile(
        r"(?<![0-9A-Za-z.])(?!(\d)\1{11}(?![0-9]))[0-9]{12}(?![0-9A-Za-z])"),
    "resource uuid": re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b"),
}

# PACK kind -> tools/security/patterns.py REPLACE key (alignment test)
ALIGNED = {
    "service account e-mail": "service-account", "Cloud SQL connection name": "sql-connection",
    "Cloud Run or Functions URL": "run-url", "Google OAuth access token": "oauth-token", "Google API key": "api-key",
    "GCS HMAC access ID": "hmac-id", "billing account ID": "billing-account", "service account key file field": "sa-key-field",
    "signed URL signature": "signed-url", "project number in a resource path": "project-path",
    "12-digit number (possible project number)": "project-number",
}
