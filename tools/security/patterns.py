"""Sensitive-value patterns shared by the repository check and the sanitizer.

Provenance: adapted from payer-data-readiness-aws `tools/security/patterns.py` @
11c345adf06981a7af3a1e9c9f207067efbde64c (main, merged). MIT License, Copyright (c) 2026 Matheus
Julio de Oliveira. Changes: the AWS shapes (account IDs, ARNs, endpoints, unique IDs) are replaced
by Google Cloud shapes (project numbers, service account e-mails, Cloud SQL connection names,
Cloud Run URLs, OAuth tokens, API keys, HMAC access IDs, billing account IDs, signed URLs); the
PEM, JWT and GitHub-token rules and the DETECT/REPLACE pairing are kept.

DETECT: what tools/checks/check_repo.py refuses in repository files (a match anywhere in a line).
REPLACE: the whole value of each kind, for tools/security/sanitize.py. Every DETECT kind has a
REPLACE rule (asserted by tests/test_sanitize.py), so what the repository refuses is what the
sanitizer removes; REPLACE also covers shapes that only appear at run time.

Placeholders that never match: numbers made of one repeated digit (`000000000000`), `<project>`,
`PROJECT_ID`, `${...}` interpolations, `example.com` / `example.org` addresses and the RFC 2606
reserved top-level domains `.invalid`, `.test`, `.example`.
"""

import re

DETECT = {
    "project number in a resource path": re.compile(
        r"projects/(?!(\d)\1+(?![0-9]))[0-9]{6,}(?![0-9])"),
    "12-digit number (possible project number)": re.compile(
        r"(?<![0-9A-Za-z.])(?!(\d)\1{11}(?![0-9]))[0-9]{12}(?![0-9A-Za-z])"),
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
    "service account key file field": re.compile(r"\"private_key_id\"\s*:\s*\"[0-9a-f]{20,}\""),
    "billing account ID": re.compile(r"\b[0-9A-F]{6}-[0-9A-F]{6}-[0-9A-F]{6}\b"),
    "signed URL signature": re.compile(r"[?&]X-Goog-Signature=[0-9a-f]{16,}"),
    "AWS access key ID": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "GitHub token": re.compile(r"\b(?:ghp|gho|ghs|ghu|github_pat)_[A-Za-z0-9_]{20,}"),
    "PEM private key": re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"),
    "local user path": re.compile(r"(?<![\w.])/(?:home|Users)/[A-Za-z0-9_.-]+/"),
    "e-mail address": re.compile(
        r"\b[A-Za-z0-9._%+-]+@(?!(?:example\.(?:com|org|net)|users\.noreply\.github\.com|anthropic\.com)\b)"
        r"(?![A-Za-z0-9.-]*\.(?:invalid|test|example)(?![A-Za-z0-9.-]))"
        r"(?![a-z0-9-]*\.?(?:iam\.)?gserviceaccount\.com)[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
}

# Order matters: whole keys, URLs and e-mails first, so a number inside them is replaced once.
REPLACE = {
    "local-path": (re.compile(r"(?<![\w.])/(?:home|Users)/[A-Za-z0-9_.-]+/"), "local user path"),
    "private-key": (re.compile(r"-----BEGIN (RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"
                               r"(?:.*?-----END \1?PRIVATE KEY-----|(?:[A-Za-z0-9+/=\s]|\\n)*)", re.DOTALL),
                    "PEM private key"),
    "sa-key-field": (re.compile(r"\"private_key_id\"\s*:\s*\"[0-9a-f]{20,}\""), "service account key file field"),
    "signed-url": (re.compile(r"[?&]X-Goog-Signature=[0-9a-f]{16,}"), "signed URL signature"),
    "service-account": (DETECT["service account e-mail"], "service account e-mail"),
    "email": (DETECT["e-mail address"], "e-mail address"),
    "sql-connection": (DETECT["Cloud SQL connection name"], "Cloud SQL connection name"),
    "run-url": (DETECT["Cloud Run or Functions URL"], "Cloud Run or Functions URL"),
    "oauth-token": (DETECT["Google OAuth access token"], "Google OAuth access token"),
    "api-key": (DETECT["Google API key"], "Google API key"),
    "hmac-id": (DETECT["GCS HMAC access ID"], "GCS HMAC access ID"),
    "billing-account": (DETECT["billing account ID"], "billing account ID"),
    "access-key": (DETECT["AWS access key ID"], "AWS access key ID"),
    "github-token": (DETECT["GitHub token"], "GitHub token"),
    "token": (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"
                         r"|(?i:(?<=bearer ))[A-Za-z0-9._~+/=-]{20,}"), None),
    "project-path": (re.compile(r"(?<=projects/)(?!(\d)\1+(?![0-9]))[0-9]{6,}(?![0-9])"),
                     "project number in a resource path"),
    "project-number": (re.compile(r"(?<![0-9A-Za-z.])(?!(\d)\1{11}(?![0-9]))[0-9]{12}(?![0-9A-Za-z])"),
                       "12-digit number (possible project number)"),
}
