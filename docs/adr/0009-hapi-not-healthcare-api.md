# ADR 0009 — Keep HAPI FHIR; Cloud Healthcare API is not a substitute

Status: **accepted** · 2026-12-11 (Q-04)

Upstream's API checks depend on HAPI behaviour, its Bulk `$export`, and PDex operations in the
gateway. Cloud Healthcare API R4 stores do not implement most extended operations and their bulk
export is not the FHIR Bulk Data specification (official documentation, 2026-12-11). Substitution
would make the API rows NOT SHOWN EQUIVALENT by construction. It is not introduced as an automatic
replacement; a labelled side experiment may be proposed later.
