"""C03, least privilege for upstream's CDC user (A-17 §3; doc 36 §3).

S-02 [M]: `legacy`, created through the Cloud SQL Admin API, could CREATE ROLE. Admin-API users
belong to `cloudsqlsuperuser` (CREATEROLE, CREATEDB), unlike the local drill. S-02B compares
three ways to create the CDC user:

| variant | how | expectation | level until S-02B runs |
|---|---|---|---|
| A | Admin API `users.insert` (BUILT_IN) | member of cloudsqlsuperuser, so it FAILS the check | [M] from S-02 |
| B | `CREATE ROLE ... LOGIN REPLICATION NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS`, run by `postgres` | plain role: no admin attribute, no membership | [H] on Cloud SQL; [L] locally |
| C | IAM database authentication (Admin API user of type CLOUD_IAM_SERVICE_ACCOUNT; flag `cloudsql.iam_authentication=on`; proxy `--auto-iam-authn`); REPLICATION granted by `postgres` | no password; attributes and memberships to be measured | [D] for creation; [H] for REPLICATION grant and memberships |

The check reads a role's own attributes and every membership it reaches, direct or inherited
(PostgreSQL 16 `pg_auth_members`, recursive). It fails on any forbidden attribute or forbidden
membership. It reports, without failing, any other membership outside the allowed set, so that
nothing is silently accepted.

Strictly necessary for CDC with wal2json (upstream code unchanged): LOGIN; REPLICATION (create,
read and drop its logical slot); CONNECT on the database; USAGE on the schema; SELECT on the
captured tables (initial snapshot). Upstream's flow also seeds and changes its own tables as the
same user, so ownership of its own schema objects stays. That is ordinary ownership, not an
administrative privilege. Splitting owner and CDC users would need upstream configuration
support. It is not done here (no change to upstream semantics).
"""

from __future__ import annotations

ROLE_ATTRIBUTES_SQL = ("SELECT rolname, rolsuper, rolinherit, rolcreaterole, rolcreatedb, rolcanlogin, rolreplication, "
                       "rolbypassrls FROM pg_roles WHERE rolname = %s")

# every role reachable from %s through pg_auth_members (direct or inherited); depth 1 = direct
MEMBERSHIPS_SQL = """
WITH RECURSIVE m(roleid, depth, path) AS (
    SELECT am.roleid, 1, ARRAY[am.member]
      FROM pg_auth_members am JOIN pg_roles r ON r.oid = am.member
     WHERE r.rolname = %s
    UNION ALL
    SELECT am.roleid, m.depth + 1, m.path || am.member
      FROM pg_auth_members am JOIN m ON am.member = m.roleid
     WHERE NOT am.member = ANY(m.path) AND m.depth < 16
)
SELECT DISTINCT r.rolname, min(m.depth) OVER (PARTITION BY r.rolname)
  FROM m JOIN pg_roles r ON r.oid = m.roleid
 ORDER BY 1
""".strip()

FORBIDDEN_ATTRIBUTES = ("rolsuper", "rolcreaterole", "rolcreatedb", "rolbypassrls")
REQUIRED_ATTRIBUTES = ("rolcanlogin", "rolreplication")
FORBIDDEN_MEMBERSHIPS = ("cloudsqlsuperuser", "pg_execute_server_program", "pg_read_server_files", "pg_write_server_files",
                         "pg_read_all_data", "pg_write_all_data", "pg_signal_backend", "pg_create_subscription",
                         "rds_superuser", "azure_pg_admin")  # the last two: same check on other clouds
# memberships that are expected for a variant and not administrative
ALLOWED_MEMBERSHIPS = ("cloudsqliamserviceaccount", "cloudsqliamuser")

# operations that must be refused to the CDC user (C03 negative checks, all SQLSTATE 42501 expected)
DENIED_OPERATIONS = {
    "create_role": "CREATE ROLE pdr_s02b_should_fail",
    "create_database": "CREATE DATABASE pdr_s02b_should_fail",
    "alter_system": "ALTER SYSTEM SET wal_level = 'replica'",
    "grant_admin_role": "GRANT cloudsqlsuperuser TO CURRENT_USER",
}
# operations for the negative-control user without REPLICATION
NOREPL_DENIED = {
    "create_slot": "SELECT pg_create_logical_replication_slot('pdr_s02b_neg', 'wal2json')",
}


def create_role_sql(name: str) -> str:
    """The variant-B statement, without the password clause. The caller appends `PASSWORD` through
    `psycopg.sql.Literal`, so the secret never enters a log, the journal or this module. Only
    plain identifiers are accepted."""
    if not name.replace("_", "").isalnum() or not name[0].isalpha() or name.lower() != name:
        raise ValueError("role name must be a plain lower-case identifier")
    return f"CREATE ROLE {name} LOGIN REPLICATION NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS INHERIT"


def evaluate_role(attributes: dict, memberships: list[tuple[str, int]], denied_results: dict | None = None) -> dict:
    """Pass only when no forbidden attribute or membership exists, the required attributes are
    present, and (when given) every denied operation was refused with SQLSTATE 42501.

    `attributes`: one row of ROLE_ATTRIBUTES_SQL as a dict. `memberships`: rows of
    MEMBERSHIPS_SQL. `denied_results`: {operation: {"ok": bool, "sqlstate": str|None}}."""
    findings, notes = [], []
    if not attributes:
        return {"status": "failed", "findings": ["role not found"], "notes": [], "memberships": []}
    for a in FORBIDDEN_ATTRIBUTES:
        if attributes.get(a):
            findings.append(f"forbidden attribute {a}")
    for a in REQUIRED_ATTRIBUTES:
        if not attributes.get(a):
            findings.append(f"missing required attribute {a}")
    for name, depth in memberships:
        how = "direct" if depth == 1 else f"inherited (depth {depth})"
        if name in FORBIDDEN_MEMBERSHIPS:
            findings.append(f"forbidden membership {name} ({how})")
        elif name not in ALLOWED_MEMBERSHIPS:
            notes.append(f"unexpected membership {name} ({how}): review")
    for op, r in (denied_results or {}).items():
        if r.get("ok"):
            findings.append(f"operation allowed: {op}")
        elif r.get("sqlstate") != "42501":
            findings.append(f"operation {op} refused for another reason (SQLSTATE {r.get('sqlstate')}): not proof of a privilege denial")
    return {"status": "failed" if findings else "passed", "findings": findings, "notes": notes,
            "memberships": [{"role": n, "depth": d} for n, d in memberships]}


def compare_variants(results: dict[str, dict]) -> dict:
    """{variant: evaluate_role(...)} -> summary with the recommended variant (first passing in the
    order B, C, A)."""
    passing = [v for v in ("B", "C", "A") if results.get(v, {}).get("status") == "passed"]
    return {"variants": {v: {"status": r["status"], "findings": r["findings"]} for v, r in sorted(results.items())},
            "recommended": passing[0] if passing else None,
            "c03": "passed" if passing else "failed"}
