#!/usr/bin/env bash
# Spike S-02 offline (backlog 0.3-04): logical replication slot operations with a NON-superuser
# role on upstream's own legacy database image (PostgreSQL 16 + wal2json, pinned by upstream),
# using upstream's exact wal2json options. Local Docker only; no cloud call.
#
#   tools/spikes/s02_slot_drill.sh <read-only upstream checkout at v3.10.0> [out.json]
#
# Cloud SQL stand-in [H]: on Cloud SQL the CDC user is created by a `cloudsqlsuperuser` member and
# given the REPLICATION attribute (flag cloudsql.logical_decoding=on); here the role is a plain
# LOGIN REPLICATION role, which is the property the drill needs. What Cloud SQL adds or removes
# is for G-14.
set -euo pipefail
# Preventive security gate (A-24a-R3; doc 45): this path starts containers outside the SG5 check and
# is blocked until it is wired to an approved image ID. Runs before anything else.
( cd "$(git -C "$(dirname "${BASH_SOURCE[0]}")" rev-parse --show-toplevel)" && python3 -m tools.security.gate.guard refuse spike-s02-slot-drill ) || exit 3
UP="${1:?upstream checkout}"; OUT="${2:-/dev/stdout}"
[[ "$(git -C "$UP" rev-parse HEAD)" == "659ffa0de138ac3d9293a1387317a6646c96acaa" ]] || { echo "upstream not at the pinned commit" >&2; exit 2; }
IMG=pdr-s02-legacy-db:v3.10.0; NAME=pdr-s02-drill-$$
docker build -q -t "$IMG" "$UP/legacy_db" >/dev/null
cleanup() { docker rm -f "$NAME" >/dev/null 2>&1 || true; }
trap cleanup EXIT
# upstream's server settings (docker-compose.yml, legacy-db.command), minus the host port
docker run -d --name "$NAME" --network none -e POSTGRES_DB=payer_legacy -e POSTGRES_USER=legacy \
  -e POSTGRES_PASSWORD=drill-local-only "$IMG" postgres -c wal_level=logical -c max_replication_slots=4 \
  -c max_slot_wal_keep_size=1GB -c output_plugin_libraries=pgoutput,test_decoding,wal2json >/dev/null
for _ in $(seq 60); do docker exec "$NAME" pg_isready -U legacy -d payer_legacy -q 2>/dev/null && break; sleep 1; done
sleep 2
psql_as() { docker exec -i "$NAME" psql -v ON_ERROR_STOP=0 -X -qAt -U "$1" -d payer_legacy; }

psql_as legacy >/dev/null <<'SQL'
CREATE TABLE public.pln (pln_id int PRIMARY KEY, nm text);
CREATE ROLE pdr_cdc LOGIN REPLICATION NOSUPERUSER NOCREATEDB NOCREATEROLE;
CREATE ROLE pdr_norepl LOGIN NOSUPERUSER;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO pdr_cdc;
SQL

result="$(psql_as pdr_cdc <<'SQL' 2>&1

SELECT 'is_superuser|' || current_setting('is_superuser');
SELECT 'create|' || (lsn IS NOT NULL) FROM pg_create_logical_replication_slot('pdr_drill', 'wal2json');
\! true
SQL
)"
psql_as legacy >/dev/null <<'SQL'
INSERT INTO public.pln VALUES (1, 'a'), (2, 'b');
UPDATE public.pln SET nm = 'c' WHERE pln_id = 2;
DELETE FROM public.pln WHERE pln_id = 1;
SQL
result+=$'\n'"$(psql_as pdr_cdc <<'SQL' 2>&1
SELECT 'peek_changes|' || count(*) FROM pg_logical_slot_peek_changes('pdr_drill', NULL, NULL,
  'format-version', '2', 'include-timestamp', '1', 'include-transaction', '1', 'include-lsn', '1',
  'add-tables', 'public.pln');
SELECT 'peek_actions|' || string_agg(data::json->>'action', ',' ORDER BY lsn) FROM pg_logical_slot_peek_changes('pdr_drill', NULL, NULL,
  'format-version', '2', 'include-timestamp', '1', 'include-transaction', '1', 'include-lsn', '1',
  'add-tables', 'public.pln');
SELECT 'advance|' || (end_lsn IS NOT NULL) FROM pg_replication_slot_advance('pdr_drill', pg_current_wal_lsn());
SELECT 'after_advance_pending|' || count(*) FROM pg_logical_slot_peek_changes('pdr_drill', NULL, NULL, 'format-version', '2');
SELECT 'slot_status|' || wal_status || ',' || (safe_wal_size IS NOT NULL) FROM pg_replication_slots WHERE slot_name = 'pdr_drill';
SELECT 'switch_wal|' || pg_switch_wal();
CHECKPOINT;
SELECT pg_drop_replication_slot('pdr_drill');
SELECT 'slots_left|' || count(*) FROM pg_replication_slots;
SQL
)"
# negative control: without the REPLICATION attribute the slot cannot be created
result+=$'\n'"$(psql_as pdr_norepl <<'SQL' 2>&1 | sed 's/^.*ERROR: */control_without_replication|/'
SELECT pg_create_logical_replication_slot('pdr_control', 'wal2json');
SQL
)"
# Upstream's WAL-retention drill (scripts/slot_drill.py) needs pg_switch_wal and CHECKPOINT
# (superuser locally). PostgreSQL 16 can delegate both: EXECUTE on pg_switch_wal and the
# predefined role pg_checkpoint. Whether Cloud SQL lets cloudsqlsuperuser grant them is [H] (G-14).
psql_as legacy >/dev/null <<'SQL'
GRANT EXECUTE ON FUNCTION pg_switch_wal() TO pdr_cdc;
GRANT pg_checkpoint TO pdr_cdc;
SQL
result+=$'\n'"$(psql_as pdr_cdc <<'SQL' 2>&1
SELECT 'switch_wal_with_grant|' || (pg_switch_wal() IS NOT NULL);
CHECKPOINT;
SELECT 'checkpoint_with_pg_checkpoint|ok';
SQL
)"
# --- A-07 §8.2 extension (local PostgreSQL only; Cloud SQL behaviour is not inferred) ---------
# Server settings given with -c override ALTER SYSTEM, so the cases that need other settings run
# in a second container of the same image: a 48 MB WAL cap and an allowlist without test_decoding.
NAME2=pdr-s02-drill2-$$
cleanup() { docker rm -f "$NAME" "$NAME2" >/dev/null 2>&1 || true; }
docker run -d --name "$NAME2" --network none -e POSTGRES_DB=payer_legacy -e POSTGRES_USER=legacy \
  -e POSTGRES_PASSWORD=drill-local-only "$IMG" postgres -c wal_level=logical -c max_replication_slots=4 \
  -c max_slot_wal_keep_size=48MB -c output_plugin_libraries=pgoutput,wal2json >/dev/null
for _ in $(seq 60); do docker exec "$NAME2" pg_isready -U legacy -d payer_legacy -q 2>/dev/null && break; sleep 1; done
sleep 2
psql2() { docker exec -i "$NAME2" psql -v ON_ERROR_STOP=0 -X -qAt -U "$1" -d payer_legacy; }
psql2 legacy >/dev/null <<'SQL'
CREATE TABLE public.pln (pln_id int PRIMARY KEY, nm text);
CREATE TABLE public.filler (id bigserial PRIMARY KEY, pad text);
CREATE ROLE pdr_cdc LOGIN REPLICATION NOSUPERUSER NOCREATEDB NOCREATEROLE;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO pdr_cdc;
GRANT EXECUTE ON FUNCTION pg_switch_wal() TO pdr_cdc;
GRANT pg_checkpoint TO pdr_cdc;
SQL
# 1. The plugin allowlist is enforced: a plugin outside output_plugin_libraries is refused.
result+=$'\n'"$(psql2 pdr_cdc <<'SQL' 2>&1 | sed 's/^.*ERROR: */plugin_outside_allowlist|refused: /'
SELECT 'allowlist_setting|' || current_setting('output_plugin_libraries', true);
SELECT 'plugin_outside_allowlist|created ' || (lsn IS NOT NULL) FROM pg_create_logical_replication_slot('pdr_td', 'test_decoding');
SQL
)"
# 2. WAL retention cap: a slot that falls behind more than max_slot_wal_keep_size is invalidated
#    (wal_status lost) and refuses further reads; WAL generated with the delegated switch/checkpoint.
result+=$'\n'"$(psql2 pdr_cdc <<'SQL' 2>&1
SELECT 'retention_cap|' || current_setting('max_slot_wal_keep_size');
SELECT 'retention_slot_created|' || (lsn IS NOT NULL) FROM pg_create_logical_replication_slot('pdr_ret', 'wal2json');
SELECT 'retention_status_start|' || wal_status FROM pg_replication_slots WHERE slot_name = 'pdr_ret';
SQL
)"
for _ in 1 2 3 4 5 6 7 8; do
  psql2 legacy >/dev/null <<'SQL'
INSERT INTO public.filler (pad) SELECT repeat(md5(g::text), 32) FROM generate_series(1, 20000) g;
SQL
  psql2 pdr_cdc >/dev/null <<'SQL'
SELECT pg_switch_wal();
CHECKPOINT;
SQL
done
result+=$'\n'"$(psql2 pdr_cdc <<'SQL' 2>&1 | sed 's/^.*ERROR: */retention_read_after_loss|refused: /'
SELECT 'retention_status_after|' || wal_status FROM pg_replication_slots WHERE slot_name = 'pdr_ret';
SELECT 'retention_read_after_loss|read ' || count(*) FROM pg_logical_slot_peek_changes('pdr_ret', NULL, NULL, 'format-version', '2');
SQL
)"
# 3. Recovery after loss, as the non-superuser: drop the invalidated slot, create a new one, read.
result+=$'\n'"$(psql2 pdr_cdc <<'SQL' 2>&1
SELECT pg_drop_replication_slot('pdr_ret');
SELECT 'recovery_lost_slot_dropped|' || (count(*) = 0) FROM pg_replication_slots WHERE slot_name = 'pdr_ret';
SELECT 'recovery_recreate|' || (lsn IS NOT NULL) FROM pg_create_logical_replication_slot('pdr_ret', 'wal2json');
SQL
)"
psql2 legacy >/dev/null <<'SQL'
INSERT INTO public.pln VALUES (10, 'after-recovery');
SQL
result+=$'\n'"$(psql2 pdr_cdc <<'SQL' 2>&1
SELECT 'recovery_reads_new_changes|' || count(*) FROM pg_logical_slot_peek_changes('pdr_ret', NULL, NULL,
  'format-version', '2', 'add-tables', 'public.pln');
SQL
)"
# 4. A slot survives a server restart, and its position with it.
pos() { psql2 legacy <<'SQL'
SELECT coalesce(confirmed_flush_lsn::text, 'none') FROM pg_replication_slots WHERE slot_name = 'pdr_ret';
SQL
}
before="$(pos)"
docker restart "$NAME2" >/dev/null
for _ in $(seq 60); do docker exec "$NAME2" pg_isready -U legacy -d payer_legacy -q 2>/dev/null && break; sleep 1; done
sleep 2
after="$(pos)"
result+=$'\n'"restart_slot_kept|$([[ -n "$after" ]] && echo true || echo false)"
result+=$'\n'"restart_position_kept|$([[ -n "$after" && "$before" == "$after" ]] && echo true || echo false)"
# 5. Revoking the delegation takes it away again (a grant, not a role property).
psql2 legacy >/dev/null <<'SQL'
REVOKE EXECUTE ON FUNCTION pg_switch_wal() FROM pdr_cdc;
REVOKE pg_checkpoint FROM pdr_cdc;
SQL
result+=$'\n'"$(psql2 pdr_cdc <<'SQL' 2>&1 | sed 's/^.*ERROR: */after_revoke_switch_wal|/'
SELECT pg_switch_wal();
SQL
)"
result+=$'\n'"$(psql2 pdr_cdc <<'SQL' 2>&1 | sed 's/^.*ERROR: */after_revoke_checkpoint|/'
CHECKPOINT;
SQL
)"

version="$(docker exec "$NAME" psql -qAt -U legacy -d payer_legacy -c 'SHOW server_version')"
wal2json="$(docker exec "$NAME" sh -c "dpkg-query -W -f='\${Version}' postgresql-16-wal2json")"
python3 - "$version" "$wal2json" "$OUT" <<PY
import json, sys
raw = """$result"""
out = {"server_version": sys.argv[1], "wal2json_package": sys.argv[2], "role": "pdr_cdc LOGIN REPLICATION NOSUPERUSER", "steps": {}, "errors": []}
for line in raw.splitlines():
    if line.startswith("control_without_replication|"):
        out["steps"]["control_without_replication"] = line.split("|", 1)[1]
    elif "|" in line and not line.startswith(("ERROR", "psql")):
        k, v = line.split("|", 1); out["steps"][k] = v
    elif "ERROR" in line:
        out["errors"].append(line.split("ERROR:", 1)[-1].strip())
json.dump(out, open(sys.argv[3], "w"), indent=1); print(json.dumps(out, indent=1))
PY
