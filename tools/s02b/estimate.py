"""S-02B cost estimate at gross list prices (A-17 §7). Offline; reads cost/prices.us-central1.json.

Every figure is an estimate [E] from list prices; nothing assumes a free tier, credits or
discounts. Prices not in the snapshot are labelled pending [P]. The envelope proposal (USD 0.50)
is compared with the worst case; it is not approved by this script.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from tools.s02b import control  # noqa: E402

VCPU, MEM_GIB, DISK_GIB = 1, 3.75, 10            # db-custom-1-3840, 10 GiB SSD (same as S-02)
SCENARIOS_MIN = {                                  # instance-alive minutes per scenario
    "planned": 8 + 45 + 6 + 3,                     # provisioning, cases, evidence export, cleanup (doc 36 §8.4)
    "window": 120,                                 # the whole window, cleanup included
    "emergency": 150,                              # cleanup retried to the emergency end
}
REPROVISION_MIN = 60                               # a failed first instance kept up to one hour before reprovisioning
MONITORING_SERIES = 2 * 150                        # M08: 2 metric series read once a minute for up to 150 min
OPTIONAL_SERIES = 3 * 150                          # M09 (optional): CPU, memory, backends, once a minute for up to 150 min
OTHER_API_CALLS = {"M01": 5, "M02": 1, "M03": 4, "M04": 1, "M10": 6, "M12": 4, "M13": 10}  # upper bounds per run [E]; M13: 5 audit reads x 2 (A-21)
MONITORING_PRICE_PER_SERIES = 0.50 / 1_000_000     # stackdriver_pricing.txt snapshot 2026-12-11 [D]; free allotment not assumed
ENVELOPE_PROPOSAL = 0.50
EXPOSURE_BEFORE = 2.67                             # cost/ledger.json authorized exposure (G-08, S-01, S-02); not spending
LINE_LIMIT = 7.00


def prices() -> dict:
    p = json.loads((REPO / "cost" / "prices.us-central1.json").read_text())["prices"]
    return {k: p[k]["value"] for k in ("cloudsql_ent_vcpu_hour", "cloudsql_ent_mem_gib_hour", "cloudsql_ssd_gib_hour")}


def hourly(p: dict) -> float:
    return VCPU * p["cloudsql_ent_vcpu_hour"] + MEM_GIB * p["cloudsql_ent_mem_gib_hour"] + DISK_GIB * p["cloudsql_ssd_gib_hour"]


def estimate() -> dict:
    p = prices()
    h = hourly(p)
    out = {"basis": "gross list prices, cost/prices.us-central1.json (2026-12-11); [E]", "instance_usd_per_hour": round(h, 4),
           "scenarios": {}, "evidence_collection": {}, "pending": []}
    for name, m in SCENARIOS_MIN.items():
        out["scenarios"][name] = round(h * m / 60, 4)
    out["scenarios"]["worst_with_reprovision"] = round(h * (SCENARIOS_MIN["emergency"] + REPROVISION_MIN) / 60, 4)
    mon = MONITORING_SERIES * MONITORING_PRICE_PER_SERIES
    opt = OPTIONAL_SERIES * MONITORING_PRICE_PER_SERIES
    out["evidence_collection"] = {
        "monitoring_read_usd": round(mon, 6),
        "monitoring_note": "Cloud SQL metrics are non-chargeable Google Cloud metrics; reads are charged per time series returned [D]",
        "admin_activity_audit_usd": None,
        "admin_activity_note": "list price: stored in the _Required bucket without storage charge, no charge for querying [D: snapshot]; "
                               "left null, never recorded as zero",
        "data_access_audit": "not enabled (ingestion would be charged at 0.50 USD/GiB beyond the free allotment, which is not assumed)",
        "extra_runtime_usd": round(h * 6 / 60, 4),
        "extra_runtime_note": "6 min of evidence export before cleanup, included in the planned scenario",
        "optional_monitoring_read_usd": round(opt, 6),
        "optional_monitoring_note": "M09 in scope since A-21 (lowest priority, same permission as M08); included in the worst case",
        "collector_calls": {"monitoring_series_returned": MONITORING_SERIES + OPTIONAL_SERIES, "other_api_calls_upper_bound": sum(OTHER_API_CALLS.values()),
                            "other_api_calls_note": "Resource Manager, Service Usage, Cloud SQL Admin, IAM and Logging reads: no list price found "
                                                    "in the snapshot [P]; not itemized, never recorded as zero",
                            "postgresql_queries": "inside the instance runtime already counted in the scenarios",
                            "retries": "bounded by tools/s02b/api.py Policy (4 attempts, 8 s cap) and the collector deadline"},
    }
    out["pending"] = ["API enablement of monitoring.googleapis.com and logging.googleapis.com: no price found in the snapshot [P]",
                      "network egress through the Auth Proxy (a few MB): under 0.01 USD at list prices [E], not itemized"]
    worst = out["scenarios"]["worst_with_reprovision"] + mon + opt
    out["worst_case_usd"] = round(worst, 4)
    out["envelope_proposal_usd"] = ENVELOPE_PROPOSAL
    out["envelope_sufficient"] = worst <= ENVELOPE_PROPOSAL
    out["exposure_if_authorized"] = round(EXPOSURE_BEFORE + ENVELOPE_PROPOSAL, 2)
    out["line_limit"] = LINE_LIMIT
    return out


EGRESS_GIB = 0.05                                  # upper bound for probes, samples and exports [E]
STOPPER_JOB_DAYS = 2 * 2                           # two jobs, billed by day; the window can cross midnight UTC
CONTINGENCY = 1.30


def revalidated() -> dict:
    """The worst case with the prices read on 2026-12-30 and the items left out before (doc 108 §5). [E]; authorizes nothing."""
    c = json.loads((REPO / "cost" / "s02b-price-check-2026-12-30.json").read_text())
    base, p = estimate(), prices()
    changed = {k: [p[k], c["same_as_2026_12_11"][k]] for k in p if p[k] != c["same_as_2026_12_11"][k]}
    h = hourly({k: c["same_as_2026_12_11"][k] for k in p}) + c["added"]["cloudsql_ipv4_idle_hour"]["value"]
    hours = (SCENARIOS_MIN["emergency"] + REPROVISION_MIN) / 60
    series = (MONITORING_SERIES + OPTIONAL_SERIES) * c["monitoring_read_per_million_series"] / 1_000_000
    fixed = series + EGRESS_GIB * c["added"]["cloudsql_internet_egress_gib"]["value"] + STOPPER_JOB_DAYS * c["same_as_2026_12_11"]["scheduler_job_day"]
    worst = h * hours + fixed
    # the workstation is lost at once: the last attempt of the second job, and 15 min to delete [E]
    alone_h = (control.LIMITS["stopper"][1] + 1 + control.stopper_last_attempt_s() / 60 + 15) / 60
    return {"prices_changed": changed, "usd_per_hour": round(h, 4), "before_usd": base["worst_case_usd"], "worst_case_usd": round(worst, 4),
            "with_contingency_usd": round(worst * CONTINGENCY, 4), "envelope_proposal_usd": ENVELOPE_PROPOSAL, "envelope_authorized": False,
            "envelope_sufficient": worst * CONTINGENCY <= ENVELOPE_PROPOSAL,
            "stopper_usd": round(STOPPER_JOB_DAYS * c["same_as_2026_12_11"]["scheduler_job_day"], 4),
            "workstation_lost_with_stopper_usd": round(h * alone_h + fixed, 4),
            "hours_to_envelope": round((ENVELOPE_PROPOSAL - fixed) / h, 1), "forgotten_for_24h_usd": round(h * 24 + fixed, 2),
            "pending": base["pending"][:1] + ["reads without a list price, never zero"]}


if __name__ == "__main__":
    json.dump(estimate() | {"revalidated_2026_12_30": revalidated()}, sys.stdout, indent=1)
    print()
