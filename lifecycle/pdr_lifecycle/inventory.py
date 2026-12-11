"""Resource model shared by cleanup, watchdog and the residual audit (doc 10 §4, doc 11).

Cloud-neutral data only: listing GCP is an adapter's job (level A, gate G-08); here an inventory
is a value that tests build by hand. A service that could not be listed is recorded, and an
inventory with such a gap is never "complete" (an audit on it is `audit-incomplete`, never clean).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

PROJECT_LABEL = "pdr_project"
PROJECT_VALUE = "payer-data-readiness"
DEPLOYMENT_LABEL = "pdr_deployment_id"
EXPIRES_LABEL = "pdr_expires_at"
DEPLOYMENT_ID = re.compile(r"^[a-z][a-z0-9-]{2,30}$")  # same rule as the campaign root

# Doc 10 §4: every service the residual audit must list. Missing one makes the audit incomplete.
AUDITED_SERVICES = (
    "run.jobs", "run.executions", "run.services", "sql.instances", "sql.backups", "sql.operations",
    "workflows.workflows", "workflows.executions", "scheduler.jobs", "storage.buckets",
    "storage.softDeletedObjects", "secretmanager.secrets", "compute.networks", "compute.subnetworks",
    "compute.addresses", "compute.firewalls", "servicenetworking.connections", "compute.instances",
    "compute.disks", "logging.sinks", "monitoring.alertPolicies",
)

# Kinds that bill while they exist or run (the watchdog's only targets, doc 11 §2).
BILLABLE = {"run-service", "run-execution", "sql-instance", "compute-instance", "compute-disk"}
# Kinds created by the service rather than by Terraform: eligible without a state entry when their
# labels and parent agree (closed list, doc 07 §4).
SERVICE_CREATED = {"run-execution", "sql-backup", "run-revision", "workflow-execution"}
# Kinds that carry no labels in GCP: ownership is name prefix + Terraform state + project [D: Compute
# networks, subnetworks and firewall rules have no labels field; service networking connections
# neither].
UNLABELLED = {"compute-network", "compute-subnetwork", "compute-firewall", "service-networking-connection"}
# Order in which the watchdog acts when it may not act on everything in one run: most expensive
# per hour first (doc 06 prices: a Cloud SQL instance and the API instance dominate).
COST_PRIORITY = ("sql-instance", "run-service", "compute-instance", "run-execution", "compute-disk")
# Kinds whose deletion destroys evidence: only after the export was verified outside GCP (doc 10 §2).
EVIDENCE_HOLDERS = {"storage-bucket", "sql-instance"}
# Order of deletion: dependents first; the network last.
DELETE_ORDER = (
    "scheduler-job", "workflow-execution", "workflow", "run-execution", "run-service", "run-revision",
    "run-job", "compute-instance", "compute-disk", "sql-instance", "sql-backup", "secret",
    "storage-bucket", "service-networking-connection", "compute-address", "compute-firewall",
    "compute-subnetwork", "compute-network",
)


@dataclass(frozen=True)
class Resource:
    kind: str
    name: str
    project: str
    region: str  # "global" for global resources
    labels: tuple[tuple[str, str], ...] = ()
    created_at: float | None = None  # epoch seconds as reported by the service; None if unknown
    state: str = "ACTIVE"  # service state; DELETING/DELETED resources are not acted on again

    @property
    def key(self) -> str:
        return f"{self.kind}/{self.project}/{self.region}/{self.name}"

    @property
    def label(self) -> dict[str, str]:
        return dict(self.labels)

    def deployment(self) -> str | None:
        lab = self.label
        if lab.get(PROJECT_LABEL) != PROJECT_VALUE:
            return None
        return lab.get(DEPLOYMENT_LABEL)

    @property
    def gone(self) -> bool:
        return self.state.upper() in {"DELETING", "DELETED", "TERMINATED_AND_DELETING"}


def res(kind: str, name: str, project: str, region: str = "us-central1", labels: dict | None = None,
        created_at: float | None = None, state: str = "ACTIVE") -> Resource:
    """Convenience constructor (tests and adapters)."""

    return Resource(kind, name, project, region, tuple(sorted((labels or {}).items())), created_at, state)


def campaign_labels(deployment_id: str, expires_at: int) -> dict[str, str]:
    return {PROJECT_LABEL: PROJECT_VALUE, DEPLOYMENT_LABEL: deployment_id, EXPIRES_LABEL: str(expires_at),
            "pdr_managed_by": "terraform-campaign"}


@dataclass
class Inventory:
    resources: list[Resource] = field(default_factory=list)
    listed: set[str] = field(default_factory=set)  # services listed successfully
    failed: dict[str, str] = field(default_factory=dict)  # service -> error

    @property
    def complete(self) -> bool:
        return not self.failed and set(AUDITED_SERVICES) <= self.listed

    def missing(self) -> list[str]:
        return sorted(set(AUDITED_SERVICES) - self.listed) + sorted(self.failed)


def full(resources: list[Resource]) -> Inventory:
    """An inventory in which every audited service was listed (tests)."""

    return Inventory(list(resources), set(AUDITED_SERVICES), {})
