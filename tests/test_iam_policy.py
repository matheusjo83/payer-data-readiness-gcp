"""IAM policy model: invariants, simulated negative permission tests and mutation tests
(backlog 0.2-04). Level S evidence only: the simulator shows the model is consistent with its
expectations; real 403s are level A (gate G-08)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.iam import check_policy, model  # noqa: E402

BASE = model.load()


def mutated(fn):
    p = model.clone(BASE)
    fn(p)
    return check_policy.findings(p)


def role(p, name):
    return p["custom_roles"][name]["permissions"]


def binding(p, member, role_name):
    return next(b for b in p["bindings"] if b["member"] == member and b["role"] == role_name)


class ModelTest(unittest.TestCase):
    def test_model_has_no_findings(self):
        self.assertEqual(check_policy.findings(BASE), [])

    def test_every_deny_expectation_is_denied(self):
        for member, perm, res in BASE["expectations"]["deny"]:
            with self.subTest(member=member, perm=perm, res=res):
                self.assertFalse(model.decide(BASE, member, perm, res).allowed)

    def test_every_allow_expectation_is_allowed(self):
        for member, perm, res in BASE["expectations"]["allow"]:
            with self.subTest(member=member, perm=perm, res=res):
                self.assertTrue(model.decide(BASE, member, perm, res).allowed)

    def test_campaign_identities_cannot_touch_any_control_mechanism(self):
        """No deploy/run/cleanup permission on the watchdog job, scheduler, IAM, WIF or registry."""
        control_targets = [
            ({"project": "control", "type": "run_job", "name": "watchdog"}, ["run.jobs.update", "run.jobs.delete", "run.jobs.run"]),
            ({"project": "control", "type": "scheduler_job", "name": "watchdog"}, ["cloudscheduler.jobs.pause", "cloudscheduler.jobs.delete", "cloudscheduler.jobs.update"]),
            ({"project": "control", "type": "project"}, ["resourcemanager.projects.setIamPolicy", "iam.workloadIdentityPoolProviders.update", "iam.roles.update", "serviceusage.services.disable"]),
            ({"project": "campaign", "type": "project"}, ["resourcemanager.projects.setIamPolicy", "serviceusage.services.disable", "iam.roles.update"]),
            ({"project": "control", "type": "artifact_repository", "name": "images"}, ["artifactregistry.repositories.delete"]),
        ]
        for member in check_policy.CAMPAIGN_IDENTITIES:
            for res, perms in control_targets:
                for perm in perms:
                    with self.subTest(member=member, perm=perm):
                        self.assertFalse(model.decide(BASE, member, perm, res).allowed)

    def test_no_identity_can_create_keys(self):
        for sa in BASE["service_accounts"]:
            for target in BASE["service_accounts"]:
                res = {"project": BASE["service_accounts"][target]["project"], "type": "service_account", "name": target}
                for perm in ("iam.serviceAccountKeys.create", "storage.hmacKeys.create", "iam.serviceAccounts.getAccessToken"):
                    with self.subTest(sa=sa, target=target, perm=perm):
                        self.assertFalse(model.decide(BASE, sa, perm, res).allowed)

    def test_prefix_condition_never_satisfied_at_bucket_level(self):
        self.assertFalse(model.decide(BASE, "pdr-deploy", "storage.objects.create",
                                      {"project": "control", "type": "bucket", "bucket": "state"}).allowed)


class MutationTest(unittest.TestCase):
    """Each guardrail must be detected when broken (>= 1 mutation per guardrail)."""

    MUTATIONS = {
        "G1 editor to deploy": lambda p: p["bindings"].append(
            {"member": "pdr-deploy", "role": "roles/editor", "scope": {"type": "project", "project": "campaign"}}),
        "G1 token creator": lambda p: p["bindings"].append(
            {"member": "pdr-run", "role": "roles/iam.serviceAccountTokenCreator", "scope": {"type": "project", "project": "control"}}),
        "G2 setIamPolicy in deployer": lambda p: role(p, "pdrCampaignDeployer").append("resourcemanager.projects.setIamPolicy"),
        "G2 key creation in auditor": lambda p: role(p, "pdrControlAuditor").append("iam.serviceAccountKeys.create"),
        "G2 disable APIs in deployer": lambda p: role(p, "pdrCampaignDeployer").append("serviceusage.services.disable"),
        "G2 scheduler pause in watchdog": lambda p: role(p, "pdrCampaignWatchdog").append("cloudscheduler.jobs.pause"),
        "G2 HMAC key in runtime": lambda p: role(p, "pdrCampaignJobRuntime").append("storage.hmacKeys.create"),
        "G3 cleanup role on control project": lambda p: p["bindings"].append(
            {"member": "pdr-cleanup", "role": "custom:pdrControlAuditor", "scope": {"type": "project", "project": "control"}}),
        "G3 run triggers watchdog": lambda p: p["bindings"].append(
            {"member": "pdr-run", "role": "custom:pdrWatchdogTrigger", "scope": {"type": "run_job", "job": "watchdog"}}),
        "G3/G4 deploy state binding without prefix": lambda p: binding(p, "pdr-deploy", "custom:pdrStateObjectUser").pop("prefixes"),
        "G4 deploy reaches guardrails state": lambda p: binding(p, "pdr-deploy", "custom:pdrStateObjectUser")["prefixes"].append("guardrails/"),
        "G4 evidence overwritable": lambda p: role(p, "pdrEvidenceCreator").append("storage.objects.delete"),
        "G4 watchdog reaches bootstrap": lambda p: binding(p, "pdr-watchdog", "custom:pdrStateObjectUser")["prefixes"].append("bootstrap/"),
        "G5 deploy acts as watchdog": lambda p: p["bindings"].append(
            {"member": "pdr-deploy", "role": "roles/iam.serviceAccountUser", "scope": {"type": "service_account", "service_account": "pdr-watchdog"}}),
        "G5 run acts as runtime": lambda p: p["bindings"].append(
            {"member": "pdr-run", "role": "roles/iam.serviceAccountUser", "scope": {"type": "service_account", "service_account": "pdr-job-runtime"}}),
        "G5 actAs project-wide": lambda p: p["bindings"].append(
            {"member": "pdr-deploy", "role": "roles/iam.serviceAccountUser", "scope": {"type": "project", "project": "campaign"}}),
        "G6 watchdog trusted by GitHub": lambda p: p["github"]["environments"].update(
            {"gcp-watchdog": {"service_account": "pdr-watchdog", "workflows": ["watchdog.yml"]}}),
        "G6 one SA two environments": lambda p: p["github"]["environments"].update(
            {"gcp-campaign-2": {"service_account": "pdr-deploy", "workflows": ["campaign.yml"]}}),
        "G6 runtime trusted by GitHub": lambda p: p["github"]["environments"].update(
            {"gcp-x": {"service_account": "pdr-job-runtime", "workflows": ["x.yml"]}}),
        "G6 branch other than main": lambda p: p["github"].update(ref="refs/heads/dev"),
        "G6 workflow path instead of name": lambda p: p["github"]["environments"]["gcp-campaign"].update(
            workflows=["../other/campaign.yml"]),
        "G7 runtime deletes instances": lambda p: role(p, "pdrCampaignJobRuntime").append("cloudsql.instances.delete"),
        "G8 custom role granted in the wrong project": lambda p: p["bindings"].append(
            {"member": "pdr-audit", "role": "custom:pdrCampaignAuditor", "scope": {"type": "project", "project": "control"}}),
        "G8 unknown predefined role": lambda p: p["bindings"].append(
            {"member": "pdr-audit", "role": "roles/run.viewer", "scope": {"type": "project", "project": "campaign"}}),
        "G8 unused custom role": lambda p: p["custom_roles"].update(
            {"pdrUnused": {"project": "campaign", "title": "x", "permissions": ["run.jobs.get"]}}),
        "G9 public member": lambda p: p["bindings"].append(
            {"member": "allUsers", "role": "custom:pdrObjectReader", "scope": {"type": "bucket", "bucket": "evidence"}}),
        "G10 run can write leases": lambda p: p["bindings"].append(
            {"member": "pdr-run", "role": "custom:pdrLeaseHolder", "scope": {"type": "firestore_database", "project": "control", "database": "leases"}}),
        "G3 GCS lease prefix back on the state bucket": lambda p: p["bindings"].append(
            {"member": "pdr-run", "role": "custom:pdrStateObjectUser", "scope": {"type": "bucket", "bucket": "state"}, "prefixes": ["leases/"]}),
        "G11 holder can delete the lease": lambda p: role(p, "pdrLeaseHolder").append("datastore.entities.delete"),
        "G11 genesis overwritable": lambda p: role(p, "pdrLeaseGenesisCreator").append("storage.objects.delete"),
        "G11 campaign identity administers the lease database": lambda p: p["bindings"].append(
            {"member": "pdr-deploy", "role": "custom:pdrCampaignAuditor", "scope": {"type": "firestore_database", "project": "control", "database": "leases"}}),
        "G11 lease deletable project-wide": lambda p: p["bindings"].append(
            {"member": "pdr-audit", "role": "custom:pdrLeaseRecovery", "scope": {"type": "project", "project": "control"}}) or role(p, "pdrLeaseRecovery").append("datastore.entities.delete"),
        "G10 watchdog deletes buckets": lambda p: role(p, "pdrCampaignWatchdog").append("storage.buckets.delete"),
        "G10 cleanup loses Cloud SQL delete": lambda p: role(p, "pdrCampaignCleaner").remove("cloudsql.instances.delete"),
    }

    def test_every_mutation_is_detected(self):
        for name, fn in self.MUTATIONS.items():
            with self.subTest(mutation=name):
                found = mutated(fn)
                self.assertTrue(found, f"mutation not detected: {name}")
                guard = name.split()[0].split("/")[0]
                self.assertTrue(any(f.startswith(guard) for f in found), f"{name}: found {found}")

    def test_every_guardrail_has_a_mutation(self):
        guards = {n.split()[0].split("/")[0] for n in self.MUTATIONS}
        self.assertEqual(guards, {f"G{i}" for i in range(1, 12)})


if __name__ == "__main__":
    unittest.main()
