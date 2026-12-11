"""tools/checks/check_terraform.py: every rule fires on a planted example; the repository passes."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.checks import check_terraform as ct  # noqa: E402


class RuleTest(unittest.TestCase):
    PLANTED = {
        "T1": 'resource "google_service_account_key" "k" {}',
        "T1 hmac": 'resource "google_storage_hmac_key" "k" {}',
        "T1 authoritative": 'resource "google_project_iam_binding" "b" {}',
        "T1 nat": 'resource "google_compute_router_nat" "n" {}',
        "T1 org": 'resource "google_organization_policy" "p" {}',
        "T2 member": 'member = "allUsers"',
        "T2 user": 'member = "user:someone@example.com"',
        "T2 role": 'role = "roles/editor"',
        "T3": 'region = "us-east1"',
        "T3 zone": 'zone = "europe-west1-b"',
        "T4 sql": "ipv4_enabled = true",
        "T4 egress": 'egress = "ALL_TRAFFIC"',
        "T4 ingress": 'ingress = "INGRESS_TRAFFIC_ALL"',
        "T5": 'image = "example.invalid/pdr/x:latest"',
        "T6": 'required_version = ">= 1.5"',
        "T6 provider": '      source  = "hashicorp/google"\n      version = "~> 8.0"',
        "T7": 'backend "gcs" {\n  bucket = "b"\n}',
        "T7 other": 'backend "s3" {}',
        "T8": 'provider "google" {\n  credentials = file("k.json")\n}',
    }

    def test_every_rule_fires(self):
        for name, text in self.PLANTED.items():
            with self.subTest(rule=name):
                found = ct.findings_for("x.tf", text)
                self.assertTrue(any(f" {name.split()[0]} " in f for f in found), found)

    def test_comments_and_allowed_forms_pass(self):
        text = ('# role = "roles/editor" in a comment\n'
                'region = "us-central1"\nzone = "us-central1-a"\n'
                'resource "google_project_iam_member_remove" "r" {\n  role = "roles/editor"\n}\n'
                'image = var.image\nsecret_key_ref {\n  version = "latest"\n}\n'
                'required_version = "= 1.17.3"\nsource  = "hashicorp/google"\nversion = "= 8.12.0"\n'
                'backend "gcs" {}\n')
        self.assertEqual(ct.findings_for("x.tf", text), [])

    def test_repository_passes(self):
        self.assertEqual(ct.main(), 0)


if __name__ == "__main__":
    unittest.main()
