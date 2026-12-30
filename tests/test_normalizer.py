import unittest
from datetime import datetime, timezone

import acronis_normalizer as norm


class TestAcronisNormalizer(unittest.TestCase):
    def test_parse_iso_nanoseconds(self):
        dt = norm.parse_iso("2026-12-26T01:58:02.012315024Z")
        self.assertIsNotNone(dt)
        self.assertEqual(dt.year, 2026)
        self.assertEqual(dt.month, 12)
        self.assertEqual(dt.day, 26)
        self.assertEqual(dt.hour, 1)
        self.assertEqual(dt.minute, 58)

    def test_classify_activity_result(self):
        self.assertIsNone(norm.classify_activity_result("running"))
        self.assertIsNone(norm.classify_activity_result("started"))
        self.assertIsNone(norm.classify_activity_result("enqueued"))
        self.assertIsNone(norm.classify_activity_result("weird_state"))
        self.assertEqual(norm.classify_activity_result("completed", "ok"), "success")
        self.assertEqual(norm.classify_activity_result("failed", ""), "failed")
        self.assertEqual(norm.classify_activity_result("completed", "error"), "failed")
        self.assertEqual(norm.classify_activity_result("completed_with_warnings", ""), "warning")
        self.assertEqual(norm.classify_activity_result("canceled", ""), "canceled")

    def test_normalize_vm_multiple_policies_and_failed_last_run(self):
        now = datetime(2026, 12, 28, 12, 0, 0, tzinfo=timezone.utc)
        item = {
            "context": {
                "id": "vm-1",
                "name": "VM-KW-WEB",
                "tenant_id": "t-1",
                "tenant_name": "BACKUPCODE",
                "attributes": [
                    {"kvs": [{"key": "cyberfit_score", "value": 0}, {"key": "version", "value": "26.11.43641"}]}
                ],
            },
            "aggregate": {"status": "idle", "names": ["Plan Proxmox"]},
            "policies": [
                {
                    "type": "policy.backup.machine",
                    "last_success_run": "2026-12-27T20:00:00Z",
                    "last_run": "2026-12-27T20:00:00Z",
                    "next_run": "2026-12-28T20:00:00Z",
                },
                {
                    "type": "policy.backup.sql",
                    "last_success_run": "2026-12-27T22:00:00Z",
                    "last_run": "2026-12-28T04:00:00Z",
                    "next_run": "2026-12-28T22:00:00Z",
                },
            ],
        }

        vm = norm.normalize_vm(item, cyberfit_threshold=500, now=now)
        self.assertEqual(vm["last_backup_success"], "2026-12-27T22:00:00Z")
        self.assertEqual(vm["last_backup_run"], "2026-12-28T04:00:00Z")
        self.assertEqual(vm["agent_version"], "v26.11.43641")
        # CyberFit = 0 (hypervisor VM) should not generate a false-positive CyberFit alert
        self.assertFalse(any("CyberFit" in a for a in vm["alerts"]))
        # Failed last_run on policy.backup.sql should trigger a CRITICAL alert
        self.assertTrue(any("Último intento de respaldo falló" in a for a in vm["alerts"]))

    def test_normalize_vm_cyberfit_low_when_positive(self):
        now = datetime(2026, 12, 28, 12, 0, 0, tzinfo=timezone.utc)
        item = {
            "context": {
                "id": "vm-2",
                "name": "SRV-APP",
                "tenant_id": "t-1",
                "attributes": [{"kvs": [{"key": "cyberfit_score", "value": 320}]}],
            },
            "aggregate": {"status": "idle", "names": ["Plan 1"]},
            "policies": [
                {
                    "type": "policy.backup.machine",
                    "last_success_run": "2026-12-28T10:00:00Z",
                    "last_run": "2026-12-28T10:00:00Z",
                    "next_run": "2026-12-29T10:00:00Z",
                }
            ],
        }
        vm = norm.normalize_vm(item, cyberfit_threshold=500, now=now)
        self.assertTrue(any("CyberFit Score bajo (320/500)" in a for a in vm["alerts"]))

    def test_normalize_vm_respects_multiday_schedule_no_false_alert(self):
        now = datetime(2026, 12, 28, 12, 0, 0, tzinfo=timezone.utc)
        item = {
            "context": {"id": "vm-3", "name": "SRV-WEEKLY", "tenant_id": "t-1"},
            "aggregate": {"status": "idle", "names": ["Plan Cada 4 Dias"]},
            "policies": [
                {
                    "type": "policy.backup.machine",
                    "last_success_run": "2026-12-26T10:00:00Z",  # 50h ago
                    "last_run": "2026-12-26T10:00:00Z",
                    "next_run": "2026-12-30T10:00:00Z",          # 2 days in the future
                }
            ],
        }
        vm = norm.normalize_vm(item, cyberfit_threshold=500, now=now)
        self.assertEqual(vm["alerts"], [])

    def test_resource_type_classification_skips_cyberfit_for_db_and_m365(self):
        now = datetime(2026, 12, 28, 12, 0, 0, tzinfo=timezone.utc)
        db_item = {
            "context": {
                "id": "db-1",
                "name": "mssql://sqlexpress/db_bodega",
                "type": "resource.database",
                "tenant_id": "t-1",
                "attributes": [{"kvs": [{"key": "cyberfit_score", "value": 100}]}],
            },
            "aggregate": {"status": "idle", "names": ["SQL Plan"]},
            "policies": [
                {
                    "type": "policy.backup.database",
                    "last_success_run": "2026-12-28T10:00:00Z",
                    "last_run": "2026-12-28T10:00:00Z",
                    "next_run": "2026-12-29T10:00:00Z",
                }
            ],
        }
        vm = norm.normalize_vm(db_item, cyberfit_threshold=500, now=now)
        self.assertEqual(vm["resource_type"], "database")
        self.assertEqual(vm["alerts"], [])

        m365_item = {
            "context": {"id": "o365-1", "name": "user@empresa.cl", "type": "resource.o365_mailbox", "tenant_id": "t-1"},
            "aggregate": {"status": "idle", "names": ["M365 Plan"]},
            "policies": [
                {
                    "type": "policy.backup.o365",
                    "last_success_run": "2026-12-28T10:00:00Z",
                    "last_run": "2026-12-28T10:00:00Z",
                    "next_run": "2026-12-29T10:00:00Z",
                }
            ],
        }
        vm2 = norm.normalize_vm(m365_item, cyberfit_threshold=500, now=now)
        self.assertEqual(vm2["resource_type"], "cloud_app")

    def test_format_acronis_error_code(self):
        self.assertIn("Proxmox", norm.format_acronis_error_code("ProxmoxQmpCommandTimeout"))
        self.assertEqual(norm.format_acronis_error_code("Custom message"), "Custom message")


if __name__ == "__main__":
    unittest.main()
