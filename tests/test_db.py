import os
import tempfile
import unittest

# Configure isolated temporary DB before importing acronis_db
_TMP_DIR = tempfile.mkdtemp()
os.environ["DATA_DIR"] = _TMP_DIR
os.environ["DB_PATH"] = os.path.join(_TMP_DIR, "test_monitor.db")

import acronis_db as db
import notification_catalog as catalog


class TestAcronisDB(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        db.init_db()

    def test_wal_and_busy_timeout(self):
        with db.get_conn() as conn:
            bt = conn.execute("PRAGMA busy_timeout").fetchone()[0]
            jm = conn.execute("PRAGMA journal_mode").fetchone()[0]
        self.assertEqual(bt, 10000)
        self.assertEqual(jm.lower(), "wal")

    def test_upsert_machine_utf8_and_last_backup_run(self):
        vm = {
            "vm_id": "vm-utf8",
            "name": "SRV-UTF8",
            "tenant_id": "t-1",
            "tenant_name": "Cliente 1",
            "agent_version": "v26.11",
            "protection_plan": "Plan 1",
            "protection_status": "idle",
            "cyberfit_score": 750,
            "last_backup_success": "2026-12-27T04:00:00Z",
            "last_backup_run": "2026-12-28T04:00:00Z",
            "next_backup": "2026-12-29T04:00:00Z",
            "backup_size_gb": 12.5,
            "alerts": ["WARNING: Último backup atrasado (>25h)"],
        }
        changes = db.upsert_machine(vm, "2026-12-28T12:00:00Z")
        self.assertTrue(len(changes) > 0)

        rows = [m for m in db.get_all_machines() if m["vm_id"] == "vm-utf8"]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["last_backup_run"], "2026-12-28T04:00:00Z")
        # ensure_ascii=False keeps literal 'Último' instead of '\u00daltimo'
        self.assertIn("Último", rows[0]["alerts"][0])
        with db.get_conn() as conn:
            raw_alerts = conn.execute("SELECT alerts FROM machines WHERE vm_id = 'vm-utf8'").fetchone()[0]
        self.assertIn("Último", raw_alerts)
        self.assertNotIn("\\u00da", raw_alerts)

    def test_has_recent_backup_execution(self):
        db.insert_backup_execution({
            "activity_id": "act-real-100",
            "vm_id": "vm-exec-1",
            "vm_name": "SRV-EXEC",
            "start_time": "2026-12-27T04:05:00Z",
            "end_time": "2026-12-27T04:10:00Z",
            "result": "success",
        })
        self.assertTrue(db.has_recent_backup_execution("vm-exec-1", "2026-12-27T04:00:00Z"))
        self.assertFalse(db.has_recent_backup_execution("vm-exec-1", "2026-12-25T04:00:00Z"))

    def test_catalog_contains_last_run_failed(self):
        self.assertIn("BACKUP_LAST_RUN_FAILED", catalog.ALERT_TYPE_KEYS)

    def test_prune_old_records(self):
        with db.get_conn() as conn:
            conn.execute(
                "INSERT INTO history (vm_id, vm_name, tenant_name, timestamp, field_changed, old_value, new_value, severity) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                ("vm-old", "OLD", "T", "2020-01-01T00:00:00+00:00", "status", "ok", "warning", "warning")
            )
            conn.execute(
                "INSERT INTO history (vm_id, vm_name, tenant_name, timestamp, field_changed, old_value, new_value, severity) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                ("vm-new", "NEW", "T", "2099-01-01T00:00:00+00:00", "status", "ok", "warning", "warning")
            )
        res = db.prune_old_records(retention_days=30)
        self.assertGreaterEqual(res["history"], 1)
        with db.get_conn() as conn:
            rem = conn.execute("SELECT COUNT(*) FROM history WHERE vm_id = 'vm-new'").fetchone()[0]
        self.assertEqual(rem, 1)

    def test_backup_alerts_separated_from_security_and_mapped_by_resource(self):
        db.upsert_security_alert({
            "alert_id": "bkp-err-1",
            "type": "BackupFailed",
            "category": "backup",
            "severity": "critical",
            "tenant_id": "t-1",
            "tenant_name": "Cliente 1",
            "resource_id": "vm-qmp-1",
            "resource_name": "INTE-VM-SQLPLANTA-1",
            "title": "INTE-VM-SQLPLANTA-1 - BackupFailed",
            "details": "[VM Backups] Timeout comando QMP",
            "status": "active",
            "last_seen": "2026-12-29T10:00:00Z",
        })
        sec_alerts = db.get_security_alerts(status="active")
        self.assertFalse(any(a["alert_id"] == "bkp-err-1" for a in sec_alerts))

        by_id, by_name = db.get_active_backup_alerts_by_resource()
        self.assertIn("vm-qmp-1", by_id)
        self.assertIn("inte-vm-sqlplanta-1", by_name)
        self.assertEqual(by_id["vm-qmp-1"][0]["details"], "[VM Backups] Timeout comando QMP")

    def test_vault_metrics_and_tenant_licenses(self):
        db.upsert_machine({
            "vm_id": "vm-vault-1", "name": "SRV-VAULT", "tenant_id": "t-v", "tenant_name": "V",
            "agent_version": "v26", "protection_plan": "Plan", "protection_status": "idle",
            "cyberfit_score": 700, "alerts": []
        }, "2026-12-31T10:00:00Z")
        updated = db.update_machine_vault_metrics([{
            "resource_id": "vm-vault-1",
            "resource_name": "SRV-VAULT",
            "recovery_points_count": 14,
            "archive_size_bytes": 1073741824,
            "oldest_recovery_point": "2026-12-01T00:00:00Z",
            "latest_recovery_point": "2026-12-31T00:00:00Z",
        }])
        self.assertEqual(updated, 1)
        m = [x for x in db.get_all_machines() if x["vm_id"] == "vm-vault-1"][0]
        self.assertEqual(m["recovery_points_count"], 14)

        db.upsert_tenant_storage({
            "tenant_id": "t-lic-1",
            "tenant_name": "Cliente Lic",
            "tenant_status": "active",
            "licenses_used": 5,
            "licenses_json": {"vms": 3, "servers": 2},
        })
        ts = [t for t in db.get_all_tenant_storages() if t["tenant_id"] == "t-lic-1"][0]
        self.assertEqual(ts["licenses_used"], 5)
        self.assertEqual(ts["tenant_status"], "active")


if __name__ == "__main__":
    unittest.main()
