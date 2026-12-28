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


if __name__ == "__main__":
    unittest.main()
