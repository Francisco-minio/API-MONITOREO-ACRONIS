import os
import tempfile
import unittest

_TMP_DIR = tempfile.mkdtemp()
os.environ["DATA_DIR"] = _TMP_DIR
os.environ["DB_PATH"] = os.path.join(_TMP_DIR, "test_routing.db")

import acronis_db as db
import notification_catalog as catalog


class TestCatalogAndRouting(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        db.init_db()

    def test_native_type_mapping(self):
        self.assertEqual(catalog.map_native_type("antimalware.ransomware_detected"), "ACRONIS_RANSOMWARE")
        self.assertEqual(catalog.map_native_type("TotalProtectDeniedCategoryURLDetected"), "ACRONIS_WEB_THREAT")
        self.assertEqual(catalog.map_native_type("backup.failed"), "ACRONIS_BACKUP_FAILED")

    def test_destination_crud_and_security_alert_lifecycle(self):
        dest = db.create_destination({
            "name": "NOC Telegram",
            "channel_type": "telegram",
            "enabled": True,
            "config": {"chat_id": "-100123"},
            "severities": ["critical", "resolved"],
            "alert_types": ["BACKUP_LAST_RUN_FAILED"],
            "tenant_ids": ["t-1"],
        })
        self.assertIsNotNone(dest.get("id"))
        fetched = db.get_destination(dest["id"])
        self.assertEqual(fetched["name"], "NOC Telegram")
        self.assertEqual(fetched["alert_types"], ["BACKUP_LAST_RUN_FAILED"])

        db.upsert_security_alert({
            "alert_id": "sec-1",
            "type": "antimalware.ransomware_detected",
            "category": "ransomware",
            "severity": "critical",
            "tenant_id": "t-1",
            "tenant_name": "Cliente 1",
            "resource_id": "vm-1",
            "resource_name": "SRV-1",
            "title": "Ransomware test",
            "details": "Test",
            "raw_json": {"id": "sec-1"},
            "status": "active",
            "last_seen": "2026-12-28T12:00:00Z",
        })
        active = db.get_security_alerts(status="active")
        self.assertTrue(any(a["alert_id"] == "sec-1" for a in active))

        db.resolve_security_alert("sec-1", now_iso="2026-12-28T12:10:00Z")
        active_after = db.get_security_alerts(status="active")
        self.assertFalse(any(a["alert_id"] == "sec-1" for a in active_after))


if __name__ == "__main__":
    unittest.main()
