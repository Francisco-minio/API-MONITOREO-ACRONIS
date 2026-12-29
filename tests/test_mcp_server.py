import json
import unittest
from unittest.mock import MagicMock, patch

from mcp_server import acronis_mcp


class TestAcronisMCP(unittest.TestCase):
    def test_filter_machines(self):
        sample = [
            {
                "vm_id": "1",
                "name": "VM-KW-WEB",
                "tenant_id": "t1",
                "tenant_name": "BACKUPCODE",
                "resource_type": "vm",
                "protection_status": "warning",
                "protection_plan": "Plan Proxmox",
            },
            {
                "vm_id": "2",
                "name": "SRV-SIN-PLAN",
                "tenant_id": "t2",
                "tenant_name": "CLIENTE2",
                "resource_type": "machine",
                "protection_status": "idle",
                "protection_plan": "Sin Plan",
            },
        ]

        no_plan = acronis_mcp.filter_machines(sample, without_plan=True)
        self.assertEqual(len(no_plan), 1)
        self.assertEqual(no_plan[0]["vm_id"], "2")

        by_type = acronis_mcp.filter_machines(sample, resource_type="vm", search="kw")
        self.assertEqual(len(by_type), 1)
        self.assertEqual(by_type[0]["name"], "VM-KW-WEB")

    def test_api_call_attaches_bearer_token(self):
        mock_resp = MagicMock()
        mock_resp.read.return_value = json.dumps({"ok": True, "data": []}).encode("utf-8")
        mock_resp.__enter__.return_value = mock_resp

        with patch.object(acronis_mcp, "API_AUTH_TOKEN", "secret-123"), \
             patch("urllib.request.urlopen", return_value=mock_resp) as mock_open:
            res = acronis_mcp._api_call("GET", "/api/machines", params={"limit": 10})
            self.assertTrue(res["ok"])
            req = mock_open.call_args[0][0]
            self.assertEqual(req.get_header("Authorization"), "Bearer secret-123")
            self.assertIn("limit=10", req.full_url)


if __name__ == "__main__":
    unittest.main()
