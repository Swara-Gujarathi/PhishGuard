"""API integration tests for PHISHGUARD Phase 4 Flask backend."""

from contextlib import closing
import gc
import os
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import patch

import app as app_module
import config
from modules import database


class TestPhishGuardAPI(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.test_db_path = os.path.join(self.temp_dir.name, "test_api_phishguard.db")

        self.orig_config_db = config.DATABASE_PATH
        self.orig_module_db = database.config.DATABASE_PATH

        config.DATABASE_PATH = self.test_db_path
        database.config.DATABASE_PATH = self.test_db_path
        database.init_db(self.test_db_path)

        self.flask_app = app_module.create_app(db_path=self.test_db_path)
        self.flask_app.config["TESTING"] = True
        self.client = self.flask_app.test_client()

    def tearDown(self) -> None:
        config.DATABASE_PATH = self.orig_config_db
        database.config.DATABASE_PATH = self.orig_module_db

        gc.collect()
        for attempt in range(5):
            try:
                self.temp_dir.cleanup()
                break
            except PermissionError:
                if attempt == 4:
                    raise
                time.sleep(0.05)

    def test_app_starts_and_history_empty(self) -> None:
        resp = self.client.get("/api/history")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["count"], 0)
        self.assertEqual(data["scans"], [])

    def test_post_scan_valid_url(self) -> None:
        resp = self.client.post(
            "/api/scan",
            json={"url": "http://192.168.1.10/login-verify@evil.xyz"},
        )
        self.assertEqual(resp.status_code, 201)
        data = resp.get_json()

        self.assertIn("scan_id", data)
        self.assertEqual(data["url"], "http://192.168.1.10/login-verify@evil.xyz")
        self.assertGreaterEqual(data["risk_score"], 0)
        self.assertLessEqual(data["risk_score"], 100)
        self.assertEqual(data["risk_level"], "High Risk")
        self.assertIsInstance(data["findings"], list)
        self.assertGreater(len(data["findings"]), 0)
        self.assertIsInstance(data["recommendations"], list)
        self.assertGreater(len(data["recommendations"]), 0)
        self.assertIsNotNone(data["scanned_at"])

    def test_post_scan_empty_url(self) -> None:
        resp = self.client.post("/api/scan", json={"url": "   "})
        self.assertEqual(resp.status_code, 400)
        data = resp.get_json()
        self.assertIn("error", data)

    def test_post_scan_missing_url_field(self) -> None:
        resp = self.client.post("/api/scan", json={})
        self.assertEqual(resp.status_code, 400)
        self.assertIn("error", resp.get_json())

    def test_post_scan_invalid_json(self) -> None:
        resp = self.client.post(
            "/api/scan",
            data="{not valid json",
            content_type="application/json",
        )
        self.assertEqual(resp.status_code, 400)
        self.assertIn("error", resp.get_json())

    def test_post_scan_rejects_unsupported_scheme(self) -> None:
        resp = self.client.post("/api/scan", json={"url": "javascript:alert(1)"})
        self.assertEqual(resp.status_code, 400)
        data = resp.get_json()
        self.assertIn("Unsupported URL scheme", data["error"])

    def test_post_scan_rejects_excessively_long_url(self) -> None:
        long_url = "https://example.com/" + ("a" * (app_module.MAX_URL_LENGTH + 10))
        resp = self.client.post("/api/scan", json={"url": long_url})
        self.assertEqual(resp.status_code, 400)
        self.assertIn("maximum allowed length", resp.get_json()["error"])

    def test_get_history_newest_first(self) -> None:
        r1 = self.client.post("/api/scan", json={"url": "https://www.google.com"})
        r2 = self.client.post("/api/scan", json={"url": "http://evil.xyz/login-verify"})
        self.assertEqual(r1.status_code, 201)
        self.assertEqual(r2.status_code, 201)

        hist_resp = self.client.get("/api/history")
        self.assertEqual(hist_resp.status_code, 200)
        scans = hist_resp.get_json()["scans"]
        self.assertEqual(len(scans), 2)
        self.assertEqual(scans[0]["id"], r2.get_json()["scan_id"])
        self.assertEqual(scans[1]["id"], r1.get_json()["scan_id"])

    def test_get_history_by_id_and_nonexistent(self) -> None:
        create_resp = self.client.post("/api/scan", json={"url": "http://evil.xyz/login-verify"})
        scan_id = create_resp.get_json()["scan_id"]

        resp = self.client.get(f"/api/history/{scan_id}")
        self.assertEqual(resp.status_code, 200)
        scan = resp.get_json()["scan"]
        self.assertEqual(scan["id"], scan_id)
        self.assertIsInstance(scan["findings"], list)
        self.assertGreater(len(scan["findings"]), 0)

        missing_resp = self.client.get("/api/history/999999")
        self.assertEqual(missing_resp.status_code, 404)

    def test_delete_existing_scan_cascades_findings_and_404_on_missing(self) -> None:
        create_resp = self.client.post(
            "/api/scan",
            json={"url": "http://192.168.1.10/login-verify@evil.xyz"},
        )
        scan_id = create_resp.get_json()["scan_id"]

        del_resp = self.client.delete(f"/api/history/{scan_id}")
        self.assertEqual(del_resp.status_code, 200)
        self.assertTrue(del_resp.get_json()["deleted"])

        # Confirm scan is gone
        self.assertEqual(self.client.get(f"/api/history/{scan_id}").status_code, 404)

        # Confirm cascaded findings are removed in SQLite
        with closing(sqlite3.connect(self.test_db_path)) as conn:
            count = conn.execute(
                "SELECT COUNT(*) FROM scan_findings WHERE scan_id = ?",
                (scan_id,),
            ).fetchone()[0]
            self.assertEqual(count, 0)

        # Deleting again returns 404
        del_again = self.client.delete(f"/api/history/{scan_id}")
        self.assertEqual(del_again.status_code, 404)

    def test_db_failure_does_not_leak_internal_details(self) -> None:
        with patch.object(database, "get_all_scans", side_effect=RuntimeError("secret /path/db")):
            resp = self.client.get("/api/history")
            self.assertEqual(resp.status_code, 500)
            body = resp.get_json()
            self.assertNotIn("secret", body["error"])
            self.assertNotIn("/path/db", body["error"])


if __name__ == "__main__":
    unittest.main()