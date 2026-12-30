"""Unit tests for PHISHGUARD Phase 3 SQLite database layer."""

from contextlib import closing
import gc
import os
import sqlite3
import tempfile
import time
import unittest

from modules import database
from modules.explainer import build_explanation
from modules.feature_extractor import extract_url_features
from modules.risk_engine import evaluate_risk


class TestDatabaseLayer(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.temp_dir.name, "test_phishguard.db")
        database.init_db(self.db_path)

    def tearDown(self) -> None:
        # Force collection of any unreferenced SQLite objects before removing temp files on Windows.
        gc.collect()
        for attempt in range(5):
            try:
                self.temp_dir.cleanup()
                break
            except PermissionError:
                if attempt == 4:
                    raise
                time.sleep(0.05)

    def test_database_and_tables_created(self) -> None:
        self.assertTrue(os.path.exists(self.db_path))

        with closing(sqlite3.connect(self.db_path)) as conn:
            tables = {
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table'"
                ).fetchall()
            }
            self.assertIn("scans", tables)
            self.assertIn("scan_findings", tables)

    def test_save_scan_and_findings_with_correct_scan_id(self) -> None:
        extracted = extract_url_features("http://evil.xyz/login-verify")
        self.assertTrue(extracted["is_valid"])

        risk = evaluate_risk(extracted["features"])
        explanation = build_explanation(risk["findings"], risk["risk_level"])

        scan_id = database.save_scan(
            url=extracted["normalized_url"],
            risk_score=risk["risk_score"],
            risk_level=risk["risk_level"],
            findings=risk["findings"],
            explanation=explanation,
            source_type="URL",
            db_path=self.db_path,
        )

        self.assertGreater(scan_id, 0)

        saved = database.get_scan_by_id(scan_id, db_path=self.db_path)
        self.assertIsNotNone(saved)
        assert saved is not None
        self.assertEqual(saved["url"], "http://evil.xyz/login-verify")
        self.assertEqual(saved["source_type"], "URL")
        self.assertEqual(saved["risk_score"], risk["risk_score"])
        self.assertEqual(saved["risk_level"], risk["risk_level"])
        self.assertEqual(len(saved["findings"]), len(risk["findings"]))
        self.assertGreater(len(saved["findings"]), 0)

        for finding in saved["findings"]:
            self.assertEqual(finding["scan_id"], scan_id)
            self.assertTrue(finding["rule_name"])
            self.assertTrue(finding["explanation"])

    def test_get_all_scans_newest_first(self) -> None:
        id_first = database.save_scan(
            url="https://www.google.com",
            risk_score=0,
            risk_level="Low Risk",
            findings=[],
            source_type="URL",
            db_path=self.db_path,
        )
        id_second = database.save_scan(
            url="http://bit.ly/check-account",
            risk_score=18,
            risk_level="Low Risk",
            findings=[],
            source_type="QR",
            db_path=self.db_path,
        )

        history = database.get_all_scans(db_path=self.db_path)
        self.assertEqual(len(history), 2)
        self.assertEqual(history[0]["id"], id_second)
        self.assertEqual(history[1]["id"], id_first)

    def test_delete_scan_cascades_findings(self) -> None:
        extracted = extract_url_features("http://192.168.1.10/login-verify@evil.xyz")
        risk = evaluate_risk(extracted["features"])
        explanation = build_explanation(risk["findings"], risk["risk_level"])

        scan_id = database.save_scan(
            url=extracted["normalized_url"],
            risk_score=risk["risk_score"],
            risk_level=risk["risk_level"],
            findings=risk["findings"],
            explanation=explanation,
            source_type="URL",
            db_path=self.db_path,
        )

        deleted = database.delete_scan_by_id(scan_id, db_path=self.db_path)
        self.assertTrue(deleted)
        self.assertIsNone(database.get_scan_by_id(scan_id, db_path=self.db_path))

        with closing(sqlite3.connect(self.db_path)) as conn:
            remaining_findings = conn.execute(
                "SELECT COUNT(*) FROM scan_findings WHERE scan_id = ?",
                (scan_id,),
            ).fetchone()[0]
            self.assertEqual(remaining_findings, 0)

    def test_invalid_scan_ids_handled_safely(self) -> None:
        for invalid_id in (-1, 0, 999999, "abc", None, True):
            self.assertIsNone(database.get_scan_by_id(invalid_id, db_path=self.db_path))  # type: ignore[arg-type]
            self.assertFalse(database.delete_scan_by_id(invalid_id, db_path=self.db_path))  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()