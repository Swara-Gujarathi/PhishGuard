"""Unit & API integration tests for PHISHGUARD Phase 6 QR scanning."""

from contextlib import closing
import gc
from io import BytesIO
import os
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import patch

from PIL import Image
import zxingcpp

import app as app_module
import config
from modules import database
from modules.qr_scanner import QRScanError, decode_qr_image_bytes


def _make_qr_png_bytes(payload):
    barcode = zxingcpp.create_barcode(
        payload,
        zxingcpp.BarcodeFormat.QRCode
    )

    qr_image = zxingcpp.write_barcode_to_image(
        barcode,
        scale=4
    )

    img = Image.fromarray(qr_image).convert("RGB")

    buffer = BytesIO()
    img.save(buffer, format="PNG")
    return buffer.getvalue()
    barcode = zxingcpp.create_barcode(
        payload,
        zxingcpp.BarcodeFormat.QRCode
    )

    qr_image = zxingcpp.write_barcode_to_image(
        barcode,
        scale=4
    )

    img = Image.fromarray(qr_image.to_array()).convert("RGB")

    buffer = BytesIO()
    img.save(buffer, format="PNG")
    return buffer.getvalue()

class TestQRScannerPhase6(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.test_db_path = os.path.join(self.temp_dir.name, "test_qr_phishguard.db")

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

    def test_valid_http_qr_scan_and_sqlite_source_type(self) -> None:
        png_bytes = _make_qr_png_bytes("http://evil.xyz/login-verify")
        resp = self.client.post(
            "/api/scan-qr",
            data={"image": (BytesIO(png_bytes), "test_http.png")},
            content_type="multipart/form-data",
        )
        self.assertEqual(resp.status_code, 201)
        data = resp.get_json()
        self.assertEqual(data["source_type"], "qr")
        self.assertEqual(data["extracted_url"], "http://evil.xyz/login-verify")
        self.assertEqual(data["url"], "http://evil.xyz/login-verify")
        self.assertIn("risk_score", data)
        self.assertIn("risk_level", data)

        with closing(sqlite3.connect(self.test_db_path)) as conn:
            row = conn.execute(
                "SELECT source_type, url FROM scans WHERE id = ?",
                (data["scan_id"],),
            ).fetchone()
            self.assertIsNotNone(row)
            self.assertEqual(row[0], "QR")
            self.assertEqual(row[1], "http://evil.xyz/login-verify")

    def test_valid_https_qr_scan(self) -> None:
        png_bytes = _make_qr_png_bytes("https://www.google.com")
        resp = self.client.post(
            "/api/scan-qr",
            data={"image": (BytesIO(png_bytes), "google.png")},
            content_type="multipart/form-data",
        )
        self.assertEqual(resp.status_code, 201)
        data = resp.get_json()
        self.assertEqual(data["source_type"], "qr")
        self.assertEqual(data["risk_level"], "Low Risk")

    def test_plain_text_qr_rejected(self) -> None:
        png_bytes = _make_qr_png_bytes("Hello world, not a URL")
        resp = self.client.post(
            "/api/scan-qr",
            data={"image": (BytesIO(png_bytes), "text_qr.png")},
            content_type="multipart/form-data",
        )
        self.assertEqual(resp.status_code, 400)
        self.assertIn("not a valid HTTP or HTTPS URL", resp.get_json()["error"])

    def test_invalid_image_rejected(self) -> None:
        resp = self.client.post(
            "/api/scan-qr",
            data={"image": (BytesIO(b"not-an-image-bytes"), "fake.png")},
            content_type="multipart/form-data",
        )
        self.assertEqual(resp.status_code, 400)

    def test_empty_upload_rejected(self) -> None:
        resp = self.client.post(
            "/api/scan-qr",
            data={"image": (BytesIO(b""), "empty.png")},
            content_type="multipart/form-data",
        )
        self.assertEqual(resp.status_code, 400)

    def test_unsupported_extension_rejected(self) -> None:
        png_bytes = _make_qr_png_bytes("https://example.com")
        resp = self.client.post(
            "/api/scan-qr",
            data={"image": (BytesIO(png_bytes), "qr.gif")},
            content_type="multipart/form-data",
        )
        self.assertEqual(resp.status_code, 400)

    def test_file_exceeding_5mb_rejected(self) -> None:
        oversized = b"\x00" * (config.MAX_QR_UPLOAD_BYTES + 1)
        resp = self.client.post(
            "/api/scan-qr",
            data={"image": (BytesIO(oversized), "huge.png")},
            content_type="multipart/form-data",
        )
        self.assertEqual(resp.status_code, 400)
        self.assertIn("5 MB", resp.get_json()["error"])

    def test_unreadable_qr_image_rejected(self) -> None:
        buf = BytesIO()
        Image.new("RGB", (200, 200), color="white").save(buf, format="PNG")
        resp = self.client.post(
            "/api/scan-qr",
            data={"image": (BytesIO(buf.getvalue()), "blank.png")},
            content_type="multipart/form-data",
        )
        self.assertEqual(resp.status_code, 400)

    def test_decoder_error_does_not_leak_exception(self) -> None:
        png_bytes = _make_qr_png_bytes("https://example.com")
        with patch.object(zxingcpp, "read_barcodes", side_effect=RuntimeError("secret /tmp/leak")):
            with self.assertRaises(QRScanError) as ctx:
                decode_qr_image_bytes(png_bytes, filename="qr.png")
            self.assertNotIn("secret", ctx.exception.message)

    def test_manual_url_scan_remains_unaffected(self) -> None:
        resp = self.client.post("/api/scan", json={"url": "https://www.google.com"})
        self.assertEqual(resp.status_code, 201)
        self.assertEqual(resp.get_json()["url"], "https://www.google.com")


if __name__ == "__main__":
    unittest.main()