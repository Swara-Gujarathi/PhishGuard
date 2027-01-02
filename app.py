"""Flask REST API backend for PHISHGUARD.

Exposes JSON endpoints for static URL phishing analysis and scan history
persistence. This application NEVER makes HTTP/HTTPS requests to submitted URLs.
"""

from __future__ import annotations

import logging
from typing import Any

from flask import Flask, jsonify, render_template, request
from werkzeug.exceptions import BadRequest

import config
from modules import database
from modules.explainer import build_explanation
from modules.feature_extractor import extract_url_features
from modules.risk_engine import evaluate_risk
from modules.qr_scanner import QRScanError, decode_qr_image_bytes

MAX_URL_LENGTH = 2048

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("phishguard.app")


def _active_db_path() -> str:
    """Resolve the active SQLite database path dynamically for test isolation."""
    return getattr(database.config, "DATABASE_PATH", config.DATABASE_PATH)


def create_app(db_path: str | None = None) -> Flask:
    """Application factory for PHISHGUARD."""
    app = Flask(__name__)
    app.config["JSON_SORT_KEYS"] = False

    if db_path is not None:
        config.DATABASE_PATH = db_path
        database.config.DATABASE_PATH = db_path

    # Ensure database schema exists at startup using the active path.
    try:
        database.init_db(_active_db_path())
    except RuntimeError:
        logger.exception("Database initialization failed during app startup.")

    @app.errorhandler(400)
    def handle_bad_request(_error: Exception):
        return jsonify({"error": "Invalid request payload."}), 400

    @app.errorhandler(404)
    def handle_not_found(_error: Exception):
        return jsonify({"error": "Resource not found."}), 404

    @app.errorhandler(405)
    def handle_method_not_allowed(_error: Exception):
        return jsonify({"error": "Method not allowed."}), 405

    @app.errorhandler(500)
    def handle_internal_error(_error: Exception):
        return jsonify({"error": "An internal server error occurred."}), 500

    @app.route("/api/scan", methods=["POST"])
    def scan_url():
        """Analyze a submitted URL statically, explain risks, and persist the scan."""
        if not request.is_json:
            return jsonify({"error": "Request must be valid JSON."}), 400

        try:
            payload = request.get_json(silent=False)
        except BadRequest:
            return jsonify({"error": "Malformed JSON body."}), 400

        if not isinstance(payload, dict) or "url" not in payload:
            return jsonify({"error": "Missing required field: 'url'."}), 400

        raw_url = payload.get("url")
        if not isinstance(raw_url, str):
            return jsonify({"error": "Field 'url' must be a string."}), 400

        trimmed_url = raw_url.strip()
        if not trimmed_url:
            return jsonify({"error": "URL cannot be empty."}), 400

        if len(trimmed_url) > MAX_URL_LENGTH:
            return jsonify(
                {"error": f"URL exceeds maximum allowed length of {MAX_URL_LENGTH} characters."}
            ), 400

        # Step 1: Static feature extraction (no network I/O)
        extracted = extract_url_features(trimmed_url)
        if not extracted.get("is_valid"):
            return jsonify(
                {
                    "error": extracted.get("error") or "Invalid URL.",
                    "normalized_url": extracted.get("normalized_url", ""),
                }
            ), 400

        normalized_url = extracted["normalized_url"]
        features = extracted["features"]

        # Step 2: Weighted rule-based risk evaluation
        risk_result = evaluate_risk(features)
        if not risk_result.get("is_valid"):
            return jsonify({"error": "Unable to evaluate URL risk."}), 400

        risk_score = risk_result["risk_score"]
        risk_level = risk_result["risk_level"]
        findings = risk_result.get("findings") or []

        # Step 3: Plain-English explanation & recommendations
        explanation = build_explanation(findings, risk_level)
        recommendations = explanation.get("recommendations") or []

        # Step 4: Persist scan and findings to SQLite
        db_path_to_use = _active_db_path()
        try:
            scan_id = database.save_scan(
                url=normalized_url,
                risk_score=risk_score,
                risk_level=risk_level,
                findings=findings,
                explanation=explanation,
                source_type="URL",
                db_path=db_path_to_use,
            )
            saved_record = database.get_scan_by_id(scan_id, db_path=db_path_to_use)
        except (RuntimeError, ValueError):
            logger.exception("Failed to save scan to database.")
            return jsonify({"error": "Failed to store scan result."}), 500

        scanned_at = saved_record.get("scanned_at") if isinstance(saved_record, dict) else None
        persisted_findings = (
            saved_record.get("findings")
            if isinstance(saved_record, dict) and saved_record.get("findings") is not None
            else explanation.get("explained_findings", [])
        )

        response_body: dict[str, Any] = {
            "scan_id": scan_id,
            "url": normalized_url,
            "risk_score": risk_score,
            "risk_level": risk_level,
            "summary": explanation.get("summary", ""),
            "findings": persisted_findings,
            "recommendations": recommendations,
            "scanned_at": scanned_at,
        }
        return jsonify(response_body), 201
    @app.route("/api/scan-qr", methods=["POST"])
    def scan_qr():
        """Decode QR image locally and analyze its extracted URL."""

        if "image" not in request.files:
            return jsonify({"error": "Missing QR image file."}), 400

        file_storage = request.files["image"]

        if not file_storage.filename:
            return jsonify({"error": "No file selected."}), 400

        max_bytes = config.MAX_QR_UPLOAD_BYTES
        image_bytes = file_storage.read(max_bytes + 1)

        if len(image_bytes) > max_bytes:
            return jsonify({"error": "Image exceeds the maximum allowed size of 5 MB."}), 400

        try:
            decoded = decode_qr_image_bytes(
                image_bytes=image_bytes,
                filename=file_storage.filename,
                max_bytes=max_bytes
            )

        except QRScanError as exc:
            return jsonify({"error": exc.message}), exc.status_code

        extracted_url = decoded["extracted_url"]

        # Extract URL features
        extracted = extract_url_features(extracted_url)

        if not extracted.get("is_valid"):
            return jsonify({
                "error": extracted.get("error", "Invalid URL."),
                "extracted_url": extracted_url
            }), 400

        normalized_url = extracted["normalized_url"]

        # Evaluate URL risk
        risk_result = evaluate_risk(extracted["features"])

        if not risk_result.get("is_valid"):
            return jsonify({"error": "Unable to evaluate URL risk."}), 400

        risk_score = risk_result["risk_score"]
        risk_level = risk_result["risk_level"]
        findings = risk_result.get("findings") or []

        # Generate explanation
        explanation = build_explanation(findings, risk_level)
        recommendations = explanation.get("recommendations") or []

        # Save QR scan to database
        db_path = _active_db_path()

        try:
            scan_id = database.save_scan(
                url=normalized_url,
                risk_score=risk_score,
                risk_level=risk_level,
                findings=findings,
                explanation=explanation,
                source_type="QR",
                db_path=db_path
            )

            saved_record = database.get_scan_by_id(
                scan_id,
                db_path=db_path
            )

        except (RuntimeError, ValueError):
            logger.exception("Failed to save QR scan.")
            return jsonify({"error": "Failed to store scan result."}), 500

        scanned_at = (
            saved_record.get("scanned_at")
            if isinstance(saved_record, dict)
            else None
        )

        persisted_findings = (
            saved_record.get("findings")
            if isinstance(saved_record, dict)
            and saved_record.get("findings") is not None
            else explanation.get("explained_findings", [])
        )

        return jsonify({
            "scan_id": scan_id,
            "url": normalized_url,
            "extracted_url": extracted_url,
            "source_type": "qr",
            "risk_score": risk_score,
            "risk_level": risk_level,
            "summary": explanation.get("summary", ""),
            "findings": persisted_findings,
            "recommendations": recommendations,
            "scanned_at": scanned_at
        }), 201

    @app.route("/api/history", methods=["GET"])
    def get_history():
        """Return all previous scans ordered newest first."""
        try:
            scans = database.get_all_scans(db_path=_active_db_path())
        except RuntimeError:
            logger.exception("Failed to load scan history.")
            return jsonify({"error": "Failed to retrieve scan history."}), 500

        return jsonify({"scans": scans, "count": len(scans)}), 200

    @app.route("/api/history/<int:scan_id>", methods=["GET"])
    def get_history_item(scan_id: int):
        """Return a single scan record with its findings, or 404 if missing."""
        if scan_id <= 0:
            return jsonify({"error": "Scan not found."}), 404

        try:
            scan = database.get_scan_by_id(scan_id, db_path=_active_db_path())
        except RuntimeError:
            logger.exception("Failed to retrieve scan %s.", scan_id)
            return jsonify({"error": "Failed to retrieve scan record."}), 500

        if scan is None:
            return jsonify({"error": "Scan not found."}), 404

        return jsonify({"scan": scan}), 200

    @app.route("/api/history/<int:scan_id>", methods=["DELETE"])
    def delete_history_item(scan_id: int):
        """Delete a scan record (and its cascaded findings), or 404 if missing."""
        if scan_id <= 0:
            return jsonify({"error": "Scan not found."}), 404

        try:
            deleted = database.delete_scan_by_id(scan_id, db_path=_active_db_path())
        except RuntimeError:
            logger.exception("Failed to delete scan %s.", scan_id)
            return jsonify({"error": "Failed to delete scan record."}), 500

        if not deleted:
            return jsonify({"error": "Scan not found."}), 404

        return jsonify({"deleted": True, "scan_id": scan_id}), 200

        # ==============================
    # FRONTEND PAGE ROUTES
    # ==============================

    @app.route("/", methods=["GET"])
    def index_page():
        """Render the main PHISHGUARD scanning dashboard."""
        return render_template("index.html", active_page="dashboard")

    @app.route("/history", methods=["GET"])
    def history_page():
        """Render the scan history page."""
        return render_template("history.html", active_page="history")

    @app.route("/awareness", methods=["GET"])
    def awareness_page():
        """Render the cybersecurity awareness guide."""
        return render_template("awareness.html", active_page="awareness")

    return app


app = create_app()


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)