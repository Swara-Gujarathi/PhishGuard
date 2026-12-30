"""SQLite persistence layer for PHISHGUARD scan history and findings.

Uses only Python's standard library (`sqlite3` and `contextlib.closing`),
enforces foreign keys, uses parameterized queries, saves scans + findings
inside a transaction, and explicitly closes every connection.
"""

from __future__ import annotations

from contextlib import closing
import os
import sqlite3
from typing import Any

import config

ALLOWED_SOURCE_TYPES = {"URL", "QR"}


def _resolve_db_path(db_path: str | os.PathLike[str] | None = None) -> str:
    """Return the target SQLite file path, defaulting to config.DATABASE_PATH."""
    target = db_path if db_path is not None else config.DATABASE_PATH
    return os.fspath(target)


def _get_connection(db_path: str | os.PathLike[str] | None = None) -> sqlite3.Connection:
    """Open a SQLite connection with Row factory and foreign keys enabled."""
    resolved_path = _resolve_db_path(db_path)
    parent_dir = os.path.dirname(os.path.abspath(resolved_path))
    if parent_dir:
        os.makedirs(parent_dir, exist_ok=True)

    conn = sqlite3.connect(resolved_path)
    conn.row_factory = sqlite3.Row
    # SQLite disables foreign keys by default per connection.
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_db(db_path: str | os.PathLike[str] | None = None) -> None:
    """Create the `scans` and `scan_findings` tables if they do not exist."""
    schema_sql = """
    CREATE TABLE IF NOT EXISTS scans (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        url TEXT NOT NULL,
        source_type TEXT NOT NULL DEFAULT 'URL' CHECK (source_type IN ('URL', 'QR')),
        risk_score INTEGER NOT NULL CHECK (risk_score >= 0 AND risk_score <= 100),
        risk_level TEXT NOT NULL,
        scanned_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS scan_findings (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id INTEGER NOT NULL,
        rule_name TEXT NOT NULL,
        severity TEXT NOT NULL,
        weight INTEGER NOT NULL,
        explanation TEXT NOT NULL,
        FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
    );

    CREATE INDEX IF NOT EXISTS idx_scans_scanned_at
        ON scans(scanned_at DESC, id DESC);

    CREATE INDEX IF NOT EXISTS idx_scan_findings_scan_id
        ON scan_findings(scan_id);
    """
    try:
        with closing(_get_connection(db_path)) as conn:
            with conn:
                conn.executescript(schema_sql)
    except sqlite3.Error as exc:
        raise RuntimeError(f"Failed to initialize PHISHGUARD database: {exc}") from exc


def _build_finding_rows(
    scan_id: int,
    findings: list[dict[str, Any]] | None,
    explanation: dict[str, Any] | None,
) -> list[tuple[int, str, str, int, str]]:
    """Normalize risk_engine findings + optional explainer output into DB rows."""
    raw_findings = findings if isinstance(findings, list) else []
    explained_list = (
        explanation.get("explained_findings")
        if isinstance(explanation, dict) and isinstance(explanation.get("explained_findings"), list)
        else []
    )

    # Index explained items by rule_id as a fallback when lengths differ.
    explained_by_rule: dict[str, str] = {}
    for item in explained_list:
        if isinstance(item, dict):
            rule_id = str(item.get("rule_id") or "")
            text = str(item.get("explanation") or "").strip()
            if rule_id and text and rule_id not in explained_by_rule:
                explained_by_rule[rule_id] = text

    rows: list[tuple[int, str, str, int, str]] = []
    for idx, finding in enumerate(raw_findings):
        if not isinstance(finding, dict):
            continue

        rule_name = str(finding.get("rule_name") or finding.get("rule_id") or "Indicator")
        severity = str(finding.get("severity") or "Low")
        weight = int(finding.get("weight") or 0)
        rule_id = str(finding.get("rule_id") or "")

        text = ""
        if idx < len(explained_list) and isinstance(explained_list[idx], dict):
            text = str(explained_list[idx].get("explanation") or "").strip()
        if not text and rule_id in explained_by_rule:
            text = explained_by_rule[rule_id]
        if not text:
            text = str(finding.get("evidence") or "Heuristic rule triggered during static URL check.")

        rows.append((scan_id, rule_name, severity, weight, text))

    return rows


def save_scan(
    url: str,
    risk_score: int,
    risk_level: str,
    findings: list[dict[str, Any]] | None = None,
    explanation: dict[str, Any] | None = None,
    source_type: str = "URL",
    db_path: str | os.PathLike[str] | None = None,
) -> int:
    """Save a scan and all of its findings atomically; return the new scan ID."""
    cleaned_url = (url or "").strip()
    if not cleaned_url:
        raise ValueError("Cannot save scan: URL cannot be empty.")

    normalized_source = (source_type or "URL").strip().upper()
    if normalized_source not in ALLOWED_SOURCE_TYPES:
        raise ValueError(f"Invalid source_type '{source_type}'. Expected 'URL' or 'QR'.")

    score = int(risk_score)
    if score < 0 or score > 100:
        raise ValueError(f"Invalid risk_score '{risk_score}'. Must be between 0 and 100.")

    level = (risk_level or "").strip()
    if not level:
        raise ValueError("Cannot save scan: risk_level cannot be empty.")

    init_db(db_path)

    try:
        with closing(_get_connection(db_path)) as conn:
            with conn:
                cursor = conn.execute(
                    """
                    INSERT INTO scans (url, source_type, risk_score, risk_level)
                    VALUES (?, ?, ?, ?)
                    """,
                    (cleaned_url, normalized_source, score, level),
                )
                scan_id = int(cursor.lastrowid)

                finding_rows = _build_finding_rows(scan_id, findings, explanation)
                if finding_rows:
                    conn.executemany(
                        """
                        INSERT INTO scan_findings (scan_id, rule_name, severity, weight, explanation)
                        VALUES (?, ?, ?, ?, ?)
                        """,
                        finding_rows,
                    )
        return scan_id
    except sqlite3.Error as exc:
        raise RuntimeError(f"Failed to save scan to database: {exc}") from exc


def get_all_scans(db_path: str | os.PathLike[str] | None = None) -> list[dict[str, Any]]:
    """Retrieve all scan records ordered newest first."""
    init_db(db_path)
    try:
        with closing(_get_connection(db_path)) as conn:
            rows = conn.execute(
                """
                SELECT id, url, source_type, risk_score, risk_level, scanned_at
                FROM scans
                ORDER BY scanned_at DESC, id DESC
                """
            ).fetchall()
        return [dict(row) for row in rows]
    except sqlite3.Error as exc:
        raise RuntimeError(f"Failed to retrieve scan history: {exc}") from exc


def get_scan_by_id(
    scan_id: int,
    db_path: str | os.PathLike[str] | None = None,
) -> dict[str, Any] | None:
    """Retrieve a single scan by ID along with its findings, or None if not found."""
    if isinstance(scan_id, bool) or not isinstance(scan_id, int) or scan_id <= 0:
        return None

    init_db(db_path)
    try:
        with closing(_get_connection(db_path)) as conn:
            scan_row = conn.execute(
                """
                SELECT id, url, source_type, risk_score, risk_level, scanned_at
                FROM scans
                WHERE id = ?
                """,
                (scan_id,),
            ).fetchone()

            if scan_row is None:
                return None

            finding_rows = conn.execute(
                """
                SELECT id, scan_id, rule_name, severity, weight, explanation
                FROM scan_findings
                WHERE scan_id = ?
                ORDER BY id ASC
                """,
                (scan_id,),
            ).fetchall()

        scan_dict = dict(scan_row)
        scan_dict["findings"] = [dict(row) for row in finding_rows]
        return scan_dict
    except sqlite3.Error as exc:
        raise RuntimeError(f"Failed to retrieve scan {scan_id}: {exc}") from exc


def delete_scan_by_id(
    scan_id: int,
    db_path: str | os.PathLike[str] | None = None,
) -> bool:
    """Delete a scan by ID (cascading to its findings). Returns True if deleted."""
    if isinstance(scan_id, bool) or not isinstance(scan_id, int) or scan_id <= 0:
        return False

    init_db(db_path)
    try:
        with closing(_get_connection(db_path)) as conn:
            with conn:
                cursor = conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
        return cursor.rowcount > 0
    except sqlite3.Error as exc:
        raise RuntimeError(f"Failed to delete scan {scan_id}: {exc}") from exc