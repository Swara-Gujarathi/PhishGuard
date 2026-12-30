"""Weighted rule-based phishing risk scoring engine for PHISHGUARD.

Evaluates lexical features produced by `feature_extractor.py` and computes a
bounded risk score (0-100), risk level, and structured triggered findings.
This module does not make HTTP requests and does not frame the score as a
probability.
"""

from typing import Any

import config


def _classify_risk_level(score: int) -> str:
    """Map a 0-100 risk score to Low, Medium, or High Risk."""
    if score <= config.LOW_RISK_MAX:
        return "Low Risk"
    if score <= config.MEDIUM_RISK_MAX:
        return "Medium Risk"
    return "High Risk"


def _add_finding(
    findings: list[dict[str, Any]],
    rule_id: str,
    rule_name: str,
    severity: str,
    weight: int,
    evidence: str,
) -> None:
    """Append a normalized finding record."""
    findings.append(
        {
            "rule_id": rule_id,
            "rule_name": rule_name,
            "severity": severity,
            "weight": weight,
            "evidence": evidence,
        }
    )


def evaluate_risk(features: dict[str, Any] | None) -> dict[str, Any]:
    """Calculate a phishing risk score (0-100) from extracted URL features.

    Design notes:
    - HTTPS is intentionally NOT rewarded with a safety discount because phishing
      sites frequently use HTTPS certificates.
    - Related indicators (such as keyword counts or URL structure flags) are
      capped so minor signals do not snowball into false High Risk scores.
    """
    if not isinstance(features, dict) or not features:
        return {
            "risk_score": 0,
            "risk_level": _classify_risk_level(0),
            "findings": [],
            "is_valid": False,
            "error": "Invalid or empty feature dictionary.",
        }

    findings: list[dict[str, Any]] = []
    raw_score = 0

    # 1. Strong indicators (high-signal deception patterns)
    if bool(features.get("uses_ip_address")):
        weight = 32
        raw_score += weight
        _add_finding(
            findings,
            "IP_ADDRESS_HOST",
            "IP Address Used Instead of Domain",
            "High",
            weight,
            f"Hostname '{features.get('hostname', 'unknown')}' is a raw IP address.",
        )

    if bool(features.get("has_at_symbol")):
        weight = 28
        raw_score += weight
        _add_finding(
            findings,
            "AT_SYMBOL_IN_URL",
            " '@' Symbol in URL",
            "High",
            weight,
            "URL contains '@', which can obscure the true destination host.",
        )

    high_risk_tld = features.get("high_risk_tld")
    if high_risk_tld:
        weight = 22
        raw_score += weight
        _add_finding(
            findings,
            "HIGH_RISK_TLD",
            "High-Risk Top-Level Domain",
            "High",
            weight,
            f"Domain ends with '{high_risk_tld}'.",
        )

    # 2. Moderate indicators (obfuscation, redirection, credential lures)
    if bool(features.get("is_url_shortener")):
        weight = 18
        raw_score += weight
        _add_finding(
            findings,
            "URL_SHORTENER",
            "URL Shortener Service",
            "Medium",
            weight,
            f"Hostname '{features.get('hostname', 'unknown')}' hides the final destination.",
        )

    keywords = features.get("suspicious_keywords") or []
    keyword_count = int(features.get("suspicious_keyword_count") or len(keywords))
    if keyword_count > 0:
        # Cap keyword contribution so multiple common words do not over-penalize.
        weight = min(24, 8 + (keyword_count - 1) * 5)
        raw_score += weight
        preview = ", ".join(str(k) for k in keywords[:5]) if keywords else f"{keyword_count} terms"
        _add_finding(
            findings,
            "SUSPICIOUS_KEYWORDS",
            "Suspicious Keywords Detected",
            "Medium" if weight < 18 else "High",
            weight,
            f"Matched keywords ({keyword_count}): {preview}.",
        )

    subdomain_count = int(features.get("subdomain_count") or 0)
    if subdomain_count >= 4:
        weight = 18
        raw_score += weight
        _add_finding(
            findings,
            "EXCESSIVE_SUBDOMAINS",
            "Excessive Subdomains",
            "High",
            weight,
            f"Detected {subdomain_count} subdomains.",
        )
    elif subdomain_count >= 2:
        weight = 10
        raw_score += weight
        _add_finding(
            findings,
            "ELEVATED_SUBDOMAINS",
            "Multiple Subdomains",
            "Low",
            weight,
            f"Detected {subdomain_count} subdomains.",
        )

    # 3. Structural & encoding signals (capped together to avoid snowballing)
    structure_points = 0
    structure_notes: list[str] = []

    url_length = int(features.get("url_length") or 0)
    hostname_length = int(features.get("hostname_length") or 0)
    if url_length >= 120 or hostname_length >= 45:
        structure_points += 10
        structure_notes.append(f"long URL/host (len={url_length}, host={hostname_length})")
    elif url_length >= 85:
        structure_points += 5
        structure_notes.append(f"moderately long URL (len={url_length})")

    if bool(features.get("double_slash_in_path")):
        structure_points += 8
        structure_notes.append("extra '//' in path/query")

    hyphen_count = int(features.get("hyphen_count") or 0)
    if hyphen_count >= 4:
        structure_points += 7
        structure_notes.append(f"{hyphen_count} hyphens")
    elif hyphen_count >= 2:
        structure_points += 3
        structure_notes.append(f"{hyphen_count} hyphens")

    encoding_count = int(features.get("percent_encoding_count") or 0)
    if encoding_count >= 4:
        structure_points += 8
        structure_notes.append(f"{encoding_count} percent-encoded sequences")
    elif encoding_count >= 1:
        structure_points += 3
        structure_notes.append(f"{encoding_count} percent-encoded sequences")

    path_length = int(features.get("path_length") or 0)
    query_length = int(features.get("query_length") or 0)
    if path_length >= 80 and query_length >= 60:
        structure_points += 4
        structure_notes.append("heavy path & query parameters")

    # Cap combined structural signals at 20 points so benign tracking/OAuth URLs
    # rarely get pushed into High Risk on structure alone.
    capped_structure_points = min(20, structure_points)
    if capped_structure_points > 0:
        raw_score += capped_structure_points
        _add_finding(
            findings,
            "UNUSUAL_URL_STRUCTURE",
            "Unusual URL Structure",
            "Medium" if capped_structure_points >= 12 else "Low",
            capped_structure_points,
            "Signals: " + ", ".join(structure_notes) + ".",
        )

    # Note: is_https is intentionally not used to subtract points.
    risk_score = max(0, min(100, raw_score))
    risk_level = _classify_risk_level(risk_score)

    return {
        "risk_score": risk_score,
        "risk_level": risk_level,
        "findings": findings,
        "is_valid": True,
        "error": None,
    }