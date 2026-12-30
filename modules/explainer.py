"""Explainable risk reporting and safety recommendations for PHISHGUARD.

Converts triggered findings from `risk_engine.py` into plain-English
explanations and practical precautions without claiming absolute certainty.
"""

from typing import Any

# Plain-English templates keyed by rule_id from risk_engine.py
_RULE_EXPLANATIONS: dict[str, str] = {
    "IP_ADDRESS_HOST": (
        "This link uses a raw IP address instead of a recognizable domain name. "
        "Legitimate websites rarely ask visitors to sign in or share data via a bare IP."
    ),
    "AT_SYMBOL_IN_URL": (
        "This link contains an '@' symbol. In URLs, text before '@' can be used to "
        "disguise the real destination server that follows it."
    ),
    "HIGH_RISK_TLD": (
        "The web address ends with a top-level domain extension that frequently appears "
        "in short-lived or abusive campaigns. A risky extension alone does not prove malice."
    ),
    "URL_SHORTENER": (
        "This link uses a URL shortening service, which hides the final destination "
        "until you open it."
    ),
    "SUSPICIOUS_KEYWORDS": (
        "The address includes words commonly used in credential or urgent-action lures "
        "(such as login, verify, or account prompts). Legitimate pages can use these "
        "words too, so check the sender and domain carefully."
    ),
    "EXCESSIVE_SUBDOMAINS": (
        "The address stacks many subdomains together, a pattern sometimes used to make "
        "an unfamiliar site look related to a known brand."
    ),
    "ELEVATED_SUBDOMAINS": (
        "The address has multiple subdomains. Verify the main domain right before the "
        "first single slash."
    ),
    "UNUSUAL_URL_STRUCTURE": (
        "The link has an unusually long, hyphenated, or encoded structure. Marketing, "
        "tracking, and sign-in redirects can look like this, so context matters."
    ),
}


def build_explanation(
    findings: list[dict[str, Any]] | None,
    risk_level: str | None = None,
) -> dict[str, Any]:
    """Build plain-English explanations and safety tips from risk findings.

    Args:
        findings: List of finding dicts returned by `risk_engine.evaluate_risk`.
        risk_level: Optional risk level ('Low Risk', 'Medium Risk', 'High Risk').
    """
    safe_findings = findings if isinstance(findings, list) else []
    level = risk_level or "Low Risk"

    explained_findings: list[dict[str, Any]] = []
    for item in safe_findings:
        if not isinstance(item, dict):
            continue
        rule_id = str(item.get("rule_id") or "")
        rule_name = str(item.get("rule_name") or "Indicator")
        severity = str(item.get("severity") or "Low")
        evidence = str(item.get("evidence") or "")

        explanation = _RULE_EXPLANATIONS.get(
            rule_id,
            "This pattern matched a heuristic rule in the scanner and merits a closer look.",
        )
        explained_findings.append(
            {
                "rule_id": rule_id,
                "rule_name": rule_name,
                "severity": severity,
                "evidence": evidence,
                "explanation": explanation,
            }
        )

    if not explained_findings:
        summary = (
            "No common phishing indicators were triggered by static URL checks. "
            "This only reflects surface structure, not a guarantee that the site is safe."
        )
    elif level == "High Risk":
        summary = (
            f"Multiple higher-weight indicators ({len(explained_findings)}) were flagged. "
            "Treat this link with strong caution and avoid entering credentials."
        )
    elif level == "Medium Risk":
        summary = (
            f"Some suspicious characteristics ({len(explained_findings)}) were spotted. "
            "Verify the source independently before interacting with the page."
        )
    else:
        summary = (
            f"Only minor indicators ({len(explained_findings)}) appeared. "
            "Static checks look relatively calm, though normal caution still applies."
        )

    # Practical, risk-aware recommendations (no certainty claims)
    recommendations: list[str] = [
        "Open sensitive accounts (banking, email, school portals) from a saved bookmark or official app rather than an unsolicited link.",
        "Confirm the exact domain name and check whether you expected this message.",
    ]

    rule_ids = {f["rule_id"] for f in explained_findings}
    if "URL_SHORTENER" in rule_ids:
        recommendations.append(
            "Ask the sender for the full destination address or inspect it with a trusted preview tool before visiting."
        )
    if rule_ids & {"IP_ADDRESS_HOST", "AT_SYMBOL_IN_URL", "SUSPICIOUS_KEYWORDS"}:
        recommendations.append(
            "Do not enter passwords, OTPs, or payment details on a page reached through an unexpected link."
        )
    if level == "High Risk":
        recommendations.append(
            "If you already submitted credentials there, change your password immediately from a known official site and enable MFA."
        )

    return {
        "summary": summary,
        "explained_findings": explained_findings,
        "recommendations": recommendations,
    }