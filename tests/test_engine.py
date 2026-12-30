"""Unit tests for PHISHGUARD Phase 2 risk engine and explainer."""

import unittest

import config
from modules.explainer import build_explanation
from modules.feature_extractor import extract_url_features
from modules.risk_engine import evaluate_risk


def _expected_level(score: int) -> str:
    if score <= config.LOW_RISK_MAX:
        return "Low Risk"
    if score <= config.MEDIUM_RISK_MAX:
        return "Medium Risk"
    return "High Risk"


class TestRiskEngineAndExplainer(unittest.TestCase):
    def _assert_score_contract(self, result: dict) -> None:
        score = result["risk_score"]
        self.assertIsInstance(score, int)
        self.assertGreaterEqual(score, 0)
        self.assertLessEqual(score, 100)
        self.assertEqual(result["risk_level"], _expected_level(score))

    def test_normal_url_google(self) -> None:
        extracted = extract_url_features("https://www.google.com")
        self.assertTrue(extracted["is_valid"])

        result = evaluate_risk(extracted["features"])
        self._assert_score_contract(result)
        self.assertEqual(result["risk_level"], "Low Risk")
        self.assertEqual(result["findings"], [])

        explanation = build_explanation(result["findings"], result["risk_level"])
        self.assertEqual(explanation["explained_findings"], [])
        self.assertGreater(len(explanation["recommendations"]), 0)

    def test_suspicious_url_ip_keywords_at_tld(self) -> None:
        # Check IP address, suspicious keywords, and '@' symbol on the IP-host URL.
        ip_extracted = extract_url_features("http://192.168.1.10/login-verify@evil.xyz")
        self.assertTrue(ip_extracted["is_valid"])

        ip_result = evaluate_risk(ip_extracted["features"])
        self._assert_score_contract(ip_result)
        self.assertEqual(ip_result["risk_level"], "High Risk")

        ip_rule_ids = {f["rule_id"] for f in ip_result["findings"]}
        self.assertIn("IP_ADDRESS_HOST", ip_rule_ids)
        self.assertIn("AT_SYMBOL_IN_URL", ip_rule_ids)
        self.assertIn("SUSPICIOUS_KEYWORDS", ip_rule_ids)

        ip_explanation = build_explanation(ip_result["findings"], ip_result["risk_level"])
        self.assertEqual(len(ip_explanation["explained_findings"]), len(ip_result["findings"]))

        # Verify HIGH_RISK_TLD on a separate domain-hosted URL where .xyz is the host TLD.
        tld_extracted = extract_url_features("http://evil.xyz/login-verify")
        self.assertTrue(tld_extracted["is_valid"])

        tld_result = evaluate_risk(tld_extracted["features"])
        self._assert_score_contract(tld_result)
        tld_rule_ids = {f["rule_id"] for f in tld_result["findings"]}
        self.assertIn("HIGH_RISK_TLD", tld_rule_ids)
        self.assertIn("SUSPICIOUS_KEYWORDS", tld_rule_ids)

    def test_high_risk_tld_url(self) -> None:
        extracted = extract_url_features("https://updates.example.xyz/news")
        self.assertTrue(extracted["is_valid"])

        result = evaluate_risk(extracted["features"])
        self._assert_score_contract(result)
        rule_ids = {f["rule_id"] for f in result["findings"]}
        self.assertIn("HIGH_RISK_TLD", rule_ids)

        explanation = build_explanation(result["findings"], result["risk_level"])
        self.assertTrue(
            any(item["rule_id"] == "HIGH_RISK_TLD" for item in explanation["explained_findings"])
        )

    def test_empty_and_invalid_feature_inputs(self) -> None:
        for bad_input in (None, {}, "not-a-dict", []):
            result = evaluate_risk(bad_input)  # type: ignore[arg-type]
            self._assert_score_contract(result)
            self.assertFalse(result["is_valid"])
            self.assertEqual(result["risk_score"], 0)
            self.assertEqual(result["findings"], [])

        explanation = build_explanation(None, None)
        self.assertEqual(explanation["explained_findings"], [])
        self.assertGreater(len(explanation["recommendations"]), 0)


if __name__ == "__main__":
    unittest.main()