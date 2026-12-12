#!/usr/bin/env python3
"""Offline unit tests for bear_poc.py (zero network calls)."""

import json
import ssl
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

import bear_poc


class TestBearPoc(unittest.TestCase):
    def test_tls_verification_remains_enabled_on_cert_error(self) -> None:
        cert_err = ssl.SSLCertVerificationError(1, "certificate verify failed")
        with mock.patch("urllib.request.urlopen", side_effect=urllib.error.URLError(cert_err)):
            status, data = bear_poc.http_json("https://api.deps.dev/v3/test")

        self.assertEqual(status, 0)
        self.assertIsNone(data)
        self.assertEqual(bear_poc.SSL_CTX.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(bear_poc.SSL_CTX.check_hostname)

    def test_osv_failed_lookup_returns_unknown_not_zero(self) -> None:
        packages = [
            {"system": "npm", "name": "express", "version": "4.21.1"},
            {"system": "npm", "name": "qs", "version": "6.13.0"},
        ]
        with mock.patch("bear_poc.http_json", return_value=(503, None)):
            results = bear_poc.fetch_osv_results(packages)

        self.assertEqual(len(results), 2)
        for item in results:
            self.assertEqual(item["status"], "unknown")
            self.assertIsNone(item["count"])

    def test_osv_short_response_preserves_all_packages(self) -> None:
        packages = [
            {"system": "npm", "name": "express", "version": "4.21.1"},
            {"system": "npm", "name": "qs", "version": "6.13.0"},
            {"system": "npm", "name": "debug", "version": "2.6.9"},
        ]
        # OSV returns only 1 result for 3 queried packages
        with mock.patch("bear_poc.http_json", return_value=(200, {"results": [{"vulns": [{"id": "GHSA-1"}]}]})):
            results = bear_poc.fetch_osv_results(packages)

        self.assertEqual(len(results), 3)
        self.assertEqual(results[0], {"status": "evaluated", "count": 1})
        self.assertEqual(results[1]["status"], "unknown")
        self.assertIsNone(results[1]["count"])
        self.assertEqual(results[2]["status"], "unknown")
        self.assertIsNone(results[2]["count"])

    def test_osv_zero_matches_distinguished_from_unknown(self) -> None:
        packages = [{"system": "pypi", "name": "idna", "version": "3.20.0"}]
        with mock.patch("bear_poc.http_json", return_value=(200, {"results": [{}]})):
            results = bear_poc.fetch_osv_results(packages)

        self.assertEqual(results, [{"status": "evaluated", "count": 0}])

    def test_offline_metrics_on_saved_express_fixture(self) -> None:
        fixture_path = Path(__file__).parent / "express_bear.json"
        data = json.loads(fixture_path.read_text(encoding="utf-8"))
        # Normalize older fixture nodes without explicit osv_status
        nodes = [{**n, "osv_status": n.get("osv_status", "evaluated")} for n in data["nodes"]]

        summary = bear_poc.compute_inheritance_metrics(nodes, decay=0.7)
        self.assertEqual(summary["root_scorecard"], 8.9)
        self.assertEqual(summary["total_dependencies_analyzed"], 34)
        self.assertEqual(summary["scorecard_evaluated_dependencies"], 33)
        self.assertEqual(summary["worst_link_dependency"]["scorecard"], 2)
        self.assertEqual(summary["osv_unknown_packages"], 0)
        
    def test_summary_returns_null_when_all_osv_lookups_fail(self) -> None:
        enriched = [
            {
                "system": "npm", "name": "root", "version": "1.0.0", "depth": 0,
                "repo": "github.com/org/root", "osv_vulns": None, "osv_status": "unknown",
                "scorecard": {"status": "evaluated", "score": 8.0, "checks": {}},
            },
            {
                "system": "npm", "name": "dep-a", "version": "1.0.0", "depth": 1,
                "repo": "github.com/org/dep-a", "osv_vulns": None, "osv_status": "unknown",
                "scorecard": {"status": "evaluated", "score": 4.0, "checks": {}},
            },
        ]
        summary = bear_poc.compute_inheritance_metrics(enriched, decay=0.7)
        self.assertIsNone(summary["total_osv_vulnerabilities"])
        self.assertEqual(summary["osv_totals_scope"], "none_evaluated")
        self.assertEqual(summary["inherited_risk_status"], "partial_osv_coverage")

    def test_summary_marks_partial_osv_totals_and_risk(self) -> None:
        enriched = [
            {
                "system": "npm", "name": "root", "version": "1.0.0", "depth": 0,
                "repo": "github.com/org/root", "osv_vulns": 0, "osv_status": "evaluated",
                "scorecard": {"status": "evaluated", "score": 8.0, "checks": {}},
            },
            {
                "system": "npm", "name": "dep-a", "version": "1.0.0", "depth": 1,
                "repo": "github.com/org/dep-a", "osv_vulns": 2, "osv_status": "evaluated",
                "scorecard": {"status": "evaluated", "score": 5.0, "checks": {}},
            },
            {
                "system": "npm", "name": "dep-b", "version": "1.0.0", "depth": 1,
                "repo": "github.com/org/dep-b", "osv_vulns": None, "osv_status": "unknown",
                "scorecard": {"status": "evaluated", "score": 3.0, "checks": {}},
            },
        ]
        summary = bear_poc.compute_inheritance_metrics(enriched, decay=0.7)
        self.assertEqual(summary["total_osv_vulnerabilities"], 2)
        self.assertEqual(summary["osv_totals_scope"], "evaluated_packages_only")
        self.assertEqual(summary["inherited_risk_status"], "partial_osv_coverage")

if __name__ == "__main__":
    unittest.main()