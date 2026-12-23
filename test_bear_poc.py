#!/usr/bin/env python3

import json
import contextlib
import io
import ssl
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

import bear_poc


class TestBearPoc(unittest.TestCase):
    def test_cli_go_requirements_cannot_report_complete_depth(self) -> None:
        root = {"system": "go", "name": "root", "version": "v1", "depth": 0, "relation": "SELF"}
        dep = {"system": "go", "name": "dep", "version": "v1", "depth": 1, "relation": "DIRECT"}
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "result.json"
            with mock.patch("sys.argv", ["bear_poc.py", "--system", "go", "--package", "root", "--version", "v1", "--out", str(output)]), \
                 mock.patch.object(bear_poc, "fetch_deps_dev_graph_with_edges", return_value=([root, dep], [], "deps_dev_go_requirements")), \
                 mock.patch.object(bear_poc, "fetch_osv_results", return_value=[{"status": "evaluated", "count": 0}] * 2), \
                 mock.patch.object(bear_poc, "resolve_repo_for_package", return_value="github.com/a/b"), \
                 mock.patch.object(bear_poc, "fetch_scorecard", return_value={"status": "evaluated", "score": 7}), \
                 contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                bear_poc.main()
            summary = json.loads(output.read_text(encoding="utf-8"))["summary"]
        self.assertEqual(summary["depth_coverage_status"], "partial")
        self.assertEqual(summary["inherited_risk_status"], "partial_depth_coverage")

    def test_cli_reconstructs_saved_flask_graph_offline(self) -> None:
        saved = json.loads((Path(__file__).parent / "samples" / "flask_bear.json").read_text(encoding="utf-8"))
        nodes = saved["nodes"]
        identifiers = [bear_poc._pkg_id(n) for n in nodes]
        graph = {"nodes": [{"versionKey": {"system": n["system"], "name": n["name"], "version": n["version"]}} for n in nodes],
                 "edges": [{"fromNode": identifiers.index(e["source"]), "toNode": identifiers.index(e["target"])} for e in saved["edges"]]}
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "result.json"
            with mock.patch("sys.argv", ["bear_poc.py", "--system", "pypi", "--package", "flask", "--version", "3.1.0", "--out", str(output)]), \
                 mock.patch.object(bear_poc, "http_json", return_value=(200, graph)), \
                 mock.patch.object(bear_poc, "fetch_osv_results", side_effect=lambda packages, **kwargs: [{"status": "unknown", "count": None} for _ in packages]), \
                 mock.patch.object(bear_poc, "resolve_repo_for_package", return_value=None), \
                 contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                bear_poc.main()
            report = json.loads(output.read_text(encoding="utf-8"))
        self.assertEqual({(n["name"], n["version"], n["depth"]) for n in report["nodes"]},
                         {(n["name"], n["version"], n["depth"]) for n in nodes})
        self.assertEqual(len(report["edges"]), len(saved["edges"]))

    def test_cli_sbom_inventory_keeps_exact_names_and_versions(self) -> None:
        fixture = {"metadata": {"component": {"bom-ref": "root", "name": "app", "version": "1"}},
                   "components": [{"bom-ref": "a", "name": "requests", "version": "2.32.3", "purl": "pkg:pypi/requests@2.32.3"},
                                  {"bom-ref": "b", "name": "@scope/pkg", "version": "1.2.3", "purl": "pkg:npm/%40scope/pkg@1.2.3"}],
                   "dependencies": [{"ref": "root", "dependsOn": ["a"]}, {"ref": "a", "dependsOn": ["b"]}]}
        with tempfile.TemporaryDirectory() as tmp:
            source, output = Path(tmp) / "sbom.json", Path(tmp) / "result.json"
            source.write_text(json.dumps(fixture), encoding="utf-8")
            with mock.patch("sys.argv", ["bear_poc.py", "--sbom", str(source), "--out", str(output)]), \
                 mock.patch.object(bear_poc, "fetch_osv_results", side_effect=lambda packages, **kwargs: [{"status": "unknown", "count": None} for _ in packages]), \
                 mock.patch.object(bear_poc, "resolve_repo_for_package", return_value=None), \
                 contextlib.redirect_stdout(io.StringIO()):
                bear_poc.main()
            report = json.loads(output.read_text(encoding="utf-8"))
        self.assertEqual({(n["name"], n["version"]) for n in report["nodes"]}, {("app", "1"), ("requests", "2.32.3"), ("@scope/pkg", "1.2.3")})
        self.assertEqual(len(report["edges"]), 2)

    def test_bundled_npm_lookup_preserves_graph_identity(self) -> None:
        packages = [
            {"system": "npm", "name": "npm>12.2.3>tar", "version": "7.5.22"},
            {"system": "npm", "name": "tap>16.3.10>@babel/core", "version": "7.23.6"},
            {"system": "npm", "name": "request>2.11.4>form-data>combined-stream>delayed-stream", "version": "1.0.0"},
            {"system": "npm", "name": "ordinary", "version": "1.0.0"},
            {"system": "npm", "name": "invalid>", "version": "1.0.0"},
        ]
        with mock.patch.object(bear_poc, "http_json", return_value=(200, {"results": [{}, {}, {}, {}]})) as query:
            results = bear_poc.fetch_osv_results(packages)
        queries = query.call_args.kwargs["payload"]["queries"]
        self.assertEqual([q["package"]["name"] for q in queries], ["tar", "@babel/core", "delayed-stream", "ordinary"])
        self.assertEqual(results[-1]["status"], "not_queried")
        self.assertEqual(packages[0]["name"], "npm>12.2.3>tar")
        with mock.patch.object(bear_poc, "http_json", return_value=(200, {"relatedProjects": [{"relationType": "SOURCE_REPO", "projectKey": {"id": "github.com/example/tar"}}]})) as query:
            self.assertEqual(bear_poc.resolve_repo_for_package(packages[0]), "github.com/example/tar")
            self.assertIn("/packages/tar/versions/7.5.22", query.call_args.args[0])
        with mock.patch.object(bear_poc, "http_json") as query:
            self.assertIsNone(bear_poc.resolve_repo_for_package(packages[-1]))
            query.assert_not_called()

    def test_sbom_disconnected_and_depth_capped_nodes_are_retained_as_unknown(self) -> None:
        sbom = {"metadata": {"component": {"bom-ref": "root", "name": "root", "version": "1"}},
                "components": [{"bom-ref": x, "name": x, "version": "1"} for x in ("a", "b", "c")],
                "dependencies": [{"ref": "root", "dependsOn": ["a"]}, {"ref": "a", "dependsOn": ["b"]}]}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sbom.json"
            path.write_text(json.dumps(sbom), encoding="utf-8")
            nodes, _, _ = bear_poc.parse_syft_sbom_with_edges(str(path), max_depth=1)
            by_name = {n["name"]: n for n in nodes}
            self.assertEqual((by_name["b"]["depth"], by_name["b"]["relation"]), (None, "DEPTH_CAPPED"))
            self.assertEqual((by_name["c"]["depth"], by_name["c"]["relation"]), (None, "UNLINKED"))
            path.write_text(json.dumps({"components": [{"name": "a"}]}), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "no identifiable root"):
                bear_poc.parse_syft_sbom_with_edges(str(path))

    def test_scorecard_rejects_malformed_scores_and_preserves_version(self) -> None:
        for score in (None, True, -1, 11, float("nan"), "5"):
            with self.subTest(score=score), mock.patch.object(bear_poc, "http_json", return_value=(200, {"score": score})):
                self.assertEqual(bear_poc.fetch_scorecard("github.com/a/b")["status"], "invalid_response")
        with mock.patch.object(bear_poc, "http_json", return_value=(200, {"score": 7, "scorecard": {"version": "v5"}})):
            self.assertEqual(bear_poc.fetch_scorecard("github.com/a/b")["version"], "v5")

    def test_malformed_osv_results_are_unknown(self) -> None:
        packages = [{"system": "npm", "name": "example", "version": "1"}]
        for vulns in (None, {}, [None], [{}], [{"id": ""}]):
            with self.subTest(vulns=vulns), mock.patch.object(
                bear_poc, "http_json", return_value=(200, {"results": [{"vulns": vulns}]})
            ):
                result = bear_poc.fetch_osv_results(packages)
                self.assertEqual(result[0]["status"], "unknown")
                self.assertIsNone(result[0]["count"])

    def setUp(self) -> None:
        bear_poc.set_cache_dir(None)
        bear_poc._VULN_MEM_CACHE.clear()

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

    def test_missing_scorecard_never_reports_complete_risk(self) -> None:
        for name, scored, missing in (("axios", 12, 2), ("koa", 43, 8), ("gin", 20, 9)):
            with self.subTest(name=name):
                report = json.loads((Path(__file__).parent / "samples" / f"{name}_bear.json").read_text(encoding="utf-8"))
                summary = bear_poc.compute_inheritance_metrics(report["nodes"], decay=0.7)
                self.assertEqual(summary["scorecard_evaluated_dependencies"], scored)
                self.assertEqual(summary["scorecard_missing_dependencies"], missing)
                self.assertEqual(summary["scorecard_coverage_status"], "partial")
                self.assertEqual(summary["dependency_osv_coverage_status"], "complete")
                self.assertEqual(summary["inherited_risk_status"], "partial_scorecard_coverage")

    def test_cyclonedx_sbom_reconstructs_bfs_depths_and_edges(self) -> None:
        sbom = {
            "bomFormat": "CycloneDX",
            "metadata": {"component": {"bom-ref": "root", "name": "app", "version": "1.0.0"}},
            "components": [
                {"bom-ref": "a", "name": "pkg-a", "version": "1.0.0", "purl": "pkg:npm/pkg-a@1.0.0"},
                {"bom-ref": "b", "name": "pkg-b", "version": "2.0.0", "purl": "pkg:npm/pkg-b@2.0.0"},
                {"bom-ref": "c", "name": "pkg-c", "version": "3.0.0", "purl": "pkg:npm/pkg-c@3.0.0"},
            ],
            "dependencies": [
                {"ref": "root", "dependsOn": ["a"]},
                {"ref": "a", "dependsOn": ["b"]},
                {"ref": "b", "dependsOn": ["c"]},
            ],
        }
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "sbom.cdx.json"
            p.write_text(json.dumps(sbom), encoding="utf-8")
            pkgs, edges, mode = bear_poc.parse_syft_sbom_with_edges(str(p), max_depth=3)

        self.assertEqual(mode, "sbom_dependency_graph")
        self.assertEqual(len(edges), 3)
        by_name = {p["name"]: p["depth"] for p in pkgs}
        self.assertEqual(by_name, {"app": 0, "pkg-a": 1, "pkg-b": 2, "pkg-c": 3})

    def test_osv_alias_deduplication_collapses_ghsa_pysec_cve(self) -> None:
        records = [
            {
                "id": "GHSA-xxxx-1111-2222",
                "aliases": ["CVE-2026-9999"],
                "affected": [{"ranges": [{"events": [{"introduced": "0"}, {"fixed": "2.1.0"}]}]}],
            },
            {
                "id": "PYSEC-2026-42",
                "aliases": ["CVE-2026-9999", "GHSA-xxxx-1111-2222"],
                "affected": [{"ranges": [{"events": [{"introduced": "0"}, {"fixed": "2.1.0"}]}]}],
            },
            {
                "id": "GHSA-yyyy-3333-4444",
                "aliases": [],
                "affected": [{"ranges": [{"events": [{"fixed": "3.0.0"}]}]}],
            },
        ]
        dedup = bear_poc.deduplicate_advisories(records)
        self.assertEqual(len(dedup["unique_groups"]), 2)
        self.assertEqual(dedup["fixed_versions"], ["2.1.0", "3.0.0"])

    def test_disk_cache_avoids_duplicate_network_calls(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bear_poc.set_cache_dir(tmp)
            fake_resp = mock.MagicMock()
            fake_resp.__enter__.return_value = fake_resp
            fake_resp.status = 200
            fake_resp.read.return_value = b'{"score": 8.5}'

            with mock.patch("urllib.request.urlopen", return_value=fake_resp) as m_open:
                s1, d1 = bear_poc.http_json("https://api.securityscorecards.dev/projects/github.com/org/repo")
                s2, d2 = bear_poc.http_json("https://api.securityscorecards.dev/projects/github.com/org/repo")

            self.assertEqual((s1, d1), (200, {"score": 8.5}))
            self.assertEqual((s2, d2), (200, {"score": 8.5}))
            self.assertEqual(m_open.call_count, 1)
    def test_go_falls_back_to_requirements_on_404(self) -> None:
        req_payload = {
            "go": {
                "directDependencies": [{"name": "github.com/spf13/pflag", "requirement": "v1.0.5"}],
                "indirectDependencies": [{"name": "gopkg.in/yaml.v3", "requirement": "v3.0.1"}],
            }
        }
        with mock.patch("bear_poc.http_json", side_effect=[(404, None), (200, req_payload)]):
            nodes, edges, mode = bear_poc.fetch_deps_dev_graph_with_edges(
                "go", "github.com/spf13/cobra", "v1.8.1", max_depth=3
            )

        self.assertEqual(mode, "deps_dev_go_requirements")
        self.assertEqual([(n["name"], n["depth"]) for n in nodes], [
            ("github.com/spf13/cobra", 0),
            ("github.com/spf13/pflag", 1),
            ("gopkg.in/yaml.v3", None),
        ])
        self.assertEqual(len(edges), 1)

if __name__ == "__main__":
    unittest.main()
