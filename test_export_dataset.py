import json
import tempfile
import unittest
from pathlib import Path

from export_dataset import aggregate_snapshots, normalize_node


class TestExportDataset(unittest.TestCase):
    def test_shared_legacy_counts_remain_separate_from_evaluated_counts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            paths = []
            for index, status in enumerate((None, "evaluated")):
                node = {"system": "npm", "name": "shared", "version": "1", "depth": 1, "osv_vulns": 3 if status is None else 0}
                if status:
                    node["osv_status"] = status
                snapshot = {"summary": {"root_package": f"npm/root{index}@1"}, "nodes": [node]}
                path = Path(tmp) / f"{index}.json"
                path.write_text(json.dumps(snapshot), encoding="utf-8")
                paths.append(path)
            row = aggregate_snapshots(paths)["shared_dependencies"][0]
        self.assertEqual(row["max_osv_vulns"], 0)
        self.assertEqual(row["max_legacy_osv_vulns"], 3)

    def test_depth_requires_a_saved_path_from_the_root(self) -> None:
        snapshot = {"summary": {"root_package": "npm/root@1", "graph_mode": "deps_dev_graph"},
                    "nodes": [{"system": "npm", "name": "root", "version": "1", "depth": 0},
                              {"system": "npm", "name": "a", "version": "1", "depth": 1},
                              {"system": "npm", "name": "b", "version": "1", "depth": 2}],
                    "edges": [{"source": "npm/root@1", "target": "npm/a@1"}]}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "test.json"
            path.write_text(json.dumps(snapshot), encoding="utf-8")
            rows = aggregate_snapshots([path])["packages"]
        self.assertEqual([r["depth_evidence"] for r in rows], ["recorded_graph", "recorded_graph", "unverified"])

    def test_legacy_numeric_osv_count_is_unverified(self) -> None:
        row = normalize_node("npm/root@1", {"name": "a", "version": "1", "depth": 1, "osv_vulns": 0})
        self.assertEqual(row["osv_status"], "legacy_unverified")
        self.assertEqual(row["osv_vulns"], 0)
        failed = normalize_node("npm/root@1", {"name": "a", "depth": 1, "osv_status": "unknown", "osv_reason": "http_503"})
        self.assertEqual(failed["osv_reason"], "http_503")

    def test_shared_dependencies_monorepo_checks_and_staleness(self) -> None:
        snap_a = {
            "summary": {
                "root_package": "npm/app-a@1.0.0",
                "root_repo": "github.com/org/app-a",
                "root_scorecard": 8.0,
                "total_dependencies_analyzed": 3,
                "scorecard_coverage_pct": 100.0,
                "mean_dependency_scorecard": 4.33,
                "total_osv_vulnerabilities": 1,
                "osv_totals_scope": "all_packages",
            },
            "nodes": [
                {
                    "system": "npm",
                    "package": "app-a",
                    "version": "1.0.0",
                    "depth": 0,
                    "repo": "github.com/org/app-a",
                    "scorecard": 8.0,
                    "scorecard_date": "2026-12-01",
                    "checks": [
                        {"name": "Maintained", "score": 10},
                        {"name": "Code-Review", "score": 8},
                    ],
                    "osv_status": "evaluated",
                    "osv_vulns": 0,
                },
                {
                    "system": "npm",
                    "package": "mono-pkg-1",
                    "version": "1.0.0",
                    "depth": 1,
                    "repo": "github.com/org/monorepo",
                    "scorecard": 7.0,
                    "scorecard_date": "2026-11-15",
                    "checks": [
                        {"name": "Maintained", "score": 8},
                        {"name": "Code-Review", "score": -1},
                    ],
                    "osv_status": "unknown",
                    "osv_vulns": None,
                },
                {
                    "system": "npm",
                    "package": "mono-pkg-2",
                    "version": "1.0.0",
                    "depth": 1,
                    "repo": "github.com/org/monorepo",
                    "scorecard": 7.0,
                    "scorecard_date": "2026-11-15",
                    "checks": [{"name": "Maintained", "score": 8}],
                    "osv_status": "evaluated",
                    "osv_vulns": 0,
                },
                {
                    "system": "npm",
                    "package": "shared-util",
                    "version": "1.1.0",
                    "depth": 2,
                    "repo": "github.com/org/shared-util",
                    "scorecard": 3.0,
                    "scorecard_date": "2025-12-01",
                    "checks": [
                        {"name": "Maintained", "score": 0},
                        {"name": "Code-Review", "score": 0},
                    ],
                    "osv_status": "evaluated",
                    "osv_vulns": 1,
                },
            ],
        }
        snap_b = {
            "summary": {
                "root_package": "npm/app-b@2.0.0",
                "root_repo": "github.com/org/app-b",
                "root_scorecard": 7.5,
                "total_dependencies_analyzed": 1,
                "scorecard_coverage_pct": 100.0,
                "mean_dependency_scorecard": 3.0,
                "total_osv_vulnerabilities": 1,
                "osv_totals_scope": "all_packages",
            },
            "nodes": [
                {
                    "system": "npm",
                    "package": "app-b",
                    "version": "2.0.0",
                    "depth": 0,
                    "repo": "github.com/org/app-b",
                    "scorecard": 7.5,
                    "scorecard_date": "2026-12-05",
                    "osv_status": "evaluated",
                    "osv_vulns": 0,
                },
                {
                    "system": "npm",
                    "package": "shared-util",
                    "version": "1.1.0",
                    "depth": 1,
                    "repo": "github.com/org/shared-util",
                    "scorecard": 3.0,
                    "scorecard_date": "2025-12-01",
                    "checks": [{"name": "Maintained", "score": 0}],
                    "osv_status": "evaluated",
                    "osv_vulns": 1,
                },
            ],
        }

        with tempfile.TemporaryDirectory() as tmp:
            p1 = Path(tmp) / "a_bear.json"
            p2 = Path(tmp) / "b_bear.json"
            p1.write_text(json.dumps(snap_a), encoding="utf-8")
            p2.write_text(json.dumps(snap_b), encoding="utf-8")
            tables = aggregate_snapshots([p1, p2])

        # Shared dependency detected across both roots
        self.assertEqual(len(tables["shared_dependencies"]), 1)
        self.assertEqual(tables["shared_dependencies"][0]["package"], "shared-util")

        # Monorepo fan-in deduplicates mono-pkg-1 and mono-pkg-2 -> (7.0 + 3.0) / 2 = 5.0
        root_a = tables["roots"][0]
        self.assertEqual(root_a["unique_dependency_repos"], 2)
        self.assertEqual(root_a["repo_deduped_mean_scorecard"], 5.0)
        self.assertEqual(root_a["scan_date_span_days"], 365)
        self.assertEqual(len(tables["monorepo_fan_in"]), 1)
        self.assertEqual(tables["monorepo_fan_in"][0]["package_count"], 2)

        # Depth 2 scan age is 365 days (>90d = 100%)
        depth_2 = next(r for r in tables["depth_summary"] if r["depth"] == 2)
        self.assertEqual(depth_2["median_scan_age_days"], 365.0)
        self.assertEqual(depth_2["pct_scans_older_than_90d"], 100.0)

        # Check-depth breakdown separates unavailable (-1) from zero scores
        cr_d1 = next(
            r for r in tables["check_depth_summary"]
            if r["depth"] == 1 and r["check_name"] == "Code-Review"
        )
        self.assertEqual(cr_d1["unavailable_count"], 1)
        self.assertEqual(cr_d1["evaluated"], 0)

        maint_d2 = next(
            r for r in tables["check_depth_summary"]
            if r["depth"] == 2 and r["check_name"] == "Maintained"
        )
        self.assertEqual(maint_d2["pct_zero_score"], 100.0)


if __name__ == "__main__":
    unittest.main()
