import json
import tempfile
import unittest
from pathlib import Path

from export_dataset import aggregate_snapshots


class TestExportDataset(unittest.TestCase):
    def test_shared_dependencies_and_depth_summary(self) -> None:
        snap_a = {
            "summary": {
                "root_package": "npm/app-a@1.0.0",
                "root_repo": "github.com/org/app-a",
                "root_scorecard": 8.0,
                "total_dependencies_analyzed": 2,
                "scorecard_coverage_pct": 100.0,
                "mean_dependency_scorecard": 5.0,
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
                    "osv_status": "evaluated",
                    "osv_vulns": 1,
                },
                {
                    "system": "npm",
                    "package": "only-a",
                    "version": "2.0.0",
                    "depth": 1,
                    "repo": "github.com/org/only-a",
                    "scorecard": 7.0,
                    "scorecard_date": "2026-11-01",
                    "osv_status": "unknown",
                    "osv_vulns": None,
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

        self.assertEqual(len(tables["shared_dependencies"]), 1)
        shared = tables["shared_dependencies"][0]
        self.assertEqual(shared["package"], "shared-util")
        self.assertEqual(shared["shared_across_roots"], 2)
        self.assertEqual(shared["min_depth"], 1)
        self.assertEqual(shared["max_depth"], 2)

        # Scan-date span for app-a: 2026-12-01 minus 2025-12-01 = 365 days
        self.assertEqual(tables["roots"][0]["scan_date_span_days"], 365)

        # Depth 1 has 1 unknown OSV (only-a) and 1 evaluated OSV (shared-util)
        depth_1 = next(r for r in tables["depth_summary"] if r["depth"] == 1)
        self.assertEqual(depth_1["osv_unknown"], 1)
        self.assertEqual(depth_1["osv_evaluated"], 1)
        self.assertEqual(depth_1["total_osv_vulns_evaluated_only"], 1)


if __name__ == "__main__":
    unittest.main()