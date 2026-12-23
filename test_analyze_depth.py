import unittest
import csv
from datetime import date
from itertools import permutations
from pathlib import Path
from tempfile import TemporaryDirectory

from analyze_depth import Observation, comparisons, deduplicate, direct_scan_table, summarize


AS_OF = date(2026, 12, 15)
FRESH = date(2026, 12, 10)
STALE = date(2026, 6, 10)


def obs(name, depth, score, scanned=FRESH):
    return Observation(depth, ("repo", name), score, scanned)


class DepthAnalysisTests(unittest.TestCase):
    def test_direct_scan_counts_distinct_repos_and_excludes_unknown_and_stale(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "packages.csv"
            fields = ["root_package", "depth", "depth_evidence", "repo", "system", "package", "version",
                      "scorecard_score", "scorecard_status", "scorecard_date"]
            with path.open("w", newline="", encoding="utf-8") as output:
                writer = csv.DictWriter(output, fieldnames=fields)
                writer.writeheader()
                for root, depth, repo, score, scanned in [
                    ("a", 0, "root-a", 8, FRESH), ("b", 0, "root-b", 7, FRESH),
                    ("a", 1, "direct", 3, FRESH), ("a", 2, "direct", 3, FRESH),
                    ("a", 2, "shared", 2, FRESH), ("b", 2, "shared", 2, FRESH),
                    ("b", 1, "stale", 1, STALE), ("b", 1, "unknown", "", FRESH),
                ]:
                    writer.writerow(dict(root_package=root, depth=depth, depth_evidence="recorded_graph", repo=repo,
                                         system="npm", package=repo, version="1",
                                         scorecard_score=score, scorecard_status="evaluated",
                                         scorecard_date=scanned.isoformat()))
            table = direct_scan_table(path, AS_OF)
            self.assertIn("| No cutoff | All verified depths | 2 / 2 | 0 | 3 | 1 |", table)
            self.assertIn("| ≤90 days | All verified depths | 2 / 2 | 1 | 2 | 1 |", table)

    def test_deduplication_uses_nearest_depth_and_newest_evidence(self):
        old = obs("x", 1, 3, STALE)
        current = obs("x", 1, 7)
        deep = obs("x", 2, 8)
        self.assertEqual(deduplicate([deep, old, current], AS_OF), [current])

    def test_future_duplicate_does_not_hide_valid_observation(self):
        valid = obs("a", 1, 4)
        future = obs("a", 1, 9, date(2026, 12, 16))
        self.assertEqual(deduplicate([future, valid], AS_OF), [valid])

    def test_only_conflicts_in_preferred_evidence_are_errors(self):
        old = obs("a", 1, 3, STALE)
        old_conflict = obs("a", 1, 4, STALE)
        current = obs("a", 1, 7)
        for rows in permutations([old, old_conflict, current]):
            self.assertEqual(deduplicate(list(rows), AS_OF), [current])
        with self.assertRaisesRegex(ValueError, "Conflicting scores"):
            deduplicate([old, old_conflict], AS_OF)

    def test_missing_and_stale_are_not_zero_but_widen_bounds(self):
        self.assertEqual(summarize([obs("a", 1, 8), obs("b", 1, None),
                                    obs("c", 1, 2, STALE)], AS_OF, 90),
                         (3, 1, 8, 8 / 3, 28 / 3))

    def test_cutoff_includes_exact_boundary_and_excludes_future(self):
        rows = [obs("a", 1, 4, date(2026, 11, 15)),
                obs("b", 1, 9, date(2026, 12, 16)),
                obs("c", 1, 3, None)]
        self.assertEqual(summarize(rows, AS_OF, 30)[:3], (3, 1, 4))
        self.assertEqual(summarize(rows, AS_OF, None)[:3], (3, 2, 3.5))

    def test_comparison_is_within_root_and_does_not_require_root_score(self):
        roots = {"paired": [obs("a", 1, 8), obs("b", 2, 2), obs("unknown", 3, None)],
                 "direct_only": [obs("c", 1, 4)], "transitive_only": [obs("d", 2, 5)]}
        out = {r["root"]: r for r in comparisons(roots, AS_OF) if r["scenario"] == "repo_deduped"}
        self.assertEqual(out["paired"]["delta"], -6)
        self.assertEqual(out["paired"]["delta_min"], -7)
        self.assertEqual(out["paired"]["delta_max"], -2)
        self.assertIsNone(out["direct_only"]["delta"])
        self.assertIsNone(out["transitive_only"]["delta"])

    def test_excluding_stale_data_can_remove_an_entire_pair(self):
        roots = {"x": [obs("a", 1, 8), obs("b", 2, 2, STALE)]}
        out = {r["scenario"]: r for r in comparisons(roots, AS_OF)}
        self.assertIsNone(out["fresh_90d"]["delta"])
        self.assertEqual(out["fresh_90d"]["transitive_total"], 1)
        self.assertEqual(out["fresh_90d"]["transitive_scored"], 0)
