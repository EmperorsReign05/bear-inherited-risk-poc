import csv
import unittest
from datetime import date
from pathlib import Path

from analyze_uncertainty import summarize_inventory


class UncertaintyTests(unittest.TestCase):
    def test_saved_inventory_bounds_and_unverified_direct_depth(self):
        with (Path(__file__).parent / "dataset" / "packages.csv").open(newline="", encoding="utf-8") as source:
            results = {(r["root"], r["scope"]): r for r in summarize_inventory(list(csv.DictReader(source)), date(2026, 12, 15), 20)}
        express = results["npm/express@4.21.1", "all_recorded"]
        self.assertEqual((express["low"], express["total"], express["unknown"]), (12, 34, 10))
        self.assertEqual((express["lower_pct"], express["upper_pct"]), ("35.3", "64.7"))
        self.assertEqual(results["npm/express@4.21.1", "verified_direct"]["triage"], "no_verified_inventory")
        requests = results["pypi/requests@2.32.3", "all_recorded"]
        self.assertEqual((requests["lower_pct"], requests["upper_pct"], requests["triage"]), ("0.0", "25.0", "straddles"))
        flask = results["pypi/flask@3.1.0", "verified_direct"]
        self.assertEqual((flask["lower_pct"], flask["upper_pct"], flask["triage"]), ("0.0", "20.0", "straddles"))


if __name__ == "__main__":
    unittest.main()
