"""Calculate observed-inventory Scorecard uncertainty bounds offline."""
from __future__ import annotations

import argparse
import csv
from datetime import date
from pathlib import Path

from analyze_depth import Observation, deduplicate


def summarize_inventory(rows, as_of, threshold):
    root_scores = {
        r["root_package"]: float(r["scorecard_score"])
        for r in rows if r["depth"] == "0" and r["scorecard_status"] == "evaluated" and r["scorecard_score"]
    }
    roots = {}
    for row in rows:
        if row["depth"] == "0" or root_scores.get(row["root_package"], -1) < 7:
            continue
        roots.setdefault(row["root_package"], []).append(row)

    output = []
    for root, members in sorted(roots.items()):
        for scope in ("all_recorded", "verified_direct"):
            selected_rows = members if scope == "all_recorded" else [
                r for r in members if r["depth"] == "1" and r.get("depth_evidence") == "recorded_graph"
            ]
            observations = []
            versions = {}
            for row in selected_rows:
                repo = row["repo"].strip().rstrip("/").casefold()
                identity = ("repo", repo) if repo else ("package", row["system"], row["package"], row["version"])
                raw = row["scorecard_score"]
                score = float(raw) if repo and raw and row["scorecard_status"] == "evaluated" else None
                scanned = date.fromisoformat(row["scorecard_date"][:10]) if row["scorecard_date"] else None
                depth = int(row["depth"]) if row["depth"] else 10**9
                observations.append(Observation(depth, identity, score, scanned))
                versions[(identity, depth, score, scanned)] = row.get("scorecard_version", "")
            unique = deduplicate(observations, as_of)
            low = sum(o.score is not None and o.score <= 4 and o.scanned is not None
                      and 0 <= (as_of - o.scanned).days <= 90 for o in unique)
            known = sum(o.score is not None and o.scanned is not None
                        and 0 <= (as_of - o.scanned).days <= 90 for o in unique)
            total = len(unique)
            unknown = total - known
            output.append({
                "root": root, "scope": scope, "total": total, "low": low,
                "known": known, "unknown": unknown,
                "missing_score": sum(o.score is None for o in unique),
                "missing_date": sum(o.score is not None and o.scanned is None for o in unique),
                "stale": sum(o.score is not None and o.scanned is not None and (as_of - o.scanned).days > 90 for o in unique),
                "version_unavailable": sum(not versions.get((o.identity, o.depth, o.score, o.scanned)) for o in unique),
                "lower_pct": f"{100 * low / total:.1f}" if total else "",
                "upper_pct": f"{100 * (low + unknown) / total:.1f}" if total else "",
                "threshold_pct": f"{threshold:g}",
                "triage": ("straddles" if low / total < threshold / 100 <= (low + unknown) / total
                           else "above" if low / total >= threshold / 100 else "below") if total else "no_verified_inventory",
                "depth_basis": "recorded_labels" if scope == "all_recorded" else "saved_edges",
            })
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--packages", type=Path, default=Path("dataset/packages.csv"))
    parser.add_argument("--as-of", type=date.fromisoformat, required=True)
    parser.add_argument("--threshold", type=float, default=20, help="Illustrative percentage threshold")
    parser.add_argument("--out", type=Path, default=Path("dataset/uncertainty_bounds.csv"))
    args = parser.parse_args()
    if not 0 < args.threshold <= 100:
        parser.error("threshold must be in (0, 100]")
    with args.packages.open(newline="", encoding="utf-8") as source:
        rows = summarize_inventory(list(csv.DictReader(source)), args.as_of, args.threshold)
    if not rows:
        parser.error("no eligible roots")
    with args.out.open("w", newline="", encoding="utf-8") as output:
        writer = csv.DictWriter(output, fieldnames=list(rows[0]), lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


if __name__ == "__main__":
    main()
