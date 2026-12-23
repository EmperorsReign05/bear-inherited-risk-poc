"""Offline paired comparison of direct and transitive Scorecard results."""
from __future__ import annotations

import argparse
import csv
from collections import defaultdict
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from statistics import mean, median


@dataclass(frozen=True)
class Observation:
    depth: int
    identity: tuple[str, ...]
    score: float | None
    scanned: date | None


def read_packages(path: Path) -> dict[str, list[Observation]]:
    roots = defaultdict(list)
    with path.open(encoding="utf-8", newline="") as source:
        for row in csv.DictReader(source):
            observations = roots[row["root_package"]]
            depth = int(row["depth"]) if row["depth"] else None
            if depth is None or depth <= 0 or row.get("depth_evidence") != "recorded_graph":
                continue
            repo = row["repo"].strip().rstrip("/").casefold()
            identity = ("repo", repo) if repo else (
                "package", row["system"], row["package"], row["version"],
            )
            raw_score = row["scorecard_score"]
            score = float(raw_score) if raw_score and repo and row["scorecard_status"] == "evaluated" else None
            if score is not None and not 0 <= score <= 10:
                raise ValueError(f"Scorecard score outside [0, 10]: {score}")
            raw_date = row["scorecard_date"].strip()
            scanned = date.fromisoformat(raw_date[:10]) if raw_date else None
            observations.append(Observation(depth, identity, score, scanned))
    return dict(roots)


def deduplicate(observations: list[Observation], as_of: date) -> list[Observation]:
    """Assign identities to their nearest depth; prefer newest usable evidence there."""
    by_identity = defaultdict(list)
    for obs in observations:
        if obs.scanned is not None and obs.scanned > as_of:
            obs = Observation(obs.depth, obs.identity, None, None)
        by_identity[obs.identity].append(obs)

    def evidence_rank(obs: Observation) -> tuple[int, bool, date]:
        return -obs.depth, obs.score is not None, obs.scanned or date.min

    selected = []
    for identity, candidates in by_identity.items():
        best = max(candidates, key=evidence_rank)
        if any(obs.score != best.score and evidence_rank(obs) == evidence_rank(best) for obs in candidates):
            raise ValueError(f"Conflicting scores for {identity} at the same scan date")
        selected.append(best)
    return selected


def summarize(observations: list[Observation], as_of: date, max_age: int | None):
    values = []
    for obs in observations:
        if obs.scanned is not None and obs.scanned > as_of:
            continue  # Never use future evidence, including in the unfiltered comparison.
        if obs.score is None:
            continue
        if max_age is not None and (
            obs.scanned is None or (as_of - obs.scanned).days > max_age
        ):
            continue
        values.append(obs.score)
    n = len(observations)
    if not n:
        return n, 0, None, None, None
    missing = n - len(values)
    return n, len(values), mean(values) if values else None, sum(values) / n, (sum(values) + 10 * missing) / n


def comparisons(roots: dict[str, list[Observation]], as_of: date):
    for name, observations in sorted(roots.items()):
        unique = deduplicate(observations, as_of)
        for scenario, max_age in (("package_rows", None), ("repo_deduped", None),
                                  ("fresh_30d", 30), ("fresh_90d", 90), ("fresh_180d", 180)):
            rows = observations if scenario == "package_rows" else unique
            direct = summarize([r for r in rows if r.depth == 1], as_of, max_age)
            deep = summarize([r for r in rows if r.depth >= 2], as_of, max_age)
            paired = direct[2] is not None and deep[2] is not None
            has_both_groups = direct[0] > 0 and deep[0] > 0
            yield {
                "root": name, "scenario": scenario,
                "direct_total": direct[0], "direct_scored": direct[1], "direct_mean": direct[2],
                "transitive_total": deep[0], "transitive_scored": deep[1], "transitive_mean": deep[2],
                "delta": deep[2] - direct[2] if paired else None,
                "delta_min": deep[3] - direct[4] if has_both_groups else None,
                "delta_max": deep[4] - direct[3] if has_both_groups else None,
            }


def direct_scan_table(packages: Path, as_of: date) -> str:
    roots = read_packages(packages)
    with packages.open(encoding="utf-8", newline="") as source:
        package_rows = list(csv.DictReader(source))
        root_scores = {
            row["root_package"]: float(row["scorecard_score"])
            for row in package_rows
            if row["depth"] == "0" and row["scorecard_score"]
            and row["scorecard_status"] == "evaluated"
        }
    eligible = {row["root_package"] for row in package_rows if row["depth"] != "0"}
    cohort = {name: deduplicate(roots.get(name, []), as_of) for name in eligible if root_scores.get(name, -1) >= 7}
    lines = [
        "| Score freshness | Scope | Roots flagged | New roots flagged | Distinct low-scoring repos | Additional distinct repos |",
        "| --- | --- | ---: | ---: | ---: | ---: |",
    ]
    for label, max_age in (("No cutoff", None), ("≤90 days", 90)):
        flagged = {"direct": set(), "all": set()}
        repos = {"direct": set(), "all": set()}
        for name, observations in cohort.items():
            for obs in observations:
                if obs.score is None or obs.score > 4:
                    continue
                if max_age is not None and (
                    obs.scanned is None or not 0 <= (as_of - obs.scanned).days <= max_age
                ):
                    continue
                flagged["all"].add(name)
                repos["all"].add(obs.identity)
                if obs.depth == 1:
                    flagged["direct"].add(name)
                    repos["direct"].add(obs.identity)
        for scope, title in (("direct", "Direct only"), ("all", "All verified depths")):
            new_roots = len(flagged["all"] - flagged["direct"]) if scope == "all" else 0
            new_repos = len(repos["all"] - repos["direct"]) if scope == "all" else 0
            lines.append(f"| {label} | {title} | {len(flagged[scope])} / {len(cohort)} | {new_roots} | {len(repos[scope])} | {new_repos} |")
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--packages", type=Path, default=Path("dataset/packages.csv"))
    parser.add_argument("--as-of", type=date.fromisoformat, required=True)
    parser.add_argument("--out", type=Path, default=Path("dataset/within_root_depth.csv"))
    parser.add_argument("--update-direct-scan", action="store_true", help="Update the generated README table")
    parser.add_argument("--check-direct-scan", action="store_true", help="Verify the generated README table")
    args = parser.parse_args()
    if args.update_direct_scan or args.check_direct_scan:
        readme_path = Path("README.md")
        content = readme_path.read_bytes().decode("utf-8")
        start_marker = "<!-- direct-scan-table:start -->"
        end_marker = "<!-- direct-scan-table:end -->"
        start = content.index(start_marker) + len(start_marker)
        end = content.index(end_marker, start)
        newline = "\r\n" if "\r\n" in content else "\n"
        expected = newline + direct_scan_table(args.packages, args.as_of).replace("\n", newline) + newline
        if args.check_direct_scan and content[start:end] != expected:
            parser.error("README direct-scan table is out of date")
        if args.update_direct_scan:
            readme_path.write_bytes((content[:start] + expected + content[end:]).encode("utf-8"))
    rows = list(comparisons(read_packages(args.packages), args.as_of))
    if not rows:
        parser.error("packages CSV has no data rows")
    with args.out.open("w", newline="", encoding="utf-8") as out:
        writer = csv.DictWriter(out, fieldnames=list(rows[0]), lineterminator="\n")
        writer.writeheader()
        for row in rows:
            writer.writerow({k: f"{v:.3f}" if isinstance(v, float) else v for k, v in row.items()})
    print("scenario       pairs  lower  higher  ties  median delta  missing-data bounds below zero")
    for scenario in dict.fromkeys(r["scenario"] for r in rows):
        paired = [r for r in rows if r["scenario"] == scenario and r["delta"] is not None]
        deltas = [r["delta"] for r in paired]
        mid = f"{median(deltas):+.2f}" if deltas else "n/a"
        robust = sum(r["delta_max"] < 0 for r in paired)
        lower = sum(v < -1e-9 for v in deltas)
        higher = sum(v > 1e-9 for v in deltas)
        print(f"{scenario:14} {len(deltas):5} {lower:6} {higher:7} {len(deltas)-lower-higher:5} {mid:>13} {robust:>10}")


if __name__ == "__main__":
    main()
