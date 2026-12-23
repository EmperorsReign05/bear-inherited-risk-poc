#!/usr/bin/env python3

from __future__ import annotations

import argparse
import csv
import json
from collections import defaultdict, deque
from datetime import datetime
from pathlib import Path
from statistics import median
from typing import Any


def parse_iso_date(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    for fmt in ("%Y-%m-%d", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S%z"):
        try:
            return datetime.strptime(text[:19], fmt[: len(text[:19])])
        except ValueError:
            continue
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00")).replace(tzinfo=None)
    except ValueError:
        return None


def extract_scorecard_fields(node: dict[str, Any]) -> tuple[float | None, str, str]:
    """Handle both flat and nested Scorecard node schemas."""
    sc = node.get("scorecard")
    if isinstance(sc, dict):
        score = sc.get("score")
        date = sc.get("date") or sc.get("scan_date") or ""
        status = sc.get("status") or ("evaluated" if score is not None else "missing")
        return (float(score) if isinstance(score, (int, float)) else None, str(date), str(status))

    score = node.get("scorecard_score", sc)
    date = node.get("scorecard_date") or node.get("scan_date") or ""
    status = node.get("scorecard_status") or ("evaluated" if score is not None else "missing")
    return (float(score) if isinstance(score, (int, float)) else None, str(date), str(status))


def extract_scorecard_checks(node: dict[str, Any]) -> list[tuple[str, int]]:
    """Extract (check_name, score) pairs from flat or nested Scorecard payloads."""
    raw_checks: Any = None
    sc = node.get("scorecard")
    if isinstance(sc, dict) and sc.get("checks") is not None:
        raw_checks = sc.get("checks")
    elif node.get("scorecard_checks") is not None:
        raw_checks = node.get("scorecard_checks")
    elif node.get("checks") is not None:
        raw_checks = node.get("checks")

    results: list[tuple[str, int]] = []
    if isinstance(raw_checks, dict):
        for name, val in raw_checks.items():
            if isinstance(val, (int, float)):
                results.append((str(name), int(val)))
            elif isinstance(val, dict) and isinstance(val.get("score"), (int, float)):
                results.append((str(name), int(val["score"])))
    elif isinstance(raw_checks, list):
        for item in raw_checks:
            if not isinstance(item, dict):
                continue
            name = item.get("name") or item.get("check_name")
            score = item.get("score", item.get("check_score"))
            if name and isinstance(score, (int, float)):
                results.append((str(name), int(score)))
    return results


def normalize_node(root_package: str, node: dict[str, Any]) -> dict[str, Any]:
    score, scan_date, sc_status = extract_scorecard_fields(node)
    osv_vulns = node.get("osv_vulns", node.get("osv_count"))
    osv_status = node.get("osv_status")
    if osv_status is None:
        osv_status = "legacy_unverified" if isinstance(osv_vulns, int) and not isinstance(osv_vulns, bool) else "unknown"

    pkg_name = node.get("package") or node.get("name") or ""
    version = node.get("version") or ""
    if "@" in pkg_name and not version:
        head, tail = pkg_name.rsplit("@", 1)
        if head:
            pkg_name, version = head, tail

    return {
        "root_package": root_package,
        "system": node.get("system") or (root_package.split("/", 1)[0] if "/" in root_package else ""),
        "package": pkg_name,
        "version": version,
        "depth": int(node["depth"]) if node.get("depth") is not None else None,
        "repo": (node.get("repo") or node.get("repository") or "").strip().lower(),
        "scorecard_score": score,
        "scorecard_date": scan_date,
        "scorecard_status": sc_status,
        "scorecard_version": (node.get("scorecard") or {}).get("version", "") if isinstance(node.get("scorecard"), dict) else "",
        "osv_status": osv_status,
        "osv_reason": node.get("osv_reason", ""),
        "osv_vulns": osv_vulns if isinstance(osv_vulns, int) else None,
        "checks": extract_scorecard_checks(node),
    }


def aggregate_snapshots(json_paths: list[Path]) -> dict[str, list[dict[str, Any]]]:
    roots_rows: list[dict[str, Any]] = []
    package_rows: list[dict[str, Any]] = []
    monorepo_rows: list[dict[str, Any]] = []
    dep_to_roots: dict[tuple[str, str], dict[str, Any]] = {}
    depth_buckets: dict[int, list[dict[str, Any]]] = defaultdict(list)
    depth_ages: dict[int, list[int]] = defaultdict(list)
    check_buckets: dict[tuple[int, str], list[int]] = defaultdict(list)

    for path in sorted(json_paths):
        data = json.loads(path.read_text(encoding="utf-8"))
        summary = data.get("summary", {})
        nodes = data.get("nodes", [])
        root_pkg = summary.get("root_package") or path.stem

        normalized = [normalize_node(root_pkg, n) for n in nodes]
        mode = summary.get("graph_mode")
        graph = defaultdict(list)
        for edge in data.get("edges", []):
            if isinstance(edge, dict) and isinstance(edge.get("source"), str) and isinstance(edge.get("target"), str):
                graph[edge["source"]].append(edge["target"])
        depths = {root_pkg: 0}
        queue = deque([root_pkg])
        while queue:
            source = queue.popleft()
            for target in graph[source]:
                if target not in depths:
                    depths[target] = depths[source] + 1
                    queue.append(target)
        for row in normalized:
            identity = f'{row["system"]}/{row["package"]}@{row["version"]}'
            if mode in ("deps_dev_graph", "sbom_dependency_graph") and identity in depths and depths[identity] == row["depth"]:
                row["depth_evidence"] = "recorded_graph"
            elif mode == "deps_dev_go_requirements":
                row["depth_evidence"] = "go_requirements_hint"
            else:
                row["depth_evidence"] = "unverified"

        parsed_dates = [d for n in normalized if (d := parse_iso_date(n["scorecard_date"])) is not None]
        ref_date = (
            parse_iso_date(summary.get("generated_at"))
            or parse_iso_date(summary.get("scan_date"))
            or (max(parsed_dates) if parsed_dates else None)
        )
        scan_span_days = (max(parsed_dates) - min(parsed_dates)).days if len(parsed_dates) >= 2 else ""

        # Monorepo fan-in & repo-deduplicated mean Scorecard across dependencies (depth >= 1)
        deps_only = [n for n in normalized if n["depth"] != 0]
        repo_to_pkgs: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for dep in deps_only:
            if dep["repo"]:
                repo_to_pkgs[dep["repo"]].append(dep)

        deduped_scores: list[float] = []
        for repo, members in sorted(repo_to_pkgs.items()):
            member_scores = [m["scorecard_score"] for m in members if m["scorecard_score"] is not None]
            if member_scores:
                deduped_scores.append(member_scores[0])
            if len(members) >= 2:
                monorepo_rows.append(
                    {
                        "root_package": root_pkg,
                        "repo": repo,
                        "package_count": len(members),
                        "scorecard_score": member_scores[0] if member_scores else "",
                        "packages": "; ".join(sorted({m["package"] for m in members})),
                    }
                )

        repo_deduped_mean = round(sum(deduped_scores) / len(deduped_scores), 2) if deduped_scores else ""

        roots_rows.append(
            {
                "source_file": path.name,
                "root_package": root_pkg,
                "root_repo": summary.get("root_repo", ""),
                "root_scorecard": summary.get("root_scorecard", ""),
                "dependencies_analyzed": summary.get("total_dependencies_analyzed", len(deps_only)),
                "unique_dependency_repos": len(repo_to_pkgs),
                "scorecard_coverage_pct": summary.get("scorecard_coverage_pct", ""),
                "mean_dependency_scorecard": summary.get("mean_dependency_scorecard", ""),
                "repo_deduped_mean_scorecard": repo_deduped_mean,
                "total_osv_vulnerabilities": summary.get("total_osv_vulnerabilities", ""),
                "osv_totals_scope": summary.get("osv_totals_scope", "legacy_snapshot"),
                "scan_date_span_days": scan_span_days,
            }
        )

        for row in normalized:
            package_rows.append({k: v for k, v in row.items() if k != "checks"})
            if row["depth"] is not None:
                depth_buckets[row["depth"]].append(row)

            if ref_date is not None and row["depth"] is not None:
                node_date = parse_iso_date(row["scorecard_date"])
                if node_date is not None:
                    depth_ages[row["depth"]].append(max(0, (ref_date - node_date).days))

            for check_name, check_score in row["checks"] if row["depth"] is not None else []:
                check_buckets[(row["depth"], check_name)].append(check_score)

            if row["depth"] == 0:
                continue

            if row["depth"] is None:
                continue
            key = (row["system"], row["package"])
            entry = dep_to_roots.setdefault(
                key,
                {
                    "system": row["system"],
                    "package": row["package"],
                    "repo": row["repo"],
                    "scorecard_score": row["scorecard_score"],
                    "roots": set(),
                    "min_depth": row["depth"],
                    "max_depth": row["depth"],
                    "osv_vulns_max": row["osv_vulns"] if row["osv_status"] == "evaluated" else None,
                    "legacy_osv_vulns_max": row["osv_vulns"] if row["osv_status"] == "legacy_unverified" else None,
                },
            )
            entry["roots"].add(root_pkg)
            entry["min_depth"] = min(entry["min_depth"], row["depth"])
            entry["max_depth"] = max(entry["max_depth"], row["depth"])
            if not entry["repo"] and row["repo"]:
                entry["repo"] = row["repo"]
            if entry["scorecard_score"] is None and row["scorecard_score"] is not None:
                entry["scorecard_score"] = row["scorecard_score"]
            if row["osv_status"] == "evaluated" and row["osv_vulns"] is not None:
                prev = entry["osv_vulns_max"]
                entry["osv_vulns_max"] = row["osv_vulns"] if prev is None else max(prev, row["osv_vulns"])
            if row["osv_status"] == "legacy_unverified" and row["osv_vulns"] is not None:
                prev = entry["legacy_osv_vulns_max"]
                entry["legacy_osv_vulns_max"] = row["osv_vulns"] if prev is None else max(prev, row["osv_vulns"])

    shared_rows: list[dict[str, Any]] = []
    for entry in dep_to_roots.values():
        if len(entry["roots"]) >= 2:
            shared_rows.append(
                {
                    "system": entry["system"],
                    "package": entry["package"],
                    "repo": entry["repo"],
                    "scorecard_score": "" if entry["scorecard_score"] is None else entry["scorecard_score"],
                    "shared_across_roots": len(entry["roots"]),
                    "min_depth": entry["min_depth"],
                    "max_depth": entry["max_depth"],
                    "max_osv_vulns": "" if entry["osv_vulns_max"] is None else entry["osv_vulns_max"],
                    "max_legacy_osv_vulns": "" if entry["legacy_osv_vulns_max"] is None else entry["legacy_osv_vulns_max"],
                    "root_packages": "; ".join(sorted(entry["roots"])),
                }
            )
    shared_rows.sort(key=lambda r: (-r["shared_across_roots"], r["system"], r["package"]))

    depth_rows: list[dict[str, Any]] = []
    for depth in sorted(depth_buckets):
        rows = depth_buckets[depth]
        scores = [r["scorecard_score"] for r in rows if r["scorecard_score"] is not None]
        osv_eval = [r["osv_vulns"] for r in rows if r["osv_status"] == "evaluated" and r["osv_vulns"] is not None]
        osv_unknown = sum(1 for r in rows if r["osv_status"] != "evaluated")
        ages = depth_ages.get(depth, [])
        median_age = round(float(median(ages)), 1) if ages else ""
        pct_gt_90 = round(100.0 * sum(1 for a in ages if a > 90) / len(ages), 1) if ages else ""

        depth_rows.append(
            {
                "depth": depth,
                "packages": len(rows),
                "scorecard_evaluated": len(scores),
                "scorecard_coverage_pct": round(100.0 * len(scores) / len(rows), 1) if rows else 0.0,
                "mean_scorecard": round(sum(scores) / len(scores), 2) if scores else "",
                "min_scorecard": min(scores) if scores else "",
                "median_scan_age_days": median_age,
                "pct_scans_older_than_90d": pct_gt_90,
                "osv_evaluated": len(osv_eval),
                "osv_unknown": osv_unknown,
                "total_osv_vulns_evaluated_only": sum(osv_eval) if osv_eval else "",
            }
        )

    check_depth_rows: list[dict[str, Any]] = []
    for (depth, check_name), scores in sorted(check_buckets.items()):
        valid = [s for s in scores if s >= 0]
        zeros = sum(1 for s in valid if s == 0)
        unavailable = sum(1 for s in scores if s < 0)
        check_depth_rows.append(
            {
                "depth": depth,
                "check_name": check_name,
                "observations": len(scores),
                "evaluated": len(valid),
                "unavailable_count": unavailable,
                "mean_score": round(sum(valid) / len(valid), 2) if valid else "",
                "zero_score_count": zeros,
                "pct_zero_score": round(100.0 * zeros / len(valid), 1) if valid else "",
            }
        )

    monorepo_rows.sort(key=lambda r: (-r["package_count"], r["root_package"], r["repo"]))

    return {
        "roots": roots_rows,
        "packages": package_rows,
        "shared_dependencies": shared_rows,
        "depth_summary": depth_rows,
        "check_depth_summary": check_depth_rows,
        "monorepo_fan_in": monorepo_rows,
    }


def write_csv(path: Path, rows: list[dict[str, Any]], fieldnames: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames, lineterminator="\n")
        writer.writeheader()
        for row in rows:
            writer.writerow({k: ("" if row.get(k) is None else row.get(k)) for k in fieldnames})


def main() -> None:
    parser = argparse.ArgumentParser(description="Export BEAR PoC JSON snapshots to relational CSV datasets.")
    parser.add_argument("inputs", nargs="+", help="JSON files or directories containing *_bear.json files")
    parser.add_argument("--out-dir", default="dataset", help="Output directory for CSV files (default: dataset)")
    args = parser.parse_args()

    json_files: list[Path] = []
    for raw in args.inputs:
        p = Path(raw)
        if p.is_dir():
            json_files.extend(sorted(p.glob("*_bear.json")))
        elif p.is_file():
            json_files.append(p)

    unique_files = list(dict.fromkeys(f.resolve() for f in json_files))
    if not unique_files:
        raise SystemExit("No *_bear.json files found.")

    tables = aggregate_snapshots(unique_files)
    out_dir = Path(args.out_dir)

    write_csv(
        out_dir / "roots.csv",
        tables["roots"],
        [
            "source_file",
            "root_package",
            "root_repo",
            "root_scorecard",
            "dependencies_analyzed",
            "unique_dependency_repos",
            "scorecard_coverage_pct",
            "mean_dependency_scorecard",
            "repo_deduped_mean_scorecard",
            "total_osv_vulnerabilities",
            "osv_totals_scope",
            "scan_date_span_days",
        ],
    )
    write_csv(
        out_dir / "packages.csv",
        tables["packages"],
        [
            "root_package",
            "system",
            "package",
            "version",
            "depth",
            "depth_evidence",
            "repo",
            "scorecard_score",
            "scorecard_date",
            "scorecard_status",
            "scorecard_version",
            "osv_status",
            "osv_reason",
            "osv_vulns",
        ],
    )
    write_csv(
        out_dir / "shared_dependencies.csv",
        tables["shared_dependencies"],
        [
            "system",
            "package",
            "repo",
            "scorecard_score",
            "shared_across_roots",
            "min_depth",
            "max_depth",
            "max_osv_vulns",
            "max_legacy_osv_vulns",
            "root_packages",
        ],
    )
    write_csv(
        out_dir / "depth_summary.csv",
        tables["depth_summary"],
        [
            "depth",
            "packages",
            "scorecard_evaluated",
            "scorecard_coverage_pct",
            "mean_scorecard",
            "min_scorecard",
            "median_scan_age_days",
            "pct_scans_older_than_90d",
            "osv_evaluated",
            "osv_unknown",
            "total_osv_vulns_evaluated_only",
        ],
    )
    write_csv(
        out_dir / "check_depth_summary.csv",
        tables["check_depth_summary"],
        [
            "depth",
            "check_name",
            "observations",
            "evaluated",
            "unavailable_count",
            "mean_score",
            "zero_score_count",
            "pct_zero_score",
        ],
    )
    write_csv(
        out_dir / "monorepo_fan_in.csv",
        tables["monorepo_fan_in"],
        [
            "root_package",
            "repo",
            "package_count",
            "scorecard_score",
            "packages",
        ],
    )

    print(
        f"Exported {len(unique_files)} snapshots -> {out_dir}/ "
        f"({len(tables['packages'])} package rows, "
        f"{len(tables['shared_dependencies'])} shared dependencies, "
        f"{len(tables['check_depth_summary'])} check-depth rows, "
        f"{len(tables['monorepo_fan_in'])} monorepo fan-in groups)"
    )


if __name__ == "__main__":
    main()
