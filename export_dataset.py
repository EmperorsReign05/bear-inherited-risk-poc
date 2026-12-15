#!/usr/bin/env python3

from __future__ import annotations

import argparse
import csv
import json
from collections import defaultdict
from datetime import datetime
from pathlib import Path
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
        date = sc.get("date") or ""
        status = sc.get("status") or ("evaluated" if score is not None else "missing")
        return (float(score) if score is not None else None, str(date), str(status))

    score = node.get("scorecard_score", sc)
    date = node.get("scorecard_date") or node.get("scan_date") or ""
    status = node.get("scorecard_status") or ("evaluated" if score is not None else "missing")
    return (float(score) if isinstance(score, (int, float)) else None, str(date), str(status))


def normalize_node(root_package: str, node: dict[str, Any]) -> dict[str, Any]:
    score, scan_date, sc_status = extract_scorecard_fields(node)
    osv_vulns = node.get("osv_vulns", node.get("osv_count"))
    osv_status = node.get("osv_status")
    if osv_status is None:
        osv_status = "evaluated" if isinstance(osv_vulns, int) else "unknown"

    pkg_name = node.get("package") or node.get("name") or ""
    version = node.get("version") or ""
    if "@" in pkg_name and not version:
        # Preserve scoped npm names like @types/node@1.0.0
        head, tail = pkg_name.rsplit("@", 1)
        if head:
            pkg_name, version = head, tail

    return {
        "root_package": root_package,
        "system": node.get("system") or (root_package.split("/", 1)[0] if "/" in root_package else ""),
        "package": pkg_name,
        "version": version,
        "depth": int(node.get("depth", 0)),
        "repo": node.get("repo") or node.get("repository") or "",
        "scorecard_score": score,
        "scorecard_date": scan_date,
        "scorecard_status": sc_status,
        "osv_status": osv_status,
        "osv_vulns": osv_vulns if isinstance(osv_vulns, int) else None,
    }


def aggregate_snapshots(json_paths: list[Path]) -> dict[str, list[dict[str, Any]]]:
    roots_rows: list[dict[str, Any]] = []
    package_rows: list[dict[str, Any]] = []
    dep_to_roots: dict[tuple[str, str], dict[str, Any]] = {}
    depth_buckets: dict[int, list[dict[str, Any]]] = defaultdict(list)

    for path in sorted(json_paths):
        data = json.loads(path.read_text(encoding="utf-8"))
        summary = data.get("summary", {})
        nodes = data.get("nodes", [])
        root_pkg = summary.get("root_package") or path.stem

        normalized = [normalize_node(root_pkg, n) for n in nodes]
        package_rows.extend(normalized)

        parsed_dates = [d for n in normalized if (d := parse_iso_date(n["scorecard_date"])) is not None]
        scan_span_days = (max(parsed_dates) - min(parsed_dates)).days if len(parsed_dates) >= 2 else ""

        roots_rows.append(
            {
                "source_file": path.name,
                "root_package": root_pkg,
                "root_repo": summary.get("root_repo", ""),
                "root_scorecard": summary.get("root_scorecard", ""),
                "dependencies_analyzed": summary.get("total_dependencies_analyzed", max(len(normalized) - 1, 0)),
                "scorecard_coverage_pct": summary.get("scorecard_coverage_pct", ""),
                "mean_dependency_scorecard": summary.get("mean_dependency_scorecard", ""),
                "total_osv_vulnerabilities": summary.get("total_osv_vulnerabilities", ""),
                "osv_totals_scope": summary.get("osv_totals_scope", "legacy_snapshot"),
                "scan_date_span_days": scan_span_days,
            }
        )

        for row in normalized:
            depth_buckets[row["depth"]].append(row)
            if row["depth"] == 0:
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
                    "osv_vulns_max": row["osv_vulns"],
                },
            )
            entry["roots"].add(root_pkg)
            entry["min_depth"] = min(entry["min_depth"], row["depth"])
            entry["max_depth"] = max(entry["max_depth"], row["depth"])
            if not entry["repo"] and row["repo"]:
                entry["repo"] = row["repo"]
            if entry["scorecard_score"] is None and row["scorecard_score"] is not None:
                entry["scorecard_score"] = row["scorecard_score"]
            if row["osv_vulns"] is not None:
                prev = entry["osv_vulns_max"]
                entry["osv_vulns_max"] = row["osv_vulns"] if prev is None else max(prev, row["osv_vulns"])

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
        depth_rows.append(
            {
                "depth": depth,
                "packages": len(rows),
                "scorecard_evaluated": len(scores),
                "scorecard_coverage_pct": round(100.0 * len(scores) / len(rows), 1) if rows else 0.0,
                "mean_scorecard": round(sum(scores) / len(scores), 2) if scores else "",
                "min_scorecard": min(scores) if scores else "",
                "osv_evaluated": len(osv_eval),
                "osv_unknown": osv_unknown,
                "total_osv_vulns_evaluated_only": sum(osv_eval) if osv_eval else "",
            }
        )

    return {
        "roots": roots_rows,
        "packages": package_rows,
        "shared_dependencies": shared_rows,
        "depth_summary": depth_rows,
    }


def write_csv(path: Path, rows: list[dict[str, Any]], fieldnames: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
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

    # Deduplicate while preserving order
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
            "scorecard_coverage_pct",
            "mean_dependency_scorecard",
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
            "repo",
            "scorecard_score",
            "scorecard_date",
            "scorecard_status",
            "osv_status",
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
            "osv_evaluated",
            "osv_unknown",
            "total_osv_vulns_evaluated_only",
        ],
    )

    print(
        f"Exported {len(unique_files)} snapshots -> {out_dir}/ "
        f"({len(tables['packages'])} package rows, "
        f"{len(tables['shared_dependencies'])} shared dependencies)"
    )


if __name__ == "__main__":
    main()