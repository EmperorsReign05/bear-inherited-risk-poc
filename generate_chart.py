#!/usr/bin/env python3

from __future__ import annotations

import argparse
import csv
import html
from pathlib import Path


def read_csv(path: Path) -> list[dict[str, str]]:
    if not path.exists():
        return []
    with path.open("r", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def build_svg(depth_rows: list[dict[str, str]], check_rows: list[dict[str, str]]) -> str:
    width, height = 920, 380
    svg: list[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}" font-family="-apple-system,BlinkMacSystemFont,Segoe UI,Helvetica,Arial,sans-serif">',
        f'<rect width="{width}" height="{height}" fill="#ffffff"/>',
        '<rect x="1" y="1" width="918" height="378" rx="8" fill="none" stroke="#e5e7eb" stroke-width="1"/>',
    ]

    # --- Left Panel: Mean Scorecard & Coverage % by Hop Depth ---
    lx, ly, lw, lh = 56, 62, 370, 245
    svg.append('<text x="56" y="34" font-size="15" font-weight="600" fill="#111827">Scorecard Score &amp; Coverage by Hop Depth</text>')
    svg.append('<text x="56" y="50" font-size="11" fill="#6b7280">Bars: mean Scorecard (0-10)  |  Line: Scorecard coverage (%)</text>')

    # Horizontal gridlines (0, 2.5, 5, 7.5, 10)
    for tick in (0, 2.5, 5.0, 7.5, 10.0):
        y = ly + lh - (tick / 10.0) * lh
        svg.append(f'<line x1="{lx}" y1="{y:.1f}" x2="{lx + lw}" y2="{y:.1f}" stroke="#f3f4f6" stroke-width="1"/>')
        svg.append(f'<text x="{lx - 8}" y="{y + 4:.1f}" text-anchor="end" font-size="10" fill="#6b7280">{tick:g}</text>')

    n = max(len(depth_rows), 1)
    step = lw / n
    bar_w = min(46.0, step * 0.48)
    line_pts: list[tuple[float, float, float]] = []

    for idx, row in enumerate(depth_rows):
        cx = lx + step * idx + step / 2.0
        mean_val = float(row["mean_scorecard"]) if row.get("mean_scorecard") else 0.0
        cov_val = float(row["scorecard_coverage_pct"]) if row.get("scorecard_coverage_pct") else 0.0
        pkg_cnt = row.get("packages", "0")
        depth_lbl = f'D{row["depth"]}' if row["depth"] != "0" else "Root (D0)"

        bh = (mean_val / 10.0) * lh
        by = ly + lh - bh
        svg.append(
            f'<rect x="{cx - bar_w / 2:.1f}" y="{by:.1f}" width="{bar_w:.1f}" height="{bh:.1f}" '
            f'rx="4" fill="#2563eb" opacity="0.88"/>'
        )
        svg.append(
            f'<text x="{cx:.1f}" y="{by - 6:.1f}" text-anchor="middle" font-size="11" '
            f'font-weight="600" fill="#1d4ed8">{mean_val:.2f}</text>'
        )
        svg.append(
            f'<text x="{cx:.1f}" y="{ly + lh + 18}" text-anchor="middle" font-size="11" fill="#111827">{html.escape(depth_lbl)}</text>'
        )
        svg.append(
            f'<text x="{cx:.1f}" y="{ly + lh + 32}" text-anchor="middle" font-size="10" fill="#6b7280">n={html.escape(pkg_cnt)}</text>'
        )

        cy = ly + lh - (cov_val / 100.0) * lh
        line_pts.append((cx, cy, cov_val))

    if len(line_pts) >= 2:
        pts_str = " ".join(f"{x:.1f},{y:.1f}" for x, y, _ in line_pts)
        svg.append(f'<polyline points="{pts_str}" fill="none" stroke="#0d9488" stroke-width="2.2"/>')
    for cx, cy, cov_val in line_pts:
        svg.append(f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="4" fill="#ffffff" stroke="#0d9488" stroke-width="2.2"/>')
        svg.append(
            f'<text x="{cx:.1f}" y="{cy - 9:.1f}" text-anchor="middle" font-size="10" '
            f'font-weight="600" fill="#0f766e">{cov_val:.0f}%</text>'
        )

    # --- Right Panel: Top Zero-Score Checks (Transitive) OR OSV Advisories by Depth ---
    rx, ry, rw, rh = 490, 62, 385, 245
    trans_checks: dict[str, list[int]] = {}
    for row in check_rows:
        if int(row["depth"]) >= 1:
            ev = int(row.get("evaluated") or 0)
            zr = int(row.get("zero_score_count") or 0)
            if ev > 0:
                entry = trans_checks.setdefault(row["check_name"], [0, 0])
                entry[0] += zr
                entry[1] += ev

    if trans_checks:
        ranked = sorted(
            ((name, 100.0 * z / e, z, e) for name, (z, e) in trans_checks.items()),
            key=lambda x: (-x[1], -x[3], x[0]),
        )[:7]
        svg.append('<text x="490" y="34" font-size="15" font-weight="600" fill="#111827">Top Zero-Score Checks (Depth &gt;= 1)</text>')
        svg.append('<text x="490" y="50" font-size="11" fill="#6b7280">% of evaluated transitive dependencies scoring 0</text>')

        row_h = rh / max(len(ranked), 1)
        label_w = 148
        bar_max_w = rw - label_w - 48
        for idx, (name, pct, z, e) in enumerate(ranked):
            y = ry + idx * row_h + 6
            bw = (pct / 100.0) * bar_max_w
            svg.append(
                f'<text x="{rx + label_w - 8}" y="{y + 14:.1f}" text-anchor="end" font-size="11" fill="#111827">{html.escape(name)}</text>'
            )
            svg.append(
                f'<rect x="{rx + label_w}" y="{y + 3:.1f}" width="{bar_max_w:.1f}" height="15" rx="3" fill="#f3f4f6"/>'
            )
            svg.append(
                f'<rect x="{rx + label_w}" y="{y + 3:.1f}" width="{bw:.1f}" height="15" rx="3" fill="#d97706" opacity="0.88"/>'
            )
            svg.append(
                f'<text x="{rx + label_w + bar_max_w + 6:.1f}" y="{y + 14:.1f}" font-size="10" fill="#374151">{pct:.0f}% ({z}/{e})</text>'
            )
    else:
        svg.append('<text x="490" y="34" font-size="15" font-weight="600" fill="#111827">OSV Advisory Matches by Hop Depth</text>')
        svg.append('<text x="490" y="50" font-size="11" fill="#6b7280">Evaluated version-level OSV counts across sampled packages</text>')
        max_osv = max([int(r.get("total_osv_vulns_evaluated_only") or 0) for r in depth_rows] + [1])
        r_step = rw / max(len(depth_rows), 1)
        r_bw = min(46.0, r_step * 0.48)
        for idx, row in enumerate(depth_rows):
            cx = rx + r_step * idx + r_step / 2.0
            val = int(row.get("total_osv_vulns_evaluated_only") or 0)
            bh = (val / max_osv) * rh
            by = ry + rh - bh
            depth_lbl = f'D{row["depth"]}' if row["depth"] != "0" else "Root (D0)"
            svg.append(f'<rect x="{cx - r_bw / 2:.1f}" y="{by:.1f}" width="{r_bw:.1f}" height="{bh:.1f}" rx="4" fill="#dc2626" opacity="0.82"/>')
            svg.append(f'<text x="{cx:.1f}" y="{by - 6:.1f}" text-anchor="middle" font-size="11" font-weight="600" fill="#b91c1c">{val}</text>')
            svg.append(f'<text x="{cx:.1f}" y="{ry + rh + 18}" text-anchor="middle" font-size="11" fill="#111827">{html.escape(depth_lbl)}</text>')

    svg.append('</svg>')
    return "\n".join(svg)


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate docs/depth_trends.svg from dataset CSVs.")
    parser.add_argument("--dataset-dir", default="dataset", help="Directory containing depth_summary.csv")
    parser.add_argument("--out", default="docs/depth_trends.svg", help="Output SVG path")
    args = parser.parse_args()

    dataset_dir = Path(args.dataset_dir)
    depth_rows = read_csv(dataset_dir / "depth_summary.csv")
    if not depth_rows:
        raise SystemExit(f"Missing or empty {dataset_dir / 'depth_summary.csv'}")

    check_rows = read_csv(dataset_dir / "check_depth_summary.csv")
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(build_svg(depth_rows, check_rows), encoding="utf-8")
    print(f"Wrote {out_path}")


if __name__ == "__main__":
    main()