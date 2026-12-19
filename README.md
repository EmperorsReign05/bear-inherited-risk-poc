# BEAR Proof-of-Concept: Inherited Supply Chain Risk Analyzer

A zero-dependency Python 3 prototype built to explore data sources, API failure modes, and measurement gaps for **OpenSSF BEAR (Measuring Inherited Supply Chain Risk)**.

It resolves live transitive dependency trees via `deps.dev` (or ingests local Syft CycloneDX/SPDX SBOMs), enriches each package with **OpenSSF Scorecard** checks and **OSV.dev** vulnerability lookups, separates missing upstream data from confirmed zeros, and aggregates multiple runs into relational CSV datasets for cross-project and depth-level analysis.

---

## Key Empirical Findings (Initial Verified Runs)

Two baseline runs (`express_bear.json` and `requests_bear.json`) illustrate why a top-level Scorecard score alone does not capture lower-scoring transitive dependencies or coverage gaps:

| Metric | `npm/express@4.21.1` (`express_bear.json`) | `pypi/requests@2.32.3` (`requests_bear.json`) |
| :--- | :--- | :--- |
| **Root Repository** | `github.com/expressjs/express` | `github.com/psf/requests` |
| **Root Scorecard** | **8.9** | **7.7** |
| **Sampled Dependencies** | 34 (capped at `--limit 35`, up to `--max-depth 3`) | 4 (all at depth 1) |
| **Scorecard Coverage** | **33 / 34 (97.1%)** | **3 / 4 (75.0%)** |
| **No Scorecard Result (404)** | `fresh@0.5.2` (`github.com/jshttp/fresh`) | `certifi@2026.10.23` (`github.com/certifi/python-certifi`) |
| **Mean Dependency Scorecard** | 5.27 | 8.80 |
| **Lowest Evaluated Dependencies** | `escape-html@1.0.3` (depth 1): **2.0**<br>`ee-first@1.1.1` (depth 2): **2.0** | `idna@3.20.0` (depth 1): **8.7** |
| **OSV Advisories in Sample** | 9 (`qs`: 5, `body-parser`: 2, `path-to-regexp`: 2) | 4 (`requests`: 4) |

### Live CLI Summary Output (`npm/express@4.21.1`)

![Live Express CLI summary](docs/cli_summary.png)

### What These Runs Show (and What They Do Not)
* **Low Scorecard scores do not automatically mean active advisories:** In the Express sample, `ee-first@1.1.1` (depth 2) and `escape-html@1.0.3` (depth 1) both scored **2.0** (`Maintained: 0`, `Code-Review: 0`, `SAST: 0`), while the saved OSV lookup returned **0** advisories for them. A small, stable utility library can score `0` on `Maintained` simply because it rarely needs commits. Meanwhile, all 9 OSV advisories in the sample appeared on higher-scoring direct dependencies (`qs`, `body-parser`, `path-to-regexp`).
* **Coverage gaps can affect critical dependencies:** In `requests@2.32.3`, the three scored dependencies averaged **8.8** against the root's **7.7**, while `certifi` had no Scorecard result in that run, leaving 25% of the tree unevaluated.
* **Scan age varies within the same tree:** Saved Scorecard scan dates across dependencies of the same root package differed by over a year.

---

## Architecture & Pipeline

```text
  (--system / --package / --version)          (--sbom cyclonedx|spdx.json)
                 |                                         |
                 v                                         v
     deps.dev v3 :dependencies                    parse_syft_sbom()
     (BFS shortest-path depth)                  (flat inventory, depth=1)
                 \                                         /
                  +-------------------+-------------------+
                                      |  sliced to --limit (default 35)
                                      v
          +---------------------------+---------------------------+
          |                           |                           |
          v                           v                           v
   deps.dev version API      OpenSSF Scorecard API         OSV.dev querybatch
   (SOURCE_REPO / HOMEPAGE   (score, date, checks,         (1:1 index-aligned;
    -> [github.com/org/repo](https://github.com/org/repo))   or unindexed / no_repo)       evaluated | unknown)
          |                           |                           |
          +---------------------------+---------------------------+
                                      v
                       compute_inheritance_metrics()
                      (summary stdout + full JSON --out)
                                      |
                                      v
                            export_dataset.py
          (roots.csv, packages.csv, shared_dependencies.csv, depth_summary.csv)
```

* **Zero third-party dependencies:** Both `bear_poc.py` and `export_dataset.py` run exclusively on the Python 3 standard library (`urllib.request`, `ssl`, `json`, `csv`, `argparse`, `unittest`).

---

## Data Hygiene & Engineering Decisions

* **Strict fail-closed TLS verification:** `http_json()` uses `ssl.create_default_context()` and never disables certificate verification on SSL errors. Certificate failures are logged to `stderr` and fail the request immediately.
* **Missing OSV data is never coerced to zero:** `fetch_osv_results()` preserves 1:1 package alignment and explicitly separates:
  * `evaluated` — API succeeded (`count >= 0`, including confirmed `0` matches).
  * `unknown` — HTTP failure or truncated batch response (`count: null`).
  * `not_queried` — unsupported or missing package identifier (`count: null`).
* **Summary metrics reflect coverage honestly:**
  * Returns `total_osv_vulnerabilities: null` and `osv_totals_scope: "none_evaluated"` if every OSV lookup fails.
  * Marks partial OSV runs as `osv_totals_scope: "evaluated_packages_only"` and `inherited_risk_status: "partial_osv_coverage"`.
  * Splits missing Scorecard data into `no_repo_mapping` vs. `unindexed_by_scorecard` alongside `scorecard_coverage_pct`.
* **Cross-schema aggregation safety:** `export_dataset.py` normalizes both legacy snapshots and current snapshots without turning missing OSV counts into zeros, and reports `scan_date_span_days` per root tree.

---

## Multi-Package, Multi-Ecosystem Dataset (`export_dataset.py`)

To evaluate how Scorecard coverage, individual checks, scan staleness, and OSV exposure shift across transitive hops, the repository aggregates **13 saved snapshots** across **3 ecosystems** (**172 package rows**, **100% OSV evaluated**):

* **npm (6):** `express@4.21.1` (baseline), `koa@2.15.3`, `axios@1.7.9`, `helmet@8.0.0`, `chalk@5.3.0`, `dotenv@16.4.7` *(last three are zero-dependency controls)*
* **PyPI (5):** `requests@2.32.3` (baseline), `httpx@0.28.1`, `flask@3.1.0`, `fastapi@0.115.6`, `pydantic@2.10.3`
* **Go (2):** `github.com/spf13/cobra@v1.8.1`, `github.com/gin-gonic/gin@v1.10.0` *(resolved via `deps.dev` `:requirements` fallback)*

![Scorecard and Check Trends by Hop Depth](docs/depth_trends.svg)

```bash
python3 export_dataset.py express_bear.json requests_bear.json samples --out-dir dataset
python3 generate_chart.py --dataset-dir dataset --out docs/depth_trends.svg
```

### Does the depth signal hold within the same dependency tree?

In the saved December 2026 pilot, **transitive dependencies scored lower than direct dependencies in 5 of 7 comparable trees**, with a median difference of **−0.65 Scorecard points** after deduplicating repositories and using scans at most 90 days old. **Express and FastAPI** were the only trees where that difference stayed negative for every assignment of missing or stale scores within the recorded dependency inventory.

| Comparison | Paired roots | Lower / higher at depth ≥2 | Median difference | Negative under all missing-score assignments |
| --- | ---: | ---: | ---: | ---: |
| Package rows, no freshness cutoff | 7 | 5 / 2 | −0.87 | 2 |
| One observation per repo per root | 7 | 5 / 2 | −0.90 | 2 |
| Deduplicated, ≤30 days old | 7 | 5 / 2 | −0.74 | 2 |
| Deduplicated, ≤90 days old | 7 | 5 / 2 | −0.65 | 2 |
| Deduplicated, ≤180 days old | 7 | 5 / 2 | −0.74 | 2 |

For each root, subtract the mean Scorecard score at depth 1 from the mean at depths ≥2. The median gives each paired root equal weight. Each repository counts once, at its nearest recorded depth, using the newest usable score at that depth. Packages without a repository mapping contribute one unknown observation per package version. The freshness cutoffs use **2026-12-15**, the collection date of the 11 timestamped snapshots. The observed averages use available scores. The missing-data bounds give the smallest and largest possible difference when each unknown or excluded score varies from 0 to 10 among the recorded dependencies.

Flask and HTTPX had higher observed means for transitive dependencies. Six roots lacked scored dependencies in one or both groups. The results describe these selected snapshots, which can share repositories and were collected with package and depth caps. See the coverage counts and bounds in [the per-root CSV](dataset/within_root_depth.csv).

```sh
python analyze_depth.py --as-of 2026-12-15
```

### Coverage, Scorecard, Staleness & OSV by Hop Depth (`dataset/depth_summary.csv`)

| Depth | Packages | Scorecard Evaluated | Coverage | Mean Scorecard | Min Scorecard | Median Scan Age | Scans > 90d | OSV Advisories |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **0 (Roots)** | 13 | 12 | 92.3% | **6.58** | 4.1 | 15.0d | 0.0% | 45 |
| **1** | 92 | 83 | 90.2% | **5.47** | 2.0 | 15.0d | 16.9% | 48 |
| **2** | 51 | 40 | 78.4% | **4.08** | 2.0 | 15.0d | 0.0% | 41 |
| **3** | 16 | 11 | 68.8% | **4.56** | 2.0 | 22.0d | 18.2% | 0 |
| **Total** | **172** | **146** | **84.9%** | — | **2.0** | — | — | **134** |

### Check-Level Scorecard Breakdown by Depth (`dataset/check_depth_summary.csv`)

Composite score drops across hops are concentrated in maintenance and governance checks rather than binary or workflow hygiene checks:

| Scorecard Check | Depth 0 Mean (% Zero) | Depth 1 Mean (% Zero) | Depth 2 Mean (% Zero) | Depth 3 Mean (% Zero) |
| :--- | :---: | :---: | :---: | :---: |
| `Maintained` | 7.50 (8.3%) | 3.78 (49.4%) | 1.90 (75.0%) | **1.09** (72.7%) |
| `Code-Review` | 6.17 (16.7%) | 3.83 (22.9%) | 3.12 (32.5%) | **2.64** (54.5%) |
| `Branch-Protection` | 2.00 (33.3%) | 1.25 (67.6%) | **0.68** (82.1%) | 2.00 (60.0%) |
| `Pinned-Dependencies` | 4.25 (41.7%) | 3.91 (25.7%) | 2.37 (59.3%) | **1.44** (66.7%) |
| `Token-Permissions` | 5.67 (41.7%) | 6.52 (34.8%) | 2.96 (70.4%) | **2.22** (77.8%) |
| `SAST` | 3.25 (66.7%) | 3.70 (52.5%) | **1.05** (87.2%) | 2.09 (72.7%) |
| `Binary-Artifacts` | 10.00 (0.0%) | 10.00 (0.0%) | 10.00 (0.0%) | 10.00 (0.0%) |
| `Dangerous-Workflow` | 10.00 (0.0%) | 10.00 (0.0%) | 10.00 (0.0%) | 10.00 (0.0%) |

> *Check-level availability note: Across all 146 evaluated repositories, `Signed-Releases` returned `-1` (unavailable) in **87.5%** of observations (`98/112`), `Packaging` in **74.8%** (`86/115`), and `Branch-Protection` in **23.6%** (`33/140`).*

### Monorepo Fan-In & Cross-Ecosystem Highlights (`dataset/roots.csv`)

* **Monorepo fan-in:** In `go/github.com/gin-gonic/gin@v1.10.0`, **29** dependencies resolved to **21** unique repositories, shifting its dependency mean Scorecard from **4.24** (package-weighted) to **4.12** (repo-deduplicated).
* **Scan-date drift:** Saved Scorecard scan dates within a single tree spanned up to **573 days** (`npm/koa@2.15.3`) and **373 days** (`npm/express@4.21.1`).
* **Unindexed roots:** `pypi/fastapi@0.115.6` returned no root Scorecard score even though **87.5%** of its dependencies were scored (mean **6.99**, repo-deduplicated **7.02**).

| CSV Output | Purpose |
| :--- | :--- |
| `dataset/roots.csv` | Per-root summary with package-weighted vs. repo-deduplicated means and `scan_date_span_days` |
| `dataset/packages.csv` | Flat relational table of all 172 analyzed package rows across all 13 snapshots |
| `dataset/shared_dependencies.csv` | Shared dependencies appearing across 2+ root packages with hop-depth range and Scorecard scores |
| `dataset/depth_summary.csv` | Coverage %, mean/min Scorecard, scan-age staleness (`median`, `>90d`), and OSV counts by depth |
| `dataset/check_depth_summary.csv` | Per-check mean score, `% zero`, and `-1` unavailable counts grouped by hop depth |
| `dataset/monorepo_fan_in.csv` | Multi-package repository fan-in groups within each root tree |
| `dataset/within_root_depth.csv` | Direct and transitive Scorecard means, coverage, and missing-data bounds by root and freshness cutoff |

### 6-Package Aggregation Results (`104` Rows, `100%` OSV Evaluated)

#### Coverage, Scorecard, and Advisories by Hop Depth (`dataset/depth_summary.csv`)

| Depth | Packages | Scorecard Evaluated | Coverage | Mean Scorecard | Min Scorecard | OSV Evaluated | OSV Advisories |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **0 (Roots)** | 6 | 6 | 100.0% | **7.42** | 5.7 | 6 / 6 | 45 |
| **1** | 70 | 64 | 91.4% | **5.49** | 2.0 | 70 / 70 | 9 |
| **2** | 22 | 18 | 81.8% | **3.84** | 2.0 | 22 / 22 | 0 |
| **3** | 6 | 5 | 83.3% | **4.14** | 2.0 | 6 / 6 | 0 |
| **Total** | **104** | **93** | **89.4%** | — | **2.0** | **104 / 104** | **54** |

#### Notable Shared Dependencies (`dataset/shared_dependencies.csv`)

Across the 6 snapshots, **19 dependencies** appeared in 2 root trees (17 npm, 2 PyPI). The lowest-scoring and unindexed shared packages illustrate inherited exposure across ecosystems:

| Ecosystem | Package | Repository | Scorecard | Hop Depth | Shared Across |
| :--- | :--- | :--- | :---: | :---: | :--- |
| `npm` | `ee-first` | `github.com/jonathanong/ee-first` | **2.0** | 2 | `express@4.21.1`, `koa@2.15.3` |
| `npm` | `escape-html` | `github.com/component/escape-html` | **2.0** | 1 | `express@4.21.1`, `koa@2.15.3` |
| `npm` | `debug` | `github.com/visionmedia/debug` | **2.8** | 1 | `express@4.21.1`, `koa@2.15.3` |
| `npm` | `depd` | `github.com/dougwilson/nodejs-depd` | **2.8** | 1–2 | `express@4.21.1`, `koa@2.15.3` |
| `npm` | `destroy` | `github.com/stream-utils/destroy` | **2.8** | 1–2 | `express@4.21.1`, `koa@2.15.3` |
| `npm` | `has-tostringtag` | `github.com/inspect-js/has-tostringtag` | **3.8** | 2–3 | `axios@1.7.9`, `koa@2.15.3` |
| `npm` | `fresh` | `github.com/jshttp/fresh` | *unindexed* | 1 | `express@4.21.1`, `koa@2.15.3` |
| `pypi` | `certifi` | `github.com/certifi/python-certifi` | *unindexed* | 1 | `httpx@0.28.1`, `requests@2.32.3` |

*Note: All 19 shared dependencies returned `0` OSV advisories in these snapshots, reinforcing that low Scorecard scores and missing Scorecard coverage can surface maintenance or visibility gaps independent of current advisory counts.*

---

## Usage & Tests

### 1. Run Offline Unit Tests (No Network Required)

```bash
python3 -m unittest discover -v
```

*(On Windows, replace `python3` with `python`. These tests also run automatically on every push via `.github/workflows/ci.yml`.)*

![Offline unit test output](docs/unittest_output.png)

The **19 offline tests** cover analyzer behavior, snapshot export, and within-tree comparisons. GitHub Actions also regenerates `dataset/within_root_depth.csv` and checks it against the committed file.

### 2. Run Live Analysis

```bash
# Analyze an npm package dependency tree (prints JSON summary to stdout)
python3 bear_poc.py --system npm --package express --version 4.21.1 --max-depth 3 --limit 35

# Save the full summary + enriched node list to JSON
python3 bear_poc.py --system npm --package express --version 4.21.1 --max-depth 3 --limit 35 --out express_bear.json

# Analyze a PyPI package dependency tree
python3 bear_poc.py --system pypi --package requests --version 2.32.3 --max-depth 3 --out requests_bear.json

# Ingest a local Syft CycloneDX or SPDX JSON SBOM
syft . -o cyclonedx-json > sbom.json
python3 bear_poc.py --sbom sbom.json --out local_sbom_bear.json
```

> **Windows CA store note:** Because `bear_poc.py` enforces strict TLS verification, some Windows Python environments require pointing `SSL_CERT_FILE` at a CA bundle (e.g., via `certifi`) or running under WSL/Linux:
> ```powershell
> $env:SSL_CERT_FILE = python -c "import certifi; print(certifi.where())"
> python bear_poc.py --system npm --package express --version 4.21.1 --max-depth 3 --limit 35
> ```

### CLI Flags (`bear_poc.py`)

| Flag | Default | Description |
| :--- | :---: | :--- |
| `--system` | — | Ecosystem (`npm`, `pypi`, `go`, `cargo`, `maven`) |
| `--package` | — | Package name (e.g., `express`, `requests`) |
| `--version` | — | Exact package version (e.g., `4.21.1`) |
| `--sbom` | — | Path to a local Syft CycloneDX or SPDX JSON SBOM |
| `--max-depth` | `3` | Maximum BFS hop depth from root when querying `deps.dev` |
| `--limit` | `35` | Maximum number of packages queried against external APIs |
| `--decay` | `0.7` | Depth decay factor (`lambda in (0, 1]`) for the exploratory risk index |
| `--out` | — | File path to write the full `{ "summary": ..., "nodes": [...] }` JSON |

---

## Repository Structure

* `bear_poc.py` — Zero-dependency CLI analyzer (`deps.dev`, OpenSSF Scorecard, OSV.dev, Syft SBOM parser).
* `export_dataset.py` — Multi-snapshot aggregator generating `dataset/*.csv` (`roots`, `packages`, `shared_dependencies`, `depth_summary`).
* `analyze_depth.py` — Within-tree Scorecard comparisons using the exported package data.
* `test_bear_poc.py`, `test_export_dataset.py`, and `test_analyze_depth.py` — Offline `unittest` suite run by GitHub Actions.
* `express_bear.json` & `requests_bear.json` — Baseline pre-update snapshots (preserved for reproducibility; newer runs in `samples/` emit `osv_status`, `osv_totals_scope`, and `inherited_risk_status`).
* `samples/` — Additional npm and PyPI snapshots (`koa`, `axios`, `httpx`, `flask`).
* `dataset/` — Exported CSV tables and within-tree analysis for all 13 snapshots.
* `docs/` — Verified CLI summary and offline test screenshots.

---

## Current Scope & Known Limitations

* **Package cap:** Live runs default to `--limit 35` nodes to keep uncached traffic polite to public APIs.
* **Flat SBOM mode:** `--sbom` reads CycloneDX (`components`) and SPDX (`packages`) files as a flat inventory (`depth = 1`) without reconstructing transitive dependency edges.
* **No stored edge list:** Exported JSON files record enriched nodes and shortest-path `depth`, not raw directed parent-child edges.
* **Version-level OSV only:** OSV matches reflect version-level advisory counts and do not validate function-level reachability.
* **No GUAC integration or persistent cache yet:** Queries go directly to `deps.dev`, OpenSSF Scorecard, and OSV.dev with no GUAC collector layer or local disk cache yet.
* **No monorepo deduplication or dev/runtime split:** Multiple packages resolving to the same GitHub repository are evaluated independently, and `deps.dev` nodes are not yet partitioned by runtime vs. development scope.