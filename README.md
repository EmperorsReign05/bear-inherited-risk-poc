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

## Multi-Package Dataset (`export_dataset.py`)

To test cross-project overlap and depth trends across both ecosystems, the repository includes 6 saved snapshots:
* **npm:** `express@4.21.1` (root snapshot), `koa@2.15.3`, `axios@1.7.9`
* **PyPI:** `requests@2.32.3` (root snapshot), `httpx@0.28.1`, `flask@3.1.0`

Running `export_dataset.py` compiles all snapshots into four analysis-ready CSVs in `dataset/`:

| File | Purpose |
| :--- | :--- |
| `dataset/roots.csv` | Per-root summary: root Scorecard, coverage %, mean dependency score, OSV scope, and `scan_date_span_days` |
| `dataset/packages.csv` | Flat relational table of every analyzed package node across all snapshots |
| `dataset/shared_dependencies.csv` | Dependencies appearing across **2+ root packages**, with min/max hop depth, Scorecard score, and max OSV count |
| `dataset/depth_summary.csv` | Scorecard coverage %, mean/min score, and evaluated vs. unknown OSV counts grouped by hop depth (`0`, `1`, `2`, `3+`) |

```bash
python3 export_dataset.py express_bear.json requests_bear.json samples --out-dir dataset
```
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

The **8 offline tests** (`test_bear_poc.py` and `test_export_dataset.py`) verify:
1. TLS verification remains enabled (`CERT_REQUIRED`, `check_hostname=True`) after certificate errors.
2. Failed OSV batch lookups return `status: "unknown"` and `count: null` (never `0`).
3. Short/truncated OSV batch responses preserve all packages and mark missing entries `unknown`.
4. Confirmed zero-match OSV responses return `status: "evaluated"` and `count: 0`.
5. Offline metric computation on the saved `express_bear.json` fixture.
6. Summary returns `total_osv_vulnerabilities: null` and `osv_totals_scope: "none_evaluated"` when all OSV lookups fail.
7. Partial OSV coverage sets `osv_totals_scope: "evaluated_packages_only"` and `inherited_risk_status: "partial_osv_coverage"`.
8. Multi-snapshot CSV aggregation accurately computes shared dependencies across roots, scan-date span in days, and per-depth unknown vs. evaluated OSV totals.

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
* `test_bear_poc.py` & `test_export_dataset.py` — 8 offline `unittest` tests (run via GitHub Actions CI).
* `express_bear.json` & `requests_bear.json` — Baseline pre-update snapshots (preserved for reproducibility; newer runs in `samples/` emit `osv_status`, `osv_totals_scope`, and `inherited_risk_status`).
* `samples/` — Additional npm and PyPI snapshots (`koa`, `axios`, `httpx`, `flask`).
* `dataset/` — Exported relational CSV tables built from all 6 snapshots.
* `docs/` — Verified CLI summary and offline test screenshots.

---

## Current Scope & Known Limitations

* **Package cap:** Live runs default to `--limit 35` nodes to keep uncached traffic polite to public APIs.
* **Flat SBOM mode:** `--sbom` reads CycloneDX (`components`) and SPDX (`packages`) files as a flat inventory (`depth = 1`) without reconstructing transitive dependency edges.
* **No stored edge list:** Exported JSON files record enriched nodes and shortest-path `depth`, not raw directed parent-child edges.
* **Version-level OSV only:** OSV matches reflect version-level advisory counts and do not validate function-level reachability.
* **No GUAC integration or persistent cache yet:** Queries go directly to `deps.dev`, OpenSSF Scorecard, and OSV.dev with no GUAC collector layer or local disk cache yet.
* **No monorepo deduplication or dev/runtime split:** Multiple packages resolving to the same GitHub repository are evaluated independently, and `deps.dev` nodes are not yet partitioned by runtime vs. development scope.