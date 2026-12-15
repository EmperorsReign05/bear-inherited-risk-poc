# BEAR Proof-of-Concept: Inherited Supply Chain Risk Analyzer

A zero-dependency Python 3 prototype built to explore data sources, API failure modes, and measurement gaps for **OpenSSF BEAR (Measuring Inherited Supply Chain Risk)**.

It resolves dependency trees via `deps.dev` (or ingests local Syft CycloneDX/SPDX SBOMs), joins packages with **OpenSSF Scorecard** checks and **OSV.dev** vulnerability lookups, and separates missing upstream data from confirmed zeros.

---

## Key Findings (Saved Runs)

Two saved runs in this repository (`express_bear.json` and `requests_bear.json`) illustrate why a top-level Scorecard score alone does not capture lower-scoring transitive dependencies or coverage gaps:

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

## How It Works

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
```

* **Zero third-party dependencies:** Built entirely on the Python 3 standard library (`urllib.request`, `ssl`, `json`, `argparse`, `unittest`).

---

## Data Hygiene & Engineering Decisions

* **Strict TLS verification:** `http_json()` uses `ssl.create_default_context()` and never disables certificate verification on SSL errors. Certificate failures are logged to `stderr` and fail closed.
* **Missing OSV data is never coerced to zero:** `fetch_osv_results()` keeps 1:1 package alignment and separates:
  * `evaluated` — API succeeded (`count >= 0`, including confirmed `0` matches).
  * `unknown` — HTTP failure or truncated batch response (`count: null`).
  * `not_queried` — unsupported or missing package identifier (`count: null`).
* **Summary metrics reflect coverage honestly:**
  * Returns `total_osv_vulnerabilities: null` and `osv_totals_scope: "none_evaluated"` when every OSV lookup fails.
  * Marks partial OSV runs as `osv_totals_scope: "evaluated_packages_only"` and `inherited_risk_status: "partial_osv_coverage"`.
  * Splits missing Scorecard data into `no_repo_mapping` vs. `unindexed_by_scorecard` alongside `scorecard_coverage_pct`.

---

## Usage & Tests

### 1. Run Offline Unit Tests (No Network Required)

```bash
python3 -m unittest discover -v
```

*(On Windows, replace `python3` with `python`.)*

![Offline unit test output](docs/unittest_output.png)

The 7 offline tests in `test_bear_poc.py` verify:
1. TLS verification remains enabled (`CERT_REQUIRED`, `check_hostname=True`) after certificate errors.
2. Failed OSV batch lookups return `status: "unknown"` and `count: null` (never `0`).
3. Short/truncated OSV batch responses preserve all packages and mark missing entries `unknown`.
4. Confirmed zero-match OSV responses return `status: "evaluated"` and `count: 0`.
5. Offline metric computation on the saved `express_bear.json` fixture.
6. Summary returns `total_osv_vulnerabilities: null` and `osv_totals_scope: "none_evaluated"` when all OSV lookups fail.
7. Partial OSV coverage sets `osv_totals_scope: "evaluated_packages_only"` and `inherited_risk_status: "partial_osv_coverage"`.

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

> **Windows CA store note:** Because `bear_poc.py` enforces strict TLS verification, some Windows Python environments require pointing `SSL_CERT_FILE` at a CA bundle (for example via `certifi`) or running under WSL/Linux:
> ```powershell
> $env:SSL_CERT_FILE = python -c "import certifi; print(certifi.where())"
> python bear_poc.py --system npm --package express --version 4.21.1 --max-depth 3 --limit 35
> ```

### CLI Flags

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

## Repository Contents & Snapshot Note

* `bear_poc.py` — Zero-dependency CLI analyzer (`deps.dev`, OpenSSF Scorecard, OSV.dev, Syft SBOM parser).
* `test_bear_poc.py` — 7 offline unit tests using mocks and the saved Express fixture.
* `express_bear.json` & `requests_bear.json` — **Saved snapshots from before the OSV status change** (`osv_status`, `osv_totals_scope`, and `inherited_risk_status` were added to `bear_poc.py` afterward; new runs emit those fields automatically).

---

## Current Scope & Known Limitations

* **Package cap:** Live runs default to `--limit 35` nodes to keep uncached traffic polite to public APIs.
* **Flat SBOM mode:** `--sbom` reads CycloneDX (`components`) and SPDX (`packages`) files as a flat inventory (`depth = 1`) without reconstructing transitive dependency edges.
* **No stored edges:** Exported JSON files record enriched nodes and shortest-path `depth`, not the raw parent-child edges.
* **GUAC is not integrated:** Queries go directly to `deps.dev`, OpenSSF Scorecard, and OSV.dev with no GUAC ingestion layer or persistent disk cache yet.
* **No monorepo deduplication or dev/runtime split:** Multiple packages resolving to the same GitHub repository are evaluated independently, and `deps.dev` nodes are not yet partitioned by runtime vs. development scope.