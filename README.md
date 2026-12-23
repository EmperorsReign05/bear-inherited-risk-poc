# BEAR Proof-of-Concept: Inherited Supply Chain Risk Analyzer

A zero-dependency Python 3 prototype built to explore data sources, API failure modes, and measurement gaps for **OpenSSF BEAR (Measuring Inherited Supply Chain Risk)**.

It resolves live transitive dependency trees via `deps.dev` (or ingests local Syft CycloneDX/SPDX SBOMs), enriches each package with **OpenSSF Scorecard** checks and **OSV.dev** vulnerability lookups, separates missing upstream data from confirmed zeros, and aggregates multiple runs into relational CSV datasets for cross-project and depth-level analysis.

---

## Do transitive dependencies score lower within the same tree?

In the saved December 2026 pilot, **transitive dependencies scored lower in 3 of 5 trees with comparable depths supported by saved edges**. The median within-tree difference was **−0.53 Scorecard points** after repository deduplication and a 90-day scan cutoff. FastAPI was the only tree where the difference stayed negative for every assignment of missing or stale scores among the retained, graph-supported observations.

The earlier 5-of-7 result included Express, whose snapshot lacks saved edges, and Gin, whose Go requirements fallback assigns indirect entries a depth hint. Both are excluded from the graph-supported comparison. The older result is reproducible from commit `34ab471` and describes recorded depth labels.

Run the offline analysis from the repository root:

```sh
python analyze_depth.py --as-of 2026-12-15
```

The command regenerates the [per-root CSV](dataset/within_root_depth.csv) using rows whose saved edges support their recorded depth. Excluded rows can still contain useful score observations, but their path depth is unverified.

### Audit of Express and Flask

I traced one direct and one transitive dependency in each saved snapshot using the historical recorded depth labels. The Express snapshot lacks edges, so its depths cannot be independently verified from the saved evidence. The linked per-root figures in this audit are pinned to the earlier analysis. The cutoff includes scans dated September 16 through December 15, 2026. The scored and total counts in the summary table are repository counts after deduplication within each root.

| Root | Direct dependency | Transitive dependency |
| --- | --- | --- |
| Express 4.21.1 | `accepts@1.3.8` scored **6.7** on July 6. Its scan was **162 days** old, so I excluded it. [Snapshot](https://github.com/EmperorsReign05/bear-inherited-risk-poc/blob/34ab471e091016a5827adeecf8959e2e00bac343/express_bear.json#L59-L67) · [Package row](https://github.com/EmperorsReign05/bear-inherited-risk-poc/blob/34ab471e091016a5827adeecf8959e2e00bac343/dataset/packages.csv#L3) | `ee-first@1.1.1` scored **2.0** on November 30. Its **15-day-old** scan passed. The saved snapshot records depth 2 and contains no parent edges. [Snapshot](https://github.com/EmperorsReign05/bear-inherited-risk-poc/blob/34ab471e091016a5827adeecf8959e2e00bac343/express_bear.json#L1014-L1022) · [Package row](https://github.com/EmperorsReign05/bear-inherited-risk-poc/blob/34ab471e091016a5827adeecf8959e2e00bac343/dataset/packages.csv#L36) |
| Flask 3.1.0 | `jinja2@3.1.6` scored **5.9** on November 30. Its **15-day-old** scan passed. [Flask → Jinja2 edge](https://github.com/EmperorsReign05/bear-inherited-risk-poc/blob/34ab471e091016a5827adeecf8959e2e00bac343/samples/flask_bear.json#L292-L294) · [Package row](https://github.com/EmperorsReign05/bear-inherited-risk-poc/blob/34ab471e091016a5827adeecf8959e2e00bac343/dataset/packages.csv#L77) | `markupsafe@3.0.4` scored **7.3** on November 30. Its **15-day-old** scan passed. [Jinja2 → MarkupSafe edge](https://github.com/EmperorsReign05/bear-inherited-risk-poc/blob/34ab471e091016a5827adeecf8959e2e00bac343/samples/flask_bear.json#L302-L304) · [Package row](https://github.com/EmperorsReign05/bear-inherited-risk-poc/blob/34ab471e091016a5827adeecf8959e2e00bac343/dataset/packages.csv#L79) |

| Root | Direct mean at 90 days | Transitive mean at 90 days | Transitive minus direct |
| --- | ---: | ---: | ---: |
| Express | 4.995 (21 of 31 scored) | 2.533 (3 of 3 scored) | **−2.462** |
| Flask | 6.150 (4 of 5 scored) | 7.300 (1 of 1 scored) | **+1.150** |

[Express at 90 days](https://github.com/EmperorsReign05/bear-inherited-risk-poc/blob/34ab471e091016a5827adeecf8959e2e00bac343/dataset/within_root_depth.csv#L30) · [Flask at 90 days](https://github.com/EmperorsReign05/bear-inherited-risk-poc/blob/34ab471e091016a5827adeecf8959e2e00bac343/dataset/within_root_depth.csv#L50)

#### My observations

- Flask’s entire transitive mean came from one repository. MarkupSafe scored 7.3, above the four scored direct dependencies’ mean of 6.15. [Flask package rows](https://github.com/EmperorsReign05/bear-inherited-risk-poc/blob/34ab471e091016a5827adeecf8959e2e00bac343/dataset/packages.csv#L74-L79)
- All four scored Flask direct dependencies passed the cutoff. Blinker had no score, and even giving it a 10 would leave the transitive mean 0.38 points higher. [Blinker row](https://github.com/EmperorsReign05/bear-inherited-risk-poc/blob/34ab471e091016a5827adeecf8959e2e00bac343/dataset/packages.csv#L74) · [Flask bounds](https://github.com/EmperorsReign05/bear-inherited-risk-poc/blob/34ab471e091016a5827adeecf8959e2e00bac343/dataset/within_root_depth.csv#L50)
- For Express, the cutoff removed nine older direct scores and lowered the direct mean from 5.543 to 4.995. All three transitive scores were 2.8 or lower and passed the cutoff, so their mean stayed at 2.533. [Express before the cutoff](https://github.com/EmperorsReign05/bear-inherited-risk-poc/blob/34ab471e091016a5827adeecf8959e2e00bac343/dataset/within_root_depth.csv#L28) · [Transitive package rows](https://github.com/EmperorsReign05/bear-inherited-risk-poc/blob/34ab471e091016a5827adeecf8959e2e00bac343/dataset/packages.csv#L34-L36)
- I’d read Flask as a clear reversal in this saved tree, with one transitive repository carrying the result.
- Next I would repeat the comparison across Flask versions with verified dependency edges and a common scan window. I’d look for versions with several scored transitive repositories to see whether the reversal holds.

## What the BEAR pilot shows

The BEAR program asks whether projects with strong Scorecard scores inherit risk from dependencies. This proof of concept uses **13 selected package-version snapshots** across npm, PyPI, and Go. It uses deps.dev or a Syft SBOM for dependency discovery and links the results to Scorecard and public OSV records. The saved dataset covers the deps.dev path. The two older snapshots lack explicit OSV status fields. The exporter retains their numeric counts and marks them `legacy_unverified`, so their status and recorded zeros cannot independently verify successful lookups. GUAC integration and a larger mentor-agreed sample are open work for the program.

### 1. Common security gaps

These were the checks with the most zero scores among dependency observations across the pilot. Each cell is **zero scores / evaluated check results** for that ecosystem.

| Scorecard check | npm | PyPI | Go | All |
| --- | ---: | ---: | ---: | ---: |
| `CII-Best-Practices` | 87 / 88 | 21 / 23 | 22 / 23 | 130 / 134 |
| `Fuzzing` | 88 / 88 | 7 / 23 | 17 / 23 | 112 / 134 |
| `SAST` | 50 / 87 | 17 / 23 | 17 / 20 | 84 / 130 |
| `Maintained` | 63 / 88 | 3 / 23 | 13 / 23 | 79 / 134 |

A zero is the recorded check result. These are the highest zero counts, and the table also shows the evaluated denominators for comparing rates. Missing checks and unavailable results (`-1`) are outside the denominator. Counts use dependency package rows, so repeated packages and repositories can contribute more than once. The differences describe the sampled trees and reflect both their composition and check availability.

### 2. Hidden dependency risk

Use **root Scorecard ≥7** and **dependency Scorecard ≤4** as exploratory cutoffs. Count each root once and require at least one recorded dependency. Five roots qualify. Three had at least one dependency scoring ≤4. Express has three dependency rows with positive legacy OSV counts whose lookup status is unverified. Scorecard covered **96 of 109** dependency rows in this group. All 109 rows have recorded OSV counts.

| Root Scorecard cutoff | Dependency Scorecard cutoff | Eligible roots | With a low-scoring dependency | With an OSV-matched dependency | With either |
| --- | --- | ---: | ---: | ---: | ---: |
| ≥7 | ≤4 | 5 | 3 | 0 | 3 |
| ≥7 | ≤5 | 5 | 3 | 0 | 3 |
| ≥8 | ≤4 | 1 | 1 | 0 | 1 |

Express, Axios, and Koa account for the three observed low-score cases at the primary cutoffs. Express has positive unverified legacy OSV counts on three dependency rows. The table counts only explicitly evaluated OSV results. Raising the root cutoff to 8 leaves only Express. Results are counts within the pilot. Dependencies with missing scores or outside the recorded inventory could change these counts. OSV matches identify affected package versions.

#### What a direct-dependency scan would miss

I compared direct dependencies with graph-supported depths for the same five roots and exploratory thresholds above. Express and Requests have no saved edges, so they contribute no graph-supported dependency observations and their unflagged status is unknown. The cohort uses the saved root scores in both scenarios. Within each root, each repository is assigned to its nearest recorded depth, using the newest usable score at that depth. Distinct repository counts are also deduplicated across the cohort. Unknown or excluded scores do not flag a root.

<!-- direct-scan-table:start -->
| Score freshness | Scope | Roots flagged | New roots flagged | Distinct low-scoring repos | Additional distinct repos |
| --- | --- | ---: | ---: | ---: | ---: |
| No cutoff | Direct only | 2 / 5 | 0 | 11 | 0 |
| No cutoff | All verified depths | 2 / 5 | 0 | 29 | 18 |
| ≤90 days | Direct only | 2 / 5 | 0 | 10 | 0 |
| ≤90 days | All verified depths | 2 / 5 | 0 | 28 | 18 |
<!-- direct-scan-table:end -->

Going deeper found 18 additional distinct low-scoring repositories in each scenario among graph-supported rows, while the same two roots were flagged by the direct scan. The additional columns compare all depths with direct only within each freshness scenario. The 90-day cutoff applies to dependency scans using December 15, 2026 as the reference date. These results cover the saved, capped inventories. The three dependency rows with positive legacy OSV counts in this cohort are all direct and have unverified lookup status.

Regenerate this table with `python analyze_depth.py --as-of 2026-12-15 --update-direct-scan`. CI checks the table against the saved package data.

#### Scorecard uncertainty in the recorded inventory

Inspired by the missing-data discussion in [BEAR issue #129](https://github.com/ossf/wg-bear/issues/129), I report bounds for the fraction of low-scoring dependencies among each root's **recorded** inventory. The cohort uses saved root scores ≥7, and a dependency score ≤4 is low. Repository observations are deduplicated within each root at the nearest recorded depth. An unmapped package-version is an unknown observation. Scans older than 90 days, missing dates, and missing scores are unknown. Root scores use the saved values without a freshness cutoff. The reference date is December 15, 2026.

| Root | Low / recorded observations | Unknown | Possible low-score fraction |
| --- | ---: | ---: | ---: |
| Express | 12 / 34 | 10 | 35.3–64.7% |
| Axios | 7 / 14 | 3 | 50.0–71.4% |
| Koa | 23 / 50 | 15 | 46.0–76.0% |
| Requests | 0 / 4 | 1 | 0.0–25.0% |
| Flask | 0 / 6 | 1 | 0.0–16.7% |

The lower bound is low / total. The upper bound treats every unknown as low. Three roots have at least one observed low-score dependency. Requests and Flask have no observed low score and each has an unknown. The all-recorded calculation uses historical depth labels solely to choose between duplicate observations, including labels that cannot be verified from saved edges. The [generated CSV](dataset/uncertainty_bounds.csv) also reports direct-only bounds using saved edges, counts missing or stale inputs, and marks unavailable Scorecard versions. Express and Requests have no verified-direct inventory in the saved snapshots. Direct-only bounds cover the rows supported by saved edges; observations with unverified depth could include additional direct dependencies.

For an **illustrative 20% threshold**, Requests spans 0–25%. Its unscored `certifi` observation could change the conclusion if its score were established. Flask's direct-only interval is 0–20%, so its unscored `blinker` observation could also reach the threshold. The threshold is a triage example, not a recommended cutoff. These bounds describe only recorded observations and are not statistical confidence intervals or estimates of dependencies missing from capped graphs.

Regenerate the table with `python analyze_uncertainty.py --as-of 2026-12-15`. Use `--threshold` to change the percentage used by the CSV triage flag. A separate bound for the existing depth-decayed index is not reported because unknown path depths and unobserved dependencies leave its weights and inventory undefined.

Implementation and analysis were developed with AI assistance and checked against the saved data.

### 3. Shared weak points

Group dependencies by ecosystem and package name across distinct roots. **30 packages** appeared in at least two trees (23 npm, 6 PyPI, 1 Go). Nine had at least one recorded Scorecard score ≤4, all in npm and each appearing in two trees. The two packages appearing in three trees, `idna` and `typing-extensions`, each had a reported score of 8.7. Three shared packages had no recorded Scorecard score. All **63 recorded rows** for shared packages have a zero OSV count in the saved data. These counts describe overlap within the pilot.

To reproduce the summaries, regenerate the tables with the [dataset export command](#multi-package-multi-ecosystem-dataset-export_datasetpy). For the check counts, run the export on each ecosystem's snapshot files separately and sum `zero_score_count` and `evaluated` across dependency depths in `check_depth_summary.csv`. For hidden risk, join `roots.csv` to `packages.csv` by `root_package` and apply the table thresholds to rows with `depth >= 1`. Count OSV matches only where `osv_status` is `evaluated` and `osv_vulns > 0`. For shared packages, use those dependency rows and group by `(system, package)`, counting distinct roots and retaining the observed scores and OSV status by version. See [the shared package index](dataset/shared_dependencies.csv) and [the underlying package rows](dataset/packages.csv).

The sample is exploratory. A larger study should agree on ecosystem and project selection, whether to use Criticality Score, and comparable graph coverage before estimating prevalence. Keep missing data visible, report threshold sensitivity, and describe check results as observations that can guide support for maintainers.

## Baseline examples (Express and Requests)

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
| **Legacy OSV counts on dependency rows (unverified)** | 9 (`qs`: 5, `body-parser`: 2, `path-to-regexp`: 2) | 0 |
| **Legacy OSV counts on the root row (unverified)** | 0 | 4 |

### Live CLI Summary Output (`npm/express@4.21.1`)

![Live Express CLI summary](docs/cli_summary.png)

In the Express snapshot, the two lowest-scoring dependency rows each have a legacy zero OSV count with unverified lookup status. In the Requests snapshot, `certifi` had no Scorecard result, leaving one of four dependencies unevaluated. The saved Express Scorecard scans span 373 days.

---

## Architecture & Pipeline

```text
 Package coordinates                Syft SBOM
 (system, name, version)            (CycloneDX or SPDX)
           |                                |
           v                                v
 deps.dev dependency graph       SBOM graph or flat inventory
 (Go requirements fallback)                |
           \                                /
            +-----------+------------------+
                        |
                   Apply --limit
                        |
                        v
              OSV batch lookup
                        |
                        v
        Resolve repositories via deps.dev
                        |
                        v
             Look up Scorecard results
                        |
                        v
        Enrich nodes and compute metrics
                        |
                        v
       Summary on stdout; JSON via --out
              (summary, nodes, edges)
                        |
                        v
       export_dataset.py reads saved JSON
                and writes CSV tables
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
  * Marks the exploratory inherited-risk index as partial when any dependency lacks a Scorecard score or OSV result. Existing saved snapshots retain their original status values.
  * Splits missing Scorecard data into `no_repo_mapping` vs. `unindexed_by_scorecard` alongside `scorecard_coverage_pct`.
* **Cross-schema aggregation safety:** `export_dataset.py` normalizes both legacy snapshots and current snapshots without turning missing OSV counts into zeros, and reports `scan_date_span_days` per root tree.

---

## Multi-Package, Multi-Ecosystem Dataset (`export_dataset.py`)

To evaluate how Scorecard coverage, individual checks, scan staleness, and OSV exposure shift across transitive hops, the repository aggregates **13 saved snapshots** across **3 ecosystems** (**172 package rows**, **132 explicitly OSV-evaluated rows and 40 legacy-unverified rows**):

* **npm (6):** `express@4.21.1` (baseline), `koa@2.15.3`, `axios@1.7.9`, `helmet@8.0.0`, `chalk@5.3.0`, `dotenv@16.4.7` *(last three are zero-dependency controls)*
* **PyPI (5):** `requests@2.32.3` (baseline), `httpx@0.28.1`, `flask@3.1.0`, `fastapi@0.115.6`, `pydantic@2.10.3`
* **Go (2):** `github.com/spf13/cobra@v1.8.1`, `github.com/gin-gonic/gin@v1.10.0` *(resolved via `deps.dev` `:requirements` fallback)*

![Scorecard and Check Trends by Hop Depth](docs/depth_trends.svg)

```bash
python3 export_dataset.py express_bear.json requests_bear.json samples --out-dir dataset
python3 generate_chart.py --dataset-dir dataset --out docs/depth_trends.svg
```

### Within-tree analysis method and sensitivity

| Comparison | Paired roots | Lower / higher at depth ≥2 | Median difference | Negative under all missing-score assignments |
| --- | ---: | ---: | ---: | ---: |
| Package rows, no freshness cutoff | 5 | 3 / 2 | −0.32 | 1 |
| One observation per repo per root | 5 | 3 / 2 | −0.32 | 1 |
| Deduplicated, ≤30 days old | 5 | 3 / 2 | −0.68 | 1 |
| Deduplicated, ≤90 days old | 5 | 3 / 2 | −0.53 | 1 |
| Deduplicated, ≤180 days old | 5 | 3 / 2 | −0.32 | 1 |

For each root, subtract the mean Scorecard score at depth 1 from the mean at depths ≥2. The median gives each paired root equal weight. Each repository counts once, at its nearest recorded depth, using the newest usable score at that depth. Packages without a repository mapping contribute one unknown observation per package version. The freshness cutoffs use **2026-12-15**, the collection date of the 11 timestamped snapshots. The observed averages use available scores. The missing-data bounds give the smallest and largest possible difference when each unknown or excluded score varies from 0 to 10 among the recorded dependencies.

Flask and HTTPX had higher observed means for transitive dependencies. Eight roots lacked a scored, graph-supported observation in one or both groups. The results describe these selected snapshots, which can share repositories and were collected with package and depth caps. See the coverage counts and bounds in [the per-root CSV](dataset/within_root_depth.csv).

### Pooled results by recorded depth (`dataset/depth_summary.csv`)

The table pools package rows across roots. Scan ages use each snapshot's collection date when available, and otherwise the latest recorded Scorecard date, as the reference. Go fallback depths are direct and indirect labels. OSV counts include only explicitly evaluated rows, are summed across package rows, and can include the same advisory on multiple rows.

| Depth | Packages | Scorecard Evaluated | Coverage | Mean Scorecard | Min Scorecard | Median Scan Age | Scans > 90d | OSV matches |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **0 (Roots)** | 13 | 12 | 92.3% | **6.58** | 4.1 | 15.0d | 0.0% | 41 |
| **1** | 92 | 83 | 90.2% | **5.47** | 2.0 | 15.0d | 16.9% | 39 |
| **2** | 51 | 40 | 78.4% | **4.08** | 2.0 | 15.0d | 0.0% | 41 |
| **3** | 16 | 11 | 68.8% | **4.56** | 2.0 | 22.0d | 18.2% | 0 |
| **Total** | **172** | **146** | **84.9%** | — | **2.0** | — | — | **121** |

### Check-Level Scorecard Breakdown by Depth (`dataset/check_depth_summary.csv`)

Selected checks have lower mean scores in deeper recorded groups, including `Maintained` and `Code-Review`. These pooled check means describe the mix of observed rows at each depth. A change in a check mean does not quantify its contribution to the composite score.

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

> *Check-level availability note: Across the Scorecard-evaluated package rows, `Signed-Releases` returned `-1` (unavailable) in **87.5%** of observations (`98/112`), `Packaging` in **74.8%** (`86/115`), and `Branch-Protection` in **23.6%** (`33/140`).*

### Monorepo Fan-In & Cross-Ecosystem Highlights (`dataset/roots.csv`)

* **Monorepo fan-in:** In `go/github.com/gin-gonic/gin@v1.10.0`, **29** dependencies resolved to **21** unique repositories, shifting its dependency mean Scorecard from **4.24** (package-weighted) to **4.12** (repo-deduplicated).
* **Scan-date drift:** Saved Scorecard scan dates within a single tree spanned up to **573 days** (`npm/koa@2.15.3`) and **373 days** (`npm/express@4.21.1`).
* **Unindexed roots:** `pypi/fastapi@0.115.6` returned no root Scorecard score even though **87.5%** of its dependencies were scored (mean **6.99**, repo-deduplicated **7.02**).

| CSV Output | Purpose |
| :--- | :--- |
| `dataset/roots.csv` | Per-root summary with package-weighted vs. repo-deduplicated means and `scan_date_span_days` |
| `dataset/packages.csv` | Flat relational table of all 172 analyzed package rows across all 13 snapshots |
| `dataset/shared_dependencies.csv` | Shared dependencies with hop-depth range, Scorecard scores, and separate evaluated and legacy OSV counts |
| `dataset/depth_summary.csv` | Coverage %, mean/min Scorecard, scan-age staleness (`median`, `>90d`), and OSV counts by depth |
| `dataset/check_depth_summary.csv` | Per-check mean score, `% zero`, and `-1` unavailable counts grouped by hop depth |
| `dataset/monorepo_fan_in.csv` | Multi-package repository fan-in groups within each root tree |
| `dataset/within_root_depth.csv` | Graph-supported direct and transitive Scorecard means, coverage, and missing-data bounds |
| `dataset/uncertainty_bounds.csv` | Recorded-inventory and verified-direct low-score bounds with an illustrative triage threshold |

---

## Usage & Tests

### 1. Run Offline Unit Tests (No Network Required)

```bash
python3 -m unittest discover -v
```

*(On Windows, replace `python3` with `python`. These tests also run automatically on every push via `.github/workflows/ci.yml`.)*

![Offline unit test output](docs/unittest_output.png)

The **32 offline tests** cover analyzer behavior, snapshot export, and within-tree comparisons. GitHub Actions also checks the direct-scan table and regenerates `dataset/within_root_depth.csv` against the committed file.

### 2. Run Live Analysis

```bash
# Analyze an npm package dependency tree (prints JSON summary to stdout)
python3 bear_poc.py --system npm --package express --version 4.21.1 --max-depth 3 --limit 35

# Save the summary, enriched nodes, and edges to JSON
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
| `--max-depth` | `3` | Maximum measured graph traversal depth. The Go fallback retains indirect requirements with unknown depth when the limit is at least 1 |
| `--limit` | `35` | Maximum number of packages queried against external APIs |
| `--decay` | `0.7` | Depth decay factor (`lambda in (0, 1]`) for the exploratory risk index |
| `--cache-dir` | — | Optional directory for caching HTTP 200 and 404 API responses |
| `--out` | — | File path for the JSON report with `summary`, `nodes`, and `edges` |

---

## Repository Structure

* `bear_poc.py` — Zero-dependency CLI analyzer (`deps.dev`, OpenSSF Scorecard, OSV.dev, Syft SBOM parser).
* `export_dataset.py` — Multi-snapshot aggregator generating `dataset/*.csv` (`roots`, `packages`, `shared_dependencies`, `depth_summary`).
* `analyze_depth.py` — Within-tree Scorecard comparisons using graph-supported depth.
* `analyze_uncertainty.py` — Low-score bounds and threshold triage over the recorded inventory.
* `test_bear_poc.py`, `test_export_dataset.py`, `test_analyze_depth.py`, and `test_analyze_uncertainty.py` — Offline `unittest` suite run by GitHub Actions.
* `express_bear.json` & `requests_bear.json` — Baseline pre-update snapshots (preserved for reproducibility; newer runs in `samples/` emit `osv_status`, `osv_totals_scope`, and `inherited_risk_status`).
* `samples/` — Additional npm, PyPI, and Go snapshots.
* `dataset/` — Exported CSV tables and within-tree analysis for all 13 snapshots.
* `docs/` — Verified CLI summary and offline test screenshots.

---

### Independent validation status

On December 23, 2026, I checked the local environment for Syft and a pinned lockfile for the saved snapshots. Neither was available. npm 11.5.1 was present, but its local cache did not contain `express@4.21.1`. The offline suite exercises exact npm and PyPI names and versions through a small CycloneDX fixture and tests repository lookup and caching with mocked responses. It does not independently verify the saved inventory or release-to-repository provenance. A real lockfile or installed environment and an independent Syft/GUAC comparison remain open work, as discussed in [BEAR issue #128](https://github.com/ossf/wg-bear/issues/128).

Following the bundled npm identity discussion in [BEAR issue #118](https://github.com/ossf/wg-bear/issues/118), lookup requests use the final package name in a bundled identifier while the graph keeps its original name. The saved pilot was not recollected, and its historical OSV results and repository mappings have not been independently revalidated.

## Current Scope & Known Limitations

* **Package cap:** Live runs default to `--limit 35` nodes to keep uncached traffic polite to public APIs.
* **SBOM graph coverage:** CycloneDX and SPDX JSON inputs with usable dependency relationships support shortest-path depth reconstruction. Flat inventories with an identifiable root retain other packages with unknown depth and an empty edge list. Rootless inputs fail with an explanatory error. Nodes outside the depth cap and disconnected nodes are retained with unknown depth.
* **Exported graph coverage:** Current JSON reports include an `edges` array for relationships between retained nodes. The older Express and Requests snapshots record node depths only. The Go requirements fallback records direct requirements and retains indirect entries with unknown depth.
* **Version-level OSV only:** OSV matches reflect version-level advisory counts and do not validate function-level reachability.
* **API access and caching:** The CLI queries `deps.dev`, OpenSSF Scorecard, and OSV.dev directly, without a GUAC collector. Use `--cache-dir` to reuse successful responses and HTTP 404 results across runs.
* **Package-level scan output:** Packages sharing a repository remain separate in the live report. The within-tree analysis can deduplicate them. Dependency nodes are not partitioned by runtime and development scope.
