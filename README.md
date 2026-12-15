# BEAR Proof-of-Concept: Inherited Supply Chain Risk Analyzer

A zero-dependency Python 3 prototype built to explore the data-pipeline and measurement gaps behind **OpenSSF BEAR (Measuring Inherited Supply Chain Risk)**.

## Key Result (`express_bear.json`)

In the saved run for **`npm/express@4.21.1`** (capped at `--limit 35`: 1 root + 34 sampled dependencies up to `--max-depth 3`):

* **Root OpenSSF Scorecard:** **8.9** (`github.com/expressjs/express`)
* **Worst dependency two hops away (`depth=2`):** **`ee-first@1.1.1`** (`github.com/jonathanong/ee-first`) scored **2.0** (`Maintained: 0`, `Code-Review: 0`, `SAST: 0`) — alongside direct dependency `escape-html@1.0.3` (`depth=1`), which also scored **2.0**.
* **Scorecard coverage:** **33 of 34** sampled dependencies evaluated (**97.1%**); 1 direct dependency (`jshttp/fresh`) returned HTTP 404 (`unindexed_by_scorecard`).
* **Mean dependency Scorecard:** **5.27**, with **9 OSV advisories** across `qs@6.13.0` (5), `body-parser@1.20.3` (2), and `path-to-regexp@0.1.10` (2).

By contrast, in the saved **`pypi/requests@2.32.3`** run (`requests_bear.json`), the root scored **7.7** while its 3 indexed dependencies averaged **8.8** — yet **`certifi`** (`github.com/certifi/python-certifi`), Python's root TLS trust store, was `unindexed_by_scorecard` (**3 of 4** dependencies covered, **75.0%**).

## Usage & Offline Tests

```bash
# Run offline unit tests (no network calls required)
python -m unittest discover -v

# Analyze a package dependency tree via deps.dev + Scorecard + OSV
python bear_poc.py --system npm --package express --version 4.21.1 --max-depth 3 --limit 35 --out express_bear.json

# Ingest a local Syft CycloneDX or SPDX JSON SBOM
python bear_poc.py --sbom sbom.json --out local_sbom_bear.json
```

## Current Scope & Limitations

* **Package cap:** Live runs default to `--limit 35` nodes to stay polite to public APIs during prototyping.
* **Flat SBOM mode:** `--sbom` reads CycloneDX/SPDX files as a flat component inventory (`depth=1`) rather than reconstructing transitive dependency edges.
* **No stored edges:** Exported JSON files record enriched nodes and shortest-path `depth`, not the raw dependency edges.
* **No GUAC integration:** Graph ingestion queries `deps.dev`, OpenSSF Scorecard, and OSV directly; GUAC is not integrated.
* **Bundled JSON snapshots:** `express_bear.json` and `requests_bear.json` are saved snapshots from before the `osv_status` and partial-summary fields were added to `bear_poc.py`.