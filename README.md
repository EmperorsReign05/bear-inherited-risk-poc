# BEAR Proof-of-Concept: Inherited Supply Chain Risk Analyzer

A zero-dependency Python 3 prototype built to explore the core data-pipeline and metric design questions for **OpenSSF BEAR (Measuring Inherited Supply Chain Risk)**.

It resolves dependency trees via `deps.dev` (or ingests local **Syft** CycloneDX/SPDX SBOMs), enriches every node with **OpenSSF Scorecard** check vectors and **OSV.dev** vulnerability counts, explicitly partitions missing upstream metadata, and compares multiple risk-aggregation models.

## Usage

```bash
# Analyze a package dependency graph up to depth 3
python bear_poc.py --system npm --package express --version 4.21.1 --max-depth 3 --out express_bear.json

# Analyze a PyPI package
python bear_poc.py --system pypi --package requests --version 2.32.3 --max-depth 3 --out requests_bear.json

# Ingest a local Syft SBOM
syft . -o cyclonedx-json > sbom.json
python bear_poc.py --sbom sbom.json --out local_sbom_bear.json