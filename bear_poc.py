#!/usr/bin/env python3
"""
BEAR Proof-of-Concept: Inherited Supply Chain Risk Analyzer
Combines deps.dev dependency graphs (or Syft SBOMs), OpenSSF Scorecard API,
and OSV.dev vulnerability data to measure transitive risk inheritance.
"""

import argparse
import json
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import defaultdict
from typing import Any, Dict, List, Optional, Tuple

DEPS_DEV_API = "https://api.deps.dev/v3"
SCORECARD_API = "https://api.securityscorecards.dev/projects"
OSV_BATCH_API = "https://api.osv.dev/v1/querybatch"


def _build_ssl_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    try:
        ctx.load_default_certs(ssl.Purpose.SERVER_AUTH)
    except Exception:
        pass
    return ctx


SSL_CTX = _build_ssl_context()


def http_json(url: str, payload: Optional[Dict[str, Any]] = None, timeout: int = 20, retries: int = 2) -> Tuple[int, Any]:
    headers = {"User-Agent": "bear-inherited-risk-poc/0.1", "Accept": "application/json"}
    data = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(payload).encode("utf-8")

    last_err = ""
    for attempt in range(retries + 1):
        req = urllib.request.Request(url, data=data, headers=headers, method="POST" if data else "GET")
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=SSL_CTX) as resp:
                body = resp.read().decode("utf-8")
                return resp.status, json.loads(body) if body else {}
        except urllib.error.HTTPError as e:
            return e.code, None
        except urllib.error.URLError as e:
            last_err = repr(e.reason)
            if isinstance(e.reason, ssl.SSLCertVerificationError) or "CERTIFICATE_VERIFY_FAILED" in last_err:
                print(f"[error] TLS certificate verification failed for {url}: {last_err}", file=sys.stderr)
                return 0, None
        except Exception as e:
            last_err = repr(e)
        if attempt < retries:
            time.sleep(0.6 * (attempt + 1))

    print(f"[warn] Request failed for {url}: {last_err}", file=sys.stderr)
    return 0, None


def normalize_github_repo(source_url: str) -> Optional[str]:
    """Extract 'github.com/owner/repo' from various URL formats."""
    if not source_url:
        return None
    cleaned = source_url.strip().replace("git+", "").replace("git://", "https://").rstrip("/")
    if cleaned.endswith(".git"):
        cleaned = cleaned[:-4]
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.netloc.lower() == "github.com":
        parts = [p for p in parsed.path.split("/") if p]
        if len(parts) >= 2:
            return f"github.com/{parts[0]}/{parts[1]}"
    return None


def fetch_deps_dev_graph(system: str, name: str, version: str, max_depth: int) -> List[Dict[str, Any]]:
    """Fetch resolved dependency graph from deps.dev and compute shortest depth per node."""
    sys_enc = urllib.parse.quote(system.lower(), safe="")
    name_enc = urllib.parse.quote(name, safe="")
    ver_enc = urllib.parse.quote(version, safe="")
    url = f"{DEPS_DEV_API}/systems/{sys_enc}/packages/{name_enc}/versions/{ver_enc}:dependencies"

    status, data = http_json(url)
    if status != 200 or not data:
        raise RuntimeError(f"deps.dev returned HTTP {status} for {system}/{name}@{version}")

    nodes = data.get("nodes", [])
    edges = data.get("edges", [])

    adj: Dict[int, List[int]] = defaultdict(list)
    for edge in edges:
        adj[edge["fromNode"]].append(edge["toNode"])

    depths: Dict[int, int] = {0: 0}
    queue = [0]
    while queue:
        curr = queue.pop(0)
        d = depths[curr]
        if d >= max_depth:
            continue
        for nxt in adj.get(curr, []):
            if nxt not in depths:
                depths[nxt] = d + 1
                queue.append(nxt)

    results = []
    for idx, d in sorted(depths.items(), key=lambda x: (x[1], x[0])):
        vk = nodes[idx].get("versionKey", {})
        results.append({
            "system": vk.get("system", system).lower(),
            "name": vk.get("name", ""),
            "version": vk.get("version", ""),
            "depth": d,
            "relation": nodes[idx].get("relation", "SELF" if d == 0 else "INDIRECT"),
        })
    return results


def parse_syft_sbom(path: str) -> List[Dict[str, Any]]:
    """Ingest a Syft CycloneDX or SPDX JSON SBOM as a flat dependency inventory."""
    with open(path, "r", encoding="utf-8") as f:
        doc = json.load(f)

    packages: List[Dict[str, Any]] = []
    if "components" in doc:
        meta_comp = doc.get("metadata", {}).get("component", {})
        if meta_comp:
            packages.append({
                "system": "sbom",
                "name": meta_comp.get("name", "root"),
                "version": meta_comp.get("version", ""),
                "purl": meta_comp.get("purl", ""),
                "depth": 0,
                "relation": "SELF",
            })
        for comp in doc.get("components", []):
            packages.append({
                "system": "sbom",
                "name": comp.get("name", ""),
                "version": comp.get("version", ""),
                "purl": comp.get("purl", ""),
                "depth": 1,
                "relation": "TRANSITIVE",
            })
    elif "packages" in doc:
        for idx, pkg in enumerate(doc.get("packages", [])):
            purl = ""
            for ref in pkg.get("externalRefs", []):
                if ref.get("referenceType") == "purl":
                    purl = ref.get("referenceLocator", "")
            packages.append({
                "system": "sbom",
                "name": pkg.get("name", ""),
                "version": pkg.get("versionInfo", ""),
                "purl": purl,
                "depth": 0 if idx == 0 else 1,
                "relation": "SELF" if idx == 0 else "TRANSITIVE",
            })
    else:
        raise ValueError("Unsupported SBOM format: expected CycloneDX ('components') or SPDX ('packages').")
    return packages


def resolve_repo_for_package(pkg: Dict[str, Any]) -> Optional[str]:
    """Query deps.dev version metadata to locate the canonical GitHub repository."""
    if pkg["system"] == "sbom":
        purl = pkg.get("purl", "")
        if purl.startswith("pkg:"):
            body = purl[4:].split("?")[0].split("#")[0]
            eco, _, rest = body.partition("/")
            name_part, _, ver_part = rest.partition("@")
            eco_map = {"pypi": "pypi", "npm": "npm", "golang": "go", "cargo": "cargo", "maven": "maven"}
            if eco in eco_map and name_part and ver_part:
                pkg = {**pkg, "system": eco_map[eco], "name": urllib.parse.unquote(name_part), "version": ver_part}
            else:
                return None

    sys_enc = urllib.parse.quote(pkg["system"], safe="")
    name_enc = urllib.parse.quote(pkg["name"], safe="")
    ver_enc = urllib.parse.quote(pkg["version"], safe="")
    url = f"{DEPS_DEV_API}/systems/{sys_enc}/packages/{name_enc}/versions/{ver_enc}"
    status, data = http_json(url)
    if status != 200 or not data:
        return None

    for link in data.get("links", []):
        if link.get("label") in ("SOURCE_REPO", "HOMEPAGE"):
            repo = normalize_github_repo(link.get("url", ""))
            if repo:
                return repo
    return None


def fetch_scorecard(repo: Optional[str]) -> Dict[str, Any]:
    """Fetch OpenSSF Scorecard aggregate score and check breakdown; distinguish unindexed vs scored."""
    if not repo:
        return {"status": "no_repo_mapping", "score": None, "checks": {}}
    status, data = http_json(f"{SCORECARD_API}/{repo}")
    if status == 404:
        return {"status": "unindexed_by_scorecard", "score": None, "checks": {}}
    if status != 200 or not data:
        return {"status": f"http_{status}", "score": None, "checks": {}}

    checks = {c["name"]: c["score"] for c in data.get("checks", []) if c.get("score", -1) >= 0}
    return {
        "status": "evaluated",
        "score": data.get("score"),
        "date": data.get("date"),
        "checks": checks,
    }


def fetch_osv_results(packages: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Batch query OSV.dev for known vulnerabilities across all packages.
    Preserves 1:1 alignment with `packages` and distinguishes:
      - evaluated (count >= 0, including 0 matches)
      - unknown (lookup failed or truncated response -> count is None)
      - not_queried (missing package identifier -> count is None)
    """
    eco_map = {"npm": "npm", "pypi": "PyPI", "go": "Go", "cargo": "crates.io", "maven": "Maven"}
    out: List[Dict[str, Any]] = [{"status": "not_queried", "count": None} for _ in packages]
    query_items: List[Tuple[int, Dict[str, Any]]] = []

    for idx, p in enumerate(packages):
        if p.get("purl"):
            query_items.append((idx, {"package": {"purl": p["purl"]}}))
        elif p.get("system") in eco_map and p.get("name") and p.get("version"):
            query_items.append((
                idx,
                {"version": p["version"], "package": {"name": p["name"], "ecosystem": eco_map[p["system"]]}},
            ))

    if not query_items:
        return out

    status, data = http_json(OSV_BATCH_API, payload={"queries": [q for _, q in query_items]})
    if status != 200 or not isinstance(data, dict) or not isinstance(data.get("results"), list):
        for idx, _ in query_items:
            out[idx] = {"status": "unknown", "count": None, "reason": f"http_{status}"}
        return out

    results = data["results"]
    for pos, (idx, _) in enumerate(query_items):
        if pos < len(results) and isinstance(results[pos], dict):
            out[idx] = {"status": "evaluated", "count": len(results[pos].get("vulns", []))}
        else:
            out[idx] = {"status": "unknown", "count": None, "reason": "short_response"}
    return out


def compute_inheritance_metrics(enriched: List[Dict[str, Any]], decay: float) -> Dict[str, Any]:
    """
    Compare root Scorecard against transitive dependency scores and OSV exposure,
    while explicitly tracking missing Scorecard and OSV coverage.
    """
    root = enriched[0]
    deps = enriched[1:]
    evaluated_deps = [d for d in deps if d["scorecard"]["score"] is not None]

    worst_dep = min(evaluated_deps, key=lambda x: x["scorecard"]["score"], default=None)
    mean_dep_score = (
        round(sum(d["scorecard"]["score"] for d in evaluated_deps) / len(evaluated_deps), 2)
        if evaluated_deps else None
    )

    weighted_risk_sum = 0.0
    weight_total = 0.0
    incomplete_osv_in_risk = False
    for d in evaluated_deps:
        w = decay ** d["depth"]
        base_risk = 10.0 - d["scorecard"]["score"]
        if d.get("osv_status") == "evaluated" and d["osv_vulns"] is not None:
            vuln_amplifier = min(3.0, d["osv_vulns"] * 1.0)
        else:
            vuln_amplifier = 0.0
            incomplete_osv_in_risk = True
        weighted_risk_sum += w * min(10.0, base_risk + vuln_amplifier)
        weight_total += w

    inherited_risk_index = round(weighted_risk_sum / weight_total, 2) if weight_total > 0 else None
    if inherited_risk_index is None:
        inherited_risk_status = "not_evaluated"
    elif incomplete_osv_in_risk:
        inherited_risk_status = "partial_osv_coverage"
    else:
        inherited_risk_status = "complete"

    coverage_pct = round((len(evaluated_deps) / len(deps)) * 100, 1) if deps else 100.0

    known_osv = [n["osv_vulns"] for n in enriched if n.get("osv_status") == "evaluated" and n["osv_vulns"] is not None]
    unknown_osv = sum(1 for n in enriched if n.get("osv_status") != "evaluated")

    if not known_osv:
        total_osv: Optional[int] = None
        osv_totals_scope = "none_evaluated"
    elif unknown_osv > 0:
        total_osv = sum(known_osv)
        osv_totals_scope = "evaluated_packages_only"
    else:
        total_osv = sum(known_osv)
        osv_totals_scope = "all_packages"

    return {
        "root_package": f"{root['system']}/{root['name']}@{root['version']}",
        "root_repo": root.get("repo"),
        "root_scorecard": root["scorecard"]["score"],
        "total_dependencies_analyzed": len(deps),
        "scorecard_evaluated_dependencies": len(evaluated_deps),
        "scorecard_coverage_pct": coverage_pct,
        "missing_data_breakdown": {
            "no_repo_mapping": sum(1 for d in deps if d["scorecard"]["status"] == "no_repo_mapping"),
            "unindexed_by_scorecard": sum(1 for d in deps if d["scorecard"]["status"] == "unindexed_by_scorecard"),
        },
        "mean_dependency_scorecard": mean_dep_score,
        "worst_link_dependency": {
            "package": f"{worst_dep['name']}@{worst_dep['version']}",
            "depth": worst_dep["depth"],
            "repo": worst_dep["repo"],
            "scorecard": worst_dep["scorecard"]["score"],
            "osv_vulns": worst_dep["osv_vulns"],
            "osv_status": worst_dep.get("osv_status", "unknown"),
        } if worst_dep else None,
        "depth_decayed_inherited_risk_0_to_10": inherited_risk_index,
        "inherited_risk_status": inherited_risk_status,
        "total_osv_vulnerabilities": total_osv,
        "osv_totals_scope": osv_totals_scope,
        "osv_evaluated_packages": len(known_osv),
        "osv_unknown_packages": unknown_osv,
    }

def main() -> None:
    parser = argparse.ArgumentParser(description="BEAR Inherited Supply Chain Risk PoC")
    parser.add_argument("--system", help="Ecosystem: npm, pypi, go, cargo, maven")
    parser.add_argument("--package", help="Package name (e.g., express, requests)")
    parser.add_argument("--version", help="Exact package version (e.g., 4.21.1)")
    parser.add_argument("--sbom", help="Path to Syft CycloneDX or SPDX JSON SBOM")
    parser.add_argument("--max-depth", type=int, default=3, help="Max dependency traversal depth (default: 3)")
    parser.add_argument("--limit", type=int, default=35, help="Max packages to query against APIs (default: 35)")
    parser.add_argument("--decay", type=float, default=0.7, help="Depth decay factor in (0, 1] (default: 0.7)")
    parser.add_argument("--out", help="Write full JSON artifact to file")
    args = parser.parse_args()

    if args.sbom:
        packages = parse_syft_sbom(args.sbom)[: args.limit]
    elif args.system and args.package and args.version:
        packages = fetch_deps_dev_graph(args.system, args.package, args.version, args.max_depth)[: args.limit]
    else:
        parser.error("Provide either (--system, --package, --version) or --sbom <path>.")

    osv_results = fetch_osv_results(packages)
    enriched = []
    for idx, pkg in enumerate(packages):
        repo = resolve_repo_for_package(pkg)
        sc = fetch_scorecard(repo)
        osv = osv_results[idx]
        enriched.append({
            **pkg,
            "repo": repo,
            "osv_vulns": osv["count"],
            "osv_status": osv["status"],
            "scorecard": sc,
        })

    summary = compute_inheritance_metrics(enriched, decay=args.decay)
    report = {"summary": summary, "nodes": enriched}

    print(json.dumps(summary, indent=2))
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)
        print(f"\nFull graph written to {args.out}", file=sys.stderr)


if __name__ == "__main__":
    main()