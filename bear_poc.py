#!/usr/bin/env python3

import argparse
import hashlib
import json
import math
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

DEPS_DEV_API = "https://api.deps.dev/v3"
SCORECARD_API = "https://api.securityscorecards.dev/projects"
OSV_BATCH_API = "https://api.osv.dev/v1/querybatch"
OSV_VULN_API = "https://api.osv.dev/v1/vulns"

CACHE_DIR: Optional[Path] = None
_VULN_MEM_CACHE: Dict[str, Optional[Dict[str, Any]]] = {}


def _build_ssl_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    try:
        ctx.load_default_certs(ssl.Purpose.SERVER_AUTH)
    except Exception:
        pass
    return ctx


SSL_CTX = _build_ssl_context()


def set_cache_dir(path: Optional[str]) -> None:
    global CACHE_DIR
    if path:
        CACHE_DIR = Path(path)
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
    else:
        CACHE_DIR = None


def _cache_key(url: str, payload: Optional[Dict[str, Any]]) -> str:
    raw = url if payload is None else f"{url}|{json.dumps(payload, sort_keys=True)}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _cache_get(url: str, payload: Optional[Dict[str, Any]]) -> Optional[Tuple[int, Any]]:
    if CACHE_DIR is None:
        return None
    cache_file = CACHE_DIR / f"{_cache_key(url, payload)}.json"
    if not cache_file.exists():
        return None
    try:
        cached = json.loads(cache_file.read_text(encoding="utf-8"))
        return int(cached["status"]), cached["data"]
    except Exception:
        return None


def _cache_put(url: str, payload: Optional[Dict[str, Any]], status: int, data: Any) -> None:
    if CACHE_DIR is None or status not in (200, 404):
        return
    cache_file = CACHE_DIR / f"{_cache_key(url, payload)}.json"
    try:
        cache_file.write_text(
            json.dumps({"url": url, "status": status, "data": data}, ensure_ascii=False),
            encoding="utf-8",
        )
    except Exception:
        pass


def http_json(url: str, payload: Optional[Dict[str, Any]] = None, timeout: int = 20, retries: int = 2) -> Tuple[int, Any]:
    cached = _cache_get(url, payload)
    if cached is not None:
        return cached

    headers = {"User-Agent": "bear-inherited-risk-poc/0.2", "Accept": "application/json"}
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
                parsed = json.loads(body) if body else {}
                _cache_put(url, payload, resp.status, parsed)
                return resp.status, parsed
        except urllib.error.HTTPError as e:
            if e.code == 429 or 500 <= e.code < 600:
                last_err = f"HTTP {e.code}"
                if attempt < retries:
                    retry_after = e.headers.get("Retry-After") if e.headers else None
                    delay = float(retry_after) if (retry_after and retry_after.isdigit()) else 0.8 * (2 ** attempt)
                    time.sleep(min(delay, 10.0))
                    continue
                return e.code, None
            if e.code == 404:
                _cache_put(url, payload, 404, None)
            return e.code, None
        except urllib.error.URLError as e:
            last_err = repr(e.reason)
            if isinstance(e.reason, ssl.SSLCertVerificationError) or "CERTIFICATE_VERIFY_FAILED" in last_err:
                print(f"[error] TLS certificate verification failed for {url}: {last_err}", file=sys.stderr)
                return 0, None
        except Exception as e:
            last_err = repr(e)
        if attempt < retries:
            time.sleep(0.8 * (2 ** attempt))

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


def _pkg_id(pkg: Dict[str, Any]) -> str:
    return f"{pkg.get('system', 'unknown')}/{pkg.get('name', '')}@{pkg.get('version', '')}"


def _fetch_go_requirements_graph(
    name: str, version: str, max_depth: int
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], str]:
    """Fallback for Go modules: deps.dev serves go.mod entries on :requirements rather than :dependencies."""
    name_enc = urllib.parse.quote(name, safe="")
    ver_enc = urllib.parse.quote(version, safe="")
    url = f"{DEPS_DEV_API}/systems/go/packages/{name_enc}/versions/{ver_enc}:requirements"

    status, data = http_json(url)
    if status != 200 or not isinstance(data, dict) or not isinstance(data.get("go"), dict):
        raise RuntimeError(f"deps.dev :requirements returned HTTP {status} for go/{name}@{version}")

    go_req = data["go"]
    root = {"system": "go", "name": name, "version": version, "depth": 0, "relation": "SELF"}
    root_id = _pkg_id(root)
    results: List[Dict[str, Any]] = [root]
    edges: List[Dict[str, Any]] = []
    seen: Set[Tuple[str, str]] = {(name, version)}

    if max_depth >= 1:
        for dep in go_req.get("directDependencies", []):
            d_name = dep.get("name", "")
            d_ver = dep.get("requirement", "")
            if not d_name or not d_ver or (d_name, d_ver) in seen:
                continue
            seen.add((d_name, d_ver))
            pkg = {"system": "go", "name": d_name, "version": d_ver, "depth": 1, "relation": "DIRECT"}
            results.append(pkg)
            edges.append({"source": root_id, "target": _pkg_id(pkg), "requirement": d_ver})

    if max_depth >= 1:
        for dep in go_req.get("indirectDependencies", []):
            d_name = dep.get("name", "")
            d_ver = dep.get("requirement", "")
            if not d_name or not d_ver or (d_name, d_ver) in seen:
                continue
            seen.add((d_name, d_ver))
            pkg = {"system": "go", "name": d_name, "version": d_ver, "depth": None, "relation": "INDIRECT", "depth_evidence": "go_requirements_hint"}
            results.append(pkg)

    return results, edges, "deps_dev_go_requirements"


def fetch_deps_dev_graph_with_edges(
    system: str, name: str, version: str, max_depth: int
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], str]:
    """Fetch resolved dependency graph from deps.dev, compute BFS shortest depth, and preserve directed edges."""
    sys_norm = system.lower()
    sys_enc = urllib.parse.quote(sys_norm, safe="")
    name_enc = urllib.parse.quote(name, safe="")
    ver_enc = urllib.parse.quote(version, safe="")
    url = f"{DEPS_DEV_API}/systems/{sys_enc}/packages/{name_enc}/versions/{ver_enc}:dependencies"

    status, data = http_json(url)
    if status == 404 and sys_norm == "go":
        return _fetch_go_requirements_graph(name, version, max_depth)
    if status != 200 or not data:
        raise RuntimeError(f"deps.dev returned HTTP {status} for {system}/{name}@{version}")

    nodes = data.get("nodes", [])
    raw_edges = data.get("edges", [])
    if not isinstance(nodes, list) or not nodes or not isinstance(raw_edges, list):
        raise ValueError("Invalid deps.dev graph response")
    root_key = nodes[0].get("versionKey", {})
    if (str(root_key.get("system", "")).lower(), root_key.get("name"), root_key.get("version")) != (sys_norm, name, version):
        raise ValueError("deps.dev graph root does not match requested package")
    if any(not isinstance(edge, dict) or not isinstance(edge.get("fromNode"), int) or not isinstance(edge.get("toNode"), int) or not 0 <= edge["fromNode"] < len(nodes) or not 0 <= edge["toNode"] < len(nodes) for edge in raw_edges):
        raise ValueError("Invalid deps.dev graph edge")

    adj: Dict[int, List[int]] = defaultdict(list)
    for edge in raw_edges:
        adj[edge["fromNode"]].append(edge["toNode"])

    depths: Dict[int, int] = {0: 0}
    queue = deque([0])
    while queue:
        curr = queue.popleft()
        d = depths[curr]
        if d >= max_depth:
            continue
        for nxt in adj.get(curr, []):
            if nxt not in depths:
                depths[nxt] = d + 1
                queue.append(nxt)

    idx_to_id: Dict[int, str] = {}
    results: List[Dict[str, Any]] = []
    for idx, d in sorted(depths.items(), key=lambda x: (x[1], x[0])):
        vk = nodes[idx].get("versionKey", {})
        pkg = {
            "system": vk.get("system", system).lower(),
            "name": vk.get("name", ""),
            "version": vk.get("version", ""),
            "depth": d,
            "relation": nodes[idx].get("relation", "SELF" if d == 0 else "INDIRECT"),
        }
        idx_to_id[idx] = _pkg_id(pkg)
        results.append(pkg)

    reachable = _bfs_depths(0, adj)
    for idx, node in enumerate(nodes):
        if idx in depths:
            continue
        vk = node.get("versionKey", {})
        results.append({
            "system": vk.get("system", system).lower(),
            "name": vk.get("name", ""),
            "version": vk.get("version", ""),
            "depth": None,
            "relation": "DEPTH_CAPPED" if idx in reachable else "UNLINKED",
        })

    edges: List[Dict[str, Any]] = []
    for edge in raw_edges:
        src = edge.get("fromNode")
        dst = edge.get("toNode")
        if src in idx_to_id and dst in idx_to_id:
            edges.append({
                "source": idx_to_id[src],
                "target": idx_to_id[dst],
                "requirement": edge.get("requirement", ""),
            })

    return results, edges, "deps_dev_graph"

def fetch_deps_dev_graph(system: str, name: str, version: str, max_depth: int) -> List[Dict[str, Any]]:
    """Backward-compatible wrapper returning only the ordered node list."""
    nodes, _, _ = fetch_deps_dev_graph_with_edges(system, name, version, max_depth)
    return nodes


def _bfs_depths(root_ref: str, adj: Dict[str, List[str]], max_depth: Optional[int] = None) -> Dict[str, int]:
    depths: Dict[str, int] = {root_ref: 0}
    queue = deque([root_ref])
    while queue:
        curr = queue.popleft()
        d = depths[curr]
        if max_depth is not None and d >= max_depth:
            continue
        for nxt in adj.get(curr, []):
            if nxt not in depths:
                depths[nxt] = d + 1
                queue.append(nxt)
    return depths


def parse_syft_sbom_with_edges(
    path: str, max_depth: Optional[int] = None
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], str]:
    """
    Ingest a Syft CycloneDX or SPDX JSON SBOM.
    Reconstructs BFS shortest-path depths and directed edges when dependency
    relationships exist; otherwise falls back to flat_inventory (depth=1).
    """
    with open(path, "r", encoding="utf-8") as f:
        doc = json.load(f)

    if "components" in doc:
        ref_to_pkg: Dict[str, Dict[str, Any]] = {}
        ordered_refs: List[str] = []

        meta_comp = doc.get("metadata", {}).get("component", {})
        root_ref: Optional[str] = None
        if meta_comp:
            root_ref = meta_comp.get("bom-ref") or f"root:{meta_comp.get('name', 'root')}"
            ref_to_pkg[root_ref] = {
                "system": "sbom",
                "name": meta_comp.get("name", "root"),
                "version": meta_comp.get("version", ""),
                "purl": meta_comp.get("purl", ""),
                "depth": 0,
                "relation": "SELF",
            }
            ordered_refs.append(root_ref)

        for idx, comp in enumerate(doc.get("components", [])):
            ref = comp.get("bom-ref") or comp.get("purl") or f"comp:{idx}"
            if ref in ref_to_pkg:
                continue
            ref_to_pkg[ref] = {
                "system": "sbom",
                "name": comp.get("name", ""),
                "version": comp.get("version", ""),
                "purl": comp.get("purl", ""),
                "depth": 1,
                "relation": "TRANSITIVE",
            }
            ordered_refs.append(ref)

        adj: Dict[str, List[str]] = defaultdict(list)
        raw_edges: List[Tuple[str, str]] = []
        for dep in doc.get("dependencies", []):
            src = dep.get("ref", "")
            for dst in dep.get("dependsOn", []):
                if src in ref_to_pkg and dst in ref_to_pkg:
                    adj[src].append(dst)
                    raw_edges.append((src, dst))

        if raw_edges and root_ref is not None:
            depths = _bfs_depths(root_ref, adj, max_depth=max_depth)
            reachable = _bfs_depths(root_ref, adj)
            packages: List[Dict[str, Any]] = []
            for ref in ordered_refs:
                pkg = dict(ref_to_pkg[ref])
                if ref in depths:
                    pkg["depth"] = depths[ref]
                    pkg["relation"] = "SELF" if depths[ref] == 0 else ("DIRECT" if depths[ref] == 1 else "INDIRECT")
                    packages.append(pkg)
                else:
                    pkg["depth"] = None
                    pkg["relation"] = "DEPTH_CAPPED" if ref in reachable else "UNLINKED"
                    packages.append(pkg)
            packages.sort(key=lambda p: (p["depth"] is None, p["depth"] or 0, p["name"]))
            edges = [
                {"source": _pkg_id(ref_to_pkg[s]), "target": _pkg_id(ref_to_pkg[t]), "requirement": ""}
                for s, t in raw_edges
                if s in depths and t in depths
            ]
            return packages, edges, "sbom_dependency_graph"

        if root_ref is None:
            raise ValueError("CycloneDX inventory has no identifiable root component")
        for ref in ordered_refs:
            if ref != root_ref:
                ref_to_pkg[ref]["depth"] = None
                ref_to_pkg[ref]["relation"] = "UNLINKED"
        return [ref_to_pkg[r] for r in ordered_refs], [], "flat_inventory"

    if "packages" in doc:
        ref_to_pkg = {}
        ordered_refs = []
        for idx, pkg in enumerate(doc.get("packages", [])):
            spdx_id = pkg.get("SPDXID") or f"spdx:{idx}"
            purl = ""
            for ref in pkg.get("externalRefs", []):
                if ref.get("referenceType") == "purl":
                    purl = ref.get("referenceLocator", "")
            ref_to_pkg[spdx_id] = {
                "system": "sbom",
                "name": pkg.get("name", ""),
                "version": pkg.get("versionInfo", ""),
                "purl": purl,
                "depth": 0 if idx == 0 else 1,
                "relation": "SELF" if idx == 0 else "TRANSITIVE",
            }
            ordered_refs.append(spdx_id)

        adj = defaultdict(list)
        raw_edges = []
        root_ref = None
        for rel in doc.get("relationships", []):
            rtype = rel.get("relationshipType", "")
            src = rel.get("spdxElementId", "")
            dst = rel.get("relatedSpdxElement", "")
            if rtype == "DESCRIBES" and dst in ref_to_pkg:
                root_ref = dst
            elif rtype == "DEPENDS_ON" and src in ref_to_pkg and dst in ref_to_pkg:
                adj[src].append(dst)
                raw_edges.append((src, dst))

        if raw_edges and root_ref is not None:
            depths = _bfs_depths(root_ref, adj, max_depth=max_depth)
            reachable = _bfs_depths(root_ref, adj)
            packages = []
            for ref in ordered_refs:
                pkg = dict(ref_to_pkg[ref])
                if ref in depths:
                    pkg["depth"] = depths[ref]
                    pkg["relation"] = "SELF" if depths[ref] == 0 else ("DIRECT" if depths[ref] == 1 else "INDIRECT")
                    packages.append(pkg)
                else:
                    pkg["depth"] = None
                    pkg["relation"] = "DEPTH_CAPPED" if ref in reachable else "UNLINKED"
                    packages.append(pkg)
            packages.sort(key=lambda p: (p["depth"] is None, p["depth"] or 0, p["name"]))
            edges = [
                {"source": _pkg_id(ref_to_pkg[s]), "target": _pkg_id(ref_to_pkg[t]), "requirement": ""}
                for s, t in raw_edges
                if s in depths and t in depths
            ]
            return packages, edges, "sbom_dependency_graph"

        if root_ref is None:
            raise ValueError("SPDX inventory has no identifiable DESCRIBES root")
        for ref in ordered_refs:
            ref_to_pkg[ref]["depth"] = 0 if ref == root_ref else None
            ref_to_pkg[ref]["relation"] = "SELF" if ref == root_ref else "UNLINKED"
        return [ref_to_pkg[root_ref], *[ref_to_pkg[r] for r in ordered_refs if r != root_ref]], [], "flat_inventory"

    raise ValueError("Unsupported SBOM format: expected CycloneDX ('components') or SPDX ('packages').")


def parse_syft_sbom(path: str) -> List[Dict[str, Any]]:
    """Backward-compatible wrapper returning only the package list."""
    packages, _, _ = parse_syft_sbom_with_edges(path)
    return packages


def lookup_package_name(system: str, name: str) -> Optional[str]:
    """Use the terminal npm package name for bundled deps.dev identifiers."""
    if system.lower() != "npm" or ">" not in name:
        return name
    parts = name.split(">")
    if any(not part for part in parts):
        return None
    terminal = parts[-1]
    if not re.fullmatch(r"(?:@[a-zA-Z0-9._~-]+/)?[a-zA-Z0-9._~-]+", terminal):
        return None
    return terminal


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

    lookup_name = lookup_package_name(pkg["system"], pkg["name"])
    if not lookup_name:
        return None
    sys_enc = urllib.parse.quote(pkg["system"], safe="")
    name_enc = urllib.parse.quote(lookup_name, safe="")
    ver_enc = urllib.parse.quote(pkg["version"], safe="")
    url = f"{DEPS_DEV_API}/systems/{sys_enc}/packages/{name_enc}/versions/{ver_enc}"
    status, data = http_json(url)
    if status == 200 and isinstance(data, dict):
        for rel in data.get("relatedProjects", []):
            if rel.get("relationType") == "SOURCE_REPO":
                proj_id = (rel.get("projectKey") or {}).get("id", "")
                if proj_id.lower().startswith("github.com/"):
                    return normalize_github_repo(f"https://{proj_id}")
        for link in data.get("links", []):
            if link.get("label") in ("SOURCE_REPO", "HOMEPAGE"):
                repo = normalize_github_repo(link.get("url", ""))
                if repo:
                    return repo

    if pkg.get("system") == "go" and pkg.get("name", "").lower().startswith("github.com/"):
        return normalize_github_repo(f"https://{pkg['name']}")
    return None

def fetch_scorecard(repo: Optional[str]) -> Dict[str, Any]:
    """Fetch OpenSSF Scorecard aggregate score and check breakdown (preserving -1 unavailable checks)."""
    if not repo:
        return {"status": "no_repo_mapping", "score": None, "checks": {}}
    status, data = http_json(f"{SCORECARD_API}/{repo}")
    if status == 404:
        return {"status": "unindexed_by_scorecard", "score": None, "checks": {}}
    if status != 200:
        return {"status": f"http_{status}", "score": None, "checks": {}}

    if not isinstance(data, dict) or not isinstance(data.get("score"), (int, float)) or isinstance(data["score"], bool) or not math.isfinite(data["score"]) or not 0 <= data["score"] <= 10 or not isinstance(data.get("checks", []), list) or any(not isinstance(check, dict) for check in data.get("checks", [])):
        return {"status": "invalid_response", "score": None, "checks": {}}

    checks = {
        c["name"]: c["score"]
        for c in data.get("checks", [])
        if c.get("name") and isinstance(c.get("score"), (int, float))
    }
    return {
        "status": "evaluated",
        "score": data.get("score"),
        "date": data.get("date"),
        "version": data.get("scorecard", {}).get("version") if isinstance(data.get("scorecard"), dict) else None,
        "checks": checks,
    }


def fetch_osv_vuln_details(vuln_id: str) -> Optional[Dict[str, Any]]:
    """Fetch full OSV advisory record (for alias deduplication and fixed-version extraction)."""
    if vuln_id in _VULN_MEM_CACHE:
        return _VULN_MEM_CACHE[vuln_id]
    url = f"{OSV_VULN_API}/{urllib.parse.quote(vuln_id, safe='')}"
    status, data = http_json(url)
    record = data if (status == 200 and isinstance(data, dict)) else None
    _VULN_MEM_CACHE[vuln_id] = record
    return record


def deduplicate_advisories(vuln_records: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Collapse alias-linked OSV advisories (e.g. GHSA + PYSEC + CVE) into
    canonical connected components and extract fixed version boundaries.
    """
    if not vuln_records:
        return {"unique_groups": [], "fixed_versions": []}

    parent: Dict[str, str] = {}

    def find(x: str) -> str:
        while parent.get(x, x) != x:
            parent[x] = parent.get(parent[x], parent[x])
            x = parent[x]
        return x

    def union(a: str, b: str) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            if ra < rb:
                parent[rb] = ra
            else:
                parent[ra] = rb

    all_ids: Set[str] = set()
    fixed_versions: Set[str] = set()
    for rec in vuln_records:
        vid = rec.get("id", "")
        if not vid:
            continue
        all_ids.add(vid)
        parent.setdefault(vid, vid)
        for alias in rec.get("aliases", []) or []:
            if alias:
                all_ids.add(alias)
                parent.setdefault(alias, alias)
                union(vid, alias)
        for affected in rec.get("affected", []) or []:
            for rng in affected.get("ranges", []) or []:
                for evt in rng.get("events", []) or []:
                    if evt.get("fixed"):
                        fixed_versions.add(str(evt["fixed"]))

    groups: Dict[str, Set[str]] = defaultdict(set)
    for ident in all_ids:
        groups[find(ident)].add(ident)

    canonical = sorted("|".join(sorted(members)) for members in groups.values())
    return {
        "unique_groups": canonical,
        "fixed_versions": sorted(fixed_versions),
    }


def fetch_osv_results(packages: List[Dict[str, Any]], include_details: bool = False) -> List[Dict[str, Any]]:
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
            lookup_name = lookup_package_name(p["system"], p["name"])
            if not lookup_name:
                out[idx] = {"status": "not_queried", "count": None, "reason": "invalid_package_name"}
                continue
            query_items.append((
                idx,
                {"version": p["version"], "package": {"name": lookup_name, "ecosystem": eco_map[p["system"]]}},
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
            vulns = results[pos].get("vulns", [])
            if not isinstance(vulns, list) or any(
                not isinstance(v, dict) or not isinstance(v.get("id"), str) or not v["id"]
                for v in vulns
            ):
                out[idx] = {"status": "unknown", "count": None, "reason": "invalid_response"}
                continue
            entry: Dict[str, Any] = {"status": "evaluated", "count": len(vulns)}
            if include_details:
                vuln_ids = [v["id"] for v in vulns if isinstance(v, dict) and v.get("id")]
                records: List[Dict[str, Any]] = []
                for vid in vuln_ids:
                    rec = fetch_osv_vuln_details(vid)
                    records.append(rec if rec is not None else {"id": vid, "aliases": []})
                dedup = deduplicate_advisories(records)
                entry["vuln_ids"] = vuln_ids
                entry["unique_advisory_groups"] = dedup["unique_groups"]
                entry["unique_advisory_count"] = len(dedup["unique_groups"])
                entry["fixed_versions"] = dedup["fixed_versions"]
            out[idx] = entry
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
    depth_evaluated_deps = [d for d in evaluated_deps if d.get("depth") is not None]

    worst_dep = min(evaluated_deps, key=lambda x: x["scorecard"]["score"], default=None)
    mean_dep_score = (
        round(sum(d["scorecard"]["score"] for d in evaluated_deps) / len(evaluated_deps), 2)
        if evaluated_deps else None
    )

    weighted_risk_sum = 0.0
    weight_total = 0.0
    incomplete_osv_in_risk = any(
        d.get("osv_status") != "evaluated" or d.get("osv_vulns") is None for d in deps
    )
    for d in depth_evaluated_deps:
        w = decay ** d["depth"]
        base_risk = 10.0 - d["scorecard"]["score"]
        if d.get("osv_status") == "evaluated" and d["osv_vulns"] is not None:
            vuln_count = d.get("osv_unique_advisories", d["osv_vulns"])
            vuln_amplifier = min(3.0, vuln_count * 1.0)
        else:
            vuln_amplifier = 0.0
            incomplete_osv_in_risk = True
        weighted_risk_sum += w * min(10.0, base_risk + vuln_amplifier)
        weight_total += w

    inherited_risk_index = round(weighted_risk_sum / weight_total, 2) if weight_total > 0 else None
    missing_scorecard = len(evaluated_deps) < len(deps)
    missing_depth = any(d.get("depth") is None for d in deps)
    if inherited_risk_index is None:
        inherited_risk_status = "not_evaluated"
    elif missing_depth:
        inherited_risk_status = "partial_depth_coverage"
    elif missing_scorecard and incomplete_osv_in_risk:
        inherited_risk_status = "partial_scorecard_and_osv_coverage"
    elif missing_scorecard:
        inherited_risk_status = "partial_scorecard_coverage"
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

    all_unique_groups: Set[str] = set()
    has_dedup_data = False
    for n in enriched:
        if "osv_advisory_groups" in n:
            has_dedup_data = True
            all_unique_groups.update(n["osv_advisory_groups"])

    summary: Dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "root_package": f"{root['system']}/{root['name']}@{root['version']}",
        "root_repo": root.get("repo"),
        "root_scorecard": root["scorecard"]["score"],
        "total_dependencies_analyzed": len(deps),
        "scorecard_evaluated_dependencies": len(evaluated_deps),
        "scorecard_missing_dependencies": len(deps) - len(evaluated_deps),
        "depth_unknown_dependencies": sum(d.get("depth") is None for d in deps),
        "scorecard_coverage_status": "partial" if missing_scorecard else "complete",
        "dependency_osv_coverage_status": "partial" if incomplete_osv_in_risk else "complete",
        "depth_coverage_status": "partial" if missing_depth else "complete",
        "root_osv_vulnerabilities": root.get("osv_vulns") if root.get("osv_status") == "evaluated" else None,
        "dependency_osv_vulnerabilities": sum(d["osv_vulns"] for d in deps if d.get("osv_status") == "evaluated" and d.get("osv_vulns") is not None) if any(d.get("osv_status") == "evaluated" and d.get("osv_vulns") is not None for d in deps) else None,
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
    if has_dedup_data:
        summary["unique_osv_advisory_groups"] = len(all_unique_groups) if total_osv is not None else None
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="BEAR Inherited Supply Chain Risk PoC")
    parser.add_argument("--system", help="Ecosystem: npm, pypi, go, cargo, maven")
    parser.add_argument("--package", help="Package name (e.g., express, requests)")
    parser.add_argument("--version", help="Exact package version (e.g., 4.21.1)")
    parser.add_argument("--sbom", help="Path to Syft CycloneDX or SPDX JSON SBOM")
    parser.add_argument("--max-depth", type=int, default=3, help="Max dependency traversal depth (default: 3)")
    parser.add_argument("--limit", type=int, default=35, help="Max packages to query; 0 = uncapped (default: 35)")
    parser.add_argument("--decay", type=float, default=0.7, help="Depth decay factor in (0, 1] (default: 0.7)")
    parser.add_argument("--cache-dir", help="Optional directory to cache HTTP 200/404 API responses")
    parser.add_argument("--no-osv-dedupe", action="store_true", help="Skip per-advisory OSV alias deduplication")
    parser.add_argument("--out", help="Write full JSON artifact to file")
    args = parser.parse_args()

    set_cache_dir(args.cache_dir)

    if args.sbom:
        packages, edges, graph_mode = parse_syft_sbom_with_edges(args.sbom, max_depth=args.max_depth)
    elif args.system and args.package and args.version:
        packages, edges, graph_mode = fetch_deps_dev_graph_with_edges(
            args.system, args.package, args.version, args.max_depth
        )
    else:
        parser.error("Provide either (--system, --package, --version) or --sbom <path>.")

    original_package_count = len(packages)
    if args.limit > 0:
        packages = packages[: args.limit]
        retained_ids = {_pkg_id(p) for p in packages}
        edges = [e for e in edges if e["source"] in retained_ids and e["target"] in retained_ids]

    osv_results = fetch_osv_results(packages, include_details=not args.no_osv_dedupe)
    enriched = []
    for idx, pkg in enumerate(packages):
        repo = resolve_repo_for_package(pkg)
        sc = fetch_scorecard(repo)
        osv = osv_results[idx]
        node: Dict[str, Any] = {
            **pkg,
            "repo": repo,
            "osv_vulns": osv["count"],
            "osv_status": osv["status"],
            "osv_reason": osv.get("reason"),
            "scorecard": sc,
        }
        if "unique_advisory_groups" in osv:
            node["osv_vuln_ids"] = osv["vuln_ids"]
            node["osv_advisory_groups"] = osv["unique_advisory_groups"]
            node["osv_unique_advisories"] = osv["unique_advisory_count"]
            node["osv_fixed_versions"] = osv["fixed_versions"]
        enriched.append(node)

    summary = compute_inheritance_metrics(enriched, decay=args.decay)
    summary["graph_mode"] = graph_mode
    summary["edges_recorded"] = len(edges)
    summary["inventory_exclusions"] = {
        "unknown_depth_retained": sum(p.get("depth") is None for p in packages),
        "package_limit_excluded": max(0, original_package_count - len(packages)),
        "depth_capped_retained": sum(p.get("relation") == "DEPTH_CAPPED" for p in packages),
        "disconnected_retained": sum(p.get("relation") == "UNLINKED" for p in packages),
    }
    if graph_mode in ("deps_dev_go_requirements", "flat_inventory"):
        summary["depth_coverage_status"] = "partial"
        if summary["inherited_risk_status"] == "complete":
            summary["inherited_risk_status"] = "partial_depth_coverage"
    if original_package_count > len(packages):
        summary["depth_coverage_status"] = "partial"
        if summary["inherited_risk_status"] == "complete":
            summary["inherited_risk_status"] = "partial_inventory_coverage"
    report = {"summary": summary, "nodes": enriched, "edges": edges}

    print(json.dumps(summary, indent=2))
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)
        print(f"\nFull graph written to {args.out}", file=sys.stderr)


if __name__ == "__main__":
    main()
