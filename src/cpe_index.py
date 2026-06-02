"""
cpe_index.py
------------
Loads the NVD CPE index from data/cpe_index.json and provides a STRUCTURED
matcher for detected packages.

This is the primary matcher (more precise than description-regex). The
existing description-regex matcher in cve_index_lookup.py remains as a
fallback for packages NVD does not recognise.

Public API:
    cpe_match_for_packages(packages) -> dict[product_lower, list[finding]]

A "finding" is the same shape that tier_classifier already expects:
    {cve_id, package_name, installed_version, operator, version,
     description, severity, cvss_score, tier, source}

The CVE metadata (description, severity, cvss_score) is fetched from
cve_index_lookup.lookup_cve() so we don't duplicate that data here.
"""
from __future__ import annotations

import json
import os
import re
import threading
from functools import lru_cache

from packaging.version import InvalidVersion, Version

from src.cve_index_lookup import lookup_cve


_INDEX_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "data", "cpe_index.json",
)

_lock = threading.Lock()
_index: dict | None = None


def _load() -> dict:
    global _index
    if _index is not None:
        return _index
    with _lock:
        if _index is not None:
            return _index
        # If the bootstrap hasn't finished, fall back to the partial file.
        path = _INDEX_PATH
        if not os.path.exists(path):
            partial = path + ".partial"
            if os.path.exists(partial):
                path = partial
                print(f"[cpe_index] using PARTIAL index at {partial}", flush=True)
            else:
                print(
                    f"[cpe_index] no index found at {path} — "
                    f"run scripts/build_cpe_index.py first. CPE matching disabled.",
                    flush=True,
                )
                _index = {}
                return _index
        print(f"[cpe_index] loading {path}...", flush=True)
        with open(path) as f:
            _index = json.load(f)
        n_products = len(_index)
        n_cves = sum(
            len(cves)
            for vendors in _index.values()
            for cves in vendors.values()
        )
        print(f"[cpe_index] ready — {n_products:,} products, {n_cves:,} (product,CVE) pairs", flush=True)
        return _index


def is_available() -> bool:
    """Returns True if any CPE data is loaded (full or partial)."""
    return bool(_load())


# ---------------------------------------------------------------------------
# Name normalisation
# ---------------------------------------------------------------------------

# Some PyPI/npm names differ from NVD's CPE product names. NVD sometimes
# changes product names between vendors over time (e.g. jinja2 was under
# pocoo as "jinja2", then moved to palletsprojects as "jinja"). Try each
# alternate when looking up.
_PACKAGE_ALIASES: dict[str, list[str]] = {
    "scikit-learn":     ["scikit-learn", "sklearn"],
    "beautifulsoup4":   ["beautifulsoup4", "beautifulsoup", "beautiful_soup"],
    "pyyaml":           ["pyyaml", "yaml"],
    "pillow":           ["pillow"],
    "opencv-python":    ["opencv-python", "opencv"],
    # Pallets ecosystem — modern NVD product names drop the trailing "2"/"3"
    "jinja2":           ["jinja2", "jinja"],
    "markupsafe":       ["markupsafe"],
    "werkzeug":         ["werkzeug"],
    "flask":            ["flask"],
    "click":            ["click"],
    "itsdangerous":     ["itsdangerous"],
}


def _candidate_products(package_name: str) -> list[str]:
    """Return the list of CPE product names to try for *package_name*."""
    base = package_name.lower()
    out = [base]
    # PEP 503 normalisation (dashes/underscores/dots are equivalent)
    norm = re.sub(r"[-_.]+", "-", base)
    if norm != base:
        out.append(norm)
    norm_u = norm.replace("-", "_")
    if norm_u not in out:
        out.append(norm_u)
    # Hand-curated extras
    for extra in _PACKAGE_ALIASES.get(base, []):
        if extra not in out:
            out.append(extra)
    return out


# ---------------------------------------------------------------------------
# Version-constraint check
# ---------------------------------------------------------------------------

def _try_parse(v: str) -> Version | None:
    try:
        return Version(v)
    except (InvalidVersion, TypeError):
        return None


def _version_satisfies(installed: Version, c: dict) -> bool:
    """True iff *installed* falls inside the CPE constraint dict.

    Constraint keys: start_inc, start_exc, end_inc, end_exc, exact, all.
    """
    if c.get("all"):
        return True
    if "exact" in c:
        exact = _try_parse(c["exact"])
        return exact is not None and installed == exact

    if "start_inc" in c:
        v = _try_parse(c["start_inc"])
        if v is None or installed < v:
            return False
    if "start_exc" in c:
        v = _try_parse(c["start_exc"])
        if v is None or installed <= v:
            return False
    if "end_inc" in c:
        v = _try_parse(c["end_inc"])
        if v is None or installed > v:
            return False
    if "end_exc" in c:
        v = _try_parse(c["end_exc"])
        if v is None or installed >= v:
            return False
    return True


def _format_fix_version(constraint: dict) -> str:
    """Render a constraint dict as a single 'fix version' for the report."""
    if "end_exc" in constraint:
        return constraint["end_exc"]
    if "end_inc" in constraint:
        return constraint["end_inc"]
    if "exact" in constraint:
        return constraint["exact"]
    return ""


# ---------------------------------------------------------------------------
# Public matcher
# ---------------------------------------------------------------------------

# Per-ecosystem allow-lists for CPE vendors. We accept a CPE record only when
# the vendor field matches one of these. Filters out cross-ecosystem name
# collisions (e.g. cpe:wordpress:requests is a WordPress plugin, not the
# Python `requests` library).
_PYTHON_VENDORS = {
    "python", "python-software-foundation", "pythonsoftwarefoundation",
    "pythonpaste", "pillow", "scikit-learn", "scikit_learn",
    "pyyaml", "pycryptodome", "django", "djangoproject", "flask",
    "tornado", "twisted", "tortoise-orm", "fastapi",
    # Pallets Projects (Jinja, Flask, Werkzeug, Click, MarkupSafe, itsdangerous)
    "palletsprojects", "pocoo",
}
_JS_VENDORS = {
    "nodejs", "node.js", "npm", "rollupjs", "expressjs", "fastify",
    "lodash", "axios", "jquery", "mongodb", "vuejs", "reactjs", "facebook",
    "babel", "babeljs", "webpack", "browserify", "sveltejs",
    "cure53",  # publisher of DOMPurify
}


def _vendor_acceptable(vendor: str, ecosystem: str, product: str) -> bool:
    """Decide whether this *vendor* is plausible for a *product* in *ecosystem*.

    Always accept if vendor matches the product name (self-published packages
    like rollupjs/rollup, pyyaml/pyyaml). Otherwise consult the ecosystem
    allow-list. Conservative: reject unknown vendors rather than over-report.
    """
    v = (vendor or "").lower()
    p = (product or "").lower()
    if v == p or v.replace("_", "-") == p.replace("_", "-"):
        return True
    if ecosystem == "python":
        return v in _PYTHON_VENDORS
    if ecosystem == "javascript":
        return v in _JS_VENDORS
    # Unknown ecosystem → accept anything (don't constrain blindly)
    return True


def cpe_match_for_packages(
    detected: list[dict],
) -> dict[str, list[dict]]:
    """Match each detected package against the CPE index.

    Args:
      detected: list of {name, version, type, ...} dicts. Packages without a
                usable version are skipped (Tier 2/3 handles those).

    Returns:
      dict mapping the input package name (as detected) → list of finding dicts.
      Packages with zero CPE matches return an empty list, so callers can
      decide whether to invoke the regex fallback.
    """
    index = _load()
    if not index:
        return {p["name"]: [] for p in detected}

    out: dict[str, list[dict]] = {}
    no_version_sentinels = {"unknown", "", "*", "0", "0.0", "0.0.0", "latest", "any"}

    for pkg in detected:
        name = (pkg.get("name") or "").strip()
        ver  = (pkg.get("version") or "").strip()
        ecosystem = (pkg.get("type") or "").lower()
        out[name] = []
        if not name or ver.lower() in no_version_sentinels:
            continue

        installed = _try_parse(ver)
        if installed is None:
            continue

        # Try each candidate product spelling and accumulate hits.
        seen_cve_ids: set[str] = set()
        for product in _candidate_products(name):
            vendors = index.get(product)
            if not vendors:
                continue
            for vendor, cve_to_constraints in vendors.items():
                if not _vendor_acceptable(vendor, ecosystem, product):
                    continue
                for cve_id, constraints in cve_to_constraints.items():
                    if cve_id in seen_cve_ids:
                        continue
                    matched_constraint = None
                    for c in constraints:
                        if _version_satisfies(installed, c):
                            matched_constraint = c
                            break
                    if matched_constraint is None:
                        continue
                    seen_cve_ids.add(cve_id)

                    meta = lookup_cve(cve_id) or {}
                    fix_v = _format_fix_version(matched_constraint)
                    out[name].append({
                        "cve_id":            cve_id,
                        "VulnerabilityID":   cve_id,
                        "package_name":      name,
                        "installed_version": ver,
                        "operator":          "<",
                        "version":           fix_v,
                        "description":       (meta.get("description") or "")[:500],
                        "severity":          meta.get("severity", "UNKNOWN"),
                        "cvss_score":        float(meta.get("score") or 0.0),
                        "tier":              "CONFIRMED",
                        "source":            "cpe",
                        "cpe_vendor":        vendor,
                        "cpe_product":       product,
                        "cpe_constraint":    matched_constraint,
                    })

    return out


# ---------------------------------------------------------------------------
# Direct lookup helper (used by Tier 2 representative-version path)
# ---------------------------------------------------------------------------

def cpe_match_one(package_name: str, version: str) -> list[dict]:
    """Single-package CPE match. Same semantics as cpe_match_for_packages
    but for a single (name, version) pair."""
    pkg = {"name": package_name, "version": version, "type": "unknown"}
    return cpe_match_for_packages([pkg]).get(package_name, [])


# ---------------------------------------------------------------------------
# Tier 3 helpers — CPE-backed (no description text matching)
# ---------------------------------------------------------------------------

def cpe_count_cves_for_product(package_name: str, ecosystem: str = "") -> int:
    """Count distinct CVEs in the CPE index for *package_name*, filtered by
    ecosystem-appropriate vendors. Used by Tier 3 to show "N historical
    CVE(s) exist" without enumerating them."""
    index = _load()
    if not index:
        return 0
    seen: set[str] = set()
    for product in _candidate_products(package_name):
        vendors = index.get(product)
        if not vendors:
            continue
        for vendor, cve_to_constraints in vendors.items():
            if not _vendor_acceptable(vendor, ecosystem, product):
                continue
            seen.update(cve_to_constraints.keys())
    return len(seen)


def cpe_highest_severity_for_product(package_name: str, ecosystem: str = "") -> dict | None:
    """Return the highest-CVSS CVE for *package_name* across all acceptable
    vendors. Used by Tier 3 as the single example shown for an unversioned
    package."""
    index = _load()
    if not index:
        return None
    best: tuple[float, str, dict] | None = None
    for product in _candidate_products(package_name):
        vendors = index.get(product)
        if not vendors:
            continue
        for vendor, cve_to_constraints in vendors.items():
            if not _vendor_acceptable(vendor, ecosystem, product):
                continue
            for cve_id in cve_to_constraints:
                meta = lookup_cve(cve_id) or {}
                score = float(meta.get("score") or 0.0)
                if best is None or score > best[0]:
                    best = (score, cve_id, meta)
    if best is None:
        return None
    _, cve_id, meta = best
    return {
        "cve_id":       cve_id,
        "package_name": package_name,
        "severity":     meta.get("severity", "UNKNOWN"),
        "cvss_score":   float(meta.get("score") or 0.0),
        "description":  (meta.get("description") or "")[:500],
    }
