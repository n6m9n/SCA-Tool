"""
osv_index.py
------------
OSV.dev per-ecosystem CVE matcher (npm, PyPI, ...).

Why this exists alongside cpe_index.py
--------------------------------------
NVD CPE coverage of npm + PyPI is sparse — many recent ecosystem CVEs only
live in GitHub Security Advisories, never get a CPE assignment. OSV mirrors
GHSA + ecosystem-specific feeds with proper structured
`(package, version-range)` data. This index is the PRIMARY matcher for
npm + PyPI packages; CPE handles other ecosystems and host-level CVEs.

Public API:
    osv_match_for_packages(detected) -> dict[name, list[finding]]
    osv_match_one(name, version, ecosystem) -> list[finding]
    osv_count_for_package(name, ecosystem) -> int
    osv_highest_severity_for_package(name, ecosystem) -> dict | None
"""
from __future__ import annotations

import json
import os
import re
import threading

from packaging.version import InvalidVersion
from packaging.version import Version as PEP440Version

# --------------------------------------------------------------------------
# Lazy load
# --------------------------------------------------------------------------

_DATA_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "data",
)

# ecosystem string used in trees / CLI → filename suffix
_ECOSYSTEM_FILE = {
    "python":     "osv_pypi_index.json",
    "pypi":       "osv_pypi_index.json",
    "javascript": "osv_npm_index.json",
    "npm":        "osv_npm_index.json",
    "go":         "osv_go_index.json",
    "golang":     "osv_go_index.json",
    "rust":       "osv_crates.io_index.json",
    "crates":     "osv_crates.io_index.json",
    "crates.io":  "osv_crates.io_index.json",
}

_locks: dict[str, threading.Lock] = {}
_indexes: dict[str, dict] = {}


def _index_for_ecosystem(ecosystem: str) -> dict:
    eco_key = (ecosystem or "").lower()
    filename = _ECOSYSTEM_FILE.get(eco_key)
    if not filename:
        return {}
    cached = _indexes.get(filename)
    if cached is not None:
        return cached
    lock = _locks.setdefault(filename, threading.Lock())
    with lock:
        cached = _indexes.get(filename)
        if cached is not None:
            return cached
        path = os.path.join(_DATA_DIR, filename)
        if not os.path.exists(path):
            print(
                f"[osv_index] {path} not found — run scripts/build_osv_index.py to bootstrap.",
                flush=True,
            )
            _indexes[filename] = {}
            return _indexes[filename]
        print(f"[osv_index] loading {path}...", flush=True)
        with open(path) as f:
            _indexes[filename] = json.load(f)
        print(
            f"[osv_index] {eco_key} ready — {len(_indexes[filename]):,} packages indexed",
            flush=True,
        )
        return _indexes[filename]


# --------------------------------------------------------------------------
# Name normalisation (matches what build_osv_index.py wrote)
# --------------------------------------------------------------------------

def _normalise_name(name: str) -> str:
    out: list[str] = []
    last_dash = False
    for ch in (name or ""):
        if ch in ("-", "_", "."):
            if not last_dash:
                out.append("-")
                last_dash = True
        else:
            out.append(ch.lower())
            last_dash = False
    return "".join(out).strip("-")


# --------------------------------------------------------------------------
# Version comparison
# --------------------------------------------------------------------------

_SEMVER_TOKEN = re.compile(r"^(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:[-+](.*))?$")


def _semver_tuple(v: str) -> tuple:
    """Best-effort SemVer parse → tuple for ordering.

    Handles "1", "1.2", "1.2.3", "1.2.3-alpha.1", "1.2.3+build". Pre-release
    sorts before the matching release ("1.2.3-alpha" < "1.2.3"). Best-effort
    for irregular inputs (returns a sortable fallback tuple)."""
    if not v:
        return (0, 0, 0, 0, "")
    v = v.strip().lstrip("vV=")
    m = _SEMVER_TOKEN.match(v)
    if not m:
        # Fallback: numeric prefix → make orderable
        nums = re.findall(r"\d+", v)
        return tuple(int(n) for n in nums[:3]) + (1, "")
    major = int(m.group(1) or 0)
    minor = int(m.group(2) or 0)
    patch = int(m.group(3) or 0)
    pre   = m.group(4) or ""
    # 0 if prerelease (sorts before release), 1 otherwise
    prerelease_rank = 0 if pre else 1
    return (major, minor, patch, prerelease_rank, pre)


def _cmp_semver(a: str, b: str) -> int:
    ta, tb = _semver_tuple(a), _semver_tuple(b)
    if ta < tb: return -1
    if ta > tb: return 1
    return 0


def _cmp_pep440(a: str, b: str) -> int:
    try:
        va = PEP440Version(a)
        vb = PEP440Version(b)
    except InvalidVersion:
        # fall back to semver if PEP 440 fails
        return _cmp_semver(a, b)
    if va < vb: return -1
    if va > vb: return 1
    return 0


def _cmp(ecosystem: str, a: str, b: str) -> int:
    eco = (ecosystem or "").lower()
    if eco in ("python", "pypi"):
        return _cmp_pep440(a, b)
    # Go versions look like v1.2.3 — strip the leading 'v' first
    if eco in ("go", "golang"):
        a = a.lstrip("v")
        b = b.lstrip("v")
    return _cmp_semver(a, b)


# --------------------------------------------------------------------------
# Range satisfaction
# --------------------------------------------------------------------------

def _version_in_range(installed: str, rng: dict, ecosystem: str) -> bool:
    """Check whether *installed* falls into an OSV {introduced, fixed,
    last_affected} range. introduced is inclusive, fixed is exclusive."""
    introduced = rng.get("introduced")
    fixed      = rng.get("fixed")
    last_aff   = rng.get("last_affected")

    if introduced is not None and introduced != "0":
        if _cmp(ecosystem, installed, introduced) < 0:
            return False
    if fixed is not None:
        if _cmp(ecosystem, installed, fixed) >= 0:
            return False
    if last_aff is not None:
        if _cmp(ecosystem, installed, last_aff) > 0:
            return False
    return True


def _matches_advisory(adv: dict, installed: str, ecosystem: str) -> bool:
    # Explicit version list (rare but authoritative)
    if installed in (adv.get("explicit") or []):
        return True
    for rng in (adv.get("ranges") or []):
        if _version_in_range(installed, rng, ecosystem):
            return True
    return False


# --------------------------------------------------------------------------
# Public matchers
# --------------------------------------------------------------------------

# Common alias map for cases where the import-name → PyPI-name resolution
# leaves us with a name that doesn't exactly match the OSV index. Most are
# already PEP-503 normalised; this catches a couple of high-traffic cases.
_NAME_ALIASES: dict[str, list[str]] = {
    "pyyaml":         ["pyyaml", "yaml"],
    "scikit-learn":   ["scikit-learn", "sklearn"],
    "opencv-python":  ["opencv-python", "opencv"],
}

_NO_VERSION_SENTINELS = {"unknown", "", "*", "0", "0.0", "0.0.0", "latest", "any"}


def _candidate_names(name: str) -> list[str]:
    n = _normalise_name(name)
    out = [n]
    for alias in _NAME_ALIASES.get(n, []):
        if alias not in out:
            out.append(alias)
    return out


def _canonical_id(adv: dict) -> str:
    """Pick the canonical CVE-XXXX alias if present, else fall back to OSV id.

    OSV often mirrors the same vuln as both a GHSA-xxx and a PYSEC-xxx (or
    similar) entry — both sharing a single CVE-XXXX alias. Dedup must collapse
    these or counts double."""
    aid = adv.get("id", "")
    if aid.startswith("CVE-"):
        return aid
    for a in adv.get("aliases") or []:
        if isinstance(a, str) and a.startswith("CVE-"):
            return a
    return aid


def osv_match_for_packages(detected: list[dict]) -> dict[str, list[dict]]:
    """For each detected package (must have a usable version + 'python' or
    'javascript' type), return matched OSV advisories in our standard
    finding shape, deduped by canonical CVE-ID."""
    out: dict[str, list[dict]] = {}

    for pkg in detected:
        name = (pkg.get("name") or "").strip()
        ver  = (pkg.get("version") or "").strip()
        eco  = (pkg.get("type") or "").lower()
        out[name] = []
        if eco not in ("python", "javascript", "go", "golang", "rust", "crates", "crates.io"):
            continue
        if not name or ver.lower() in _NO_VERSION_SENTINELS:
            continue

        index = _index_for_ecosystem(eco)
        if not index:
            continue

        seen: set[str] = set()        # canonical IDs already reported
        for cand in _candidate_names(name):
            advisories = index.get(cand)
            if not advisories:
                continue
            for adv in advisories:
                canon = _canonical_id(adv)
                if canon in seen:
                    continue
                if not _matches_advisory(adv, ver, eco):
                    continue
                seen.add(canon)
                # Pick the fix version for the report
                fix_v = ""
                for rng in adv.get("ranges") or []:
                    if "fixed" in rng:
                        fix_v = rng["fixed"]
                        break
                out[name].append({
                    "cve_id":            canon,
                    "VulnerabilityID":   canon,
                    "package_name":      name,
                    "installed_version": ver,
                    "operator":          "<",
                    "version":           fix_v,
                    "description":       adv.get("summary", ""),
                    "severity":          adv.get("severity", "UNKNOWN"),
                    "cvss_score":        float(adv.get("cvss_score") or 0.0),
                    "tier":              "CONFIRMED",
                    "source":            "osv",
                    "osv_id":            adv["id"],
                })
    return out


def osv_match_one(name: str, version: str, ecosystem: str) -> list[dict]:
    return osv_match_for_packages([{
        "name": name, "version": version, "type": ecosystem,
    }]).get(name, [])


def osv_count_for_package(name: str, ecosystem: str) -> int:
    """Tier-3 helper: count advisories for the package (no version filter)."""
    index = _index_for_ecosystem(ecosystem)
    if not index:
        return 0
    seen: set[str] = set()
    for cand in _candidate_names(name):
        for adv in index.get(cand) or []:
            seen.add(adv["id"])
    return len(seen)


def osv_highest_severity_for_package(name: str, ecosystem: str) -> dict | None:
    index = _index_for_ecosystem(ecosystem)
    if not index:
        return None
    best: tuple[float, dict] | None = None
    for cand in _candidate_names(name):
        for adv in index.get(cand) or []:
            score = float(adv.get("cvss_score") or 0.0)
            if best is None or score > best[0]:
                best = (score, adv)
    if best is None:
        return None
    adv = best[1]
    cve_id = adv["id"]
    if not cve_id.startswith("CVE-"):
        for a in adv.get("aliases") or []:
            if a.startswith("CVE-"):
                cve_id = a
                break
    return {
        "cve_id":       cve_id,
        "package_name": name,
        "severity":     adv.get("severity", "UNKNOWN"),
        "cvss_score":   float(adv.get("cvss_score") or 0.0),
        "description":  adv.get("summary", ""),
    }
