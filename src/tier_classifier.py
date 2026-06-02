"""
tier_classifier.py
------------------
Partitions detected packages into three confidence tiers and produces the
findings that go into each tier of the report.

Tier 1 — CONFIRMED
    Package name + exact version known. Exact CVE range match.

Tier 2 — INFERRED
    Package name known, version not directly available. SLM infers a version
    or range from source-code usage patterns. If the inference is non-null,
    range-match against the CVE DB and tag findings as INFERRED, carrying
    the SLM's reasoning string into each result.

Tier 3 — UNVERSIONED DETECTION (manual review)
    Package present, version still unknown after SLM inference. These do NOT
    enter the main vulnerability list. Instead, each gets a single line in a
    "Manual Review Required" section showing the historical CVE count and the
    single highest-severity example CVE — never the full enumeration.

Public API:
    classify(packages, project_dir, db_path, model_name) -> dict[tier, list[...]]
"""

from __future__ import annotations

import os
import re

from src.cpe_index import (
    cpe_count_cves_for_product,
    cpe_highest_severity_for_product,
    cpe_match_for_packages,
    cpe_match_one,
)
from src.osv_index import (
    osv_count_for_package,
    osv_highest_severity_for_package,
    osv_match_for_packages,
    osv_match_one,
)
from src.slm_analyzer    import infer_version_from_source
from src.source_snippets import collect_snippets


def _merge_findings(*finding_lists: list[dict]) -> list[dict]:
    """Union findings from multiple matchers, deduped by canonical CVE-ID.
    First list wins on collisions (so pass OSV first — it has cleaner data)."""
    by_cve: dict[str, dict] = {}
    for findings in finding_lists:
        for f in findings:
            cve = f.get("cve_id") or f.get("VulnerabilityID", "")
            if not cve:
                continue
            by_cve.setdefault(cve, f)
    return list(by_cve.values())


# Treat these strings as "no version" sentinels.
_NO_VERSION_SENTINELS = {"unknown", "", "*", "0", "0.0", "0.0.0", "none", "null", "latest", "any"}


def _norm_pkg_name(name: str) -> str:
    """PEP 503 normalisation: lowercase, runs of [-_.] → '-'."""
    return re.sub(r"[-_.]+", "-", (name or "").lower().strip())


def _is_versioned(version: str) -> bool:
    if not isinstance(version, str):
        return False
    return version.strip().lower() not in _NO_VERSION_SENTINELS


# --------------------------------------------------------------------------
# Inferred-version → representative concrete version
# --------------------------------------------------------------------------

_VERSION_PATTERN_X_DOT_X     = re.compile(r"^(\d+)\.(?:x|\*)$", re.IGNORECASE)
_VERSION_PATTERN_X_Y_DOT_X   = re.compile(r"^(\d+)\.(\d+)\.(?:x|\*)$", re.IGNORECASE)
_VERSION_PATTERN_XYZ         = re.compile(r"\b(\d+\.\d+\.\d+)")
_VERSION_PATTERN_XY          = re.compile(r"\b(\d+\.\d+)")
_VERSION_PATTERN_X           = re.compile(r"\b(\d+)\b")


_HEDGED_RANGE_RE = re.compile(r"\bor\b|\|\|", re.IGNORECASE)


def _is_hedged_range(spec: str | None) -> bool:
    """An SLM inference that spans multiple disjoint ranges (e.g. '<2.0 or >=3,<4>')
    is the model hedging across majors — effectively "I don't know." Reject such
    answers and route the package to Tier 3 manual review instead."""
    if not spec:
        return False
    return bool(_HEDGED_RANGE_RE.search(spec))


def _pick_representative_version(spec: str | None) -> str | None:
    """Reduce an SLM-emitted version/range to a single concrete X.Y.Z for range matching.

    Heuristic: pull the lowest concrete version implied by the spec. The choice
    of "lowest" is conservative — when the CVE DB says ``< 2.5``, a lowest-of-range
    representative is more likely to land inside the affected range than a midpoint.
    Returns None if the spec contains no extractable numeric version.
    """
    if not spec:
        return None
    spec = spec.strip()

    m = _VERSION_PATTERN_X_DOT_X.match(spec)
    if m:
        return f"{m.group(1)}.0.0"
    m = _VERSION_PATTERN_X_Y_DOT_X.match(spec)
    if m:
        return f"{m.group(1)}.{m.group(2)}.0"
    m = _VERSION_PATTERN_XYZ.search(spec)
    if m:
        return m.group(1)
    m = _VERSION_PATTERN_XY.search(spec)
    if m:
        return f"{m.group(1)}.0"
    m = _VERSION_PATTERN_X.search(spec)
    if m:
        return f"{m.group(1)}.0.0"
    return None


# --------------------------------------------------------------------------
# CVE matching is now CPE-only. The previous description-text regex matcher
# (match_cves_for_packages_bulk) was removed because:
#   - It was slow (one full sweep over 333K CVE descriptions per package)
#   - Lexical clashes on common words required a hand-maintained denylist
#     (which / events / debug / limits / secure ...) that was always one
#     CVE away from another false-positive
#   - When the description was about a different product that happened to
#     mention the package name, we'd flag it incorrectly
# Tier 3 helpers (count + highest-severity) now read from the CPE index too.
# --------------------------------------------------------------------------


# --------------------------------------------------------------------------
# Main entry point
# --------------------------------------------------------------------------

def classify(
    packages:    list[dict],
    project_dir: str,
    db_path:     str,
    model_name:  str,
    tier1_only:  bool = False,
) -> dict:
    """
    Partition findings across the three confidence tiers.

    Returns a dict:
      {
        "confirmed":   list[matched_cve_dict],   # Tier 1
        "inferred":    list[matched_cve_dict],   # Tier 2 (with extra fields)
        "unversioned": list[detection_dict],     # Tier 3
        "inferences":  list[inference_dict],     # bookkeeping: every Tier-2 attempt
      }

    Each Tier-2 matched_cve_dict carries:
      tier              = "INFERRED"
      inferred_version  = "<spec>"
      inference_confidence = "high"|"medium"|"low"
      inference_reasoning  = "<SLM rationale>"

    Each Tier-3 detection_dict has:
      package_name, ecosystem, historical_cve_count, highest_severity_cve,
      import_locations, inference (the SLM's reasoning string explaining why
      the version could not be inferred).
    """
    # Dedupe by PEP-503-normalised name. Different discovery strategies can
    # produce the same package under different spellings (e.g. requirements.txt
    # gives "pillow", import PIL → mapper gives "Pillow"). PyPI distribution
    # names are case-insensitive and hyphen/underscore-equivalent — collapse
    # these now so the classifier doesn't double-process the same dep.
    seen_norm: dict[str, dict] = {}
    for pkg in packages:
        norm = _norm_pkg_name(pkg.get("name", ""))
        if not norm:
            continue
        existing = seen_norm.get(norm)
        # Prefer the versioned entry; otherwise prefer manifest over source_imports.
        if existing is None:
            seen_norm[norm] = pkg
        elif _is_versioned(pkg.get("version", "")) and not _is_versioned(existing.get("version", "")):
            seen_norm[norm] = pkg
    packages = list(seen_norm.values())

    # Two matchers, unioned + deduped by CVE-ID:
    #   OSV (per-ecosystem GHSA+PYSEC+vendor data) — best coverage for npm/PyPI
    #   CPE (NVD structured data) — covers other ecosystems + some CVEs OSV lacks
    osv_results = osv_match_for_packages(packages)
    cpe_results = cpe_match_for_packages(packages)

    confirmed:   list[dict] = []
    inferred:    list[dict] = []
    unversioned: list[dict] = []
    inferences:  list[dict] = []

    for pkg in packages:
        name      = pkg["name"]
        version   = pkg.get("version", "")
        ecosystem = pkg.get("type", "python")
        import_hint = [pkg["import_name"]] if pkg.get("import_name") else None

        # ── Tier 1: package has a usable version ─────────────────────────
        if _is_versioned(version):
            merged = _merge_findings(
                osv_results.get(name, []),
                cpe_results.get(name, []),
            )
            for h in merged:
                h_copy = dict(h)
                h_copy["installed_version"] = version
                h_copy["tier"]              = "CONFIRMED"
                h_copy["VulnerabilityID"]   = h_copy.get("cve_id", "")
                confirmed.append(h_copy)
            continue

        # ── Tier1-only mode: skip SLM + manual-review entirely ───────────
        # When the caller wants CONFIRMED-only output (benchmarks, CI gates,
        # situations where SLM hedged ranges produce too much noise), a
        # package without a usable version is simply dropped.
        if tier1_only:
            continue

        # ── Tier 2: try SLM inference from source ────────────────────────
        snippets = collect_snippets(
            project_dir,
            name,
            ecosystem,
            import_name_hints=import_hint,
        )
        inference = infer_version_from_source(name, snippets, ecosystem, model_name)
        inferences.append({
            "package":  name,
            "result":   inference,
            "snippets": [s["file"] for s in snippets],
        })

        inf_ver = inference.get("inferred_version")
        confidence = inference.get("confidence", "none")

        # If the SLM emitted a hedged multi-range answer ("<2.0 or >=3,<4>"),
        # treat it as no-defensible-inference and let Tier 3 handle the package.
        if _is_hedged_range(inf_ver):
            inf_ver = None
            confidence = "none"
            inference["reasoning"] = (
                "(SLM emitted hedged multi-range answer — rejected; routing to Tier 3) "
                + inference.get("reasoning", "")
            )

        rep_version = _pick_representative_version(inf_ver) if inf_ver else None

        if rep_version and confidence in {"high", "medium", "low"}:
            hits = _merge_findings(
                osv_match_one(name, rep_version, ecosystem),
                cpe_match_one(name, rep_version),
            )
            for h in hits:
                h_copy = dict(h)
                h_copy["installed_version"]      = inf_ver
                h_copy["tier"]                   = "INFERRED"
                h_copy["inferred_version"]       = inf_ver
                h_copy["inference_confidence"]   = confidence
                h_copy["inference_reasoning"]    = inference.get("reasoning", "")
                h_copy["VulnerabilityID"]        = h_copy.get("cve_id", "")
                inferred.append(h_copy)
            if hits:
                continue

        # ── Tier 3: unversioned — count only, no enumeration ─────────────
        # Prefer OSV for npm/PyPI (richer); fall back to CPE for other ecosystems.
        historical_count = osv_count_for_package(name, ecosystem) or \
                           cpe_count_cves_for_product(name, ecosystem)
        example = osv_highest_severity_for_package(name, ecosystem) or \
                  cpe_highest_severity_for_product(name, ecosystem)

        # Note: import_locations is currently best-effort — populated from the
        # snippets we already collected if any.
        import_locations = [s["file"] for s in snippets]

        unversioned.append({
            "package_name":         name,
            "ecosystem":            ecosystem,
            "historical_cve_count": historical_count,
            "highest_severity_cve": example,
            "import_locations":     import_locations,
            "inference":            inference,
        })

    return {
        "confirmed":   confirmed,
        "inferred":    inferred,
        "unversioned": unversioned,
        "inferences":  inferences,
    }
