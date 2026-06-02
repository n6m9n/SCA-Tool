"""
ground_truth.py
---------------
Build the per-fixture ground-truth CVE set.

Both Trivy and our tool ultimately derive from upstream advisory data
(OSV / GHSA / NVD), so the most defensible "official" ground truth we
can build offline is: query OSV directly for advisories whose ranges
cover (pkg, version), and dedupe to canonical CVE-IDs.

This is the SAME data our tool consumes — so by construction, our recall
on this set is an upper bound on our matcher quality. Trivy uses a
near-identical upstream (trivy-db wraps OSV + ecosystem feeds), so its
recall on this set is a measure of how much extra ground-truth it pulls
in from sources we don't carry.

Output: benchmark/results/ground_truth.json
    { "<fixture_label>": { "cves": [...], "advisories": [...] } }
"""
from __future__ import annotations

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from benchmark.corpus import ALL_FIXTURES, Fixture
from src.osv_index import (
    _candidate_names,
    _canonical_id,
    _index_for_ecosystem,
    _matches_advisory,
    _NO_VERSION_SENTINELS,
)


GROUND_TRUTH_PATH = os.path.join(HERE, "results", "ground_truth.json")


def osv_truth_for(fx: Fixture) -> dict:
    eco = fx.ecosystem.lower()
    if eco not in ("python", "javascript", "go", "rust"):
        return {"cves": [], "advisories": []}

    if fx.version.lower() in _NO_VERSION_SENTINELS:
        return {"cves": [], "advisories": []}

    index = _index_for_ecosystem(eco)
    if not index:
        return {"cves": [], "advisories": []}

    seen: set[str] = set()
    cves: set[str] = set()
    advisories: list[dict] = []
    # Strip Go 'v' prefix for our SemVer comparison path (osv_index._cmp
    # already does the strip on go, but candidate name matching needs care)
    for cand in _candidate_names(fx.name):
        # Go OSV index keys retain the module path verbatim — try as-is
        bucket = index.get(cand) or index.get(fx.name) or index.get(fx.name.lower())
        if not bucket:
            continue
        for adv in bucket:
            canon = _canonical_id(adv)
            if canon in seen:
                continue
            if not _matches_advisory(adv, fx.version, eco):
                continue
            seen.add(canon)
            if canon.startswith("CVE-"):
                cves.add(canon)
            advisories.append({
                "id":          adv.get("id"),
                "canonical":   canon,
                "summary":     (adv.get("summary") or "")[:160],
                "severity":    adv.get("severity") or "UNKNOWN",
                "cvss_score":  adv.get("cvss_score") or 0.0,
            })

    return {
        "cves":       sorted(cves),
        "advisories": advisories,
    }


def build() -> dict:
    out: dict[str, dict] = {}
    for fx in ALL_FIXTURES:
        out[fx.label] = {
            "name":       fx.name,
            "version":    fx.version,
            "ecosystem":  fx.ecosystem,
            "clean":      fx.clean,
            **osv_truth_for(fx),
        }
    os.makedirs(os.path.dirname(GROUND_TRUTH_PATH), exist_ok=True)
    with open(GROUND_TRUTH_PATH, "w") as f:
        json.dump(out, f, indent=2)
    return out


if __name__ == "__main__":
    truth = build()
    n_total = len(truth)
    n_with_cves = sum(1 for v in truth.values() if v["cves"])
    total_cves = sum(len(v["cves"]) for v in truth.values())
    print(f"Built ground truth for {n_total} fixtures: "
          f"{n_with_cves} have at least one CVE, {total_cves} CVEs total.")
    for label, v in list(truth.items())[:5]:
        print(f"  {label}: {len(v['cves'])} CVEs (e.g. {v['cves'][:2]})")
