"""
compare_real.py
---------------
Real-repo comparison metrics. Two side-by-side views:

  full           — every finding from each tool, including ours-only
                   fallback strategies (AST source-import scanning + SLM
                   inference). Useful for "what does each tool surface
                   for this repo?".
  apples_to_apples — only findings sourced from explicit manifest blocks.
                   For ours, we drop `Target == 'source_imports'` results.
                   For Trivy, no filtering needed (it only reads manifests).
                   This is the fair head-to-head.

For each view we report:
  1. Set agreement   — |both|, |trivy-only|, |ours-only|.
  2. Aggregate counts.
  3. Manifest coverage — number of (manifest, type) blocks per tool.

Output: benchmark/results/real_metrics.json
"""
from __future__ import annotations

import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
RESULTS_DIR = os.path.join(HERE, "results")
RAW_DIR     = os.path.join(RESULTS_DIR, "raw")
OUT_PATH    = os.path.join(RESULTS_DIR, "real_metrics.json")


def _cves_from_raw(json_path: str, exclude_source_imports: bool = False) -> set[str]:
    """Re-extract CVE-IDs from the raw JSON, optionally dropping any
    Result whose Target marker is 'source_imports' (our AST fallback).
    Always includes X-HostPackage findings (host-package CVEs)."""
    try:
        data = json.load(open(json_path))
    except (FileNotFoundError, json.JSONDecodeError):
        return set()
    out: set[str] = set()
    for r in data.get("Results") or []:
        if exclude_source_imports and r.get("Target") == "source_imports":
            continue
        for v in r.get("Vulnerabilities") or []:
            vid = v.get("VulnerabilityID")
            if vid:
                out.add(vid)
    host = (data.get("X-HostPackage") or {}).get("Findings") or []
    for v in host:
        vid = v.get("VulnerabilityID")
        if vid:
            out.add(vid)
    return out


def main() -> None:
    findings = json.load(open(os.path.join(RESULTS_DIR, "real_findings.json")))

    per: dict[str, dict] = {}
    for label, v in findings.items():
        trivy_raw_path = os.path.join(RAW_DIR, f"real__{label}__trivy.json")
        ours_raw_path  = os.path.join(RAW_DIR, f"real__{label}__ours.json")

        # Re-extract from raw so we pick up X-HostPackage findings, which
        # the original findings.json missed.
        t          = _cves_from_raw(trivy_raw_path, exclude_source_imports=False)
        o_full     = _cves_from_raw(ours_raw_path,  exclude_source_imports=False)
        o_apples_s = _cves_from_raw(ours_raw_path,  exclude_source_imports=True)

        t_cve    = {c for c in t          if c.startswith("CVE-")}
        o_cve    = {c for c in o_full     if c.startswith("CVE-")}
        o_apples = {c for c in o_apples_s if c.startswith("CVE-")}

        per[label] = {
            "url":             v["url"],
            "tag":             v["tag"],
            "flavor":          v["flavor"],
            "ecosystem_hint":  v["ecosystem_hint"],
            "trivy_manifests": v["trivy"]["manifests"]["result_count"],
            "ours_manifests":  v["ours" ]["manifests"]["result_count"],
            "trivy_elapsed":   v["trivy"]["elapsed"],
            "ours_elapsed":    v["ours"]["elapsed"],
            "full": {
                "trivy_n":      len(t_cve),
                "ours_n":       len(o_cve),
                "both":         sorted(t_cve & o_cve),
                "trivy_only":   sorted(t_cve - o_cve),
                "ours_only":    sorted(o_cve - t_cve),
                "agreement_pct": (
                    round(100 * len(t_cve & o_cve)
                          / max(1, len(t_cve | o_cve)), 1)
                ),
            },
            "apples": {
                "trivy_n":      len(t_cve),
                "ours_n":       len(o_apples),
                "both":         sorted(t_cve & o_apples),
                "trivy_only":   sorted(t_cve - o_apples),
                "ours_only":    sorted(o_apples - t_cve),
                "agreement_pct": (
                    round(100 * len(t_cve & o_apples)
                          / max(1, len(t_cve | o_apples)), 1)
                ),
            },
        }

    def _agg(view: str) -> dict:
        return {
            "trivy_total":     sum(p[view]["trivy_n"] for p in per.values()),
            "ours_total":      sum(p[view]["ours_n"]  for p in per.values()),
            "both_total":      sum(len(p[view]["both"])       for p in per.values()),
            "trivy_only_total":sum(len(p[view]["trivy_only"]) for p in per.values()),
            "ours_only_total": sum(len(p[view]["ours_only"])  for p in per.values()),
        }

    n = len(per)
    agg = {
        "n_repos":               n,
        "full":                  _agg("full"),
        "apples":                _agg("apples"),
        "trivy_manifests_total": sum(p["trivy_manifests"] for p in per.values()),
        "ours_manifests_total":  sum(p["ours_manifests"]  for p in per.values()),
        "trivy_runtime_s":       round(sum(p["trivy_elapsed"] for p in per.values()), 1),
        "ours_runtime_s":        round(sum(p["ours_elapsed"]  for p in per.values()), 1),
    }
    out = {"aggregate": agg, "per_repo": per}
    with open(OUT_PATH, "w") as f:
        json.dump(out, f, indent=2)

    print(f"Wrote → {OUT_PATH}")
    for view in ("full", "apples"):
        a = agg[view]
        label = "Full (incl. source-import fallback)" if view == "full" else "Apples-to-apples (manifest blocks only)"
        print(f"\n=== {label} ===")
        print(f"  Trivy: {a['trivy_total']:>4} CVEs")
        print(f"  Ours : {a['ours_total']:>4} CVEs")
        print(f"  Both:           {a['both_total']:>4}")
        print(f"  Trivy only:     {a['trivy_only_total']:>4}")
        print(f"  Ours only:      {a['ours_only_total']:>4}")


if __name__ == "__main__":
    main()
