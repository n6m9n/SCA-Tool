"""
compare.py
----------
Join ground_truth.json and findings.json into per-fixture and aggregate
accuracy metrics.

Per fixture, for each tool:
    TP = found  ∩ truth
    FP = found  \\ truth
    FN = truth  \\ found

Two "truths" are computed:
    truth_osv  — set we extracted from our OSV index
    truth_union — truth_osv  ∪  Trivy's findings  ∪  ours
                 (a charitable joint truth — anything either tool found
                  that's missing from OSV is treated as legitimate, on
                  the grounds that both tools pull from broader feeds.
                  This avoids penalising both tools for advisories that
                  haven't propagated to OSV.)

Aggregate metrics are computed against truth_osv (the strict, defensible
reference). truth_union is reported as a complementary view.

Output: benchmark/results/metrics.json
"""
from __future__ import annotations

import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
RESULTS_DIR = os.path.join(HERE, "results")
METRICS_PATH = os.path.join(RESULTS_DIR, "metrics.json")


def _set_metrics(found: set[str], truth: set[str]) -> dict:
    tp = found & truth
    fp = found - truth
    fn = truth - found
    n_tp, n_fp, n_fn = len(tp), len(fp), len(fn)
    precision = n_tp / (n_tp + n_fp) if (n_tp + n_fp) else 1.0  # no findings, no FPs
    recall    = n_tp / (n_tp + n_fn) if (n_tp + n_fn) else 1.0  # no truth = perfect recall
    f1        = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    return {
        "tp":        n_tp, "fp": n_fp, "fn": n_fn,
        "precision": round(precision, 4),
        "recall":    round(recall, 4),
        "f1":        round(f1, 4),
        "tp_ids":    sorted(tp),
        "fp_ids":    sorted(fp),
        "fn_ids":    sorted(fn),
    }


def main() -> None:
    truth_all = json.load(open(os.path.join(RESULTS_DIR, "ground_truth.json")))
    findings  = json.load(open(os.path.join(RESULTS_DIR, "findings.json")))

    per_fixture: dict[str, dict] = {}
    for label, fx_truth in truth_all.items():
        fx_found = findings.get(label)
        if not fx_found:
            continue

        truth_osv = set(fx_truth.get("cves") or [])
        trivy_set = set(fx_found["trivy"].get("cves") or [])
        ours_set  = set(fx_found["ours" ].get("cves")  or [])
        # Restrict comparison to CVE-IDs (drop GHSA-only entries) so the
        # two tools and the OSV reference are speaking the same vocabulary.
        trivy_cve = {c for c in trivy_set if c.startswith("CVE-")}
        ours_cve  = {c for c in ours_set  if c.startswith("CVE-")}

        truth_union = truth_osv | trivy_cve | ours_cve

        per_fixture[label] = {
            "name":       fx_truth["name"],
            "version":    fx_truth["version"],
            "ecosystem":  fx_truth["ecosystem"],
            "clean":      fx_truth["clean"],
            "truth_osv_size":   len(truth_osv),
            "truth_union_size": len(truth_union),
            "trivy_n":    len(trivy_cve),
            "ours_n":     len(ours_cve),
            "trivy_vs_osv":   _set_metrics(trivy_cve, truth_osv),
            "ours_vs_osv":    _set_metrics(ours_cve,  truth_osv),
            "trivy_vs_union": _set_metrics(trivy_cve, truth_union),
            "ours_vs_union":  _set_metrics(ours_cve,  truth_union),
            "agreement": {
                "both":         sorted(trivy_cve & ours_cve),
                "trivy_only":   sorted(trivy_cve - ours_cve),
                "ours_only":    sorted(ours_cve  - trivy_cve),
                "both_missed_per_osv": sorted(truth_osv - trivy_cve - ours_cve),
            },
            "timings": {
                "trivy_s": fx_found["trivy"]["elapsed"],
                "ours_s":  fx_found["ours"]["elapsed"],
            },
        }

    # ----- aggregate -----
    def _agg(kind: str) -> dict:
        tp = fp = fn = 0
        for v in per_fixture.values():
            m = v[kind]
            tp += m["tp"]; fp += m["fp"]; fn += m["fn"]
        precision = tp / (tp + fp) if (tp + fp) else 0.0
        recall    = tp / (tp + fn) if (tp + fn) else 0.0
        f1        = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
        return {
            "tp": tp, "fp": fp, "fn": fn,
            "precision": round(precision, 4),
            "recall":    round(recall, 4),
            "f1":        round(f1, 4),
        }

    def _agg_eco(kind: str, eco: str) -> dict:
        tp = fp = fn = 0
        for v in per_fixture.values():
            if v["ecosystem"] != eco:
                continue
            m = v[kind]
            tp += m["tp"]; fp += m["fp"]; fn += m["fn"]
        precision = tp / (tp + fp) if (tp + fp) else 0.0
        recall    = tp / (tp + fn) if (tp + fn) else 0.0
        f1        = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
        return {
            "tp": tp, "fp": fp, "fn": fn,
            "precision": round(precision, 4),
            "recall":    round(recall, 4),
            "f1":        round(f1, 4),
        }

    ecosystems = sorted({v["ecosystem"] for v in per_fixture.values()})
    aggregate = {
        "n_fixtures":     len(per_fixture),
        "trivy_vs_osv":   _agg("trivy_vs_osv"),
        "ours_vs_osv":    _agg("ours_vs_osv"),
        "trivy_vs_union": _agg("trivy_vs_union"),
        "ours_vs_union":  _agg("ours_vs_union"),
        "per_ecosystem":  {
            eco: {
                "n_fixtures":     sum(1 for v in per_fixture.values() if v["ecosystem"] == eco),
                "trivy_vs_osv":   _agg_eco("trivy_vs_osv",   eco),
                "ours_vs_osv":    _agg_eco("ours_vs_osv",    eco),
                "trivy_vs_union": _agg_eco("trivy_vs_union", eco),
                "ours_vs_union":  _agg_eco("ours_vs_union",  eco),
            }
            for eco in ecosystems
        },
        "timings": {
            "trivy_total_s": round(sum(v["timings"]["trivy_s"] for v in per_fixture.values()), 3),
            "ours_total_s":  round(sum(v["timings"]["ours_s"]  for v in per_fixture.values()), 3),
            "trivy_mean_s":  round(sum(v["timings"]["trivy_s"] for v in per_fixture.values()) / len(per_fixture), 3),
            "ours_mean_s":   round(sum(v["timings"]["ours_s"]  for v in per_fixture.values()) / len(per_fixture), 3),
        },
    }

    out = {
        "aggregate":   aggregate,
        "per_fixture": per_fixture,
    }
    with open(METRICS_PATH, "w") as f:
        json.dump(out, f, indent=2)
    print(f"Wrote metrics → {METRICS_PATH}")

    # Quick console summary
    print("\n=== Aggregate (vs OSV truth) ===")
    print(f"  Trivy: P={aggregate['trivy_vs_osv']['precision']:.3f}  "
          f"R={aggregate['trivy_vs_osv']['recall']:.3f}  "
          f"F1={aggregate['trivy_vs_osv']['f1']:.3f}  "
          f"(TP={aggregate['trivy_vs_osv']['tp']}, "
          f"FP={aggregate['trivy_vs_osv']['fp']}, "
          f"FN={aggregate['trivy_vs_osv']['fn']})")
    print(f"  Ours : P={aggregate['ours_vs_osv']['precision']:.3f}  "
          f"R={aggregate['ours_vs_osv']['recall']:.3f}  "
          f"F1={aggregate['ours_vs_osv']['f1']:.3f}  "
          f"(TP={aggregate['ours_vs_osv']['tp']}, "
          f"FP={aggregate['ours_vs_osv']['fp']}, "
          f"FN={aggregate['ours_vs_osv']['fn']})")

    print("\n=== Aggregate (vs Trivy∪Ours∪OSV union) ===")
    print(f"  Trivy: P={aggregate['trivy_vs_union']['precision']:.3f}  "
          f"R={aggregate['trivy_vs_union']['recall']:.3f}  "
          f"F1={aggregate['trivy_vs_union']['f1']:.3f}")
    print(f"  Ours : P={aggregate['ours_vs_union']['precision']:.3f}  "
          f"R={aggregate['ours_vs_union']['recall']:.3f}  "
          f"F1={aggregate['ours_vs_union']['f1']:.3f}")


if __name__ == "__main__":
    main()
