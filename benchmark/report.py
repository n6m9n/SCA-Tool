"""
report.py
---------
Render benchmark/results/REPORT.md from metrics.json + findings.json.
"""
from __future__ import annotations

import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
RESULTS_DIR = os.path.join(HERE, "results")
REPORT_PATH = os.path.join(RESULTS_DIR, "REPORT.md")


def _fmt_pct(x: float) -> str:
    return f"{x*100:5.1f}%"


def _md_table(rows: list[list[str]], headers: list[str]) -> str:
    out = ["| " + " | ".join(headers) + " |",
           "|" + "|".join("---" for _ in headers) + "|"]
    for r in rows:
        out.append("| " + " | ".join(r) + " |")
    return "\n".join(out)


def main() -> None:
    metrics  = json.load(open(os.path.join(RESULTS_DIR, "metrics.json")))
    agg      = metrics["aggregate"]
    per      = metrics["per_fixture"]

    lines: list[str] = []
    lines.append("# Benchmark: Trivy vs Ours\n")
    lines.append(
        f"**{agg['n_fixtures']} fixtures** across "
        f"{len(agg['per_ecosystem'])} ecosystems "
        f"({', '.join(sorted(agg['per_ecosystem']))}). "
        f"Each fixture is a minimal manifest project pinning one real, "
        f"published `(package, version)` pair (mostly versions with known "
        f"CVE history, plus a handful of recent versions as negative "
        f"controls).\n"
    )

    # ── Ground truth methodology ──────────────────────────────────────
    lines.append("## Ground truth\n")
    lines.append(
        "Both Trivy and our scanner consume upstream advisory data "
        "(OSV / GHSA / NVD), so the most defensible offline reference "
        "is the OSV advisory database itself. For each fixture we query "
        "our offline OSV index and collect the set of canonical "
        "**CVE-IDs** whose affected ranges cover `(pkg, version)`. "
        "GHSA-only advisories are excluded from the truth set so all "
        "three sides — Trivy, ours, truth — speak the same vocabulary.\n"
    )
    lines.append(
        "We report two views:\n"
        "- **vs OSV** — strict comparison against OSV-derived truth.\n"
        "- **vs union** — truth is augmented with anything *either* "
        "tool found that OSV doesn't yet list. This avoids penalising "
        "either side for advisories carried by trivy-db or NVD CPE but "
        "not yet propagated to OSV. Treat this as the charitable view.\n"
    )

    # ── Headline metrics ─────────────────────────────────────────────
    lines.append("## Aggregate accuracy\n")
    osv_t = agg["trivy_vs_osv"]; osv_o = agg["ours_vs_osv"]
    uni_t = agg["trivy_vs_union"]; uni_o = agg["ours_vs_union"]

    lines.append("### vs OSV truth\n")
    lines.append(_md_table(
        [
            ["Trivy", str(osv_t["tp"]), str(osv_t["fp"]), str(osv_t["fn"]),
             _fmt_pct(osv_t["precision"]), _fmt_pct(osv_t["recall"]), f"{osv_t['f1']:.3f}"],
            ["Ours",  str(osv_o["tp"]), str(osv_o["fp"]), str(osv_o["fn"]),
             _fmt_pct(osv_o["precision"]), _fmt_pct(osv_o["recall"]), f"{osv_o['f1']:.3f}"],
        ],
        ["Tool", "TP", "FP", "FN", "Precision", "Recall", "F1"],
    ))
    lines.append("")

    lines.append("### vs union truth (OSV ∪ Trivy-found ∪ Ours-found)\n")
    lines.append(_md_table(
        [
            ["Trivy", str(uni_t["tp"]), str(uni_t["fp"]), str(uni_t["fn"]),
             _fmt_pct(uni_t["precision"]), _fmt_pct(uni_t["recall"]), f"{uni_t['f1']:.3f}"],
            ["Ours",  str(uni_o["tp"]), str(uni_o["fp"]), str(uni_o["fn"]),
             _fmt_pct(uni_o["precision"]), _fmt_pct(uni_o["recall"]), f"{uni_o['f1']:.3f}"],
        ],
        ["Tool", "TP", "FP", "FN", "Precision", "Recall", "F1"],
    ))
    lines.append("")

    lines.append(f"**Total runtime**: Trivy {agg['timings']['trivy_total_s']}s "
                 f"(mean {agg['timings']['trivy_mean_s']}s/fixture) — "
                 f"Ours {agg['timings']['ours_total_s']}s "
                 f"(mean {agg['timings']['ours_mean_s']}s/fixture). "
                 f"Ours pays ~2s OSV-index load per invocation; Trivy uses a "
                 f"persistent sqlite DB. A persistent-process mode for ours "
                 f"would close most of this gap.\n")

    # ── Per ecosystem ────────────────────────────────────────────────
    lines.append("## Per-ecosystem breakdown (vs OSV truth)\n")
    eco_rows = []
    for eco, e in agg["per_ecosystem"].items():
        t = e["trivy_vs_osv"]; o = e["ours_vs_osv"]
        eco_rows.append([
            eco, str(e["n_fixtures"]),
            f"{t['tp']}/{t['fp']}/{t['fn']}", f"{t['f1']:.3f}",
            f"{o['tp']}/{o['fp']}/{o['fn']}", f"{o['f1']:.3f}",
        ])
    lines.append(_md_table(
        eco_rows,
        ["Ecosystem", "Fixtures",
         "Trivy TP/FP/FN", "Trivy F1",
         "Ours TP/FP/FN",  "Ours F1"],
    ))
    lines.append("")

    # ── Per-fixture detail ───────────────────────────────────────────
    lines.append("## Per-fixture detail\n")
    lines.append(
        "Columns: `T` = Trivy CVE count, `O` = Ours, `OSV` = ground-truth "
        "CVE count, `Δ` = symmetric difference between the two tools' "
        "CVE-sets (lower = more agreement).\n"
    )
    rows = []
    for label, v in sorted(per.items()):
        t_n = v["trivy_n"]; o_n = v["ours_n"]; truth_n = v["truth_osv_size"]
        sym_diff = (len(v["agreement"]["trivy_only"])
                  + len(v["agreement"]["ours_only"]))
        rows.append([
            label,
            v["ecosystem"][:3],
            f"{v['name']}@{v['version']}"[:36],
            str(t_n), str(o_n), str(truth_n),
            str(sym_diff),
        ])
    lines.append(_md_table(
        rows,
        ["Fixture", "Eco", "Package", "T", "O", "OSV", "Δ"],
    ))
    lines.append("")

    # ── Disagreements: where the tools differ ────────────────────────
    lines.append("## Notable disagreements\n")

    trivy_only_total: list[tuple[str, list[str]]] = []
    ours_only_total: list[tuple[str, list[str]]] = []
    both_missed_total: list[tuple[str, list[str]]] = []
    for label, v in per.items():
        if v["agreement"]["trivy_only"]:
            trivy_only_total.append((label, v["agreement"]["trivy_only"]))
        if v["agreement"]["ours_only"]:
            ours_only_total.append((label, v["agreement"]["ours_only"]))
        if v["agreement"]["both_missed_per_osv"]:
            both_missed_total.append((label, v["agreement"]["both_missed_per_osv"]))

    lines.append(f"### Found by Trivy only ({sum(len(c) for _,c in trivy_only_total)} CVEs across {len(trivy_only_total)} fixtures)\n")
    if not trivy_only_total:
        lines.append("_None — ours found everything Trivy did._\n")
    else:
        for label, cves in trivy_only_total[:25]:
            lines.append(f"- `{label}` — {', '.join(cves[:8])}{' ...' if len(cves) > 8 else ''}")
        lines.append("")

    lines.append(f"### Found by Ours only ({sum(len(c) for _,c in ours_only_total)} CVEs across {len(ours_only_total)} fixtures)\n")
    if not ours_only_total:
        lines.append("_None — Trivy found everything we did._\n")
    else:
        for label, cves in ours_only_total[:25]:
            lines.append(f"- `{label}` — {', '.join(cves[:8])}{' ...' if len(cves) > 8 else ''}")
        lines.append("")

    lines.append(f"### Both missed (per OSV) — {sum(len(c) for _,c in both_missed_total)} CVEs across {len(both_missed_total)} fixtures\n")
    if not both_missed_total:
        lines.append("_None — every OSV-recorded CVE was caught by at least one tool._\n")
    else:
        for label, cves in both_missed_total[:25]:
            lines.append(f"- `{label}` — {', '.join(cves[:8])}{' ...' if len(cves) > 8 else ''}")
        lines.append("")

    # ── How to read the FP/FN counts ────────────────────────────────
    lines.append("## How to read these numbers\n")
    lines.append(
        "- **FP vs OSV is not the same as a real false positive.** OSV is "
        "comprehensive but not exhaustive — Trivy carries some trivy-db-only "
        "advisories, and our scanner queries NVD CPE in addition to OSV. "
        "An FP here means \"flagged by the tool but absent from OSV's "
        "advisory ranges for this version\" — it may still be a legitimate "
        "CVE recorded elsewhere. The **union** view collapses these.\n"
        "- **FN vs OSV is a genuine miss** — OSV says this `(pkg, version)` "
        "is affected and the tool didn't report it.\n"
        "- **Both-missed-per-OSV** is the most important class — these are "
        "CVEs OSV explicitly lists for the pinned version that neither tool "
        "surfaced. Drives matcher/range-parsing improvements.\n"
    )

    with open(REPORT_PATH, "w") as f:
        f.write("\n".join(lines))
    print(f"Wrote report → {REPORT_PATH}")


if __name__ == "__main__":
    main()
