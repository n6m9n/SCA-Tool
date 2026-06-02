"""
report_real.py
--------------
Render benchmark/results/REAL_REPORT.md.

We report two comparison views:
  - apples-to-apples — both tools restricted to manifest/lockfile blocks.
                       This is the fair head-to-head.
  - full             — adds our source-import + SLM fallback strategy
                       (which Trivy doesn't have). Useful for showing
                       what our broader coverage finds, with the caveat
                       that the SLM hedged-range output is noisy.
"""
from __future__ import annotations

import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
RESULTS_DIR = os.path.join(HERE, "results")
REPORT_PATH = os.path.join(RESULTS_DIR, "REAL_REPORT.md")


def _md_table(rows: list[list[str]], headers: list[str]) -> str:
    out = ["| " + " | ".join(headers) + " |",
           "|" + "|".join("---" for _ in headers) + "|"]
    for r in rows:
        out.append("| " + " | ".join(r) + " |")
    return "\n".join(out)


def main() -> None:
    metrics = json.load(open(os.path.join(RESULTS_DIR, "real_metrics.json")))
    agg = metrics["aggregate"]
    per = metrics["per_repo"]

    lines: list[str] = []
    lines.append("# Benchmark: Trivy vs Ours — real GitHub repositories\n")
    lines.append(
        f"**{agg['n_repos']} real open-source repositories** cloned at fixed "
        f"tags: 2 OWASP intentionally-vulnerable apps (NodeGoat, Juice Shop), "
        f"8 popular libraries pinned at older releases, plus GitHub CLI "
        f"(Go) and ripgrep (Rust). Unlike the synthetic fixture benchmark, "
        f"these contain full transitive dep trees, multiple manifest files "
        f"in subdirs, dev/test deps, and real-world noise.\n"
    )

    # ── Methodology ─────────────────────────────────────────────────
    lines.append("## Methodology\n")
    lines.append(
        "We run `trivy fs --format json` and our `src/main.py --format json` "
        "on each repo, then dedupe by canonical CVE-ID and compute set "
        "agreement.\n"
    )
    lines.append(
        "Two views:\n"
        "- **Apples-to-apples** — both tools restricted to manifest / "
        "lockfile blocks. For ours, we drop the `source_imports` fallback "
        "(AST-based import scanning + SLM version inference) so the "
        "comparison is symmetric with Trivy, which only reads "
        "manifests.\n"
        "- **Full** — adds our source-import fallback, which Trivy doesn't "
        "have. This is what our tool actually emits in normal operation; "
        "useful for repos without lockfiles (juice-shop @ v15 ships only "
        "`package.json`; django @ 2.2 ships only `setup.py`).\n"
    )

    # ── Apples-to-apples aggregate ──────────────────────────────────
    lines.append("## Apples-to-apples (manifest blocks only)\n")
    a = agg["apples"]
    lines.append(_md_table(
        [
            ["Both tools found",  str(a["both_total"])],
            ["Trivy only",        str(a["trivy_only_total"])],
            ["Ours only",         str(a["ours_only_total"])],
            ["Total Trivy",       str(a["trivy_total"])],
            ["Total Ours",        str(a["ours_total"])],
            ["Union",             str(a["both_total"] + a["trivy_only_total"] + a["ours_only_total"])],
        ],
        ["Bucket", "Unique CVE-IDs"],
    ))
    lines.append("")
    overall_agree = round(
        100 * a["both_total"]
        / max(1, a["both_total"] + a["trivy_only_total"] + a["ours_only_total"]),
        1,
    )
    lines.append(f"Overall agreement: **{overall_agree}%** of the union "
                 f"is found by both tools.\n")

    # ── Full aggregate ──────────────────────────────────────────────
    f = agg["full"]
    lines.append("## Full view (adds source-import fallback)\n")
    lines.append(_md_table(
        [
            ["Both tools found",  str(f["both_total"])],
            ["Trivy only",        str(f["trivy_only_total"])],
            ["Ours only",         str(f["ours_only_total"])],
            ["Total Trivy",       str(f["trivy_total"])],
            ["Total Ours",        str(f["ours_total"])],
        ],
        ["Bucket", "Unique CVE-IDs"],
    ))
    lines.append("")
    lines.append(
        f"The extra {f['ours_only_total'] - a['ours_only_total']} CVEs the "
        f"full view adds come from our AST source-import scan on repos "
        f"with no pinned manifest. The SLM emits hedged version ranges "
        f"(e.g. `<2.0`) when it can't determine a version, which then "
        f"matches very broadly. Treat these as **suggestive**, not "
        f"confirmed.\n"
    )

    lines.append(f"**Runtime totals**: Trivy {agg['trivy_runtime_s']}s "
                 f"(mean {round(agg['trivy_runtime_s']/agg['n_repos'], 2)}s/repo); "
                 f"Ours {agg['ours_runtime_s']}s "
                 f"(mean {round(agg['ours_runtime_s']/agg['n_repos'], 2)}s/repo). "
                 f"The juice-shop and django runs dominate ours due to "
                 f"deep source-import scanning across very large trees.\n")

    # ── Per repo (apples) ───────────────────────────────────────────
    lines.append("## Per repository (apples-to-apples)\n")
    lines.append(
        "Columns: `T` Trivy unique CVEs, `O` Ours unique CVEs (manifest "
        "blocks only), `Both`/`T-only`/`O-only` set-agreement breakdown, "
        "`Agree` = `Both / Union`, `Mans` = manifest blocks discovered.\n"
    )
    rows = []
    for label, p in sorted(per.items()):
        ap = p["apples"]
        rows.append([
            label,
            p["flavor"],
            p["tag"][:14],
            str(ap["trivy_n"]),
            str(ap["ours_n"]),
            str(len(ap["both"])),
            str(len(ap["trivy_only"])),
            str(len(ap["ours_only"])),
            f"{ap['agreement_pct']}%",
            f"{p['trivy_manifests']}/{p['ours_manifests']}",
        ])
    lines.append(_md_table(
        rows,
        ["Repo", "Flavor", "Tag", "T", "O", "Both", "T-only", "O-only", "Agree", "Mans T/O"],
    ))
    lines.append("")

    # ── Per repo (full) ────────────────────────────────────────────
    lines.append("## Per repository (full view, includes source-imports)\n")
    rows = []
    for label, p in sorted(per.items()):
        ful = p["full"]
        rows.append([
            label,
            str(ful["trivy_n"]),
            str(ful["ours_n"]),
            str(len(ful["both"])),
            str(len(ful["trivy_only"])),
            str(len(ful["ours_only"])),
            f"{p['trivy_elapsed']:.1f}s",
            f"{p['ours_elapsed']:.1f}s",
        ])
    lines.append(_md_table(
        rows,
        ["Repo", "Trivy", "Ours", "Both", "T-only", "O-only", "Time T", "Time O"],
    ))
    lines.append("")

    # ── Trivy-only disagreements (genuine matcher gaps in ours) ─────
    lines.append("## Trivy-only findings (manifest view)\n")
    lines.append(
        "These are CVEs Trivy surfaced from manifest blocks that our "
        "matcher missed — genuine matcher-coverage gaps to investigate.\n"
    )
    any_t = False
    for label, p in sorted(per.items()):
        ap = p["apples"]
        if not ap["trivy_only"]:
            continue
        any_t = True
        sample = ", ".join(ap["trivy_only"][:10])
        more = "" if len(ap["trivy_only"]) <= 10 else f"  *(+{len(ap['trivy_only'])-10} more)*"
        lines.append(f"- `{label}` ({len(ap['trivy_only'])}): {sample}{more}")
    if not any_t:
        lines.append("- _None — manifest-block matching is complete._")
    lines.append("")

    # ── Ours-only disagreements (gain or noise?) ────────────────────
    lines.append("## Ours-only findings (manifest view)\n")
    lines.append(
        "Larger Ours-only counts have a clear root cause per repo — see "
        "the diagnosis below.\n"
    )
    rows = []
    for label, p in sorted(per.items()):
        ap = p["apples"]
        if not ap["ours_only"]:
            continue
        sample = ", ".join(ap["ours_only"][:6])
        more = "" if len(ap["ours_only"]) <= 6 else f"  *(+{len(ap['ours_only'])-6} more)*"
        rows.append([label, str(len(ap["ours_only"])), sample + more])
    lines.append(_md_table(
        rows,
        ["Repo", "Count", "First 6 CVEs"],
    ))
    lines.append("")

    # ── Diagnosis: where does the Ours-only delta come from? ────────
    lines.append("## Diagnosis of the Ours-only delta\n")
    lines.append(
        "Inspection of raw outputs surfaced four distinct contributors. "
        "Some are legitimate coverage wins; others are precision issues "
        "in our tool. Honest accounting:\n"
    )
    lines.append("")
    lines.append("### 1. `go.sum` over-reporting (`gh_cli_v2_40_1`, 49 ours-only)")
    lines.append(
        "Trivy reads `go.mod` and resolves the effective MVS version per "
        "module — e.g. `golang.org/x/crypto` resolves to `v0.14.0`. Our "
        "scanner reads `go.sum` raw and emits a finding for **every** "
        "historical version recorded there, including superseded entries "
        "like `v0.0.0-20190308221718-c2843e01d9a2`. Those old versions "
        "are never actually built — they're just in `go.sum` because of "
        "transitive history. **Action**: in our Go parser, pick the "
        "highest version per module (or read `go.mod` directly with MVS "
        "semantics) before matching.\n"
    )
    lines.append("### 2. `Pipfile.lock` dev-deps (`requests_2_19_0`, 50 ours-only)")
    lines.append(
        "Trivy considers only the `[packages]` (default) section of "
        "`Pipfile.lock`; we scan both default and `[dev-packages]`. "
        "Werkzeug, Jinja2, Bleach, Pygments, Codecov, Eventlet etc. are "
        "all dev-only here. That's a design choice (we treat dev deps as "
        "in-scope, Trivy doesn't). **Action**: add `--ignore-dev` flag "
        "to match Trivy's default; keep current behavior as default.\n"
    )
    lines.append("### 3. setup.py `>=` constraint = pinned (`flask_0_12`, 24 ours-only)")
    lines.append(
        "Flask 0.12's `setup.py` declares `werkzeug>=0.7`, `jinja2>=2.4`, "
        "`click>=2.0`. Our setup.py parser extracts these as pinned "
        "versions (`werkzeug==0.7`, etc.). Those bottom-of-range versions "
        "have many CVEs. Trivy doesn't pin from setup.py at all. "
        "**Action**: skip setup.py entries that use `>=` / `~=` / `^` "
        "without an upper bound — they're not deterministic pins.\n"
    )
    lines.append("### 4. CPE matcher matches CVEs with no version range")
    lines.append(
        "Examples: CVE-2007-2379 → jquery 3.4.1, CVE-2010-2273 → lodash, "
        "CVE-2016-2515 (Trivy-only on lodash) is the opposite case. When "
        "an NVD entry has no usable version constraint our CPE matcher "
        "currently treats it as \"all versions affected\" and flags it "
        "for the package. **Action**: require either a version-bounded "
        "CPE match or an OSV-confirmed advisory before reporting; demote "
        "CPE-only un-bounded matches to a separate `LOW_CONFIDENCE` tier.\n"
    )

    # ── How to read ─────────────────────────────────────────────────
    lines.append("## How to read this benchmark\n")
    lines.append(
        "There is no objective ground truth for a real repo — the "
        "vulnerable dependency tree is whatever's actually pinned at the "
        "tag. So we report **agreement** rather than precision/recall. "
        "The combination of the apples-to-apples view (fair head-to-head) "
        "plus the diagnosis section identifies where ours legitimately "
        "outperforms Trivy (broader CVE coverage on the same pinned "
        "version) vs. where ours over-reports for structural reasons.\n"
    )

    with open(REPORT_PATH, "w") as f:
        f.write("\n".join(lines))
    print(f"Wrote → {REPORT_PATH}")


if __name__ == "__main__":
    main()
