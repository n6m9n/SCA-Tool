"""
run_real.py
-----------
Scan every cloned real repo with Trivy + Ours. Reuses helpers from
benchmark.run_benchmark for invocation + parsing.

Outputs:
    benchmark/results/raw/real__<label>__trivy.json
    benchmark/results/raw/real__<label>__ours.json
    benchmark/results/real_findings.json
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from benchmark.real_repos import REAL_REPOS
from benchmark.run_benchmark import _extract_cves

REAL_REPOS_DIR = os.path.join(HERE, "real_repos")
RESULTS_DIR    = os.path.join(HERE, "results")
RAW_DIR        = os.path.join(RESULTS_DIR, "raw")
OUT_PATH       = os.path.join(RESULTS_DIR, "real_findings.json")
OUT_PATH_T1    = os.path.join(RESULTS_DIR, "real_findings_tier1.json")

PYTHON_BIN = sys.executable
TIER1_ONLY = os.environ.get("ATHRV_TIER1_ONLY") == "1"


def _run_trivy(rdir: str, label: str) -> tuple[dict, float, bool]:
    out_path = os.path.join(RAW_DIR, f"real__{label}__trivy.json")
    t0 = time.perf_counter()
    try:
        proc = subprocess.run(
            ["trivy", "fs",
             "--format", "json",
             "--quiet",
             "--scanners", "vuln",
             "--no-progress", rdir],
            capture_output=True, text=True, timeout=600,
        )
        elapsed = time.perf_counter() - t0
        if proc.returncode != 0:
            print(f"  [trivy fail rc={proc.returncode}] {proc.stderr.strip()[:200]}")
            return ({}, elapsed, False)
        try:
            data = json.loads(proc.stdout or "{}")
        except json.JSONDecodeError as e:
            print(f"  [trivy bad json] {e}")
            return ({}, elapsed, False)
        with open(out_path, "w") as f:
            json.dump(data, f)
        return (data, elapsed, True)
    except subprocess.TimeoutExpired:
        return ({}, 600.0, False)


def _run_ours(rdir: str, label: str) -> tuple[dict, float, bool]:
    suffix = "ours_tier1" if TIER1_ONLY else "ours"
    out_path = os.path.join(RAW_DIR, f"real__{label}__{suffix}.json")
    cwd = os.path.dirname(HERE)
    args = [PYTHON_BIN, "src/main.py",
            "--path",   rdir,
            "--format", "json",
            "--output", out_path]
    if TIER1_ONLY:
        args.append("--tier1-only")
    t0 = time.perf_counter()
    try:
        proc = subprocess.run(
            args, capture_output=True, text=True, timeout=900, cwd=cwd,
        )
        elapsed = time.perf_counter() - t0
        if not os.path.exists(out_path):
            return ({}, elapsed, False)
        try:
            with open(out_path) as f:
                data = json.load(f)
            return (data, elapsed, True)
        except json.JSONDecodeError as e:
            print(f"  [ours bad json] {e}")
            return ({}, elapsed, False)
    except subprocess.TimeoutExpired:
        return ({}, 900.0, False)


def _summarise_packages(data: dict) -> dict:
    """Pull (target, type, count) per Result so we can compare manifest
    discovery between the two tools."""
    out = []
    for r in data.get("Results") or []:
        out.append({
            "target": r.get("Target") or "",
            "type":   r.get("Type") or r.get("Class") or "",
            "count":  len(r.get("Vulnerabilities") or []),
        })
    return {
        "results":     out,
        "result_count": len(out),
    }


def main() -> None:
    os.makedirs(RAW_DIR, exist_ok=True)

    findings: dict[str, dict] = {}
    n = len(REAL_REPOS)
    for i, r in enumerate(REAL_REPOS, 1):
        rdir = os.path.join(REAL_REPOS_DIR, r.label)
        if not os.path.isdir(rdir):
            print(f"[{i:>2}/{n}] {r.label}: missing — run fetch_repos first")
            continue

        t_data, t_elapsed, t_ok = _run_trivy(rdir, r.label)
        o_data, o_elapsed, o_ok = _run_ours(rdir,  r.label)

        t_cves = sorted(_extract_cves(t_data))
        o_cves = sorted(_extract_cves(o_data))

        findings[r.label] = {
            "url":            r.url,
            "tag":            r.shallow_branch,
            "ecosystem_hint": r.ecosystem_hint,
            "flavor":         r.flavor,
            "trivy": {
                "ok":          t_ok,
                "elapsed":     round(t_elapsed, 3),
                "cves":        t_cves,
                "manifests":   _summarise_packages(t_data),
            },
            "ours": {
                "ok":          o_ok,
                "elapsed":     round(o_elapsed, 3),
                "cves":        o_cves,
                "manifests":   _summarise_packages(o_data),
            },
        }

        m_t = "OK" if t_ok else "ER"
        m_o = "OK" if o_ok else "ER"
        n_t_mans = findings[r.label]["trivy"]["manifests"]["result_count"]
        n_o_mans = findings[r.label]["ours" ]["manifests"]["result_count"]
        print(
            f"[{i:>2}/{n}] {r.label:24s}  "
            f"trivy={m_t} {len(t_cves):>4} cves / {n_t_mans:>2} mans ({t_elapsed:>6.2f}s)   "
            f"ours={m_o} {len(o_cves):>4} cves / {n_o_mans:>2} mans ({o_elapsed:>6.2f}s)"
        )

    out_path = OUT_PATH_T1 if TIER1_ONLY else OUT_PATH
    with open(out_path, "w") as f:
        json.dump(findings, f, indent=2)
    print(f"\nWrote → {out_path}")


if __name__ == "__main__":
    main()
