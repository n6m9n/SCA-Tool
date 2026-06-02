"""
run_benchmark.py
----------------
Run Trivy and our scanner over every fixture, capture JSON outputs, time
each, and write benchmark/results/findings.json containing the normalised
CVE-ID set each tool produced per fixture.

Outputs:
    benchmark/results/raw/<label>__trivy.json
    benchmark/results/raw/<label>__ours.json
    benchmark/results/findings.json
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from benchmark.corpus import ALL_FIXTURES, Fixture

RESULTS_DIR = os.path.join(HERE, "results")
RAW_DIR     = os.path.join(RESULTS_DIR, "raw")
FIND_PATH   = os.path.join(RESULTS_DIR, "findings.json")

TRIVY_BIN   = "trivy"
PYTHON_BIN  = sys.executable


def _extract_cves(trivy_json: dict) -> set[str]:
    """Pull CVE-IDs from either Trivy or our (Trivy-compatible) JSON.

    Our tool emits an extra ``X-HostPackage.Findings`` block for CVEs
    against the project's own published version (e.g. dompurify@2.0.0
    flagged by scanning yarn.lock OF dompurify's own repo). Trivy
    surfaces the same class of finding via its normal Results block,
    so we union both here for a fair compare."""
    out: set[str] = set()
    for r in trivy_json.get("Results") or []:
        for v in r.get("Vulnerabilities") or []:
            vid = v.get("VulnerabilityID")
            if vid:
                out.add(vid)
    host = (trivy_json.get("X-HostPackage") or {}).get("Findings") or []
    for v in host:
        vid = v.get("VulnerabilityID")
        if vid:
            out.add(vid)
    return out


def run_trivy(fdir: str, label: str) -> tuple[set[str], float, bool]:
    out_path = os.path.join(RAW_DIR, f"{label}__trivy.json")
    t0 = time.perf_counter()
    try:
        proc = subprocess.run(
            [TRIVY_BIN, "fs", "--format", "json", "--quiet",
             "--scanners", "vuln", "--no-progress", fdir],
            capture_output=True, text=True, timeout=120,
        )
        elapsed = time.perf_counter() - t0
        if proc.returncode != 0:
            print(f"  [trivy fail rc={proc.returncode}] {label}: {proc.stderr.strip()[:200]}")
            return (set(), elapsed, False)
        try:
            data = json.loads(proc.stdout or "{}")
        except json.JSONDecodeError as e:
            print(f"  [trivy bad json] {label}: {e}")
            return (set(), elapsed, False)
        with open(out_path, "w") as f:
            json.dump(data, f)
        return (_extract_cves(data), elapsed, True)
    except subprocess.TimeoutExpired:
        return (set(), 120.0, False)
    except FileNotFoundError:
        print("  [trivy not found]")
        return (set(), 0.0, False)


def run_ours(fdir: str, label: str) -> tuple[set[str], float, bool]:
    out_path = os.path.join(RAW_DIR, f"{label}__ours.json")
    cwd = os.path.dirname(HERE)  # athrv/
    t0 = time.perf_counter()
    try:
        proc = subprocess.run(
            [PYTHON_BIN, "src/main.py",
             "--path", fdir,
             "--format", "json",
             "--output", out_path],
            capture_output=True, text=True, timeout=180, cwd=cwd,
        )
        elapsed = time.perf_counter() - t0
        # Our CLI exits 0 even on findings; non-zero only on hard errors.
        if not os.path.exists(out_path):
            # Tool printed banner then early-exited (no packages detected, etc.)
            return (set(), elapsed, False)
        try:
            with open(out_path) as f:
                data = json.load(f)
        except json.JSONDecodeError as e:
            print(f"  [ours bad json] {label}: {e}")
            return (set(), elapsed, False)
        return (_extract_cves(data), elapsed, True)
    except subprocess.TimeoutExpired:
        return (set(), 180.0, False)


def main() -> None:
    os.makedirs(RAW_DIR, exist_ok=True)

    findings: dict[str, dict] = {}
    n = len(ALL_FIXTURES)
    for i, fx in enumerate(ALL_FIXTURES, 1):
        fdir = os.path.join(HERE, "fixtures", fx.label)
        if not os.path.isdir(fdir):
            print(f"[{i:>2}/{n}] {fx.label}  (no fixture dir — skipping)")
            continue

        t_cves, t_elapsed, t_ok = run_trivy(fdir, fx.label)
        o_cves, o_elapsed, o_ok = run_ours(fdir, fx.label)

        findings[fx.label] = {
            "name":      fx.name,
            "version":   fx.version,
            "ecosystem": fx.ecosystem,
            "clean":     fx.clean,
            "trivy": {
                "ok":       t_ok,
                "elapsed":  round(t_elapsed, 3),
                "cves":     sorted(t_cves),
            },
            "ours": {
                "ok":       o_ok,
                "elapsed":  round(o_elapsed, 3),
                "cves":     sorted(o_cves),
            },
        }
        marker_t = "OK" if t_ok else "ER"
        marker_o = "OK" if o_ok else "ER"
        print(
            f"[{i:>2}/{n}] {fx.label:36s}  "
            f"trivy={marker_t} {len(t_cves):>3} ({t_elapsed:>5.2f}s)   "
            f"ours={marker_o} {len(o_cves):>3} ({o_elapsed:>5.2f}s)"
        )

    with open(FIND_PATH, "w") as f:
        json.dump(findings, f, indent=2)
    print(f"\nWrote findings → {FIND_PATH}")


if __name__ == "__main__":
    main()
