"""
build_osv_index.py
------------------
One-shot bootstrap of per-ecosystem OSV indexes from osv.dev.

Why this exists
---------------
NVD CPE coverage of npm + PyPI is sparse — many recent ecosystem CVEs only
live in GHSA, never get a CPE assignment. OSV.dev mirrors GHSA + ecosystem
advisories with proper structured `(package, ecosystem, version-range)` data.

Per-ecosystem zips are at:
    https://osv-vulnerabilities.storage.googleapis.com/<Ecosystem>/all.zip

We extract the bits we need (ranges, severity, summary) and persist a compact
per-ecosystem index to data/osv_<ecosystem>_index.json.

Output schema:
    {
      "<package_name_lower>": [
        {
          "id":          "GHSA-... or CVE-...",
          "aliases":     ["CVE-..."],
          "ranges":      [{"introduced": "0", "fixed": "2.5.0"}, ...],
          "explicit":    ["1.0.1", ...],   # exact-version list, if any
          "severity":    "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "UNKNOWN",
          "cvss_score":  9.8,
          "summary":     "DOMPurify nesting-based mXSS",
        },
        ...
      ],
      ...
    }
"""
from __future__ import annotations

import argparse
import io
import json
import os
import sys
import time
import urllib.request
import zipfile
from collections import defaultdict
from typing import Iterable

ROOT     = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.path.join(ROOT, "data")
ECOSYSTEM_URL = "https://osv-vulnerabilities.storage.googleapis.com/{eco}/all.zip"

# Default ecosystems to ingest. Add more (Maven, Go, RubyGems, crates.io,
# Packagist, NuGet, Pub, Hex) by passing --ecosystem.
DEFAULT_ECOSYSTEMS = ["npm", "PyPI"]


def _severity_to_label(score: float) -> str:
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0:
        return "LOW"
    return "UNKNOWN"


def _extract_cvss_from_severity(severity_list: list[dict]) -> tuple[str, float]:
    """Look at the OSV advisory's severity[] entries; prefer CVSS_V3 scores."""
    for sev in severity_list or []:
        if not isinstance(sev, dict):
            continue
        if sev.get("type", "").startswith("CVSS_V3"):
            score_str = sev.get("score", "")
            # The score may be a numeric or a vector string. Use cvss.py to
            # compute from vectors when needed.
            try:
                from src.cvss import compute_cvss3_base_score
            except Exception:
                compute_cvss3_base_score = None  # type: ignore
            if isinstance(score_str, (int, float)):
                return _severity_to_label(float(score_str)), float(score_str)
            if isinstance(score_str, str):
                try:
                    f = float(score_str)
                    return _severity_to_label(f), f
                except ValueError:
                    if compute_cvss3_base_score:
                        f = compute_cvss3_base_score(score_str)
                        if f is not None:
                            return _severity_to_label(f), f
    # Fallback: database_specific.severity (string label, no score)
    return "UNKNOWN", 0.0


def _normalise_name(name: str) -> str:
    """Lowercase, runs of [-_.] → '-'. PEP 503 normalisation for PyPI;
    npm names are already lowercase-by-convention but apply the same rule."""
    out = []
    last_dash = False
    for ch in name:
        if ch in ("-", "_", "."):
            if not last_dash:
                out.append("-")
                last_dash = True
        else:
            out.append(ch.lower())
            last_dash = False
    return "".join(out).strip("-")


def _build_for_ecosystem(eco: str, dest_dir: str) -> int:
    """Download + index one ecosystem. Returns number of (package, CVE) pairs indexed."""
    url = ECOSYSTEM_URL.format(eco=eco)
    print(f"[{eco}] downloading {url}", file=sys.stderr)
    t0 = time.time()

    with urllib.request.urlopen(url, timeout=300) as resp:
        zip_bytes = resp.read()
    print(f"[{eco}] downloaded {len(zip_bytes) / 1024:.0f} KB in {time.time() - t0:.1f}s", file=sys.stderr)

    # package_lower → list of advisory dicts
    index: dict[str, list[dict]] = defaultdict(list)
    n_advisories = 0
    n_pairs = 0

    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
        for name in zf.namelist():
            if not name.endswith(".json"):
                continue
            with zf.open(name) as f:
                try:
                    adv = json.load(f)
                except Exception:
                    continue
            n_advisories += 1

            severity_label, cvss_score = _extract_cvss_from_severity(adv.get("severity", []))
            adv_id = adv.get("id", "")
            aliases = [a for a in (adv.get("aliases") or []) if a and a != adv_id]
            summary = (adv.get("summary") or "")[:200]

            # An advisory can affect multiple packages — emit one record per package.
            # Multiple `affected` entries with the same package name get their ranges
            # merged in the output.
            per_pkg_records: dict[str, dict] = {}
            for affected in adv.get("affected", []) or []:
                pkg = affected.get("package") or {}
                if pkg.get("ecosystem") != eco:
                    continue
                pkg_name = pkg.get("name")
                if not pkg_name:
                    continue
                pkg_key = _normalise_name(pkg_name)

                rec = per_pkg_records.setdefault(pkg_key, {
                    "id":          adv_id,
                    "aliases":     aliases,
                    "ranges":      [],
                    "explicit":    [],
                    "severity":    severity_label,
                    "cvss_score":  cvss_score,
                    "summary":     summary,
                })

                # Extract explicit version list (if any)
                for v in (affected.get("versions") or []):
                    if isinstance(v, str) and v not in rec["explicit"]:
                        rec["explicit"].append(v)

                # Extract SEMVER / ECOSYSTEM ranges. Convert to {introduced, fixed} pairs.
                for r in (affected.get("ranges") or []):
                    rtype = r.get("type", "")
                    if rtype not in ("SEMVER", "ECOSYSTEM"):
                        continue  # skip GIT ranges — they reference commit hashes
                    cur: dict = {}
                    for ev in (r.get("events") or []):
                        if "introduced" in ev:
                            # New range starts; flush the previous if it had any data
                            if cur:
                                rec["ranges"].append(cur)
                            cur = {"introduced": ev["introduced"]}
                        elif "fixed" in ev:
                            cur["fixed"] = ev["fixed"]
                            rec["ranges"].append(cur)
                            cur = {}
                        elif "last_affected" in ev:
                            cur["last_affected"] = ev["last_affected"]
                            rec["ranges"].append(cur)
                            cur = {}
                    if cur:
                        rec["ranges"].append(cur)

            for pkg_key, rec in per_pkg_records.items():
                if not (rec["ranges"] or rec["explicit"]):
                    continue  # no usable version data → skip
                index[pkg_key].append(rec)
                n_pairs += 1

    # Persist
    os.makedirs(dest_dir, exist_ok=True)
    out_path = os.path.join(dest_dir, f"osv_{eco.lower()}_index.json")
    with open(out_path, "w") as f:
        json.dump(dict(index), f, separators=(",", ":"))
    elapsed = time.time() - t0
    print(
        f"[{eco}] indexed {n_advisories:,} advisories → "
        f"{len(index):,} packages, {n_pairs:,} pairs. "
        f"Wrote {out_path} ({os.path.getsize(out_path) / 1024:.0f} KB) in {elapsed:.1f}s",
        file=sys.stderr,
    )
    return n_pairs


def main(argv: Iterable[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Bootstrap OSV per-ecosystem indexes")
    ap.add_argument(
        "--ecosystem", "-e",
        action="append", default=None,
        help="One or more ecosystems to ingest (npm, PyPI, Maven, Go, ...). Default: npm + PyPI",
    )
    args = ap.parse_args(argv)
    ecosystems = args.ecosystem or DEFAULT_ECOSYSTEMS

    sys.path.insert(0, ROOT)
    total = 0
    for eco in ecosystems:
        total += _build_for_ecosystem(eco, DATA_DIR)
    print(f"\nDone. Total {total:,} (package, CVE) pairs across {len(ecosystems)} ecosystem(s).", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
