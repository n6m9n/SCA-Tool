"""
build_cpe_index.py
------------------
One-shot bootstrap of a CPE-based CVE index from the NVD REST API 2.0.

Why this exists
---------------
cve_index.json (the file the friend supplied) has CVE descriptions + severity
but NO structured product/version data. That forces our matcher to do regex
on free-text descriptions, which produces both false positives (lexical name
collisions like "requests" matching CSRF CVEs) and false negatives (when the
description uses "sklearn" instead of "scikit-learn").

NVD's structured CPE data — `configurations[].nodes[].cpeMatch[]` — gives us
precise tuples like:
   (vendor=python, product=requests, versionEndExcluding=2.20.0) → CVE-2018-18074

This script paginates the NVD API 2.0, extracts CPE data from every CVE that
has any, and persists a compact local index.

Output schema (data/cpe_index.json):
{
  "<product_lower>": {
    "<vendor_lower>": {
      "<CVE-ID>": [
        {"start_inc": "<ver>", "start_exc": "<ver>",
         "end_inc":   "<ver>", "end_exc":   "<ver>"},
        ...one constraint per CPE match for that CVE...
      ],
      ...
    },
    ...
  },
  ...
}

Indexed by product (the thing users typically know) with vendor as a
secondary key (some products are shipped by multiple vendors in NVD).

Rate limits (NVD, no API key):
  5 requests per 30 seconds → sleep 7s between requests for headroom.
  Max 2000 results per request.
  ~330K CVEs total → ~165 requests → ~20 minutes one-time bootstrap.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
from collections import defaultdict
from typing import Iterable

ENDPOINT = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE_SIZE = 2000           # NVD's max
SLEEP_SECONDS = 7.0         # 5/30s rate limit → 7s sleep is safe
USER_AGENT = "athrv-sca-bootstrap/1.0"

ROOT     = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.path.join(ROOT, "data")


# ---------------------------------------------------------------------------
# CPE URI parser
# ---------------------------------------------------------------------------

def _parse_cpe_criteria(criteria: str) -> tuple[str, str] | None:
    """Parse a CPE 2.3 URI → (vendor, product), both lowercased.

    Format: cpe:2.3:<part>:<vendor>:<product>:<version>:<update>:<edition>:
            <language>:<sw_edition>:<target_sw>:<target_hw>:<other>

    We only care about applications (part=a). Returns None for OS/hardware CPEs.
    """
    if not criteria or not criteria.startswith("cpe:2.3:"):
        return None
    parts = criteria.split(":")
    if len(parts) < 5:
        return None
    if parts[2] != "a":  # filter to applications only — drops OS/hardware noise
        return None
    vendor = parts[3].lower()
    product = parts[4].lower()
    if not vendor or not product or vendor == "*" or product == "*":
        return None
    return (vendor, product)


# ---------------------------------------------------------------------------
# Per-CVE extraction
# ---------------------------------------------------------------------------

def _extract_cpe_records(cve_obj: dict) -> list[tuple[str, str, dict]]:
    """For one CVE entry, yield (vendor, product, constraint_dict) records.

    Each *constraint_dict* has up to four keys:
        start_inc, start_exc, end_inc, end_exc
    Only keys with non-empty values are included.
    """
    out: list[tuple[str, str, dict]] = []
    for cfg in cve_obj.get("configurations", []) or []:
        for node in cfg.get("nodes", []) or []:
            # NVD has AND/OR operators between nodes; for affected-version
            # purposes we treat each cpeMatch independently.
            for cm in node.get("cpeMatch", []) or []:
                if not cm.get("vulnerable", False):
                    continue
                parsed = _parse_cpe_criteria(cm.get("criteria", ""))
                if not parsed:
                    continue
                vendor, product = parsed
                constraint: dict = {}
                for src, dst in (
                    ("versionStartIncluding", "start_inc"),
                    ("versionStartExcluding", "start_exc"),
                    ("versionEndIncluding",   "end_inc"),
                    ("versionEndExcluding",   "end_exc"),
                ):
                    if cm.get(src):
                        constraint[dst] = cm[src]
                # If no version bounds are given and the criteria has a
                # specific version embedded (cpe:2.3:a:vendor:product:1.2.3:...),
                # treat that exact version as the affected set.
                if not constraint:
                    parts = cm["criteria"].split(":")
                    if len(parts) > 5 and parts[5] not in ("*", "-", ""):
                        constraint = {"exact": parts[5]}
                if not constraint:
                    # affected = all versions; we record this as an unbounded match
                    constraint = {"all": True}
                out.append((vendor, product, constraint))
    return out


# ---------------------------------------------------------------------------
# Pagination
# ---------------------------------------------------------------------------

def _fetch_page(start_index: int) -> dict:
    url = f"{ENDPOINT}?resultsPerPage={PAGE_SIZE}&startIndex={start_index}"
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    for attempt in range(5):
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                return json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            if e.code == 429:
                wait = (attempt + 1) * 30
                print(f"  rate-limited (429); sleeping {wait}s", file=sys.stderr)
                time.sleep(wait)
                continue
            raise
        except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
            wait = (attempt + 1) * 5
            print(f"  network error ({e}); retrying in {wait}s", file=sys.stderr)
            time.sleep(wait)
    raise RuntimeError(f"failed to fetch page at start_index={start_index}")


# ---------------------------------------------------------------------------
# Driver
# ---------------------------------------------------------------------------

def build_index(out_path: str, max_pages: int | None = None) -> None:
    os.makedirs(os.path.dirname(out_path), exist_ok=True)

    # product_lower → vendor_lower → cve_id → list[constraint dict]
    index: dict[str, dict[str, dict[str, list[dict]]]] = defaultdict(
        lambda: defaultdict(lambda: defaultdict(list))
    )

    start_index = 0
    page = 0
    total_results: int | None = None
    seen_cves = 0

    t_start = time.time()
    while True:
        page += 1
        if max_pages and page > max_pages:
            print(f"\n[stopping at --max-pages {max_pages}]", file=sys.stderr)
            break

        print(
            f"[{page:3d}] fetching startIndex={start_index}"
            + (f" of {total_results}" if total_results else ""),
            file=sys.stderr,
        )
        resp = _fetch_page(start_index)
        if total_results is None:
            total_results = resp.get("totalResults", 0)
            print(f"  totalResults={total_results}", file=sys.stderr)

        vulns = resp.get("vulnerabilities") or []
        if not vulns:
            break

        for v in vulns:
            cve = v.get("cve") or {}
            cve_id = cve.get("id")
            if not cve_id:
                continue
            seen_cves += 1
            for vendor, product, constraint in _extract_cpe_records(cve):
                index[product][vendor][cve_id].append(constraint)

        start_index += PAGE_SIZE
        if start_index >= (total_results or 0):
            break

        # ── Periodic checkpoint so we never lose work on interrupt ──
        if page % 10 == 0:
            _save(index, out_path, partial=True)
            elapsed = time.time() - t_start
            done_frac = (start_index / total_results) if total_results else 0
            print(
                f"  checkpoint: {seen_cves:,} CVEs scanned, "
                f"{sum(1 for _ in index):,} products indexed, "
                f"{done_frac * 100:.1f}% done, elapsed {elapsed:.0f}s",
                file=sys.stderr,
            )

        time.sleep(SLEEP_SECONDS)

    _save(index, out_path, partial=False)
    elapsed = time.time() - t_start
    print(
        f"\nDone. {seen_cves:,} CVEs scanned, {sum(1 for _ in index):,} unique products. "
        f"Wrote {out_path} in {elapsed:.0f}s.",
        file=sys.stderr,
    )


def _save(index: dict, out_path: str, partial: bool) -> None:
    # Convert defaultdicts to plain dicts for cleaner JSON
    plain = {p: {v: dict(c) for v, c in vendors.items()} for p, vendors in index.items()}
    tmp = out_path + (".partial" if partial else ".tmp")
    with open(tmp, "w") as f:
        json.dump(plain, f, separators=(",", ":"))
    if not partial:
        os.replace(tmp, out_path)
    if partial:
        os.replace(tmp, out_path + ".partial")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv: Iterable[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Bootstrap NVD CPE index from API 2.0")
    ap.add_argument("--output", default=os.path.join(DATA_DIR, "cpe_index.json"),
                    help="Output file path (default: data/cpe_index.json)")
    ap.add_argument("--max-pages", type=int, default=None,
                    help="Stop after this many pages (debugging)")
    args = ap.parse_args(argv)

    build_index(args.output, max_pages=args.max_pages)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
