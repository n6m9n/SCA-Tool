"""
refresh_data.py
---------------
Keep our offline CVE data files current.

Three data sources need periodic refresh:

  1. data/osv_npm_index.json   — OSV per-ecosystem dump (full re-download, ~90s)
  2. data/osv_pypi_index.json  — same, smaller, ~10s
  3. data/cpe_index.json       — NVD CPE structured data. Full rebuild via the
                                 paginated API takes ~48 min; we use NVD's
                                 lastModStartDate filter for incremental updates
                                 (only changed CVEs since last refresh).

A small `data/refresh_meta.json` file tracks the last successful refresh
timestamps so the next run knows where to resume.

Usage:
    python scripts/refresh_data.py              # incremental (default)
    python scripts/refresh_data.py --full       # full rebuild of everything
    python scripts/refresh_data.py --osv-only   # skip NVD CPE (faster)
    python scripts/refresh_data.py --cpe-only   # skip OSV
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

ROOT     = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.path.join(ROOT, "data")
META_PATH = os.path.join(DATA_DIR, "refresh_meta.json")

NVD_ENDPOINT  = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_PAGE_SIZE = 2000
NVD_SLEEP     = 7.0      # rate limit: 5 req / 30s without API key

# Allow the OSV bootstrap functions to be re-used here.
sys.path.insert(0, ROOT)
from scripts.build_cpe_index import _extract_cpe_records, _fetch_page  # type: ignore
from scripts.build_osv_index import _build_for_ecosystem               # type: ignore


# ---------------------------------------------------------------------------
# Refresh-meta bookkeeping
# ---------------------------------------------------------------------------

def _load_meta() -> dict:
    if not os.path.exists(META_PATH):
        return {}
    try:
        with open(META_PATH) as f:
            return json.load(f)
    except Exception:
        return {}


def _save_meta(meta: dict) -> None:
    os.makedirs(DATA_DIR, exist_ok=True)
    with open(META_PATH, "w") as f:
        json.dump(meta, f, indent=2)


def _now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


# ---------------------------------------------------------------------------
# OSV refresh — full re-download per ecosystem (fast)
# ---------------------------------------------------------------------------

def refresh_osv(ecosystems: list[str], meta: dict) -> None:
    for eco in ecosystems:
        t0 = time.time()
        try:
            _build_for_ecosystem(eco, DATA_DIR)
        except urllib.error.URLError as e:
            print(f"[osv:{eco}] network error: {e}", file=sys.stderr)
            continue
        meta.setdefault("osv", {})[eco] = _now_iso()
        print(f"[osv:{eco}] refresh ok in {time.time() - t0:.1f}s", file=sys.stderr)


# ---------------------------------------------------------------------------
# NVD CPE refresh — incremental via lastModStartDate / Excluding
# ---------------------------------------------------------------------------

def _fetch_modified(start_iso: str, end_iso: str) -> list[dict]:
    """Pull every CVE modified between start_iso and end_iso (inclusive).
    Paginated; respects NVD's 5/30s rate limit."""
    out: list[dict] = []
    start_index = 0
    page = 0
    while True:
        page += 1
        url = (
            f"{NVD_ENDPOINT}?lastModStartDate={start_iso}&lastModEndDate={end_iso}"
            f"&resultsPerPage={NVD_PAGE_SIZE}&startIndex={start_index}"
        )
        req = urllib.request.Request(url, headers={"User-Agent": "athrv-refresh/1.0"})
        for attempt in range(5):
            try:
                with urllib.request.urlopen(req, timeout=120) as r:
                    body = json.loads(r.read().decode("utf-8"))
                break
            except urllib.error.HTTPError as e:
                if e.code == 429:
                    wait = (attempt + 1) * 30
                    print(f"  rate-limited; sleeping {wait}s", file=sys.stderr)
                    time.sleep(wait)
                    continue
                raise
            except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
                wait = (attempt + 1) * 5
                print(f"  network error ({e}); retrying in {wait}s", file=sys.stderr)
                time.sleep(wait)
        else:
            raise RuntimeError(f"failed at startIndex={start_index}")

        total = body.get("totalResults", 0)
        vulns = body.get("vulnerabilities") or []
        out.extend(vulns)
        print(f"  page {page}: {len(vulns)} CVEs (running total {len(out)}/{total})", file=sys.stderr)

        start_index += NVD_PAGE_SIZE
        if start_index >= total:
            break
        time.sleep(NVD_SLEEP)
    return out


def refresh_nvd_cpe(meta: dict, force_full: bool = False) -> None:
    cpe_path = os.path.join(DATA_DIR, "cpe_index.json")
    last_refresh = meta.get("nvd_cpe", {}).get("last_refresh")

    if force_full or not os.path.exists(cpe_path) or not last_refresh:
        print("[nvd_cpe] full bootstrap required (no prior refresh / --full)", file=sys.stderr)
        # Delegate to the bootstrap script
        from scripts.build_cpe_index import build_index   # type: ignore
        build_index(cpe_path)
        meta.setdefault("nvd_cpe", {})["last_refresh"] = _now_iso()
        return

    # Incremental: fetch CVEs modified since last refresh.
    # NVD limits the lastMod date range to 120 days per request, so chunk it.
    print(f"[nvd_cpe] incremental refresh since {last_refresh}", file=sys.stderr)
    with open(cpe_path) as f:
        index = json.load(f)

    start_dt = datetime.fromisoformat(last_refresh)
    end_dt   = datetime.now(timezone.utc).replace(microsecond=0)

    updated_pairs = 0
    while start_dt < end_dt:
        chunk_end = min(start_dt + timedelta(days=119), end_dt)
        s = start_dt.strftime("%Y-%m-%dT%H:%M:%S.000")
        e = chunk_end.strftime("%Y-%m-%dT%H:%M:%S.000")
        print(f"  chunk {s} → {e}", file=sys.stderr)
        try:
            vulns = _fetch_modified(s, e)
        except Exception as ex:
            print(f"  chunk failed: {ex} — aborting incremental refresh", file=sys.stderr)
            return

        # Merge: for every CVE in the response, REPLACE its entries everywhere
        # they appear in the existing index, then re-insert with current data.
        # 1) Build the set of CVE IDs we got back
        modified_cve_ids = {v.get("cve", {}).get("id") for v in vulns if v.get("cve")}
        modified_cve_ids.discard(None)

        # 2) Strip those CVE IDs from the existing index (any product/vendor)
        for product, vendors in list(index.items()):
            for vendor, cve_map in list(vendors.items()):
                for cid in list(cve_map.keys()):
                    if cid in modified_cve_ids:
                        del cve_map[cid]
                if not cve_map:
                    del vendors[vendor]
            if not vendors:
                del index[product]

        # 3) Re-insert with fresh data from this batch
        for v in vulns:
            cve = v.get("cve") or {}
            cve_id = cve.get("id")
            if not cve_id:
                continue
            for vendor, product, constraint in _extract_cpe_records(cve):
                index.setdefault(product, {}).setdefault(vendor, {}).setdefault(cve_id, []).append(constraint)
                updated_pairs += 1

        start_dt = chunk_end

    # Save updated index
    tmp = cpe_path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(index, f, separators=(",", ":"))
    os.replace(tmp, cpe_path)

    meta.setdefault("nvd_cpe", {})["last_refresh"] = _now_iso()
    print(f"[nvd_cpe] applied {updated_pairs} updated (product, CVE) pairs", file=sys.stderr)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main() -> int:
    ap = argparse.ArgumentParser(description="Refresh our offline CVE data sources")
    ap.add_argument("--full",     action="store_true", help="Force full rebuild (slow — NVD CPE alone ~48 min)")
    ap.add_argument("--osv-only", action="store_true", help="Refresh only OSV ecosystem indexes")
    ap.add_argument("--cpe-only", action="store_true", help="Refresh only the NVD CPE index")
    ap.add_argument("--osv-ecosystems", nargs="+", default=["npm", "PyPI"],
                    help="Which OSV ecosystems to refresh (default: npm PyPI)")
    args = ap.parse_args()

    meta = _load_meta()
    do_osv = not args.cpe_only
    do_cpe = not args.osv_only

    if do_osv:
        refresh_osv(args.osv_ecosystems, meta)
        _save_meta(meta)
    if do_cpe:
        refresh_nvd_cpe(meta, force_full=args.full)
        _save_meta(meta)

    print("\nRefresh complete. Meta:", file=sys.stderr)
    print(json.dumps(meta, indent=2), file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
