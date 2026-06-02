"""
cve_index_lookup.py
-------------------
NVD-derived metadata index loaded from cve_index.json.

This index is keyed by CVE-ID. For each CVE we look up:

  - description     (long human-readable text)
  - severity        ("CRITICAL"|"HIGH"|"MEDIUM"|"LOW"|"UNKNOWN")
  - score           (CVSS base score, float)
  - cwes            (list of CWE numeric IDs)
  - published_date  (ISO timestamp)

Used by:
  - enrich_finding()       → patch a CVE-row dict's severity/score/description
  - find_cves_mentioning() → host-package scanner: single targeted name+version
                             search of the project's own published version

Description-text matching for arbitrary detected dependencies has been
REMOVED. It was too slow (one full sweep per package) and too noisy
(lexical clashes on common English words like "which", "limits", "secure",
"accepts" required a hand-maintained denylist). Primary CVE matching is
now done exclusively by the structured CPE matcher in cpe_index.py.
"""

from __future__ import annotations

import json
import os
import re
import threading
from functools import lru_cache
from typing import Iterable

_DEFAULT_INDEX_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "cve_index.json",
)

_lock = threading.Lock()
_index: dict | None = None


def _load() -> dict:
    """Lazy-load the index. ~5–10s + ~500 MB resident the first time."""
    global _index
    if _index is not None:
        return _index
    with _lock:
        if _index is not None:
            return _index
        path = _DEFAULT_INDEX_PATH
        if not os.path.exists(path):
            raise FileNotFoundError(
                f"cve_index.json not found at {path}. "
                f"Place the file in the athrv/ root directory."
            )
        print(f"[cve_index] loading {path}...", flush=True)
        with open(path, "r") as f:
            _index = json.load(f)
        print(
            f"[cve_index] ready — {len(_index.get('cve_metadata', {}))} CVEs, "
            f"{len(_index.get('cwe_to_cve', {}))} CWEs",
            flush=True,
        )
        return _index


@lru_cache(maxsize=4096)
def lookup_cve(cve_id: str) -> dict | None:
    """Return the metadata dict for *cve_id*, or None if not in the index."""
    if not cve_id or not cve_id.startswith("CVE-"):
        return None
    return _load().get("cve_metadata", {}).get(cve_id)


def enrich_finding(row: dict) -> dict:
    """Patch a CVE-finding row with real severity/score/description if available.

    Mutates *row* in-place and returns it. Honored fields:
      row["VulnerabilityID"] (preferred) or row["cve_id"]   ← lookup key
      row["severity"], row["cvss_score"], row["description"]  ← patched if present

    Behavior:
      - If the existing severity is already a real value (not UNKNOWN/None),
        we DON'T overwrite it — assume the structured source was authoritative.
      - If the existing severity is UNKNOWN or score is 0.0, we patch from the index.
      - Description is replaced only when the existing one is empty.
    """
    cve_id = row.get("cve_id") or row.get("VulnerabilityID") or ""
    meta = lookup_cve(cve_id)
    if not meta:
        return row

    cur_sev = (row.get("severity") or "").upper()
    cur_score = float(row.get("cvss_score") or 0.0)
    if cur_sev in ("", "UNKNOWN") or cur_score <= 0.0:
        new_sev = (meta.get("severity") or "").upper()
        new_score = float(meta.get("score") or 0.0)
        if new_sev and new_sev != "UNKNOWN":
            row["severity"] = new_sev
        if new_score > 0:
            row["cvss_score"] = new_score

    if not row.get("description"):
        row["description"] = meta.get("description", "")

    if meta.get("cwes") and not row.get("cwes"):
        row["cwes"] = meta["cwes"]
    return row


def enrich_findings(rows: Iterable[dict]) -> list[dict]:
    return [enrich_finding(r) for r in rows]


# ---------------------------------------------------------------------------
# Host-package scanner
# ---------------------------------------------------------------------------

# Keywords that mark a sentence as describing an affected/fix range. Anchors
# go around individual words; not after `<` (which has no word boundary).
_FIX_KEYWORDS_RE = re.compile(
    r"(?:\bfix(?:ed|es)?\b|\bpatch(?:ed)?\b|\bprior\s+to\b|\bbefore\b|"
    r"\bearlier\s+than\b|\bversions?\s*<)",
    re.IGNORECASE,
)

# Splits a description into sentence-like chunks. We use a lookahead that
# only treats a "." as a sentence-ender when it's followed by whitespace +
# capital letter or end-of-string — so dots inside semver tokens like 2.5.0
# are preserved within the same chunk.
_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+(?=[A-Z])")

_SEMVER_TOKEN_RE = re.compile(r"\b([0-9]+(?:\.[0-9]+){1,3})\b")


def _semver_lt(a: str, b: str) -> bool:
    """Return True iff *a* < *b* using a forgiving SemVer-style tuple comparison."""
    def parts(s: str) -> tuple:
        out = []
        for chunk in re.split(r"[.\-+]", s):
            if chunk.isdigit():
                out.append(int(chunk))
            else:
                # treat non-numeric chunks as 0 for ordering purposes
                out.append(0)
        return tuple(out)
    return parts(a) < parts(b)


def _extract_fix_versions(description: str) -> list[str]:
    """Pull every fix-version token from sentences mentioning a fix/affected range.

    Strategy: split the description into sentence-like chunks (carefully — so
    dots inside semver tokens don't act as sentence boundaries). For each
    sentence that contains a fix/affected keyword, extract every X.Y[.Z]
    token. Captures multi-version fixes like "fixed in 2.5.0 and 3.1.3" or
    "prior to 2.79.2, 3.29.5, and 4.22.4".
    """
    out: list[str] = []
    sentences = _SENTENCE_SPLIT_RE.split(description)
    for sent in sentences:
        if not _FIX_KEYWORDS_RE.search(sent):
            continue
        for v_match in _SEMVER_TOKEN_RE.finditer(sent):
            out.append(v_match.group(1))
    # Dedupe, preserve order
    seen: set[str] = set()
    res: list[str] = []
    for v in out:
        if v not in seen:
            seen.add(v)
            res.append(v)
    return res


def find_cves_mentioning(
    package_name: str,
    package_version: str,
    aliases: list[str] | None = None,
) -> list[dict]:
    """Search the index for CVEs whose description mentions *package_name* and
    whose extracted fix-version is strictly greater than *package_version*
    (i.e. our version is still in the affected range).

    Returns a list of dicts: {cve_id, severity, cvss_score, description,
                              fix_versions, why_affected}.
    """
    index = _load()
    metadata = index.get("cve_metadata", {})

    name_terms = [package_name.lower()] + [a.lower() for a in (aliases or [])]
    # Whole-word matchers for each alias
    name_patterns = [re.compile(rf"\b{re.escape(t)}\b", re.IGNORECASE) for t in name_terms]

    results: list[dict] = []
    for cve_id, meta in metadata.items():
        desc = meta.get("description", "") or ""
        if not desc:
            continue
        if not any(p.search(desc) for p in name_patterns):
            continue

        fix_versions = _extract_fix_versions(desc)
        if not fix_versions:
            continue

        # Affected if our version is strictly less than at least one fix version
        # that is "near" ours (avoids matching a different major's fix).
        affected_for: list[str] = []
        try:
            our_major = int(re.match(r"^(\d+)", package_version).group(1))
        except Exception:
            our_major = None

        for fix_v in fix_versions:
            try:
                fix_major = int(re.match(r"^(\d+)", fix_v).group(1))
            except Exception:
                continue
            # Same major series: a meaningful comparison
            if our_major is not None and fix_major == our_major:
                if _semver_lt(package_version, fix_v):
                    affected_for.append(fix_v)

        if not affected_for:
            continue

        results.append({
            "cve_id":      cve_id,
            "severity":    meta.get("severity", "UNKNOWN"),
            "cvss_score":  meta.get("score", 0.0),
            "description": desc[:500],
            "fix_versions":   fix_versions,
            "why_affected":   f"installed {package_version} < fix {affected_for[0]}",
        })
    return results
