"""
result_filter.py
----------------
Unified post-processing of CVE findings before reporting.

Filter stack (applied in order):

  1. severity allowlist          — keep only CRITICAL/HIGH/... if requested
  2. --ignore-unfixed            — drop findings without a known fix version
  3. .athrvignore file           — drop CVE-IDs the user has explicitly suppressed
  4. VEX statements              — drop "not_affected" / "fixed" statements from
                                   OpenVEX or CycloneDX VEX documents

All four can be combined; each is a no-op if its data source is absent.

Matches Trivy's `pkg/result/filter.go` + `pkg/vex/` modules in shape, but
collapsed into a single source-of-truth function for our smaller pipeline.
"""
from __future__ import annotations

import json
import os
import re
from typing import Iterable


# ---------------------------------------------------------------------------
# .athrvignore — trivy-compatible: one CVE-ID per line, # comments allowed
# ---------------------------------------------------------------------------

# Also accept the more universal `.trivyignore` filename if present, so a user
# who already has Trivy's suppressions in their repo gets them for free.
_IGNORE_FILENAMES = (".athrvignore", ".trivyignore")
_IGNORE_CVE_RE = re.compile(r"\b((?:CVE-\d{4}-\d{4,7})|(?:GHSA-[a-z0-9\-]+))\b", re.IGNORECASE)


def load_ignore_file(project_dir: str) -> set[str]:
    """Read .athrvignore / .trivyignore (whichever exists) → set of CVE-IDs.

    Format (Trivy-compatible):
        # comment lines start with #
        CVE-2023-1234
        CVE-2024-5678  # also accept trailing comments
        GHSA-abcd-1234-efgh   # GHSAs also supported
    """
    out: set[str] = set()
    for name in _IGNORE_FILENAMES:
        path = os.path.join(project_dir, name)
        if not os.path.exists(path):
            continue
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                for line in f:
                    line = line.split("#", 1)[0].strip()
                    if not line:
                        continue
                    m = _IGNORE_CVE_RE.search(line)
                    if m:
                        out.add(m.group(1).upper())
        except OSError:
            continue
    return out


# ---------------------------------------------------------------------------
# VEX — OpenVEX + CycloneDX VEX subset
# ---------------------------------------------------------------------------

# Statuses that mean "this finding is resolved/inapplicable — suppress it."
# OpenVEX:   not_affected, fixed
# CycloneDX: not_affected, resolved, resolved_with_pedigree, false_positive
_VEX_SUPPRESS_STATUSES = {
    # OpenVEX
    "not_affected", "fixed",
    # CycloneDX 1.4+ vulnerability analysis state
    "resolved", "resolved_with_pedigree", "false_positive",
    "not_affected_code", "not_affected_configuration",
}


def _load_vex_documents(vex_paths: Iterable[str]) -> list[dict]:
    docs: list[dict] = []
    for p in vex_paths:
        if not p or not os.path.exists(p):
            continue
        try:
            with open(p, encoding="utf-8", errors="replace") as f:
                docs.append(json.load(f))
        except (OSError, json.JSONDecodeError):
            continue
    return docs


def _extract_vex_suppressions(doc: dict) -> set[str]:
    """Given a VEX document, return the set of CVE-IDs we should suppress."""
    out: set[str] = set()

    # OpenVEX shape
    if doc.get("@context", "").startswith("https://openvex.dev/"):
        for stmt in doc.get("statements") or []:
            status = (stmt.get("status") or "").lower()
            if status not in _VEX_SUPPRESS_STATUSES:
                continue
            vuln = stmt.get("vulnerability") or {}
            name = (
                vuln.get("name") if isinstance(vuln, dict)
                else str(vuln) if vuln else ""
            )
            if name:
                out.add(name.upper())
        return out

    # CycloneDX VEX (inline `vulnerabilities[]` with `analysis.state`)
    if doc.get("bomFormat") == "CycloneDX":
        for v in doc.get("vulnerabilities") or []:
            state = ((v.get("analysis") or {}).get("state") or "").lower()
            if state in _VEX_SUPPRESS_STATUSES:
                cid = v.get("id") or ""
                if cid:
                    out.add(cid.upper())
        return out

    return out


def load_vex_suppressions(vex_paths: Iterable[str]) -> set[str]:
    """Load + merge suppressions from one or more VEX documents."""
    out: set[str] = set()
    for doc in _load_vex_documents(vex_paths):
        out |= _extract_vex_suppressions(doc)
    return out


# ---------------------------------------------------------------------------
# The unified filter
# ---------------------------------------------------------------------------

def filter_findings(
    findings: list[dict],
    *,
    severities:       set[str] | None = None,
    ignore_unfixed:   bool            = False,
    suppressed_cves:  set[str] | None = None,
) -> list[dict]:
    """Apply the full filter stack.  Returns a new list."""
    severities      = severities or None
    suppressed_cves = {c.upper() for c in (suppressed_cves or set())}

    out: list[dict] = []
    for f in findings:
        sev = (f.get("severity") or "UNKNOWN").upper()
        if severities and sev not in severities:
            continue
        if ignore_unfixed and not (f.get("version") or f.get("FixedVersion")):
            continue
        cve = (f.get("cve_id") or f.get("VulnerabilityID") or "").upper()
        if cve and cve in suppressed_cves:
            continue
        out.append(f)
    return out
