"""
sarif_exporter.py
-----------------
SARIF (Static Analysis Results Interchange Format) v2.1.0 emitter.

SARIF is OASIS-standard JSON consumed natively by GitHub Code Scanning, Azure
DevOps, and most security-aware CI dashboards. Producing this format lets a
project pipe `athrv` results into the same surfaces that already understand
CodeQL / Trivy / Snyk output.

Schema reference: https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html
GitHub Code Scanning spec: https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/sarif-support-for-code-scanning
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any


_SEVERITY_TO_SARIF_LEVEL = {
    "CRITICAL": "error",
    "HIGH":     "error",
    "MEDIUM":   "warning",
    "LOW":      "note",
    "UNKNOWN":  "none",
}


def _level(severity: str) -> str:
    return _SEVERITY_TO_SARIF_LEVEL.get((severity or "UNKNOWN").upper(), "none")


def _help_text(finding: dict) -> str:
    fix = finding.get("version") or ""
    desc = (finding.get("description") or "")[:1000]
    parts = []
    if fix:
        parts.append(f"**Fix:** upgrade to `{fix}` or later")
    if desc:
        parts.append(f"\n{desc}")
    return "\n".join(parts) or "No additional information available."


def _rule_for(finding: dict, rule_index: dict[str, int], rules: list[dict]) -> int:
    """Get or create the rule for this CVE-ID and return its index in rules[]."""
    cve_id = finding.get("cve_id") or finding.get("VulnerabilityID", "")
    if cve_id in rule_index:
        return rule_index[cve_id]
    idx = len(rules)
    rule_index[cve_id] = idx
    rules.append({
        "id":               cve_id,
        "name":             cve_id,
        "shortDescription": {"text": (finding.get("description") or cve_id)[:160]},
        "fullDescription":  {"text": (finding.get("description") or "")[:500] or cve_id},
        "helpUri":          (
            f"https://nvd.nist.gov/vuln/detail/{cve_id}" if cve_id.startswith("CVE-")
            else f"https://github.com/advisories/{cve_id}" if cve_id.startswith("GHSA-")
            else ""
        ),
        "help":             {"text": _help_text(finding), "markdown": _help_text(finding)},
        "properties": {
            "security-severity": str(finding.get("cvss_score") or 0.0),
            "tags":              ["security", "vulnerability"],
        },
        "defaultConfiguration": {"level": _level(finding.get("severity", ""))},
    })
    return idx


def _result_for(finding: dict, rule_idx: int, manifest_path: str) -> dict:
    cve_id = finding.get("cve_id") or finding.get("VulnerabilityID", "")
    pkg = finding.get("package_name") or "?"
    ver = finding.get("installed_version") or "?"
    fix = finding.get("version") or "?"
    sev = finding.get("severity", "UNKNOWN")
    msg = f"{pkg}@{ver} affected by {cve_id} ({sev}). Fix: {fix}."

    return {
        "ruleId":  cve_id,
        "ruleIndex": rule_idx,
        "level":   _level(sev),
        "message": {"text": msg},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": manifest_path or "manifest"},
                    "region": {"startLine": 1},
                }
            }
        ],
        "partialFingerprints": {
            "athrv/cve_pkg_ver": f"{cve_id}/{pkg}/{ver}",
        },
    }


def build_sarif(
    project_path:      str,
    detected_packages: list[dict],
    tier_findings:     dict,
) -> dict:
    """Construct a SARIF v2.1.0 document with one run + one tool driver.

    Each detected CVE becomes a SARIF Result; each unique CVE-ID becomes a
    SARIF Rule. Tier classification is preserved via per-result `properties`.
    """
    confirmed   = tier_findings.get("confirmed", []) or []
    inferred    = tier_findings.get("inferred", [])  or []
    host_findings = tier_findings.get("host", []) or []

    rules: list[dict] = []
    rule_index: dict[str, int] = {}
    results: list[dict] = []

    # Locate the manifest source for each finding (used as the SARIF "location")
    pkg_source: dict[str, str] = {}
    for p in detected_packages:
        pkg_source[(p.get("name") or "").lower()] = p.get("source", "")

    for f in confirmed + inferred:
        rule_idx = _rule_for(f, rule_index, rules)
        manifest = pkg_source.get((f.get("package_name") or "").lower(), "manifest")
        r = _result_for(f, rule_idx, manifest)
        # Carry our tier tag in properties
        r.setdefault("properties", {})["athrv/tier"] = f.get("tier", "CONFIRMED")
        results.append(r)

    # Host findings get attached to a synthetic "host-package" location
    for f in host_findings:
        rule_idx = _rule_for(f, rule_index, rules)
        r = _result_for(f, rule_idx, "host-package")
        r.setdefault("properties", {})["athrv/tier"] = "HOST"
        results.append(r)

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name":           "athrv-sca",
                        "version":        "0.1.0",
                        "informationUri": "https://github.com/local/athrv-sca",
                        "rules":          rules,
                    }
                },
                "originalUriBaseIds": {"PROJECT_ROOT": {"uri": project_path}},
                "results":            results,
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "endTimeUtc":          datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    }
                ],
            }
        ],
    }


def dumps(report: dict, indent: int | None = 2) -> str:
    return json.dumps(report, indent=indent, default=str)
