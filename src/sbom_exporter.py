"""
sbom_exporter.py
----------------
CycloneDX 1.5 SBOM exporter.

CycloneDX is the OWASP-backed SBOM format used for supply-chain compliance
reports (SBOM submission to FedRAMP, software bill-of-materials for
procurement, vulnerability submission to OpenSSF, etc.).

We emit the JSON variant of CycloneDX:

    {
      "bomFormat":      "CycloneDX",
      "specVersion":    "1.5",
      "serialNumber":   "urn:uuid:...",
      "version":        1,
      "metadata":       {...},
      "components":     [ {type, name, version, purl, licenses, ...} ],
      "vulnerabilities":[ {id, ratings, affects, ...} ],
      "dependencies":   [ {ref, dependsOn} ]
    }

Reference: https://cyclonedx.org/docs/1.5/json/
"""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Any


# Maps our internal `type` (ecosystem) to a Package URL `pkg:` scheme.
_PURL_SCHEME = {
    "python":     "pypi",
    "javascript": "npm",
}


def _purl_for(name: str, version: str, ecosystem: str) -> str:
    scheme = _PURL_SCHEME.get(ecosystem, ecosystem or "generic")
    safe_name = name.replace(" ", "%20")
    return f"pkg:{scheme}/{safe_name}@{version}"


def _component(p: dict) -> dict:
    """Render one detected-package dict as a CycloneDX `components[]` entry."""
    name = p.get("name", "")
    version = p.get("version", "")
    ecosystem = p.get("type", "")
    purl = _purl_for(name, version, ecosystem)

    comp: dict[str, Any] = {
        "type":      "library",
        "bom-ref":   purl,
        "name":      name,
        "version":   version,
        "purl":      purl,
    }
    lic = p.get("license") or ""
    if lic:
        # CycloneDX shape: array of license objects. Use "expression" for SPDX
        # strings, fall back to "name" for free-form values.
        if any(ch in lic for ch in (" OR ", " AND ", " WITH ")):
            comp["licenses"] = [{"expression": lic}]
        else:
            comp["licenses"] = [{"license": {"name": lic}}]
    if p.get("source"):
        comp["properties"] = [{"name": "x-athrv:source", "value": p["source"]}]
    return comp


def _severity_to_cyclonedx(severity: str) -> str:
    """CycloneDX uses lowercase 'critical/high/medium/low/info/none/unknown'."""
    s = (severity or "unknown").lower()
    if s in {"critical", "high", "medium", "low", "info", "none", "unknown"}:
        return s
    return "unknown"


def _vulnerability(finding: dict, affected_purl: str) -> dict:
    """Render one finding dict as a CycloneDX `vulnerabilities[]` entry."""
    cve_id = finding.get("cve_id") or finding.get("VulnerabilityID", "")
    sev = _severity_to_cyclonedx(finding.get("severity", "UNKNOWN"))
    cvss = float(finding.get("cvss_score") or 0.0)

    entry: dict[str, Any] = {
        "id":          cve_id,
        "source":      {"name": "NVD" if cve_id.startswith("CVE-") else "GitHub"},
        "ratings":     [
            {
                "source":   {"name": "athrv"},
                "score":    cvss if cvss > 0 else None,
                "severity": sev,
                "method":   "CVSSv3" if cvss > 0 else "other",
            }
        ],
        "description": (finding.get("description") or "")[:1000],
        "affects":     [{"ref": affected_purl}],
    }
    # Drop None score (CycloneDX validators dislike it)
    if entry["ratings"][0]["score"] is None:
        del entry["ratings"][0]["score"]

    if finding.get("version"):  # the fix version, in our shape
        entry["recommendation"] = f"Upgrade to {finding['version']} or later"

    # Carry our tier metadata in CycloneDX `properties`
    if finding.get("tier"):
        entry["properties"] = [{"name": "x-athrv:tier", "value": finding["tier"]}]
    return entry


def build_cyclonedx(
    project_path:      str,
    detected_packages: list[dict],
    tier_findings:     dict,
) -> dict:
    """Construct a CycloneDX 1.5 JSON SBOM dict.

    Includes BOTH detected packages (as components[]) and vulnerabilities
    (Tier 1 + Tier 2 + Host findings combined; Tier 3 manual-review entries
    are NOT included since they're not confirmed findings).
    """
    serial = f"urn:uuid:{uuid.uuid4()}"
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    confirmed   = tier_findings.get("confirmed", []) or []
    inferred    = tier_findings.get("inferred", [])  or []
    host_findings = tier_findings.get("host", []) or []
    host_meta = tier_findings.get("host_meta") or {}

    components = [_component(p) for p in detected_packages]

    # Map package name → purl for the affects.ref linkage
    name_to_purl: dict[str, str] = {}
    for p in detected_packages:
        name_to_purl[(p.get("name") or "").lower()] = _purl_for(
            p.get("name", ""), p.get("version", ""), p.get("type", "")
        )

    vulnerabilities: list[dict] = []
    for f in confirmed + inferred:
        pkg = (f.get("package_name") or "").lower()
        purl = name_to_purl.get(pkg, _purl_for(pkg, f.get("installed_version", ""), "generic"))
        vulnerabilities.append(_vulnerability(f, purl))

    # Host package vulns get their own host component + linked vulns
    if host_meta and host_findings:
        host_purl = _purl_for(
            host_meta.get("name", ""),
            host_meta.get("version", ""),
            host_meta.get("ecosystem", "generic"),
        )
        components.append({
            "type":    "application",
            "bom-ref": host_purl,
            "name":    host_meta.get("name", ""),
            "version": host_meta.get("version", ""),
            "purl":    host_purl,
            "properties": [{"name": "x-athrv:role", "value": "host-package"}],
        })
        for f in host_findings:
            vulnerabilities.append(_vulnerability(f, host_purl))

    bom: dict[str, Any] = {
        "bomFormat":    "CycloneDX",
        "specVersion":  "1.5",
        "serialNumber": serial,
        "version":      1,
        "metadata": {
            "timestamp":  timestamp,
            "tools":      [{"vendor": "athrv", "name": "athrv-sca", "version": "0.1.0"}],
            "component":  {
                "type":   "application",
                "name":   host_meta.get("name") or project_path,
                "version":host_meta.get("version") or "",
            },
        },
        "components":      components,
        "vulnerabilities": vulnerabilities,
    }
    return bom


def dumps(bom: dict, indent: int | None = 2) -> str:
    return json.dumps(bom, indent=indent, default=str)
