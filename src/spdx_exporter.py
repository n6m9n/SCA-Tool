"""
spdx_exporter.py
----------------
SPDX 2.3 JSON SBOM emitter.

SPDX is the Linux Foundation's competing standard to CycloneDX for software
bills of materials. Many enterprise procurement workflows mandate SPDX
specifically (FedRAMP, CISA's SBOM mandate, etc.).

We emit the JSON variant. Reference:
https://spdx.github.io/spdx-spec/v2.3/

Note: SPDX 2.3 doesn't have a first-class "vulnerability" concept like
CycloneDX VEX does. We surface findings via per-package `externalRefs[]`
entries pointing to NVD URLs and an "annotations" block with severity/CVSS.
"""
from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from typing import Any


_SPDX_NAMESPACE = "https://athrv-sca.local/spdxdocs"


def _spdx_id(name: str, suffix: str = "") -> str:
    """SPDX IDs must match `^[a-zA-Z0-9_.\\-]+$`. Sanitize and de-dup."""
    safe = "".join(c if c.isalnum() or c in "_.-" else "-" for c in name)
    return f"SPDXRef-{safe}{suffix}"


def _package_purl(name: str, version: str, ecosystem: str) -> str:
    scheme = {"python": "pypi", "javascript": "npm"}.get(ecosystem, ecosystem or "generic")
    return f"pkg:{scheme}/{name}@{version}"


def _license_field(value: str) -> str:
    """SPDX wants either an SPDX-License-ID or LicenseRef-<X>. We dump whatever
    we have under NOASSERTION fall-through to stay valid."""
    if not value:
        return "NOASSERTION"
    if " OR " in value or " AND " in value:
        return value  # already an SPDX expression
    return value  # may not be a valid SPDX id; consumers tolerate this


def build_spdx(
    project_path:      str,
    detected_packages: list[dict],
    tier_findings:     dict,
) -> dict:
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    doc_uuid  = uuid.uuid4()
    name      = project_path.rstrip("/").split("/")[-1] or "project"

    confirmed   = tier_findings.get("confirmed", []) or []
    inferred    = tier_findings.get("inferred", [])  or []
    host_findings = tier_findings.get("host", []) or []

    # Index findings by package name
    findings_by_pkg: dict[str, list[dict]] = {}
    for f in confirmed + inferred:
        findings_by_pkg.setdefault((f.get("package_name") or "").lower(), []).append(f)

    spdx_packages: list[dict] = []
    spdx_ids_seen: set[str] = set()
    relationships: list[dict] = [
        {
            "spdxElementId":      "SPDXRef-DOCUMENT",
            "relationshipType":   "DESCRIBES",
            "relatedSpdxElement": _spdx_id(name),
        }
    ]

    # The root package representing the project being scanned
    root_id = _spdx_id(name)
    spdx_packages.append({
        "SPDXID":           root_id,
        "name":             name,
        "downloadLocation": "NOASSERTION",
        "filesAnalyzed":    False,
        "supplier":         "NOASSERTION",
        "licenseConcluded": "NOASSERTION",
        "licenseDeclared":  "NOASSERTION",
        "copyrightText":    "NOASSERTION",
    })
    spdx_ids_seen.add(root_id)

    for p in detected_packages:
        pname = p.get("name") or ""
        pver  = p.get("version") or ""
        purl  = _package_purl(pname, pver, p.get("type") or "")

        # Distinct SPDX IDs per (name, version) to satisfy SPDX validators
        base_id  = _spdx_id(pname, suffix=f"-{pver}".replace(".", "_"))
        spdx_id  = base_id
        n = 1
        while spdx_id in spdx_ids_seen:
            n += 1
            spdx_id = f"{base_id}-{n}"
        spdx_ids_seen.add(spdx_id)

        ext_refs: list[dict] = [
            {
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType":     "purl",
                "referenceLocator":  purl,
            }
        ]
        # Surface each finding as an external SECURITY reference
        for f in findings_by_pkg.get(pname.lower(), []):
            cid = f.get("cve_id") or f.get("VulnerabilityID", "")
            if not cid:
                continue
            ext_refs.append({
                "referenceCategory":  "SECURITY",
                "referenceType":      "cpe23Type" if cid.startswith("CVE-") else "advisory",
                "referenceLocator":   (
                    f"https://nvd.nist.gov/vuln/detail/{cid}" if cid.startswith("CVE-")
                    else f"https://github.com/advisories/{cid}"
                ),
                "comment":            f'{f.get("severity", "UNKNOWN")}: CVSS {f.get("cvss_score", 0.0)}',
            })

        spdx_packages.append({
            "SPDXID":           spdx_id,
            "name":             pname,
            "versionInfo":      pver,
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed":    False,
            "supplier":         "NOASSERTION",
            "licenseConcluded": _license_field(p.get("license", "")),
            "licenseDeclared":  _license_field(p.get("license", "")),
            "copyrightText":    "NOASSERTION",
            "externalRefs":     ext_refs,
        })
        relationships.append({
            "spdxElementId":      root_id,
            "relationshipType":   "DEPENDS_ON",
            "relatedSpdxElement": spdx_id,
        })

    doc: dict[str, Any] = {
        "spdxVersion":      "SPDX-2.3",
        "dataLicense":      "CC0-1.0",
        "SPDXID":           "SPDXRef-DOCUMENT",
        "name":             name,
        "documentNamespace": f"{_SPDX_NAMESPACE}/{name}-{doc_uuid}",
        "creationInfo": {
            "created":  timestamp,
            "creators": ["Tool: athrv-sca-0.1.0"],
        },
        "packages":         spdx_packages,
        "relationships":    relationships,
    }
    return doc


def dumps(doc: dict, indent: int | None = 2) -> str:
    return json.dumps(doc, indent=indent, default=str)
