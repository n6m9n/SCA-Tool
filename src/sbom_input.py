"""
sbom_input.py
-------------
Parse an existing SBOM (CycloneDX or SPDX JSON) and convert it into our
internal `detected_packages` list, bypassing the project-directory walk.

Use cases:
  - Air-gapped audits: a vendor ships an SBOM; you scan it for CVEs
  - CI: an upstream pipeline generates the SBOM, you run vuln matching
  - Compliance: feed an audited SBOM into the matcher

Public API:
    detect_sbom_format(path) -> "cyclonedx" | "spdx" | None
    load_sbom(path) -> {host_meta, detected_packages}
"""
from __future__ import annotations

import json
import os
import re
from typing import Any


_PURL_RE = re.compile(r"^pkg:(?P<scheme>[a-z]+)/(?P<name>[^@?#]+)(?:@(?P<version>[^?#]+))?")


def _ecosystem_from_purl_scheme(scheme: str) -> str:
    return {
        "pypi": "python",
        "npm":  "javascript",
        "cargo": "rust",
        "golang": "go",
        "maven": "java",
    }.get((scheme or "").lower(), scheme or "unknown")


def _parse_purl(purl: str) -> tuple[str, str, str]:
    """purl → (name, version, ecosystem). Returns ('','','') if unparseable."""
    if not purl:
        return ("", "", "")
    m = _PURL_RE.match(purl)
    if not m:
        return ("", "", "")
    name    = m.group("name") or ""
    version = m.group("version") or ""
    eco     = _ecosystem_from_purl_scheme(m.group("scheme") or "")
    # @scope/name encoding: purl uses pkg:npm/%40scope/name
    name = name.replace("%40", "@")
    return (name.lower(), version, eco)


# ---------------------------------------------------------------------------
# Format detection
# ---------------------------------------------------------------------------

def detect_sbom_format(path: str) -> str | None:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            data = json.load(f)
    except Exception:
        return None
    if data.get("bomFormat") == "CycloneDX":
        return "cyclonedx"
    if data.get("spdxVersion", "").startswith("SPDX-") or "SPDXID" in data:
        return "spdx"
    return None


# ---------------------------------------------------------------------------
# Loaders
# ---------------------------------------------------------------------------

def _from_cyclonedx(data: dict) -> dict:
    host_meta: dict[str, Any] = {}
    packages: list[dict] = []

    # Project root often lives in metadata.component
    meta_comp = (data.get("metadata") or {}).get("component") or {}
    if meta_comp.get("name"):
        host_meta = {
            "name":      meta_comp.get("name", ""),
            "version":   meta_comp.get("version", ""),
            "ecosystem": _ecosystem_from_purl_scheme(
                (meta_comp.get("purl") or "").split(":")[1].split("/")[0]
                if meta_comp.get("purl") else ""
            ),
        }

    for comp in data.get("components") or []:
        if comp.get("type") not in ("library", "framework", "application"):
            continue
        name, version, eco = _parse_purl(comp.get("purl", ""))
        if not name:
            name    = (comp.get("name") or "").lower()
            version = comp.get("version") or ""
            # Guess ecosystem from group hint or bom-ref
            ref = comp.get("bom-ref") or ""
            if ref.startswith("pkg:"):
                _, _, eco = _parse_purl(ref)
        if not name:
            continue

        # Licenses: list of {license: {id|name}} or {expression}
        lic = ""
        for lic_entry in comp.get("licenses") or []:
            if isinstance(lic_entry, dict):
                if lic_entry.get("expression"):
                    lic = lic_entry["expression"]
                    break
                inner = lic_entry.get("license") or {}
                if isinstance(inner, dict):
                    lic = inner.get("id") or inner.get("name") or ""
                    if lic:
                        break

        packages.append({
            "name":    name,
            "version": version,
            "type":    eco or "unknown",
            "source":  "sbom (cyclonedx)",
            "license": lic,
        })

    return {"host_meta": host_meta or None, "detected_packages": packages}


def _from_spdx(data: dict) -> dict:
    packages: list[dict] = []
    host_meta: dict[str, Any] = {}
    root_id = None

    # Document-level DESCRIBES relationship identifies the root
    for rel in data.get("relationships") or []:
        if rel.get("relationshipType") == "DESCRIBES":
            root_id = rel.get("relatedSpdxElement")
            break

    for pkg in data.get("packages") or []:
        is_root = root_id and pkg.get("SPDXID") == root_id
        name    = pkg.get("name") or ""
        version = pkg.get("versionInfo") or ""
        eco     = "unknown"

        # Try to extract a PURL from externalRefs
        for ref in pkg.get("externalRefs") or []:
            if ref.get("referenceType") == "purl":
                pn, pv, eco_x = _parse_purl(ref.get("referenceLocator", ""))
                if pn:
                    name = pn
                if pv and not version:
                    version = pv
                eco = eco_x or eco
                break

        # SPDX license field: prefer Concluded, fall back to Declared
        lic = pkg.get("licenseConcluded") or pkg.get("licenseDeclared") or ""
        if lic in ("NOASSERTION", "NONE", ""):
            lic = ""

        if is_root:
            host_meta = {
                "name":      name,
                "version":   version,
                "ecosystem": eco,
            }
            continue

        if not name:
            continue
        packages.append({
            "name":    name.lower(),
            "version": version,
            "type":    eco,
            "source":  "sbom (spdx)",
            "license": lic,
        })

    return {"host_meta": host_meta or None, "detected_packages": packages}


def load_sbom(path: str) -> dict:
    """Load an SBOM file → {host_meta, detected_packages}. Raises FileNotFoundError
    if missing; returns {} if format is unrecognised."""
    fmt = detect_sbom_format(path)
    if not fmt:
        return {"host_meta": None, "detected_packages": [], "format": None}
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        data = json.load(f)
    if fmt == "cyclonedx":
        out = _from_cyclonedx(data)
    else:
        out = _from_spdx(data)
    out["format"] = fmt
    return out
