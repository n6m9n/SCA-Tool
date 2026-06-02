"""
json_exporter.py
----------------
Emits scan reports in Trivy-compatible JSON shape so CI pipelines / dashboards
that already consume `trivy fs --format json` output can ingest ours unchanged.

The schema follows Trivy's output:

    {
      "SchemaVersion": 2,
      "CreatedAt": "<iso8601>",
      "ArtifactName": "<project path>",
      "ArtifactType": "filesystem",
      "Results": [
        {
          "Target": "requirements.txt",
          "Class": "lang-pkgs",
          "Type": "pip",
          "Vulnerabilities": [ {VulnerabilityID, PkgName, InstalledVersion,
                                FixedVersion, Status, Severity, Title,
                                Description, PrimaryURL, CVSS, ...} ]
        },
        ...
      ]
    }

We add two custom blocks for our specific data, in fields prefixed with `X-`
so they don't clash with Trivy's schema:
  - X-TierClassification: per-finding Tier 1/2/3 tags + counts
  - X-HostFindings:       CVEs against the project's own published version
                          (Trivy doesn't have a concept for this)

A consumer that only knows the core Trivy schema will see a fully valid
report; one that knows ours gets the extras.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from src.cve_index_lookup import lookup_cve


# Maps our `source` field (whatever the parser set) → Trivy's Type field.
_SOURCE_TO_TRIVY_TYPE = {
    "requirements.txt":   "pip",
    "Pipfile.lock":       "pipenv",
    "poetry.lock":        "poetry",
    "uv.lock":            "uv",
    "pylock.toml":        "pylock",
    "pyproject.toml":     "pyproject",
    "setup.py":           "pip",
    "setup.cfg":          "pip",
    ".venv/site-packages":"pip",
    "source_imports":     "pip",
    "package.json":       "npm",
    "package-lock.json":  "npm",
    "yarn.lock":          "yarn",
    "pnpm-lock.yaml":     "pnpm",
}


def _trivy_type_for_source(source: str) -> str:
    if not source:
        return "lang-pkgs"
    # Some of our source labels include the path (e.g. "docs/requirements.txt")
    for label, trivy_type in _SOURCE_TO_TRIVY_TYPE.items():
        if label in source:
            return trivy_type
    return "lang-pkgs"


def _primary_url(cve_id: str) -> str:
    """Render the canonical PrimaryURL field that Trivy uses."""
    if cve_id.startswith("CVE-"):
        return f"https://nvd.nist.gov/vuln/detail/{cve_id}"
    if cve_id.startswith("GHSA-"):
        return f"https://github.com/advisories/{cve_id}"
    return ""


def _vuln_record(finding: dict, with_extras: bool = True) -> dict:
    """Convert one internal finding dict into a Trivy-shape Vulnerability record."""
    cve_id = finding.get("cve_id") or finding.get("VulnerabilityID") or ""

    # Pull richer metadata from the cve_index by CVE-ID
    meta = lookup_cve(cve_id) if cve_id else None
    description = finding.get("description") or ""
    title = description.split(".", 1)[0][:120] if description else ""
    cwes: list[str] = []
    published_date = ""
    last_modified_date = ""
    if meta:
        cwes = [f"CWE-{c}" for c in meta.get("cwes", []) or [] if c]
        published_date = meta.get("published_date", "") or ""
        last_modified_date = meta.get("last_updated", "") or ""
        # Prefer the longer NVD description when ours is short
        if (not description) or len(description) < 60:
            description = meta.get("description", "") or description

    fixed_version = finding.get("version") or finding.get("FixedVersion") or ""
    status = "fixed" if fixed_version else "affected"
    severity = (finding.get("severity") or "UNKNOWN").upper()
    cvss_score = float(finding.get("cvss_score") or 0.0)

    rec: dict[str, Any] = {
        "VulnerabilityID":  cve_id,
        "PkgName":          finding.get("package_name") or finding.get("PkgName", ""),
        "InstalledVersion": finding.get("installed_version") or "",
        "FixedVersion":     fixed_version,
        "Status":           status,
        "Severity":         severity,
        "Title":            title,
        "Description":      description,
        "PrimaryURL":       _primary_url(cve_id),
        "CweIDs":           cwes,
    }
    if cvss_score > 0:
        rec["CVSS"] = {
            "nvd": {
                "V3Score": cvss_score,
            }
        }
    if published_date:
        rec["PublishedDate"] = published_date
    if last_modified_date:
        rec["LastModifiedDate"] = last_modified_date

    if with_extras:
        # Our tier metadata
        tier = finding.get("tier")
        if tier:
            rec["X-Tier"] = tier
        if finding.get("source"):
            rec["X-MatchSource"] = finding["source"]
        if tier == "INFERRED":
            rec["X-Inference"] = {
                "InferredVersion": finding.get("inferred_version", ""),
                "Confidence":      finding.get("inference_confidence", ""),
                "Reasoning":       finding.get("inference_reasoning", ""),
            }

    return rec


def build_report_json(
    project_path:       str,
    detected_packages:  list[dict],
    tier_findings:      dict,
    schema_version:     int = 2,
) -> dict:
    """Construct a Trivy-shape JSON report dict.

    The returned dict can be `json.dumps`-ed and consumed by any tool that
    speaks Trivy's --format json output. Our Tier 1/2/3 info + host scan
    findings live in X- prefixed extension fields.
    """
    confirmed   = tier_findings.get("confirmed", []) or []
    inferred    = tier_findings.get("inferred", [])  or []
    unversioned = tier_findings.get("unversioned", []) or []
    host_meta     = tier_findings.get("host_meta") or {}
    host_findings = tier_findings.get("host", []) or []

    # Group findings by source so they map to Trivy's per-Target Results entries.
    by_source: dict[str, list[dict]] = {}
    for f in confirmed + inferred:
        # Take the matching package's source from the original detected_packages.
        # Fall back to the finding's own source (set by some parsers) or empty.
        pkg_name = (f.get("package_name") or "").lower()
        source = f.get("X-source") or ""
        if not source:
            for p in detected_packages:
                if (p.get("name") or "").lower() == pkg_name:
                    source = p.get("source", "")
                    break
        by_source.setdefault(source or "unknown", []).append(f)

    # Build Results[]
    results: list[dict] = []
    for source, findings in sorted(by_source.items()):
        trivy_type = _trivy_type_for_source(source)
        results.append({
            "Target":            source or "unknown",
            "Class":             "lang-pkgs",
            "Type":              trivy_type,
            "Vulnerabilities":   [_vuln_record(f) for f in findings],
        })

    # Add a Packages list per Target (Trivy includes this even when no vulns).
    pkgs_by_source: dict[str, list[dict]] = {}
    for p in detected_packages:
        src = p.get("source", "unknown") or "unknown"
        entry = {
            "ID":      f'{p.get("name", "")}@{p.get("version", "")}',
            "Name":    p.get("name", ""),
            "Version": p.get("version", ""),
        }
        # Trivy uses Licenses as an array of strings
        lic = p.get("license") or ""
        if lic:
            entry["Licenses"] = [lic]
        pkgs_by_source.setdefault(src, []).append(entry)
    for r in results:
        r["Packages"] = pkgs_by_source.get(r["Target"], [])
    # Also emit a Result for any source that has packages but no vulns,
    # so consumers can see "this manifest was scanned and is clean."
    for src, pkgs in sorted(pkgs_by_source.items()):
        if any(r["Target"] == src for r in results):
            continue
        results.append({
            "Target":          src,
            "Class":           "lang-pkgs",
            "Type":            _trivy_type_for_source(src),
            "Packages":        pkgs,
            "Vulnerabilities": [],
        })

    # Tier-classification summary block (our extension)
    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
    for f in confirmed + inferred:
        s = (f.get("severity") or "UNKNOWN").upper()
        sev_counts[s] = sev_counts.get(s, 0) + 1

    x_tier_classification = {
        "Tier1Confirmed":   len(confirmed),
        "Tier2Inferred":    len(inferred),
        "Tier3Unversioned": len(unversioned),
        "BySeverity":       sev_counts,
        "ManualReview":     [
            {
                "PkgName":             d["package_name"],
                "Ecosystem":           d.get("ecosystem", "unknown"),
                "HistoricalCveCount":  d.get("historical_cve_count", 0),
                "HighestSeverityExample": d.get("highest_severity_cve"),
                "WhyNoVersion":        (d.get("inference") or {}).get("reasoning", ""),
            } for d in unversioned
        ],
    }

    # Host-package findings (Trivy doesn't have an equivalent concept)
    x_host_findings = []
    if host_findings:
        for h in host_findings:
            x_host_findings.append(_vuln_record(h))

    report: dict[str, Any] = {
        "SchemaVersion": schema_version,
        "CreatedAt":     datetime.now(timezone.utc).isoformat(),
        "ArtifactName":  project_path,
        "ArtifactType":  "filesystem",
        "Results":       results,
        "X-TierClassification": x_tier_classification,
    }
    if host_meta:
        report["X-HostPackage"] = {
            "Name":     host_meta.get("name", ""),
            "Version":  host_meta.get("version", ""),
            "Findings": x_host_findings,
        }

    return report


def dumps(report: dict, indent: int | None = 2) -> str:
    return json.dumps(report, indent=indent, default=str)
