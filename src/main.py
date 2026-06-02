"""
main.py
-------
CLI entrypoint for the offline SCA detection scanner.

Pipeline (detection only — no RAG, no SLM threat-modeling prose):
  1. Dependency extraction (multi-strategy)
  2. Three-tier vulnerability classification:
       Tier 1 CONFIRMED   — exact (pkg, version) match
       Tier 2 INFERRED    — SLM inferred version from source-code patterns
       Tier 3 UNVERSIONED — no version + no SLM inference → manual review
  3. Host-package CVE scan (cve_index.json descriptions match host name+version)
  4. Severity enrichment from cve_index.json
  5. Save Markdown report

Usage:
    python src/main.py --path <project_dir> [--model <ollama_model>] [--output <report.md>]
"""

import os
import sys

import click

# Make sure src/ is importable when run from project root
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.dependency_parser import extract_dependencies, extract_host_package
from src.tier_classifier   import classify as classify_tiers
from src.cve_index_lookup  import (
    enrich_finding,
    find_cves_mentioning,
)
from src.slm_analyzer      import build_report
from src.json_exporter     import build_report_json, dumps as json_dumps
from src.sbom_exporter     import build_cyclonedx, dumps as sbom_dumps
from src.sarif_exporter    import build_sarif, dumps as sarif_dumps
from src.spdx_exporter     import build_spdx, dumps as spdx_dumps
from src.result_filter     import filter_findings, load_ignore_file, load_vex_suppressions
from src.sbom_input        import load_sbom, detect_sbom_format


def _banner():
    click.secho("+======================================================+", fg="cyan", bold=True)
    click.secho("|     OFFLINE SCA DETECTION  —  3-tier + host scan     |", fg="cyan", bold=True)
    click.secho("+======================================================+", fg="cyan", bold=True)


def _section(title: str):
    click.secho(f"\n-- {title} {'-' * max(0, 50 - len(title))}", fg="blue", bold=True)


@click.command()
@click.option("--path",   "-p", default=".",                  help="Target project directory to scan.")
@click.option("--model",  "-m", default="qwen2.5:1.5b",       help="Local Ollama model for Tier 2 version inference + import-name fallback.")
@click.option("--output", "-o", default="security_report.md", help="Output path for the report.")
@click.option("--format", "-f", "out_format",
              type=click.Choice(["md", "json", "cyclonedx", "sarif", "spdx"]), default=None,
              help="Output format. Auto-detected from --output extension when omitted: "
                   ".json → json, .sarif → sarif, .spdx.json → spdx, .cdx.json → cyclonedx, else md.")
@click.option("--severity", default=None,
              help="Comma-separated severity allowlist (e.g. HIGH,CRITICAL). "
                   "Filters Tier 1/2/host findings. Tier 3 (manual review) is "
                   "unaffected since it has no per-finding severity. "
                   "Matches Trivy's --severity behavior.")
@click.option("--ignore-unfixed", is_flag=True,
              help="Drop findings without a known fix version. Trivy-compatible.")
@click.option("--vex", multiple=True,
              help="Path to a VEX document (OpenVEX or CycloneDX VEX). "
                   "Findings with status not_affected / fixed / resolved are "
                   "suppressed. Repeatable.")
@click.option("--sbom-input", default=None, type=click.Path(),
              help="Scan an existing SBOM (CycloneDX or SPDX JSON) instead of "
                   "walking a project directory. Format auto-detected.")
@click.option("--tier1-only", is_flag=True,
              help="Emit only Tier 1 CONFIRMED findings (exact pkg+version "
                   "matches). Disables the Tier 2 SLM version inference and "
                   "the Tier 3 unversioned manual-review section. Useful for "
                   "CI gates and apples-to-apples comparison with Trivy.")
def main(path, model, output, out_format, severity, ignore_unfixed, vex, sbom_input, tier1_only):
    """
    Offline SCA detection: identifies vulnerable Python/Node.js dependencies
    and host-package CVEs without any internet access.
    """
    _banner()

    # ── 1. Dependency Extraction ─────────────────────────────────────
    sbom_loaded_host = None
    if sbom_input:
        _section("Dependency Extraction (from SBOM)")
        target_path = os.path.abspath(sbom_input)
        sbom = load_sbom(target_path)
        if not sbom.get("format"):
            click.secho(f"  Error: '{target_path}' is not a recognized SBOM format", fg="red", err=True)
            sys.exit(1)
        packages = sbom["detected_packages"]
        sbom_loaded_host = sbom.get("host_meta")
        click.secho(f"  Loaded {len(packages)} packages from {sbom['format']} SBOM", fg="green")
    else:
        _section("Dependency Extraction")
        target_path = os.path.abspath(path)

        if not os.path.exists(target_path):
            click.secho(f"  Error: path '{target_path}' does not exist.", fg="red", err=True)
            sys.exit(1)

        click.secho(f"  Scanning: {target_path}", fg="yellow")
        packages = extract_dependencies(target_path)

    if not packages:
        click.secho(
            "  No Python/Node.js packages detected.\n"
            "  Ensure dependencies (requirements.txt, package.json) exist.",
            fg="yellow", bold=True
        )
        sys.exit(0)

    click.secho(f"  Found {len(packages)} package(s):", fg="green")
    for pkg in packages:
        click.echo(f"    {pkg['name']:30s} {pkg['version']:15s} [{pkg['type']}]  ({pkg['source']})")

    # ── 2. Three-tier vulnerability classification ────────────────────
    _section("Vulnerability Classification (3-tier)")
    tier_findings = classify_tiers(
        packages    = packages,
        project_dir = target_path,
        db_path     = "",                # legacy parameter, no longer used
        model_name  = model,
        tier1_only  = tier1_only,
    )
    confirmed   = tier_findings["confirmed"]
    inferred    = tier_findings["inferred"]
    unversioned = tier_findings["unversioned"]

    n_conf_pkgs = len({c["package_name"] for c in confirmed})
    n_inf_pkgs  = len({c["package_name"] for c in inferred})
    click.secho(f"  Tier 1 CONFIRMED  : {len(confirmed)} CVEs across {n_conf_pkgs} pkg(s)", fg="red"    if confirmed   else "green")
    click.secho(f"  Tier 2 INFERRED   : {len(inferred)} CVEs across {n_inf_pkgs} pkg(s)",  fg="yellow" if inferred    else "green")
    click.secho(f"  Tier 3 UNVERSIONED: {len(unversioned)} pkg(s) need manual review",     fg="cyan"   if unversioned else "green")

    # Backfill UNKNOWN/0.0 severity from cve_index.json where possible.
    for r in confirmed:
        enrich_finding(r)
    for r in inferred:
        enrich_finding(r)

    if confirmed or inferred:
        _print_vulnerability_table(confirmed, inferred)
    else:
        click.secho("  No individual CVEs matched.", fg="green")

    if unversioned:
        _print_unversioned_section(unversioned)

    # ── 3. Host-package scan ──────────────────────────────────────────
    if sbom_loaded_host:
        host = sbom_loaded_host
    elif sbom_input:
        host = None
    else:
        host = extract_host_package(target_path)
    host_findings: list[dict] = []
    if host:
        _section(f"Host Package CVEs ({host['name']}@{host['version']})")
        host_findings = find_cves_mentioning(host["name"], host["version"])
        for h in host_findings:
            h["package_name"]      = host["name"]
            h["installed_version"] = host["version"]
            h["tier"]              = "HOST"
            h["operator"]          = "<"
            h["version"]           = (h.get("fix_versions") or [""])[0]
            h["VulnerabilityID"]   = h["cve_id"]
        if host_findings:
            click.secho(
                f"  Found {len(host_findings)} CVE(s) against {host['name']}@{host['version']}",
                fg="red",
            )
            _print_host_findings(host_findings)
        else:
            click.secho(
                f"  No host-package CVEs found for {host['name']}@{host['version']}.",
                fg="green",
            )
    else:
        click.secho(
            "  (No host package manifest found — skipping host-package scan.)",
            fg="yellow",
        )

    # ── Unified post-processing: severity + --ignore-unfixed + .athrvignore + VEX
    allowed_sev = (
        {s.strip().upper() for s in severity.split(",") if s.strip()}
        if severity else None
    )
    suppressed_from_file = load_ignore_file(target_path)
    suppressed_from_vex  = load_vex_suppressions(vex or [])
    suppressed = suppressed_from_file | suppressed_from_vex

    if allowed_sev or ignore_unfixed or suppressed:
        before = len(confirmed) + len(inferred) + len(host_findings)
        confirmed     = filter_findings(confirmed,     severities=allowed_sev,
                                        ignore_unfixed=ignore_unfixed,
                                        suppressed_cves=suppressed)
        inferred      = filter_findings(inferred,      severities=allowed_sev,
                                        ignore_unfixed=ignore_unfixed,
                                        suppressed_cves=suppressed)
        host_findings = filter_findings(host_findings, severities=allowed_sev,
                                        ignore_unfixed=ignore_unfixed,
                                        suppressed_cves=suppressed)
        after = len(confirmed) + len(inferred) + len(host_findings)
        bits = []
        if allowed_sev:           bits.append(f"severity={','.join(sorted(allowed_sev))}")
        if ignore_unfixed:        bits.append("ignore-unfixed")
        if suppressed_from_file:  bits.append(f"{len(suppressed_from_file)} from .athrvignore")
        if suppressed_from_vex:   bits.append(f"{len(suppressed_from_vex)} from VEX")
        click.secho(f"  filter ({' + '.join(bits)}): kept {after}/{before} findings", fg="yellow")
        tier_findings["confirmed"] = confirmed
        tier_findings["inferred"]  = inferred

    # ── Coverage stats by manifest source ────────────────────────────
    src_counts: dict[str, int] = {}
    for p in packages:
        s = p.get("source") or "unknown"
        src_counts[s] = src_counts.get(s, 0) + 1
    _section("Coverage by source")
    for src, cnt in sorted(src_counts.items(), key=lambda x: -x[1]):
        click.echo(f"  {cnt:>4d} packages from {src}")

    # ── 4. Build + save the report ────────────────────────────────────
    tier_findings["host"]       = host_findings
    tier_findings["host_meta"]  = host
    tier_findings["coverage"]   = src_counts

    # Decide format: explicit --format wins, otherwise infer from extension.
    lo = output.lower()
    if out_format:
        fmt = out_format
    elif lo.endswith(".cdx.json") or lo.endswith(".cyclonedx.json"):
        fmt = "cyclonedx"
    elif lo.endswith(".spdx.json"):
        fmt = "spdx"
    elif lo.endswith(".sarif") or lo.endswith(".sarif.json"):
        fmt = "sarif"
    elif lo.endswith(".json"):
        fmt = "json"
    else:
        fmt = "md"

    _section(f"Report ({fmt})")
    if fmt == "cyclonedx":
        report = sbom_dumps(build_cyclonedx(
            project_path      = target_path,
            detected_packages = packages,
            tier_findings     = tier_findings,
        ))
    elif fmt == "spdx":
        report = spdx_dumps(build_spdx(
            project_path      = target_path,
            detected_packages = packages,
            tier_findings     = tier_findings,
        ))
    elif fmt == "sarif":
        report = sarif_dumps(build_sarif(
            project_path      = target_path,
            detected_packages = packages,
            tier_findings     = tier_findings,
        ))
    elif fmt == "json":
        report = json_dumps(build_report_json(
            project_path      = target_path,
            detected_packages = packages,
            tier_findings     = tier_findings,
        ))
    else:
        report = build_report(
            detected_packages = packages,
            tier_findings     = tier_findings,
        )
    output_path = os.path.abspath(output)
    try:
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(report)
        click.secho(f"  Report saved -> {output_path}", fg="green", bold=True)
    except Exception as e:
        click.secho(f"  Error saving report: {e}", fg="red", err=True)

    # ── Summary ──────────────────────────────────────────────────────
    click.secho("\n+======================================================+", fg="cyan", bold=True)
    if confirmed or inferred or host_findings:
        click.secho("|  *  ACTION REQUIRED: vulnerabilities detected.       |", fg="red", bold=True)
    else:
        click.secho("|  *  No vulnerabilities detected.                     |", fg="green", bold=True)
    click.secho("+======================================================+", fg="cyan", bold=True)


def _severity_color(severity: str) -> str:
    s = (severity or "").upper()
    if s == "CRITICAL":  return "bright_magenta"
    if s == "HIGH":      return "red"
    if s == "MEDIUM":    return "yellow"
    if s == "LOW":       return "green"
    return "white"


def _print_vulnerability_table(confirmed: list[dict], inferred: list[dict] | None = None):
    """Rich terminal table grouped by library, with a Tier column distinguishing
    Tier 1 (CONFIRMED — exact match) from Tier 2 (INFERRED — SLM inferred version)."""
    from rich.console import Console
    from rich.table import Table
    from rich.text import Text

    inferred = inferred or []
    all_cves = list(confirmed) + list(inferred)
    console = Console()

    # Severity summary
    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
    for c in all_cves:
        sev = (c.get("severity") or "UNKNOWN").upper()
        if sev in severity_counts:
            severity_counts[sev] += 1
        else:
            severity_counts["UNKNOWN"] += 1

    total = len(all_cves)
    summary = Text(f"\n  Total: {total}", style="bold white")
    summary.append(f"  (Tier 1: {len(confirmed)}  Tier 2: {len(inferred)})", style="dim white")
    summary.append("  (")
    parts = [(f"{sev}: {severity_counts[sev]}", _severity_color(sev))
             for sev in ["UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"]]
    for i, (text, color) in enumerate(parts):
        summary.append(text, style=color)
        if i < len(parts) - 1:
            summary.append(", ")
    summary.append(")")
    console.print(summary)
    console.print()

    table = Table(show_header=True, header_style="bold cyan", border_style="dim",
                  pad_edge=True, expand=False)
    table.add_column("Tier",          style="bold",       min_width=10)
    table.add_column("Library",       style="bold white", min_width=12)
    table.add_column("Vulnerability", style="white",      min_width=16)
    table.add_column("Severity",                          min_width=8)
    table.add_column("Version",       style="white",      min_width=10)
    table.add_column("Fixed",         style="green",      min_width=8)
    table.add_column("Title",         style="dim white",  max_width=50, no_wrap=True)

    from collections import OrderedDict
    grouped: "OrderedDict[str, list[dict]]" = OrderedDict()
    for c in all_cves:
        grouped.setdefault(c["package_name"], []).append(c)

    for pkg_name, cves in grouped.items():
        cves.sort(key=lambda x: 0 if x.get("tier") == "CONFIRMED" else 1)
        for i, c in enumerate(cves):
            lib_cell = pkg_name if i == 0 else ""
            tier = c.get("tier", "CONFIRMED")
            tier_text = Text("CONFIRMED", style="bold red") if tier == "CONFIRMED" else Text("INFERRED", style="bold yellow")
            sev = (c.get("severity") or "UNKNOWN").upper()
            sev_text = Text(sev, style=_severity_color(sev))
            installed = c.get("installed_version", "unknown")

            operator     = c.get("operator", "")
            affected_ver = c.get("version", c.get("affected_version", ""))
            if operator == "<" and affected_ver:    fixed = affected_ver
            elif operator == "<=" and affected_ver: fixed = f">{affected_ver}"
            elif operator == ">=" and affected_ver: fixed = f"all <{affected_ver}"
            else:                                    fixed = "-"

            desc = c.get("description", "")
            title = desc.split("\n")[0][:55] if desc else "-"
            if len(desc) > 55:
                title += "..."

            cve_id = c.get("cve_id") or c.get("VulnerabilityID", "?")
            table.add_row(tier_text, lib_cell, cve_id, sev_text, installed, fixed, title)
        table.add_section()

    console.print(table)

    # Tier 2 rationale per package
    seen_inferred_pkgs: set[str] = set()
    for c in inferred:
        pkg = c["package_name"]
        if pkg in seen_inferred_pkgs:
            continue
        seen_inferred_pkgs.add(pkg)
        reasoning  = c.get("inference_reasoning", "")
        confidence = c.get("inference_confidence", "?")
        version    = c.get("inferred_version", "?")
        console.print(
            Text(f"  [Tier 2] {pkg} ~ {version}  ({confidence} confidence): ", style="yellow") +
            Text(reasoning or "(no reasoning provided)", style="dim white")
        )


def _print_host_findings(host_findings: list[dict]):
    """Render the Host Package CVE table — vulnerabilities found in the project
    itself, discovered via cve_index.json description matching."""
    from rich.console import Console
    from rich.table import Table
    from rich.text import Text

    console = Console()
    console.print()
    console.print(Text("Host Package — Direct CVEs Against This Project", style="bold red underline"))
    console.print(Text(
        "  Vulnerabilities affecting the project's own published version, "
        "found by searching cve_index.json descriptions for the host name + version.",
        style="dim",
    ))
    table = Table(show_header=True, header_style="bold cyan", border_style="dim",
                  pad_edge=True, expand=False)
    table.add_column("Vulnerability",  style="white",      min_width=18)
    table.add_column("Severity",                           min_width=8)
    table.add_column("CVSS",                               min_width=5)
    table.add_column("Installed",      style="white",      min_width=10)
    table.add_column("Fix versions",   style="green",      min_width=14)
    table.add_column("Why affected",   style="dim white",  max_width=40, no_wrap=True)

    for h in host_findings:
        sev = h.get("severity", "UNKNOWN")
        sev_text = Text(sev, style=_severity_color(sev))
        fix_versions = ", ".join(h.get("fix_versions") or [])
        table.add_row(
            h["cve_id"],
            sev_text,
            str(h.get("cvss_score", "")),
            h["installed_version"],
            fix_versions,
            h.get("why_affected", "")[:60],
        )
    console.print(table)


def _print_unversioned_section(detections: list[dict]):
    """Tier 3 — packages with no resolvable version. Count + one example only."""
    from rich.console import Console
    from rich.table import Table
    from rich.text import Text

    console = Console()
    console.print()
    console.print(Text("Unversioned Detections — Manual Review Required", style="bold cyan underline"))
    console.print(Text(
        "  Package detected but version could not be resolved. Historical CVE "
        "counts are shown for context only — these are NOT confirmed vulnerabilities.",
        style="dim"
    ))

    table = Table(show_header=True, header_style="bold cyan", border_style="dim",
                  pad_edge=True, expand=False)
    table.add_column("Library",          style="bold white", min_width=14)
    table.add_column("Ecosystem",        style="white",      min_width=8)
    table.add_column("Historical CVEs",  style="yellow",     min_width=8, justify="right")
    table.add_column("Highest example",  style="white",      min_width=18)
    table.add_column("Sev",                                  min_width=10)
    table.add_column("Why no version?",  style="dim white",  max_width=50, no_wrap=True)

    for d in detections:
        example = d.get("highest_severity_cve") or {}
        ex_id  = example.get("cve_id", "—")
        ex_sev = (example.get("severity") or "UNKNOWN").upper() if example else "—"
        sev_text = Text(ex_sev, style=_severity_color(ex_sev)) if example else Text("—", style="dim")
        reasoning = (d.get("inference") or {}).get("reasoning", "")
        table.add_row(
            d["package_name"],
            d.get("ecosystem", "?"),
            str(d.get("historical_cve_count", 0)),
            ex_id,
            sev_text,
            (reasoning or "(no SLM inference)")[:60],
        )

    console.print(table)


if __name__ == "__main__":
    main()
