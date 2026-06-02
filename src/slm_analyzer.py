"""
slm_analyzer.py
---------------
Narrow SLM-helper module. The SLM (Ollama, qwen2.5:1.5b by default) is used
for *detection assistance* only:

  1. infer_version_from_source — Tier 2 version inference for unversioned
     packages (strict no-guessing prompt).
  2. resolve_package_via_slm   — fallback for import-name → PyPI-name when
     the hand-curated map has no entry.

No threat-modeling / exploit-writeup / RAG-enriched prose generation. The
report is produced deterministically by `build_report` below.
"""

import json
import re

import ollama

# Lazy-loaded changelog RAG retriever
_changelog_rag = None


def _get_changelog_rag():
    """Lazily load the changelog RAG retriever (avoids import-time ChromaDB load)."""
    global _changelog_rag
    if _changelog_rag is None:
        try:
            from src.changelog_rag import ChangelogRAG
            _changelog_rag = ChangelogRAG()
        except Exception:
            _changelog_rag = False  # sentinel: tried and failed
    return _changelog_rag if _changelog_rag is not False else None


# ---------------------------------------------------------------------------
# Ollama connectivity
# ---------------------------------------------------------------------------

def check_ollama_status() -> bool:
    """Returns True if the local Ollama server is reachable."""
    try:
        ollama.list()
        return True
    except Exception:
        return False


def check_model_available(model_name: str) -> bool:
    """Checks whether the requested model is already pulled in Ollama."""
    try:
        models = ollama.list()
        available = [m.model for m in models.models]
        for avail in available:
            if model_name in avail or avail.startswith(model_name.split(":")[0]):
                return True
        return False
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Tier 2 — SLM version inference from source-code patterns
# ---------------------------------------------------------------------------

_INFER_VERSION_SYSTEM_PROMPT = """You are a strict Python/JavaScript API archaeologist.

Given a package name and short source snippets that USE that package, infer
what version of the package the API patterns are consistent with.

YOU MUST FOLLOW THESE RULES:

1. You may emit a version or range ONLY when you can point to a specific API
   call, signature, attribute, or pattern in the provided code that constrains
   the version. Cite the line/pattern in your reasoning.
2. If the code is generic (basic imports, no version-specific API usage), or
   the API is unchanged across major versions, set "inferred_version" to null.
3. Do NOT guess from training memory. Do NOT default to "latest". Do NOT pick
   a version because it is popular. Only emit what the code actually evidences.
4. Confidence rubric:
   - "high"   = the API call shown exists ONLY in a specific version range
                (e.g. new class added in 2.0, method removed in 3.0).
   - "medium" = pattern is most common in a specific major version but may
                exist in others.
   - "low"    = weak signal; the inference is plausible but circumstantial.
   - "none"   = no version-discriminating evidence in the snippets.
5. Output EXACTLY one JSON object. No prose, no markdown fences.

Required JSON shape:
{
  "package":           "<package name as provided>",
  "inferred_version":  "<concrete version like 2.20.0> | <range like 2.x or <2.0 or >=3,<4> | null>",
  "confidence":        "high" | "medium" | "low" | "none",
  "reasoning":         "<one sentence citing the specific code evidence, or '' if none>"
}
"""


def infer_version_from_source(
    package_name: str,
    source_snippets: list[dict],
    ecosystem: str = "python",
    model_name: str = "qwen2.5:1.5b",
) -> dict:
    """Ask the local SLM to infer a version for *package_name* from source snippets,
    with strict no-guessing constraints.

    Returns dict with keys: package, inferred_version, confidence, reasoning.
    On Ollama unreachable / parse failure / missing model, returns a stub with
    confidence="none" and inferred_version=None.
    """
    stub = {
        "package":          package_name,
        "inferred_version": None,
        "confidence":       "none",
        "reasoning":        "",
    }

    if not check_ollama_status() or not check_model_available(model_name):
        stub["reasoning"] = "Ollama unreachable or model not available."
        return stub

    if not source_snippets:
        stub["reasoning"] = "No source snippets available — package detected but never used in code."
        return stub

    # Trim snippets to keep prompt size sane.
    snippet_block_parts = []
    for s in source_snippets[:3]:
        body = s["text"]
        if len(body) > 4000:
            body = body[:4000] + "\n  ...[truncated]"
        snippet_block_parts.append(
            f"# --- {s['file']} (lines {s['start_line']}-{s['end_line']}) ---\n{body}"
        )
    snippet_block = "\n\n".join(snippet_block_parts)

    # ── RAG: inject real changelog facts if available ──
    rag_context = ""
    rag = _get_changelog_rag()
    if rag and rag.available:
        rag_context = rag.get_version_context(
            package_name,
            code_snippet=snippet_block,
            top_k=8,
        )
        # Also try to get API diffs (most useful for pinpointing)
        api_diffs = rag.get_api_diff(package_name)
        if api_diffs:
            rag_context = rag_context + "\n" + api_diffs

    user_msg = (
        f"Package: {package_name}\n"
        f"Ecosystem: {ecosystem}\n\n"
    )
    if rag_context:
        user_msg += (
            f"Here are REAL changelog facts about {package_name} from official release notes.\n"
            f"Use these facts — NOT your training memory — to determine the version:\n\n"
            f"{rag_context}\n\n"
        )
    user_msg += (
        f"Source snippets exercising this package:\n\n{snippet_block}\n\n"
        f"What version (or version range) of `{package_name}` is this code consistent with?"
    )

    try:
        response = ollama.chat(
            model=model_name,
            messages=[
                {"role": "system", "content": _INFER_VERSION_SYSTEM_PROMPT},
                {"role": "user",   "content": user_msg},
            ],
            options={"temperature": 0.0},
        )
        text = response["message"]["content"].strip()
    except Exception as e:
        stub["reasoning"] = f"Ollama call failed: {e}"
        return stub

    if "```" in text:
        try:
            text = text.split("```", 2)[1]
            if text.startswith("json"):
                text = text[4:]
            text = text.strip()
        except IndexError:
            pass

    m = re.search(r"\{.*\}", text, re.DOTALL)
    if not m:
        stub["reasoning"] = "SLM did not return JSON."
        return stub

    try:
        parsed = json.loads(m.group(0))
    except json.JSONDecodeError:
        stub["reasoning"] = "SLM returned malformed JSON."
        return stub

    inferred = parsed.get("inferred_version")
    if isinstance(inferred, str):
        inferred_clean = inferred.strip()
        if inferred_clean.lower() in {"", "null", "none", "unknown", "latest", "any"}:
            inferred = None
        else:
            inferred = inferred_clean
    else:
        inferred = None

    confidence = parsed.get("confidence", "none")
    if confidence not in {"high", "medium", "low", "none"}:
        confidence = "none"

    if inferred is None:
        confidence = "none"

    return {
        "package":          str(parsed.get("package", package_name)),
        "inferred_version": inferred,
        "confidence":       confidence,
        "reasoning":        str(parsed.get("reasoning", ""))[:500],
    }


# ---------------------------------------------------------------------------
# Import-name → PyPI-name fallback for the static mapper
# ---------------------------------------------------------------------------

def resolve_package_via_slm(import_name: str, model_name: str = "qwen2.5:1.5b") -> dict | None:
    """Ask the SLM to map a Python import name to its PyPI package name."""
    if not check_ollama_status():
        return None

    try:
        prompt = (
            f"A Python project uses 'import {import_name}'. "
            f"1. What is the exact PyPI package name? "
            f"Reply ONLY with JSON: "
            f'{{"pypi_name": "..."}}'
        )
        response = ollama.chat(
            model=model_name,
            messages=[
                {"role": "system", "content": "You are a Python packaging expert. Reply with ONLY valid JSON."},
                {"role": "user",   "content": prompt},
            ],
            options={"temperature": 0.0},
        )
        text = response["message"]["content"].strip()
        if "```" in text:
            text = text.split("```")[1]
            if text.startswith("json"):
                text = text[4:]
            text = text.strip()
        result = json.loads(text)
        return {"pypi_name": result.get("pypi_name", import_name)}
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Deterministic Markdown report
# ---------------------------------------------------------------------------

def build_report(
    detected_packages: list[dict],
    tier_findings: dict,
) -> str:
    """Produce the Markdown SCA report from tier-classified findings.

    Sections rendered:
      1. Detected Dependencies (table)
      2. Tier 1 — CONFIRMED CVEs
      3. Tier 2 — INFERRED CVEs (with SLM rationale per finding)
      3b. Host Package CVEs (if a host package manifest was present)
      4. Unversioned Detections — Manual Review Required (count-only)
    """
    confirmed   = tier_findings.get("confirmed", []) or []
    inferred    = tier_findings.get("inferred", [])  or []
    unversioned = tier_findings.get("unversioned", []) or []
    host_findings = tier_findings.get("host", []) or []
    host_meta     = tier_findings.get("host_meta") or {}

    report = "# SCA Detection Report\n\n"

    # ── 1. Detected Dependencies ─────────────────────────────────
    report += "## 1. Detected Dependencies\n\n"
    # Show License column only if at least one package has license info
    show_license = any(p.get("license") for p in detected_packages)
    if show_license:
        report += "| Package | Version | Ecosystem | License | Source |\n"
        report += "|---------|---------|-----------|---------|--------|\n"
        for p in detected_packages:
            lic = (p.get("license") or "").replace("|", "/")[:40]
            report += f"| `{p['name']}` | `{p['version']}` | {p['type']} | {lic} | {p['source']} |\n"
    else:
        report += "| Package | Version | Ecosystem | Source |\n"
        report += "|---------|---------|-----------|--------|\n"
        for p in detected_packages:
            report += f"| `{p['name']}` | `{p['version']}` | {p['type']} | {p['source']} |\n"

    # ── 2. Tier 1 CONFIRMED ──────────────────────────────────────
    report += "\n## 2. Tier 1 — CONFIRMED Vulnerabilities\n"
    report += "_Exact (package, version) match against the local CVE database._\n\n"
    if not confirmed:
        report += "_No CONFIRMED CVEs._\n"
    else:
        for c in confirmed:
            cve_id = c.get("cve_id") or c.get("VulnerabilityID", "?")
            report += (
                f"\n### `{cve_id}` — {c['package_name']} @ {c['installed_version']}\n"
                f"- **Severity**: `{c.get('severity', '?')}` (CVSS `{c.get('cvss_score', '?')}`)\n"
                f"- **Affected range**: `{c.get('operator', '')} {c.get('version', '')}`\n"
                f"- **Description**: {c.get('description', '')}\n"
            )

    # ── 3. Tier 2 INFERRED ───────────────────────────────────────
    report += "\n## 3. Tier 2 — INFERRED Vulnerabilities\n"
    report += (
        "_The SLM inferred a version (or range) from source-code usage patterns. "
        "Each finding carries the rationale the SLM cited. Treat these as candidates "
        "requiring confirmation of the installed version._\n\n"
    )
    if not inferred:
        report += "_No INFERRED CVEs._\n"
    else:
        for c in inferred:
            cve_id = c.get("cve_id") or c.get("VulnerabilityID", "?")
            report += (
                f"\n### `{cve_id}` — {c['package_name']} ~ `{c.get('inferred_version', '?')}` "
                f"({c.get('inference_confidence', '?')} confidence)\n"
                f"- **Severity**: `{c.get('severity', '?')}` (CVSS `{c.get('cvss_score', '?')}`)\n"
                f"- **Affected range**: `{c.get('operator', '')} {c.get('version', '')}`\n"
                f"- **SLM rationale**: {c.get('inference_reasoning', '(none)')}\n"
                f"- **Description**: {c.get('description', '')}\n"
            )

    # ── 3b. Host Package CVEs ────────────────────────────────────
    if host_findings:
        host_label = (
            f"{host_meta.get('name', '?')}@{host_meta.get('version', '?')}"
            if host_meta else "this project"
        )
        report += f"\n## 3b. Host Package — Direct CVEs Against {host_label}\n"
        report += (
            "_Vulnerabilities affecting the project's own published version, "
            "discovered by searching `cve_index.json` descriptions for the host "
            "package name + a version range that includes the installed version._\n\n"
        )
        report += "| CVE | Severity | CVSS | Fix versions | Why affected |\n"
        report += "|-----|----------|------|--------------|---------------|\n"
        for h in host_findings:
            fix_versions = ", ".join(h.get("fix_versions") or [])
            report += (
                f"| `{h['cve_id']}` | {h.get('severity', '?')} | "
                f"{h.get('cvss_score', '')} | {fix_versions} | "
                f"{h.get('why_affected', '')} |\n"
            )
        report += "\n"
        for h in host_findings:
            report += (
                f"\n### `{h['cve_id']}` — {host_label}\n"
                f"- **Severity**: `{h.get('severity', '?')}` (CVSS `{h.get('cvss_score', '')}`)\n"
                f"- **Fix versions**: `{', '.join(h.get('fix_versions') or [])}`\n"
                f"- **Why affected**: {h.get('why_affected', '')}\n"
                f"- **Description**: {h.get('description', '')}\n"
            )

    # ── 4. Tier 3 UNVERSIONED ────────────────────────────────────
    report += "\n## 4. Unversioned Detections — Manual Review Required\n"
    report += (
        "_Package present, version could not be resolved (no manifest, no venv, no "
        "defensible SLM inference). Historical CVE counts are shown only for context; "
        "no per-CVE enumeration._\n\n"
    )
    if not unversioned:
        report += "_No unversioned detections._\n"
    else:
        report += "| Package | Ecosystem | Historical CVE count | Highest-severity example | SLM rationale |\n"
        report += "|---------|-----------|----------------------|--------------------------|---------------|\n"
        for d in unversioned:
            ex = d.get("highest_severity_cve") or {}
            ex_cell = (
                f"`{ex['cve_id']}` ({ex.get('severity', '?')}, CVSS {ex.get('cvss_score', '?')})"
                if ex else "—"
            )
            reason = (d.get("inference") or {}).get("reasoning", "") or "(none)"
            report += (
                f"| `{d['package_name']}` | {d['ecosystem']} | {d['historical_cve_count']} "
                f"| {ex_cell} | {reason} |\n"
            )

    report += """

---
## Next Steps
1. Patch Tier 1 (CONFIRMED) findings first — they are exact matches.
2. Confirm the actual installed version of each Tier 2 (INFERRED) package and re-run; if confirmed, treat as Tier 1.
3. Resolve Tier 3 by adding a lockfile, running `pip freeze`, or scanning a venv so the next run can produce exact matches.
"""
    return report
