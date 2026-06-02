"""
source_snippets.py
------------------
Collect short source-code excerpts that show how a detected package is used.

Used by the Tier-2 path: the SLM is asked to infer a package's version from
its actual usage patterns. To do that defensibly, we feed it a handful of
real code snippets that import and exercise the package.

Public API:
    collect_snippets(project_dir, package_name, ecosystem,
                     import_name_hints=None,
                     max_snippets=3, lines_per_snippet=80) -> list[dict]

Each returned dict has:
    file:         path relative to project_dir
    start_line:   1-based line number where the snippet begins
    end_line:     1-based line number where the snippet ends
    text:         the snippet body
"""

from __future__ import annotations

import os
import re
from typing import Iterable

# Names of folders to skip while walking the project tree
_SKIP_DIRS = {".venv", "venv", "env", ".env", ".git", "__pycache__",
              "node_modules", ".tox", ".eggs", "build", "dist", ".mypy_cache",
              ".pytest_cache", ".chroma_store", ".model_cache"}

# A few well-known PyPI-name → import-name aliases. Not exhaustive; the caller
# is expected to pass `import_name_hints` when the package dict already has an
# `import_name` field (most packages from scan_python_imports do).
_PYPI_TO_IMPORT = {
    "pyyaml": "yaml",
    "pillow": "PIL",
    "scikit-learn": "sklearn",
    "scikit-image": "skimage",
    "opencv-python": "cv2",
    "beautifulsoup4": "bs4",
    "pycryptodome": "Crypto",
    "pyopenssl": "OpenSSL",
    "python-dateutil": "dateutil",
    "python-dotenv": "dotenv",
    "python-magic": "magic",
    "python-jose": "jose",
    "pyjwt": "jwt",
    "mysqlclient": "MySQLdb",
    "psycopg2-binary": "psycopg2",
    "pyserial": "serial",
}


def _candidate_import_names(package_name: str, import_name_hints: Iterable[str] | None) -> list[str]:
    """Compute the set of plausible import names to grep for, in priority order."""
    names: list[str] = []
    if import_name_hints:
        for h in import_name_hints:
            if h and h not in names:
                names.append(h)

    pkg_lower = package_name.lower()
    alias = _PYPI_TO_IMPORT.get(pkg_lower)
    if alias and alias not in names:
        names.append(alias)

    # Default: the PyPI name itself, lowercased, with hyphens→underscores
    fallback = pkg_lower.replace("-", "_")
    if fallback not in names:
        names.append(fallback)
    if pkg_lower not in names:
        names.append(pkg_lower)
    return names


def _python_import_regex(import_name: str) -> re.Pattern:
    """Match `import X`, `import X.Y`, `import X as Z`, `from X import ...`."""
    return re.compile(
        rf"^\s*(?:import\s+{re.escape(import_name)}\b|"
        rf"from\s+{re.escape(import_name)}\b)",
        re.MULTILINE,
    )


def _js_import_regex(import_name: str) -> re.Pattern:
    """Match require('X'), require("X"), and ES-module imports of X."""
    esc = re.escape(import_name)
    return re.compile(
        rf"""require\s*\(\s*['"]{esc}(?:/[^'"]*)?['"]\s*\)|"""
        rf"""import\s+[^'"]*?\s+from\s+['"]{esc}(?:/[^'"]*)?['"]""",
        re.MULTILINE,
    )


def _iter_project_files(project_dir: str, exts: tuple[str, ...]) -> Iterable[str]:
    for root, dirs, files in os.walk(project_dir):
        dirs[:] = [d for d in dirs if d not in _SKIP_DIRS]
        for f in files:
            if f.endswith(exts):
                yield os.path.join(root, f)


def _slice_snippet(text: str, hit_pos: int, lines_per_snippet: int) -> tuple[int, int, str]:
    """Given a match offset in *text*, return (start_line, end_line, body)."""
    # Find the line number of the hit (1-based)
    line_start_pos = text.rfind("\n", 0, hit_pos) + 1
    start_line = text.count("\n", 0, line_start_pos) + 1

    # Walk forward lines_per_snippet lines
    lines = text.splitlines()
    end_line = min(start_line + lines_per_snippet - 1, len(lines))
    body = "\n".join(lines[start_line - 1: end_line])
    return start_line, end_line, body


def collect_snippets(
    project_dir: str,
    package_name: str,
    ecosystem: str,
    import_name_hints: Iterable[str] | None = None,
    max_snippets: int = 3,
    lines_per_snippet: int = 80,
) -> list[dict]:
    """Return up to *max_snippets* snippets of source code where *package_name*
    is imported or used.

    Searches multiple plausible import-name spellings for the package
    (e.g. PyYAML → yaml). Falls back to the package name itself if no
    explicit import-name hint is supplied.
    """
    if ecosystem not in {"python", "javascript"}:
        return []

    exts = (".py",) if ecosystem == "python" else (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")
    candidates = _candidate_import_names(package_name, import_name_hints)
    snippets: list[dict] = []

    for path in _iter_project_files(project_dir, exts):
        if len(snippets) >= max_snippets:
            break

        try:
            text = open(path, encoding="utf-8", errors="replace").read()
        except OSError:
            continue

        for name in candidates:
            regex = _python_import_regex(name) if ecosystem == "python" else _js_import_regex(name)
            m = regex.search(text)
            if not m:
                continue
            start_line, end_line, body = _slice_snippet(text, m.start(), lines_per_snippet)
            rel = os.path.relpath(path, project_dir)
            snippets.append({
                "file":       rel,
                "start_line": start_line,
                "end_line":   end_line,
                "text":       body,
            })
            break  # one snippet per file is enough

    return snippets
