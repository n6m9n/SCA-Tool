"""
build_training_data.py
----------------------
Builds a fine-tuning dataset for SLM version inference.

Strategy:
    1. For each (package, version) pair, download source from PyPI
    2. Extract .py files that import the package
    3. Slice snippets around import sites
    4. Create training JSONL: {prompt, completion} pairs

Output: data/training_pairs.jsonl
    Each line:
    {
      "prompt": "Package: flask\nEcosystem: python\n\nSource snippets:\n# --- app.py (lines 1-40) ---\nfrom flask import Flask\n...",
      "completion": "{\"package\": \"flask\", \"inferred_version\": \"0.12.4\", \"confidence\": \"high\", \"reasoning\": \"Uses app.config.from_mapping() which was added in 0.12\"}"
    }

Usage:
    python scripts/build_training_data.py                    # build full dataset
    python scripts/build_training_data.py --max-packages 10  # small test run
    python scripts/build_training_data.py --dry-run           # show what would be downloaded
"""
from __future__ import annotations

import argparse
import ast
import io
import json
import os
import re
import shutil
import sys
import tarfile
import tempfile
import time
import zipfile
from collections import defaultdict
from typing import Iterable

import urllib.request
import urllib.error

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.path.join(ROOT, "data")
CACHE_DIR = os.path.join(DATA_DIR, "training_cache")

# ──────────────────────────────────────────────────────────
# Top Python packages + historical versions to download
# Each entry: (pypi_name, import_name, [versions])
# We pick 3-6 versions spread across the package's history
# ──────────────────────────────────────────────────────────

PACKAGES = [
    # Web frameworks
    ("flask", "flask", ["0.10.1", "0.12.4", "1.0.2", "1.1.4", "2.0.3", "2.2.5", "3.0.3"]),
    ("django", "django", ["1.11.29", "2.0.13", "2.2.28", "3.0.14", "3.2.25", "4.0.10", "4.2.16", "5.0.9"]),
    ("fastapi", "fastapi", ["0.63.0", "0.68.2", "0.78.0", "0.95.2", "0.100.1", "0.110.3"]),
    ("tornado", "tornado", ["4.5.3", "5.1.1", "6.1", "6.3.3", "6.4.2"]),
    ("starlette", "starlette", ["0.13.8", "0.14.2", "0.20.4", "0.27.0", "0.36.3"]),

    # HTTP / networking
    ("requests", "requests", ["2.10.0", "2.18.4", "2.20.1", "2.25.1", "2.28.2", "2.31.0", "2.32.3"]),
    ("urllib3", "urllib3", ["1.22", "1.24.3", "1.25.11", "1.26.18", "2.0.7", "2.2.3"]),
    ("httpx", "httpx", ["0.18.2", "0.23.3", "0.24.1", "0.27.2"]),
    ("aiohttp", "aiohttp", ["3.6.3", "3.7.4", "3.8.6", "3.9.5", "3.10.11"]),

    # Templating / markup
    ("Jinja2", "jinja2", ["2.8.1", "2.10.3", "2.11.3", "3.0.3", "3.1.4"]),
    ("MarkupSafe", "markupsafe", ["1.0", "1.1.1", "2.0.1", "2.1.5"]),
    ("Werkzeug", "werkzeug", ["0.14.1", "0.16.1", "1.0.1", "2.0.3", "2.2.3", "2.3.8", "3.0.6"]),

    # Data / serialization
    ("pyyaml", "yaml", ["3.13", "5.1.2", "5.4.1", "6.0.1", "6.0.2"]),
    ("pydantic", "pydantic", ["1.8.2", "1.10.18", "2.0.3", "2.5.3", "2.9.2"]),

    # Security / crypto
    ("cryptography", "cryptography", ["2.7", "3.4.8", "38.0.4", "41.0.7", "42.0.8", "43.0.3"]),
    ("PyJWT", "jwt", ["1.7.1", "2.1.0", "2.4.0", "2.8.0", "2.10.1"]),

    # Database
    ("SQLAlchemy", "sqlalchemy", ["1.2.19", "1.3.24", "1.4.52", "2.0.36"]),

    # CLI / utils
    ("click", "click", ["5.1", "6.7", "7.1.2", "8.0.4", "8.1.7"]),
    ("rich", "rich", ["10.16.2", "12.6.0", "13.3.5", "13.7.1", "13.9.4"]),

    # Image processing
    ("Pillow", "PIL", ["6.2.2", "7.2.0", "8.4.0", "9.5.0", "10.4.0"]),

    # Async
    ("celery", "celery", ["4.4.7", "5.1.2", "5.2.7", "5.3.6", "5.4.0"]),

    # Data science (lighter ones)
    ("pandas", "pandas", ["0.25.3", "1.1.5", "1.3.5", "1.5.3", "2.0.3", "2.1.4", "2.2.3"]),
    ("numpy", "numpy", ["1.16.6", "1.19.5", "1.21.6", "1.24.4", "1.26.4", "2.0.2", "2.1.3"]),

    # Testing
    ("pytest", "pytest", ["4.6.11", "5.4.3", "6.2.5", "7.2.2", "7.4.4", "8.3.4"]),

    # Linting / code quality
    ("black", "black", ["20.8b1", "22.3.0", "23.3.0", "23.12.1", "24.10.0"]),

    # Scraping
    ("beautifulsoup4", "bs4", ["4.7.1", "4.9.3", "4.11.2", "4.12.3"]),
    ("scrapy", "scrapy", ["1.6.0", "2.0.1", "2.5.1", "2.8.0", "2.11.2"]),

    # Misc
    ("paramiko", "paramiko", ["2.4.3", "2.7.2", "2.12.0", "3.1.0", "3.5.0"]),
    ("gunicorn", "gunicorn", ["19.9.0", "20.1.0", "21.2.0", "22.0.0", "23.0.0"]),
]

# ──────────────────────────────────────────────────────────
# PyPI helpers
# ──────────────────────────────────────────────────────────

def _pypi_sdist_url(package: str, version: str) -> str | None:
    """Get the source distribution (.tar.gz) URL from PyPI JSON API."""
    url = f"https://pypi.org/pypi/{package}/{version}/json"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "athrv-training/1.0"})
        with urllib.request.urlopen(req, timeout=30) as resp:
            data = json.loads(resp.read())
    except (urllib.error.HTTPError, urllib.error.URLError) as e:
        print(f"  [SKIP] {package}=={version}: {e}", file=sys.stderr)
        return None

    # Prefer .tar.gz sdist, fall back to .zip
    for f in data.get("urls", []):
        if f["packagetype"] == "sdist":
            return f["url"]
    return None


def _download_and_extract(url: str, dest: str) -> bool:
    """Download archive and extract to dest directory."""
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "athrv-training/1.0"})
        with urllib.request.urlopen(req, timeout=120) as resp:
            archive_bytes = resp.read()
    except Exception as e:
        print(f"  [FAIL] download: {e}", file=sys.stderr)
        return False

    os.makedirs(dest, exist_ok=True)

    if url.endswith(".tar.gz") or url.endswith(".tgz"):
        try:
            with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:gz") as tf:
                tf.extractall(dest, filter="data")
            return True
        except Exception as e:
            print(f"  [FAIL] tar extract: {e}", file=sys.stderr)
            return False
    elif url.endswith(".zip"):
        try:
            with zipfile.ZipFile(io.BytesIO(archive_bytes)) as zf:
                zf.extractall(dest)
            return True
        except Exception as e:
            print(f"  [FAIL] zip extract: {e}", file=sys.stderr)
            return False
    return False


# ──────────────────────────────────────────────────────────
# Snippet extraction
# ──────────────────────────────────────────────────────────

SKIP_DIRS = {".git", "__pycache__", ".tox", "node_modules", ".eggs",
             "build", "dist", ".mypy_cache", ".pytest_cache", "venv", ".venv"}


def _find_py_files(root: str) -> list[str]:
    """Walk directory tree and return all .py files."""
    py_files = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for f in filenames:
            if f.endswith(".py"):
                py_files.append(os.path.join(dirpath, f))
    return py_files


def _file_imports_package(filepath: str, import_name: str) -> list[int]:
    """Return line numbers where the file imports the given package.
    Uses AST for accuracy, falls back to regex."""
    try:
        with open(filepath, encoding="utf-8", errors="replace") as f:
            source = f.read()
    except OSError:
        return []

    import_lines = []

    # AST-based detection
    try:
        tree = ast.parse(source)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == import_name or alias.name.startswith(import_name + "."):
                        import_lines.append(node.lineno)
            elif isinstance(node, ast.ImportFrom):
                if node.module and (node.module == import_name or node.module.startswith(import_name + ".")):
                    import_lines.append(node.lineno)
    except SyntaxError:
        # Regex fallback
        for i, line in enumerate(source.splitlines(), 1):
            stripped = line.strip()
            if re.match(rf"^\s*(?:import\s+{re.escape(import_name)}\b|from\s+{re.escape(import_name)}\b)", stripped):
                import_lines.append(i)

    return import_lines


def _extract_snippet(filepath: str, import_line: int, context: int = 50) -> dict | None:
    """Extract a snippet around an import line."""
    try:
        with open(filepath, encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
    except OSError:
        return None

    total = len(lines)
    if total < 3:
        return None

    start = max(0, import_line - 1)  # 0-indexed
    end = min(total, start + context)
    snippet_lines = lines[start:end]
    text = "".join(snippet_lines).strip()

    if len(text) < 20:
        return None
    if len(text) > 4000:
        text = text[:4000]

    return {
        "file": os.path.basename(filepath),
        "start_line": start + 1,
        "end_line": end,
        "text": text,
    }


def extract_snippets_from_package(
    source_dir: str,
    import_name: str,
    max_snippets: int = 5,
) -> list[dict]:
    """Find files that import the package and extract snippets."""
    py_files = _find_py_files(source_dir)
    snippets = []

    for fp in py_files:
        if len(snippets) >= max_snippets:
            break
        import_lines = _file_imports_package(fp, import_name)
        if not import_lines:
            continue
        # Take the first import site
        snippet = _extract_snippet(fp, import_lines[0])
        if snippet:
            rel_path = os.path.relpath(fp, source_dir)
            snippet["file"] = rel_path
            snippets.append(snippet)

    return snippets


# ──────────────────────────────────────────────────────────
# Training pair generation
# ──────────────────────────────────────────────────────────

def _format_prompt(package_name: str, ecosystem: str, snippets: list[dict]) -> str:
    """Format the prompt exactly like slm_analyzer.py does."""
    parts = []
    for s in snippets[:3]:
        parts.append(f"# --- {s['file']} (lines {s['start_line']}-{s['end_line']}) ---\n{s['text']}")
    snippet_block = "\n\n".join(parts)

    return (
        f"Package: {package_name}\n"
        f"Ecosystem: {ecosystem}\n\n"
        f"Source snippets exercising this package:\n\n{snippet_block}\n\n"
        f"What version (or version range) of `{package_name}` is this code consistent with?"
    )


def _format_completion(package_name: str, version: str, snippets: list[dict]) -> str:
    """Generate the ideal model completion."""
    # Build a basic reasoning string from the snippet content
    api_calls = []
    for s in snippets:
        # Extract function/class names used from the package
        for m in re.finditer(r'(?:from\s+\w+(?:\.\w+)*\s+import\s+)([\w, ]+)', s["text"]):
            api_calls.extend([x.strip() for x in m.group(1).split(",")])
        for m in re.finditer(r'(\w+)\s*\(', s["text"]):
            api_calls.append(m.group(1))

    apis = list(dict.fromkeys(api_calls))[:5]  # unique, max 5
    reasoning = f"Code uses {', '.join(apis)}. These APIs are consistent with version {version}."

    return json.dumps({
        "package": package_name,
        "inferred_version": version,
        "confidence": "high",
        "reasoning": reasoning,
    })


def build_training_pair(
    package_name: str,
    import_name: str,
    version: str,
    source_dir: str,
) -> dict | None:
    """Build one training pair from a downloaded package."""
    snippets = extract_snippets_from_package(source_dir, import_name)
    if not snippets:
        # Try with the pypi name as import name
        snippets = extract_snippets_from_package(source_dir, package_name.lower())
    if not snippets:
        return None

    prompt = _format_prompt(package_name, "python", snippets)
    completion = _format_completion(package_name, version, snippets)

    return {
        "prompt": prompt,
        "completion": completion,
        "metadata": {
            "package": package_name,
            "version": version,
            "import_name": import_name,
            "num_snippets": len(snippets),
            "files": [s["file"] for s in snippets],
        },
    }


# ──────────────────────────────────────────────────────────
# Main driver
# ──────────────────────────────────────────────────────────

def build_dataset(
    output_path: str,
    max_packages: int | None = None,
    dry_run: bool = False,
    sleep_seconds: float = 1.0,
) -> None:
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    os.makedirs(CACHE_DIR, exist_ok=True)

    packages = PACKAGES[:max_packages] if max_packages else PACKAGES
    total_versions = sum(len(versions) for _, _, versions in packages)

    print(f"Building training data: {len(packages)} packages, {total_versions} versions", file=sys.stderr)
    if dry_run:
        for name, imp, versions in packages:
            for v in versions:
                print(f"  Would download: {name}=={v} (import: {imp})")
        print(f"\nTotal: {total_versions} downloads")
        return

    pairs = []
    done = 0

    for pkg_name, import_name, versions in packages:
        for version in versions:
            done += 1
            tag = f"[{done:3d}/{total_versions}]"

            # Check cache
            cache_key = f"{pkg_name}-{version}"
            cache_path = os.path.join(CACHE_DIR, cache_key)

            if os.path.isdir(cache_path):
                print(f"{tag} {pkg_name}=={version} (cached)", file=sys.stderr)
            else:
                print(f"{tag} {pkg_name}=={version} downloading...", file=sys.stderr)
                url = _pypi_sdist_url(pkg_name, version)
                if not url:
                    continue
                if not _download_and_extract(url, cache_path):
                    continue
                time.sleep(sleep_seconds)

            # Find the extracted directory (usually pkg-version/)
            subdirs = [d for d in os.listdir(cache_path)
                        if os.path.isdir(os.path.join(cache_path, d))]
            source_dir = os.path.join(cache_path, subdirs[0]) if subdirs else cache_path

            # Build training pair
            pair = build_training_pair(pkg_name, import_name, version, source_dir)
            if pair:
                pairs.append(pair)
                print(f"  → {pair['metadata']['num_snippets']} snippets from {len(pair['metadata']['files'])} files", file=sys.stderr)
            else:
                print(f"  → no usable snippets found", file=sys.stderr)

    # Write output
    with open(output_path, "w") as f:
        for pair in pairs:
            f.write(json.dumps(pair) + "\n")

    print(f"\nDone. {len(pairs)} training pairs written to {output_path}", file=sys.stderr)
    print(f"Cache at {CACHE_DIR} ({_dir_size_mb(CACHE_DIR):.0f} MB)", file=sys.stderr)

    # Print stats
    by_pkg = defaultdict(int)
    for p in pairs:
        by_pkg[p["metadata"]["package"]] += 1
    print(f"\nPer-package counts:", file=sys.stderr)
    for pkg, cnt in sorted(by_pkg.items()):
        print(f"  {pkg}: {cnt} pairs", file=sys.stderr)


def _dir_size_mb(path: str) -> float:
    total = 0
    for dirpath, _, filenames in os.walk(path):
        for f in filenames:
            total += os.path.getsize(os.path.join(dirpath, f))
    return total / (1024 * 1024)


def main(argv: Iterable[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Build SLM fine-tuning dataset from PyPI source code")
    ap.add_argument("--output", default=os.path.join(DATA_DIR, "training_pairs.jsonl"),
                    help="Output JSONL path (default: data/training_pairs.jsonl)")
    ap.add_argument("--max-packages", type=int, default=None,
                    help="Limit to first N packages (for testing)")
    ap.add_argument("--dry-run", action="store_true",
                    help="Show what would be downloaded without downloading")
    ap.add_argument("--sleep", type=float, default=1.0,
                    help="Seconds between PyPI downloads (default: 1.0)")
    args = ap.parse_args(argv)

    build_dataset(args.output, args.max_packages, args.dry_run, args.sleep)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
