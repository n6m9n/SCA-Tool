"""
build_changelog_db.py
---------------------
Scrapes CHANGELOG / CHANGES / HISTORY files from downloaded PyPI source code
and builds a ChromaDB vector database for RAG-based version inference.

Strategy:
    1. Walk the training_cache/ directory (populated by build_training_data.py)
    2. Find changelog files (CHANGES.rst, CHANGELOG.md, HISTORY.md, etc.)
    3. Split each changelog into per-version chunks
    4. Embed and store in ChromaDB collection

The resulting ChromaDB collection is used by changelog_rag.py at scan time
to inject relevant API-change facts into the SLM prompt.

Usage:
    # First, populate the cache:
    python scripts/build_training_data.py --max-packages 5

    # Then build the changelog DB:
    python scripts/build_changelog_db.py

    # Or build from a custom cache path:
    python scripts/build_changelog_db.py --cache-dir data/training_cache
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections import defaultdict
from typing import Iterable

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.path.join(ROOT, "data")
CACHE_DIR = os.path.join(DATA_DIR, "training_cache")
CHROMA_DIR = os.path.join(DATA_DIR, "changelog_chroma")

# Changelog file names to look for, in priority order
CHANGELOG_NAMES = [
    "CHANGES.rst", "CHANGES.txt", "CHANGES.md", "CHANGES",
    "CHANGELOG.rst", "CHANGELOG.txt", "CHANGELOG.md", "CHANGELOG",
    "HISTORY.rst", "HISTORY.txt", "HISTORY.md", "HISTORY",
    "NEWS.rst", "NEWS.txt", "NEWS.md", "NEWS",
    "RELEASE_NOTES.rst", "RELEASE_NOTES.md",
    "releases.rst",
]


# ──────────────────────────────────────────────────────────
# Changelog file discovery
# ──────────────────────────────────────────────────────────

def _find_changelog(source_dir: str) -> str | None:
    """Find the changelog file in a source directory."""
    # Check top-level files first
    for name in CHANGELOG_NAMES:
        path = os.path.join(source_dir, name)
        if os.path.isfile(path):
            return path

    # Check case-insensitive
    try:
        entries = os.listdir(source_dir)
    except OSError:
        return None

    entries_lower = {e.lower(): e for e in entries}
    for name in CHANGELOG_NAMES:
        if name.lower() in entries_lower:
            return os.path.join(source_dir, entries_lower[name.lower()])

    # Check docs/ directory (Django style)
    docs_dir = os.path.join(source_dir, "docs")
    if os.path.isdir(docs_dir):
        for name in CHANGELOG_NAMES:
            path = os.path.join(docs_dir, name)
            if os.path.isfile(path):
                return path

    # Check for docs/releases/ directory (Django)
    releases_dir = os.path.join(docs_dir, "releases") if os.path.isdir(docs_dir) else None
    if releases_dir and os.path.isdir(releases_dir):
        # Concatenate all release notes
        release_files = sorted(
            [f for f in os.listdir(releases_dir) if f.endswith(('.txt', '.rst', '.md'))],
            reverse=True  # newest first
        )
        if release_files:
            combined = os.path.join(source_dir, ".combined_releases.tmp")
            with open(combined, "w") as out:
                for rf in release_files[:30]:  # limit to 30 release files
                    with open(os.path.join(releases_dir, rf), encoding="utf-8", errors="replace") as f:
                        out.write(f"\n\n## {rf}\n\n")
                        out.write(f.read())
            return combined

    return None


# ──────────────────────────────────────────────────────────
# Changelog parsing — split into per-version chunks
# ──────────────────────────────────────────────────────────

# Patterns that indicate a version header
VERSION_HEADER_PATTERNS = [
    # Markdown: ## 2.0.0 or ## Version 2.0.0 or ## v2.0.0
    re.compile(r"^#{1,3}\s+(?:Version\s+|v)?(\d+\.\d+(?:\.\d+)?(?:\.\d+)?)", re.IGNORECASE),
    # RST: underlined headers like "Version 2.0" with ===== or ----- below
    re.compile(r"^(?:Version\s+|v)?(\d+\.\d+(?:\.\d+)?(?:\.\d+)?)\s*$", re.IGNORECASE),
    # Parenthesized date: 2.0.0 (2023-01-15)
    re.compile(r"^(?:Version\s+|v)?(\d+\.\d+(?:\.\d+)?(?:\.\d+)?)\s*\(", re.IGNORECASE),
    # Just a version number at start of line
    re.compile(r"^(\d+\.\d+(?:\.\d+)?(?:\.\d+)?)\s*$"),
]


def _split_changelog(text: str, package_name: str) -> list[dict]:
    """Split changelog text into per-version chunks.

    Returns list of {"version": "2.0.0", "text": "..."} dicts.
    """
    lines = text.splitlines()
    chunks = []
    current_version = None
    current_lines = []

    for line in lines:
        # Try to match a version header
        matched_version = None
        for pat in VERSION_HEADER_PATTERNS:
            m = pat.match(line.strip())
            if m:
                matched_version = m.group(1)
                break

        if matched_version:
            # Save previous chunk
            if current_version and current_lines:
                chunk_text = "\n".join(current_lines).strip()
                if len(chunk_text) > 20:
                    chunks.append({
                        "version": current_version,
                        "text": chunk_text[:3000],  # cap at 3000 chars
                        "package": package_name,
                    })
            current_version = matched_version
            current_lines = [line]
        else:
            current_lines.append(line)

    # Save last chunk
    if current_version and current_lines:
        chunk_text = "\n".join(current_lines).strip()
        if len(chunk_text) > 20:
            chunks.append({
                "version": current_version,
                "text": chunk_text[:3000],
                "package": package_name,
            })

    return chunks


# ──────────────────────────────────────────────────────────
# Also extract API signatures from source code
# ──────────────────────────────────────────────────────────

def _extract_public_api(source_dir: str, import_name: str) -> list[str]:
    """Extract public class/function names from a package's __init__.py and top-level modules."""
    apis = []

    # Check __init__.py
    init_candidates = [
        os.path.join(source_dir, import_name, "__init__.py"),
        os.path.join(source_dir, "src", import_name, "__init__.py"),
    ]

    for init_path in init_candidates:
        if not os.path.isfile(init_path):
            continue
        try:
            with open(init_path, encoding="utf-8", errors="replace") as f:
                content = f.read()
            # Look for __all__ = [...]
            m = re.search(r"__all__\s*=\s*\[([^\]]+)\]", content, re.DOTALL)
            if m:
                names = re.findall(r"['\"](\w+)['\"]", m.group(1))
                apis.extend(names)
            else:
                # Extract function/class defs
                for m in re.finditer(r"^(?:def|class)\s+(\w+)", content, re.MULTILINE):
                    name = m.group(1)
                    if not name.startswith("_"):
                        apis.append(name)
        except OSError:
            continue

    return list(dict.fromkeys(apis))[:50]  # unique, max 50


# ──────────────────────────────────────────────────────────
# ChromaDB builder
# ──────────────────────────────────────────────────────────

def build_changelog_db(cache_dir: str, chroma_dir: str) -> None:
    """Build ChromaDB collection from cached package source."""
    try:
        import chromadb
    except ImportError:
        print("ERROR: chromadb not installed. Run: pip install chromadb", file=sys.stderr)
        return

    # Enumerate cached packages
    if not os.path.isdir(cache_dir):
        print(f"ERROR: cache dir not found: {cache_dir}", file=sys.stderr)
        print("Run build_training_data.py first to populate the cache.", file=sys.stderr)
        return

    # Group cache entries by package name
    # Cache dirs are like: flask-0.10.1, django-2.2.28
    pkg_versions: dict[str, list[str]] = defaultdict(list)
    for entry in sorted(os.listdir(cache_dir)):
        entry_path = os.path.join(cache_dir, entry)
        if not os.path.isdir(entry_path):
            continue
        # Parse "package-version"
        m = re.match(r"^(.+)-(\d+.*)$", entry)
        if m:
            pkg_versions[m.group(1)].append(m.group(2))

    print(f"Found {len(pkg_versions)} packages in cache", file=sys.stderr)

    # Collect all chunks
    all_chunks = []
    api_per_version: dict[str, dict[str, list[str]]] = defaultdict(dict)  # pkg -> ver -> apis

    for pkg_name, versions in sorted(pkg_versions.items()):
        # Use the LATEST version to find the changelog (most complete)
        latest = versions[-1]
        cache_path = os.path.join(cache_dir, f"{pkg_name}-{latest}")

        # Find source dir inside cache
        subdirs = [d for d in os.listdir(cache_path) if os.path.isdir(os.path.join(cache_path, d))]
        source_dir = os.path.join(cache_path, subdirs[0]) if subdirs else cache_path

        # Find changelog
        changelog_path = _find_changelog(source_dir)
        if changelog_path:
            try:
                with open(changelog_path, encoding="utf-8", errors="replace") as f:
                    text = f.read()
                chunks = _split_changelog(text, pkg_name)
                all_chunks.extend(chunks)
                print(f"  {pkg_name}: {len(chunks)} version chunks from changelog", file=sys.stderr)
            except OSError as e:
                print(f"  {pkg_name}: changelog read error: {e}", file=sys.stderr)
        else:
            print(f"  {pkg_name}: no changelog found", file=sys.stderr)

        # Extract API signatures per version (complementary data)
        # Map pkg_name to likely import name
        import_name_map = {
            "flask": "flask", "django": "django", "Jinja2": "jinja2",
            "Werkzeug": "werkzeug", "pyyaml": "yaml", "PyJWT": "jwt",
            "Pillow": "PIL", "beautifulsoup4": "bs4", "SQLAlchemy": "sqlalchemy",
            "MarkupSafe": "markupsafe", "pydantic": "pydantic",
        }
        import_name = import_name_map.get(pkg_name, pkg_name.lower())

        for ver in versions:
            ver_cache = os.path.join(cache_dir, f"{pkg_name}-{ver}")
            if not os.path.isdir(ver_cache):
                continue
            subdirs = [d for d in os.listdir(ver_cache) if os.path.isdir(os.path.join(ver_cache, d))]
            ver_source = os.path.join(ver_cache, subdirs[0]) if subdirs else ver_cache
            apis = _extract_public_api(ver_source, import_name)
            if apis:
                api_per_version[pkg_name][ver] = apis

    # Build API diff chunks — "Version X.Y added: foo, bar; removed: baz"
    for pkg_name, ver_apis in api_per_version.items():
        sorted_versions = sorted(ver_apis.keys(), key=lambda v: [int(x) for x in re.findall(r'\d+', v)])
        for i in range(1, len(sorted_versions)):
            prev_ver = sorted_versions[i - 1]
            curr_ver = sorted_versions[i]
            prev_set = set(ver_apis[prev_ver])
            curr_set = set(ver_apis[curr_ver])
            added = curr_set - prev_set
            removed = prev_set - curr_set

            if added or removed:
                parts = [f"API changes in {pkg_name} from {prev_ver} to {curr_ver}:"]
                if added:
                    parts.append(f"  Added: {', '.join(sorted(added)[:20])}")
                if removed:
                    parts.append(f"  Removed: {', '.join(sorted(removed)[:20])}")

                all_chunks.append({
                    "version": curr_ver,
                    "text": "\n".join(parts),
                    "package": pkg_name,
                })

    if not all_chunks:
        print("No changelog chunks found. Nothing to store.", file=sys.stderr)
        return

    print(f"\nTotal chunks: {len(all_chunks)}", file=sys.stderr)

    # Store in ChromaDB
    os.makedirs(chroma_dir, exist_ok=True)
    client = chromadb.PersistentClient(path=chroma_dir)

    # Delete existing collection if any
    try:
        client.delete_collection("changelogs")
    except Exception:
        pass

    collection = client.create_collection(
        name="changelogs",
        metadata={"hnsw:space": "cosine"},
    )

    # Batch insert
    batch_size = 100
    for i in range(0, len(all_chunks), batch_size):
        batch = all_chunks[i:i + batch_size]
        collection.add(
            documents=[c["text"] for c in batch],
            metadatas=[{"package": c["package"], "version": c["version"]} for c in batch],
            ids=[f"{c['package']}_{c['version']}_{j}" for j, c in enumerate(batch, i)],
        )

    print(f"ChromaDB collection 'changelogs' created with {collection.count()} entries", file=sys.stderr)
    print(f"Stored at: {chroma_dir}", file=sys.stderr)


def main(argv: Iterable[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Build changelog ChromaDB for RAG-based version inference")
    ap.add_argument("--cache-dir", default=CACHE_DIR,
                    help=f"Source cache directory (default: {CACHE_DIR})")
    ap.add_argument("--chroma-dir", default=CHROMA_DIR,
                    help=f"ChromaDB output directory (default: {CHROMA_DIR})")
    args = ap.parse_args(argv)

    build_changelog_db(args.cache_dir, args.chroma_dir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
