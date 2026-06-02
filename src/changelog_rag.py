"""
changelog_rag.py
----------------
RAG retriever for changelog-based version inference.

At scan time, when the SLM needs to infer a package version:
    1. Query ChromaDB for relevant changelog entries about that package
    2. Return the top-K most relevant API changes / release notes
    3. These get injected into the SLM prompt as "facts" so it doesn't hallucinate

Usage:
    from src.changelog_rag import ChangelogRAG

    rag = ChangelogRAG()  # loads ChromaDB from data/changelog_chroma/
    context = rag.get_version_context("flask", code_snippet="app.config.from_mapping(...)")
    # Returns: "Flask 0.12: Added app.config.from_mapping()\nFlask 2.0: Added async support..."
"""
from __future__ import annotations

import os
import re
from typing import Optional

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_CHROMA_DIR = os.path.join(ROOT, "data", "changelog_chroma")


class ChangelogRAG:
    """RAG retriever for package changelog data."""

    def __init__(self, chroma_dir: str = DEFAULT_CHROMA_DIR):
        self._collection = None
        self._chroma_dir = chroma_dir
        self._available = False

        if not os.path.isdir(chroma_dir):
            return

        try:
            import chromadb
            client = chromadb.PersistentClient(path=chroma_dir)
            self._collection = client.get_collection("changelogs")
            self._available = True
        except Exception:
            pass

    @property
    def available(self) -> bool:
        """Whether the changelog DB is loaded and ready."""
        return self._available

    def get_version_context(
        self,
        package_name: str,
        code_snippet: str = "",
        top_k: int = 8,
    ) -> str:
        """Retrieve relevant changelog entries for a package.

        Args:
            package_name: The package name (e.g. "flask")
            code_snippet: Source code snippet that uses the package
            top_k: Number of results to return

        Returns:
            A formatted string of changelog facts to inject into the SLM prompt.
            Returns empty string if no data found.
        """
        if not self._available or not self._collection:
            return ""

        # Build query combining package name + code APIs
        query = f"{package_name} API changes"
        if code_snippet:
            # Extract function/class names from the snippet to improve retrieval
            api_names = _extract_api_names(code_snippet)
            if api_names:
                query = f"{package_name} {' '.join(api_names[:10])}"

        try:
            results = self._collection.query(
                query_texts=[query],
                n_results=top_k,
                where={"package": package_name.lower()},
            )
        except Exception:
            # Fallback: query without filter (handles name mismatches)
            try:
                results = self._collection.query(
                    query_texts=[query],
                    n_results=top_k,
                )
            except Exception:
                return ""

        if not results or not results.get("documents") or not results["documents"][0]:
            return ""

        # Format results as a concise context block
        docs = results["documents"][0]
        metas = results["metadatas"][0] if results.get("metadatas") else [{}] * len(docs)
        distances = results["distances"][0] if results.get("distances") else [0] * len(docs)

        lines = []
        seen = set()  # deduplicate
        for doc, meta, dist in zip(docs, metas, distances):
            # Skip low-relevance results (cosine distance > 1.5)
            if dist > 1.5:
                continue

            ver = meta.get("version", "?")
            pkg = meta.get("package", package_name)
            key = f"{pkg}:{ver}"
            if key in seen:
                continue
            seen.add(key)

            # Truncate long entries
            text = doc.strip()
            if len(text) > 500:
                text = text[:500] + "..."

            lines.append(f"[{pkg} v{ver}]\n{text}")

        if not lines:
            return ""

        return (
            f"=== Changelog facts for {package_name} (from real release notes) ===\n\n"
            + "\n\n".join(lines)
            + "\n\n=== End changelog facts ===\n"
        )

    def get_api_diff(self, package_name: str) -> str:
        """Get API additions/removals across versions for a package.

        This specifically retrieves "Added: X, Y; Removed: Z" entries
        which are most useful for version pinpointing.
        """
        if not self._available or not self._collection:
            return ""

        try:
            results = self._collection.query(
                query_texts=[f"{package_name} API added removed"],
                n_results=15,
                where={"package": package_name.lower()},
            )
        except Exception:
            return ""

        if not results or not results.get("documents") or not results["documents"][0]:
            return ""

        docs = results["documents"][0]
        metas = results["metadatas"][0] if results.get("metadatas") else [{}] * len(docs)

        # Only keep API diff entries (they contain "Added:" or "Removed:")
        api_diffs = []
        for doc, meta in zip(docs, metas):
            if "Added:" in doc or "Removed:" in doc or "added" in doc.lower():
                api_diffs.append(doc.strip())

        if not api_diffs:
            return ""

        return (
            f"=== API changes across {package_name} versions ===\n\n"
            + "\n\n".join(api_diffs[:10])
            + "\n\n=== End API changes ===\n"
        )

    def list_packages(self) -> list[str]:
        """List all packages in the changelog DB."""
        if not self._available or not self._collection:
            return []

        try:
            all_meta = self._collection.get(include=["metadatas"])
            packages = set()
            for m in all_meta.get("metadatas", []):
                if m and "package" in m:
                    packages.add(m["package"])
            return sorted(packages)
        except Exception:
            return []


def _extract_api_names(code: str) -> list[str]:
    """Extract likely API names (functions, classes, methods) from code."""
    names = []

    # from package import X, Y, Z
    for m in re.finditer(r"from\s+\w+(?:\.\w+)*\s+import\s+([\w, ]+)", code):
        names.extend(n.strip() for n in m.group(1).split(","))

    # object.method(...) calls
    for m in re.finditer(r"\.(\w+)\s*\(", code):
        name = m.group(1)
        if not name.startswith("_") and len(name) > 2:
            names.append(name)

    # Standalone function calls
    for m in re.finditer(r"(?<![.\w])(\w+)\s*\(", code):
        name = m.group(1)
        if name[0].isupper() or len(name) > 4:  # likely class or function
            if name not in ("True", "False", "None", "print", "len", "range", "str", "int", "list", "dict", "set", "type"):
                names.append(name)

    return list(dict.fromkeys(names))  # unique, preserve order
