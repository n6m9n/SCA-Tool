"""
build_fixtures.py
-----------------
Generate the per-fixture project directories under benchmark/fixtures/.

Each fixture is a minimal "real" project: just enough manifest/lockfile so
that Trivy and our scanner can ingest it. We hand-build lockfiles instead
of resolving via npm/pip/cargo so the harness stays fully offline and
deterministic.
"""
from __future__ import annotations

import json
import os
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from benchmark.corpus import ALL_FIXTURES, Fixture


FIXTURES_DIR = os.path.join(HERE, "fixtures")


# --------------------------------------------------------------------------
# Per-ecosystem emitters
# --------------------------------------------------------------------------

def _emit_python(fx: Fixture, fdir: str) -> list[str]:
    """requirements.txt with one pinned package."""
    path = os.path.join(fdir, "requirements.txt")
    with open(path, "w") as f:
        f.write(f"{fx.name}=={fx.version}\n")
    return [path]


def _emit_js(fx: Fixture, fdir: str) -> list[str]:
    """package.json + npm v3 package-lock.json with one pinned dep."""
    pkg = {
        "name": fx.label,
        "version": "1.0.0",
        "dependencies": {fx.name: fx.version},
    }
    lock = {
        "name": fx.label,
        "version": "1.0.0",
        "lockfileVersion": 3,
        "requires": True,
        "packages": {
            "": {
                "name": fx.label,
                "version": "1.0.0",
                "dependencies": {fx.name: fx.version},
            },
            f"node_modules/{fx.name}": {
                "version": fx.version,
            },
        },
    }
    p1 = os.path.join(fdir, "package.json")
    p2 = os.path.join(fdir, "package-lock.json")
    with open(p1, "w") as f:
        json.dump(pkg, f, indent=2)
    with open(p2, "w") as f:
        json.dump(lock, f, indent=2)
    return [p1, p2]


def _emit_go(fx: Fixture, fdir: str) -> list[str]:
    """Minimal go.mod with one require entry. go.sum is optional for Trivy
    on direct deps."""
    contents = (
        f"module {fx.label}\n\n"
        "go 1.20\n\n"
        f"require {fx.name} {fx.version}\n"
    )
    path = os.path.join(fdir, "go.mod")
    with open(path, "w") as f:
        f.write(contents)
    return [path]


def _emit_rust(fx: Fixture, fdir: str) -> list[str]:
    """Minimal Cargo.lock v3 with one [[package]] entry."""
    contents = (
        "version = 3\n\n"
        "[[package]]\n"
        f'name = "{fx.label}"\n'
        'version = "0.1.0"\n'
        f'dependencies = ["{fx.name}"]\n\n'
        "[[package]]\n"
        f'name = "{fx.name}"\n'
        f'version = "{fx.version}"\n'
        f'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
    )
    path = os.path.join(fdir, "Cargo.lock")
    with open(path, "w") as f:
        f.write(contents)
    return [path]


_EMITTERS = {
    "python":     _emit_python,
    "javascript": _emit_js,
    "go":         _emit_go,
    "rust":       _emit_rust,
}


# --------------------------------------------------------------------------
# Driver
# --------------------------------------------------------------------------

def build_all(clean: bool = True) -> dict[str, list[str]]:
    if clean and os.path.isdir(FIXTURES_DIR):
        shutil.rmtree(FIXTURES_DIR)
    os.makedirs(FIXTURES_DIR, exist_ok=True)

    summary: dict[str, list[str]] = {}
    for fx in ALL_FIXTURES:
        fdir = os.path.join(FIXTURES_DIR, fx.label)
        os.makedirs(fdir, exist_ok=True)
        emitter = _EMITTERS.get(fx.ecosystem)
        if not emitter:
            print(f"  [skip] unsupported ecosystem: {fx.ecosystem}")
            continue
        files = emitter(fx, fdir)
        summary[fx.label] = files
        # Drop a small marker so the runner can re-discover ecosystem cheaply
        with open(os.path.join(fdir, ".fixture.json"), "w") as f:
            json.dump({
                "label":     fx.label,
                "name":      fx.name,
                "version":   fx.version,
                "ecosystem": fx.ecosystem,
                "clean":     fx.clean,
            }, f, indent=2)
    return summary


if __name__ == "__main__":
    res = build_all(clean=True)
    print(f"Built {len(res)} fixtures under {FIXTURES_DIR}")
