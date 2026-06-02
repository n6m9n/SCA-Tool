"""
fetch_repos.py
--------------
Shallow-clone each repo from benchmark.real_repos into
benchmark/real_repos/<label>/. Skip if the directory already exists
(re-running is cheap).
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from benchmark.real_repos import REAL_REPOS

REPOS_DIR = os.path.join(HERE, "real_repos")


def _clone_one(label: str, url: str, branch: str) -> bool:
    dest = os.path.join(REPOS_DIR, label)
    if os.path.isdir(dest) and os.listdir(dest):
        print(f"  [skip] {label}: already present")
        return True
    if os.path.isdir(dest):
        shutil.rmtree(dest)
    print(f"  [clone] {label}  ({branch})  {url}")
    try:
        proc = subprocess.run(
            ["git", "clone",
             "--depth", "1",
             "--branch", branch,
             "--single-branch",
             url, dest],
            capture_output=True, text=True, timeout=300,
        )
        if proc.returncode != 0:
            print(f"    [fail] {proc.stderr.strip()[:300]}")
            return False
        return True
    except subprocess.TimeoutExpired:
        print(f"    [timeout] {label}")
        return False


def main() -> None:
    os.makedirs(REPOS_DIR, exist_ok=True)
    ok = fail = 0
    for r in REAL_REPOS:
        if _clone_one(r.label, r.url, r.shallow_branch):
            ok += 1
        else:
            fail += 1
    print(f"\nCloned {ok} / {ok+fail} repos into {REPOS_DIR}")


if __name__ == "__main__":
    main()
