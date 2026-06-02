"""
real_repos.py
-------------
Curated list of real GitHub repositories to scan with both tools.

We pin a specific tag for each so the comparison is reproducible. The mix
is deliberate:

  - "vuln_app" — intentionally-vulnerable apps with rich lockfiles
                 (these stress dependency depth + transitive matching)
  - "lib"      — popular libraries pinned at older tags
                 (these stress dev/test requirement parsing)
  - "go", "rust"
                 — Go modules + Rust crates with go.sum / Cargo.lock

`shallow_branch` is the ref passed to `git clone --depth 1 --branch ...`.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class RealRepo:
    label:           str
    url:             str
    shallow_branch:  str
    ecosystem_hint:  str    # primary expected ecosystem; for documentation only
    flavor:          str    # vuln_app | lib | go | rust
    notes:           str = ""


REAL_REPOS: list[RealRepo] = [
    # ── Vulnerable-by-design Node apps (rich package-lock.json) ────────
    RealRepo(
        "nodegoat",
        "https://github.com/OWASP/NodeGoat.git",
        "master",
        "javascript", "vuln_app",
        "OWASP intentionally-outdated Node app",
    ),
    RealRepo(
        "juice_shop_v15",
        "https://github.com/juice-shop/juice-shop.git",
        "v15.0.0",
        "javascript", "vuln_app",
        "OWASP Juice Shop pinned at v15.0.0",
    ),

    # ── Real GitHub-popular Node libs at older tags ────────────────────
    RealRepo(
        "axios_v0_21_0",
        "https://github.com/axios/axios.git",
        "v0.21.0",
        "javascript", "lib",
        "popular HTTP lib — known to ship vulnerable deps at this tag",
    ),
    RealRepo(
        "express_4_16_0",
        "https://github.com/expressjs/express.git",
        "4.16.0",
        "javascript", "lib",
    ),
    RealRepo(
        "dompurify_2_0_0",
        "https://github.com/cure53/DOMPurify.git",
        "2.0.0",
        "javascript", "lib",
    ),
    RealRepo(
        "lodash_4_17_4",
        "https://github.com/lodash/lodash.git",
        "4.17.4",
        "javascript", "lib",
        "very old lodash — prototype-pollution era",
    ),

    # ── Python projects pinned at old tags ─────────────────────────────
    RealRepo(
        "django_2_2_0",
        "https://github.com/django/django.git",
        "2.2",
        "python", "lib",
    ),
    RealRepo(
        "flask_0_12",
        "https://github.com/pallets/flask.git",
        "0.12",
        "python", "lib",
    ),
    RealRepo(
        "requests_2_19_0",
        "https://github.com/psf/requests.git",
        "v2.19.0",
        "python", "lib",
    ),
    RealRepo(
        "pyyaml_5_1",
        "https://github.com/yaml/pyyaml.git",
        "5.1",
        "python", "lib",
    ),

    # ── Go / Rust apps with lockfiles ──────────────────────────────────
    RealRepo(
        "gh_cli_v2_40_1",
        "https://github.com/cli/cli.git",
        "v2.40.1",
        "go", "go",
        "GitHub CLI — has go.sum",
    ),
    RealRepo(
        "ripgrep_14_1_0",
        "https://github.com/BurntSushi/ripgrep.git",
        "14.1.0",
        "rust", "rust",
        "ripgrep — has Cargo.lock",
    ),
]
