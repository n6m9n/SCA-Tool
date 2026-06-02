# Benchmark: Trivy vs Ours — real GitHub repositories

**12 real open-source repositories** cloned at fixed tags: 2 OWASP intentionally-vulnerable apps (NodeGoat, Juice Shop), 8 popular libraries pinned at older releases, plus GitHub CLI (Go) and ripgrep (Rust). Unlike the synthetic fixture benchmark, these contain full transitive dep trees, multiple manifest files in subdirs, dev/test deps, and real-world noise.

## Methodology

We run `trivy fs --format json` and our `src/main.py --format json` on each repo, then dedupe by canonical CVE-ID and compute set agreement.

Two views:
- **Apples-to-apples** — both tools restricted to manifest / lockfile blocks. For ours, we drop the `source_imports` fallback (AST-based import scanning + SLM version inference) so the comparison is symmetric with Trivy, which only reads manifests.
- **Full** — adds our source-import fallback, which Trivy doesn't have. This is what our tool actually emits in normal operation; useful for repos without lockfiles (juice-shop @ v15 ships only `package.json`; django @ 2.2 ships only `setup.py`).

## Apples-to-apples (manifest blocks only)

| Bucket | Unique CVE-IDs |
|---|---|
| Both tools found | 130 |
| Trivy only | 12 |
| Ours only | 358 |
| Total Trivy | 142 |
| Total Ours | 488 |
| Union | 500 |

Overall agreement: **26.0%** of the union is found by both tools.

## Full view (adds source-import fallback)

| Bucket | Unique CVE-IDs |
|---|---|
| Both tools found | 130 |
| Trivy only | 12 |
| Ours only | 495 |
| Total Trivy | 142 |
| Total Ours | 625 |

The extra 137 CVEs the full view adds come from our AST source-import scan on repos with no pinned manifest. The SLM emits hedged version ranges (e.g. `<2.0`) when it can't determine a version, which then matches very broadly. Treat these as **suggestive**, not confirmed.

**Runtime totals**: Trivy 5.7s (mean 0.48s/repo); Ours 680.9s (mean 56.74s/repo). The juice-shop and django runs dominate ours due to deep source-import scanning across very large trees.

## Per repository (apples-to-apples)

Columns: `T` Trivy unique CVEs, `O` Ours unique CVEs (manifest blocks only), `Both`/`T-only`/`O-only` set-agreement breakdown, `Agree` = `Both / Union`, `Mans` = manifest blocks discovered.

| Repo | Flavor | Tag | T | O | Both | T-only | O-only | Agree | Mans T/O |
|---|---|---|---|---|---|---|---|---|---|
| axios_v0_21_0 | lib | v0.21.0 | 0 | 13 | 0 | 0 | 13 | 0.0% | 0/1 |
| django_2_2_0 | lib | 2.2 | 0 | 0 | 0 | 0 | 0 | 0.0% | 1/2 |
| dompurify_2_0_0 | lib | 2.0.0 | 22 | 91 | 15 | 7 | 76 | 15.3% | 1/1 |
| express_4_16_0 | lib | 4.16.0 | 0 | 5 | 0 | 0 | 5 | 0.0% | 0/1 |
| flask_0_12 | lib | 0.12 | 0 | 24 | 0 | 0 | 24 | 0.0% | 0/2 |
| gh_cli_v2_40_1 | go | v2.40.1 | 12 | 61 | 12 | 0 | 49 | 19.7% | 1/1 |
| juice_shop_v15 | vuln_app | v15.0.0 | 0 | 0 | 0 | 0 | 0 | 0.0% | 0/1 |
| lodash_4_17_4 | lib | 4.17.4 | 33 | 93 | 31 | 2 | 62 | 32.6% | 1/1 |
| nodegoat | vuln_app | master | 60 | 130 | 57 | 3 | 73 | 42.9% | 1/2 |
| pyyaml_5_1 | lib | 5.1 | 0 | 0 | 0 | 0 | 0 | 0.0% | 0/1 |
| requests_2_19_0 | lib | v2.19.0 | 15 | 65 | 15 | 0 | 50 | 23.1% | 1/2 |
| ripgrep_14_1_0 | rust | 14.1.0 | 0 | 6 | 0 | 0 | 6 | 0.0% | 1/1 |

## Per repository (full view, includes source-imports)

| Repo | Trivy | Ours | Both | T-only | O-only | Time T | Time O |
|---|---|---|---|---|---|---|---|
| axios_v0_21_0 | 0 | 14 | 0 | 0 | 14 | 0.4s | 21.1s |
| django_2_2_0 | 0 | 60 | 0 | 0 | 60 | 0.9s | 79.9s |
| dompurify_2_0_0 | 22 | 91 | 15 | 7 | 76 | 0.5s | 6.9s |
| express_4_16_0 | 0 | 22 | 0 | 0 | 22 | 0.4s | 145.6s |
| flask_0_12 | 0 | 24 | 0 | 0 | 24 | 0.5s | 7.9s |
| gh_cli_v2_40_1 | 12 | 61 | 12 | 0 | 49 | 0.5s | 2.3s |
| juice_shop_v15 | 0 | 56 | 0 | 0 | 56 | 0.2s | 378.0s |
| lodash_4_17_4 | 33 | 93 | 31 | 2 | 62 | 0.4s | 6.4s |
| nodegoat | 60 | 130 | 57 | 3 | 73 | 0.8s | 5.7s |
| pyyaml_5_1 | 0 | 1 | 0 | 0 | 1 | 0.4s | 9.9s |
| requests_2_19_0 | 15 | 67 | 15 | 0 | 52 | 0.4s | 14.4s |
| ripgrep_14_1_0 | 0 | 6 | 0 | 0 | 6 | 0.2s | 2.8s |

## Trivy-only findings (manifest view)

These are CVEs Trivy surfaced from manifest blocks that our matcher missed — genuine matcher-coverage gaps to investigate.

- `dompurify_2_0_0` (7): CVE-2021-32803, CVE-2021-37701, CVE-2021-37712, CVE-2024-45801, CVE-2025-26791, CVE-2026-41239, CVE-2026-41240
- `lodash_4_17_4` (2): CVE-2016-2515, CVE-2026-4800
- `nodegoat` (3): CVE-2015-8858, CVE-2017-20162, CVE-2017-20165

## Ours-only findings (manifest view)

Larger Ours-only counts have a clear root cause per repo — see the diagnosis below.

| Repo | Count | First 6 CVEs |
|---|---|---|
| axios_v0_21_0 | 13 | CVE-2025-58754, CVE-2025-62718, CVE-2026-25639, CVE-2026-42033, CVE-2026-42034, CVE-2026-42035  *(+7 more)* |
| dompurify_2_0_0 | 76 | CVE-2007-2379, CVE-2017-16028, CVE-2017-16137, CVE-2017-20165, CVE-2018-3728, CVE-2020-11022  *(+70 more)* |
| express_4_16_0 | 5 | CVE-1999-1033, CVE-2022-24999, CVE-2024-29041, CVE-2024-43796, CVE-2026-32730 |
| flask_0_12 | 24 | CVE-2014-0012, CVE-2014-1402, CVE-2016-10516, CVE-2016-10745, CVE-2019-10906, CVE-2019-14322  *(+18 more)* |
| gh_cli_v2_40_1 | 49 | CVE-2019-11840, CVE-2019-11841, CVE-2019-9512, CVE-2020-14040, CVE-2020-29652, CVE-2020-7919  *(+43 more)* |
| lodash_4_17_4 | 62 | CVE-2007-2379, CVE-2010-2273, CVE-2017-1000048, CVE-2017-15010, CVE-2017-16028, CVE-2017-18077  *(+56 more)* |
| nodegoat | 73 | CVE-2012-6619, CVE-2013-2132, CVE-2014-8180, CVE-2015-1609, CVE-2015-4411, CVE-2016-6494  *(+67 more)* |
| requests_2_19_0 | 50 | CVE-2018-18074, CVE-2019-10800, CVE-2019-10906, CVE-2019-14322, CVE-2019-14806, CVE-2019-8341  *(+44 more)* |
| ripgrep_14_1_0 | 6 | CVE-2012-5667, CVE-2016-3191, CVE-2017-8399, CVE-2022-1586, CVE-2022-1587, CVE-2022-41409 |

## Diagnosis of the Ours-only delta

Inspection of raw outputs surfaced four distinct contributors. Some are legitimate coverage wins; others are precision issues in our tool. Honest accounting:


### 1. `go.sum` over-reporting (`gh_cli_v2_40_1`, 49 ours-only)
Trivy reads `go.mod` and resolves the effective MVS version per module — e.g. `golang.org/x/crypto` resolves to `v0.14.0`. Our scanner reads `go.sum` raw and emits a finding for **every** historical version recorded there, including superseded entries like `v0.0.0-20190308221718-c2843e01d9a2`. Those old versions are never actually built — they're just in `go.sum` because of transitive history. **Action**: in our Go parser, pick the highest version per module (or read `go.mod` directly with MVS semantics) before matching.

### 2. `Pipfile.lock` dev-deps (`requests_2_19_0`, 50 ours-only)
Trivy considers only the `[packages]` (default) section of `Pipfile.lock`; we scan both default and `[dev-packages]`. Werkzeug, Jinja2, Bleach, Pygments, Codecov, Eventlet etc. are all dev-only here. That's a design choice (we treat dev deps as in-scope, Trivy doesn't). **Action**: add `--ignore-dev` flag to match Trivy's default; keep current behavior as default.

### 3. setup.py `>=` constraint = pinned (`flask_0_12`, 24 ours-only)
Flask 0.12's `setup.py` declares `werkzeug>=0.7`, `jinja2>=2.4`, `click>=2.0`. Our setup.py parser extracts these as pinned versions (`werkzeug==0.7`, etc.). Those bottom-of-range versions have many CVEs. Trivy doesn't pin from setup.py at all. **Action**: skip setup.py entries that use `>=` / `~=` / `^` without an upper bound — they're not deterministic pins.

### 4. CPE matcher matches CVEs with no version range
Examples: CVE-2007-2379 → jquery 3.4.1, CVE-2010-2273 → lodash, CVE-2016-2515 (Trivy-only on lodash) is the opposite case. When an NVD entry has no usable version constraint our CPE matcher currently treats it as "all versions affected" and flags it for the package. **Action**: require either a version-bounded CPE match or an OSV-confirmed advisory before reporting; demote CPE-only un-bounded matches to a separate `LOW_CONFIDENCE` tier.

## How to read this benchmark

There is no objective ground truth for a real repo — the vulnerable dependency tree is whatever's actually pinned at the tag. So we report **agreement** rather than precision/recall. The combination of the apples-to-apples view (fair head-to-head) plus the diagnosis section identifies where ours legitimately outperforms Trivy (broader CVE coverage on the same pinned version) vs. where ours over-reports for structural reasons.
