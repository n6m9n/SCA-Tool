# Benchmark: Trivy vs Ours

**63 fixtures** across 4 ecosystems (go, javascript, python, rust). Each fixture is a minimal manifest project pinning one real, published `(package, version)` pair (mostly versions with known CVE history, plus a handful of recent versions as negative controls).

## Ground truth

Both Trivy and our scanner consume upstream advisory data (OSV / GHSA / NVD), so the most defensible offline reference is the OSV advisory database itself. For each fixture we query our offline OSV index and collect the set of canonical **CVE-IDs** whose affected ranges cover `(pkg, version)`. GHSA-only advisories are excluded from the truth set so all three sides — Trivy, ours, truth — speak the same vocabulary.

We report two views:
- **vs OSV** — strict comparison against OSV-derived truth.
- **vs union** — truth is augmented with anything *either* tool found that OSV doesn't yet list. This avoids penalising either side for advisories carried by trivy-db or NVD CPE but not yet propagated to OSV. Treat this as the charitable view.

## Aggregate accuracy

### vs OSV truth

| Tool | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| Trivy | 352 | 3 | 9 |  99.2% |  97.5% | 0.983 |
| Ours | 361 | 13 | 0 |  96.5% | 100.0% | 0.982 |

### vs union truth (OSV ∪ Trivy-found ∪ Ours-found)

| Tool | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| Trivy | 355 | 0 | 22 | 100.0% |  94.2% | 0.970 |
| Ours | 374 | 0 | 3 | 100.0% |  99.2% | 0.996 |

**Total runtime**: Trivy 7.166s (mean 0.114s/fixture) — Ours 199.623s (mean 3.169s/fixture). Ours pays ~2s OSV-index load per invocation; Trivy uses a persistent sqlite DB. A persistent-process mode for ours would close most of this gap.

## Per-ecosystem breakdown (vs OSV truth)

| Ecosystem | Fixtures | Trivy TP/FP/FN | Trivy F1 | Ours TP/FP/FN | Ours F1 |
|---|---|---|---|---|---|
| go | 5 | 24/0/0 | 1.000 | 24/0/0 | 1.000 |
| javascript | 22 | 79/3/2 | 0.969 | 81/3/0 | 0.982 |
| python | 32 | 238/0/7 | 0.986 | 245/6/0 | 0.988 |
| rust | 4 | 11/0/0 | 1.000 | 11/4/0 | 0.846 |

## Per-fixture detail

Columns: `T` = Trivy CVE count, `O` = Ours, `OSV` = ground-truth CVE count, `Δ` = symmetric difference between the two tools' CVE-sets (lower = more agreement).

| Fixture | Eco | Package | T | O | OSV | Δ |
|---|---|---|---|---|---|---|
| go_consul_1_6_0 | go | github.com/hashicorp/consul@v1.6.0 | 19 | 19 | 19 | 0 |
| go_gin_1_6_0 | go | github.com/gin-gonic/gin@v1.6.0 | 3 | 3 | 3 | 0 |
| go_gorilla_ws_1_4_0 | go | github.com/gorilla/websocket@v1.4.0 | 1 | 1 | 1 | 0 |
| go_jwt_3_2_0 | go | github.com/golang-jwt/jwt@v3.2.0+inc | 1 | 1 | 1 | 0 |
| go_viper_1_7_0 | go | github.com/spf13/viper@v1.7.0 | 0 | 0 | 0 | 0 |
| js_ansi_regex_4_1_0 | jav | ansi-regex@4.1.0 | 1 | 1 | 1 | 0 |
| js_axios_0_21_0 | jav | axios@0.21.0 | 20 | 19 | 17 | 5 |
| js_debug_2_6_0 | jav | debug@2.6.0 | 2 | 2 | 2 | 0 |
| js_decode_uri_0_2_0 | jav | decode-uri-component@0.2.0 | 1 | 1 | 1 | 0 |
| js_dompurify_2_0_0 | jav | dompurify@2.0.0 | 8 | 8 | 8 | 0 |
| js_ejs_2_7_0 | jav | ejs@2.7.0 | 2 | 2 | 2 | 0 |
| js_express_4_16_0 | jav | express@4.16.0 | 2 | 3 | 3 | 1 |
| js_express_4_19_0_clean | jav | express@4.19.2 | 1 | 2 | 2 | 1 |
| js_follow_redirects | jav | follow-redirects@1.13.0 | 4 | 4 | 4 | 0 |
| js_handlebars_4_0_0 | jav | handlebars@4.0.0 | 11 | 11 | 11 | 0 |
| js_ip_1_1_0 | jav | ip@1.1.0 | 2 | 2 | 2 | 0 |
| js_jquery_3_4_0 | jav | jquery@3.4.0 | 2 | 3 | 2 | 1 |
| js_json5_1_0_0 | jav | json5@1.0.0 | 1 | 1 | 1 | 0 |
| js_lodash_4_17_0 | jav | lodash@4.17.0 | 10 | 10 | 10 | 0 |
| js_lodash_4_17_21_clean | jav | lodash@4.17.21 | 3 | 3 | 3 | 0 |
| js_marked_0_6_0 | jav | marked@0.6.0 | 2 | 2 | 2 | 0 |
| js_minimist_1_2_0 | jav | minimist@1.2.0 | 2 | 2 | 2 | 0 |
| js_moment_2_24_0 | jav | moment@2.24.0 | 2 | 2 | 2 | 0 |
| js_node_fetch_2_6_0 | jav | node-fetch@2.6.0 | 2 | 2 | 2 | 0 |
| js_semver_5_6_0 | jav | semver@5.6.0 | 1 | 1 | 1 | 0 |
| js_ws_6_2_0 | jav | ws@6.2.0 | 2 | 2 | 2 | 0 |
| js_y18n_4_0_0 | jav | y18n@4.0.0 | 1 | 1 | 1 | 0 |
| py_aiohttp_3_7_0 | pyt | aiohttp@3.7.0 | 30 | 30 | 30 | 0 |
| py_ansible_2_9_0 | pyt | ansible@2.9.0 | 31 | 32 | 32 | 1 |
| py_babel_2_7_0 | pyt | babel@2.7.0 | 1 | 1 | 1 | 0 |
| py_bleach_3_1_0 | pyt | bleach@3.1.0 | 4 | 4 | 4 | 0 |
| py_celery_4_3_0 | pyt | celery@4.3.0 | 1 | 1 | 1 | 0 |
| py_cryptography_2_7 | pyt | cryptography@2.7 | 7 | 7 | 7 | 0 |
| py_cryptography_42_clean | pyt | cryptography@42.0.5 | 3 | 3 | 3 | 0 |
| py_django_2_2_0 | pyt | django@2.2.0 | 35 | 36 | 35 | 1 |
| py_dnspython_1_16_0 | pyt | dnspython@1.16.0 | 1 | 1 | 1 | 0 |
| py_fastapi_0_65_0 | pyt | fastapi@0.65.0 | 1 | 2 | 2 | 1 |
| py_flask_0_12_0 | pyt | flask@0.12.0 | 4 | 4 | 4 | 0 |
| py_gunicorn_19_9_0 | pyt | gunicorn@19.9.0 | 2 | 2 | 2 | 0 |
| py_jinja2_2_10 | pyt | jinja2@2.10 | 6 | 7 | 6 | 1 |
| py_lxml_4_5_0 | pyt | lxml@4.5.0 | 5 | 5 | 5 | 0 |
| py_markupsafe_1_0 | pyt | markupsafe@1.0 | 0 | 0 | 0 | 0 |
| py_nltk_3_4_5 | pyt | nltk@3.4.5 | 10 | 11 | 11 | 1 |
| py_numpy_1_16_0 | pyt | numpy@1.16.0 | 5 | 5 | 5 | 0 |
| py_paramiko_2_4_0 | pyt | paramiko@2.4.0 | 3 | 5 | 4 | 2 |
| py_pillow_8_0_0 | pyt | pillow@8.0.0 | 30 | 31 | 30 | 1 |
| py_pip_19_0_0 | pyt | pip@19.0 | 7 | 7 | 7 | 0 |
| py_pymongo_3_7_0 | pyt | pymongo@3.7.0 | 1 | 1 | 1 | 0 |
| py_pyyaml_5_1 | pyt | pyyaml@5.1 | 3 | 3 | 3 | 0 |
| py_requests_2_19_0 | pyt | requests@2.19.0 | 5 | 5 | 5 | 0 |
| py_requests_2_32_5_clean | pyt | requests@2.32.5 | 1 | 1 | 1 | 0 |
| py_scrapy_1_6_0 | pyt | scrapy@1.6.0 | 8 | 8 | 8 | 0 |
| py_setuptools_39_0_0 | pyt | setuptools@39.0.0 | 3 | 3 | 3 | 0 |
| py_sqlalchemy_1_3_0 | pyt | sqlalchemy@1.3.0 | 0 | 1 | 0 | 1 |
| py_tornado_5_0 | pyt | tornado@5.0 | 5 | 5 | 5 | 0 |
| py_twisted_19_7_0 | pyt | twisted@19.7.0 | 9 | 9 | 9 | 0 |
| py_urllib3_1_25_0 | pyt | urllib3@1.25.0 | 9 | 10 | 10 | 1 |
| py_werkzeug_1_0_0 | pyt | werkzeug@1.0.0 | 7 | 10 | 9 | 3 |
| py_wheel_0_33_0 | pyt | wheel@0.33.0 | 1 | 1 | 1 | 0 |
| rust_openssl_0_10 | rus | openssl@0.10.30 | 8 | 12 | 8 | 4 |
| rust_regex_1_3_0 | rus | regex@1.3.0 | 1 | 1 | 1 | 0 |
| rust_smallvec_1_0 | rus | smallvec@1.0.0 | 1 | 1 | 1 | 0 |
| rust_tokio_0_2_0 | rus | tokio@0.2.0 | 1 | 1 | 1 | 0 |

## Notable disagreements

### Found by Trivy only (3 CVEs across 1 fixtures)

- `js_axios_0_21_0` — CVE-2026-44490, CVE-2026-44492, CVE-2026-44495

### Found by Ours only (22 CVEs across 15 fixtures)

- `py_pillow_8_0_0` — CVE-2022-45199
- `py_urllib3_1_25_0` — CVE-2021-33503
- `py_django_2_2_0` — CVE-2021-23336
- `py_jinja2_2_10` — CVE-2019-8341
- `py_paramiko_2_4_0` — CVE-2022-24302, CVE-2023-48795
- `py_fastapi_0_65_0` — CVE-2024-24762
- `py_ansible_2_9_0` — CVE-2021-3533
- `py_sqlalchemy_1_3_0` — CVE-2019-7164
- `py_werkzeug_1_0_0` — CVE-2022-29361, CVE-2023-46136, CVE-2024-49767
- `py_nltk_3_4_5` — CVE-2026-0848
- `js_jquery_3_4_0` — CVE-2007-2379
- `js_axios_0_21_0` — CVE-2024-57965, CVE-2025-58754
- `js_express_4_16_0` — CVE-2024-51999
- `js_express_4_19_0_clean` — CVE-2024-51999
- `rust_openssl_0_10` — CVE-2010-4252, CVE-2016-7798, CVE-2018-16395, CVE-2021-4044

### Both missed (per OSV) — 0 CVEs across 0 fixtures

_None — every OSV-recorded CVE was caught by at least one tool._

## How to read these numbers

- **FP vs OSV is not the same as a real false positive.** OSV is comprehensive but not exhaustive — Trivy carries some trivy-db-only advisories, and our scanner queries NVD CPE in addition to OSV. An FP here means "flagged by the tool but absent from OSV's advisory ranges for this version" — it may still be a legitimate CVE recorded elsewhere. The **union** view collapses these.
- **FN vs OSV is a genuine miss** — OSV says this `(pkg, version)` is affected and the tool didn't report it.
- **Both-missed-per-OSV** is the most important class — these are CVEs OSV explicitly lists for the pinned version that neither tool surfaced. Drives matcher/range-parsing improvements.
