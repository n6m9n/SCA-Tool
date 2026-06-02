"""
corpus.py
---------
Curated benchmark fixtures: ~60 (package, version, ecosystem) tuples.

Each entry pins a real, published version of a popular package. The bulk are
versions with known CVE history (vulnerable controls); a handful are recent
versions used as negative controls to surface false alarms.

`label` is the fixture directory name; `clean` means we expect 0 CVEs from a
well-calibrated scanner. `notes` are free-form CVE pointers used for spot-
checking the ground-truth extractor.
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Fixture:
    label:     str            # directory slug
    name:      str            # package name (PEP-503-ish lowercase)
    version:   str            # exact pinned version
    ecosystem: str            # python | javascript | go | rust
    clean:     bool = False   # expected 0 CVEs (negative control)
    notes:     str  = ""      # free-form pointer (e.g. "CVE-2021-XXXXX")


# --------------------------------------------------------------------------
# Python (PyPI) — vulnerable controls
# --------------------------------------------------------------------------
PYTHON = [
    Fixture("py_pillow_8_0_0",      "pillow",       "8.0.0",   "python", notes="multiple image-decoder CVEs"),
    Fixture("py_requests_2_19_0",   "requests",     "2.19.0",  "python", notes="CVE-2018-18074"),
    Fixture("py_urllib3_1_25_0",    "urllib3",      "1.25.0",  "python", notes="CVE-2020-26137 etc"),
    Fixture("py_django_2_2_0",      "django",       "2.2.0",   "python", notes="many"),
    Fixture("py_flask_0_12_0",      "flask",        "0.12.0",  "python", notes="CVE-2018-1000656"),
    Fixture("py_jinja2_2_10",       "jinja2",       "2.10",    "python", notes="CVE-2019-10906"),
    Fixture("py_pyyaml_5_1",        "pyyaml",       "5.1",     "python", notes="CVE-2020-1747"),
    Fixture("py_lxml_4_5_0",        "lxml",         "4.5.0",   "python", notes="CVE-2021-43818"),
    Fixture("py_tornado_5_0",       "tornado",      "5.0",     "python"),
    Fixture("py_cryptography_2_7",  "cryptography", "2.7",     "python", notes="CVE-2020-25659"),
    Fixture("py_paramiko_2_4_0",    "paramiko",     "2.4.0",   "python", notes="CVE-2018-7750"),
    Fixture("py_twisted_19_7_0",    "twisted",      "19.7.0",  "python", notes="CVE-2019-12387"),
    Fixture("py_celery_4_3_0",      "celery",       "4.3.0",   "python"),
    Fixture("py_fastapi_0_65_0",    "fastapi",      "0.65.0",  "python", notes="CVE-2021-32677"),
    Fixture("py_ansible_2_9_0",     "ansible",      "2.9.0",   "python", notes="many"),
    Fixture("py_numpy_1_16_0",      "numpy",        "1.16.0",  "python", notes="CVE-2021-33430"),
    Fixture("py_sqlalchemy_1_3_0",  "sqlalchemy",   "1.3.0",   "python", notes="CVE-2019-7164"),
    Fixture("py_werkzeug_1_0_0",    "werkzeug",     "1.0.0",   "python", notes="CVE-2023-25577"),
    Fixture("py_gunicorn_19_9_0",   "gunicorn",     "19.9.0",  "python", notes="CVE-2018-1000164"),
    Fixture("py_pymongo_3_7_0",     "pymongo",      "3.7.0",   "python"),
    Fixture("py_scrapy_1_6_0",      "scrapy",       "1.6.0",   "python", notes="CVE-2022-0577"),
    Fixture("py_babel_2_7_0",       "babel",        "2.7.0",   "python", notes="CVE-2021-42771"),
    Fixture("py_setuptools_39_0_0", "setuptools",   "39.0.0",  "python", notes="CVE-2022-40897"),
    Fixture("py_markupsafe_1_0",    "markupsafe",   "1.0",     "python"),
    Fixture("py_bleach_3_1_0",      "bleach",       "3.1.0",   "python", notes="CVE-2020-6802"),
    Fixture("py_aiohttp_3_7_0",     "aiohttp",      "3.7.0",   "python", notes="CVE-2021-21330"),
    Fixture("py_pip_19_0_0",        "pip",          "19.0",    "python"),
    Fixture("py_wheel_0_33_0",      "wheel",        "0.33.0",  "python"),
    Fixture("py_dnspython_1_16_0",  "dnspython",    "1.16.0",  "python", notes="CVE-2021-25214"),
    Fixture("py_nltk_3_4_5",        "nltk",         "3.4.5",   "python", notes="CVE-2019-14751"),
]

# Python negative controls (recent versions; expect 0 or near-0 CVEs)
PYTHON_CLEAN = [
    Fixture("py_requests_2_32_5_clean", "requests",     "2.32.5", "python", clean=True),
    Fixture("py_cryptography_42_clean", "cryptography", "42.0.5", "python", clean=True),
]

# --------------------------------------------------------------------------
# JavaScript (npm)
# --------------------------------------------------------------------------
JS = [
    Fixture("js_lodash_4_17_0",       "lodash",                "4.17.0",  "javascript", notes="prototype pollution"),
    Fixture("js_jquery_3_4_0",        "jquery",                "3.4.0",   "javascript", notes="CVE-2020-11023"),
    Fixture("js_axios_0_21_0",        "axios",                 "0.21.0",  "javascript", notes="CVE-2021-3749"),
    Fixture("js_express_4_16_0",      "express",               "4.16.0",  "javascript", notes="CVE-2024-29041"),
    Fixture("js_minimist_1_2_0",      "minimist",              "1.2.0",   "javascript", notes="CVE-2020-7598"),
    Fixture("js_handlebars_4_0_0",    "handlebars",            "4.0.0",   "javascript", notes="multiple"),
    Fixture("js_ws_6_2_0",            "ws",                    "6.2.0",   "javascript", notes="CVE-2024-37890"),
    Fixture("js_debug_2_6_0",         "debug",                 "2.6.0",   "javascript", notes="CVE-2017-16137"),
    Fixture("js_ejs_2_7_0",           "ejs",                   "2.7.0",   "javascript", notes="CVE-2022-29078"),
    Fixture("js_dompurify_2_0_0",     "dompurify",             "2.0.0",   "javascript", notes="multiple bypass"),
    Fixture("js_semver_5_6_0",        "semver",                "5.6.0",   "javascript", notes="CVE-2022-25883"),
    Fixture("js_ansi_regex_4_1_0",    "ansi-regex",            "4.1.0",   "javascript", notes="CVE-2021-3807"),
    Fixture("js_json5_1_0_0",         "json5",                 "1.0.0",   "javascript", notes="CVE-2022-46175"),
    Fixture("js_decode_uri_0_2_0",    "decode-uri-component",  "0.2.0",   "javascript", notes="CVE-2022-38900"),
    Fixture("js_marked_0_6_0",        "marked",                "0.6.0",   "javascript", notes="multiple ReDoS"),
    Fixture("js_moment_2_24_0",       "moment",                "2.24.0",  "javascript", notes="CVE-2022-31129"),
    Fixture("js_node_fetch_2_6_0",    "node-fetch",            "2.6.0",   "javascript", notes="CVE-2022-0235"),
    Fixture("js_ip_1_1_0",            "ip",                    "1.1.0",   "javascript", notes="CVE-2023-42282"),
    Fixture("js_follow_redirects",    "follow-redirects",      "1.13.0",  "javascript", notes="CVE-2022-0155"),
    Fixture("js_y18n_4_0_0",          "y18n",                  "4.0.0",   "javascript", notes="CVE-2020-7774"),
]

JS_CLEAN = [
    Fixture("js_lodash_4_17_21_clean", "lodash",  "4.17.21", "javascript", clean=True),
    Fixture("js_express_4_19_0_clean", "express", "4.19.2",  "javascript", clean=True),
]

# --------------------------------------------------------------------------
# Go (modules)
# --------------------------------------------------------------------------
GO = [
    Fixture("go_gin_1_6_0",        "github.com/gin-gonic/gin",   "v1.6.0",  "go", notes="CVE-2020-28483"),
    Fixture("go_gorilla_ws_1_4_0", "github.com/gorilla/websocket", "v1.4.0", "go", notes="CVE-2020-27813"),
    Fixture("go_jwt_3_2_0",        "github.com/golang-jwt/jwt",  "v3.2.0+incompatible", "go", notes="CVE-2020-26160"),
    Fixture("go_viper_1_7_0",      "github.com/spf13/viper",     "v1.7.0",  "go"),
    Fixture("go_consul_1_6_0",     "github.com/hashicorp/consul","v1.6.0",  "go", notes="CVE-2020-7219"),
]

# --------------------------------------------------------------------------
# Rust (crates.io)
# --------------------------------------------------------------------------
RUST = [
    Fixture("rust_tokio_0_2_0",   "tokio",   "0.2.0",   "rust", notes="CVE-2021-38191"),
    Fixture("rust_regex_1_3_0",   "regex",   "1.3.0",   "rust", notes="CVE-2022-24713"),
    Fixture("rust_openssl_0_10",  "openssl", "0.10.30", "rust", notes="RUSTSEC-2021-0095"),
    Fixture("rust_smallvec_1_0",  "smallvec","1.0.0",   "rust", notes="RUSTSEC-2019-0009"),
]

ALL_FIXTURES = PYTHON + PYTHON_CLEAN + JS + JS_CLEAN + GO + RUST
