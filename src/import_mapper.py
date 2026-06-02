"""
import_mapper.py
----------------
Maps Python import names to their correct PyPI package names.

Problem: Python import names often differ from PyPI package names.
  - `import yaml`  →  PyPI: `pyyaml`
  - `import cv2`   →  PyPI: `opencv-python`
  - `import PIL`   →  PyPI: `Pillow`

This module provides:
  1. A comprehensive static mapping dictionary (~100+ common packages)
  2. An SLM fallback for unknown mappings (optional, requires Ollama)
"""

import json

# ─────────────────────────────────────────────────────────────────────
# Static Import Name → PyPI Package Name Mapping
# ─────────────────────────────────────────────────────────────────────
# This covers the most common Python packages where import name ≠ PyPI name.
# For most packages (e.g., `flask`, `requests`, `django`), import == PyPI name,
# so they don't need an entry here.

IMPORT_TO_PYPI = {
    # Data Science & ML
    "cv2": "opencv-python",
    "sklearn": "scikit-learn",
    "PIL": "Pillow",
    "skimage": "scikit-image",
    "tf": "tensorflow",
    "np": "numpy",           # common alias, actual import is `numpy`
    "pd": "pandas",          # common alias, actual import is `pandas`
    "sns": "seaborn",        # common alias
    "plt": "matplotlib",     # common alias

    # Web & Networking
    "yaml": "pyyaml",
    "bs4": "beautifulsoup4",
    "lxml": "lxml",
    "flask_cors": "flask-cors",
    "flask_sqlalchemy": "flask-sqlalchemy",
    "flask_login": "flask-login",
    "flask_wtf": "flask-wtf",
    "flask_migrate": "flask-migrate",
    "flask_restful": "flask-restful",
    "flask_mail": "flask-mail",
    "rest_framework": "djangorestframework",
    "corsheaders": "django-cors-headers",
    "storages": "django-storages",
    "allauth": "django-allauth",
    "celery": "celery",

    # Cryptography & Security
    "Crypto": "pycryptodome",
    "Cryptodome": "pycryptodome",
    "jwt": "PyJWT",
    "OpenSSL": "pyOpenSSL",
    "nacl": "PyNaCl",
    "bcrypt": "bcrypt",
    "passlib": "passlib",
    "fernet": "cryptography",

    # Database
    "MySQLdb": "mysqlclient",
    "mysql": "mysql-connector-python",
    "psycopg2": "psycopg2-binary",
    "pymongo": "pymongo",
    "redis": "redis",
    "sqlalchemy": "SQLAlchemy",
    "peewee": "peewee",
    "motor": "motor",
    "bson": "pymongo",

    # System & Utils
    "dotenv": "python-dotenv",
    "dateutil": "python-dateutil",
    "attr": "attrs",
    "attrs": "attrs",
    "gi": "PyGObject",
    "serial": "pyserial",
    "usb": "pyusb",
    "wx": "wxPython",
    "magic": "python-magic",
    "git": "GitPython",
    "paramiko": "paramiko",
    "fabric": "fabric",
    "invoke": "invoke",
    "psutil": "psutil",
    "watchdog": "watchdog",
    "apscheduler": "APScheduler",

    # Text & Parsing
    "docx": "python-docx",
    "pptx": "python-pptx",
    "openpyxl": "openpyxl",
    "xlrd": "xlrd",
    "xlsxwriter": "XlsxWriter",
    "reportlab": "reportlab",
    "markdown": "Markdown",
    "toml": "toml",
    "tomli": "tomli",
    "tomllib": "tomli",  # backport

    # HTTP & API
    "httpx": "httpx",
    "aiohttp": "aiohttp",
    "urllib3": "urllib3",
    "websocket": "websocket-client",
    "websockets": "websockets",
    "grpc": "grpcio",
    "google.protobuf": "protobuf",
    "graphene": "graphene",
    "fastapi": "fastapi",
    "starlette": "starlette",
    "uvicorn": "uvicorn",
    "gunicorn": "gunicorn",

    # Cloud & DevOps
    "boto3": "boto3",
    "botocore": "botocore",
    "azure": "azure-core",
    "google.cloud": "google-cloud-core",

    # Testing
    "pytest": "pytest",
    "mock": "mock",
    "factory": "factory-boy",
    "faker": "Faker",

    # Templating
    "jinja2": "Jinja2",
    "markupsafe": "MarkupSafe",
    "werkzeug": "Werkzeug",
    "mako": "Mako",
    "chameleon": "Chameleon",

    # Image & Media
    "imageio": "imageio",
    "wand": "Wand",

    # Async
    "trio": "trio",
    "anyio": "anyio",
    "twisted": "Twisted",

    # Config & Env
    "decouple": "python-decouple",
    "dynaconf": "dynaconf",
    "environ": "django-environ",
    "configobj": "configobj",

    # Logging & Monitoring
    "sentry_sdk": "sentry-sdk",
    "loguru": "loguru",
    "structlog": "structlog",

    # Serialization
    "msgpack": "msgpack",
    "avro": "avro-python3",
    "thrift": "thrift",
}

# Reverse mapping: PyPI name → list of possible import names
# Useful for resolving which import corresponds to a known vulnerable package
PYPI_TO_IMPORTS = {}
for import_name, pypi_name in IMPORT_TO_PYPI.items():
    pypi_lower = pypi_name.lower()
    if pypi_lower not in PYPI_TO_IMPORTS:
        PYPI_TO_IMPORTS[pypi_lower] = []
    PYPI_TO_IMPORTS[pypi_lower].append(import_name)


def resolve_pypi_name(import_name: str) -> str:
    """
    Resolves a Python import name to its PyPI package name.

    Strategy:
      1. Check static IMPORT_TO_PYPI mapping
      2. Normalize common patterns (underscores → hyphens)
      3. Return original name as fallback (works for most packages)

    Args:
        import_name: The Python import name (e.g., 'yaml', 'cv2', 'flask')

    Returns:
        The PyPI package name (e.g., 'pyyaml', 'opencv-python', 'flask')
    """
    name = import_name.strip().lower()

    # 1. Direct lookup in static mapping (case-insensitive)
    for key, value in IMPORT_TO_PYPI.items():
        if key.lower() == name:
            return value

    # 2. Normalize: replace underscores with hyphens (common PyPI convention)
    normalized = name.replace('_', '-')
    if normalized != name:
        return normalized

    # 3. Return as-is (for most packages, import name == PyPI name)
    return name


def resolve_pypi_name_with_slm(import_name: str, model_name: str = "qwen2.5:1.5b") -> dict:
    """
    Attempts to resolve an import name using the local SLM via Ollama.
    This is a FALLBACK — only called when static mapping fails AND
    the package version is unknown.

    Args:
        import_name: The Python import name to resolve
        model_name: Ollama model name

    Returns:
        Dict with keys: pypi_name, confidence
        Returns None if Ollama is unavailable.
    """
    try:
        import ollama

        prompt = (
            f"The Python source code contains 'import {import_name}'. "
            f"What is the exact PyPI package name for this import? "
            f"Reply with ONLY a JSON object: "
            f'{{\"pypi_name\": \"<exact PyPI name>\"}}'
        )

        response = ollama.chat(
            model=model_name,
            messages=[
                {
                    "role": "system",
                    "content": (
                        "You are a Python packaging expert. "
                        "Reply with ONLY valid JSON, no explanation."
                    )
                },
                {"role": "user", "content": prompt},
            ],
            options={"temperature": 0.0},
        )

        text = response["message"]["content"].strip()

        # Try to extract JSON from the response
        # Handle cases where model wraps in markdown code blocks
        if "```" in text:
            text = text.split("```")[1]
            if text.startswith("json"):
                text = text[4:]
            text = text.strip()

        result = json.loads(text)
        return {
            "pypi_name": result.get("pypi_name", import_name),
            "confidence": "slm"
        }

    except Exception:
        # Ollama not available or parsing failed
        return None


def batch_resolve_imports(import_names: list[str], use_slm: bool = False,
                          model_name: str = "qwen2.5:1.5b") -> dict[str, str]:
    """
    Resolves a batch of import names to PyPI package names.

    Args:
        import_names: List of import names to resolve
        use_slm: Whether to attempt SLM resolution for unknown packages
        model_name: Ollama model name for SLM fallback

    Returns:
        Dict mapping import_name → pypi_name
    """
    results = {}
    for name in import_names:
        # Try static mapping first
        pypi_name = resolve_pypi_name(name)

        # If it's just the same name back (no mapping found) and SLM is enabled
        if use_slm and pypi_name == name.lower():
            slm_result = resolve_pypi_name_with_slm(name, model_name)
            if slm_result:
                pypi_name = slm_result["pypi_name"]

        results[name] = pypi_name

    return results
