"""
dependency_parser.py
--------------------
Multi-strategy dependency extraction engine for SCA scanning.

Strategy priority (highest → lowest):
  1. Lockfiles:     Pipfile.lock, poetry.lock (exact pinned versions)
  2. Virtual env:   .venv/lib/.../site-packages/*.dist-info/METADATA
  3. Manifest files: requirements.txt, pyproject.toml, setup.cfg, setup.py
  4. AST imports:   Parse Python source files using ast module
  5. Import mapper: Resolve import names → PyPI package names + SLM fallback

For JavaScript/Node.js:
  - package.json + package-lock.json (direct + transitive deps)
  - Source import/require scanning as fallback
"""

import os
import re
import sys
import ast
import json
import glob
import importlib.metadata
from pathlib import Path

from src.import_mapper import resolve_pypi_name, batch_resolve_imports

# ─────────────────────────────────────────────────────────────────────
# Standard Library Module Lists (to filter out non-third-party imports)
# ─────────────────────────────────────────────────────────────────────

# Common Python standard library modules to ignore
_HARDCODED_PYTHON_STDLIB = {
    'abc', 'argparse', 'ast', 'asyncio', 'asynchat', 'asyncore', 'atexit',
    'audioop', 'base64', 'binascii', 'binhex', 'bisect', 'builtins',
    'calendar', 'cgi', 'cgitb', 'chunk', 'cmath', 'cmd', 'code', 'codecs',
    'codeop', 'collections', 'colorsys', 'compileall', 'concurrent',
    'configparser', 'contextlib', 'contextvars', 'copy', 'copyreg', 'crypt', 'csv',
    'ctypes', 'curses', 'dataclasses', 'datetime', 'dbm', 'decimal', 'difflib',
    'dis', 'distutils', 'doctest', 'email', 'encodings', 'ensurepip', 'enum',
    'errno', 'faulthandler', 'fcntl', 'filecmp', 'fileinput', 'fnmatch', 'formatter',
    'fractions', 'ftplib', 'functools', 'gc', 'genericpath', 'getopt', 'getpass',
    'gettext', 'glob', 'graphlib', 'grp', 'gzip', 'hashlib', 'heapq', 'hmac',
    'html', 'http', 'idlelib', 'imaplib', 'imghdr', 'imp', 'importlib', 'inspect',
    'io', 'ipaddress', 'itertools', 'json', 'keyword', 'lib2to3', 'linecache',
    'locale', 'logging', 'lzma', 'macpath', 'mailbox', 'mailcap', 'marshal', 'math',
    'mimetypes', 'mmap', 'modulefinder', 'msilib', 'msvcrt', 'multiprocessing',
    'netrc', 'nis', 'nntplib', 'ntpath', 'numbers', 'opcode', 'operator', 'optparse',
    'os', 'ossaudiodev', 'parser', 'pathlib', 'pdb', 'pickle', 'pickletools', 'pipes',
    'pkgutil', 'platform', 'plistlib', 'poplib', 'posix', 'posixpath', 'pprint',
    'profile', 'pstats', 'pty', 'pwd', 'py_compile', 'pyclbr', 'pydoc',
    'queue', 'quopri', 'random', 'reprlib', 're', 'readline', 'resource',
    'rlcompleter', 'runpy', 'sched', 'secrets', 'select', 'selectors', 'shelve',
    'shlex', 'shutil', 'signal', 'site', 'smtpd', 'smtplib', 'sndhdr', 'socket',
    'socketserver', 'spwd', 'sqlite3', 'sre_compile', 'sre_constants', 'sre_parse',
    'ssl', 'stat', 'statistics', 'string', 'stringprep', 'struct', 'subprocess',
    'sunau', 'symbol', 'symtable', 'sys', 'sysconfig', 'syslog', 'tabnanny',
    'tarfile', 'telnetlib', 'tempfile', 'termios', 'test', 'textwrap', 'threading',
    'time', 'timeit', 'tkinter', 'token', 'tokenize', 'trace', 'traceback',
    'tracemalloc', 'tty', 'turtle', 'turtledemo', 'types', 'typing', 'unicodedata',
    'unittest', 'urllib', 'uu', 'uuid', 'venv', 'warnings', 'wave', 'weakref',
    'webbrowser', 'winreg', 'winsound', 'wsgiref', 'xdrlib', 'xml', 'xmlrpc',
    'zipapp', 'zipfile', 'zipimport', 'zlib', 'zoneinfo',
    # Python 3.11+ additions
    'tomllib', '_thread', '__future__', 'antigravity', 'this',
}
# Python 2 stdlib modules that were renamed or removed in Python 3. We still
# need to recognize them because real-world projects (legacy codebases, the
# `Software Stack Python` test fixture) still import them. Treating them as
# third-party packages causes the SLM to hallucinate "<2.0 high confidence"
# for every one — false-positive flood.
_PY2_ONLY_STDLIB = {
    "compiler", "urllib2", "urlparse", "xmlrpclib", "httplib", "queue",
    "cpickle", "cstringio", "stringio", "configparser",
    "cookielib", "basehttpserver", "simplehttpserver", "cgihttpserver",
    "htmlentitydefs", "htmllib", "markupbase", "multifile", "sgmllib",
    "commands", "dummy_thread", "mhlib", "mimetools", "posixfile",
    "popen2", "sha", "md5", "new", "anydbm", "dbhash", "dumbdbm",
    "copy_reg", "user", "whichdb", "fpformat", "mutex",
    "sets",                         # Python 2 sets module
    "thread",                       # Renamed to _thread in Py3
    "cookie",                       # Renamed to http.cookies in Py3
    "robotparser",                  # Renamed
    "rfc822", "mimetypes",          # Renamed/moved
}

# Combine with the running interpreter's own stdlib list for current-version coverage.
try:
    PYTHON_STDLIB = _HARDCODED_PYTHON_STDLIB | sys.stdlib_module_names | _PY2_ONLY_STDLIB
except AttributeError:  # Python < 3.10
    PYTHON_STDLIB = _HARDCODED_PYTHON_STDLIB | _PY2_ONLY_STDLIB

# Node.js built-in modules to ignore
NODE_STDLIB = {
    'assert', 'async_hooks', 'buffer', 'child_process', 'cluster', 'console',
    'constants', 'crypto', 'dgram', 'diagnostics_channel', 'dns', 'domain',
    'events', 'fs', 'http', 'http2', 'https', 'inspector', 'module', 'net',
    'os', 'path', 'perf_hooks', 'process', 'punycode', 'querystring', 'readline',
    'repl', 'stream', 'string_decoder', 'timers', 'tls', 'trace_events', 'tty',
    'dgram', 'url', 'util', 'v8', 'vm', 'wasi', 'worker_threads', 'zlib'
}


# ─────────────────────────────────────────────────────────────────────
# Utility Functions
# ─────────────────────────────────────────────────────────────────────

def clean_python_package_name(import_name):
    """
    Given an import name like 'flask.views' or 'django.db.models', returns the base package 'flask' or 'django'.
    """
    return import_name.split('.')[0].strip().lower()

def clean_js_package_name(import_name):
    """
    Extracts the base package name from a JS import path.
    Handles scoped packages like @babel/core and standard packages like lodash/fp.
    """
    parts = import_name.strip().split('/')
    if not parts:
        return ""
    if parts[0].startswith('@'):
        if len(parts) >= 2:
            return f"{parts[0]}/{parts[1]}"
        return parts[0]
    return parts[0]

def resolve_python_version_from_env(package_name):
    """
    Resolves the installed version of a Python package using importlib.metadata.
    """
    try:
        return importlib.metadata.version(package_name)
    except importlib.metadata.PackageNotFoundError:
        # Try finding using lowercase or normalized names
        normalized_name = package_name.replace('_', '-')
        try:
            return importlib.metadata.version(normalized_name)
        except importlib.metadata.PackageNotFoundError:
            return "unknown"


def _parse_version_spec(spec_string: str) -> str:
    """
    Extracts a version from a PEP 508 requirement specifier.
    Examples: 'flask>=2.0,<3.0' → '2.0', 'requests==2.28.1' → '2.28.1'
    """
    spec = spec_string.strip()
    # Remove environment markers (e.g., ; python_version >= "3.8")
    spec = spec.split(';')[0].strip()
    # Remove extras (e.g., package[extra])
    spec = re.sub(r'\[.*?\]', '', spec)

    # Split at version operators
    parts = re.split(r'(==|>=|<=|>|<|~=|!=)', spec)
    pkg_name = parts[0].strip().lower()
    version = "unknown"
    if len(parts) > 2:
        version = parts[2].split(',')[0].strip()
    return pkg_name, version


# ═════════════════════════════════════════════════════════════════════
# STRATEGY 1/2: AST-Based Python Import Scanning (replaces regex)
# ═════════════════════════════════════════════════════════════════════

class _ImportVisitor(ast.NodeVisitor):
    """
    AST visitor that extracts all import names from Python source code.

    Advantages over regex:
    - Handles multi-line imports
    - Ignores imports inside comments/docstrings
    - Correctly parses 'from X.Y import Z'
    - Handles try/except ImportError patterns
    """
    def __init__(self):
        self.imports = set()

    def visit_Import(self, node):
        for alias in node.names:
            base = alias.name.split('.')[0].strip().lower()
            if base and base not in PYTHON_STDLIB:
                self.imports.add(base)
        self.generic_visit(node)

    def visit_ImportFrom(self, node):
        if node.module:
            base = node.module.split('.')[0].strip().lower()
            if base and base not in PYTHON_STDLIB:
                self.imports.add(base)
        self.generic_visit(node)


def _extract_imports_ast(file_path: str) -> set[str]:
    """
    Extracts import names from a Python file using AST parsing.
    Falls back to regex if the file has syntax errors (e.g. Python 2 source
    parsed by a Python 3 interpreter — common in legacy code).
    """
    try:
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            source = f.read()

        tree = ast.parse(source, filename=file_path)
        visitor = _ImportVisitor()
        visitor.visit(tree)
        return visitor.imports

    except (SyntaxError, ValueError):
        # Fallback to regex (Python 2 sources fail ast.parse on Py3)
        return _extract_imports_regex(file_path)
    except Exception:
        return set()


def _extract_imports_regex(file_path: str) -> set[str]:
    """
    Regex-based fallback for import extraction (used when AST parsing fails).
    """
    imports = set()
    import_regexes = [
        re.compile(r'^\s*import\s+([a-zA-Z0-9_\.,\s]+)'),
        re.compile(r'^\s*from\s+([a-zA-Z0-9_]+)\s+import')
    ]
    try:
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            for line in f:
                for regex in import_regexes:
                    match = regex.match(line)
                    if match:
                        raw_imports = match.group(1).split(',')
                        for imp in raw_imports:
                            pkg = clean_python_package_name(imp)
                            if pkg and pkg not in PYTHON_STDLIB:
                                imports.add(pkg)
    except Exception:
        pass
    return imports


def scan_python_imports(project_dir):
    """
    Recursively scans *.py files in project_dir for import statements using AST.
    Resolves versions from the local environment.
    Maps import names to correct PyPI package names using import_mapper.

    Filters out LOCAL modules (sibling .py files or local packages in the
    same project tree). Without this, `import helpers` from app.py would be
    treated as a third-party package called "helpers".
    """
    imported_packages = set()
    local_modules:  set[str] = set()    # `helpers.py`         → "helpers"
    local_packages: set[str] = set()    # `mypkg/__init__.py`  → "mypkg"

    # Folders we DON'T want to walk into:
    #   - venv/build/cache/dotfiles (already covered)
    #   - test directories: their fixture apps (`main_app`, `config_module_app`)
    #     would otherwise show up as third-party packages after PEP-503 normalization
    #   - docs: similar problem with example apps
    _IGNORED_DIRS = {
        '.venv', 'venv', 'env', '.git', '__pycache__', 'node_modules', '.tox',
        '.eggs', 'build', 'dist', '.mypy_cache', '.pytest_cache',
        'test', 'tests', 'testing', 'docs', 'doc', 'examples', 'example',
        'site-packages',
    }

    project_root_abs = os.path.abspath(project_dir)
    for root, dirs, files in os.walk(project_dir):
        # Only check directory names that live UNDER project_dir, not above.
        # Otherwise a project under e.g. `task1/tests/fixtures/tiny_app/` would
        # be skipped because the parent path contains 'tests'.
        try:
            rel = os.path.relpath(root, project_root_abs)
        except ValueError:
            rel = ""
        if rel != "." and rel:
            rel_parts = rel.replace("\\", "/").split("/")
            if any(p in _IGNORED_DIRS for p in rel_parts):
                # Prune so os.walk doesn't descend further either
                dirs[:] = []
                continue
        # Also prevent descent into ignored subdirs at this level
        dirs[:] = [d for d in dirs if d not in _IGNORED_DIRS]

        for file in files:
            if file.endswith('.py'):
                stem = file[:-3]
                if stem != '__init__':
                    local_modules.add(stem)
                file_path = os.path.join(root, file)
                imports = _extract_imports_ast(file_path)
                imported_packages.update(imports)

        if '__init__.py' in files:
            local_packages.add(os.path.basename(root))

    packages = []
    for pkg in imported_packages:
        if pkg in local_modules or pkg in local_packages:
            continue   # local file — not a third-party dependency

        pypi_name = resolve_pypi_name(pkg)
        version = resolve_python_version_from_env(pypi_name)

        if version == "unknown":
            version = resolve_python_version_from_env(pkg)

        packages.append({
            "name": pypi_name,
            "version": version,
            "type": "python",
            "source": "source_imports",
            "import_name": pkg
        })
    return packages


# ═════════════════════════════════════════════════════════════════════
# STRATEGY 3: Virtual Environment / Lockfile Inspection
# ═════════════════════════════════════════════════════════════════════

def scan_virtualenv(project_dir):
    """
    Scans for a Python virtual environment and extracts installed packages
    with their exact versions from .dist-info/METADATA files.

    Checks: .venv/, venv/, env/, .env/ (common virtualenv directory names)
    """
    packages = []
    venv_dirs = ['.venv', 'venv', 'env', '.env']

    for venv_name in venv_dirs:
        venv_path = os.path.join(project_dir, venv_name)
        if not os.path.isdir(venv_path):
            continue

        # Find site-packages directory
        site_packages = None
        for root, dirs, _ in os.walk(venv_path):
            if 'site-packages' in dirs:
                site_packages = os.path.join(root, 'site-packages')
                break

        if not site_packages:
            continue

        # Read .dist-info/METADATA files
        for item in os.listdir(site_packages):
            if item.endswith('.dist-info'):
                metadata_path = os.path.join(site_packages, item, 'METADATA')
                if not os.path.exists(metadata_path):
                    metadata_path = os.path.join(site_packages, item, 'PKG-INFO')

                if os.path.exists(metadata_path):
                    name = None
                    version = None
                    license_str = ""
                    license_expression = ""
                    license_classifier = ""
                    try:
                        with open(metadata_path, 'r', encoding='utf-8', errors='ignore') as f:
                            for line in f:
                                if line.startswith('Name:'):
                                    name = line.split(':', 1)[1].strip().lower()
                                elif line.startswith('Version:'):
                                    version = line.split(':', 1)[1].strip()
                                elif line.startswith('License:'):
                                    license_str = line.split(':', 1)[1].strip()
                                elif line.startswith('License-Expression:'):
                                    license_expression = line.split(':', 1)[1].strip()
                                elif line.startswith('Classifier: License ::'):
                                    # e.g. "Classifier: License :: OSI Approved :: MIT License"
                                    license_classifier = line.split('::')[-1].strip()
                    except Exception:
                        continue

                    if name and version:
                        # Prefer License-Expression (SPDX), then License header, then Classifier-derived
                        license_value = license_expression or license_str or license_classifier or ""
                        packages.append({
                            "name": name,
                            "version": version,
                            "type": "python",
                            "source": f"{venv_name}/site-packages",
                            "license": license_value,
                        })

        # Found a venv with packages, no need to check other venv dirs
        if packages:
            break

    return packages


def parse_pipfile_lock(project_dir):
    """
    Parses Pipfile.lock (JSON format) for exact pinned dependency versions.
    """
    lock_path = os.path.join(project_dir, 'Pipfile.lock')
    if not os.path.exists(lock_path):
        return []

    packages = []
    try:
        with open(lock_path, 'r', encoding='utf-8') as f:
            data = json.load(f)

        for section in ['default', 'develop']:
            if section not in data:
                continue
            for pkg_name, pkg_info in data[section].items():
                version = pkg_info.get('version', 'unknown')
                # Pipfile.lock uses "==1.2.3" format
                if version.startswith('=='):
                    version = version[2:]
                packages.append({
                    "name": pkg_name.lower(),
                    "version": version,
                    "type": "python",
                    "source": "Pipfile.lock"
                })
    except Exception as e:
        print(f"Warning: Error parsing Pipfile.lock: {e}")

    return packages


def parse_poetry_lock(project_dir):
    """
    Parses poetry.lock (TOML format) for exact pinned dependency versions.
    Uses regex-based parsing to avoid requiring a TOML library.
    """
    lock_path = os.path.join(project_dir, 'poetry.lock')
    if not os.path.exists(lock_path):
        return []

    packages = []
    try:
        with open(lock_path, 'r', encoding='utf-8') as f:
            content = f.read()

        # Parse [[package]] blocks
        # Each block has name = "..." and version = "..."
        package_blocks = re.split(r'\[\[package\]\]', content)

        for block in package_blocks:
            name_match = re.search(r'name\s*=\s*"([^"]+)"', block)
            version_match = re.search(r'version\s*=\s*"([^"]+)"', block)

            if name_match and version_match:
                packages.append({
                    "name": name_match.group(1).lower(),
                    "version": version_match.group(1),
                    "type": "python",
                    "source": "poetry.lock"
                })
    except Exception as e:
        print(f"Warning: Error parsing poetry.lock: {e}")

    return packages


def parse_uv_lock(project_dir):
    """
    Parses uv.lock (TOML format) for exact pinned dependency versions.
    """
    lock_path = os.path.join(project_dir, 'uv.lock')
    if not os.path.exists(lock_path):
        return []

    packages = []
    try:
        with open(lock_path, 'r', encoding='utf-8') as f:
            content = f.read()

        # uv.lock uses [[package]] blocks similar to poetry.lock
        package_blocks = re.split(r'\[\[package\]\]', content)
        for block in package_blocks:
            name_match = re.search(r'name\s*=\s*"([^"]+)"', block)
            version_match = re.search(r'version\s*=\s*"([^"]+)"', block)
            if name_match and version_match:
                packages.append({
                    "name": name_match.group(1).lower(),
                    "version": version_match.group(1),
                    "type": "python",
                    "source": "uv.lock"
                })
    except Exception:
        pass
    return packages


# ═════════════════════════════════════════════════════════════════════
# STRATEGY 4: Setup.py / Setup.cfg / Pyproject.toml Parsing
# ═════════════════════════════════════════════════════════════════════

def parse_pyproject_toml(project_dir):
    """
    Parses pyproject.toml for dependency declarations.

    Supports:
    - PEP 621: [project].dependencies
    - Poetry: [tool.poetry.dependencies]
    - Flit: [tool.flit.metadata].requires
    """
    toml_path = os.path.join(project_dir, 'pyproject.toml')
    if not os.path.exists(toml_path):
        return []

    packages = []
    try:
        # Try built-in tomllib (Python 3.11+)
        try:
            import tomllib
            with open(toml_path, 'rb') as f:
                data = tomllib.load(f)
        except ImportError:
            # Try tomli backport
            try:
                import tomli
                with open(toml_path, 'rb') as f:
                    data = tomli.load(f)
            except ImportError:
                # Fallback: regex-based parsing
                return _parse_pyproject_toml_regex(toml_path)

        # PEP 621: [project].dependencies
        project_deps = data.get('project', {}).get('dependencies', [])
        for dep in project_deps:
            if isinstance(dep, str):
                pkg_name, version = _parse_version_spec(dep)
                if pkg_name:
                    packages.append({
                        "name": pkg_name,
                        "version": version,
                        "type": "python",
                        "source": "pyproject.toml"
                    })

        # PEP 621: [project].optional-dependencies
        opt_deps = data.get('project', {}).get('optional-dependencies', {})
        for group, deps in opt_deps.items():
            for dep in deps:
                if isinstance(dep, str):
                    pkg_name, version = _parse_version_spec(dep)
                    if pkg_name:
                        packages.append({
                            "name": pkg_name,
                            "version": version,
                            "type": "python",
                            "source": f"pyproject.toml[{group}]"
                        })

        # Poetry: [tool.poetry.dependencies]
        poetry_deps = data.get('tool', {}).get('poetry', {}).get('dependencies', {})
        for pkg_name, version_spec in poetry_deps.items():
            if pkg_name.lower() == 'python':
                continue
            version = "unknown"
            if isinstance(version_spec, str):
                version = version_spec.lstrip('^~>=<!')
            elif isinstance(version_spec, dict):
                version = version_spec.get('version', 'unknown').lstrip('^~>=<!')
            packages.append({
                "name": pkg_name.lower(),
                "version": version,
                "type": "python",
                "source": "pyproject.toml[poetry]"
            })

        # Poetry dev dependencies
        poetry_dev = data.get('tool', {}).get('poetry', {}).get('dev-dependencies', {})
        for pkg_name, version_spec in poetry_dev.items():
            version = "unknown"
            if isinstance(version_spec, str):
                version = version_spec.lstrip('^~>=<!')
            elif isinstance(version_spec, dict):
                version = version_spec.get('version', 'unknown').lstrip('^~>=<!')
            packages.append({
                "name": pkg_name.lower(),
                "version": version,
                "type": "python",
                "source": "pyproject.toml[poetry-dev]"
            })

    except Exception as e:
        print(f"Warning: Error parsing pyproject.toml: {e}")

    return packages


def _parse_pyproject_toml_regex(toml_path):
    """
    Regex-based fallback for parsing pyproject.toml when no TOML library is available.
    Handles the most common PEP 621 dependencies format.
    """
    packages = []
    try:
        with open(toml_path, 'r', encoding='utf-8') as f:
            content = f.read()

        # Find dependencies = [...] block
        deps_match = re.search(
            r'dependencies\s*=\s*\[(.*?)\]',
            content,
            re.DOTALL
        )
        if deps_match:
            deps_str = deps_match.group(1)
            # Extract quoted strings
            for dep in re.findall(r'"([^"]+)"', deps_str):
                pkg_name, version = _parse_version_spec(dep)
                if pkg_name:
                    packages.append({
                        "name": pkg_name,
                        "version": version,
                        "type": "python",
                        "source": "pyproject.toml"
                    })
    except Exception:
        pass
    return packages


def parse_setup_cfg(project_dir):
    """
    Parses setup.cfg for dependency declarations.
    Reads [options].install_requires (multi-line format).
    """
    cfg_path = os.path.join(project_dir, 'setup.cfg')
    if not os.path.exists(cfg_path):
        return []

    packages = []
    try:
        import configparser
        config = configparser.ConfigParser()
        config.read(cfg_path, encoding='utf-8')

        install_requires = config.get('options', 'install_requires', fallback='')
        if install_requires:
            for line in install_requires.strip().splitlines():
                line = line.strip()
                if line and not line.startswith('#'):
                    pkg_name, version = _parse_version_spec(line)
                    if pkg_name:
                        packages.append({
                            "name": pkg_name,
                            "version": version,
                            "type": "python",
                            "source": "setup.cfg"
                        })
    except Exception as e:
        print(f"Warning: Error parsing setup.cfg: {e}")

    return packages


def parse_setup_py(project_dir):
    """
    Safely parses setup.py using AST to extract install_requires.
    Does NOT execute setup.py — uses static analysis only.
    """
    setup_path = os.path.join(project_dir, 'setup.py')
    if not os.path.exists(setup_path):
        return []

    packages = []
    try:
        with open(setup_path, 'r', encoding='utf-8') as f:
            source = f.read()

        tree = ast.parse(source)

        for node in ast.walk(tree):
            # Look for setup() or setuptools.setup() calls
            if isinstance(node, ast.Call):
                func_name = ""
                if isinstance(node.func, ast.Name):
                    func_name = node.func.id
                elif isinstance(node.func, ast.Attribute):
                    func_name = node.func.attr

                if func_name == 'setup':
                    for keyword in node.keywords:
                        if keyword.arg == 'install_requires':
                            # Extract list of strings
                            if isinstance(keyword.value, ast.List):
                                for elt in keyword.value.elts:
                                    if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                                        pkg_name, version = _parse_version_spec(elt.value)
                                        if pkg_name:
                                            packages.append({
                                                "name": pkg_name,
                                                "version": version,
                                                "type": "python",
                                                "source": "setup.py"
                                            })

            # Also look for variable assignments like:
            # install_requires = ['flask>=2.0', ...]
            elif isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name) and target.id == 'install_requires':
                        if isinstance(node.value, ast.List):
                            for elt in node.value.elts:
                                if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                                    pkg_name, version = _parse_version_spec(elt.value)
                                    if pkg_name:
                                        packages.append({
                                            "name": pkg_name,
                                            "version": version,
                                            "type": "python",
                                            "source": "setup.py"
                                        })
    except Exception as e:
        print(f"Warning: Error parsing setup.py: {e}")

    return packages


# ═════════════════════════════════════════════════════════════════════
# EXISTING: requirements.txt and package.json parsers
# ═════════════════════════════════════════════════════════════════════

def parse_requirements_txt(file_path):
    """
    Parses a requirements.txt file and extracts packages and versions.
    """
    packages = []
    try:
        with open(file_path, 'r', encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                # Ignore comments and empty lines
                if not line or line.startswith('#') or line.startswith('-r'):
                    continue
                # Split at version operators: ==, >=, <=, >, <, ~=, !=
                parts = re.split(r'(==|>=|<=|>|<|~=|!=)', line)
                pkg_name = parts[0].strip().lower()
                version = "unknown"
                if len(parts) > 2:
                    version = parts[2].split(';')[0].strip() # Strip environment markers like ; python_version > '3.0'
                packages.append({
                    "name": pkg_name,
                    "version": version,
                    "type": "python",
                    "source": os.path.basename(file_path)
                })
    except Exception as e:
        print(f"Error parsing {file_path}: {e}")
    return packages

# ═════════════════════════════════════════════════════════════════════
# Go modules parser  (go.mod + go.sum)
# ═════════════════════════════════════════════════════════════════════

# go.mod `require module version` (top-level single-line or inside a block)
_GO_REQUIRE_RE = re.compile(
    r"^\s*(?P<mod>[^\s]+)\s+(?P<ver>v[\d][^\s]*)(?:\s+//\s*(?P<comment>.*))?$"
)


def parse_go_mod(file_path: str) -> list[dict]:
    """Parse go.mod for declared module + require statements.

    Captures both single-line `require X v1.0.0` and grouped
    `require ( X v1.0.0\\n Y v2.0.0 )` forms. Excludes indirect deps where
    flagged via `// indirect` comment? — we KEEP them (Trivy does too) since
    they're still in the dependency graph.
    """
    packages: list[dict] = []
    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()
    except OSError:
        return packages

    in_require_block = False
    for raw in lines:
        line = raw.rstrip()
        s = line.strip()
        if not s or s.startswith("//"):
            continue
        if s.startswith("require ("):
            in_require_block = True
            continue
        if in_require_block and s == ")":
            in_require_block = False
            continue
        if in_require_block:
            m = _GO_REQUIRE_RE.match(line)
            if m:
                packages.append({
                    "name":    m.group("mod"),
                    "version": m.group("ver"),
                    "type":    "go",
                    "source":  "go.mod",
                })
            continue
        # Single-line require
        if s.startswith("require "):
            tail = s[len("require "):].strip()
            m = _GO_REQUIRE_RE.match(tail)
            if m:
                packages.append({
                    "name":    m.group("mod"),
                    "version": m.group("ver"),
                    "type":    "go",
                    "source":  "go.mod",
                })
    return packages


# go.sum line: `<module> <version>[/go.mod] h1:<hash>`
_GO_SUM_RE = re.compile(r"^(?P<mod>\S+)\s+(?P<ver>v\S+?)(?:/go\.mod)?\s+h1:")


def parse_go_sum(file_path: str) -> list[dict]:
    """Parse go.sum for the full transitive dependency tree (resolved versions)."""
    packages: list[dict] = []
    seen: set[tuple[str, str]] = set()
    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                m = _GO_SUM_RE.match(line.strip())
                if not m:
                    continue
                key = (m.group("mod"), m.group("ver"))
                if key in seen:
                    continue
                seen.add(key)
                packages.append({
                    "name":    m.group("mod"),
                    "version": m.group("ver"),
                    "type":    "go",
                    "source":  "go.sum",
                })
    except OSError:
        pass
    return packages


# ═════════════════════════════════════════════════════════════════════
# Cargo.lock parser  (Rust)
# ═════════════════════════════════════════════════════════════════════

def parse_cargo_lock(file_path: str) -> list[dict]:
    """Parse Cargo.lock (TOML with [[package]] array of tables).

    Captures every resolved (name, version) pair, plus license if a comment
    in the same block mentions it (rare; Cargo.lock doesn't store license).
    """
    try:
        import tomllib
    except ImportError:
        try:
            import tomli as tomllib  # type: ignore
        except ImportError:
            return []
    packages: list[dict] = []
    try:
        with open(file_path, "rb") as f:
            data = tomllib.load(f)
    except Exception:
        return packages

    seen: set[tuple[str, str]] = set()
    for pkg in (data.get("package") or []):
        if not isinstance(pkg, dict):
            continue
        name    = pkg.get("name")
        version = pkg.get("version")
        if not (name and version):
            continue
        key = (name, version)
        if key in seen:
            continue
        seen.add(key)
        packages.append({
            "name":    name.lower(),
            "version": version,
            "type":    "rust",
            "source":  "Cargo.lock",
        })
    return packages


# ═════════════════════════════════════════════════════════════════════
# License helper — normalise the many shapes vendors use
# ═════════════════════════════════════════════════════════════════════

def _format_license(value) -> str:
    """Normalise the various license-field shapes into a single string.

    Accepts: str ("MIT"), dict ({"type": "MIT"}), list (multiple licenses),
    or SPDX expressions. Returns "" if no usable info."""
    if not value:
        return ""
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, dict):
        # npm-style: {"type": "MIT", "url": "..."}
        for k in ("expression", "id", "name", "type"):
            v = value.get(k)
            if isinstance(v, str) and v.strip():
                return v.strip()
        # license dict with nested license.id (CycloneDX style)
        inner = value.get("license") or {}
        if isinstance(inner, dict):
            for k in ("id", "name"):
                v = inner.get(k)
                if isinstance(v, str) and v.strip():
                    return v.strip()
        return ""
    if isinstance(value, list):
        parts = [_format_license(v) for v in value]
        parts = [p for p in parts if p]
        if not parts:
            return ""
        # Join multi-license values with OR (SPDX expression style)
        return " OR ".join(parts) if len(parts) > 1 else parts[0]
    return ""


# ═════════════════════════════════════════════════════════════════════
# pylock.toml parser  (PEP 751 — finalized 2024)
# ═════════════════════════════════════════════════════════════════════

def parse_pylock_toml(file_path: str) -> list[dict]:
    """Parse a PEP 751 pylock.toml file.

    Format (https://peps.python.org/pep-0751/):
        lock-version = "1.0"
        [[packages]]
        name = "requests"
        version = "2.31.0"
        ...
    """
    try:
        import tomllib
    except ImportError:
        try:
            import tomli as tomllib  # type: ignore
        except ImportError:
            return []
    packages: list[dict] = []
    try:
        with open(file_path, "rb") as f:
            data = tomllib.load(f)
    except Exception:
        return []
    for pkg in data.get("packages", []) or []:
        if not isinstance(pkg, dict):
            continue
        name = pkg.get("name")
        version = pkg.get("version")
        # PEP 751 allows a [packages.license] table or a string under "license"
        lic = _format_license(pkg.get("license") or pkg.get("licenses"))
        if name and version:
            packages.append({
                "name":    name.lower(),
                "version": version,
                "type":    "python",
                "source":  "pylock.toml",
                "license": lic,
            })
    return packages


# ═════════════════════════════════════════════════════════════════════
# yarn.lock parser  (yarn v1 classic + v2+ berry/YAML)
# ═════════════════════════════════════════════════════════════════════

# Matches the top-level pattern key of a yarn.lock block. Both formats use
# patterns like `"express@^4.18.0":` (v1) or `"express@npm:^4.18.0":` (v2).
# Captures the bare package name (left of @, handling @scope/pkg).
_YARN_PATTERN_RE = re.compile(
    r"""^
        "?                                  # optional opening quote
        (?P<name>@?[A-Za-z0-9][\w.\-]*(?:/[A-Za-z0-9][\w.\-]*)?)
        @                                   # version separator
        (?:(?:npm|patch|workspace|git|portal|file|link):)?  # optional protocol
        [^"\n]*?                            # version spec (whatever follows)
        "?:\s*$
    """,
    re.VERBOSE,
)

# Matches the `version "X.Y.Z"` (v1) or `version: X.Y.Z` (v2) line inside a block.
_YARN_VERSION_RE = re.compile(
    r"""^\s+
        "?version"?:?\s+
        "?(?P<ver>[^"\s]+)"?
    """,
    re.VERBOSE,
)


def parse_yarn_lock(file_path: str) -> list[dict]:
    """Parse a yarn.lock file (v1 classic or v2+ berry).

    Returns a list of package dicts compatible with the rest of dependency_parser.

    Handles:
    - v1 classic top-level patterns: `"@babel/core@^7.18.0", "@babel/core@7.18.0":`
    - v2+ berry: `"@babel/core@npm:^7.18.0":` + body uses `version:` (YAML)
    - Quoted and unquoted patterns
    - Multi-pattern keys (comma-separated)
    - @scoped packages
    """
    packages: list[dict] = []
    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()
    except OSError:
        return packages

    # State: current pattern names from the most recent header, awaiting a version
    current_names: list[str] = []
    current_version: str | None = None

    def flush():
        nonlocal current_version
        if current_names and current_version:
            # Multiple patterns may share one resolved version (e.g.
            # "express@^4.0, express@~4.18": → all resolve to one version).
            # Dedup by name.
            seen_in_flush: set[str] = set()
            for raw_name in current_names:
                name = raw_name.lower()
                if name in seen_in_flush:
                    continue
                seen_in_flush.add(name)
                packages.append({
                    "name":    name,
                    "version": current_version,
                    "type":    "javascript",
                    "source":  "yarn.lock",
                })
        current_names.clear()
        current_version = None

    for raw in lines:
        line = raw.rstrip("\n")
        # Blank or comment terminates a block
        if not line.strip() or line.lstrip().startswith("#"):
            if current_version:
                flush()
            continue

        # Header (column-0): `name@spec:` possibly with multiple comma-separated
        # patterns. Yarn v1 emits exactly this.
        if line and not line[0].isspace():
            # Strip trailing colon and split on commas (multi-pattern keys)
            stripped = line.rstrip()
            if stripped.endswith(":"):
                if current_version:
                    flush()
                inner = stripped[:-1]
                # Split on commas only if outside of quoted patterns
                patterns: list[str] = []
                buf: list[str] = []
                in_quote = False
                for ch in inner:
                    if ch == '"':
                        in_quote = not in_quote
                        buf.append(ch)
                    elif ch == "," and not in_quote:
                        patterns.append("".join(buf).strip())
                        buf = []
                    else:
                        buf.append(ch)
                if buf:
                    patterns.append("".join(buf).strip())

                for p in patterns:
                    m = _YARN_PATTERN_RE.match(p + ":")  # restore trailing colon for the regex
                    if m:
                        current_names.append(m.group("name"))
            continue

        # Body line — look for version
        m = _YARN_VERSION_RE.match(line)
        if m and current_names and current_version is None:
            current_version = m.group("ver")

    # Last block
    if current_version:
        flush()

    return packages


# ═════════════════════════════════════════════════════════════════════
# pnpm-lock.yaml parser  (supports lockfileVersion 5, 6, 9)
# ═════════════════════════════════════════════════════════════════════

# Match a pnpm `packages:` key in two flavours:
#   v5:   /express/4.18.2 or /@babel/core/7.18.6
#   v6+:  /express@4.18.2 or /@babel/core@7.18.6 or express@4.18.2
# Plus disambiguation suffix in parens, e.g. /@babel/core@7.18.6(peer@1.0.0)
_PNPM_KEY_AT_RE = re.compile(
    r"^(?P<name>@?[\w.\-]+(?:/[\w.\-]+)?)@(?P<ver>[\w.\-+]+)"
)


def _parse_pnpm_key(key: str) -> tuple[str, str] | None:
    """Parse a pnpm packages-key into (name, version). Returns None if not parseable."""
    if not key:
        return None
    # Strip leading slash and any peer-dep disambiguation `(...)` suffix.
    k = key.lstrip("/")
    paren = k.find("(")
    if paren > 0:
        k = k[:paren]

    # v6+ style: <name>@<version>
    m = _PNPM_KEY_AT_RE.match(k)
    if m:
        return m.group("name"), m.group("ver")

    # v5 style: <name>/<version> (possibly with scoped name)
    if "/" in k:
        head, tail = k.rsplit("/", 1)
        if tail and tail[0].isdigit():
            return head, tail
    return None


def parse_pnpm_lock(file_path: str) -> list[dict]:
    """Parse a pnpm-lock.yaml file.

    pnpm publishes lockfileVersion 5, 6, 9 (and minor variants). The
    universally-present `packages:` mapping has one entry per resolved
    package; the key encodes (name, version). We don't care which version
    of pnpm produced the file — we just walk every key.
    """
    try:
        import yaml
    except ImportError:
        print(f"[parser] PyYAML not installed — cannot parse {file_path}")
        return []

    packages: list[dict] = []
    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            data = yaml.safe_load(f)
    except Exception as e:
        print(f"[parser] failed to parse {file_path}: {e}")
        return []

    if not isinstance(data, dict):
        return []

    pkgs_section = data.get("packages") or {}
    seen: set[tuple[str, str]] = set()
    for key, info in pkgs_section.items():
        parsed = _parse_pnpm_key(str(key))
        if not parsed:
            continue
        name, version = parsed
        norm = (name.lower(), version)
        if norm in seen:
            continue
        seen.add(norm)
        lic = ""
        if isinstance(info, dict):
            lic = _format_license(info.get("license") or info.get("licenses"))
        packages.append({
            "name":    name.lower(),
            "version": version,
            "type":    "javascript",
            "source":  "pnpm-lock.yaml",
            "license": lic,
        })
    return packages


def parse_package_json(project_dir):
    """
    Parses package.json and matches versions against package-lock.json if available.
    Also extracts transitive dependencies from package-lock.json if present.
    """
    package_json_path = os.path.join(project_dir, 'package.json')
    package_lock_path = os.path.join(project_dir, 'package-lock.json')
    
    if not os.path.exists(package_json_path):
        return []
        
    packages = []
    try:
        with open(package_json_path, 'r', encoding='utf-8') as f:
            data = json.load(f)
            
        # Get declared direct dependencies
        declared = {}
        for key in ['dependencies', 'devDependencies']:
            if key in data:
                for pkg, spec in data[key].items():
                    declared[pkg.lower()] = spec
                    
        # Parse package-lock.json for accurate versions and transitive dependencies
        locked_direct = {}
        transitive_deps = []  # list of (pkg_name, version)
        
        if os.path.exists(package_lock_path):
            try:
                with open(package_lock_path, 'r', encoding='utf-8') as lf:
                    lock_data = json.load(lf)
                
                all_lock_entries = []  # list of (pkg_name, version)
                
                # Per-entry license info (lockfile sometimes carries it)
                lock_license: dict[str, str] = {}

                # Support package-lock.json v2/v3 (packages key)
                if 'packages' in lock_data:
                    for key, info in lock_data['packages'].items():
                        if key:  # Empty key is the root package
                            parts = key.split('node_modules/')
                            if len(parts) > 1:
                                pkg_name = parts[-1].lower()
                                if 'version' in info:
                                    all_lock_entries.append((pkg_name, info['version']))
                                    if info.get('license'):
                                        lock_license[pkg_name] = _format_license(info['license'])

                # Support package-lock.json v1 (dependencies key)
                elif 'dependencies' in lock_data:
                    def walk_v1(d):
                        for pkg, info in d.items():
                            if 'version' in info:
                                all_lock_entries.append((pkg.lower(), info['version']))
                            if 'dependencies' in info:
                                walk_v1(info['dependencies'])
                    walk_v1(lock_data['dependencies'])

                # Separate direct from transitive dependencies
                seen_transitive = set()
                for pkg_name, version in all_lock_entries:
                    if pkg_name in declared:
                        locked_direct[pkg_name] = version
                    else:
                        if (pkg_name, version) not in seen_transitive:
                            seen_transitive.add((pkg_name, version))
                            transitive_deps.append((pkg_name, version))

            except Exception as le:
                print(f"Warning: Failed to parse package-lock.json: {le}")
                lock_license = {}

        # License from the host package.json (rarely relevant — it's the project's own)
        host_license = _format_license(data.get('license') or data.get('licenses'))

        # 1. Add direct dependencies
        for pkg, spec in declared.items():
            version = locked_direct.get(pkg, spec.replace('^', '').replace('~', ''))
            packages.append({
                "name": pkg,
                "version": version,
                "type": "javascript",
                "source": "package.json",
                "license": lock_license.get(pkg, ""),
            })

        # 2. Add transitive dependencies
        for pkg_name, version in transitive_deps:
            packages.append({
                "name": pkg_name,
                "version": version,
                "type": "javascript",
                "source": "package-lock.json (transitive)",
                "license": lock_license.get(pkg_name, ""),
            })
            
    except Exception as e:
        print(f"Error parsing package.json: {e}")
    return packages


# ═════════════════════════════════════════════════════════════════════
# JS Import Scanning (existing, unchanged)
# ═════════════════════════════════════════════════════════════════════

def scan_js_imports(project_dir):
    """
    Recursively scans *.js, *.jsx, *.ts, *.tsx files in project_dir for require/import.
    Resolves versions from node_modules/<package>/package.json.
    """
    imported_packages = set()
    import_regex = re.compile(r'import\s+.*\s+from\s+[\'"]([^\'"]+)[\'"]')
    require_regex = re.compile(r'require\s*\(\s*[\'"]([^\'"]+)[\'"]\s*\)')
    
    for root, _, files in os.walk(project_dir):
        if any(ignored in root.replace('\\', '/').split('/') for ignored in ['node_modules', '.git', 'dist', 'build']):
            continue
            
        for file in files:
            if file.endswith(('.js', '.jsx', '.ts', '.tsx')):
                try:
                    with open(os.path.join(root, file), 'r', encoding='utf-8', errors='ignore') as f:
                        for line in f:
                            # Test import
                            for match in import_regex.finditer(line):
                                pkg_path = match.group(1)
                                if not pkg_path.startswith('.'):
                                    pkg = clean_js_package_name(pkg_path)
                                    if pkg and pkg not in NODE_STDLIB:
                                        imported_packages.add(pkg)
                            # Test require
                            for match in require_regex.finditer(line):
                                pkg_path = match.group(1)
                                if not pkg_path.startswith('.'):
                                    pkg = clean_js_package_name(pkg_path)
                                    if pkg and pkg not in NODE_STDLIB:
                                        imported_packages.add(pkg)
                except Exception as e:
                    print(f"Error reading file {file}: {e}")
                    
    packages = []
    for pkg in imported_packages:
        # Resolve version from node_modules/<package>/package.json
        version = "unknown"
        pkg_json_path = os.path.join(project_dir, 'node_modules', pkg, 'package.json')
        if os.path.exists(pkg_json_path):
            try:
                with open(pkg_json_path, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                    version = data.get('version', 'unknown')
            except Exception:
                pass
        
        packages.append({
            "name": pkg,
            "version": version,
            "type": "javascript",
            "source": "source_imports"
        })
    return packages


# ═════════════════════════════════════════════════════════════════════
# HOST PACKAGE METADATA: name + version of the project itself
# ═════════════════════════════════════════════════════════════════════

def extract_host_package(project_dir: str) -> dict | None:
    """Return the host project's own name + version + ecosystem, if discoverable.

    Reads the project's own manifest (not its dependencies):
      - package.json     → {name, version}      [javascript]
      - pyproject.toml   → [project]/[tool.poetry] name + version  [python]
      - setup.py / setup.cfg → name + version  [python]

    Returned shape:
      {"name": str, "version": str, "ecosystem": "javascript"|"python"}

    Returns None if no manifest declares the host's own identity.
    """
    # --- package.json (JavaScript) ---
    pj = os.path.join(project_dir, "package.json")
    if os.path.exists(pj):
        try:
            with open(pj, "r", encoding="utf-8") as f:
                data = json.load(f)
            name = data.get("name")
            version = data.get("version")
            if name and version:
                return {"name": name, "version": version, "ecosystem": "javascript"}
        except Exception:
            pass

    # --- pyproject.toml (Python) ---
    py = os.path.join(project_dir, "pyproject.toml")
    if os.path.exists(py):
        try:
            import tomllib
            with open(py, "rb") as f:
                data = tomllib.load(f)
            proj = data.get("project") or {}
            name = proj.get("name")
            version = proj.get("version")
            if not (name and version):
                poetry = (data.get("tool") or {}).get("poetry") or {}
                name = poetry.get("name") or name
                version = poetry.get("version") or version
            if name and version:
                return {"name": name, "version": version, "ecosystem": "python"}
        except Exception:
            pass

    # --- setup.py (Python) — best-effort regex ---
    sp = os.path.join(project_dir, "setup.py")
    if os.path.exists(sp):
        try:
            text = open(sp, encoding="utf-8", errors="replace").read()
            n = re.search(r"name\s*=\s*['\"]([^'\"]+)['\"]", text)
            v = re.search(r"version\s*=\s*['\"]([^'\"]+)['\"]", text)
            if n and v:
                return {"name": n.group(1), "version": v.group(1), "ecosystem": "python"}
        except Exception:
            pass

    return None


# ═════════════════════════════════════════════════════════════════════
# MAIN ORCHESTRATOR: Priority-Based Dependency Extraction
# ═════════════════════════════════════════════════════════════════════

def extract_dependencies(project_dir):
    """
    Orchestrates the entire dependency extraction process using a
    priority-based strategy chain.

    Priority order (Python):
      1. Lockfiles (Pipfile.lock, poetry.lock, uv.lock) → exact versions
      2. Virtual env (.venv/site-packages/) → exact installed versions
      3. Manifest files (requirements.txt, pyproject.toml, setup.cfg, setup.py)
      4. AST-based import scanning → names + importlib.metadata versions
      5. Import name → PyPI name mapping (via import_mapper.py)

    Priority order (JavaScript):
      1. package.json + package-lock.json → direct + transitive deps
      2. Source import/require scanning as fallback
    """
    project_dir = os.path.abspath(project_dir)
    packages = []
    python_found_from_manifest = False
    js_found_from_manifest = False

    # ── Python Strategy 1: Lockfiles (highest priority) ──────────
    lockfile_packages = []
    lockfile_packages.extend(parse_pipfile_lock(project_dir))
    lockfile_packages.extend(parse_poetry_lock(project_dir))
    lockfile_packages.extend(parse_uv_lock(project_dir))
    # PEP 751 pylock.toml — new standard, supported by uv/PDM/etc.
    pylock_path = os.path.join(project_dir, "pylock.toml")
    if os.path.exists(pylock_path):
        pylock_packages = parse_pylock_toml(pylock_path)
        if pylock_packages:
            lockfile_packages.extend(pylock_packages)
            print(f"[parser] Found {len(pylock_packages)} packages from pylock.toml")

    if lockfile_packages:
        packages.extend(lockfile_packages)
        python_found_from_manifest = True
        print(f"[parser] Found {len(lockfile_packages)} packages from lockfiles")

    # ── Python Strategy 2: Virtual Environment ───────────────────
    venv_packages = scan_virtualenv(project_dir)
    if venv_packages:
        packages.extend(venv_packages)
        python_found_from_manifest = True
        print(f"[parser] Found {len(venv_packages)} packages from virtual environment")

    # ── Go modules + Rust Cargo.lock (recursive) ──────────────────
    _SKIP_OTHER_LANGS = {
        '.venv', 'venv', 'env', '.env', '.git', '.hg', '.svn',
        '__pycache__', 'node_modules', '.tox', '.eggs',
        'build', 'dist', '.mypy_cache', '.pytest_cache', 'site-packages',
        'target',  # Rust build dir
        'vendor',  # Go vendor dir — these are vendored copies, not the source
    }
    for root, dirs, files in os.walk(project_dir):
        dirs[:] = [d for d in dirs if d not in _SKIP_OTHER_LANGS]
        # Go: prefer go.sum (full transitive tree); fall back to go.mod
        if 'go.sum' in files:
            sub = parse_go_sum(os.path.join(root, 'go.sum'))
            if sub:
                packages.extend(sub)
                rel = os.path.relpath(root, project_dir)
                print(f"[parser] Found {len(sub)} packages from {rel}/go.sum" if rel != '.' else f"[parser] Found {len(sub)} packages from go.sum")
        elif 'go.mod' in files:
            sub = parse_go_mod(os.path.join(root, 'go.mod'))
            if sub:
                packages.extend(sub)
                rel = os.path.relpath(root, project_dir)
                print(f"[parser] Found {len(sub)} packages from {rel}/go.mod" if rel != '.' else f"[parser] Found {len(sub)} packages from go.mod")
        # Rust: Cargo.lock has the full resolved tree
        if 'Cargo.lock' in files:
            sub = parse_cargo_lock(os.path.join(root, 'Cargo.lock'))
            if sub:
                packages.extend(sub)
                rel = os.path.relpath(root, project_dir)
                print(f"[parser] Found {len(sub)} packages from {rel}/Cargo.lock" if rel != '.' else f"[parser] Found {len(sub)} packages from Cargo.lock")

    # ── Python Strategy 3: Manifest Files ────────────────────────
    # Walk the WHOLE project tree for any requirements*.txt — Trivy does this
    # and it's how real projects like Watchdog ship a `docs/requirements.txt`.
    # We skip venv/git/node_modules/etc but DO recurse into docs/tests/examples
    # (test/doc deps often pin vulnerable versions, and Trivy reports them too).
    _SKIP_FOR_REQ_DISCOVERY = {
        '.venv', 'venv', 'env', '.env',
        '.git', '.hg', '.svn',
        '__pycache__', 'node_modules', '.tox', '.eggs',
        'build', 'dist', '.mypy_cache', '.pytest_cache',
        'site-packages',
    }
    seen_req_files: set[str] = set()
    for root, dirs, files in os.walk(project_dir):
        # In-place modify `dirs` so os.walk doesn't descend into skip dirs
        dirs[:] = [d for d in dirs if d not in _SKIP_FOR_REQ_DISCOVERY]
        for f in files:
            if not f.endswith('.txt'):
                continue
            # Match: requirements.txt, requirements-dev.txt, requirements_dev.txt
            if f == 'requirements.txt' or f.startswith('requirements-') or f.startswith('requirements_'):
                fp = os.path.join(root, f)
                if fp in seen_req_files:
                    continue
                seen_req_files.add(fp)
                req_packages = parse_requirements_txt(fp)
                if req_packages:
                    packages.extend(req_packages)
                    python_found_from_manifest = True
                    rel = os.path.relpath(fp, project_dir)
                    print(f"[parser] Found {len(req_packages)} packages from {rel}")

    # pyproject.toml
    pyproject_packages = parse_pyproject_toml(project_dir)
    if pyproject_packages:
        packages.extend(pyproject_packages)
        python_found_from_manifest = True
        print(f"[parser] Found {len(pyproject_packages)} packages from pyproject.toml")

    # setup.cfg
    setup_cfg_packages = parse_setup_cfg(project_dir)
    if setup_cfg_packages:
        packages.extend(setup_cfg_packages)
        python_found_from_manifest = True
        print(f"[parser] Found {len(setup_cfg_packages)} packages from setup.cfg")

    # setup.py
    setup_py_packages = parse_setup_py(project_dir)
    if setup_py_packages:
        packages.extend(setup_py_packages)
        python_found_from_manifest = True
        print(f"[parser] Found {len(setup_py_packages)} packages from setup.py")

    # ── Python Strategy 4+5: AST Import Scanning + Import Mapping ─
    # Always run import scanning to catch undeclared dependencies
    import_packages = scan_python_imports(project_dir)
    if import_packages:
        packages.extend(import_packages)
        print(f"[parser] Found {len(import_packages)} packages from source import scanning (AST)")

    # ── JavaScript: walk the project tree for every package.json ─────
    # Real-world Node projects scatter package.json files in subdirs
    # (e.g. monorepos, nicegui's elements/*/package.json, examples/*/).
    # Trivy walks the tree; we now do too. Same ignore set as requirements.
    _SKIP_JS_DISCOVERY = {
        '.venv', 'venv', 'env', '.env',
        '.git', '.hg', '.svn',
        '__pycache__', 'node_modules', '.tox', '.eggs',
        'build', 'dist', '.mypy_cache', '.pytest_cache',
        'site-packages',
    }
    js_packages_total: list[dict] = []
    seen_js_dirs: set[str] = set()
    for root, dirs, files in os.walk(project_dir):
        dirs[:] = [d for d in dirs if d not in _SKIP_JS_DISCOVERY]
        if root in seen_js_dirs:
            continue

        # Priority: yarn.lock > pnpm-lock.yaml > package.json (which itself
        # checks for package-lock.json internally). The lockfile is preferred
        # because it has resolved versions for both direct and transitive deps.
        sub_packages: list[dict] = []
        label = ""
        if 'yarn.lock' in files:
            sub_packages = parse_yarn_lock(os.path.join(root, 'yarn.lock'))
            label = "yarn.lock"
        elif 'pnpm-lock.yaml' in files and 'parse_pnpm_lock' in globals():
            sub_packages = parse_pnpm_lock(os.path.join(root, 'pnpm-lock.yaml'))
            label = "pnpm-lock.yaml"
        elif 'package.json' in files:
            sub_packages = parse_package_json(root)
            label = "package.json"

        if sub_packages:
            seen_js_dirs.add(root)
            js_packages_total.extend(sub_packages)
            rel = os.path.relpath(root, project_dir)
            rel_label = label if rel == '.' else f'{rel}/{label}'
            print(f"[parser] Found {len(sub_packages)} packages from {rel_label}")

    if js_packages_total:
        packages.extend(js_packages_total)
        js_found_from_manifest = True
    elif not js_found_from_manifest:
        # Only fall back to source-import scanning if no package.json anywhere.
        js_packages = scan_js_imports(project_dir)
        if js_packages:
            packages.extend(js_packages)
            print(f"[parser] Found {len(js_packages)} packages from JS source scanning")

    # ── Deduplication ────────────────────────────────────────────
    # Priority: lockfiles > venv > manifest > source imports
    SOURCE_PRIORITY = {
        'Pipfile.lock': 0,
        'poetry.lock': 0,
        'uv.lock': 0,
    }

    def source_priority(pkg):
        source = pkg.get('source', '')
        if source in SOURCE_PRIORITY:
            return SOURCE_PRIORITY[source]
        if 'site-packages' in source:
            return 1
        if source in ('requirements.txt', 'package.json', 'pyproject.toml',
                       'setup.cfg', 'setup.py'):
            return 2
        if 'transitive' in source:
            return 3
        if source == 'source_imports':
            return 4
        return 5

    # Sort by priority (lower = better)
    packages.sort(key=source_priority)

    seen = set()
    deduped = []
    for pkg in packages:
        key = (pkg['name'], pkg['type'])
        if key not in seen:
            seen.add(key)
            deduped.append(pkg)

    return deduped


if __name__ == '__main__':
    # Quick self-test
    print("Testing parser in current directory:")
    deps = extract_dependencies('.')
    for d in deps:
        print(f"- {d['name']} ({d['version']}) [{d['type']}] from {d['source']}")

