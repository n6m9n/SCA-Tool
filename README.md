# Offline SLM-Powered SCA Scanner (RAG Edition)

A fully offline Software Composition Analysis (SCA) tool that uses a local Small Language Model
(SLM) and Retrieval-Augmented Generation (RAG) to detect, chain, and reason about vulnerabilities
in Python and Node.js projects — no cloud, no API keys, no internet required after setup.

---

## Architecture

```
Target Project
      │
      ▼
dependency_parser.py        ← Python / Node.js / import-level scanning
      │
      ├──► nvd_database.py  ← SQLite exact CVE matching (fast, deterministic)
      ├──► slm_analyzer.py  ← Chained exploit rule evaluation
      │
      ├──► rag_retriever.py ← Semantic similarity search
      │         └──► vector_store.py (ChromaDB .chroma_store/)
      │               └──► embeddings.py (all-MiniLM-L6-v2, offline)
      │
      └──► slm_analyzer.py  ← RAG context injected into Ollama SLM prompt
                │
                ▼
         sca_report.md
```

---

## Features

- **Multi-strategy dependency detection** (works WITH or WITHOUT manifest files):
  - **Lockfiles**: `Pipfile.lock`, `poetry.lock`, `uv.lock` (exact pinned versions)
  - **Virtual env inspection**: Reads installed packages from `.venv/site-packages/`
  - **Manifest files**: `requirements.txt`, `pyproject.toml`, `setup.cfg`, `setup.py`, `package.json`
  - **AST-based import scanning**: Parses Python source code via `ast` module (no regex)
  - **Import name mapping**: 100+ static mappings (`yaml`→`pyyaml`, `cv2`→`opencv-python`, etc.)
  - **SLM-assisted resolution**: Optional Ollama fallback for unknown import→package mappings
- **224,000+ CVEs**: Full OSV vulnerability database for PyPI and npm (auto-downloadable)
- **Exact CVE matching**: SQLite database with version comparison (PEP-440 + SemVer)
- **Chained vulnerability detection**: Rule engine for multi-package exploit chains (e.g. Flask + PyYAML = RCE)
- **RAG retrieval**: ChromaDB vector store with sentence-transformer embeddings for semantic CVE search
- **SLM threat modelling**: Local Ollama model generates expert-level exploit analysis with real CVE context injected
- **Deterministic fallback**: Structured Markdown report works even without Ollama
- **100% offline**: After first model/data download, zero network traffic

---

## Setup

### 1. Install Python dependencies

```bash
# CPU-only PyTorch (smaller, faster install, sufficient for embeddings)
pip install torch --index-url https://download.pytorch.org/whl/cpu

# RAG and SCA dependencies
pip install -r requirements.txt
```

### 2. Install and start Ollama

Download from https://ollama.com/download then:

```bash
# Terminal 1 — keep running
ollama serve

# Terminal 2 — pull the model once
ollama pull qwen2.5-coder:7b
```

### 3. (Optional) Seed with real NVD data

By default the tool ships with 10 sample CVEs. To load real vulnerability data:

1. Download NVD feeds from https://nvd.nist.gov/vuln/data-feeds
2. Place `.json` files in `nvd_feeds/`
3. Run: `python src/main.py --path . --seed`

---

## Usage

```bash
# Scan a project directory
python src/main.py --path /path/to/project

# All options
python src/main.py \
  --path    ./myapp         \  # project directory to scan
  --db      cves.db         \  # SQLite CVE database path
  --model   qwen2.5-coder:7b\  # Ollama model name
  --output  report.md       \  # output report path
  --top-k   4               \  # CVEs retrieved per package via RAG
  --seed                       # force re-seed SQLite database
```

---

## Output

The scanner produces a Markdown report containing:

1. **RAG Context Block** — real CVE records retrieved semantically per package
2. **Dependency Table** — all detected packages with versions and source
3. **Individual CVE Matches** — exact SQLite hits with severity + CVSS
4. **Exploit Chain Analysis** — confirmed multi-package chains with step-by-step attack paths
5. **Partial Chain Suspects** — co-occurring packages that may create risk
6. **Prioritised Remediation** — ordered upgrade commands

When Ollama is online, the SLM produces a full threat model using the retrieved CVE context as ground truth. When offline, the deterministic fallback still includes all retrieved RAG context.

---

## Project Structure

```
athrv/
├── src/
│   ├── __init__.py
│   ├── main.py                  # CLI entrypoint (8-step pipeline)
│   ├── dependency_parser.py     # Multi-strategy dependency extraction
│   ├── import_mapper.py         # Import name → PyPI package name mapping
│   ├── nvd_database.py          # SQLite CVE store (seed, query, bulk insert)
│   ├── slm_analyzer.py          # Chain evaluator + Ollama client + fallback
│   ├── embeddings.py            # sentence-transformers offline engine
│   ├── vector_store.py          # ChromaDB wrapper (idempotent upsert)
│   ├── rag_retriever.py         # Per-package + chain semantic retrieval
│   ├── ingest_nvd.py            # NVD/OSV feed parser
│   └── download_osv.py          # Bulk OSV vulnerability downloader
├── vulnerability_rules.json     # Chained exploit signatures
├── requirements.txt
├── cves.db                      # SQLite CVE database (224K+ CVEs)
├── .chroma_store/               # ChromaDB vector index (auto-created)
├── .model_cache/                # Downloaded embedding model (auto-created)
└── test_target/
    ├── python_project/          # Test: has requirements.txt
    ├── node_project/            # Test: has package.json
    ├── imports_project/         # Test: source-only (no manifests)
    ├── config_project/          # Test: IaC config files
    ├── vulnerable-node/         # Test: vulnerable Node.js project
    └── no_manifest_project/     # Test: pyproject.toml + source imports
```

---

## How RAG Works (Technical)

1. All CVE records from SQLite are embedded using `sentence-transformers/all-MiniLM-L6-v2`
2. Embeddings are stored in a local ChromaDB collection (cosine similarity index)
3. For each detected package, a semantic query is built and embedded
4. ChromaDB returns the top-K most similar CVE documents with similarity scores
5. A threshold of **0.65** filters out low-relevance noise
6. Retrieved CVE text + chain patterns are injected into the **system prompt** of the SLM
7. The SLM reasons over real retrieved facts rather than parametric training memory

---

## Optimisation Options

| Optimisation | Benefit | How |
|---|---|---|
| ONNX backend | 2-3x faster CPU embedding | `SentenceTransformer("...", backend="onnx")` |
| Cross-encoder re-ranker | Better precision on large NVD | `cross-encoder/ms-marco-MiniLM-L-6-v2` |
| Quantised SLM | 75% less VRAM, minimal quality loss | `ollama pull qwen2.5-coder:7b-instruct-q4_K_M` |
| Pre-computed embeddings | Zero embedding time at scan | Export to `.npy`, load at startup |
| SBOM export | Compliance-ready output | CycloneDX or SPDX JSON alongside report |
