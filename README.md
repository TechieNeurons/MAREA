# MAREA (Malware Analysis & Reverse Engineering Agent)

Autonomous multi-agent static malware analysis platform powered by a Dual-Graph architecture, LiteLLM model routing, and headless PyGhidra decompiler integration.

---

## 🛡️ Architectural Principles

1. **Purely Static Analysis**:
   - Zero live VM detonation or dynamic execution.
   - Deobfuscation and unpacking (Base64, XOR, RC4, zlib, shellcode carving) are achieved via AI workers synthesizing surgical Python decoding scripts.
   - Scripts execute inside ephemeral, network-isolated Docker containers (`--network none`, `--read-only`, ~10s execution timeout) operating exclusively on carved byte slices.
   - All decoded outputs cycle back into the system as typed child artifacts.

2. **Dual-Graph Representation in PostgreSQL 16 (`JSONB`)**:
   - **Artifact Graph**: Tracks payload provenance and extraction lineage (`Root Sample` → `Extracted Macro` → `Decoded Stage` → `Carved PE`) using directed typed edges (`CONTAINS_MACRO`, `DECODED_BY_SCRIPT`, `EXTRACTED_PE`, `EXTRACTED_RESOURCE`, `SHELLCODE_CARVED`). Each discovered artifact triggers automated deterministic triage.
   - **Knowledge Graph**: Models structural and semantic intelligence with typed nodes (`Function`, `GlobalVariable`, `Capability`, `CryptoRoutine`, `AntiAnalysis`, `IOC`) and typed edges (`CALLS`, `RESOLVES_API`, `DECRYPTS`, `STORES_HANDLE`, `IMPLEMENTS_TECHNIQUE`, `ASSOCIATED_WITH`). Every node enforces an unforgeable `evidence` anchor (`artifact_id`, `address_or_offset`, `snippet`).

3. **Model-Agnostic LLM Routing via LiteLLM**:
   - Switchable per analysis run: Local (`Ollama` / `vLLM`) or Cloud (`Anthropic Claude`, `Google Gemini`).
   - Role-based routing: `planner`, `worker`, `skeptic`, and `reporter`.

4. **Anti-False-Positive Skeptic Agent**:
   - Challenges all findings with counter-hypotheses against benign software patterns (e.g., packers, DRM, standard encryption runtimes, telemetry).
   - Generates calibrated verdicts: `BENIGN`, `SUSPICIOUS`, `MALICIOUS`, or `OBFUSCATED_INDETERMINATE` with an empirical confidence score.

5. **Ghidra Read/Write & `.gzf` Export**:
   - Headless PyGhidra worker decompiles C code, resolves references, renames obfuscated functions and globals, retypes pointers, adds `PLATE_COMMENT` and `EOL_COMMENT` annotations, and packages an annotated Ghidra Zip File (`.gzf`) for human reverse engineers.

6. **Interactive Web Interface & Reporting**:
   - Next.js 15 UI on `localhost:3000` provides an interactive Dual-Graph viewer, live SSE agent console, and one-click PDF export via WeasyPrint.

---

## 📁 Repository Structure

```text
MAREA/
├── docker-compose.yml              # PostgreSQL 16, LiteLLM proxy, FastAPI backend
├── .env.example                    # Environment configuration template
├── README.md                       # Platform documentation
├── infra/
│   └── litellm/
│       └── config.yaml             # LiteLLM model definitions and role routes
└── backend/
    ├── Dockerfile                  # Production container definition
    ├── requirements.txt            # Python dependencies (FastAPI, SQLAlchemy, etc.)
    └── app/
        ├── config.py               # Pydantic v2 application settings
        ├── main.py                 # FastAPI application factory & lifespan
        ├── api/
        │   ├── __init__.py
        │   └── routes.py           # Ingestion, analysis, health & graph endpoints
        ├── db/
        │   ├── __init__.py
        │   ├── schema.sql          # PostgreSQL 16 DDL for Dual-Graph schema
        │   ├── database.py         # Async SQLAlchemy 2.0 engine & session pool
        │   ├── orm.py              # SQLAlchemy ORM declarative models
        │   └── models.py           # Pydantic v2 domain schemas & contracts
        └── services/
            ├── __init__.py
            └── quarantine.py       # Secure chunked sample streaming & hashing
```

---

## 🚀 Quickstart

### Prerequisites
- [Docker](https://docs.docker.com/get-docker/) & Docker Compose (v2.20+)
- Python 3.11+ (for local development outside Docker)
- Optional: Running [Ollama](https://ollama.ai/) instance or Anthropic/Google Gemini API keys.

### 1. Configure Environment
Copy the template and provide any external API keys or local endpoints:
```bash
cp .env.example .env
```

### 2. Start Services via Docker Compose
```bash
docker compose up -d --build
```
This launches:
- **PostgreSQL 16** on `localhost:5432` with automatic Dual-Graph schema initialization.
- **LiteLLM Proxy** on `localhost:4000` with preconfigured model profiles.
- **MAREA Backend API** on `localhost:8000`.

### 3. Check System Health
```bash
curl -X GET http://localhost:8000/health
```
Expected response:
```json
{
  "status": "healthy",
  "database_connected": true,
  "quarantine_storage_ok": true,
  "version": "1.0.0"
}
```

### 4. Ingest a Suspicious Binary
Submit a sample to the quarantine ingestion pipeline with your selected LLM profile (`local`, `claude`, or `gemini`):
```bash
curl -X POST http://localhost:8000/api/v1/analyses \
  -F "file=@sample.exe" \
  -F "llm_profile=claude"
```
Response:
```json
{
  "analysis_id": "9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d",
  "status": "PENDING_TRIAGE",
  "llm_profile": "claude",
  "sample_name": "sample.exe",
  "sample_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "root_artifact_id": "f47ac10b-58cc-4372-a567-0e02b2c3d479",
  "created_at": "2026-12-12T10:00:00Z"
}
```

### 5. Inspect Analysis and Dual-Graph State
```bash
curl -X GET http://localhost:8000/api/v1/analyses/9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d
```

---

## 🛠️ Local Development (Without Docker)

1. Create and activate a Python virtual environment:
   ```bash
   python -m venv .venv
   # Windows:
   .venv\Scripts\activate
   # Linux/macOS:
   source .venv/bin/activate
   ```
2. Install dependencies:
   ```bash
   pip install -r backend/requirements.txt
   ```
3. Run the backend service:
   ```bash
   cd backend
   uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
   ```
