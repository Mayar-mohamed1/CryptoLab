# CryptoLab

Interactive cryptography learning platform powered by Python implementations in [`cryptolab/`](cryptolab/) and a Gemini-powered **CryptoLab AI Tutor**.

## Architecture

- **`cryptolab/`** — Original Python algorithm implementations (`sdes.py`, `des.py`, `vigenere.py`, `rsa.py`, `diffie_hellman.py`, `md5.py`, `sha1.py`, `dss.py`, `hybrid.py`, `hybrid_full.py`).
- **`crypto_service.py`** — Unified service layer providing step-by-step execution traces, key generation, DES-CBC / S-DES-CBC, Pipeline execution & tamper verification, 9 file encryption/signing/hashing modes, and live Quiz/Challenge generation & verification.
- **`ai_service.py`** — Gemini AI Tutor service using the official `google-genai` Python SDK, grounded in CryptoLab's actual algorithms and files, with context sanitization, sliding-window rate limiting, configurable model/timeout, bilingual (Arabic/English) support, and Beginner-Friendly Mode.
- **`server.py`** — Python 3.13 `ThreadingHTTPServer` serving `static/index.html` and JSON API endpoints.
- **`static/index.html`** — Preserved CryptoLab single-page UI (Landing, Playground, Pipeline, Files, Compare, Quiz, Challenges) integrated with the Python backend and the **CryptoLab AI Tutor** drawer (`#tb` / `#tp`).

## Setup

1. Install dependencies:
   ```powershell
   py -m pip install -r requirements.txt
   ```
2. Configure environment variables:
   - Copy `.env.example` to `.env` (never commit `.env`):
     ```env
     GEMINI_API_KEY=your_gemini_api_key_here
     GEMINI_MODEL=gemini-3.5-flash-lite
     ```
   - Optional variables: `HOST` (`0.0.0.0`), `PORT` (`8000`), `GEMINI_TIMEOUT_SECONDS` (`30`), `AI_RATE_LIMIT_MAX` (`20`), `AI_RATE_LIMIT_WINDOW` (`60`).

## Running Locally

```powershell
py server.py
```

Then open `http://127.0.0.1:8000` in your browser.

## Deploying on Render

- **Build Command**: `pip install -r requirements.txt`
- **Start Command**: `python server.py`
- **Health Check Path**: `/api/health`
- **Required Environment Variable**: `GEMINI_API_KEY` (plus optional `GEMINI_MODEL=gemini-3.5-flash-lite`)

## API Endpoints

### Cryptography & Learning
- `GET /api/health` — Server and algorithm list status
- `POST /api/preview` — Live landing preview (Vigenère, DES, MD5, SHA-1)
- `POST /api/run` — Execute any of the 9 algorithms with step traces
- `POST /api/keygen` — Generate toy/study keys for Playground algorithms
- `GET /api/source/<id>` — Return the Python source file for `<id>`
- `POST /api/pipeline/run`, `POST /api/pipeline/verify` — Multi-step pipeline & tamper verification
- `POST /api/files/keys`, `/api/files/encrypt`, `/api/files/decrypt`, `/api/files/hash` — File operations (up to 2 MB)
- `POST /api/quiz/generate`, `POST /api/challenges/generate`, `POST /api/challenges/verify`

### CryptoLab AI Tutor
- `GET /api/ai/health` — Returns `{ok, configured, model, status, features}` (never exposes `GEMINI_API_KEY`)
- `POST /api/ai/chat` — Multi-turn context-aware chat (`message`, `history`, `context`, `beginnerMode`)
- `POST /api/ai/explain` — Structured explanations (`action`: `algorithm | step | result | error | compare | scenario`)

## Security Controls

- `GEMINI_API_KEY` is loaded from `.env` / environment via `os.getenv("GEMINI_API_KEY")` and never sent to the browser or logged.
- `.env` is ignored via `.gitignore`.
- Sensitive context fields (`d`, `a`, `b`, `x`, `k`, `key`, `wk`, `des`, `sdes`, `vk`, `password`, raw file bytes/packages) are redacted before contacting Gemini.
- AI payloads are capped (`64 KB` max body, `2000` char messages, bounded 10-message history) and protected by per-IP sliding-window rate limiting and upstream request timeouts.

## Running Tests

```powershell
py test_integration.py
py test_ai_tutor.py
```
"# CryptoLab" 
