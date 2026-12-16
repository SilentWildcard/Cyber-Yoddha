# CYBERSENTINEL (Project CyberYoddha)

**THE AUTONOMOUS CYBER THREAT INTELLIGENCE AGENT**

Live GitHub Pages UI: **https://silentwildcard.github.io/Cyber-Yoddha/**

CyberSentinel is a passive, defensive cyber threat intelligence command center that investigates domains, CVEs, IP addresses, and URLs across public security sources, correlates and deduplicates findings, computes a transparent 0–100 risk score, persists investigations in SQLite, and produces exportable 9-section threat intelligence reports.

> **Using Live TinyFish Mode from GitHub Pages:** GitHub Pages hosts the static frontend in `DEMO MODE`. To run live TinyFish investigations from `https://silentwildcard.github.io/Cyber-Yoddha/` without exposing your API key in frontend code, start the local backend (`uvicorn main:app --host 127.0.0.1 --port 8000`) with `TINYFISH_API_KEY` in `backend/.env`, then open **Settings → Connect Local Backend (127.0.0.1:8000)** on the GitHub Pages site.

---

## Architecture

```text
CyberSentinel/
├── frontend/
│   ├── index.html          # Dark SOC command-center UI (HTML5 + Lucide icons)
│   ├── style.css           # #05080D cyber theme + print-ready report stylesheet
│   └── script.js           # Client validation, state, charts, dynamic rendering
├── backend/
│   ├── main.py             # FastAPI REST API, SQLite store, static UI hosting
│   ├── models.py           # Strict Pydantic models & passive indicator validators
│   ├── tinyfish_service.py # Modular TinyFish API client (ENV-driven, DEMO fallback)
│   ├── intelligence_service.py # Passive source adapters & incident deduplication
│   ├── risk_engine.py      # Transparent 5-factor 0–100 risk scoring engine
│   ├── report_generator.py # 9-section structured ThreatReport generator
│   ├── requirements.txt    # Python dependencies
│   └── .env.example        # Environment configuration template
└── README.md
```

---

## Operating Modes

- **DEMO MODE** (Default when `TINYFISH_API_KEY` is unset):
  - Clearly labelled across UI badges, investigation results, and reports.
  - Uses curated sample intelligence presets (`CVE-2024-3400`, `cdn-auth-sync.example`, `198.51.100.42`, `https://cdn-auth-sync.example/v2/session.js`) and never misrepresents sample data as live research.
  - Unrecognized indicators report honest evidence gaps without fabricating findings.
- **LIVE INTELLIGENCE MODE** (When `TINYFISH_API_KEY` is configured):
  - Executes passive web research through `backend/tinyfish_service.py` using environment variables (`TINYFISH_API_KEY`, `TINYFISH_BASE_URL`, `TINYFISH_RESEARCH_PATH`, `TINYFISH_AUTH_HEADER`, `TINYFISH_AUTH_PREFIX`, `TINYFISH_TIMEOUT_SECONDS`).
  - API credentials remain strictly on the backend and are never exposed to frontend code.

---

## Quick Start

### 1. Install Backend Dependencies

```powershell
cd CyberSentinel\backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 2. Optional: Configure TinyFish Credentials

```powershell
copy .env.example .env
# Edit .env and set TINYFISH_API_KEY=... to enable LIVE INTELLIGENCE MODE
```

### 3. Run the Application (Manual or Persistent Auto-Start)

**Persistent Windows Background Service (Recommended — survives restarts):**
Run `CyberSentinel\start_cybersentinel.bat` (or register `start_cybersentinel.ps1` as a Windows Logon Scheduled Task). It automatically bootstraps `.venv` if missing, keeps `127.0.0.1:8000` alive, and hot-reloads `backend/.env` whenever you update `TINYFISH_API_KEY`.

**Manual Terminal Launch:**
```powershell
cd CyberSentinel\backend
uvicorn main:app --host 127.0.0.1 --port 8000 --reload
```

Open **http://127.0.0.1:8000/** in your browser.

---

## REST API Endpoints

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/api/health` | Service health & TinyFish adapter status |
| `GET` | `/api/overview` | Overview KPIs & severity distribution from SQLite |
| `GET` | `/api/sources` | Configured threat intelligence source adapters |
| `POST` | `/api/investigations` | Validate & run passive investigation |
| `POST` | `/api/investigations/demo?preset=cve` | Run built-in presentation demo preset (`cve`, `domain`, `ip`, `url`) |
| `GET` | `/api/investigations` | List SQLite-persisted investigation history |
| `GET` | `/api/investigations/{id}` | Retrieve full investigation details |
| `DELETE` | `/api/investigations/{id}` | Remove an investigation record |
| `GET` | `/api/investigations/{id}/report` | Generate 9-section JSON/print threat report |
| `GET` | `/api/intelligence/feed` | Aggregate findings & CVEs from stored investigations |

---

## Passive Defensive Policy

CyberSentinel performs **passive defensive intelligence collection only**. It does not perform active port scanning, exploitation, credential attacks, or intrusive probing.
