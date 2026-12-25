"""FastAPI backend and SQLite persistence for CyberSentinel (CyberYoddha)."""

from __future__ import annotations

import os
import sqlite3
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Dict, List

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
import httpx
from pydantic import BaseModel, Field

from intelligence_service import THREAT_SOURCE_ADAPTERS, IntelligenceService
from models import (
    IndicatorType,
    InvestigationHistoryItem,
    InvestigationRequest,
    InvestigationResult,
    OperatingMode,
    OverviewMetrics,
    RiskLevel,
    ThreatReport,
)
from report_generator import generate_threat_report
from tinyfish_service import TinyFishClient

BASE_DIR = Path(__file__).resolve().parent
FRONTEND_DIR = BASE_DIR.parent / "frontend"

load_dotenv(BASE_DIR / ".env")


def get_db_path() -> Path:
    raw = os.getenv("CYBERSENTINEL_DB_PATH", "cybersentinel.db").strip()
    p = Path(raw)
    return p if p.is_absolute() else BASE_DIR / p


class InvestigationStore:
    """SQLite persistence layer for investigations and derived metrics."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS investigations (
                    id TEXT PRIMARY KEY,
                    indicator TEXT NOT NULL,
                    indicator_type TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    risk_level TEXT NOT NULL,
                    evidence_count INTEGER NOT NULL,
                    vulnerabilities_count INTEGER NOT NULL,
                    sources_analyzed_count INTEGER NOT NULL,
                    created_at TEXT NOT NULL,
                    is_demo_preset INTEGER NOT NULL DEFAULT 0,
                    payload_json TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def count(self) -> int:
        with self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM investigations").fetchone()
            return int(row["cnt"]) if row else 0

    def save(self, result: InvestigationResult) -> None:
        payload = result.model_dump_json()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO investigations (
                    id, indicator, indicator_type, mode, risk_score, risk_level,
                    evidence_count, vulnerabilities_count, sources_analyzed_count,
                    created_at, is_demo_preset, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    result.id,
                    result.indicator,
                    result.indicator_type.value,
                    result.mode.value,
                    result.risk_assessment.score,
                    result.risk_assessment.level.value,
                    len(result.evidence),
                    len(result.related_vulnerabilities),
                    len(result.sources_checked),
                    result.created_at,
                    1 if result.is_demo_preset else 0,
                    payload,
                ),
            )
            conn.commit()

    def get(self, investigation_id: str) -> InvestigationResult | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT payload_json FROM investigations WHERE id = ?",
                (investigation_id,),
            ).fetchone()
        if not row:
            return None
        return InvestigationResult.model_validate_json(row["payload_json"])

    def delete(self, investigation_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM investigations WHERE id = ?", (investigation_id,))
            conn.commit()
            return cur.rowcount > 0

    def list_history(self, limit: int = 50) -> List[InvestigationHistoryItem]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, indicator, indicator_type, mode, risk_score, risk_level,
                       evidence_count, vulnerabilities_count, sources_analyzed_count,
                       created_at, is_demo_preset
                FROM investigations
                ORDER BY created_at DESC, rowid DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [
            InvestigationHistoryItem(
                id=r["id"],
                indicator=r["indicator"],
                indicator_type=IndicatorType(r["indicator_type"]),
                mode=OperatingMode(r["mode"]),
                risk_score=int(r["risk_score"]),
                risk_level=RiskLevel(r["risk_level"]),
                evidence_count=int(r["evidence_count"]),
                vulnerabilities_count=int(r["vulnerabilities_count"]),
                sources_analyzed_count=int(r["sources_analyzed_count"]),
                created_at=r["created_at"],
                is_demo_preset=bool(r["is_demo_preset"]),
            )
            for r in rows
        ]

    def list_all_results(self, limit: int = 100) -> List[InvestigationResult]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT payload_json FROM investigations
                ORDER BY created_at DESC, rowid DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [InvestigationResult.model_validate_json(r["payload_json"]) for r in rows]

    def get_overview_metrics(self, tinyfish_configured: bool) -> OverviewMetrics:
        with self._connect() as conn:
            agg = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_investigations,
                    COALESCE(SUM(CASE WHEN evidence_count > 0 OR risk_score >= 25 THEN 1 ELSE 0 END), 0) AS threats_identified,
                    COALESCE(SUM(CASE WHEN risk_level IN ('HIGH', 'CRITICAL') THEN 1 ELSE 0 END), 0) AS high_risk_findings,
                    COALESCE(SUM(sources_analyzed_count), 0) AS sources_analyzed
                FROM investigations
                """
            ).fetchone()
            dist_rows = conn.execute(
                "SELECT risk_level, COUNT(*) AS cnt FROM investigations GROUP BY risk_level"
            ).fetchall()

        distribution = {level.value: 0 for level in RiskLevel}
        for row in dist_rows:
            distribution[row["risk_level"]] = int(row["cnt"])

        mode = OperatingMode.LIVE_INTELLIGENCE_MODE if tinyfish_configured else OperatingMode.DEMO_MODE
        return OverviewMetrics(
            total_investigations=int(agg["total_investigations"]),
            threats_identified=int(agg["threats_identified"]),
            high_risk_findings=int(agg["high_risk_findings"]),
            sources_analyzed=int(agg["sources_analyzed"]),
            severity_distribution=distribution,
            recent_activity=self.list_history(limit=8),
            mode=mode,
            tinyfish_configured=tinyfish_configured,
        )


tinyfish_client = TinyFishClient()
intelligence_service = IntelligenceService(tinyfish_client)
store = InvestigationStore(get_db_path())


@asynccontextmanager
async def lifespan(_: FastAPI):
    # Seed one clearly labelled DEMO MODE investigation on initial boot so the UI
    # is ready for immediate walkthroughs without fabricating live telemetry.
    if store.count() == 0:
        demo_seed = await intelligence_service.run_investigation(
            indicator="CVE-2024-3400",
            indicator_type=IndicatorType.CVE,
            analyst_notes="Initial presentation seed (DEMO MODE sample intelligence).",
            is_demo_preset=True,
        )
        store.save(demo_seed)
    yield


app = FastAPI(
    title="CyberSentinel (CyberYoddha) API",
    description="Autonomous Cyber Threat Intelligence Agent REST API",
    version="1.0.0",
    lifespan=lifespan,
)

cors_origins = [o.strip() for o in os.getenv("CORS_ORIGINS", "*").split(",") if o.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_origins or ["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def add_private_network_access_header(request, call_next):
    """Allow GitHub Pages (https://silentwildcard.github.io) to connect to local 127.0.0.1 backend."""
    response = await call_next(request)
    if request.headers.get("access-control-request-private-network") == "true":
        response.headers["Access-Control-Allow-Private-Network"] = "true"
    return response


@app.get("/api/health")
async def health_check() -> Dict[str, Any]:
    tinyfish_client.refresh_config()
    tf_status = tinyfish_client.get_status()
    return {
        "status": "healthy",
        "service": "CyberSentinel (CyberYoddha)",
        "mode": tf_status["mode"],
        "tinyfish": tf_status,
        "stored_investigations": store.count(),
    }


@app.get("/api/overview", response_model=OverviewMetrics)
async def get_overview() -> OverviewMetrics:
    tinyfish_client.refresh_config()
    return store.get_overview_metrics(tinyfish_client.is_configured())


@app.get("/api/sources")
async def list_sources() -> Dict[str, Any]:
    tinyfish_client.refresh_config()
    return {
        "mode": "LIVE_INTELLIGENCE_MODE" if tinyfish_client.is_configured() else "DEMO_MODE",
        "tinyfish": tinyfish_client.get_status(),
        "adapters": THREAT_SOURCE_ADAPTERS,
    }


@app.post("/api/investigations", response_model=InvestigationResult)
async def start_investigation(request: InvestigationRequest) -> InvestigationResult:
    tinyfish_client.refresh_config()
    assert request.indicator_type is not None
    result = await intelligence_service.run_investigation(
        indicator=request.indicator,
        indicator_type=request.indicator_type,
        analyst_notes=request.analyst_notes,
        is_demo_preset=False,
    )
    store.save(result)
    return result


@app.post("/api/investigations/demo", response_model=InvestigationResult)
async def run_demo_investigation(
    preset: str = Query(default="cve", pattern="^(cve|domain|ip|url)$"),
) -> InvestigationResult:
    tinyfish_client.refresh_config()
    presets = {
        "cve": ("CVE-2024-3400", IndicatorType.CVE, "Demo preset: CISA KEV critical firewall vulnerability"),
        "domain": ("cdn-auth-sync.example", IndicatorType.DOMAIN, "Demo preset: suspicious lookalike authentication domain"),
        "ip": ("198.51.100.42", IndicatorType.IP, "Demo preset: RFC 5737 C2 infrastructure indicator"),
        "url": ("https://cdn-auth-sync.example/v2/session.js", IndicatorType.URL, "Demo preset: malicious script staging URL"),
    }
    indicator, ind_type, note = presets[preset]
    result = await intelligence_service.run_investigation(
        indicator=indicator,
        indicator_type=ind_type,
        analyst_notes=note,
        is_demo_preset=True,
    )
    store.save(result)
    return result


@app.get("/api/investigations", response_model=List[InvestigationHistoryItem])
async def get_investigation_history(limit: int = Query(default=50, ge=1, le=200)) -> List[InvestigationHistoryItem]:
    return store.list_history(limit=limit)


@app.get("/api/investigations/{investigation_id}", response_model=InvestigationResult)
async def get_investigation_result(investigation_id: str) -> InvestigationResult:
    result = store.get(investigation_id)
    if not result:
        raise HTTPException(status_code=404, detail="Investigation not found.")
    return result


@app.delete("/api/investigations/{investigation_id}")
async def delete_investigation(investigation_id: str) -> Dict[str, Any]:
    deleted = store.delete(investigation_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Investigation not found.")
    return {"deleted": True, "id": investigation_id}


@app.get("/api/investigations/{investigation_id}/report", response_model=ThreatReport)
async def get_investigation_report(investigation_id: str) -> ThreatReport:
    result = store.get(investigation_id)
    if not result:
        raise HTTPException(status_code=404, detail="Investigation not found.")
    return generate_threat_report(result)


@app.get("/api/intelligence/feed")
async def get_stored_intelligence_feed() -> Dict[str, Any]:
    """Return aggregated evidence and vulnerabilities strictly from persisted investigations."""
    investigations = store.list_all_results(limit=100)
    threat_findings: List[Dict[str, Any]] = []
    vulnerabilities: List[Dict[str, Any]] = []

    for inv in investigations:
        for ev in inv.evidence:
            threat_findings.append(
                {
                    "investigation_id": inv.id,
                    "indicator": inv.indicator,
                    "indicator_type": inv.indicator_type.value,
                    "mode": inv.mode.value,
                    **ev.model_dump(),
                }
            )
        for vuln in inv.related_vulnerabilities:
            vulnerabilities.append(
                {
                    "investigation_id": inv.id,
                    "indicator": inv.indicator,
                    "mode": inv.mode.value,
                    **vuln.model_dump(),
                }
            )

    return {
        "total_investigations": len(investigations),
        "threat_findings": threat_findings,
        "vulnerabilities": vulnerabilities,
    }


class MLPredictRequest(BaseModel):
    url: str = Field(..., min_length=3, max_length=2048)


def _ml_service_config() -> tuple[str, float]:
    base_url = os.getenv("ML_SERVICE_URL", "http://127.0.0.1:8001").strip().rstrip("/")
    raw_timeout = os.getenv("ML_SERVICE_TIMEOUT_SECONDS", "8").strip()
    try:
        timeout = max(1.0, min(30.0, float(raw_timeout)))
    except ValueError:
        timeout = 8.0
    return base_url, timeout


@app.get("/api/ml/health")
async def ml_health_check() -> Dict[str, Any]:
    """Check standalone Random Forest ML microservice availability via httpx."""
    ml_url, timeout = _ml_service_config()
    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            resp = await client.get(f"{ml_url}/health")
            resp.raise_for_status()
            payload = resp.json()
            return {"available": bool(payload.get("model_loaded", True)), "endpoint": ml_url, **payload}
    except httpx.TimeoutException:
        return {"available": False, "status": "unavailable", "endpoint": ml_url, "error": f"ML service timed out after {timeout}s."}
    except httpx.RequestError as exc:
        return {"available": False, "status": "unavailable", "endpoint": ml_url, "error": f"ML service unreachable ({type(exc).__name__})."}
    except (httpx.HTTPStatusError, ValueError) as exc:
        return {"available": False, "status": "unavailable", "endpoint": ml_url, "error": f"ML service error: {exc}"}


@app.post("/api/ml/predict")
async def ml_predict_url(request: MLPredictRequest) -> Dict[str, Any]:
    """Forward static URL classification to the standalone ML microservice.

    Kept strictly separate from CyberSentinel's CVSS/evidence risk engine.
    Degrades gracefully if the ML microservice is offline or times out.
    """
    ml_url, timeout = _ml_service_config()
    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            resp = await client.post(f"{ml_url}/predict", json={"url": request.url.strip()})
            if resp.status_code == 422:
                detail = resp.json().get("detail", "Invalid URL for ML classification.")
                raise HTTPException(status_code=422, detail=detail)
            resp.raise_for_status()
            data = resp.json()
            data["available"] = True
            return data
    except HTTPException:
        raise
    except httpx.TimeoutException:
        return {
            "available": False,
            "model_status": "unavailable",
            "url": request.url.strip(),
            "error": f"ML service timed out after {timeout}s. Existing threat investigation and CVSS scoring remain unaffected.",
        }
    except httpx.RequestError as exc:
        return {
            "available": False,
            "model_status": "unavailable",
            "url": request.url.strip(),
            "error": f"ML service unavailable ({type(exc).__name__}). Start ml_service on port 8001 to enable URL ML classification.",
        }
    except (httpx.HTTPStatusError, ValueError) as exc:
        return {
            "available": False,
            "model_status": "unavailable",
            "url": request.url.strip(),
            "error": f"ML service returned an error ({exc}).",
        }


if FRONTEND_DIR.exists():
    @app.get("/")
    async def serve_index() -> FileResponse:
        return FileResponse(FRONTEND_DIR / "index.html")

    app.mount("/", StaticFiles(directory=str(FRONTEND_DIR), html=True), name="frontend")
