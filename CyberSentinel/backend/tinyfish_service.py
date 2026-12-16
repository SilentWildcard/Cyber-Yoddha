"""Modular TinyFish API client for live passive cyber threat research.

Supports the TinyFish Web Agent API (https://agent.tinyfish.ai/v1/automation/run
with X-API-Key authentication) as well as custom research endpoints via env vars.

When TINYFISH_API_KEY is unset or empty, this client reports unconfigured status
so the intelligence layer clearly operates in DEMO MODE without ever misrepresenting
sample data as live web research.
"""

from __future__ import annotations

import asyncio
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

import httpx
from dotenv import load_dotenv


@dataclass(frozen=True)
class TinyFishConfig:
    """Environment-driven configuration for the TinyFish API adapter."""

    api_key: str = ""
    base_url: str = "https://agent.tinyfish.ai/v1"
    research_path: str = "/automation/run"
    auth_header: str = "X-API-Key"
    auth_prefix: str = ""
    timeout_seconds: float = 120.0
    extra_headers: Dict[str, str] = field(default_factory=dict)

    @classmethod
    def from_env(cls) -> "TinyFishConfig":
        raw_timeout = os.getenv("TINYFISH_TIMEOUT_SECONDS", "120").strip()
        try:
            timeout_seconds = max(5.0, min(180.0, float(raw_timeout)))
        except ValueError:
            timeout_seconds = 120.0

        return cls(
            api_key=os.getenv("TINYFISH_API_KEY", "").strip(),
            base_url=os.getenv("TINYFISH_BASE_URL", "https://agent.tinyfish.ai/v1").strip().rstrip("/"),
            research_path="/" + os.getenv("TINYFISH_RESEARCH_PATH", "/automation/run").strip().lstrip("/"),
            auth_header=os.getenv("TINYFISH_AUTH_HEADER", "X-API-Key").strip() or "X-API-Key",
            auth_prefix=os.getenv("TINYFISH_AUTH_PREFIX", "").strip(),
            timeout_seconds=timeout_seconds,
        )

    @property
    def is_configured(self) -> bool:
        if not self.api_key:
            return False
        placeholder_values = {"your_api_key_here", "replace_me", "changeme", "demo"}
        return self.api_key.lower() not in placeholder_values

    @property
    def endpoint_url(self) -> str:
        return f"{self.base_url}{self.research_path}"


@dataclass
class TinyFishFinding:
    """Normalized finding extracted from a TinyFish research response."""

    title: str
    description: str
    source_name: str
    source_url: str
    published_at: Optional[str] = None
    category: str = "Threat Research"
    confidence: str = "MEDIUM"
    relevance: str = "Reported match"
    raw_metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class TinyFishResearchResult:
    """Result envelope returned by TinyFishClient.research()."""

    live_executed: bool
    configured: bool
    findings: List[TinyFishFinding] = field(default_factory=list)
    error: Optional[str] = None
    status_code: Optional[int] = None
    query_count: int = 0


PayloadBuilder = Callable[[str, str, List[str], List[Dict[str, str]]], Dict[str, Any]]
ResponseParser = Callable[[Dict[str, Any]], List[TinyFishFinding]]


def default_request_payload(
    indicator: str,
    indicator_type: str,
    queries: List[str],
    sources: List[Dict[str, str]],
) -> Dict[str, Any]:
    """Default modular request schema for generic TinyFish research endpoints."""
    return {
        "mode": "passive_threat_intelligence",
        "indicator": indicator,
        "indicator_type": indicator_type,
        "queries": queries,
        "sources": [
            {
                "id": src["adapter_id"],
                "name": src["source_name"],
                "url": src["base_url"],
            }
            for src in sources
        ],
        "extract": {
            "preserve_urls": True,
            "preserve_timestamps": True,
            "include_cve_references": True,
        },
    }


def _build_tinyfish_agent_tasks(indicator: str, indicator_type: str) -> List[Dict[str, str]]:
    """Construct fast, non-CAPTCHA passive TinyFish Web Agent {url, goal} tasks."""
    if indicator_type == "cve":
        cve_id = indicator.upper()
        return [
            {
                "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                "source_name": "NIST National Vulnerability Database",
                "category": "NVD Advisory",
                "goal": (
                    f"Extract passive vulnerability details for {cve_id} from this NVD page. "
                    "Return JSON with keys: found (boolean), title (string), summary (string), "
                    "cvss_score (number or null), published_at (ISO date string or null), "
                    "source_url (string), blocked_or_captcha (boolean)."
                ),
            },
        ]

    if indicator_type in {"domain", "url"}:
        target_url = indicator if indicator_type == "url" else f"https://{indicator}"
        return [
            {
                "url": target_url,
                "source_name": "TinyFish Live Web Inspection",
                "category": "Web Content Snapshot",
                "goal": (
                    "Passively inspect visible page content without submitting any forms or credentials. "
                    "Return JSON with keys: found (boolean), title (string), summary (string), "
                    "has_login_or_credential_form (boolean), suspicious_signals (array of strings), "
                    "final_url (string), source_url (string), blocked_or_captcha (boolean)."
                ),
            },
        ]

    return []


def _parse_agent_task_response(
    body: Dict[str, Any],
    task: Dict[str, str],
) -> tuple[List[TinyFishFinding], Optional[str]]:
    """Parse a TinyFish /v1/automation/run response envelope safely."""
    status = str(body.get("status") or "").upper()
    if status in {"FAILED", "CANCELLED", "ERROR"}:
        err_msg = body.get("error") or body.get("message") or f"TinyFish run ended with status {status}"
        return [], str(err_msg)

    result_obj = body.get("result_json")
    if result_obj is None:
        result_obj = body.get("result")

    if isinstance(result_obj, dict):
        if result_obj.get("blocked_or_captcha") or result_obj.get("captcha"):
            return [], f"{task['source_name']} presented a bot/CAPTCHA check and was skipped."

        if result_obj.get("found") is False:
            return [], None

        # Multi-finding list inside result_json / result
        nested_findings = default_response_parser(result_obj)
        if nested_findings:
            return nested_findings, None

        # Single structured finding object
        summary = str(
            result_obj.get("summary")
            or result_obj.get("short_summary")
            or result_obj.get("description")
            or ""
        ).strip()
        title = str(
            result_obj.get("title")
            or result_obj.get("page_title")
            or ""
        ).strip()
        if result_obj.get("found") or title or summary:
            source_url = str(
                result_obj.get("final_url")
                or result_obj.get("source_url")
                or task["url"]
            ).strip()
            published_at = (
                result_obj.get("published_at")
                or result_obj.get("published_date")
                or body.get("finished_at")
                or body.get("timestamp")
            )
            raw_signals = result_obj.get("suspicious_signals") or []
            suspicious_signals = [
                str(s).strip()
                for s in (raw_signals if isinstance(raw_signals, list) else [])
                if str(s).strip() and not str(s).strip().lower().startswith(("none", "n/a", "no ", "not "))
            ]
            has_login = bool(result_obj.get("has_login_or_credential_form"))
            extra_notes = []
            if has_login:
                extra_notes.append("Login/credential form detected on page.")
            if suspicious_signals:
                extra_notes.append("Signals: " + ", ".join(suspicious_signals[:5]))
            full_summary = summary or "Extracted via TinyFish Web Agent."
            if extra_notes:
                full_summary = f"{full_summary} ({' '.join(extra_notes)})"

            relevance = (
                "Suspicious web indicators observed"
                if suspicious_signals
                else ("Baseline live web page inspection" if task["category"] == "Web Content Snapshot" else "Live TinyFish extracted match")
            )
            metadata = {
                k: v
                for k, v in result_obj.items()
                if k not in {"title", "page_title", "summary", "short_summary", "description", "source_url", "published_at", "published_date"}
            }
            if "cvss_score" not in metadata and metadata.get("cvss_base_score") is not None:
                metadata["cvss_score"] = metadata["cvss_base_score"]
            return [
                TinyFishFinding(
                    title=title or f"{task['source_name']} Finding",
                    description=full_summary,
                    source_name=task["source_name"],
                    source_url=source_url,
                    published_at=str(published_at).strip() if published_at else None,
                    category=task["category"],
                    confidence="HIGH" if "CISA" in task["source_name"] or "NIST" in task["source_name"] else "MEDIUM",
                    relevance=relevance,
                    raw_metadata=metadata,
                )
            ], None

    return default_response_parser(body), None


def default_response_parser(payload: Dict[str, Any]) -> List[TinyFishFinding]:
    """Modular parser supporting common JSON extraction envelopes from TinyFish."""
    candidates: Any = None
    for key in ("findings", "results", "items", "data"):
        value = payload.get(key)
        if isinstance(value, list):
            candidates = value
            break
        if isinstance(value, dict):
            for nested_key in ("findings", "results", "items"):
                if isinstance(value.get(nested_key), list):
                    candidates = value[nested_key]
                    break
            if candidates is not None:
                break

    if not isinstance(candidates, list):
        return []

    parsed: List[TinyFishFinding] = []
    for entry in candidates:
        if not isinstance(entry, dict):
            continue
        source_url = str(
            entry.get("source_url")
            or entry.get("url")
            or entry.get("link")
            or ""
        ).strip()
        if not source_url:
            # Do not keep unsourced live claims without a verifiable URL
            continue

        title = str(entry.get("title") or entry.get("headline") or "Untitled Threat Intelligence Finding").strip()
        description = str(
            entry.get("description")
            or entry.get("summary")
            or entry.get("snippet")
            or entry.get("content")
            or ""
        ).strip()
        source_name = str(
            entry.get("source_name")
            or entry.get("source")
            or entry.get("publisher")
            or "External Security Source"
        ).strip()
        published_at = entry.get("published_at") or entry.get("timestamp") or entry.get("date")
        published_str = str(published_at).strip() if published_at else None

        parsed.append(
            TinyFishFinding(
                title=title,
                description=description or "No summary returned by extraction adapter.",
                source_name=source_name,
                source_url=source_url,
                published_at=published_str,
                category=str(entry.get("category") or "Threat Research").strip(),
                confidence=str(entry.get("confidence") or "MEDIUM").upper(),
                relevance=str(entry.get("relevance") or "Live extracted match").strip(),
                raw_metadata={
                    k: v
                    for k, v in entry.items()
                    if k not in {"title", "description", "summary", "snippet", "content", "source_url", "url"}
                },
            )
        )
    return parsed


class TinyFishClient:
    """Reusable async TinyFish API client with clean failure isolation."""

    def __init__(
        self,
        config: Optional[TinyFishConfig] = None,
        payload_builder: PayloadBuilder = default_request_payload,
        response_parser: ResponseParser = default_response_parser,
    ) -> None:
        self.config = config or TinyFishConfig.from_env()
        self._payload_builder = payload_builder
        self._response_parser = response_parser

    def refresh_config(self) -> None:
        """Reload configuration from .env (if present) and environment variables."""
        env_path = Path(__file__).resolve().parent / ".env"
        if env_path.exists():
            load_dotenv(env_path, override=True)
        self.config = TinyFishConfig.from_env()

    def is_configured(self) -> bool:
        return self.config.is_configured

    def get_status(self) -> Dict[str, Any]:
        """Return safe diagnostic status without ever leaking API credentials."""
        configured = self.is_configured()
        return {
            "configured": configured,
            "mode": "LIVE_INTELLIGENCE_MODE" if configured else "DEMO_MODE",
            "endpoint": self.config.endpoint_url,
            "auth_header": self.config.auth_header,
            "timeout_seconds": self.config.timeout_seconds,
            "key_present": bool(self.config.api_key),
        }

    def _build_headers(self) -> Dict[str, str]:
        headers = {
            "Accept": "application/json",
            "Content-Type": "application/json",
            "User-Agent": "CyberSentinel-CTI/1.0",
        }
        headers.update(self.config.extra_headers)
        if self.config.auth_prefix:
            headers[self.config.auth_header] = f"{self.config.auth_prefix} {self.config.api_key}"
        else:
            headers[self.config.auth_header] = self.config.api_key
        return headers

    async def _run_agent_task(
        self,
        client: httpx.AsyncClient,
        headers: Dict[str, str],
        task: Dict[str, str],
    ) -> tuple[List[TinyFishFinding], Optional[str], Optional[int]]:
        payload = {"url": task["url"], "goal": task["goal"]}
        try:
            response = await client.post(self.config.endpoint_url, json=payload, headers=headers)
            response.raise_for_status()
            body = response.json()
        except httpx.TimeoutException:
            return [], f"TinyFish timeout querying {task['source_name']} ({self.config.timeout_seconds}s).", None
        except httpx.HTTPStatusError as exc:
            return [], f"TinyFish HTTP {exc.response.status_code} for {task['source_name']}.", exc.response.status_code
        except httpx.RequestError as exc:
            return [], f"TinyFish network error ({type(exc).__name__}) for {task['source_name']}.", None
        except ValueError:
            return [], f"TinyFish returned invalid JSON for {task['source_name']}.", 200

        if not isinstance(body, dict):
            return [], f"TinyFish returned non-object payload for {task['source_name']}.", 200

        findings, note = _parse_agent_task_response(body, task)
        return findings, note, 200

    async def research(
        self,
        indicator: str,
        indicator_type: str,
        queries: List[str],
        sources: List[Dict[str, str]],
    ) -> TinyFishResearchResult:
        """Execute live research via TinyFish if configured, else return unconfigured state."""
        if not self.is_configured():
            return TinyFishResearchResult(
                live_executed=False,
                configured=False,
                findings=[],
                error=None,
                query_count=len(queries),
            )

        headers = self._build_headers()

        # TinyFish Web Agent API mode (/automation/run)
        if self.config.research_path.endswith("/automation/run"):
            tasks = _build_tinyfish_agent_tasks(indicator, indicator_type)
            if not tasks:
                return TinyFishResearchResult(
                    live_executed=True,
                    configured=True,
                    findings=[],
                    error=None,
                    query_count=len(queries),
                )

            task_timeout = min(self.config.timeout_seconds, 75.0)
            async with httpx.AsyncClient(timeout=task_timeout) as client:
                results = await asyncio.gather(
                    *(self._run_agent_task(client, headers, t) for t in tasks),
                    return_exceptions=False,
                )

            all_findings: List[TinyFishFinding] = []
            errors: List[str] = []
            last_status: Optional[int] = None
            any_http_ok = False
            for findings, err, status_code in results:
                all_findings.extend(findings)
                if status_code == 200:
                    any_http_ok = True
                if status_code is not None:
                    last_status = status_code
                if err:
                    errors.append(err)

            combined_error = "; ".join(errors) if (errors and not all_findings) else None
            return TinyFishResearchResult(
                live_executed=any_http_ok or bool(all_findings),
                configured=True,
                findings=all_findings,
                error=combined_error,
                status_code=last_status,
                query_count=len(tasks),
            )

        # Generic custom research endpoint mode
        payload = self._payload_builder(indicator, indicator_type, queries, sources)
        try:
            async with httpx.AsyncClient(timeout=self.config.timeout_seconds) as client:
                response = await client.post(
                    self.config.endpoint_url,
                    json=payload,
                    headers=headers,
                )
                response.raise_for_status()
                body = response.json()
        except httpx.TimeoutException:
            return TinyFishResearchResult(
                live_executed=False,
                configured=True,
                findings=[],
                error=f"TinyFish API request timed out after {self.config.timeout_seconds}s.",
                query_count=len(queries),
            )
        except httpx.HTTPStatusError as exc:
            return TinyFishResearchResult(
                live_executed=False,
                configured=True,
                findings=[],
                error=f"TinyFish API returned HTTP {exc.response.status_code}.",
                status_code=exc.response.status_code,
                query_count=len(queries),
            )
        except httpx.RequestError as exc:
            return TinyFishResearchResult(
                live_executed=False,
                configured=True,
                findings=[],
                error=f"TinyFish API network error: {type(exc).__name__}.",
                query_count=len(queries),
            )
        except ValueError:
            return TinyFishResearchResult(
                live_executed=False,
                configured=True,
                findings=[],
                error="TinyFish API returned invalid JSON payload.",
                query_count=len(queries),
            )

        if not isinstance(body, dict):
            return TinyFishResearchResult(
                live_executed=True,
                configured=True,
                findings=[],
                error="TinyFish API returned unexpected non-object response.",
                status_code=200,
                query_count=len(queries),
            )

        findings = self._response_parser(body)
        return TinyFishResearchResult(
            live_executed=True,
            configured=True,
            findings=findings,
            error=None,
            status_code=200,
            query_count=len(queries),
        )
