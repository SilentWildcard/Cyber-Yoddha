"""Modular TinyFish API client for live passive cyber threat research.

When TINYFISH_API_KEY is unset or empty, this client reports unconfigured status
so the intelligence layer clearly operates in DEMO MODE without ever misrepresenting
sample data as live web research.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

import httpx


@dataclass(frozen=True)
class TinyFishConfig:
    """Environment-driven configuration for the TinyFish API adapter."""

    api_key: str = ""
    base_url: str = "https://api.tinyfish.io/v1"
    research_path: str = "/research"
    auth_header: str = "Authorization"
    auth_prefix: str = "Bearer"
    timeout_seconds: float = 20.0
    extra_headers: Dict[str, str] = field(default_factory=dict)

    @classmethod
    def from_env(cls) -> "TinyFishConfig":
        raw_timeout = os.getenv("TINYFISH_TIMEOUT_SECONDS", "20").strip()
        try:
            timeout_seconds = max(3.0, min(120.0, float(raw_timeout)))
        except ValueError:
            timeout_seconds = 20.0

        return cls(
            api_key=os.getenv("TINYFISH_API_KEY", "").strip(),
            base_url=os.getenv("TINYFISH_BASE_URL", "https://api.tinyfish.io/v1").strip().rstrip("/"),
            research_path="/" + os.getenv("TINYFISH_RESEARCH_PATH", "/research").strip().lstrip("/"),
            auth_header=os.getenv("TINYFISH_AUTH_HEADER", "Authorization").strip() or "Authorization",
            auth_prefix=os.getenv("TINYFISH_AUTH_PREFIX", "Bearer").strip(),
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
    """Default modular request schema for TinyFish research queries.

    Can be overridden via TinyFishClient(..., payload_builder=...) once final
    TinyFish endpoint docs/credentials are supplied.
    """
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
        """Reload configuration from environment variables."""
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

        payload = self._payload_builder(indicator, indicator_type, queries, sources)
        headers = self._build_headers()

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
