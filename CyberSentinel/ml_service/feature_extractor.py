"""Pure static URL structural feature extractor for CyberSentinel ML Service.

Extracts lexical and structural characteristics from a URL string locally
without ever making network requests, resolving DNS, or opening the URL.
Used identically during both model training and live prediction.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Dict, List
from urllib.parse import parse_qs, urlparse, urlunparse


FEATURE_NAMES: List[str] = [
    "url_length",
    "hostname_length",
    "path_length",
    "num_dots",
    "num_subdomains",
    "num_hyphens",
    "num_digits",
    "num_special_chars",
    "is_https",
    "query_param_count",
    "has_ip_hostname",
    "has_at_symbol",
    "path_depth",
]

SPECIAL_CHAR_PATTERN = re.compile(r"[^a-zA-Z0-9]")


def normalize_url_input(raw_url: str) -> str:
    """Validate and canonically normalize a URL string for structural analysis.

    - Defaults schemeless domain/path strings to https:// (matching backend/models.py and frontend/script.js).
    - Strips optional leading 'www.' on domain hostnames so equivalent apex and www URLs
      (e.g. https://example.com and https://www.example.com) produce identical features.
    """
    cleaned = raw_url.strip()
    if not cleaned:
        raise ValueError("URL cannot be empty.")
    if any(ch.isspace() for ch in cleaned):
        raise ValueError("URL must not contain whitespace.")
    if len(cleaned) > 2048:
        raise ValueError("URL exceeds maximum allowed length (2048 characters).")

    if not cleaned.lower().startswith(("http://", "https://")):
        if "://" in cleaned:
            raise ValueError("Only http:// and https:// URLs are supported.")
        cleaned = f"https://{cleaned}"

    try:
        parsed = urlparse(cleaned)
    except ValueError as exc:
        raise ValueError("Invalid URL structure.") from exc
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
        raise ValueError("Invalid URL structure. Expected scheme and hostname.")
    try:
        hostname = parsed.hostname
    except ValueError as exc:
        raise ValueError("Invalid URL hostname.") from exc
    if not hostname:
        raise ValueError("URL must contain a valid hostname.")

    norm_host = hostname.lower()
    is_ip = _is_ip_hostname(norm_host) == 1
    if not is_ip and norm_host.startswith("www.") and norm_host.count(".") >= 2:
        norm_host = norm_host[4:]

    formatted_host = f"[{norm_host}]" if ":" in norm_host and not norm_host.startswith("[") else norm_host
    netloc = f"{formatted_host}:{parsed.port}" if parsed.port else formatted_host
    return urlunparse((parsed.scheme.lower(), netloc, parsed.path or "", parsed.params, parsed.query, ""))


def _is_ip_hostname(hostname: str) -> int:
    clean_host = hostname.strip("[]")
    try:
        ipaddress.ip_address(clean_host)
        return 1
    except ValueError:
        return 0


def _count_subdomains(hostname: str, is_ip: int) -> int:
    if is_ip or not hostname:
        return 0
    labels = [lbl for lbl in hostname.strip(".").split(".") if lbl]
    # Standard domain + TLD uses 2 labels; extra leading labels are subdomains
    return max(0, len(labels) - 2)


def extract_url_features(raw_url: str) -> Dict[str, int]:
    """Extract deterministic structural features from a URL without network access."""
    url = normalize_url_input(raw_url)
    parsed = urlparse(url)
    hostname = (parsed.hostname or "").lower()
    path = parsed.path or ""

    has_ip = _is_ip_hostname(hostname)
    num_subdomains = _count_subdomains(hostname, has_ip)
    query_params = parse_qs(parsed.query, keep_blank_values=True)
    path_segments = [seg for seg in path.split("/") if seg]

    return {
        "url_length": len(url),
        "hostname_length": len(hostname),
        "path_length": len(path),
        "num_dots": url.count("."),
        "num_subdomains": num_subdomains,
        "num_hyphens": url.count("-"),
        "num_digits": sum(1 for ch in url if ch.isdigit()),
        "num_special_chars": len(SPECIAL_CHAR_PATTERN.findall(url)),
        "is_https": 1 if parsed.scheme.lower() == "https" else 0,
        "query_param_count": len(query_params),
        "has_ip_hostname": has_ip,
        "has_at_symbol": 1 if "@" in url else 0,
        "path_depth": len(path_segments),
    }


def features_to_vector(features: Dict[str, int]) -> List[int]:
    """Convert extracted feature dict into an ordered vector matching FEATURE_NAMES."""
    return [int(features[name]) for name in FEATURE_NAMES]
