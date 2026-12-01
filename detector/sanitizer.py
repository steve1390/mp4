"""민감정보 로그 마스킹, 광고/노이즈 URL 필터링, 만료 서명 검사 모듈."""

from __future__ import annotations

import re
import time
from datetime import datetime, timezone
from typing import Dict, Mapping
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

SENSITIVE_QUERY_KEYS = {
    "token", "access_token", "auth", "authorization", "sig", "signature",
    "key", "apikey", "api_key", "cookie", "session", "sessionid", "jwt",
    "policy", "hdnts", "hdnea", "hmac", "credential", "secret", "pass",
    "password", "x-amz-signature", "x-amz-credential", "x-amz-security-token",
    "x-goog-signature", "x-goog-credential", "key-pair-id", "verify",
}

SENSITIVE_HEADER_KEYS = {
    "authorization", "cookie", "set-cookie", "proxy-authorization",
    "x-api-key", "x-auth-token",
}

AD_AND_TRACKER_PATTERNS = re.compile(
    r"(doubleclick\.net|googlesyndication\.com|google-analytics\.com|googletagmanager\.com|"
    r"adservice\.google\.|imasdk\.googleapis\.com|adsystem\.com|facebook\.com/tr|"
    r"analytics\.|telemetry\.|metrics\.|beacon\.|pixel\.|adnxs\.com|taboola\.com|"
    r"outbrain\.com|criteo\.com|pubmatic\.com|rubiconproject\.com|openx\.net|"
    r"/ads/|/adserver/|/vast|/vpaid|/preroll|/midroll|/postroll)",
    re.IGNORECASE,
)

NON_MEDIA_EXTENSIONS = (
    ".html", ".htm", ".xhtml", ".php", ".asp", ".aspx", ".jsp",
    ".css", ".js", ".mjs", ".map", ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".jpg", ".jpeg", ".png", ".gif", ".webp", ".svg", ".ico", ".bmp", ".avif",
    ".pdf", ".zip", ".rar", ".7z", ".txt", ".vtt", ".srt", ".ass", ".xml", ".json",
)

NON_MEDIA_MIME_PREFIXES = (
    "text/html",
    "text/css",
    "image/",
    "font/",
    "application/font",
    "application/javascript",
    "text/javascript",
    "application/x-javascript",
)

EXPIRE_QUERY_KEYS = {"exp", "expires", "expire", "e", "validto", "x-amz-expires"}


def is_valid_http_url(url: str) -> bool:
    """HTTP/HTTPS 형식의 유효한 URL인지 검사."""
    if not url or not isinstance(url, str):
        return False
    url = url.strip()
    if len(url) > 4096:
        return False
    parts = urlsplit(url)
    return parts.scheme.lower() in ("http", "https") and bool(parts.netloc)


def mask_sensitive_url(url: str) -> str:
    """로그 출력 시 URL 내 인증 토큰·서명·쿠키 값을 마스킹."""
    if not url:
        return ""
    try:
        parts = urlsplit(url)
        if not parts.query:
            masked_path = re.sub(
                r"(token|auth|sig|signature|hdnts|session)=([^/&;]+)",
                r"\1=***REDACTED***",
                parts.path,
                flags=re.IGNORECASE,
            )
            return urlunsplit((parts.scheme, parts.netloc, masked_path, "", ""))

        query_pairs = parse_qsl(parts.query, keep_blank_values=True)
        masked_pairs = []
        for k, v in query_pairs:
            k_lower = k.lower()
            if k_lower in SENSITIVE_QUERY_KEYS or any(
                s in k_lower for s in ("token", "auth", "sig", "secret", "cookie", "session", "key")
            ):
                masked_pairs.append((k, "***REDACTED***"))
            else:
                masked_pairs.append((k, v))

        masked_query = urlencode(masked_pairs, safe="*")
        return urlunsplit((parts.scheme, parts.netloc, parts.path, masked_query, ""))
    except Exception:
        return "[URL 마스킹 실패]"


def mask_headers(headers: Mapping[str, str]) -> Dict[str, str]:
    """디버깅 로그용 HTTP 헤더 민감정보 마스킹."""
    return {
        k: ("***REDACTED***" if k.lower() in SENSITIVE_HEADER_KEYS else v)
        for k, v in headers.items()
    }


def is_noise_or_ad_url(url: str, content_type: str = "") -> bool:
    """광고, 트래커, HTML, 이미지, 스타일시트 등 비미디어 URL 제외."""
    if not is_valid_http_url(url):
        return True
    if AD_AND_TRACKER_PATTERNS.search(url):
        return True

    ct = (content_type or "").split(";")[0].strip().lower()
    if ct:
        for prefix in NON_MEDIA_MIME_PREFIXES:
            if ct.startswith(prefix):
                return True

    path = urlsplit(url).path.lower()
    if path.endswith(".xml") and "dash" in ct:
        return False

    for ext in NON_MEDIA_EXTENSIONS:
        if path.endswith(ext):
            return True

    return False


def is_expired_signed_url(url: str, now_ts: float | None = None) -> bool:
    """서명된 URL의 만료 타임스탬프를 검사해 만료 여부 추정."""
    if not url:
        return False
    now = now_ts if now_ts is not None else time.time()
    try:
        parts = urlsplit(url)
        query_pairs = parse_qsl(parts.query, keep_blank_values=False)
        query_dict = {k.lower(): v for k, v in query_pairs}

        if "x-amz-date" in query_dict and "x-amz-expires" in query_dict:
            try:
                amz_dt = datetime.strptime(query_dict["x-amz-date"], "%Y%m%dT%H%M%SZ").replace(
                    tzinfo=timezone.utc
                )
                if amz_dt.timestamp() + int(query_dict["x-amz-expires"]) < now:
                    return True
            except ValueError:
                pass

        for k, v in query_pairs:
            kl = k.lower()
            if kl in ("hdnts", "hdnea"):
                m = re.search(r"exp=(\d{9,11})", v)
                if m and int(m.group(1)) < now:
                    return True
            if kl in EXPIRE_QUERY_KEYS and kl != "x-amz-expires" and v.isdigit():
                val = int(v)
                if val > 10**12:
                    val //= 1000
                if 946684800 < val < now:
                    return True
    except Exception:
        return False
    return False
