"""민감정보 로그 마스킹, 광고/노이즈/오디오 필터링, 서명 만료 검사 모듈."""

from __future__ import annotations

import re
import time
from datetime import datetime, timezone
from typing import Dict, Mapping
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

# 로그 노출을 엄격히 차단할 민감 쿼리 파라미터
SENSITIVE_QUERY_KEYS = {
    "token", "access_token", "auth", "authorization", "sig", "signature",
    "key", "apikey", "api_key", "cookie", "session", "sessionid", "jwt",
    "policy", "hdnts", "hdnea", "hmac", "credential", "secret", "pass",
    "password", "x-amz-signature", "x-amz-credential", "x-amz-security-token",
    "x-goog-signature", "x-goog-credential", "key-pair-id", "verify", "lmt",
}

SENSITIVE_HEADER_KEYS = {
    "authorization", "cookie", "set-cookie", "proxy-authorization",
    "x-api-key", "x-auth-token",
}

# 광고·트래킹·분석·VAST/VPAID 패턴
AD_AND_TRACKER_REGEX = re.compile(
    r"(doubleclick\.net|googlesyndication\.com|google-analytics\.com|googletagmanager\.com|"
    r"adservice\.google\.|imasdk\.googleapis\.com|adsystem\.com|facebook\.com/tr|"
    r"analytics\.|telemetry\.|metrics\.|beacon\.|pixel\.|adnxs\.com|taboola\.com|"
    r"outbrain\.com|criteo\.com|pubmatic\.com|rubiconproject\.com|openx\.net|"
    r"adsafeprotected\.com|moatads\.com|scorecardresearch\.com|quantserve\.com|"
    r"serving-sys\.com|innovid\.com|spotxchange\.com|springserve\.com|"
    r"/ads/|/adserver/|/adunit/|/vast|/vpaid|/preroll|/midroll|/postroll|ad_break|ad_tag)",
    re.IGNORECASE,
)

# 썸네일·미리보기·트릭플레이(스프라이트) 패턴
THUMBNAIL_OR_PREVIEW_REGEX = re.compile(
    r"(thumbnail|thumb_|/thumbs?/|storyboard|sprite|preview_img|poster\.|cover\.)",
    re.IGNORECASE,
)

# 비미디어 확장자 (이미지, 자막, 스타일, 스크립트, 문서 등)
NON_MEDIA_EXTENSIONS = (
    ".html", ".htm", ".xhtml", ".php", ".asp", ".aspx", ".jsp",
    ".css", ".js", ".mjs", ".map", ".wasm",
    ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".jpg", ".jpeg", ".png", ".gif", ".webp", ".svg", ".ico", ".bmp", ".avif", ".jfif",
    ".vtt", ".srt", ".ass", ".ssa", ".ttml", ".dfxp", ".sbv",
    ".pdf", ".zip", ".rar", ".7z", ".txt", ".csv",
)

# 오디오 전용 확장자
AUDIO_ONLY_EXTENSIONS = (
    ".mp3", ".aac", ".m4a", ".wav", ".flac", ".opus", ".ogg", ".oga", ".wma", ".weba",
)

# 비미디어 MIME 접두사
NON_MEDIA_MIME_PREFIXES = (
    "text/html",
    "text/css",
    "text/vtt",
    "text/javascript",
    "application/javascript",
    "application/x-javascript",
    "application/json",
    "image/",
    "font/",
    "application/font",
    "application/ttml+xml",
)

EXPIRE_QUERY_KEYS = {"exp", "expires", "expire", "e", "validto", "x-amz-expires"}


def is_valid_http_url(url: str) -> bool:
    if not url or not isinstance(url, str):
        return False
    url = url.strip()
    if len(url) > 4096:
        return False
    parts = urlsplit(url)
    return parts.scheme.lower() in ("http", "https") and bool(parts.netloc)


def is_blob_url(url: str) -> bool:
    return isinstance(url, str) and url.strip().lower().startswith("blob:")


def mask_sensitive_url(url: str) -> str:
    """로그 기록 시 인증 토큰, 쿠키, 서명 값을 마스킹."""
    if not url:
        return ""
    if is_blob_url(url):
        return url
    try:
        parts = urlsplit(url)
        masked_path = re.sub(
            r"(token|auth|sig|signature|hdnts|session)=([^/&;]+)",
            r"\1=***REDACTED***",
            parts.path,
            flags=re.IGNORECASE,
        )
        if not parts.query:
            return urlunsplit((parts.scheme, parts.netloc, masked_path, "", ""))

        masked_pairs = []
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            kl = k.lower()
            if kl in SENSITIVE_QUERY_KEYS or any(
                s in kl for s in ("token", "auth", "sig", "secret", "cookie", "session", "key")
            ):
                masked_pairs.append((k, "***REDACTED***"))
            else:
                masked_pairs.append((k, v))
        return urlunsplit((parts.scheme, parts.netloc, masked_path, urlencode(masked_pairs, safe="*"), ""))
    except Exception:
        return "[URL 마스킹 실패]"


def mask_headers(headers: Mapping[str, str]) -> Dict[str, str]:
    return {
        k: ("***REDACTED***" if k.lower() in SENSITIVE_HEADER_KEYS else v)
        for k, v in headers.items()
    }


def is_ad_or_tracker_url(url: str) -> bool:
    return bool(AD_AND_TRACKER_REGEX.search(url or ""))


def is_audio_only_resource(url: str, content_type: str = "") -> bool:
    """HLS 플레이리스트(audio/mpegurl)를 제외한 순수 오디오 리소스 판별."""
    ct = (content_type or "").split(";")[0].strip().lower()
    if ct in ("audio/mpegurl", "audio/x-mpegurl"):
        return False
    if ct.startswith("audio/"):
        return True
    path = urlsplit(url).path.lower()
    if any(path.endswith(ext) for ext in AUDIO_ONLY_EXTENSIONS):
        return True
    if "mime=audio" in url.lower() or "audio_only" in url.lower():
        return True
    return False


def is_filtered_noise(url: str, content_type: str = "", exclude_audio: bool = True) -> bool:
    """광고, 썸네일, 이미지, 자막, CSS/JS, 일반 API, 오디오 전용 리소스 제외."""
    if not is_valid_http_url(url):
        return True

    if is_ad_or_tracker_url(url):
        return True

    if THUMBNAIL_OR_PREVIEW_REGEX.search(url):
        return True

    ct = (content_type or "").split(";")[0].strip().lower()
    if ct:
        for prefix in NON_MEDIA_MIME_PREFIXES:
            if ct.startswith(prefix):
                return True

    if exclude_audio and is_audio_only_resource(url, ct):
        return True

    path = urlsplit(url).path.lower()
    if path.endswith(".xml") and "dash" in ct:
        return False
    if path.endswith(".json") and "dash" not in ct:
        return True

    for ext in NON_MEDIA_EXTENSIONS:
        if path.endswith(ext):
            return True

    return False


def is_expired_signed_url(url: str, now_ts: float | None = None) -> bool:
    """서명된 URL의 만료 타임스탬프 검사."""
    if not url or is_blob_url(url):
        return False
    now = now_ts if now_ts is not None else time.time()
    try:
        parts = urlsplit(url)
        query_pairs = parse_qsl(parts.query, keep_blank_values=False)
        qmap = {k.lower(): v for k, v in query_pairs}

        if "x-amz-date" in qmap and "x-amz-expires" in qmap:
            try:
                amz_dt = datetime.strptime(qmap["x-amz-date"], "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
                if amz_dt.timestamp() + int(qmap["x-amz-expires"]) < now:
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
