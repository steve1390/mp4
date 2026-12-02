"""
Universal Video Stream URL Detector (UVSD) - All-in-One Streamlit Cloud 버전
기능: 원격 인터랙티브 브라우저(Playwright+CDP), 재생 이벤트 추적, HTML/JS/JSON/Blob 분석,
      M3U8/MPD/DRM 구조 분석, 광고·오디오 필터링, HTTPX/FFprobe 검증, 민감정보 마스킹
(DRM 복호화 및 접근제어 우회 기능은 구현하지 않습니다.)
"""

from __future__ import annotations

import copy
import csv
import io
import json
import os
import queue
import re
import shutil
import subprocess
import sys
import threading
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Callable, Dict, List, Optional, Set, Tuple
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

import httpx
import streamlit as st
from bs4 import BeautifulSoup
from PIL import Image
from playwright.sync_api import BrowserContext, Page, Response, sync_playwright
from streamlit_image_coordinates import streamlit_image_coordinates


# =============================================================================
# 1. 데이터 모델
# =============================================================================

class StreamType(str, Enum):
    HLS = "HLS"
    DASH = "DASH"
    PROGRESSIVE = "Progressive"
    SEGMENT = "Segment"
    BLOB = "Blob 참조"
    UNKNOWN = "Unknown"


class MediaStatus(str, Enum):
    CONFIRMED = "정상 확인"
    CHECK_NEEDED = "추가 확인 필요"
    BLOB_REF = "Blob 참조 (원본 URL 미확인)"
    DRM_PROTECTED = "DRM 보호 (URL 단독 재생 불가)"
    AUTH_REQUIRED = "로그인/접근 권한 필요"
    EXPIRED = "서명 만료 의심"
    NETWORK_ERROR = "네트워크 오류"


class MediaCategory(str, Enum):
    MAIN_SELECTED = "사용자 선택 영상"
    AUTOPLAY = "자동 재생 영상"
    AD_SUSPECT = "광고 영상 의심"
    RECOMMENDED = "추천/관련 영상"
    UNCLASSIFIED = "분류 확인 필요"


class DetectionState(str, Enum):
    IDLE = "대기 중"
    LOADING = "페이지 로딩 중"
    WAITING_PLAY = "영상 재생 대기 중"
    PLAY_DETECTED = "재생 이벤트 감지"
    ANALYZING = "미디어 요청 분석 중"
    COMPLETED = "미디어 URL 확인 완료"
    PAUSED = "탐지 일시 정지"


@dataclass
class PlaybackEvent:
    event_type: str
    timestamp: float = field(default_factory=time.time)
    frame_url: str = ""
    is_iframe: bool = False
    video_src: str = ""
    video_current_src: str = ""
    width: int = 0
    height: int = 0
    element_hint: str = ""
    autoplay_attr: bool = False
    muted_attr: bool = False


@dataclass
class MediaItem:
    url: str
    format: str = "OTHER"
    resolution: str = "확인 불가"
    mime_type: str = "확인 불가"
    stream_type: str = StreamType.UNKNOWN.value
    status: str = MediaStatus.CHECK_NEEDED.value
    category: str = MediaCategory.UNCLASSIFIED.value
    relevance_score: int = 0
    source: str = "Network"
    frame_url: str = ""
    is_iframe: bool = False
    detected_at: float = field(default_factory=time.time)
    is_post_play: bool = False
    http_status: Optional[int] = None
    final_url: str = ""
    bitrate: Optional[int] = None
    is_master_playlist: bool = False
    is_drm: bool = False
    drm_systems: List[str] = field(default_factory=list)
    is_blob: bool = False
    linked_blob_url: str = ""
    referer: str = ""
    session_id: int = 1
    note: str = ""

    def normalized_key(self) -> str:
        target = (self.final_url or self.url).strip()
        if target.startswith("blob:"):
            return target
        parts = urlsplit(target)
        return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), parts.path, parts.query, ""))

    def display_url(self) -> str:
        return self.final_url or self.url

    def display_resolution(self) -> str:
        if self.resolution and self.resolution != "확인 불가":
            return f"{self.resolution} ({self.bitrate // 1000}kbps)" if self.bitrate else self.resolution
        if self.bitrate:
            return f"확인 불가 ({self.bitrate // 1000}kbps)"
        return "확인 불가"

    def to_formatted_block(self) -> str:
        extra = f" [{self.category}]" if self.category != MediaCategory.UNCLASSIFIED.value else ""
        return (
            "[탐지 결과]\n"
            f"형식: {self.format}\n"
            f"해상도: {self.display_resolution()}\n"
            f"미디어 URL: {self.display_url()}\n"
            f"상태: {self.status}{extra}"
        )

    def merge_from(self, other: "MediaItem") -> None:
        if self.format == "OTHER" and other.format != "OTHER":
            self.format = other.format
        if self.resolution == "확인 불가" and other.resolution != "확인 불가":
            self.resolution = other.resolution
        if self.mime_type == "확인 불가" and other.mime_type != "확인 불가":
            self.mime_type = other.mime_type
        if self.stream_type == StreamType.UNKNOWN.value and other.stream_type != StreamType.UNKNOWN.value:
            self.stream_type = other.stream_type
        if other.http_status is not None and self.http_status is None:
            self.http_status = other.http_status
        if other.final_url and not self.final_url:
            self.final_url = other.final_url
        if other.bitrate and not self.bitrate:
            self.bitrate = other.bitrate
        if other.is_master_playlist:
            self.is_master_playlist = True
        if other.is_post_play:
            self.is_post_play = True
        if other.frame_url and not self.frame_url:
            self.frame_url = other.frame_url
            self.is_iframe = other.is_iframe
        if other.referer and not self.referer:
            self.referer = other.referer
        if other.linked_blob_url and not self.linked_blob_url:
            self.linked_blob_url = other.linked_blob_url
        if other.is_drm:
            self.is_drm = True
            for s in other.drm_systems:
                if s not in self.drm_systems:
                    self.drm_systems.append(s)
        if other.source and other.source not in self.source:
            self.source = f"{self.source}, {other.source}"
        if other.relevance_score > self.relevance_score:
            self.relevance_score = other.relevance_score
            self.category = other.category
        if other.status == MediaStatus.DRM_PROTECTED.value:
            self.status = MediaStatus.DRM_PROTECTED.value
        elif self.status == MediaStatus.CHECK_NEEDED.value and other.status != MediaStatus.CHECK_NEEDED.value:
            self.status = other.status


# =============================================================================
# 2. 보안 마스킹 · 광고/노이즈 필터링 · 만료 서명 판별
# =============================================================================

SENSITIVE_QUERY_KEYS = {
    "token", "access_token", "auth", "authorization", "sig", "signature",
    "key", "apikey", "api_key", "cookie", "session", "sessionid", "jwt",
    "policy", "hdnts", "hdnea", "hmac", "credential", "secret", "pass",
    "password", "x-amz-signature", "x-amz-credential", "x-amz-security-token",
    "x-goog-signature", "x-goog-credential", "key-pair-id", "verify",
}

AD_AND_TRACKER_REGEX = re.compile(
    r"(doubleclick\.net|googlesyndication\.com|google-analytics\.com|googletagmanager\.com|"
    r"adservice\.google\.|imasdk\.googleapis\.com|adsystem\.com|facebook\.com/tr|"
    r"analytics\.|telemetry\.|metrics\.|beacon\.|pixel\.|adnxs\.com|taboola\.com|"
    r"outbrain\.com|criteo\.com|pubmatic\.com|rubiconproject\.com|openx\.net|"
    r"adsafeprotected\.com|moatads\.com|scorecardresearch\.com|quantserve\.com|"
    r"/ads/|/adserver/|/adunit/|/vast|/vpaid|/preroll|/midroll|/postroll|ad_break|ad_tag)",
    re.IGNORECASE,
)

THUMBNAIL_REGEX = re.compile(
    r"(thumbnail|thumb_|/thumbs?/|storyboard|sprite|preview_img|poster\.|cover\.)",
    re.IGNORECASE,
)

NON_MEDIA_EXTENSIONS = (
    ".html", ".htm", ".xhtml", ".php", ".asp", ".aspx", ".jsp",
    ".css", ".js", ".mjs", ".map", ".wasm",
    ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".jpg", ".jpeg", ".png", ".gif", ".webp", ".svg", ".ico", ".bmp", ".avif",
    ".vtt", ".srt", ".ass", ".ssa", ".ttml", ".dfxp",
    ".pdf", ".zip", ".rar", ".7z", ".txt", ".csv",
)

AUDIO_ONLY_EXTENSIONS = (".mp3", ".aac", ".m4a", ".wav", ".flac", ".opus", ".ogg", ".oga", ".wma", ".weba")

NON_MEDIA_MIME_PREFIXES = (
    "text/html", "text/css", "text/vtt", "text/javascript",
    "application/javascript", "application/x-javascript", "application/json",
    "image/", "font/", "application/font", "application/ttml+xml",
)

EXPIRE_QUERY_KEYS = {"exp", "expires", "expire", "e", "validto", "x-amz-expires"}


def is_valid_http_url(url: str) -> bool:
    if not url or not isinstance(url, str) or len(url) > 4096:
        return False
    parts = urlsplit(url.strip())
    return parts.scheme.lower() in ("http", "https") and bool(parts.netloc)


def is_blob_url(url: str) -> bool:
    return isinstance(url, str) and url.strip().lower().startswith("blob:")


def mask_sensitive_url(url: str) -> str:
    if not url or is_blob_url(url):
        return url or ""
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


def is_ad_or_tracker_url(url: str) -> bool:
    return bool(AD_AND_TRACKER_REGEX.search(url or ""))


def is_audio_only_resource(url: str, content_type: str = "") -> bool:
    ct = (content_type or "").split(";")[0].strip().lower()
    if ct in ("audio/mpegurl", "audio/x-mpegurl"):
        return False
    if ct.startswith("audio/"):
        return True
    path = urlsplit(url).path.lower()
    if any(path.endswith(ext) for ext in AUDIO_ONLY_EXTENSIONS):
        return True
    return "mime=audio" in url.lower() or "audio_only" in url.lower()


def is_filtered_noise(url: str, content_type: str = "", exclude_audio: bool = True) -> bool:
    if not is_valid_http_url(url) or is_ad_or_tracker_url(url) or THUMBNAIL_REGEX.search(url):
        return True
    ct = (content_type or "").split(";")[0].strip().lower()
    if ct and any(ct.startswith(p) for p in NON_MEDIA_MIME_PREFIXES):
        return True
    if exclude_audio and is_audio_only_resource(url, ct):
        return True
    path = urlsplit(url).path.lower()
    if path.endswith(".xml") and "dash" in ct:
        return False
    if path.endswith(".json") and "dash" not in ct:
        return True
    return any(path.endswith(ext) for ext in NON_MEDIA_EXTENSIONS)


def is_expired_signed_url(url: str, now_ts: Optional[float] = None) -> bool:
    if not url or is_blob_url(url):
        return False
    now = now_ts if now_ts is not None else time.time()
    try:
        query_pairs = parse_qsl(urlsplit(url).query, keep_blank_values=False)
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


# =============================================================================
# 3. 미디어 형식 판별 · 매직바이트 · M3U8/MPD/DRM · HTML/JS 분석
# =============================================================================

MEDIA_EXTENSION_MAP = {
    ".m3u8": ("M3U8", StreamType.HLS.value),
    ".m3u": ("M3U8", StreamType.HLS.value),
    ".mpd": ("MPD", StreamType.DASH.value),
    ".mp4": ("MP4", StreamType.PROGRESSIVE.value),
    ".m4v": ("MP4", StreamType.PROGRESSIVE.value),
    ".webm": ("WebM", StreamType.PROGRESSIVE.value),
    ".mov": ("MOV", StreamType.PROGRESSIVE.value),
    ".ts": ("TS", StreamType.SEGMENT.value),
    ".m4s": ("M4S", StreamType.SEGMENT.value),
    ".mkv": ("MKV", StreamType.PROGRESSIVE.value),
    ".ogv": ("OGG", StreamType.PROGRESSIVE.value),
    ".flv": ("FLV", StreamType.PROGRESSIVE.value),
}

MEDIA_MIME_MAP = {
    "application/vnd.apple.mpegurl": ("M3U8", StreamType.HLS.value),
    "application/x-mpegurl": ("M3U8", StreamType.HLS.value),
    "audio/mpegurl": ("M3U8", StreamType.HLS.value),
    "audio/x-mpegurl": ("M3U8", StreamType.HLS.value),
    "application/dash+xml": ("MPD", StreamType.DASH.value),
    "video/mp4": ("MP4", StreamType.PROGRESSIVE.value),
    "video/webm": ("WebM", StreamType.PROGRESSIVE.value),
    "video/quicktime": ("MOV", StreamType.PROGRESSIVE.value),
    "video/mp2t": ("TS", StreamType.SEGMENT.value),
    "video/iso.segment": ("M4S", StreamType.SEGMENT.value),
    "video/x-matroska": ("MKV", StreamType.PROGRESSIVE.value),
    "video/ogg": ("OGG", StreamType.PROGRESSIVE.value),
    "video/x-flv": ("FLV", StreamType.PROGRESSIVE.value),
}

MANIFEST_HINT_REGEX = re.compile(
    r"(/playlist\.m3u8|/master\.m3u8|/manifest\.mpd|/index\.m3u8|"
    r"format=m3u8|format=mpd|mime=video|videoplayback|\.ism/manifest)",
    re.IGNORECASE,
)

DRM_LICENSE_REGEX = re.compile(
    r"(widevine|playready|fairplay|getlicense|drm[-_/]?license|clearkey|wvproxy|fps\.cert|skd://)",
    re.IGNORECASE,
)

DRM_UUID_MAP = {
    "edef8ba9-79d6-4ace-a3c8-27dcd51d21ed": "Widevine",
    "9a04f079-9840-4286-ab92-e65be0885f95": "PlayReady",
    "94ce86fb-07ff-4f43-adb8-93d2fa968ca2": "FairPlay",
    "1077efec-c0b2-4d02-ace3-3c1e52e2fb4b": "ClearKey/CENC",
}

MEDIA_URL_REGEX = re.compile(
    r"""(?P<url>(?:https?:\\/\\/|https?://|//)[^\s"'`<>\\)]+?\.(?:m3u8|mpd|mp4|webm|mov|m4v|ts|m4s)(?:\?[^\s"'`<>\\)]*)?)""",
    re.IGNORECASE,
)


@dataclass
class PlaylistVariant:
    url: str
    resolution: str = "확인 불가"
    bitrate: Optional[int] = None


@dataclass
class ManifestAnalysis:
    is_valid: bool = False
    is_master: bool = False
    is_drm: bool = False
    drm_systems: List[str] = field(default_factory=list)
    resolutions: List[str] = field(default_factory=list)
    max_bitrate: Optional[int] = None
    variants: List[PlaylistVariant] = field(default_factory=list)


def is_drm_license_request(url: str) -> bool:
    return bool(DRM_LICENSE_REGEX.search(url or ""))


def sniff_media_bytes(data: bytes) -> Tuple[bool, str, str]:
    if not data or len(data) < 8:
        return False, "OTHER", StreamType.UNKNOWN.value
    head_text = data[:512].lstrip()
    if head_text.startswith(b"#EXTM3U"):
        return True, "M3U8", StreamType.HLS.value
    if b"<MPD" in head_text or b"<mpd" in head_text:
        return True, "MPD", StreamType.DASH.value
    box_type = data[4:8]
    if box_type == b"ftyp":
        return (True, "MOV", StreamType.PROGRESSIVE.value) if data[8:12] == b"qt  " else (True, "MP4", StreamType.PROGRESSIVE.value)
    if box_type in (b"styp", b"moof", b"sidx"):
        return True, "M4S", StreamType.SEGMENT.value
    if data[:4] == b"\x1a\x45\xdf\xa3":
        return (True, "WebM", StreamType.PROGRESSIVE.value) if b"webm" in data[:64].lower() else (True, "MKV", StreamType.PROGRESSIVE.value)
    if data[0] == 0x47 and (len(data) < 189 or data[188] == 0x47):
        return True, "TS", StreamType.SEGMENT.value
    return False, "OTHER", StreamType.UNKNOWN.value


def classify_media(url: str, content_type: str = "", resource_type: str = "") -> Tuple[bool, str, str, bool]:
    if is_blob_url(url):
        return True, "Blob", StreamType.BLOB.value, True
    if is_filtered_noise(url, content_type):
        return False, "OTHER", StreamType.UNKNOWN.value, False

    ct = (content_type or "").split(";")[0].strip().lower()
    path = urlsplit(url).path.lower()

    if ct in MEDIA_MIME_MAP:
        fmt, stype = MEDIA_MIME_MAP[ct]
        if path.endswith(".m4s"):
            return True, "M4S", StreamType.SEGMENT.value, True
        return True, fmt, stype, True

    if ct.startswith("video/"):
        return True, ct.split("/", 1)[1].upper(), StreamType.PROGRESSIVE.value, True

    for ext, (fmt, stype) in MEDIA_EXTENSION_MAP.items():
        if path.endswith(ext):
            if ct.startswith("text/html"):
                return False, "OTHER", StreamType.UNKNOWN.value, False
            return True, fmt, stype, True

    if MANIFEST_HINT_REGEX.search(url):
        lu = url.lower()
        if "mpd" in lu or "dash" in lu:
            return True, "MPD", StreamType.DASH.value, False
        if "m3u8" in lu or "hls" in lu:
            return True, "M3U8", StreamType.HLS.value, False
        if "mime=video" in lu or "videoplayback" in lu:
            return True, "MP4", StreamType.PROGRESSIVE.value, False

    if resource_type.lower() == "media" and ct in ("", "application/octet-stream", "binary/octet-stream"):
        return True, "OTHER", StreamType.PROGRESSIVE.value, False

    return False, "OTHER", StreamType.UNKNOWN.value, False


def parse_m3u8(content: str, base_url: str) -> ManifestAnalysis:
    result = ManifestAnalysis()
    if not content or "#EXTM3U" not in content:
        return result
    result.is_valid = True
    lines = [ln.strip() for ln in content.splitlines() if ln.strip()]
    i = 0
    while i < len(lines):
        line = lines[i]
        if line.startswith("#EXT-X-KEY") or line.startswith("#EXT-X-SESSION-KEY"):
            u = line.upper()
            if "FAIRPLAY" in u or "COM.APPLE.STREAMINGKEYDELIVERY" in u:
                result.is_drm = True
                if "FairPlay" not in result.drm_systems:
                    result.drm_systems.append("FairPlay")
            if "EDEF8BA9-79D6-4ACE-A3C8-27DCD51D21ED" in u or "WIDEVINE" in u:
                result.is_drm = True
                if "Widevine" not in result.drm_systems:
                    result.drm_systems.append("Widevine")
            if "9A04F079-9840-4286-AB92-E65BE0885F95" in u or "PLAYREADY" in u:
                result.is_drm = True
                if "PlayReady" not in result.drm_systems:
                    result.drm_systems.append("PlayReady")
            if "METHOD=SAMPLE-AES" in u and not result.drm_systems:
                result.is_drm = True
                result.drm_systems.append("SAMPLE-AES DRM")
        elif line.startswith("#EXT-X-STREAM-INF:"):
            result.is_master = True
            attrs = line.split(":", 1)[1]
            res_m = re.search(r"RESOLUTION=(\d+x\d+)", attrs)
            bw_m = re.search(r"BANDWIDTH=(\d+)", attrs)
            res = res_m.group(1) if res_m else "확인 불가"
            bw = int(bw_m.group(1)) if bw_m else None
            if res != "확인 불가" and res not in result.resolutions:
                result.resolutions.append(res)
            if bw and (result.max_bitrate is None or bw > result.max_bitrate):
                result.max_bitrate = bw
            if i + 1 < len(lines) and not lines[i + 1].startswith("#"):
                v_url = urljoin(base_url, lines[i + 1])
                if is_valid_http_url(v_url):
                    result.variants.append(PlaylistVariant(url=v_url, resolution=res, bitrate=bw))
                i += 1
        i += 1
    return result


def parse_mpd(content: str, base_url: str) -> ManifestAnalysis:
    result = ManifestAnalysis()
    if not content or "<MPD" not in content:
        return result
    try:
        root = ET.fromstring(content.strip())
    except ET.ParseError:
        return result
    result.is_valid = True
    result.is_master = True
    for elem in root.iter():
        tag = elem.tag.split("}")[-1] if "}" in elem.tag else elem.tag
        if tag == "ContentProtection":
            scheme = (elem.attrib.get("schemeIdUri") or "").lower()
            value = (elem.attrib.get("value") or "").lower()
            matched = False
            for uuid, name in DRM_UUID_MAP.items():
                if uuid in scheme:
                    result.is_drm = True
                    matched = True
                    if name not in result.drm_systems:
                        result.drm_systems.append(name)
            if not matched and ("cenc" in value or "drm" in scheme or "mp4protection" in scheme):
                result.is_drm = True
                if "CENC/DRM" not in result.drm_systems:
                    result.drm_systems.append("CENC/DRM")
        elif tag == "Representation":
            if (elem.attrib.get("mimeType") or "").startswith("audio/"):
                continue
            w, h, bw = elem.attrib.get("width"), elem.attrib.get("height"), elem.attrib.get("bandwidth")
            if w and h:
                r = f"{w}x{h}"
                if r not in result.resolutions:
                    result.resolutions.append(r)
            if bw and bw.isdigit():
                val = int(bw)
                if result.max_bitrate is None or val > result.max_bitrate:
                    result.max_bitrate = val
    return result


def pick_best_resolution(resolutions: List[str]) -> str:
    if not resolutions:
        return "확인 불가"

    def area(r: str) -> int:
        try:
            w, h = r.lower().split("x")
            return int(w) * int(h)
        except Exception:
            return 0

    best = max(resolutions, key=area)
    return f"최대 {best} ({len(resolutions)}개 화질)" if len(resolutions) > 1 else best


def extract_media_urls_from_text(text: str, base_url: str) -> List[str]:
    if not text:
        return []
    normalized = (
        text.replace("\\/", "/")
        .replace("\\u0026", "&")
        .replace("\\u003d", "=")
        .replace("&amp;", "&")
    )
    found: List[str] = []
    seen: Set[str] = set()
    for match in MEDIA_URL_REGEX.finditer(normalized):
        raw = match.group("url").strip().rstrip(".,;\"'")
        if raw.startswith("//"):
            raw = "https:" + raw
        resolved = urljoin(base_url, raw)
        if is_valid_http_url(resolved) and not is_filtered_noise(resolved) and resolved not in seen:
            seen.add(resolved)
            found.append(resolved)
    return found


def analyze_html_document(html: str, base_url: str) -> List[Tuple[str, str, str, bool, bool]]:
    """HTML에서 (url, source, mime_hint, is_blob, is_autoplay) 목록 반환."""
    results: List[Tuple[str, str, str, bool, bool]] = []
    if not html:
        return results
    soup = BeautifulSoup(html, "html.parser")
    seen: Set[str] = set()

    def add(raw: str, src: str, mime: str = "", auto: bool = False) -> None:
        if not raw:
            return
        raw = raw.strip()
        if is_blob_url(raw):
            if raw not in seen:
                seen.add(raw)
                results.append((raw, src, mime, True, auto))
            return
        resolved = urljoin(base_url, raw)
        if is_valid_http_url(resolved) and not is_filtered_noise(resolved, mime) and resolved not in seen:
            seen.add(resolved)
            results.append((resolved, src, mime, False, auto))

    for video in soup.find_all("video"):
        is_auto = video.has_attr("autoplay")
        for attr in ("src", "data-src", "data-video-url"):
            val = video.get(attr)
            if isinstance(val, str):
                add(val, f"HTML <video {attr}>", auto=is_auto)
        for src_tag in video.find_all("source"):
            val = src_tag.get("src") or src_tag.get("data-src")
            if isinstance(val, str):
                add(val, "HTML <source>", str(src_tag.get("type") or ""), is_auto)

    for src_tag in soup.find_all("source"):
        val = src_tag.get("src")
        if isinstance(val, str):
            add(val, "HTML <source>", str(src_tag.get("type") or ""))

    for script in soup.find_all("script"):
        txt = script.string or script.get_text() or ""
        if txt and len(txt) <= 512 * 1024:
            for u in extract_media_urls_from_text(txt, base_url):
                add(u, "Inline JS/JSON")
    return results


# =============================================================================
# 4. 재생 이벤트 기반 연관성 분류 & HTTPX/FFprobe 검증
# =============================================================================

class StreamCorrelator:
    def evaluate_items(
        self,
        items: List[MediaItem],
        events: List[PlaybackEvent],
        baseline_keys: Set[str],
    ) -> List[MediaItem]:
        clicks = [e for e in events if e.event_type == "click"]
        play_events = [e for e in events if e.event_type in ("play", "playing", "loadedmetadata", "loadstart")]
        last_click = clicks[-1] if clicks else None

        active_play: Optional[PlaybackEvent] = None
        if play_events:
            if last_click:
                after = [e for e in play_events if e.timestamp >= last_click.timestamp - 0.5]
                if after:
                    active_play = next((e for e in reversed(after) if e.event_type in ("playing", "play")), after[-1])
            if active_play is None:
                active_play = play_events[-1]

        seg_hosts: Dict[str, int] = {}
        for it in items:
            if it.stream_type == StreamType.SEGMENT.value and it.is_post_play:
                h = urlsplit(it.display_url()).netloc.lower()
                seg_hosts[h] = seg_hosts.get(h, 0) + 1

        real_streams = [
            it for it in items
            if not it.is_blob and it.stream_type in (StreamType.HLS.value, StreamType.DASH.value, StreamType.PROGRESSIVE.value)
        ]

        for item in items:
            key = item.normalized_key()
            is_new = key not in baseline_keys
            score = 0

            if item.is_blob:
                linked = self._find_linked_stream(item, real_streams)
                if linked:
                    item.linked_blob_url = linked.display_url()
                    item.status = MediaStatus.CONFIRMED.value
                    item.category = MediaCategory.MAIN_SELECTED.value
                    item.relevance_score = 40
                else:
                    item.status = MediaStatus.BLOB_REF.value
                    item.relevance_score = 15
                continue

            if is_ad_or_tracker_url(item.display_url()):
                item.category = MediaCategory.AD_SUSPECT.value
                item.relevance_score = -100
                continue

            if is_new or item.is_post_play:
                score += 30
            if item.is_master_playlist:
                score += 30
            elif item.stream_type in (StreamType.HLS.value, StreamType.DASH.value):
                score += 22
            elif item.stream_type == StreamType.PROGRESSIVE.value:
                score += 18
            elif item.stream_type == StreamType.SEGMENT.value:
                score += 5

            if active_play:
                if item.display_url() in (active_play.video_current_src, active_play.video_src):
                    score += 50
                if item.frame_url and active_play.frame_url and item.frame_url == active_play.frame_url:
                    score += 25
                dt = abs(item.detected_at - active_play.timestamp)
                score += 25 if dt <= 4.0 else (12 if dt <= 10.0 else 0)
                if item.resolution == "확인 불가" and active_play.width > 0 and active_play.height > 0:
                    item.resolution = f"{active_play.width}x{active_play.height}"

            if last_click:
                dt_c = item.detected_at - last_click.timestamp
                if -1.0 <= dt_c <= 6.0:
                    score += 20
                if item.frame_url and last_click.frame_url and item.frame_url == last_click.frame_url:
                    score += 15

            host = urlsplit(item.display_url()).netloc.lower()
            if item.stream_type in (StreamType.HLS.value, StreamType.DASH.value) and seg_hosts.get(host, 0) >= 1:
                score += 18
            if item.http_status in (200, 206):
                score += 10

            item.relevance_score = score
            if active_play and score >= 65:
                item.category = MediaCategory.MAIN_SELECTED.value
            elif active_play and active_play.autoplay_attr and active_play.muted_attr and not last_click:
                item.category = MediaCategory.AUTOPLAY.value
            elif not is_new and not item.is_post_play:
                item.category = MediaCategory.AUTOPLAY.value if "autoplay" in item.note.lower() else MediaCategory.RECOMMENDED.value
            elif score >= 40:
                item.category = MediaCategory.MAIN_SELECTED.value
            else:
                item.category = MediaCategory.UNCLASSIFIED.value

        return sorted(
            items,
            key=lambda x: (
                1 if x.stream_type == StreamType.SEGMENT.value else 0,
                1 if x.is_blob else 0,
                -x.relevance_score,
                0 if x.is_master_playlist else 1,
            ),
        )

    def _find_linked_stream(self, blob_item: MediaItem, streams: List[MediaItem]) -> Optional[MediaItem]:
        best: Optional[MediaItem] = None
        best_dt = 999.0
        for s in streams:
            same_frame = bool(blob_item.frame_url and s.frame_url == blob_item.frame_url)
            same_host = bool(
                blob_item.frame_url
                and s.referer
                and urlsplit(blob_item.frame_url).netloc.lower() == urlsplit(s.referer).netloc.lower()
            )
            dt = abs(s.detected_at - blob_item.detected_at)
            if (same_frame or same_host) and dt <= 8.0 and dt < best_dt:
                best, best_dt = s, dt
        return best


class URLVerifier:
    def __init__(
        self,
        cookies: Optional[List[dict]] = None,
        user_agent: str = "",
        use_ffprobe: bool = True,
        log_fn: Optional[Callable[[str], None]] = None,
    ) -> None:
        self.user_agent = user_agent
        self.log_fn = log_fn or (lambda _m: None)
        self.ffprobe_path = shutil.which("ffprobe") if use_ffprobe else None
        self.cookie_jar = httpx.Cookies()
        for c in cookies or []:
            try:
                self.cookie_jar.set(c["name"], c["value"], domain=c.get("domain", ""), path=c.get("path", "/"))
            except Exception:
                continue

    def verify(self, item: MediaItem, captured_body: Optional[str] = None) -> List[MediaItem]:
        variants: List[MediaItem] = []
        if item.is_blob or is_blob_url(item.url):
            item.is_blob = True
            item.format = "Blob"
            item.stream_type = StreamType.BLOB.value
            if item.status != MediaStatus.CONFIRMED.value:
                item.status = MediaStatus.BLOB_REF.value
            return variants

        if is_expired_signed_url(item.url):
            item.status = MediaStatus.EXPIRED.value
            self.log_fn(f"[만료 의심] {mask_sensitive_url(item.url)}")
            return variants

        if captured_body:
            variants.extend(self._apply_manifest(item, captured_body))

        headers: Dict[str, str] = {"User-Agent": self.user_agent}
        if item.referer:
            headers["Referer"] = item.referer

        try:
            with httpx.Client(cookies=self.cookie_jar, follow_redirects=True, timeout=10.0) as client:
                need_manifest = item.format in ("M3U8", "MPD") and not captured_body
                need_sniff = item.format == "OTHER" or item.status == MediaStatus.CHECK_NEEDED.value
                if need_manifest:
                    resp = client.get(item.url, headers=headers)
                elif need_sniff:
                    resp = client.get(item.url, headers={**headers, "Range": "bytes=0-4095"})
                else:
                    resp = client.head(item.url, headers=headers)
                    if resp.status_code in (400, 403, 405, 501):
                        resp = client.get(item.url, headers={**headers, "Range": "bytes=0-2047"})

                item.http_status = resp.status_code
                item.final_url = str(resp.url)
                ct = (resp.headers.get("content-type") or "").split(";")[0].strip().lower()
                if ct:
                    item.mime_type = ct

                if resp.status_code in (200, 206):
                    if ct.startswith("text/html"):
                        item.status = MediaStatus.CHECK_NEEDED.value
                        return variants
                    ok, fmt, stype, certain = classify_media(item.final_url, ct)
                    if ok:
                        if item.format == "OTHER":
                            item.format = fmt
                        if item.stream_type == StreamType.UNKNOWN.value:
                            item.stream_type = stype
                    if resp.content and (item.format == "OTHER" or not certain):
                        s_ok, s_fmt, s_stype = sniff_media_bytes(resp.content[:4096])
                        if s_ok:
                            item.format, item.stream_type, certain = s_fmt, s_stype, True
                    if not item.is_drm:
                        item.status = MediaStatus.CONFIRMED.value if certain else MediaStatus.CHECK_NEEDED.value
                    if item.format in ("M3U8", "MPD") and not captured_body and len(resp.content) <= 2 * 1024 * 1024:
                        variants.extend(self._apply_manifest(item, resp.text))
                elif resp.status_code == 401:
                    item.status = MediaStatus.AUTH_REQUIRED.value
                elif resp.status_code in (403, 410):
                    item.status = MediaStatus.EXPIRED.value if (is_expired_signed_url(item.url) or resp.status_code == 410) else MediaStatus.AUTH_REQUIRED.value
                else:
                    item.status = MediaStatus.NETWORK_ERROR.value
        except Exception as exc:
            item.status = MediaStatus.NETWORK_ERROR.value
            self.log_fn(f"[검증 오류] {type(exc).__name__} - {mask_sensitive_url(item.url)}")

        if (
            self.ffprobe_path
            and item.status == MediaStatus.CONFIRMED.value
            and not item.is_drm
            and item.resolution == "확인 불가"
            and item.format in ("MP4", "WebM", "MOV", "M3U8", "MPD")
        ):
            res, bw = self._probe_ffprobe(item.display_url(), headers)
            if res:
                item.resolution = res
            if bw and not item.bitrate:
                item.bitrate = bw

        return variants

    def _apply_manifest(self, item: MediaItem, body: str) -> List[MediaItem]:
        variants: List[MediaItem] = []
        if "#EXTM3U" in body:
            an = parse_m3u8(body, item.display_url())
            if an.is_valid:
                item.format = "M3U8"
                item.stream_type = StreamType.HLS.value
                item.is_master_playlist = an.is_master
                if an.resolutions:
                    item.resolution = pick_best_resolution(an.resolutions)
                if an.max_bitrate:
                    item.bitrate = an.max_bitrate
                if an.is_drm:
                    item.is_drm = True
                    item.drm_systems = an.drm_systems
                    item.status = MediaStatus.DRM_PROTECTED.value
                for v in an.variants:
                    variants.append(
                        MediaItem(
                            url=v.url,
                            format="M3U8",
                            resolution=v.resolution,
                            mime_type="application/vnd.apple.mpegurl",
                            stream_type=StreamType.HLS.value,
                            status=MediaStatus.DRM_PROTECTED.value if item.is_drm else MediaStatus.CONFIRMED.value,
                            category=item.category,
                            relevance_score=max(0, item.relevance_score - 1),
                            source="M3U8 Variant",
                            frame_url=item.frame_url,
                            is_iframe=item.is_iframe,
                            detected_at=item.detected_at,
                            is_post_play=item.is_post_play,
                            bitrate=v.bitrate,
                            is_drm=item.is_drm,
                            drm_systems=list(item.drm_systems),
                            referer=item.referer,
                        )
                    )
        elif "<MPD" in body:
            an = parse_mpd(body, item.display_url())
            if an.is_valid:
                item.format = "MPD"
                item.stream_type = StreamType.DASH.value
                item.is_master_playlist = True
                if an.resolutions:
                    item.resolution = pick_best_resolution(an.resolutions)
                if an.max_bitrate:
                    item.bitrate = an.max_bitrate
                if an.is_drm:
                    item.is_drm = True
                    item.drm_systems = an.drm_systems
                    item.status = MediaStatus.DRM_PROTECTED.value
        return variants

    def _probe_ffprobe(self, url: str, headers: Dict[str, str]) -> Tuple[Optional[str], Optional[int]]:
        if not self.ffprobe_path:
            return None, None
        header_str = "".join(f"{k}: {v}\r\n" for k, v in headers.items())
        cmd = [
            self.ffprobe_path, "-v", "quiet", "-print_format", "json",
            "-show_streams", "-select_streams", "v:0", "-headers", header_str, url,
        ]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=8, check=False)
            if proc.returncode != 0 or not proc.stdout:
                return None, None
            streams = json.loads(proc.stdout).get("streams") or []
            if not streams:
                return None, None
            v = streams[0]
            w, h, br = v.get("width"), v.get("height"), v.get("bit_rate")
            return (f"{w}x{h}" if w and h else None), (int(br) if br and str(br).isdigit() else None)
        except Exception:
            return None, None


# =============================================================================
# 5. 원격 인터랙티브 브라우저 엔진 (Playwright + CDP + 재생 이벤트 관찰)
# =============================================================================

DESKTOP_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36"
)
MOBILE_UA = (
    "Mozilla/5.0 (Linux; Android 14; SM-S928N) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Mobile Safari/537.36"
)

OBSERVER_INIT_SCRIPT = """
(() => {
    if (window.__uvsdObserverInstalled) return;
    window.__uvsdObserverInstalled = true;
    const report = (p) => { try { window.__uvsdReportEvent && window.__uvsdReportEvent(p); } catch (e) {} };
    document.addEventListener('click', (ev) => {
        const el = ev.target;
        report({ event_type: 'click', element_hint: el ? (el.tagName || '').toLowerCase() : '', frame_url: location.href });
    }, true);
    ['loadstart', 'loadedmetadata', 'play', 'playing', 'waiting'].forEach((evName) => {
        document.addEventListener(evName, (ev) => {
            const t = ev.target;
            if (!t || t.tagName !== 'VIDEO') return;
            report({
                event_type: evName,
                video_src: t.getAttribute('src') || '',
                video_current_src: t.currentSrc || '',
                width: t.videoWidth || 0,
                height: t.videoHeight || 0,
                autoplay_attr: !!t.autoplay,
                muted_attr: !!t.muted,
                frame_url: location.href
            });
        }, true);
    });
})();
"""


def ensure_browser_installed() -> Optional[str]:
    try:
        subprocess.run(
            [sys.executable, "-m", "playwright", "install", "chromium"],
            capture_output=True, text=True, timeout=180, check=False,
        )
    except Exception:
        pass
    for c in ("chromium", "chromium-browser", "google-chrome"):
        path = shutil.which(c)
        if path and os.path.exists(path):
            return path
    return None


class UVSDCloudSession:
    def __init__(self, system_chromium_path: Optional[str] = None, use_mobile: bool = True) -> None:
        self.system_chromium_path = system_chromium_path
        self.use_mobile = use_mobile
        self.user_agent = MOBILE_UA if use_mobile else DESKTOP_UA
        self.viewport = {"width": 430, "height": 760} if use_mobile else {"width": 1024, "height": 640}

        self._cmd_queue: queue.Queue[Tuple[str, dict, queue.Queue]] = queue.Queue()
        self._lock = threading.Lock()
        self._running = False
        self._paused = False
        self._waiting_for_play = False
        self._ready_event = threading.Event()
        self._startup_error: Optional[str] = None
        self._last_activity = time.time()

        self._state = DetectionState.IDLE.value
        self._current_url = ""
        self._candidates: Dict[str, MediaItem] = {}
        self._captured_bodies: Dict[str, str] = {}
        self._baseline_keys: Set[str] = set()
        self._events: List[PlaybackEvent] = []
        self._logs: List[str] = []
        self._drm_detected = False
        self._auth_detected = False
        self._tab_count = 1
        self._last_screenshot: Optional[bytes] = None
        self._correlator = StreamCorrelator()

        self._thread = threading.Thread(target=self._worker_loop, daemon=True)
        self._thread.start()
        self._ready_event.wait(timeout=35)
        if self._startup_error:
            raise RuntimeError(self._startup_error)

    @property
    def is_alive(self) -> bool:
        return self._running and self._thread.is_alive()

    def _log(self, msg: str) -> None:
        ts = datetime.now().strftime("%H:%M:%S")
        with self._lock:
            self._logs.append(f"[{ts}] {msg}")
            if len(self._logs) > 250:
                self._logs = self._logs[-250:]

    def _register_item(self, item: MediaItem) -> MediaItem:
        key = item.normalized_key()
        with self._lock:
            if key in self._candidates:
                self._candidates[key].merge_from(item)
                return self._candidates[key]
            self._candidates[key] = item
        self._log(f"[탐지] ({item.format} | {item.source}) {mask_sensitive_url(item.url)}")
        return item

    def _send(self, action: str, timeout: float = 35.0, **kwargs: Any) -> Any:
        if not self.is_alive:
            raise RuntimeError("브라우저 세션이 종료되었습니다. 다시 [분석 시작]을 눌러 주세요.")
        self._last_activity = time.time()
        res_q: queue.Queue = queue.Queue(maxsize=1)
        self._cmd_queue.put((action, kwargs, res_q))
        ok, payload = res_q.get(timeout=timeout)
        if not ok:
            raise RuntimeError(str(payload))
        return payload

    def open_url(self, url: str) -> dict:
        return self._send("goto", url=url)

    def click_at(self, x: int, y: int) -> dict:
        return self._send("click", x=x, y=y)

    def type_text(self, text: str, press_enter: bool = False) -> dict:
        return self._send("type", text=text, press_enter=press_enter)

    def scroll(self, dy: int) -> dict:
        return self._send("scroll", dy=dy)

    def go_back(self) -> dict:
        return self._send("back")

    def refresh_view(self) -> dict:
        return self._send("refresh")

    def lock_baseline(self) -> dict:
        return self._send("wait_play")

    def set_paused(self, paused: bool) -> dict:
        return self._send("pause", paused=paused)

    def clear_results(self) -> dict:
        return self._send("clear")

    def switch_latest_tab(self) -> dict:
        return self._send("switch_tab")

    def close_extra_tabs(self) -> dict:
        return self._send("close_extra_tabs")

    def close(self) -> None:
        if self.is_alive:
            try:
                self._send("close", timeout=5.0)
            except Exception:
                self._running = False

    def get_live_stats(self) -> dict:
        with self._lock:
            items = list(self._candidates.values())
            non_seg = [i for i in items if i.stream_type != StreamType.SEGMENT.value]
            play_cnt = sum(1 for e in self._events if e.event_type in ("play", "playing", "loadedmetadata"))
            return {
                "state": self._state,
                "paused": self._paused,
                "main_stream_count": len(non_seg),
                "play_event_count": play_cnt,
                "drm_detected": self._drm_detected or any(i.is_drm for i in items),
                "tab_count": self._tab_count,
                "screenshot": self._last_screenshot,
            }

    def verify_and_rank(self, use_ffprobe: bool = True) -> Tuple[List[MediaItem], List[str], List[str]]:
        snap = self._send("snapshot")
        with self._lock:
            items_copy = [copy.deepcopy(it) for it in self._candidates.values()]
            bodies_copy = dict(self._captured_bodies)
            events_copy = list(self._events)
            baseline_copy = set(self._baseline_keys)
            drm_flag = self._drm_detected
            auth_flag = self._auth_detected

        self._state = DetectionState.ANALYZING.value
        verifier = URLVerifier(
            cookies=snap["cookies"],
            user_agent=self.user_agent,
            use_ffprobe=use_ffprobe,
            log_fn=self._log,
        )

        verified_map: Dict[str, MediaItem] = {}
        for item in items_copy:
            variants = verifier.verify(item, captured_body=bodies_copy.get(item.normalized_key()))
            fk = item.normalized_key()
            if fk in verified_map:
                verified_map[fk].merge_from(item)
            else:
                verified_map[fk] = item
            for v in variants:
                vk = v.normalized_key()
                if vk not in verified_map:
                    verified_map[vk] = v

        ranked = self._correlator.evaluate_items(list(verified_map.values()), events_copy, baseline_copy)
        with self._lock:
            self._candidates = {it.normalized_key(): it for it in ranked}
            logs_copy = list(self._logs)

        notices: List[str] = []
        if drm_flag or any(i.is_drm for i in ranked):
            notices.append("[DRM 보호 감지] DRM이 적용된 영상은 URL만으로 단독 재생할 수 없습니다. (우회 미지원)")
        if auth_flag or any(i.status == MediaStatus.AUTH_REQUIRED.value for i in ranked):
            notices.append("[로그인/권한 필요] 인증이 필요한 리소스입니다. 원격 브라우저에서 로그인 후 재생해 주세요.")
        if not ranked:
            notices.append("[탐지 실패] 확인된 미디어 URL이 없습니다. 위 화면에서 재생 버튼(▶)을 직접 터치한 뒤 다시 눌러 주세요.")
            self._state = DetectionState.WAITING_PLAY.value
        else:
            self._state = DetectionState.COMPLETED.value
        return ranked, notices, logs_copy

    def _worker_loop(self) -> None:
        launch_args = ["--no-sandbox", "--disable-setuid-sandbox", "--disable-dev-shm-usage", "--disable-gpu"]
        try:
            with sync_playwright() as p:
                try:
                    browser = p.chromium.launch(headless=True, args=launch_args)
                except Exception:
                    if self.system_chromium_path:
                        browser = p.chromium.launch(headless=True, executable_path=self.system_chromium_path, args=launch_args)
                    else:
                        raise

                context: BrowserContext = browser.new_context(
                    user_agent=self.user_agent,
                    viewport=self.viewport,
                    device_scale_factor=1,
                    is_mobile=self.use_mobile,
                    has_touch=self.use_mobile,
                )
                context.add_init_script(OBSERVER_INIT_SCRIPT)
                active_page_box: Dict[str, Page] = {}
                attached: Set[int] = set()

                def on_dom_event(source: dict, payload: dict) -> None:
                    if self._paused:
                        return
                    try:
                        frame = source.get("frame")
                        pg = source.get("page")
                        f_url = (frame.url if frame else "") or payload.get("frame_url", "")
                        is_if = bool(frame and pg and frame != pg.main_frame)
                        ev = PlaybackEvent(
                            event_type=str(payload.get("event_type", "")),
                            timestamp=time.time(),
                            frame_url=f_url,
                            is_iframe=is_if,
                            video_src=str(payload.get("video_src", "")),
                            video_current_src=str(payload.get("video_current_src", "")),
                            width=int(payload.get("width", 0) or 0),
                            height=int(payload.get("height", 0) or 0),
                            autoplay_attr=bool(payload.get("autoplay_attr", False)),
                            muted_attr=bool(payload.get("muted_attr", False)),
                        )
                        with self._lock:
                            self._events.append(ev)
                        if ev.event_type in ("play", "playing", "loadedmetadata", "loadstart", "waiting"):
                            self._state = DetectionState.PLAY_DETECTED.value
                            self._log(f"[재생 이벤트: {ev.event_type}]")
                            for cand in (ev.video_current_src, ev.video_src):
                                if not cand:
                                    continue
                                if is_blob_url(cand):
                                    self._register_item(
                                        MediaItem(
                                            url=cand, format="Blob",
                                            resolution=f"{ev.width}x{ev.height}" if ev.width and ev.height else "확인 불가",
                                            stream_type=StreamType.BLOB.value, status=MediaStatus.BLOB_REF.value,
                                            source=f"Video {ev.event_type}", frame_url=f_url, is_iframe=is_if,
                                            is_post_play=True, is_blob=True,
                                        )
                                    )
                                else:
                                    ok, fmt, stype, certain = classify_media(cand)
                                    if ok:
                                        self._register_item(
                                            MediaItem(
                                                url=cand, format=fmt,
                                                resolution=f"{ev.width}x{ev.height}" if ev.width and ev.height else "확인 불가",
                                                stream_type=stype,
                                                status=MediaStatus.CONFIRMED.value if certain else MediaStatus.CHECK_NEEDED.value,
                                                source=f"Video {ev.event_type}", frame_url=f_url, is_iframe=is_if,
                                                is_post_play=True, referer=f_url,
                                            )
                                        )
                    except Exception:
                        pass

                context.expose_binding("__uvsdReportEvent", on_dom_event)

                def attach_page(pg: Page) -> None:
                    if id(pg) in attached:
                        return
                    attached.add(id(pg))
                    try:
                        cdp = context.new_cdp_session(pg)
                        cdp.send("Network.enable")

                        def on_cdp(params: dict) -> None:
                            if self._paused:
                                return
                            try:
                                r = params.get("response", {})
                                url, mime, st_code, rtype = r.get("url", ""), r.get("mimeType", ""), r.get("status"), params.get("type", "")
                                if is_drm_license_request(url):
                                    self._drm_detected = True
                                    self._log(f"[DRM 감지] {mask_sensitive_url(url)}")
                                    return
                                ok, fmt, stype, certain = classify_media(url, mime, rtype)
                                if ok:
                                    self._state = DetectionState.ANALYZING.value
                                    self._register_item(
                                        MediaItem(
                                            url=url, format=fmt, mime_type=mime or "확인 불가", stream_type=stype,
                                            status=MediaStatus.CONFIRMED.value if (st_code in (200, 206) and certain) else MediaStatus.CHECK_NEEDED.value,
                                            source="CDP", frame_url=pg.url, is_post_play=self._waiting_for_play,
                                            http_status=st_code, referer=pg.url,
                                        )
                                    )
                            except Exception:
                                pass

                        cdp.on("Network.responseReceived", on_cdp)
                    except Exception:
                        pass

                    def on_resp(response: Response) -> None:
                        if self._paused:
                            return
                        try:
                            url, status = response.url, response.status
                            ct = (response.headers.get("content-type") or "").split(";")[0].strip().lower()
                            rtype = response.request.resource_type
                            rf = response.request.frame
                            f_url = rf.url if rf else pg.url
                            is_if = bool(rf and rf != pg.main_frame)
                            referer = response.request.headers.get("referer", f_url)

                            if is_drm_license_request(url):
                                self._drm_detected = True
                                return
                            if status in (401, 403) and rtype in ("media", "xhr", "fetch"):
                                self._auth_detected = True

                            ok, fmt, stype, certain = classify_media(url, ct, rtype)
                            if ok:
                                self._state = DetectionState.ANALYZING.value
                                saved = self._register_item(
                                    MediaItem(
                                        url=url, format=fmt, mime_type=ct or "확인 불가", stream_type=stype,
                                        status=(
                                            MediaStatus.CONFIRMED.value if (status in (200, 206) and certain)
                                            else (MediaStatus.AUTH_REQUIRED.value if status in (401, 403) else MediaStatus.CHECK_NEEDED.value)
                                        ),
                                        source=f"Net/{rtype}", frame_url=f_url, is_iframe=is_if,
                                        is_post_play=self._waiting_for_play, http_status=status, referer=referer,
                                    )
                                )
                                if fmt in ("M3U8", "MPD") and status in (200, 206):
                                    try:
                                        body = response.text()
                                        if body and len(body) <= 2 * 1024 * 1024:
                                            with self._lock:
                                                self._captured_bodies[saved.normalized_key()] = body
                                    except Exception:
                                        pass
                                return

                            if rtype in ("xhr", "fetch") and status == 200 and ("json" in ct or ct == "text/plain"):
                                try:
                                    body = response.text()
                                    if body and len(body) <= 512 * 1024:
                                        for u in extract_media_urls_from_text(body, url):
                                            mok, mfmt, mst, _ = classify_media(u)
                                            if mok:
                                                self._register_item(
                                                    MediaItem(
                                                        url=u, format=mfmt, stream_type=mst,
                                                        status=MediaStatus.CHECK_NEEDED.value, source="JSON/API",
                                                        frame_url=f_url, is_iframe=is_if,
                                                        is_post_play=self._waiting_for_play, referer=referer,
                                                    )
                                                )
                                except Exception:
                                    pass
                        except Exception:
                            pass

                    pg.on("response", on_resp)

                context.on("page", lambda np: (attach_page(np), setattr(self, "_tab_count", len(context.pages))))
                first_page = context.new_page()
                attach_page(first_page)
                active_page_box["page"] = first_page

                self._running = True
                self._ready_event.set()
                self._log("원격 브라우저 준비 완료")

                while self._running:
                    page = active_page_box["page"]
                    if page.is_closed() and context.pages:
                        page = context.pages[-1]
                        active_page_box["page"] = page
                    self._tab_count = len(context.pages)

                    try:
                        action, kwargs, res_q = self._cmd_queue.get(timeout=0.15)
                    except queue.Empty:
                        try:
                            if not page.is_closed():
                                page.wait_for_timeout(120)
                        except Exception:
                            pass
                        if time.time() - self._last_activity > 600:
                            break
                        continue

                    try:
                        if action == "close":
                            self._running = False
                            res_q.put((True, True))
                            break
                        elif action == "goto":
                            url = kwargs["url"]
                            if not is_valid_http_url(url):
                                raise ValueError("올바른 HTTP/HTTPS 주소를 입력해 주세요.")
                            self._reset_state()
                            self._state = DetectionState.LOADING.value
                            self._current_url = url
                            self._log(f"사이트 접속: {mask_sensitive_url(url)}")
                            try:
                                resp = page.goto(url, wait_until="domcontentloaded", timeout=30000)
                                if resp and resp.status in (401, 403):
                                    self._auth_detected = True
                            except Exception as e:
                                self._log(f"로딩 경고: {e}")
                            page.wait_for_timeout(2000)
                            self._current_url = page.url or url
                            self._scan_frames(page)
                            with self._lock:
                                self._baseline_keys = set(self._candidates.keys())
                            self._waiting_for_play = True
                            self._state = DetectionState.WAITING_PLAY.value
                            self._capture(page)
                            res_q.put((True, self.get_live_stats()))
                        elif action == "click":
                            x, y = int(kwargs["x"]), int(kwargs["y"])
                            self._log(f"터치: ({x}, {y})")
                            page.mouse.click(x, y)
                            page.wait_for_timeout(2200)
                            self._current_url = page.url or self._current_url
                            self._scan_frames(page)
                            self._capture(page)
                            res_q.put((True, self.get_live_stats()))
                        elif action == "type":
                            page.keyboard.type(kwargs["text"], delay=30)
                            if kwargs.get("press_enter"):
                                page.keyboard.press("Enter")
                            page.wait_for_timeout(1500)
                            self._capture(page)
                            res_q.put((True, self.get_live_stats()))
                        elif action == "scroll":
                            page.mouse.wheel(0, int(kwargs["dy"]))
                            page.wait_for_timeout(800)
                            self._scan_frames(page)
                            self._capture(page)
                            res_q.put((True, self.get_live_stats()))
                        elif action == "back":
                            try:
                                page.go_back(wait_until="domcontentloaded", timeout=10000)
                            except Exception:
                                pass
                            page.wait_for_timeout(1200)
                            self._capture(page)
                            res_q.put((True, self.get_live_stats()))
                        elif action == "refresh":
                            page.wait_for_timeout(1500)
                            self._scan_frames(page)
                            self._capture(page)
                            res_q.put((True, self.get_live_stats()))
                        elif action == "wait_play":
                            with self._lock:
                                self._baseline_keys = set(self._candidates.keys())
                            self._paused = False
                            self._state = DetectionState.WAITING_PLAY.value
                            self._log(f"기준선({len(self._baseline_keys)}건) 고정 완료")
                            res_q.put((True, self.get_live_stats()))
                        elif action == "pause":
                            self._paused = bool(kwargs["paused"])
                            self._state = DetectionState.PAUSED.value if self._paused else DetectionState.WAITING_PLAY.value
                            res_q.put((True, self.get_live_stats()))
                        elif action == "clear":
                            self._reset_state()
                            res_q.put((True, self.get_live_stats()))
                        elif action == "switch_tab":
                            if len(context.pages) > 1:
                                np = context.pages[-1]
                                active_page_box["page"] = np
                                np.bring_to_front()
                                np.wait_for_timeout(1000)
                                self._current_url = np.url
                                self._scan_frames(np)
                                self._capture(np)
                            res_q.put((True, self.get_live_stats()))
                        elif action == "close_extra_tabs":
                            if len(context.pages) > 1:
                                main_p = context.pages[0]
                                for ex in list(context.pages[1:]):
                                    try:
                                        ex.close()
                                    except Exception:
                                        pass
                                active_page_box["page"] = main_p
                                self._capture(main_p)
                            res_q.put((True, self.get_live_stats()))
                        elif action == "snapshot":
                            self._scan_frames(page)
                            self._capture(page)
                            res_q.put((True, {"cookies": context.cookies()}))
                    except Exception as cmd_err:
                        res_q.put((False, cmd_err))

                try:
                    browser.close()
                except Exception:
                    pass
        except Exception as exc:
            self._startup_error = f"원격 브라우저 시작 실패: {exc}"
        finally:
            self._running = False
            self._ready_event.set()

    def _reset_state(self) -> None:
        with self._lock:
            self._candidates.clear()
            self._captured_bodies.clear()
            self._baseline_keys.clear()
            self._events.clear()
            self._drm_detected = False
            self._auth_detected = False

    def _capture(self, page: Page) -> None:
        try:
            self._last_screenshot = page.screenshot(type="jpeg", quality=78, full_page=False)
        except Exception:
            pass

    def _scan_frames(self, page: Page) -> None:
        for frame in page.frames:
            try:
                f_url = frame.url or self._current_url
                if not f_url.startswith(("http://", "https://")):
                    continue
                is_if = frame != page.main_frame
                html = frame.content()
                if not html or len(html) > 2 * 1024 * 1024:
                    continue
                prefix = "iframe " if is_if else ""
                for u, src, mime, is_bl, is_auto in analyze_html_document(html, f_url):
                    if is_bl:
                        self._register_item(
                            MediaItem(
                                url=u, format="Blob", stream_type=StreamType.BLOB.value,
                                status=MediaStatus.BLOB_REF.value, source=f"{prefix}{src}",
                                frame_url=f_url, is_iframe=is_if, is_post_play=self._waiting_for_play, is_blob=True,
                            )
                        )
                    else:
                        ok, fmt, stype, certain = classify_media(u, mime)
                        if ok:
                            self._register_item(
                                MediaItem(
                                    url=u, format=fmt, mime_type=mime or "확인 불가", stream_type=stype,
                                    status=MediaStatus.CONFIRMED.value if certain else MediaStatus.CHECK_NEEDED.value,
                                    source=f"{prefix}{src}", frame_url=f_url, is_iframe=is_if,
                                    is_post_play=self._waiting_for_play, referer=f_url,
                                    note="autoplay" if is_auto else "",
                                )
                            )
            except Exception:
                continue


# =============================================================================
# 6. Streamlit 웹 UI (모바일 터치 최적화)
# =============================================================================

st.set_page_config(page_title="UVSD - 영상 URL 추출기", page_icon="🎬", layout="wide", initial_sidebar_state="collapsed")
st.markdown(
    "<style>.block-container{padding-top:1rem;padding-bottom:2rem;max-width:960px;}</style>",
    unsafe_allow_html=True,
)


@st.cache_resource(show_spinner="클라우드 브라우저를 준비 중입니다 (최초 1회)...")
def bootstrap_browser() -> Optional[str]:
    return ensure_browser_installed()


def get_session() -> Optional[UVSDCloudSession]:
    s: Optional[UVSDCloudSession] = st.session_state.get("uvsd_session")
    if s is not None and not s.is_alive:
        st.session_state["uvsd_session"] = None
        return None
    return s


def close_session() -> None:
    s = st.session_state.get("uvsd_session")
    if s is not None:
        try:
            s.close()
        except Exception:
            pass
    st.session_state["uvsd_session"] = None
    st.session_state["last_click_id"] = None


def build_csv(items: List[MediaItem]) -> bytes:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["분류", "형식", "해상도", "MIME Type", "스트리밍 유형", "상태", "미디어 URL"])
    for it in items:
        w.writerow([it.category, it.format, it.display_resolution(), it.mime_type, it.stream_type, it.status, it.display_url()])
    return ("\ufeff" + buf.getvalue()).encode("utf-8")


st.title("🎬 UVSD 영상 URL 추출기")
st.caption("1️⃣ 주소 입력 → 2️⃣ 아래 화면에서 영상 직접 터치해 재생 → 3️⃣ URL 추출 및 복사")

system_chromium = bootstrap_browser()

with st.form("open_form"):
    url_input = st.text_input("웹페이지 주소 입력", placeholder="https://example.com/video")
    c1, c2 = st.columns(2)
    with c1:
        view_mode = st.radio("화면 모드", ["모바일 화면", "PC 화면"], horizontal=True)
    with c2:
        use_ffprobe = st.checkbox("FFprobe 해상도 확인", value=True)
    submitted = st.form_submit_button("🌐 사이트 열기", type="primary", use_container_width=True)

if submitted:
    raw = url_input.strip()
    if not raw:
        st.warning("주소를 입력해 주세요.")
    else:
        if not raw.startswith(("http://", "https://")):
            raw = "https://" + raw
        use_mobile = view_mode == "모바일 화면"
        sess = get_session()
        if sess is None or sess.use_mobile != use_mobile:
            close_session()
            with st.spinner("원격 브라우저 여는 중..."):
                try:
                    sess = UVSDCloudSession(system_chromium_path=system_chromium, use_mobile=use_mobile)
                    st.session_state["uvsd_session"] = sess
                except Exception as exc:
                    st.error(f"브라우저 시작 실패: {exc}")
                    sess = None
        if sess is not None:
            with st.spinner("사이트로 이동 중..."):
                try:
                    sess.open_url(raw)
                    st.session_state["uvsd_items"] = []
                    st.session_state["uvsd_notices"] = []
                    st.session_state["uvsd_logs"] = []
                    st.session_state["last_click_id"] = None
                    st.rerun()
                except Exception as exc:
                    st.error(f"이동 실패: {exc}")

session = get_session()

if session is not None:
    stats = session.get_live_stats()
    st.divider()

    m1, m2, m3 = st.columns(3)
    m1.metric("상태", stats["state"])
    m2.metric("포착된 URL", f"{stats['main_stream_count']}개")
    m3.metric("재생 감지", f"{stats['play_event_count']}회")

    if stats["drm_detected"]:
        st.error("⚠️ DRM 보호 영상이 감지되었습니다. (URL만으로 단독 재생 불가)")

    if st.button(f"🎯 재생한 영상 URL 추출 ({stats['main_stream_count']}개 포착)", type="primary", use_container_width=True):
        with st.spinner("재생 영상 연관성 분석 및 URL 검증 중..."):
            try:
                items, notices, logs = session.verify_and_rank(use_ffprobe=use_ffprobe)
                st.session_state["uvsd_items"] = items
                st.session_state["uvsd_notices"] = notices
                st.session_state["uvsd_logs"] = logs
            except Exception as exc:
                st.error(f"검증 오류: {exc}")

    b1, b2, b3, b4, b5 = st.columns(5)
    if b1.button("📌 기준선 고정", use_container_width=True):
        session.lock_baseline()
        st.rerun()
    if b2.button("▶️ 재개" if stats["paused"] else "⏸️ 정지", use_container_width=True):
        session.set_paused(not stats["paused"])
        st.rerun()
    if b3.button("🔄 새로고침", use_container_width=True):
        session.refresh_view()
        st.rerun()
    if b4.button("🧹 초기화", use_container_width=True):
        session.clear_results()
        st.session_state["uvsd_items"] = []
        st.rerun()
    if b5.button("🛑 종료", use_container_width=True):
        close_session()
        st.rerun()

    n1, n2, n3, n4 = st.columns(4)
    if n1.button("⬇️ 아래로", use_container_width=True):
        session.scroll(450)
        st.rerun()
    if n2.button("⬆️ 위로", use_container_width=True):
        session.scroll(-450)
        st.rerun()
    if n3.button("⬅️ 뒤로", use_container_width=True):
        session.go_back()
        st.rerun()
    if stats["tab_count"] > 1:
        if n4.button(f"🔀 탭 전환 ({stats['tab_count']})", use_container_width=True):
            session.switch_latest_tab()
            st.rerun()
        if st.button("❌ 팝업 탭 닫기", use_container_width=True):
            session.close_extra_tabs()
            st.rerun()
    else:
        n4.button("탭 1개", disabled=True, use_container_width=True)

    if stats["screenshot"]:
        st.caption("👆 **원하는 영상의 재생 버튼(▶)을 직접 터치**하세요. (터치 2초 후 자동 갱신)")
        img = Image.open(io.BytesIO(stats["screenshot"]))
        coords = streamlit_image_coordinates(img, use_column_width="always", key="uvsd_screen")
        if coords is not None:
            cid = (coords.get("x"), coords.get("y"), coords.get("unix_time"))
            if cid != st.session_state.get("last_click_id"):
                st.session_state["last_click_id"] = cid
                dw, dh = coords.get("width") or img.width, coords.get("height") or img.height
                rx = max(0, min(img.width - 1, int(coords["x"] * (img.width / dw))))
                ry = max(0, min(img.height - 1, int(coords["y"] * (img.height / dh))))
                with st.spinner("터치 전달 및 스트림 수집 중..."):
                    session.click_at(rx, ry)
                st.rerun()

    with st.expander("⌨️ 로그인 / 텍스트 입력 (입력칸 터치 후 전송)"):
        with st.form("kb_form", clear_on_submit=True):
            kb_text = st.text_input("입력할 텍스트", type="password")
            kb_enter = st.checkbox("Enter 누르기", value=False)
            if st.form_submit_button("전송", use_container_width=True) and kb_text:
                session.type_text(kb_text, press_enter=kb_enter)
                st.rerun()

items: List[MediaItem] = st.session_state.get("uvsd_items", [])
notices: List[str] = st.session_state.get("uvsd_notices", [])
logs: List[str] = st.session_state.get("uvsd_logs", [])

if items or notices:
    st.divider()
    st.subheader("탐지 결과")
    for n in notices:
        st.error(n) if n.startswith(("[DRM", "[탐지 실패]")) else st.warning(n)

    f1, f2, f3 = st.columns(3)
    fmt_sel = f1.selectbox("형식 필터", ["전체", "M3U8", "MPD", "MP4", "WebM", "MOV", "TS", "M4S", "Blob", "OTHER"])
    selected_only = f2.checkbox("선택 영상만 보기", value=False)
    hide_seg = f3.checkbox("세그먼트(TS/M4S) 숨김", value=True)

    filtered = [
        it for it in items
        if it.category != MediaCategory.AD_SUSPECT.value
        and not (hide_seg and it.stream_type == StreamType.SEGMENT.value and fmt_sel not in ("TS", "M4S"))
        and not (selected_only and it.category != MediaCategory.MAIN_SELECTED.value)
        and (fmt_sel == "전체" or it.format == fmt_sel)
    ]

    t1, t2, t3, t4 = st.tabs(["📋 URL 복사", "📝 표준 출력", "📊 표", "🛠️ 로그"])
    with t1:
        if filtered:
            st.code("\n".join(it.display_url() for it in filtered), language="text")
            ts = datetime.now().strftime("%Y%m%d_%H%M%S")
            d1, d2 = st.columns(2)
            d1.download_button("⬇️ TXT 저장", ("\n".join(it.display_url() for it in filtered) + "\n").encode("utf-8"), f"uvsd_{ts}.txt", "text/plain", use_container_width=True)
            d2.download_button("⬇️ CSV 저장", build_csv(filtered), f"uvsd_{ts}.csv", "text/csv", use_container_width=True)
        else:
            st.info("표시할 미디어 URL이 없습니다.")
    with t2:
        st.code("\n\n".join(it.to_formatted_block() for it in filtered) if filtered else "확인된 미디어 URL 없음", language="text")
    with t3:
        if filtered:
            st.dataframe(
                [{"분류": it.category, "형식": it.format, "해상도": it.display_resolution(), "유형": it.stream_type, "상태": it.status, "미디어 URL": it.display_url()} for it in filtered],
                use_container_width=True, hide_index=True,
            )
    with t4:
        st.code("\n".join(logs) if logs else "로그 없음", language="text")
