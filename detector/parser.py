"""미디어 형식 판별, HTML/JS/JSON URL 추출, M3U8/MPD 구조 및 DRM 분석 모듈."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import List, Optional, Tuple
from urllib.parse import urljoin, urlsplit

from detector.models import StreamType
from detector.sanitizer import is_noise_or_ad_url, is_valid_http_url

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

MEDIA_URL_REGEX = re.compile(
    r"""(?P<url>(?:https?:\\/\\/|https?://|//)[^\s"'`<>\\)]+?\.(?:m3u8|mpd|mp4|webm|mov|m4v|ts|m4s)(?:\?[^\s"'`<>\\)]*)?)""",
    re.IGNORECASE,
)

MANIFEST_HINT_REGEX = re.compile(
    r"(/playlist\.m3u8|/master\.m3u8|/manifest\.mpd|/index\.m3u8|format=m3u8|format=mpd|\.ism/manifest)",
    re.IGNORECASE,
)

DRM_LICENSE_URL_REGEX = re.compile(
    r"(widevine|playready|fairplay|getlicense|drm[-_/]?license|clearkey|wvproxy|fps\.cert|skd://)",
    re.IGNORECASE,
)

DRM_UUID_MAP = {
    "edef8ba9-79d6-4ace-a3c8-27dcd51d21ed": "Widevine",
    "9a04f079-9840-4286-ab92-e65be0885f95": "PlayReady",
    "94ce86fb-07ff-4f43-adb8-93d2fa968ca2": "FairPlay",
    "1077efec-c0b2-4d02-ace3-3c1e52e2fb4b": "ClearKey/CENC",
}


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
    segment_count: int = 0


def classify_media(url: str, content_type: str = "", resource_type: str = "") -> Tuple[bool, str, str]:
    """URL, Content-Type, 브라우저 resource_type을 종합 분석해 미디어 여부·형식·스트림 유형 반환."""
    if is_noise_or_ad_url(url, content_type):
        return False, "OTHER", StreamType.UNKNOWN.value

    ct = (content_type or "").split(";")[0].strip().lower()
    path = urlsplit(url).path.lower()

    if ct in MEDIA_MIME_MAP:
        fmt, stype = MEDIA_MIME_MAP[ct]
        if path.endswith(".m4s"):
            return True, "M4S", StreamType.SEGMENT.value
        return True, fmt, stype

    if ct.startswith("video/"):
        return True, ct.split("/", 1)[1].upper(), StreamType.PROGRESSIVE.value

    for ext, (fmt, stype) in MEDIA_EXTENSION_MAP.items():
        if path.endswith(ext):
            if ct and ct.startswith("text/html"):
                return False, "OTHER", StreamType.UNKNOWN.value
            return True, fmt, stype

    if MANIFEST_HINT_REGEX.search(url):
        if "mpd" in url.lower() or "dash" in url.lower():
            return True, "MPD", StreamType.DASH.value
        return True, "M3U8", StreamType.HLS.value

    if resource_type.lower() == "media" and ct in ("", "application/octet-stream", "binary/octet-stream"):
        return True, "OTHER", StreamType.PROGRESSIVE.value

    return False, "OTHER", StreamType.UNKNOWN.value


def is_drm_license_request(url: str) -> bool:
    """DRM 라이선스 서버 통신 여부 판별 (안내 전용)."""
    return bool(DRM_LICENSE_URL_REGEX.search(url or ""))


def extract_media_urls_from_text(text: str, base_url: str) -> List[str]:
    """HTML, 인라인 JS, JSON 응답에서 미디어 URL 추출."""
    if not text:
        return []

    normalized = (
        text.replace("\\/", "/")
        .replace("\\u0026", "&")
        .replace("\\u003d", "=")
        .replace("&amp;", "&")
    )

    found: List[str] = []
    seen = set()
    for match in MEDIA_URL_REGEX.finditer(normalized):
        raw = match.group("url").strip().rstrip(".,;\"'")
        if raw.startswith("//"):
            raw = "https:" + raw
        resolved = urljoin(base_url, raw)
        if is_valid_http_url(resolved) and not is_noise_or_ad_url(resolved):
            if resolved not in seen:
                seen.add(resolved)
                found.append(resolved)
    return found


def parse_m3u8(content: str, base_url: str) -> ManifestAnalysis:
    """M3U8(HLS) 마스터/미디어 플레이리스트 및 DRM 구조 분석."""
    result = ManifestAnalysis()
    if not content or "#EXTM3U" not in content:
        return result

    result.is_valid = True
    lines = [line.strip() for line in content.splitlines() if line.strip()]
    i = 0

    while i < len(lines):
        line = lines[i]
        if line.startswith("#EXT-X-KEY") or line.startswith("#EXT-X-SESSION-KEY"):
            upper = line.upper()
            if "FAIRPLAY" in upper or "COM.APPLE.STREAMINGKEYDELIVERY" in upper:
                result.is_drm = True
                if "FairPlay" not in result.drm_systems:
                    result.drm_systems.append("FairPlay")
            if "EDEF8BA9-79D6-4ACE-A3C8-27DCD51D21ED" in upper or "WIDEVINE" in upper:
                result.is_drm = True
                if "Widevine" not in result.drm_systems:
                    result.drm_systems.append("Widevine")
            if "9A04F079-9840-4286-AB92-E65BE0885F95" in upper or "PLAYREADY" in upper:
                result.is_drm = True
                if "PlayReady" not in result.drm_systems:
                    result.drm_systems.append("PlayReady")
            if "METHOD=SAMPLE-AES" in upper and not result.drm_systems:
                result.is_drm = True
                result.drm_systems.append("SAMPLE-AES DRM")

        elif line.startswith("#EXT-X-STREAM-INF:"):
            result.is_master = True
            attrs = line.split(":", 1)[1]
            res_match = re.search(r"RESOLUTION=(\d+x\d+)", attrs)
            bw_match = re.search(r"BANDWIDTH=(\d+)", attrs)
            resolution = res_match.group(1) if res_match else "확인 불가"
            bitrate = int(bw_match.group(1)) if bw_match else None

            if resolution != "확인 불가" and resolution not in result.resolutions:
                result.resolutions.append(resolution)
            if bitrate and (result.max_bitrate is None or bitrate > result.max_bitrate):
                result.max_bitrate = bitrate

            if i + 1 < len(lines) and not lines[i + 1].startswith("#"):
                variant_url = urljoin(base_url, lines[i + 1])
                if is_valid_http_url(variant_url):
                    result.variants.append(
                        PlaylistVariant(url=variant_url, resolution=resolution, bitrate=bitrate)
                    )
                i += 1

        elif line.startswith("#EXTINF:"):
            result.segment_count += 1
        i += 1

    return result


def parse_mpd(content: str, base_url: str) -> ManifestAnalysis:
    """MPD(MPEG-DASH) XML 매니페스트 구조, 해상도, 비트레이트 및 DRM 분석."""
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
            w = elem.attrib.get("width")
            h = elem.attrib.get("height")
            bw = elem.attrib.get("bandwidth")
            mime = elem.attrib.get("mimeType", "")
            if w and h:
                res = f"{w}x{h}"
                if res not in result.resolutions:
                    result.resolutions.append(res)
            if bw and bw.isdigit() and not mime.startswith("audio/"):
                bw_val = int(bw)
                if result.max_bitrate is None or bw_val > result.max_bitrate:
                    result.max_bitrate = bw_val

        elif tag in ("SegmentURL", "S"):
            result.segment_count += 1

    return result


def pick_best_resolution(resolutions: List[str]) -> str:
    """해상도 목록 중 최고 해상도 문자열을 반환."""
    if not resolutions:
        return "확인 불가"

    def area(res: str) -> int:
        try:
            w, h = res.lower().split("x")
            return int(w) * int(h)
        except Exception:
            return 0

    best = max(resolutions, key=area)
    return f"최대 {best} ({len(resolutions)}개 화질)" if len(resolutions) > 1 else best
