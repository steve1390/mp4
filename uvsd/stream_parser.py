"""미디어 형식·MIME·응답 바이너리 시그니처 판별 및 M3U8/MPD/DRM 구조 분석 모듈."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import List, Optional, Tuple
from urllib.parse import urljoin, urlsplit

from uvsd.models import StreamType
from uvsd.sanitizer import is_blob_url, is_filtered_noise, is_valid_http_url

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

# DRM 라이선스 엔드포인트 탐지 전용 정규식 (우회 없음, 상태 안내 전용)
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


def is_drm_license_request(url: str) -> bool:
    return bool(DRM_LICENSE_REGEX.search(url or ""))


def sniff_media_bytes(data: bytes) -> Tuple[bool, str, str]:
    """
    확장자가 없는 URL의 실제 응답 바이트(매직 넘버/헤더)를 분석하여
    미디어 형식을 판별한다.
    """
    if not data or len(data) < 8:
        return False, "OTHER", StreamType.UNKNOWN.value

    head_text = data[:512].lstrip()
    if head_text.startswith(b"#EXTM3U"):
        return True, "M3U8", StreamType.HLS.value
    if b"<MPD" in head_text or b"<mpd" in head_text:
        return True, "MPD", StreamType.DASH.value

    # ISO BMFF (MP4, MOV, M4S): offset 4..8 == 'ftyp' or 'styp'/'moof'
    box_type = data[4:8]
    if box_type == b"ftyp":
        brand = data[8:12]
        if brand == b"qt  ":
            return True, "MOV", StreamType.PROGRESSIVE.value
        return True, "MP4", StreamType.PROGRESSIVE.value
    if box_type in (b"styp", b"moof", b"sidx"):
        return True, "M4S", StreamType.SEGMENT.value

    # WebM / Matroska (EBML header: 0x1A 0x45 0xDF 0xA3)
    if data[:4] == b"\x1a\x45\xdf\xa3":
        if b"webm" in data[:64].lower():
            return True, "WebM", StreamType.PROGRESSIVE.value
        return True, "MKV", StreamType.PROGRESSIVE.value

    # MPEG-TS (188바이트 간격 sync byte 0x47)
    if data[0] == 0x47 and (len(data) < 189 or data[188] == 0x47):
        return True, "TS", StreamType.SEGMENT.value

    return False, "OTHER", StreamType.UNKNOWN.value


def classify_media(
    url: str,
    content_type: str = "",
    resource_type: str = "",
    exclude_audio: bool = True,
) -> Tuple[bool, str, str, bool]:
    """
    URL, Content-Type, 브라우저 resource_type을 종합 분석.
    반환값: (미디어 여부, 형식, 스트림 유형, 확실 여부)
    """
    if is_blob_url(url):
        return True, "Blob", StreamType.BLOB.value, True

    if is_filtered_noise(url, content_type, exclude_audio=exclude_audio):
        return False, "OTHER", StreamType.UNKNOWN.value, False

    ct = (content_type or "").split(";")[0].strip().lower()
    path = urlsplit(url).path.lower()

    # 1) MIME Type 우선 판별
    if ct in MEDIA_MIME_MAP:
        fmt, stype = MEDIA_MIME_MAP[ct]
        if path.endswith(".m4s") or "seg" in path and fmt == "MP4":
            if path.endswith(".m4s"):
                return True, "M4S", StreamType.SEGMENT.value, True
        return True, fmt, stype, True

    if ct.startswith("video/"):
        sub = ct.split("/", 1)[1].upper()
        return True, sub, StreamType.PROGRESSIVE.value, True

    # 2) 파일 확장자 판별
    for ext, (fmt, stype) in MEDIA_EXTENSION_MAP.items():
        if path.endswith(ext):
            if ct and ct.startswith("text/html"):
                return False, "OTHER", StreamType.UNKNOWN.value, False
            return True, fmt, stype, True

    # 3) 확장자 없는 매니페스트/비디오 스트림 패턴
    if MANIFEST_HINT_REGEX.search(url):
        lower_u = url.lower()
        if "mpd" in lower_u or "dash" in lower_u:
            return True, "MPD", StreamType.DASH.value, False
        if "m3u8" in lower_u or "hls" in lower_u:
            return True, "M3U8", StreamType.HLS.value, False
        if "mime=video" in lower_u or "videoplayback" in lower_u:
            return True, "MP4", StreamType.PROGRESSIVE.value, False

    # 4) 브라우저 Media 리소스 요청이지만 MIME이 모호한 경우 -> 추가 확인 필요 후보
    if resource_type.lower() == "media":
        if ct in ("", "application/octet-stream", "binary/octet-stream"):
            return True, "OTHER", StreamType.PROGRESSIVE.value, False

    return False, "OTHER", StreamType.UNKNOWN.value, False


def parse_m3u8(content: str, base_url: str) -> ManifestAnalysis:
    """M3U8(HLS) 마스터/미디어 플레이리스트 및 해상도·대역폭·세그먼트·DRM 구조 분석."""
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
            res_m = re.search(r"RESOLUTION=(\d+x\d+)", attrs)
            bw_m = re.search(r"BANDWIDTH=(\d+)", attrs)
            resolution = res_m.group(1) if res_m else "확인 불가"
            bitrate = int(bw_m.group(1)) if bw_m else None

            if resolution != "확인 불가" and resolution not in result.resolutions:
                result.resolutions.append(resolution)
            if bitrate and (result.max_bitrate is None or bitrate > result.max_bitrate):
                result.max_bitrate = bitrate

            if i + 1 < len(lines) and not lines[i + 1].startswith("#"):
                v_url = urljoin(base_url, lines[i + 1])
                if is_valid_http_url(v_url):
                    result.variants.append(
                        PlaylistVariant(url=v_url, resolution=resolution, bitrate=bitrate)
                    )
                i += 1

        elif line.startswith("#EXTINF:"):
            result.segment_count += 1
        i += 1

    return result


def parse_mpd(content: str, base_url: str) -> ManifestAnalysis:
    """MPD(MPEG-DASH) XML 매니페스트 Representation(해상도/대역폭), 세그먼트, DRM 분석."""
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
            if mime.startswith("audio/"):
                continue
            if w and h:
                res = f"{w}x{h}"
                if res not in result.resolutions:
                    result.resolutions.append(res)
            if bw and bw.isdigit():
                bw_val = int(bw)
                if result.max_bitrate is None or bw_val > result.max_bitrate:
                    result.max_bitrate = bw_val

        elif tag in ("SegmentURL", "S"):
            result.segment_count += 1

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
