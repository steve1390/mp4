"""탐지 결과 및 상태 표현을 위한 데이터 모델."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import List, Optional
from urllib.parse import urlsplit, urlunsplit


class StreamType(str, Enum):
    HLS = "HLS"
    DASH = "DASH"
    PROGRESSIVE = "Progressive"
    SEGMENT = "Segment"
    UNKNOWN = "Unknown"


class MediaStatus(str, Enum):
    OK = "정상 응답"
    CHECK_NEEDED = "확인 필요"
    EXPIRED = "URL 만료 의심"
    AUTH_REQUIRED = "로그인/권한 필요"
    DRM_PROTECTED = "DRM 보호됨 (재생 불가)"
    NETWORK_ERROR = "네트워크 오류"


@dataclass
class MediaItem:
    """탐지된 단일 미디어 리소스 정보."""

    url: str
    format: str = "OTHER"
    resolution: str = "확인 불가"
    mime_type: str = "확인 불가"
    stream_type: str = StreamType.UNKNOWN.value
    status: str = MediaStatus.CHECK_NEEDED.value
    source: str = "Network"
    http_status: Optional[int] = None
    final_url: str = ""
    bitrate: Optional[int] = None
    is_master_playlist: bool = False
    is_drm: bool = False
    drm_info: str = ""
    detected_after_play: bool = False
    referer: str = ""
    note: str = ""

    def normalized_key(self) -> str:
        """중복 제거를 위한 정규화 키."""
        target = self.final_url or self.url
        parts = urlsplit(target.strip())
        return urlunsplit((
            parts.scheme.lower(),
            parts.netloc.lower(),
            parts.path,
            parts.query,
            "",
        ))

    def display_resolution(self) -> str:
        """해상도와 비트레이트를 표시용 문자열로 반환."""
        if self.resolution and self.resolution != "확인 불가":
            if self.bitrate:
                return f"{self.resolution} ({self.bitrate // 1000}kbps)"
            return self.resolution
        if self.bitrate:
            return f"확인 불가 ({self.bitrate // 1000}kbps)"
        return "확인 불가"

    def merge_from(self, other: "MediaItem") -> None:
        """동일 URL의 추가 메타데이터 병합."""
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
        if other.is_drm:
            self.is_drm = True
            if other.drm_info and other.drm_info not in self.drm_info:
                self.drm_info = f"{self.drm_info}, {other.drm_info}".strip(", ")
        if other.detected_after_play:
            self.detected_after_play = True
        if other.referer and not self.referer:
            self.referer = other.referer
        if other.source and other.source not in self.source:
            self.source = f"{self.source}, {other.source}"
        if other.status == MediaStatus.DRM_PROTECTED.value:
            self.status = MediaStatus.DRM_PROTECTED.value
        elif self.status == MediaStatus.CHECK_NEEDED.value and other.status != MediaStatus.CHECK_NEEDED.value:
            self.status = other.status


@dataclass
class DetectionSummary:
    """전체 탐지 실행 결과 요약."""

    page_url: str
    items: List[MediaItem] = field(default_factory=list)
    notices: List[str] = field(default_factory=list)
    logs: List[str] = field(default_factory=list)
    has_drm: bool = False
    auth_required: bool = False
    playback_detected: bool = False
    pre_play_count: int = 0
    post_play_count: int = 0
    network_error_count: int = 0
    error_message: str = ""
    screenshot_bytes: Optional[bytes] = None
