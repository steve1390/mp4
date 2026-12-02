"""UVSD 핵심 데이터 모델 정의."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import Enum
from typing import List, Optional
from urllib.parse import urlsplit, urlunsplit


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
    CONNECTED = "브라우저 접속 완료"
    WAITING_PLAY = "영상 재생 대기 중"
    PLAY_DETECTED = "재생 이벤트 감지"
    ANALYZING = "미디어 요청 분석 중"
    COMPLETED = "미디어 URL 확인 완료"
    PAUSED = "탐지 일시 정지"
    STOPPED = "탐지 종료"


@dataclass
class PlaybackEvent:
    """브라우저 내 사용자 클릭 및 HTML5 video 재생 이벤트 기록."""

    event_type: str  # click, loadstart, loadedmetadata, play, playing, waiting, blob_created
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
    """탐지된 개별 미디어 리소스 정보."""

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
    is_audio_only: bool = False
    referer: str = ""
    session_id: int = 1
    note: str = ""

    def normalized_key(self) -> str:
        """중복 제거용 정규화 키."""
        target = (self.final_url or self.url).strip()
        if target.startswith("blob:"):
            return target
        parts = urlsplit(target)
        return urlunsplit((
            parts.scheme.lower(),
            parts.netloc.lower(),
            parts.path,
            parts.query,
            "",
        ))

    def display_url(self) -> str:
        return self.final_url or self.url

    def display_resolution(self) -> str:
        if self.resolution and self.resolution != "확인 불가":
            if self.bitrate:
                return f"{self.resolution} ({self.bitrate // 1000}kbps)"
            return self.resolution
        if self.bitrate:
            return f"확인 불가 ({self.bitrate // 1000}kbps)"
        return "확인 불가"

    def to_formatted_block(self) -> str:
        """요구사항 7번 표준 출력 형식."""
        extra = f" [{self.category}]" if self.category != MediaCategory.UNCLASSIFIED.value else ""
        return (
            "[탐지 결과]\n"
            f"형식: {self.format}\n"
            f"해상도: {self.display_resolution()}\n"
            f"미디어 URL: {self.display_url()}\n"
            f"상태: {self.status}{extra}"
        )

    def merge_from(self, other: "MediaItem") -> None:
        """동일 주소의 메타데이터 및 연관도 정보를 통합."""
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
            for sys_name in other.drm_systems:
                if sys_name not in self.drm_systems:
                    self.drm_systems.append(sys_name)
        if other.source and other.source not in self.source:
            self.source = f"{self.source}, {other.source}"
        if other.relevance_score > self.relevance_score:
            self.relevance_score = other.relevance_score
            self.category = other.category
        if other.status == MediaStatus.DRM_PROTECTED.value:
            self.status = MediaStatus.DRM_PROTECTED.value
        elif self.status == MediaStatus.CHECK_NEEDED.value and other.status != MediaStatus.CHECK_NEEDED.value:
            self.status = other.status
