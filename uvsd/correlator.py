"""재생 이벤트·프레임·시간 연관성 기반 영상 분류(메인/광고/자동재생/추천) 및 Blob 연결 엔진."""

from __future__ import annotations

from typing import Dict, List, Optional
from urllib.parse import urlsplit

from uvsd.models import (
    MediaCategory,
    MediaItem,
    MediaStatus,
    PlaybackEvent,
    StreamType,
)
from uvsd.sanitizer import is_ad_or_tracker_url


def _same_origin_or_host(url_a: str, url_b: str) -> bool:
    if not url_a or not url_b:
        return False
    return urlsplit(url_a).netloc.lower() == urlsplit(url_b).netloc.lower()


class StreamCorrelator:
    """
    사용자가 직접 클릭해 재생한 플레이어의 이벤트(click, play, playing 등)와
    네트워크 요청의 시간적·구조적 연관성을 종합 평가하여
    광고/자동재생/추천 영상과 메인 영상을 구분한다.
    """

    def evaluate_items(
        self,
        items: List[MediaItem],
        events: List[PlaybackEvent],
        baseline_keys: set[str],
    ) -> List[MediaItem]:
        """모든 후보 항목의 연관도 점수와 분류(Category)를 갱신하고 우선순위로 정렬."""
        user_clicks = [e for e in events if e.event_type == "click"]
        play_events = [e for e in events if e.event_type in ("play", "playing", "loadedmetadata", "loadstart")]

        last_click: Optional[PlaybackEvent] = user_clicks[-1] if user_clicks else None
        active_play: Optional[PlaybackEvent] = self._find_user_selected_play_event(play_events, user_clicks)

        # 동일 플레이어에서 발생한 세그먼트(TS/M4S)의 호스트 집계 (실제 스트림 활성도 보강)
        segment_hosts: Dict[str, int] = {}
        for it in items:
            if it.stream_type == StreamType.SEGMENT.value and it.is_post_play:
                host = urlsplit(it.display_url()).netloc.lower()
                segment_hosts[host] = segment_hosts.get(host, 0) + 1

        # 실제 확인된 비-Blob 스트림 목록 (Blob 연결 판단용)
        real_streams = [
            it for it in items
            if not it.is_blob and it.stream_type in (StreamType.HLS.value, StreamType.DASH.value, StreamType.PROGRESSIVE.value)
        ]

        for item in items:
            key = item.normalized_key()
            is_new_after_baseline = key not in baseline_keys
            score = 0

            # 1) Blob URL 특별 처리: 임의 변환 금지, 실제 동일 프레임·근접 시점 원본 스트림 존재 여부만 판별
            if item.is_blob:
                linked = self._find_linked_stream_for_blob(item, real_streams)
                if linked:
                    item.linked_blob_url = linked.display_url()
                    item.note = f"원본 스트림 연관 확인됨: {linked.format}"
                    item.status = MediaStatus.CONFIRMED.value
                    item.category = MediaCategory.MAIN_SELECTED.value
                    item.relevance_score = 40  # 실제 HTTP 원본 URL이 상단에 오도록 점수 차등
                else:
                    item.status = MediaStatus.BLOB_REF.value
                    item.note = "원본 HTTP URL 미확인 (Blob 참조로만 표시, 임의 변환 안 함)"
                    item.relevance_score = 15
                continue

            # 2) 광고 의심 징후 검사
            if is_ad_or_tracker_url(item.display_url()):
                item.category = MediaCategory.AD_SUSPECT.value
                item.relevance_score = -100
                continue

            # 3) 재생 시작 이후 새롭게 발생한 요청 가중치
            if is_new_after_baseline or item.is_post_play:
                score += 30

            # 4) 스트림 형식 가중치 (HLS/DASH 매니페스트 및 마스터 우선)
            if item.is_master_playlist:
                score += 30
            elif item.stream_type in (StreamType.HLS.value, StreamType.DASH.value):
                score += 22
            elif item.stream_type == StreamType.PROGRESSIVE.value:
                score += 18
            elif item.stream_type == StreamType.SEGMENT.value:
                score += 5

            # 5) 사용자가 선택한 재생 이벤트(play/playing)와의 직접 일치 및 시간·프레임 연관성
            if active_play:
                if item.display_url() in (active_play.video_current_src, active_play.video_src):
                    score += 50
                if item.frame_url and active_play.frame_url and item.frame_url == active_play.frame_url:
                    score += 25
                dt = abs(item.detected_at - active_play.timestamp)
                if dt <= 4.0:
                    score += 25
                elif dt <= 10.0:
                    score += 12

                # video 요소 해상도가 확보되었고 item 해상도가 비어있으면 보완
                if (
                    item.resolution == "확인 불가"
                    and active_play.width > 0
                    and active_play.height > 0
                    and item.frame_url == active_play.frame_url
                ):
                    item.resolution = f"{active_play.width}x{active_play.height}"

            # 6) 사용자 클릭 시점과의 시간적·프레임 연관성
            if last_click:
                dt_click = item.detected_at - last_click.timestamp
                if -1.0 <= dt_click <= 6.0:
                    score += 20
                if item.frame_url and last_click.frame_url and item.frame_url == last_click.frame_url:
                    score += 15

            # 7) 동일 도메인에서 실제 세그먼트(TS/M4S)가 연속 재생 중인 경우 신뢰도 상승
            host = urlsplit(item.display_url()).netloc.lower()
            if item.stream_type in (StreamType.HLS.value, StreamType.DASH.value) and segment_hosts.get(host, 0) >= 1:
                score += 18

            # 8) HTTP 정상 응답 여부
            if item.http_status in (200, 206):
                score += 10

            item.relevance_score = score

            # 9) 다중 영상 상황 분류 (사용자 선택 / 자동 재생 / 추천·관련 / 확인 필요)
            if active_play and score >= 65:
                item.category = MediaCategory.MAIN_SELECTED.value
            elif active_play and active_play.autoplay_attr and active_play.muted_attr and not last_click:
                item.category = MediaCategory.AUTOPLAY.value
            elif not is_new_after_baseline and not item.is_post_play:
                if item.source.startswith("HTML") and "autoplay" in item.note.lower():
                    item.category = MediaCategory.AUTOPLAY.value
                else:
                    item.category = MediaCategory.RECOMMENDED.value
            elif score >= 40:
                item.category = MediaCategory.MAIN_SELECTED.value
            else:
                item.category = MediaCategory.UNCLASSIFIED.value

        # 정렬: 연관도 점수 높은 순 -> 마스터 플레이리스트 -> 세그먼트 후순위
        return sorted(
            items,
            key=lambda x: (
                1 if x.stream_type == StreamType.SEGMENT.value else 0,
                1 if x.is_blob else 0,
                -x.relevance_score,
                0 if x.is_master_playlist else 1,
            ),
        )

    def _find_user_selected_play_event(
        self,
        play_events: List[PlaybackEvent],
        clicks: List[PlaybackEvent],
    ) -> Optional[PlaybackEvent]:
        """사용자의 최근 클릭 이후 가장 근접한 play/playing 이벤트를 선택."""
        if not play_events:
            return None
        if clicks:
            last_click = clicks[-1]
            after_click = [
                e for e in play_events
                if e.timestamp >= last_click.timestamp - 0.5
            ]
            if after_click:
                # playing 또는 loadedmetadata가 있는 이벤트 우선
                for e in reversed(after_click):
                    if e.event_type in ("playing", "play"):
                        return e
                return after_click[-1]
        return play_events[-1]

    def _find_linked_stream_for_blob(
        self,
        blob_item: MediaItem,
        real_streams: List[MediaItem],
    ) -> Optional[MediaItem]:
        """Blob URL과 동일 프레임 및 근접 시점(±8초)에 확인된 실제 원본 스트림 연결."""
        best: Optional[MediaItem] = None
        best_dt = 999.0
        for stream in real_streams:
            same_frame = bool(blob_item.frame_url and stream.frame_url == blob_item.frame_url)
            same_host = _same_origin_or_host(blob_item.frame_url, stream.referer)
            dt = abs(stream.detected_at - blob_item.detected_at)
            if (same_frame or same_host) and dt <= 8.0 and dt < best_dt:
                best = stream
                best_dt = dt
        return best
