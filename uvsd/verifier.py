"""HTTPX 기반 리다이렉트·MIME·바이트 시그니처 검증, M3U8/MPD 파싱 및 FFprobe 연동 모듈."""

from __future__ import annotations

import json
import shutil
import subprocess
from typing import Callable, Dict, List, Optional

import httpx

from uvsd.models import MediaItem, MediaStatus, StreamType
from uvsd.sanitizer import is_blob_url, is_expired_signed_url, mask_sensitive_url
from uvsd.stream_parser import (
    classify_media,
    parse_m3u8,
    parse_mpd,
    pick_best_resolution,
    sniff_media_bytes,
)


class URLVerifier:
    """탐지된 미디어 URL을 실제 HTTP 요청 및 선택적 FFprobe로 검증."""

    def __init__(
        self,
        cookies: Optional[List[dict]] = None,
        user_agent: str = (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/130.0.0.0 Safari/537.36"
        ),
        timeout: float = 10.0,
        use_ffprobe: bool = True,
        log_fn: Optional[Callable[[str], None]] = None,
    ) -> None:
        self.timeout = timeout
        self.user_agent = user_agent
        self.log_fn = log_fn or (lambda _m: None)
        self.ffprobe_path = shutil.which("ffprobe") if use_ffprobe else None

        self.cookie_jar = httpx.Cookies()
        if cookies:
            for c in cookies:
                try:
                    self.cookie_jar.set(
                        name=c["name"],
                        value=c["value"],
                        domain=c.get("domain", ""),
                        path=c.get("path", "/"),
                    )
                except Exception:
                    continue

    def verify(self, item: MediaItem, captured_body: Optional[str] = None) -> List[MediaItem]:
        """단일 MediaItem을 검증하고 마스터 플레이리스트의 하위 화질 변형 목록을 반환."""
        extra_variants: List[MediaItem] = []

        if item.is_blob or is_blob_url(item.url):
            item.is_blob = True
            item.format = "Blob"
            item.stream_type = StreamType.BLOB.value
            if item.status != MediaStatus.CONFIRMED.value:
                item.status = MediaStatus.BLOB_REF.value
            return extra_variants

        if is_expired_signed_url(item.url):
            item.status = MediaStatus.EXPIRED.value
            item.note = "URL 서명 만료 시각 경과"
            self.log_fn(f"[만료 의심] {mask_sensitive_url(item.url)}")
            return extra_variants

        if captured_body:
            extra_variants.extend(self._apply_manifest_body(item, captured_body))

        headers: Dict[str, str] = {"User-Agent": self.user_agent}
        if item.referer:
            headers["Referer"] = item.referer

        try:
            with httpx.Client(
                cookies=self.cookie_jar,
                follow_redirects=True,
                timeout=self.timeout,
                verify=True,
            ) as client:
                need_full_manifest = item.format in ("M3U8", "MPD") and not captured_body
                need_sniff = item.format == "OTHER" or item.status == MediaStatus.CHECK_NEEDED.value

                if need_full_manifest:
                    resp = client.get(item.url, headers=headers)
                elif need_sniff:
                    sniff_headers = dict(headers)
                    sniff_headers["Range"] = "bytes=0-4095"
                    resp = client.get(item.url, headers=sniff_headers)
                else:
                    resp = client.head(item.url, headers=headers)
                    if resp.status_code in (400, 403, 405, 501):
                        range_headers = dict(headers)
                        range_headers["Range"] = "bytes=0-2047"
                        resp = client.get(item.url, headers=range_headers)

                item.http_status = resp.status_code
                item.final_url = str(resp.url)
                ct = (resp.headers.get("content-type") or "").split(";")[0].strip().lower()
                if ct:
                    item.mime_type = ct

                if resp.status_code in (200, 206):
                    if ct.startswith("text/html"):
                        item.status = MediaStatus.CHECK_NEEDED.value
                        item.note = "HTML 응답 반환 (로그인 리다이렉트 또는 만료 가능)"
                        return extra_variants

                    ok, fmt, stype, certain = classify_media(item.final_url, ct)
                    if ok:
                        if item.format == "OTHER":
                            item.format = fmt
                        if item.stream_type == StreamType.UNKNOWN.value:
                            item.stream_type = stype

                    # 확장자가 없거나 불확실한 경우 실제 응답 바이트 시그니처로 재판별
                    if resp.content and (item.format == "OTHER" or not certain):
                        s_ok, s_fmt, s_stype = sniff_media_bytes(resp.content[:4096])
                        if s_ok:
                            item.format = s_fmt
                            item.stream_type = s_stype
                            certain = True

                    if not item.is_drm:
                        item.status = MediaStatus.CONFIRMED.value if certain else MediaStatus.CHECK_NEEDED.value

                    # 매니페스트 본문 분석
                    if item.format in ("M3U8", "MPD") and not captured_body and len(resp.content) <= 2 * 1024 * 1024:
                        extra_variants.extend(self._apply_manifest_body(item, resp.text))

                elif resp.status_code == 401:
                    item.status = MediaStatus.AUTH_REQUIRED.value
                    item.note = "HTTP 401 인증 필요"
                elif resp.status_code in (403, 410):
                    if is_expired_signed_url(item.url) or resp.status_code == 410:
                        item.status = MediaStatus.EXPIRED.value
                        item.note = f"HTTP {resp.status_code} (서명 만료 또는 삭제됨)"
                    else:
                        item.status = MediaStatus.AUTH_REQUIRED.value
                        item.note = "HTTP 403 접근 권한/세션 확인 필요"
                else:
                    item.status = MediaStatus.NETWORK_ERROR.value
                    item.note = f"HTTP {resp.status_code}"

        except httpx.TimeoutException:
            item.status = MediaStatus.NETWORK_ERROR.value
            item.note = "응답 시간 초과"
            self.log_fn(f"[시간 초과] {mask_sensitive_url(item.url)}")
        except httpx.HTTPError as exc:
            item.status = MediaStatus.NETWORK_ERROR.value
            item.note = f"네트워크 오류 ({type(exc).__name__})"
            self.log_fn(f"[네트워크 오류] {type(exc).__name__} - {mask_sensitive_url(item.url)}")

        # FFprobe 해상도·비트레이트 정밀 보완 (정상 확인된 비-DRM 스트림)
        if (
            self.ffprobe_path
            and item.status == MediaStatus.CONFIRMED.value
            and not item.is_drm
            and item.resolution == "확인 불가"
            and item.format in ("MP4", "WebM", "MOV", "M3U8", "MPD")
        ):
            res, bw = self._probe_with_ffprobe(item.display_url(), headers)
            if res:
                item.resolution = res
            if bw and not item.bitrate:
                item.bitrate = bw

        return extra_variants

    def _apply_manifest_body(self, item: MediaItem, body: str) -> List[MediaItem]:
        variants: List[MediaItem] = []
        if "#EXTM3U" in body:
            analysis = parse_m3u8(body, item.display_url())
            if analysis.is_valid:
                item.format = "M3U8"
                item.stream_type = StreamType.HLS.value
                item.is_master_playlist = analysis.is_master
                if analysis.resolutions:
                    item.resolution = pick_best_resolution(analysis.resolutions)
                if analysis.max_bitrate:
                    item.bitrate = analysis.max_bitrate
                if analysis.is_drm:
                    item.is_drm = True
                    item.drm_systems = analysis.drm_systems
                    item.status = MediaStatus.DRM_PROTECTED.value
                    item.note = f"DRM 감지: {', '.join(analysis.drm_systems)}"

                for v in analysis.variants:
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
                            source="M3U8 Master Variant",
                            frame_url=item.frame_url,
                            is_iframe=item.is_iframe,
                            detected_at=item.detected_at,
                            is_post_play=item.is_post_play,
                            bitrate=v.bitrate,
                            is_drm=item.is_drm,
                            drm_systems=list(item.drm_systems),
                            referer=item.referer,
                            session_id=item.session_id,
                        )
                    )
        elif "<MPD" in body:
            analysis = parse_mpd(body, item.display_url())
            if analysis.is_valid:
                item.format = "MPD"
                item.stream_type = StreamType.DASH.value
                item.is_master_playlist = True
                if analysis.resolutions:
                    item.resolution = pick_best_resolution(analysis.resolutions)
                if analysis.max_bitrate:
                    item.bitrate = analysis.max_bitrate
                if analysis.is_drm:
                    item.is_drm = True
                    item.drm_systems = analysis.drm_systems
                    item.status = MediaStatus.DRM_PROTECTED.value
                    item.note = f"DRM 감지: {', '.join(analysis.drm_systems)}"
        return variants

    def _probe_with_ffprobe(self, url: str, headers: Dict[str, str]) -> tuple[Optional[str], Optional[int]]:
        if not self.ffprobe_path:
            return None, None
        header_lines = "".join(f"{k}: {v}\r\n" for k, v in headers.items())
        cmd = [
            self.ffprobe_path,
            "-v", "quiet",
            "-print_format", "json",
            "-show_streams",
            "-select_streams", "v:0",
            "-headers", header_lines,
            url,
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
            res = f"{w}x{h}" if w and h else None
            bitrate = int(br) if br and str(br).isdigit() else None
            return res, bitrate
        except Exception:
            return None, None
