"""HTTP URL 유효성·상태·MIME 검증, 매니페스트 파싱 및 FFprobe 연동 모듈."""

from __future__ import annotations

import json
import shutil
import subprocess
from typing import Callable, Dict, List, Optional

import httpx

from detector.models import MediaItem, MediaStatus, StreamType
from detector.parser import classify_media, parse_m3u8, parse_mpd, pick_best_resolution
from detector.sanitizer import is_expired_signed_url, mask_sensitive_url


class URLVerifier:
    """탐지된 미디어 URL의 실제 HTTP 응답, 리다이렉트, 매니페스트, 해상도를 검증."""

    def __init__(
        self,
        cookies: Optional[List[dict]] = None,
        extra_headers: Optional[Dict[str, str]] = None,
        user_agent: str = (
            "Mozilla/5.0 (Linux; Android 14; SM-S928N) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/130.0.0.0 Mobile Safari/537.36"
        ),
        timeout: float = 10.0,
        use_ffprobe: bool = False,
        log_fn: Optional[Callable[[str], None]] = None,
    ) -> None:
        self.timeout = timeout
        self.user_agent = user_agent
        self.extra_headers = extra_headers or {}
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
        """단일 MediaItem을 검증하고 마스터 M3U8의 하위 변형 스트림 목록을 반환."""
        extra_variants: List[MediaItem] = []

        if is_expired_signed_url(item.url):
            item.status = MediaStatus.EXPIRED.value
            item.note = "URL 서명 만료 시각 경과"
            self.log_fn(f"[만료 의심] {mask_sensitive_url(item.url)}")
            return extra_variants

        if captured_body:
            extra_variants.extend(self._apply_manifest_body(item, captured_body))

        headers: Dict[str, str] = {"User-Agent": self.user_agent}
        headers.update(self.extra_headers)
        if item.referer and "Referer" not in headers:
            headers["Referer"] = item.referer

        try:
            with httpx.Client(
                cookies=self.cookie_jar,
                follow_redirects=True,
                timeout=self.timeout,
                verify=True,
            ) as client:
                need_body = item.format in ("M3U8", "MPD") and not captured_body
                if not need_body:
                    resp = client.head(item.url, headers=headers)
                    if resp.status_code in (400, 403, 405, 501):
                        range_headers = dict(headers)
                        range_headers["Range"] = "bytes=0-1023"
                        resp = client.get(item.url, headers=range_headers)
                else:
                    resp = client.get(item.url, headers=headers)

                item.http_status = resp.status_code
                item.final_url = str(resp.url)
                ct = (resp.headers.get("content-type") or "").split(";")[0].strip().lower()
                if ct:
                    item.mime_type = ct

                if resp.status_code in (200, 206):
                    if ct.startswith("text/html"):
                        item.status = MediaStatus.CHECK_NEEDED.value
                        item.note = "HTML 문서 응답 (로그인 리다이렉트 또는 만료 가능)"
                        return extra_variants

                    ok, fmt, stype = classify_media(item.final_url, ct)
                    if ok:
                        if item.format == "OTHER":
                            item.format = fmt
                        if item.stream_type == StreamType.UNKNOWN.value:
                            item.stream_type = stype

                    if not item.is_drm:
                        item.status = MediaStatus.OK.value

                    if need_body and len(resp.content) <= 2 * 1024 * 1024:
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
                        item.note = "HTTP 403 접근 거부 (쿠키/Referer 권한 필요)"
                else:
                    item.status = MediaStatus.NETWORK_ERROR.value
                    item.note = f"HTTP {resp.status_code}"

        except httpx.TimeoutException:
            item.status = MediaStatus.NETWORK_ERROR.value
            item.note = "요청 시간 초과"
            self.log_fn(f"[시간 초과] {mask_sensitive_url(item.url)}")
        except httpx.HTTPError as exc:
            item.status = MediaStatus.NETWORK_ERROR.value
            item.note = f"네트워크 오류 ({type(exc).__name__})"
            self.log_fn(f"[네트워크 오류] {type(exc).__name__} - {mask_sensitive_url(item.url)}")

        if (
            self.ffprobe_path
            and item.status == MediaStatus.OK.value
            and not item.is_drm
            and item.resolution == "확인 불가"
            and item.format in ("MP4", "WebM", "MOV", "M3U8", "MPD")
        ):
            res, bw = self._probe_with_ffprobe(item.final_url or item.url, headers)
            if res:
                item.resolution = res
            if bw and not item.bitrate:
                item.bitrate = bw

        return extra_variants

    def _apply_manifest_body(self, item: MediaItem, body: str) -> List[MediaItem]:
        variants: List[MediaItem] = []
        if "#EXTM3U" in body:
            analysis = parse_m3u8(body, item.final_url or item.url)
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
                    item.drm_info = ", ".join(analysis.drm_systems)
                    item.status = MediaStatus.DRM_PROTECTED.value

                for v in analysis.variants:
                    variants.append(
                        MediaItem(
                            url=v.url,
                            format="M3U8",
                            resolution=v.resolution,
                            mime_type="application/vnd.apple.mpegurl",
                            stream_type=StreamType.HLS.value,
                            status=MediaStatus.DRM_PROTECTED.value if item.is_drm else MediaStatus.OK.value,
                            source="M3U8 Master Variant",
                            bitrate=v.bitrate,
                            is_drm=item.is_drm,
                            drm_info=item.drm_info,
                            referer=item.referer,
                        )
                    )
        elif "<MPD" in body:
            analysis = parse_mpd(body, item.final_url or item.url)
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
                    item.drm_info = ", ".join(analysis.drm_systems)
                    item.status = MediaStatus.DRM_PROTECTED.value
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
