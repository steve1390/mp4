"""Streamlit Cloud용 원격 인터랙티브 브라우저(Playwright + CDP + 재생 이벤트) 탐지 엔진."""

from __future__ import annotations

import os
import queue
import shutil
import subprocess
import sys
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from playwright.sync_api import BrowserContext, Page, Response, sync_playwright

from uvsd.correlator import StreamCorrelator
from uvsd.html_analyzer import analyze_html_document, extract_media_urls_from_text
from uvsd.models import (
    DetectionState,
    MediaItem,
    MediaStatus,
    PlaybackEvent,
    StreamType,
)
from uvsd.sanitizer import is_blob_url, is_valid_http_url, mask_sensitive_url
from uvsd.stream_parser import classify_media, is_drm_license_request
from uvsd.verifier import URLVerifier

DESKTOP_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/130.0.0.0 Safari/537.36"
)

MOBILE_ANDROID_UA = (
    "Mozilla/5.0 (Linux; Android 14; SM-S928N) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/130.0.0.0 Mobile Safari/537.36"
)

# 읽기 전용 DOM 이벤트 관찰 스크립트 (웹사이트/브라우저 보안 기능 및 DRM 무력화 없음)
OBSERVER_INIT_SCRIPT = """
(() => {
    if (window.__uvsdObserverInstalled) return;
    window.__uvsdObserverInstalled = true;

    const report = (payload) => {
        try {
            if (typeof window.__uvsdReportEvent === 'function') {
                window.__uvsdReportEvent(payload);
            }
        } catch (e) {}
    };

    const describeEl = (el) => {
        if (!el) return '';
        const tag = (el.tagName || '').toLowerCase();
        const id = el.id ? '#' + el.id : '';
        const cls = (typeof el.className === 'string' && el.className.trim())
            ? '.' + el.className.trim().split(/\\s+/).slice(0, 2).join('.')
            : '';
        return tag + id + cls;
    };

    document.addEventListener('click', (ev) => {
        report({
            event_type: 'click',
            element_hint: describeEl(ev.target),
            frame_url: location.href
        });
    }, true);

    const videoEvents = ['loadstart', 'loadedmetadata', 'play', 'playing', 'waiting'];
    videoEvents.forEach((evName) => {
        document.addEventListener(evName, (ev) => {
            const target = ev.target;
            if (!target || target.tagName !== 'VIDEO') return;
            report({
                event_type: evName,
                video_src: target.getAttribute('src') || '',
                video_current_src: target.currentSrc || '',
                width: target.videoWidth || 0,
                height: target.videoHeight || 0,
                autoplay_attr: !!target.autoplay,
                muted_attr: !!target.muted,
                element_hint: describeEl(target),
                frame_url: location.href
            });
        }, true);
    });
})();
"""


def ensure_browser_installed() -> Optional[str]:
    """Streamlit Cloud 리눅스 서버에 Chromium 실행 환경을 확보."""
    try:
        subprocess.run(
            [sys.executable, "-m", "playwright", "install", "chromium"],
            capture_output=True,
            text=True,
            timeout=180,
            check=False,
        )
    except Exception:
        pass

    for candidate in ("chromium", "chromium-browser", "google-chrome"):
        path = shutil.which(candidate)
        if path and os.path.exists(path):
            return path
    return None


class UVSDCloudSession:
    """
    단일 전용 스레드에서 Playwright Persistent Chromium 컨텍스트를 유지하며
    사용자의 직접 터치/재생 조작과 실시간 네트워크·재생 이벤트 분석을 수행.
    """

    def __init__(
        self,
        session_name: str = "default",
        use_mobile: bool = True,
        system_chromium_path: Optional[str] = None,
        idle_timeout: int = 600,
    ) -> None:
        self.session_name = session_name
        self.use_mobile = use_mobile
        self.system_chromium_path = system_chromium_path
        self.idle_timeout = idle_timeout
        self.user_agent = MOBILE_ANDROID_UA if use_mobile else DESKTOP_UA
        # 터치 좌표 1:1 매핑을 위해 device_scale_factor=1 고정
        self.viewport = {"width": 430, "height": 760} if use_mobile else {"width": 1024, "height": 640}

        self._cmd_queue: queue.Queue[Tuple[str, dict, queue.Queue]] = queue.Queue()
        self._lock = threading.Lock()
        self._running = False
        self._ready_event = threading.Event()
        self._startup_error: Optional[str] = None
        self._last_activity = time.time()

        # 탐지 상태 및 데이터
        self._state: str = DetectionState.IDLE.value
        self._paused: bool = False
        self._waiting_for_play: bool = False
        self._session_counter: int = 1
        self._current_url: str = ""
        self._tab_count: int = 1
        self._last_screenshot: Optional[bytes] = None

        self._candidates: Dict[str, MediaItem] = {}
        self._captured_bodies: Dict[str, str] = {}
        self._baseline_keys: Set[str] = set()
        self._events: List[PlaybackEvent] = []
        self._logs: List[str] = []
        self._notices: List[str] = []
        self._drm_detected: bool = False
        self._auth_required: bool = False
        self._correlator = StreamCorrelator()

        self._thread = threading.Thread(target=self._worker_loop, daemon=True)
        self._thread.start()
        self._ready_event.wait(timeout=35)
        if self._startup_error:
            raise RuntimeError(self._startup_error)

    @property
    def is_alive(self) -> bool:
        return self._running and self._thread.is_alive()

    def _get_profile_dir(self) -> str:
        safe = "".join(c for c in self.session_name if c.isalnum() or c in ("_", "-")) or "default"
        profile_root = Path(os.path.abspath(".uvsd_profiles")) / safe
        profile_root.mkdir(parents=True, exist_ok=True)
        return str(profile_root)

    def _log(self, msg: str) -> None:
        ts = datetime.now().strftime("%H:%M:%S")
        with self._lock:
            self._logs.append(f"[{ts}] {msg}")
            if len(self._logs) > 350:
                self._logs = self._logs[-350:]

    def _add_notice(self, msg: str) -> None:
        with self._lock:
            if msg not in self._notices:
                self._notices.append(msg)

    def _register_item(self, item: MediaItem) -> MediaItem:
        key = item.normalized_key()
        with self._lock:
            if key in self._candidates:
                self._candidates[key].merge_from(item)
                return self._candidates[key]
            self._candidates[key] = item
        self._log(f"[탐지] ({item.format} | {item.source}) {mask_sensitive_url(item.url)}")
        return item

    def _send_cmd(self, action: str, timeout: float = 40.0, **kwargs: Any) -> Any:
        if not self.is_alive:
            raise RuntimeError("브라우저 세션이 종료되었습니다. 다시 [분석 시작]을 눌러 주세요.")
        self._last_activity = time.time()
        res_q: queue.Queue = queue.Queue(maxsize=1)
        self._cmd_queue.put((action, kwargs, res_q))
        ok, payload = res_q.get(timeout=timeout)
        if not ok:
            raise RuntimeError(str(payload))
        return payload

    # ---------------- Streamlit UI 제어 메서드 ----------------

    def open_url(self, url: str) -> dict:
        return self._send_cmd("goto", url=url)

    def click_at(self, x: int, y: int) -> dict:
        """사용자가 화면에서 직접 터치한 좌표를 그대로 클릭 (임의 대체 없음)."""
        return self._send_cmd("click", x=x, y=y)

    def type_text(self, text: str, press_enter: bool = False) -> dict:
        return self._send_cmd("type", text=text, press_enter=press_enter)

    def scroll(self, dy: int) -> dict:
        return self._send_cmd("scroll", dy=dy)

    def go_back(self) -> dict:
        return self._send_cmd("back")

    def refresh_view(self, wait_ms: int = 1500) -> dict:
        return self._send_cmd("refresh", wait_ms=wait_ms)

    def lock_baseline(self) -> dict:
        """재생 전 요청을 기준선(baseline)으로 고정하고 사용자 재생 대기 상태로 전환."""
        return self._send_cmd("lock_baseline")

    def set_paused(self, paused: bool) -> dict:
        return self._send_cmd("pause", paused=paused)

    def clear_results(self) -> dict:
        return self._send_cmd("clear")

    def switch_latest_tab(self) -> dict:
        return self._send_cmd("switch_tab")

    def close_extra_tabs(self) -> dict:
        return self._send_cmd("close_extra_tabs")

    def verify_and_rank(self, use_ffprobe: bool = True) -> List[MediaItem]:
        """현재 세션 쿠키를 사용해 탐지된 후보를 검증하고 연관도 순으로 정렬."""
        return self._send_cmd("verify_now", timeout=60.0, use_ffprobe=use_ffprobe)

    def close(self) -> None:
        if self.is_alive:
            try:
                self._send_cmd("close", timeout=5.0)
            except Exception:
                self._running = False

    def get_snapshot(self) -> dict:
        """현재 UI 렌더링에 필요한 최신 상태 스냅샷 반환."""
        with self._lock:
            items_copy = list(self._candidates.values())
            events_copy = list(self._events)
            baseline_copy = set(self._baseline_keys)
            logs_copy = list(self._logs)
            notices_copy = list(self._notices)

        ranked = self._correlator.evaluate_items(items_copy, events_copy, baseline_copy)
        play_ev_count = sum(
            1 for e in events_copy if e.event_type in ("play", "playing", "loadedmetadata", "loadstart")
        )
        non_seg_count = sum(1 for i in ranked if i.stream_type != StreamType.SEGMENT.value)

        return {
            "state": self._state,
            "paused": self._paused,
            "current_url": self._current_url,
            "tab_count": self._tab_count,
            "screenshot": self._last_screenshot,
            "items": ranked,
            "total_count": len(ranked),
            "main_stream_count": non_seg_count,
            "play_event_count": play_ev_count,
            "baseline_count": len(baseline_copy),
            "drm_detected": self._drm_detected or any(i.is_drm for i in ranked),
            "auth_required": self._auth_required or any(
                i.status == MediaStatus.AUTH_REQUIRED.value for i in ranked
            ),
            "logs": logs_copy,
            "notices": notices_copy,
        }

    # ---------------- 백그라운드 Playwright 전용 스레드 ----------------

    def _worker_loop(self) -> None:
        # 리눅스 컨테이너(Streamlit Cloud)에서 Chromium 구동에 필요한 최소 실행 인자
        # (브라우저 웹 보안·DRM 해제 인자는 포함하지 않음)
        launch_args = [
            "--no-sandbox",
            "--disable-setuid-sandbox",
            "--disable-dev-shm-usage",
            "--disable-gpu",
        ]
        profile_dir = self._get_profile_dir()

        try:
            with sync_playwright() as p:
                try:
                    context: BrowserContext = p.chromium.launch_persistent_context(
                        user_data_dir=profile_dir,
                        headless=True,
                        user_agent=self.user_agent,
                        viewport=self.viewport,
                        device_scale_factor=1,
                        is_mobile=self.use_mobile,
                        has_touch=self.use_mobile,
                        args=launch_args,
                    )
                except Exception as first_err:
                    if self.system_chromium_path:
                        self._log(f"시스템 Chromium으로 전환 ({type(first_err).__name__})")
                        context = p.chromium.launch_persistent_context(
                            user_data_dir=profile_dir,
                            executable_path=self.system_chromium_path,
                            headless=True,
                            user_agent=self.user_agent,
                            viewport=self.viewport,
                            device_scale_factor=1,
                            is_mobile=self.use_mobile,
                            has_touch=self.use_mobile,
                            args=launch_args,
                        )
                    else:
                        raise

                context.add_init_script(OBSERVER_INIT_SCRIPT)
                attached_pages: Set[int] = set()
                active_page_box: Dict[str, Page] = {}

                # DOM 재생 이벤트 및 클릭 이벤트 수신 바인딩
                def on_dom_event(source: dict, payload: dict) -> None:
                    if self._paused:
                        return
                    try:
                        frame = source.get("frame")
                        pg = source.get("page")
                        f_url = (frame.url if frame else "") or payload.get("frame_url", "")
                        is_iframe = bool(frame and pg and frame != pg.main_frame)

                        ev = PlaybackEvent(
                            event_type=str(payload.get("event_type", "")),
                            timestamp=time.time(),
                            frame_url=f_url,
                            is_iframe=is_iframe,
                            video_src=str(payload.get("video_src", "")),
                            video_current_src=str(payload.get("video_current_src", "")),
                            width=int(payload.get("width", 0) or 0),
                            height=int(payload.get("height", 0) or 0),
                            element_hint=str(payload.get("element_hint", "")),
                            autoplay_attr=bool(payload.get("autoplay_attr", False)),
                            muted_attr=bool(payload.get("muted_attr", False)),
                        )
                        with self._lock:
                            self._events.append(ev)

                        if ev.event_type == "click":
                            self._log(f"[사용자 클릭] {ev.element_hint or '요소'} ({'iframe' if is_iframe else '메인'})")
                        elif ev.event_type in ("play", "playing", "loadedmetadata", "loadstart", "waiting"):
                            self._state = DetectionState.PLAY_DETECTED.value
                            res_txt = f"{ev.width}x{ev.height}" if ev.width and ev.height else "해상도 대기"
                            self._log(
                                f"[재생 이벤트: {ev.event_type}] {res_txt} | {'iframe' if is_iframe else '메인'}"
                            )

                            for src_candidate in (ev.video_current_src, ev.video_src):
                                if not src_candidate:
                                    continue
                                if is_blob_url(src_candidate):
                                    self._register_item(
                                        MediaItem(
                                            url=src_candidate,
                                            format="Blob",
                                            resolution=f"{ev.width}x{ev.height}" if ev.width and ev.height else "확인 불가",
                                            stream_type=StreamType.BLOB.value,
                                            status=MediaStatus.BLOB_REF.value,
                                            source=f"Video {ev.event_type} (Blob)",
                                            frame_url=f_url,
                                            is_iframe=is_iframe,
                                            is_post_play=True,
                                            is_blob=True,
                                            session_id=self._session_counter,
                                        )
                                    )
                                else:
                                    ok, fmt, stype, certain = classify_media(src_candidate)
                                    if ok:
                                        self._register_item(
                                            MediaItem(
                                                url=src_candidate,
                                                format=fmt,
                                                resolution=f"{ev.width}x{ev.height}" if ev.width and ev.height else "확인 불가",
                                                stream_type=stype,
                                                status=MediaStatus.CONFIRMED.value if certain else MediaStatus.CHECK_NEEDED.value,
                                                source=f"Video {ev.event_type}",
                                                frame_url=f_url,
                                                is_iframe=is_iframe,
                                                is_post_play=True,
                                                referer=f_url,
                                                session_id=self._session_counter,
                                            )
                                        )
                    except Exception:
                        pass

                context.expose_binding("__uvsdReportEvent", on_dom_event)

                def attach_page(pg: Page) -> None:
                    if id(pg) in attached_pages:
                        return
                    attached_pages.add(id(pg))

                    # 1) CDP 네트워크 감시
                    try:
                        cdp = context.new_cdp_session(pg)
                        cdp.send("Network.enable")

                        def on_cdp_response(params: dict) -> None:
                            if self._paused:
                                return
                            try:
                                resp = params.get("response", {})
                                url = resp.get("url", "")
                                mime = resp.get("mimeType", "")
                                status = resp.get("status")
                                rtype = params.get("type", "")

                                if is_drm_license_request(url):
                                    self._drm_detected = True
                                    self._log(f"[DRM 감지] 라이선스 통신 확인: {mask_sensitive_url(url)}")
                                    self._add_notice(
                                        "DRM 보호 스트림이 감지되었습니다. DRM 우회/복호화는 수행하지 않으며 URL만으로 단독 재생할 수 없습니다."
                                    )
                                    return

                                ok, fmt, stype, certain = classify_media(url, mime, rtype)
                                if ok:
                                    if self._state != DetectionState.PLAY_DETECTED.value:
                                        self._state = DetectionState.ANALYZING.value
                                    self._register_item(
                                        MediaItem(
                                            url=url,
                                            format=fmt,
                                            mime_type=mime or "확인 불가",
                                            stream_type=stype,
                                            status=(
                                                MediaStatus.CONFIRMED.value
                                                if (status in (200, 206) and certain)
                                                else MediaStatus.CHECK_NEEDED.value
                                            ),
                                            source="CDP Network",
                                            frame_url=pg.url,
                                            is_post_play=self._waiting_for_play,
                                            http_status=status,
                                            referer=pg.url,
                                            session_id=self._session_counter,
                                        )
                                    )
                            except Exception:
                                pass

                        cdp.on("Network.responseReceived", on_cdp_response)
                    except Exception:
                        pass

                    # 2) Playwright 응답 감시 (Fetch/XHR, JSON API, 매니페스트 본문, iframe 프레임 정보)
                    def on_response(response: Response) -> None:
                        if self._paused:
                            return
                        try:
                            url = response.url
                            status = response.status
                            headers = response.headers
                            ct = (headers.get("content-type") or "").split(";")[0].strip().lower()
                            rtype = response.request.resource_type
                            req_frame = response.request.frame
                            f_url = req_frame.url if req_frame else pg.url
                            is_iframe = bool(req_frame and req_frame != pg.main_frame)
                            referer = response.request.headers.get("referer", f_url)

                            if is_drm_license_request(url):
                                self._drm_detected = True
                                self._log(f"[DRM 감지] 라이선스 요청: {mask_sensitive_url(url)}")
                                return

                            if status in (401, 403) and rtype in ("media", "xhr", "fetch"):
                                self._auth_required = True

                            ok, fmt, stype, certain = classify_media(url, ct, rtype)
                            if ok:
                                if self._state != DetectionState.PLAY_DETECTED.value:
                                    self._state = DetectionState.ANALYZING.value
                                saved = self._register_item(
                                    MediaItem(
                                        url=url,
                                        format=fmt,
                                        mime_type=ct or "확인 불가",
                                        stream_type=stype,
                                        status=(
                                            MediaStatus.CONFIRMED.value
                                            if (status in (200, 206) and certain)
                                            else (
                                                MediaStatus.AUTH_REQUIRED.value
                                                if status in (401, 403)
                                                else MediaStatus.CHECK_NEEDED.value
                                            )
                                        ),
                                        source=f"Network/{rtype}",
                                        frame_url=f_url,
                                        is_iframe=is_iframe,
                                        is_post_play=self._waiting_for_play,
                                        http_status=status,
                                        referer=referer,
                                        session_id=self._session_counter,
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
                                        for found in extract_media_urls_from_text(body, url):
                                            m_ok, m_fmt, m_stype, _ = classify_media(found)
                                            if m_ok:
                                                self._register_item(
                                                    MediaItem(
                                                        url=found,
                                                        format=m_fmt,
                                                        stream_type=m_stype,
                                                        status=MediaStatus.CHECK_NEEDED.value,
                                                        source="JSON/API 응답",
                                                        frame_url=f_url,
                                                        is_iframe=is_iframe,
                                                        is_post_play=self._waiting_for_play,
                                                        referer=referer,
                                                        session_id=self._session_counter,
                                                    )
                                                )
                                except Exception:
                                    pass
                        except Exception:
                            pass

                    pg.on("response", on_response)

                def on_new_page(new_pg: Page) -> None:
                    attach_page(new_pg)
                    self._tab_count = len(context.pages)
                    self._log(f"[새 탭 감지] 총 {self._tab_count}개 탭 열림")

                context.on("page", on_new_page)

                first_page = context.pages[0] if context.pages else context.new_page()
                attach_page(first_page)
                active_page_box["page"] = first_page

                self._running = True
                self._ready_event.set()
                self._log(f"영구 브라우저 세션('{self.session_name}') 준비 완료")

                while self._running:
                    page = active_page_box["page"]
                    if page.is_closed() and context.pages:
                        page = context.pages[-1]
                        active_page_box["page"] = page
                    self._tab_count = len(context.pages)

                    try:
                        action, kwargs, res_
