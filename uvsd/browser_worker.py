"""Playwright + CDP + HTML5 재생 이벤트 기반 실시간 감시 워커(QThread)."""

from __future__ import annotations

import os
import queue
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from playwright.sync_api import BrowserContext, Page, Response, sync_playwright
from PySide6.QtCore import QThread, Signal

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

# 모든 프레임(메인 + iframe)에 주입되는 읽기 전용 이벤트 관찰 스크립트
# 웹사이트/브라우저의 보안 기능이나 DRM을 변경·우회하지 않음.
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

    // 1) 사용자 클릭 시점 기록 (임의 클릭 대체 없음, 관찰 전용)
    document.addEventListener('click', (ev) => {
        report({
            event_type: 'click',
            element_hint: describeEl(ev.target),
            frame_url: location.href
        });
    }, true);

    // 2) HTML5 <video> 핵심 재생 이벤트 기록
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


class BrowserDetectionWorker(QThread):
    """
    Playwright 실제 Chromium 컨텍스트를 전담 스레드에서 실행하고,
    사용자가 직접 브라우저에서 영상을 선택·재생할 때 발생하는
    DOM 이벤트와 CDP 네트워크 이벤트를 실시간 분석해 GUI로 전달한다.
    """

    state_changed = Signal(str)
    log_emitted = Signal(str)
    items_updated = Signal(list)
    notice_emitted = Signal(str)
    error_occurred = Signal(str)
    session_closed = Signal()

    def __init__(
        self,
        target_url: str,
        session_name: str = "default",
        use_ffprobe: bool = True,
        browser_bounds: Tuple[int, int, int, int] = (0, 0, 960, 820),
    ) -> None:
        super().__init__()
        self.target_url = target_url
        self.session_name = session_name
        self.use_ffprobe = use_ffprobe
        self.browser_bounds = browser_bounds

        self._cmd_queue: queue.Queue[Tuple[str, dict]] = queue.Queue()
        self._lock = threading.Lock()
        self._running = True
        self._paused = False
        self._waiting_for_play = False
        self._session_counter = 1

        self._candidates: Dict[str, MediaItem] = {}
        self._captured_bodies: Dict[str, str] = {}
        self._baseline_keys: Set[str] = set()
        self._events: List[PlaybackEvent] = []
        self._drm_detected = False
        self._correlator = StreamCorrelator()

    # ---------------- GUI에서 호출하는 제어 명령 ----------------

    def navigate(self, url: str) -> None:
        self._cmd_queue.put(("navigate", {"url": url}))

    def start_play_watch(self) -> None:
        """현재까지 수집된 요청을 재생 전 기준선(baseline)으로 고정하고 사용자 재생 대기 진입."""
        self._cmd_queue.put(("wait_play", {}))

    def set_paused(self, paused: bool) -> None:
        self._cmd_queue.put(("pause", {"paused": paused}))

    def verify_and_analyze_now(self) -> None:
        """현재까지 수집된 후보를 검증하고 연관성 분석을 즉시 실행."""
        self._cmd_queue.put(("verify_now", {}))

    def clear_results(self) -> None:
        self._cmd_queue.put(("clear", {}))

    def stop_worker(self) -> None:
        self._running = False
        self._cmd_queue.put(("stop", {}))

    # ---------------- 내부 헬퍼 ----------------

    def _emit_log(self, msg: str) -> None:
        ts = datetime.now().strftime("%H:%M:%S")
        self.log_emitted.emit(f"[{ts}] {msg}")

    def _register_item(self, item: MediaItem) -> MediaItem:
        key = item.normalized_key()
        with self._lock:
            if key in self._candidates:
                self._candidates[key].merge_from(item)
                saved = self._candidates[key]
            else:
                self._candidates[key] = item
                saved = item
                self._emit_log(
                    f"[탐지] ({item.format} | {item.source}) {mask_sensitive_url(item.url)}"
                )
        return saved

    def _publish_ranked_items(self) -> None:
        with self._lock:
            items_list = list(self._candidates.values())
            events_copy = list(self._events)
            baseline_copy = set(self._baseline_keys)
        ranked = self._correlator.evaluate_items(items_list, events_copy, baseline_copy)
        self.items_updated.emit(ranked)

    def _get_profile_dir(self) -> str:
        safe_name = "".join(c for c in self.session_name if c.isalnum() or c in ("_", "-")) or "default"
        profile_root = Path(os.path.abspath(".uvsd_profiles")) / safe_name
        profile_root.mkdir(parents=True, exist_ok=True)
        return str(profile_root)

    # ---------------- 메인 QThread 실행 루프 ----------------

    def run(self) -> None:
        if not is_valid_http_url(self.target_url):
            self.error_occurred.emit("올바른 HTTP/HTTPS 웹페이지 주소를 입력해 주세요.")
            self.session_closed.emit()
            return

        x, y, w, h = self.browser_bounds
        profile_dir = self._get_profile_dir()
        self.state_changed.emit(DetectionState.LOADING.value)
        self._emit_log(f"영구 브라우저 세션 시작: '{self.session_name}' ({profile_dir})")

        try:
            with sync_playwright() as p:
                # 사용자의 정상 로그인 세션을 유지하기 위해 persistent context 사용
                # 보안 기능(sandbox, web-security 등)은 절대 비활성화하지 않음
                context: BrowserContext = p.chromium.launch_persistent_context(
                    user_data_dir=profile_dir,
                    headless=False,
                    viewport=None,
                    args=[
                        f"--window-position={x},{y}",
                        f"--window-size={w},{h}",
                    ],
                )

                context.add_init_script(OBSERVER_INIT_SCRIPT)
                attached_pages: Set[int] = set()

                # DOM 재생 이벤트 수신 바인딩
                def on_dom_event(source: dict, payload: dict) -> None:
                    if self._paused:
                        return
                    try:
                        frame = source.get("frame")
                        page_obj = source.get("page")
                        frame_url = (frame.url if frame else "") or payload.get("frame_url", "")
                        is_iframe = bool(frame and page_obj and frame != page_obj.main_frame)

                        ev = PlaybackEvent(
                            event_type=str(payload.get("event_type", "")),
                            timestamp=time.time(),
                            frame_url=frame_url,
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
                            self._emit_log(f"[사용자 클릭] {ev.element_hint or '요소'} ({'iframe' if is_iframe else '메인'})")
                        elif ev.event_type in ("play", "playing", "loadedmetadata", "loadstart", "waiting"):
                            self.state_changed.emit(DetectionState.PLAY_DETECTED.value)
                            res_info = f"{ev.width}x{ev.height}" if ev.width and ev.height else "해상도 대기"
                            self._emit_log(
                                f"[재생 이벤트: {ev.event_type}] {res_info} | {'iframe' if is_iframe else '메인 프레임'}"
                            )

                            # video.currentSrc / src 확인 (Blob 포함)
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
                                            frame_url=frame_url,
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
                                                frame_url=frame_url,
                                                is_iframe=is_iframe,
                                                is_post_play=True,
                                                referer=frame_url,
                                                session_id=self._session_counter,
                                            )
                                        )
                            self._publish_ranked_items()
                    except Exception:
                        pass

                context.expose_binding("__uvsdReportEvent", on_dom_event)

                def attach_page(pg: Page) -> None:
                    if id(pg) in attached_pages:
                        return
                    attached_pages.add(id(pg))

                    # 1) CDP 네트워크 이벤트 연결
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
                                    self._emit_log(f"[DRM 감지] 라이선스 통신 확인: {mask_sensitive_url(url)}")
                                    self.notice_emitted.emit(
                                        "DRM 보호 스트림이 감지되었습니다. DRM 우회/복호화 기능은 제공되지 않으며 URL만으로 단독 재생할 수 없습니다."
                                    )
                                    return

                                ok, fmt, stype, certain = classify_media(url, mime, rtype)
                                if ok:
                                    self.state_changed.emit(DetectionState.ANALYZING.value)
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

                    # 2) Playwright 응답 감시 (리다이렉트, Fetch/XHR, JSON API, M3U8/MPD 본문)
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
                                self._emit_log(f"[DRM 감지] 라이선스 요청: {mask_sensitive_url(url)}")
                                return

                            ok, fmt, stype, certain = classify_media(url, ct, rtype)
                            if ok:
                                self.state_changed.emit(DetectionState.ANALYZING.value)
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
                                        body_text = response.text()
                                        if body_text and len(body_text) <= 2 * 1024 * 1024:
                                            with self._lock:
                                                self._captured_bodies[saved.normalized_key()] = body_text
                                    except Exception:
                                        pass
                                self._publish_ranked_items()
                                return

                            # JSON / API 응답 내부 미디어 URL 패턴 추출
                            if rtype in ("xhr", "fetch") and status == 200 and ("json" in ct or ct == "text/plain"):
                                try:
                                    body_text = response.text()
                                    if body_text and len(body_text) <= 512 * 1024:
                                        for found in extract_media_urls_from_text(body_text, url):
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

                context.on("page", attach_page)

                page = context.pages[0] if context.pages else context.new_page()
                attach_page(page)

                # 초기 페이지 이동
                self._navigate_and_scan(page, self.target_url)

                # 실시간 감시 및 명령 처리 루프
                last_dom_scan = time.time()
                while self._running:
                    if not context.pages:
                        self._emit_log("사용자가 브라우저 창을 닫았습니다.")
                        break

                    active_page = context.pages[-1]
                    try:
                        cmd, payload = self._cmd_queue.get(timeout=0.12)
                    except queue.Empty:
                        try:
                            if not active_page.is_closed():
                                active_page.wait_for_timeout(120)
                                # 2.5초마다 동적 DOM / iframe 변경 스캔 (일시 정지 아닐 때)
                                if not self._paused and (time.time() - last_dom_scan >= 2.5):
                                    self._scan_frames_with_bs4(active_page)
                                    last_dom_scan = time.time()
                        except Exception:
                            pass
                        continue

                    if cmd == "stop":
                        self._running = False
                        break

                    elif cmd == "navigate":
                        new_url = payload["url"]
                        if is_valid_http_url(new_url):
                            self._clear_state(increment_session=True)
                            self._navigate_and_scan(active_page, new_url)

                    elif cmd == "wait_play":
                        with self._lock:
                            self._baseline_keys = set(self._candidates.keys())
                        self._waiting_for_play = True
                        self._paused = False
                        self.state_changed.emit(DetectionState.WAITING_PLAY.value)
                        self._emit_log(
                            f"재생 전 기준선({len(self._baseline_keys)}건) 저장 완료. "
                            "브라우저에서 원하는 영상의 재생 버튼을 직접 클릭하세요."
                        )

                    elif cmd == "pause":
                        self._paused = bool(payload["paused"])
                        if self._paused:
                            self.state_changed.emit(DetectionState.PAUSED.value)
                            self._emit_log("탐지가 일시 정지되었습니다.")
                        else:
                            self.state_changed.emit(DetectionState.WAITING_PLAY.value)
                            self._emit_log("탐지를 재개합니다.")

                    elif cmd == "clear":
                        self._clear_state(increment_session=True)
                        self.items_updated.emit([])
                        self._emit_log("탐지 결과를 초기화했습니다. (새 탐지 세션 시작)")

                    elif cmd == "verify_now":
                        self._run_full_verification(context, active_page)

                try:
                    context.close()
                except Exception:
                    pass

        except Exception as exc:
            self.error_occurred.emit(f"브라우저 탐지 엔진 오류: {exc}")
            self._emit_log(f"[오류] {exc}")
        finally:
            self.state_changed.emit(DetectionState.STOPPED.value)
            self.session_closed.emit()

    def _clear_state(self, increment_session: bool = False) -> None:
        with self._lock:
            self._candidates.clear()
            self._captured_bodies.clear()
            self._baseline_keys.clear()
            self._events.clear()
            self._drm_detected = False
            if increment_session:
                self._session_counter += 1

    def _navigate_and_scan(self, page: Page, url: str) -> None:
        self.state_changed.emit(DetectionState.LOADING.value)
        self._emit_log(f"웹페이지 접속 중: {mask_sensitive_url(url)}")
        try:
            resp = page.goto(url, wait_until="domcontentloaded", timeout=30000)
            if resp and resp.status in (401, 403):
                self.notice_emitted.emit(
                    "접근 권한 또는 로그인이 필요한 페이지입니다. 열린 브라우저에서 정상 로그인 후 진행하세요."
                )
        except Exception as nav_err:
            self._emit_log(f"페이지 초기 로딩 경고 (감시 계속): {nav_err}")

        try:
            page.wait_for_timeout(1800)
        except Exception:
            pass

        self._scan_frames_with_bs4(page)
        with self._lock:
            self._baseline_keys = set(self._candidates.keys())
        self._waiting_for_play = True
        self.state_changed.emit(DetectionState.CONNECTED.value)
        self.state_changed.emit(DetectionState.WAITING_PLAY.value)
        self._emit_log(
            f"브라우저 접속 완료 (초기 기준선 {len(self._baseline_keys)}건). "
            "브라우저에서 직접 원하는 영상을 클릭하여 재생하세요."
        )
        self._publish_ranked_items()

    def _scan_frames_with_bs4(self, page: Page) -> None:
        """모든 프레임(메인 + iframe)의 HTML을 BeautifulSoup으로 분석."""
        for frame in page.frames:
            try:
                f_url = frame.url or page.url
                if not f_url.startswith(("http://", "https://")):
                    continue
                is_iframe = frame != page.main_frame
                html = frame.content()
                if not html or len(html) > 2 * 1024 * 1024:
                    continue

                scan = analyze_html_document(html, f_url)
                prefix = "iframe " if is_iframe else ""

                for entry in scan.media_entries:
                    if entry.is_blob:
                        self._register_item(
                            MediaItem(
                                url=entry.url,
                                format="Blob",
                                stream_type=StreamType.BLOB.value,
                                status=MediaStatus.BLOB_REF.value,
                                source=f"{prefix}{entry.tag_source}",
                                frame_url=f_url,
                                is_iframe=is_iframe,
                                is_post_play=self._waiting_for_play,
                                is_blob=True,
                                session_id=self._session_counter,
                            )
                        )
                    else:
                        ok, fmt, stype, certain = classify_media(entry.url, entry.mime_hint)
                        if ok:
                            self._register_item(
                                MediaItem(
                                    url=entry.url,
                                    format=fmt,
                                    mime_type=entry.mime_hint or "확인 불가",
                                    stream_type=stype,
                                    status=MediaStatus.CONFIRMED.value if certain else MediaStatus.CHECK_NEEDED.value,
                                    source=f"{prefix}{entry.tag_source}",
                                    frame_url=f_url,
                                    is_iframe=is_iframe,
                                    is_post_play=self._waiting_for_play,
                                    referer=f_url,
                                    session_id=self._session_counter,
                                    note="autoplay 속성 감지" if entry.is_autoplay else "",
                                )
                            )
            except Exception:
                continue

    def _run_full_verification(self, context: BrowserContext, page: Page) -> None:
        """활성 브라우저 쿠키를 활용해 후보 URL 검증, M3U8/MPD 화질 파싱 및 최종 순위 산출."""
        self.state_changed.emit(DetectionState.ANALYZING.value)
        self._scan_frames_with_bs4(page)

        try:
            cookies = context.cookies()
        except Exception:
            cookies = []

        with self._lock:
            items_copy = [MediaItem(**vars(it)) for it in self._candidates.values()]
            bodies_copy = dict(self._captured_bodies)
            events_copy = list(self._events)
            baseline_copy = set(self._baseline_keys)

        self._emit_log(f"검증 시작: 후보 {len(items_copy)}건의 HTTP 응답·MIME·M3U8/MPD·해상도 확인 중...")

        verifier = URLVerifier(
            cookies=cookies,
            use_ffprobe=self.use_ffprobe,
            log_fn=self._emit_log,
        )

        verified_map: Dict[str, MediaItem] = {}
        for item in items_copy:
            body = bodies_copy.get(item.normalized_key())
            variants = verifier.verify(item, captured_body=body)

            final_key = item.normalized_key()
            if final_key in verified_map:
                verified_map[final_key].merge_from(item)
            else:
                verified_map[final_key] = item

            for v in variants:
                v_key = v.normalized_key()
                if v_key not in verified_map:
                    verified_map[v_key] = v

        ranked = self._correlator.evaluate_items(list(verified_map.values()), events_copy, baseline_copy)

        with self._lock:
            self._candidates = {it.normalized_key(): it for it in ranked}

        self.items_updated.emit(ranked)

        if any(it.is_drm for it in ranked) or self._drm_detected:
            self.notice_emitted.emit(
                "DRM 보호 스트림이 포함되어 있습니다. DRM 보호 콘텐츠는 URL만으로 재생할 수 없습니다."
            )

        if ranked:
            self.state_changed.emit(DetectionState.COMPLETED.value)
            self._emit_log(f"검증 완료: 총 {len(ranked)}건 정리됨 (사용자 선택 영상 우선 정렬)")
        else:
            self.state_changed.emit(DetectionState.WAITING_PLAY.value)
            self._emit_log("확인된 미디어 URL이 없습니다. 브라우저에서 영상을 재생한 뒤 다시 확인하세요.")
