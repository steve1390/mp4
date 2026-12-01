"""Streamlit Cloud 원격 인터랙티브 브라우저(Playwright + CDP) 실시간 미디어 탐지 엔진."""

from __future__ import annotations

import os
import queue
import shutil
import subprocess
import sys
import threading
import time
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin

from playwright.sync_api import BrowserContext, Page, Response, sync_playwright

from detector.models import DetectionSummary, MediaItem, MediaStatus, StreamType
from detector.parser import (
    classify_media,
    extract_media_urls_from_text,
    is_drm_license_request,
)
from detector.sanitizer import is_valid_http_url, mask_sensitive_url
from detector.verifier import URLVerifier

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

PLAY_BUTTON_SELECTORS = [
    ".vjs-big-play-button",
    ".plyr__control--overlaid",
    ".jw-icon-display",
    ".ytp-large-play-button",
    "button[aria-label*='play' i]",
    "button[aria-label*='재생']",
    "button[title*='play' i]",
    "button[title*='재생']",
    "[class*='play-btn' i]",
    "[class*='play_btn' i]",
    "[class*='playButton' i]",
    "video",
]


def ensure_browser_installed() -> Optional[str]:
    """Streamlit Cloud 환경에서 Chromium 실행 경로를 확보."""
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


class InteractiveBrowserSession:
    """
    단일 전용 스레드에서 Playwright 브라우저를 유지하면서
    사용자의 클릭·입력·스크롤·재생 조작과 실시간 네트워크 캡처를 수행하는 세션 클래스.
    """

    def __init__(
        self,
        system_chromium_path: Optional[str] = None,
        use_mobile: bool = True,
        idle_timeout: int = 600,
    ) -> None:
        self.system_chromium_path = system_chromium_path
        self.use_mobile = use_mobile
        self.idle_timeout = idle_timeout
        self.user_agent = MOBILE_ANDROID_UA if use_mobile else DESKTOP_UA
        # 모바일에서도 터치 정확도를 위해 device_scale_factor=1 고정
        self.viewport = {"width": 430, "height": 760} if use_mobile else {"width": 1024, "height": 640}

        self._cmd_queue: queue.Queue[Tuple[str, dict, queue.Queue]] = queue.Queue()
        self._lock = threading.Lock()
        self._running = False
        self._ready_event = threading.Event()
        self._startup_error: Optional[str] = None
        self._last_activity = time.time()

        # 실시간 탐지 상태
        self._current_url: str = ""
        self._candidates: Dict[str, MediaItem] = {}
        self._captured_bodies: Dict[str, str] = {}
        self._logs: List[str] = []
        self._drm_license_detected = False
        self._auth_hint_detected = False
        self._blob_detected = False
        self._interacted = False
        self._pre_play_count = 0
        self._playback_detected = False
        self._tab_count = 1
        self._last_screenshot: Optional[bytes] = None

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
            if len(self._logs) > 300:
                self._logs = self._logs[-300:]

    def _register_candidate(self, item: MediaItem) -> MediaItem:
        key = item.normalized_key()
        with self._lock:
            if key in self._candidates:
                self._candidates[key].merge_from(item)
                return self._candidates[key]
            self._candidates[key] = item
        self._log(f"[실시간 탐지] ({item.format} | {item.source}) {mask_sensitive_url(item.url)}")
        return item

    def _send_cmd(self, action: str, timeout: float = 35.0, **kwargs: Any) -> Any:
        if not self.is_alive:
            raise RuntimeError("브라우저 세션이 종료되었습니다. 다시 [사이트 열기]를 눌러 주세요.")
        self._last_activity = time.time()
        res_q: queue.Queue = queue.Queue(maxsize=1)
        self._cmd_queue.put((action, kwargs, res_q))
        ok, payload = res_q.get(timeout=timeout)
        if not ok:
            raise RuntimeError(str(payload))
        return payload

    # ---------------- 외부(UI) 호출 메서드 ----------------

    def open_url(self, url: str) -> dict:
        return self._send_cmd("goto", url=url)

    def click_at(self, x: int, y: int) -> dict:
        return self._send_cmd("click", x=x, y=y)

    def type_text(self, text: str, press_enter: bool = False) -> dict:
        return self._send_cmd("type", text=text, press_enter=press_enter)

    def scroll(self, dy: int) -> dict:
        return self._send_cmd("scroll", dy=dy)

    def go_back(self) -> dict:
        return self._send_cmd("back")

    def refresh_view(self, wait_ms: int = 1500) -> dict:
        return self._send_cmd("refresh", wait_ms=wait_ms)

    def trigger_force_play(self) -> dict:
        return self._send_cmd("force_play")

    def switch_latest_tab(self) -> dict:
        return self._send_cmd("switch_tab")

    def close_extra_tabs(self) -> dict:
        return self._send_cmd("close_extra_tabs")

    def close(self) -> None:
        if self.is_alive:
            try:
                self._send_cmd("close", timeout=5.0)
            except Exception:
                self._running = False

    def get_live_stats(self) -> dict:
        with self._lock:
            items = list(self._candidates.values())
            non_seg = [i for i in items if i.stream_type != StreamType.SEGMENT.value]
            return {
                "current_url": self._current_url,
                "total_count": len(items),
                "main_stream_count": len(non_seg),
                "playback_detected": self._playback_detected,
                "drm_detected": self._drm_license_detected or any(i.is_drm for i in items),
                "tab_count": self._tab_count,
                "screenshot": self._last_screenshot,
                "logs": list(self._logs),
            }

    def extract_and_verify(
        self,
        use_ffprobe: bool = True,
        include_variants: bool = True,
    ) -> DetectionSummary:
        """현재까지 포착된 모든 후보 URL을 활성 브라우저 세션 쿠키로 검증하여 최종 결과 생성."""
        snapshot = self._send_cmd("snapshot_for_verify")
        cookies: List[dict] = snapshot["cookies"]
        current_url: str = snapshot["current_url"]
        auth_form: bool = snapshot["has_login_form"]

        with self._lock:
            items_copy = [MediaItem(**vars(item)) for item in self._candidates.values()]
            bodies_copy = dict(self._captured_bodies)
            drm_flag = self._drm_license_detected
            auth_flag = self._auth_hint_detected or (auth_form and not items_copy)
            blob_flag = self._blob_detected
            playback_flag = self._playback_detected
            pre_count = self._pre_play_count

        summary = DetectionSummary(page_url=current_url)
        self._log(f"검증 시작: 포착된 후보 {len(items_copy)}개 URL 유효성 확인 중...")

        verifier = URLVerifier(
            cookies=cookies,
            user_agent=self.user_agent,
            use_ffprobe=use_ffprobe,
            log_fn=self._log,
        )

        verified_map: Dict[str, MediaItem] = {}
        for item in items_copy:
            key = item.normalized_key()
            body = bodies_copy.get(key)
            variants = verifier.verify(item, captured_body=body)

            final_key = item.normalized_key()
            if final_key in verified_map:
                verified_map[final_key].merge_from(item)
            else:
                verified_map[final_key] = item

            if include_variants:
                for v in variants:
                    v_key = v.normalized_key()
                    if v_key not in verified_map:
                        verified_map[v_key] = v

        priority = {
            StreamType.HLS.value: 1,
            StreamType.DASH.value: 2,
            StreamType.PROGRESSIVE.value: 3,
            StreamType.UNKNOWN.value: 4,
            StreamType.SEGMENT.value: 5,
        }
        final_items = sorted(
            verified_map.values(),
            key=lambda x: (
                0 if x.is_master_playlist else 1,
                priority.get(x.stream_type, 9),
                x.format,
            ),
        )

        summary.items = final_items
        summary.playback_detected = playback_flag
        summary.pre_play_count = pre_count
        summary.post_play_count = max(0, len(items_copy) - pre_count)
        summary.has_drm = drm_flag or any(i.is_drm for i in final_items)
        summary.auth_required = auth_flag or any(
            i.status == MediaStatus.AUTH_REQUIRED.value for i in final_items
        )
        summary.network_error_count = sum(
            1 for i in final_items if i.status in (MediaStatus.NETWORK_ERROR.value, MediaStatus.EXPIRED.value)
        )
        summary.screenshot_bytes = self._last_screenshot

        self._build_notices(summary, blob_flag)
        with self._lock:
            summary.logs = list(self._logs)
        return summary

    # ---------------- 백그라운드 Playwright 전용 스레드 ----------------

    def _worker_loop(self) -> None:
        launch_args = [
            "--no-sandbox",
            "--disable-setuid-sandbox",
            "--disable-dev-shm-usage",
            "--disable-gpu",
            "--disable-blink-features=AutomationControlled",
            "--autoplay-policy=no-user-gesture-required",
        ]

        try:
            with sync_playwright() as p:
                try:
                    browser = p.chromium.launch(headless=True, args=launch_args)
                except Exception as first_err:
                    if self.system_chromium_path:
                        self._log(f"시스템 Chromium으로 전환 ({type(first_err).__name__})")
                        browser = p.chromium.launch(
                            headless=True,
                            executable_path=self.system_chromium_path,
                            args=launch_args,
                        )
                    else:
                        raise

                context: BrowserContext = browser.new_context(
                    user_agent=self.user_agent,
                    viewport=self.viewport,
                    device_scale_factor=1,
                    is_mobile=self.use_mobile,
                    has_touch=self.use_mobile,
                )
                context.add_init_script(
                    """
                    window.__mediaPlayStarted = false;
                    document.addEventListener('play', () => {
                        window.__mediaPlayStarted = true;
                    }, true);
                    """
                )

                active_page_box: Dict[str, Page] = {}
                attached_pages = set()

                def attach_listeners(target_page: Page) -> None:
                    if id(target_page) in attached_pages:
                        return
                    attached_pages.add(id(target_page))

                    # 1) CDP 네트워크 감시
                    try:
                        cdp = context.new_cdp_session(target_page)
                        cdp.send("Network.enable")

                        def on_cdp_resp(params: dict) -> None:
                            try:
                                resp = params.get("response", {})
                                url = resp.get("url", "")
                                mime = resp.get("mimeType", "")
                                status = resp.get("status")
                                rtype = params.get("type", "")

                                if is_drm_license_request(url):
                                    self._drm_license_detected = True
                                    self._log(f"[DRM 감지] 라이선스 요청: {mask_sensitive_url(url)}")
                                    return

                                ok, fmt, stype = classify_media(url, mime, rtype)
                                if ok:
                                    self._register_candidate(
                                        MediaItem(
                                            url=url,
                                            format=fmt,
                                            mime_type=mime or "확인 불가",
                                            stream_type=stype,
                                            status=(
                                                MediaStatus.OK.value
                                                if status in (200, 206)
                                                else MediaStatus.CHECK_NEEDED.value
                                            ),
                                            source="CDP" + (" (재생 후)" if self._interacted else " (초기)"),
                                            http_status=status,
                                            detected_after_play=self._interacted,
                                            referer=self._current_url or target_page.url,
                                        )
                                    )
                            except Exception:
                                pass

                        cdp.on("Network.responseReceived", on_cdp_resp)
                    except Exception:
                        pass

                    # 2) Playwright 응답 감시 (매니페스트 본문 + JSON API 내부 URL 추출)
                    def on_response(response: Response) -> None:
                        try:
                            url = response.url
                            status = response.status
                            headers = response.headers
                            ct = (headers.get("content-type") or "").split(";")[0].strip().lower()
                            rtype = response.request.resource_type
                            referer = response.request.headers.get("referer", self._current_url or target_page.url)

                            if is_drm_license_request(url):
                                self._drm_license_detected = True
                                self._log(f"[DRM 감지] 라이선스 통신: {mask_sensitive_url(url)}")
                                return

                            if status in (401, 403) and rtype in ("media", "xhr", "fetch"):
                                self._auth_hint_detected = True

                            ok, fmt, stype = classify_media(url, ct, rtype)
                            if ok:
                                saved = self._register_candidate(
                                    MediaItem(
                                        url=url,
                                        format=fmt,
                                        mime_type=ct or "확인 불가",
                                        stream_type=stype,
                                        status=(
                                            MediaStatus.OK.value
                                            if status in (200, 206)
                                            else (
                                                MediaStatus.AUTH_REQUIRED.value
                                                if status in (401, 403)
                                                else MediaStatus.CHECK_NEEDED.value
                                            )
                                        ),
                                        source=f"Net/{rtype}" + (" (재생 후)" if self._interacted else " (초기)"),
                                        http_status=status,
                                        detected_after_play=self._interacted,
                                        referer=referer,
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
                                return

                            if rtype in ("xhr", "fetch") and status == 200 and ("json" in ct or ct == "text/plain"):
                                try:
                                    body_text = response.text()
                                    if body_text and len(body_text) <= 512 * 1024:
                                        for found_url in extract_media_urls_from_text(body_text, url):
                                            m_ok, m_fmt, m_stype = classify_media(found_url)
                                            if m_ok:
                                                self._register_candidate(
                                                    MediaItem(
                                                        url=found_url,
                                                        format=m_fmt,
                                                        stream_type=m_stype,
                                                        source="JSON/API" + (" (재생 후)" if self._interacted else ""),
                                                        detected_after_play=self._interacted,
                                                        referer=referer,
                                                    )
                                                )
                                except Exception:
                                    pass
                        except Exception:
                            pass

                    target_page.on("response", on_response)

                def on_new_page(new_p: Page) -> None:
                    attach_listeners(new_p)
                    self._tab_count = len(context.pages)
                    self._log(f"[새 탭 감지] 총 {self._tab_count}개 탭 열림 (필요 시 '새 탭 전환' 버튼 사용)")

                context.on("page", on_new_page)

                first_page = context.new_page()
                attach_listeners(first_page)
                active_page_box["page"] = first_page

                self._running = True
                self._ready_event.set()
                self._log("원격 브라우저 세션이 준비되었습니다.")

                while self._running:
                    page = active_page_box["page"]
                    if page.is_closed() and context.pages:
                        page = context.pages[-1]
                        active_page_box["page"] = page

                    self._tab_count = len(context.pages)

                    try:
                        action, kwargs, res_q = self._cmd_queue.get(timeout=0.15)
                    except queue.Empty:
                        # 대기 중에도 네트워크 이벤트를 계속 펌핑하여 실시간 재생 스트림 수집
                        try:
                            if not page.is_closed():
                                page.wait_for_timeout(120)
                        except Exception:
                            pass
                        if time.time() - self._last_activity > self.idle_timeout:
                            self._log("장시간 미사용으로 원격 브라우저 세션을 자동 종료했습니다.")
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

                            # 새 URL 이동 시 기존 수집 목록 초기화
                            with self._lock:
                                self._candidates.clear()
                                self._captured_bodies.clear()
                                self._drm_license_detected = False
                                self._auth_hint_detected = False
                                self._blob_detected = False
                                self._interacted = False
                                self._pre_play_count = 0
                                self._playback_detected = False
                                self._current_url = url

                            self._log(f"사이트 이동 중: {mask_sensitive_url(url)}")
                            try:
                                resp = page.goto(url, wait_until="domcontentloaded", timeout=30000)
                                if resp and resp.status in (401, 403):
                                    self._auth_hint_detected = True
                            except Exception as nav_err:
                                self._log(f"페이지 로드 지연/경고: {nav_err}")

                            page.wait_for_timeout(2000)
                            self._current_url = page.url or url
                            self._scan_all_frames(page)
                            with self._lock:
                                self._pre_play_count = len(self._candidates)
                            self._playback_detected = self._check_playback_state(page)
                            self._capture_screenshot(page)
                            res_q.put((True, self.get_live_stats()))

                        elif action == "click":
                            x, y = int(kwargs["x"]), int(kwargs["y"])
                            self._interacted = True
                            self._log(f"화면 클릭 실행: ({x}, {y})")
                            page.mouse.click(x, y)
                            # 클릭 후 동영상 스트림이 요청될 시간을 확보
                            page.wait_for_timeout(2200)
                            self._current_url = page.url or self._current_url
                            self._scan_all_frames(page)
                            if self._check_playback_state(page):
                                self._playback_detected = True
                            self._capture_screenshot(page)
                            res_q.put((True, self.get_live_stats()))

                        elif action == "type":
                            text = kwargs["text"]
                            press_enter = bool(kwargs.get("press_enter", False))
                            self._interacted = True
                            page.keyboard.type(text, delay=30)
                            if press_enter:
                                page.keyboard.press("Enter")
                            page.wait_for_timeout(1500)
                            self._current_url = page.url or self._current_url
                            self._scan_all_frames(page)
                            self._capture_screenshot(page)
                            res_q.put((True, self.get_live_stats()))

                        elif action == "scroll":
                            dy = int(kwargs["dy"])
                            page.mouse.wheel(0, dy)
                            page.wait_for_timeout(800)
                            self._scan_all_frames(page)
                            self._capture_screenshot(page)
                            res_q.put((True, self.get_live_stats()))

                        elif action == "back":
                            try:
                                page.go_back(wait_until="domcontentloaded", timeout=10000)
                            except Exception:
                                pass
                            page.wait_for_timeout(1200)
                            self._current_url = page.url or self._current_url
                            self._capture_screenshot(page)
                            res_q.put((True, self.get_live_stats()))

                        elif action == "refresh":
                            wait_ms = int(kwargs.get("wait_ms", 1500))
                            page.wait_for_timeout(wait_ms)
                            self._current_url = page.url or self._current_url
                            self._scan_all_frames(page)
                            if self._check_playback_state(page):
                                self._playback_detected = True
                            self._capture_screenshot(page)
                            res_q.put((True, self.get_live_stats()))

                        elif action == "force_play":
                            self._interacted = True
                            self._log("모든 프레임의 동영상 강제 재생(play)을 시도합니다...")
                            self._trigger_force_play(page)
                            page.wait_for_timeout(2500)
                            self._scan_all_frames(page)
                            if self._check_playback_state(page):
                                self._playback_detected = True
                            self._capture_screenshot(page)
                            res_q.put((True, self.get_live_stats()))

                        elif action == "switch_tab":
                            if len(context.pages) > 1:
                                new_active = context.pages[-1]
                                active_page_box["page"] = new_active
                                new_active.bring_to_front()
                                new_active.wait_for_timeout(1200)
                                self._current_url = new_active.url
                                self._scan_all_frames(new_active)
                                self._capture_screenshot(new_active)
                                self._log(f"최근 탭으로 전환: {mask_sensitive_url(self._current_url)}")
                            res_q.put((True, self.get_live_stats()))

                        elif action == "close_extra_tabs":
                            if len(context.pages) > 1:
                                main_p = context.pages[0]
                                for extra in list(context.pages[1:]):
                                    try:
                                        extra.close()
                                    except Exception:
                                        pass
                                active_page_box["page"] = main_p
                                self._tab_count = len(context.pages)
                                self._current_url = main_p.url
                                self._capture_screenshot(main_p)
                                self._log("추가 팝업 탭을 모두 닫았습니다.")
                            res_q.put((True, self.get_live_stats()))

                        elif action == "snapshot_for_verify":
                            self._scan_all_frames(page)
                            if self._check_playback_state(page):
                                self._playback_detected = True
                            self._capture_screenshot(page)
                            cookies = context.cookies()
                            has_login = self._has_login_form(page)
                            res_q.put((True, {
                                "cookies": cookies,
                                "current_url": page.url or self._current_url,
                                "has_login_form": has_login,
                            }))

                    except Exception as cmd_err:
                        res_q.put((False, cmd_err))

                try:
                    browser.close()
                except Exception:
                    pass

        except Exception as exc:
            self._startup_error = f"원격 브라우저 초기화 실패: {exc}"
        finally:
            self._running = False
            self._ready_event.set()

    # ---------------- 내부 스캔 및 보조 함수 ----------------

    def _capture_screenshot(self, page: Page) -> None:
        try:
            self._last_screenshot = page.screenshot(type="jpeg", quality=78, full_page=False)
        except Exception:
            pass

    def _trigger_force_play(self, page: Page) -> None:
        for frame in page.frames:
            try:
                frame.evaluate(
                    """
                    () => {
                        document.querySelectorAll('video').forEach(v => {
                            try {
                                v.muted = true;
                                const p = v.play();
                                if (p && typeof p.catch === 'function') p.catch(() => {});
                            } catch (e) {}
                        });
                    }
                    """
                )
                for sel in PLAY_BUTTON_SELECTORS:
                    loc = frame.locator(sel).first
                    if loc.count() > 0:
                        try:
                            if loc.is_visible(timeout=300):
                                loc.click(timeout=700, force=True)
                                break
                        except Exception:
                            continue
            except Exception:
                continue

    def _check_playback_state(self, page: Page) -> bool:
        for frame in page.frames:
            try:
                playing = frame.evaluate(
                    """
                    () => {
                        if (window.__mediaPlayStarted) return true;
                        for (const v of document.querySelectorAll('video')) {
                            if (v.currentTime > 0 || (!v.paused && !v.ended && v.readyState >= 2)) {
                                return true;
                            }
                        }
                        return false;
                    }
                    """
                )
                if playing:
                    return True
            except Exception:
                continue
        return False

    def _has_login_form(self, page: Page) -> bool:
        try:
            return bool(page.evaluate("() => document.querySelector('input[type=\"password\"]') !== null"))
        except Exception:
            return False

    def _scan_all_frames(self, page: Page) -> None:
        for frame in page.frames:
            try:
                frame_url = frame.url or self._current_url
                if not frame_url.startswith(("http://", "https://", "about:")):
                    continue
                src_prefix = "iframe " if frame != page.main_frame else ""

                dom_data = frame.evaluate(
                    """
                    () => {
                        const urls = [];
                        let hasBlob = false;
                        document.querySelectorAll('video').forEach(v => {
                            [v.currentSrc, v.getAttribute('src')].forEach(u => {
                                if (!u) return;
                                if (u.startsWith('blob:')) { hasBlob = true; return; }
                                urls.push({
                                    url: u,
                                    tag: 'video',
                                    width: v.videoWidth || 0,
                                    height: v.videoHeight || 0
                                });
                            });
                        });
                        document.querySelectorAll('video source, source').forEach(s => {
                            const u = s.getAttribute('src');
                            if (u && !u.startsWith('blob:')) {
                                urls.push({ url: u, tag: 'source', type: s.getAttribute('type') || '' });
                            }
                        });
                        const perf = (performance.getEntriesByType('resource') || []).map(e => e.name);
                        return { urls, hasBlob, perf };
                    }
                    """
                )

                if dom_data.get("hasBlob"):
                    self._blob_detected = True

                base_url = frame_url if frame_url.startswith(("http://", "https://")) else self._current_url

                for entry in dom_data.get("urls", []):
                    resolved = urljoin(base_url, entry["url"])
                    ok, fmt, stype = classify_media(resolved, entry.get("type", ""))
                    if ok:
                        res = (
                            f"{entry['width']}x{entry['height']}"
                            if entry.get("width") and entry.get("height")
                            else "확인 불가"
                        )
                        self._register_candidate(
                            MediaItem(
                                url=resolved,
                                format=fmt,
                                resolution=res,
                                mime_type=entry.get("type") or "확인 불가",
                                stream_type=stype,
                                source=f"{src_prefix}HTML <{entry['tag']}>",
                                detected_after_play=self._interacted,
                                referer=base_url,
                            )
                        )

                for perf_url in dom_data.get("perf", []):
                    ok, fmt, stype = classify_media(perf_url)
                    if ok:
                        self._register_candidate(
                            MediaItem(
                                url=perf_url,
                                format=fmt,
                                stream_type=stype,
                                source=f"{src_prefix}Performance API",
                                detected_after_play=self._interacted,
                                referer=base_url,
                            )
                        )

                html_text = frame.content()
                if html_text and len(html_text) <= 2 * 1024 * 1024:
                    for found_url in extract_media_urls_from_text(html_text, base_url):
                        ok, fmt, stype = classify_media(found_url)
                        if ok:
                            self._register_candidate(
                                MediaItem(
                                    url=found_url,
                                    format=fmt,
                                    stream_type=stype,
                                    source=f"{src_prefix}HTML/JS",
                                    detected_after_play=self._interacted,
                                    referer=base_url,
                                )
                            )
            except Exception:
                continue

    def _build_notices(self, summary: DetectionSummary, blob_detected: bool) -> None:
        items = summary.items
        has_hls = any(i.stream_type == StreamType.HLS.value for i in items)
        has_dash = any(i.stream_type == StreamType.DASH.value for i in items)
        has_mp4 = any(i.format == "MP4" for i in items)
        has_prog = any(i.stream_type == StreamType.PROGRESSIVE.value for i in items)

        if has_hls:
            summary.notices.append("[HLS 스트림 확인] M3U8 기반 적응형 스트리밍 주소가 탐지되었습니다.")
        if has_dash:
            summary.notices.append("[DASH 스트림 확인] MPD(MPEG-DASH) 매니페스트 주소가 탐지되었습니다.")
        if has_mp4:
            summary.notices.append("[일반 MP4 확인] 직접 재생 가능한 MP4 미디어 주소가 탐지되었습니다.")
        elif has_prog:
            summary.notices.append("[일반 미디어 확인] Progressive 동영상 주소가 탐지되었습니다.")

        if summary.has_drm:
            summary.notices.append(
                "[DRM 보호 스트림 감지] Widevine/PlayReady/FairPlay 등 DRM 보호가 적용되어 있어 "
                "미디어 주소만으로는 단독 재생할 수 없습니다. (DRM 우회 미지원)"
            )

        if summary.auth_required:
            summary.notices.append(
                "[로그인/권한 필요] 인증이 필요한 리소스가 감지되었습니다. "
                "위 원격 브라우저 화면에서 직접 로그인한 뒤 영상을 재생하고 다시 추출해 주세요."
            )

        if summary.network_error_count > 0:
            summary.notices.append(
                f"[네트워크 오류/만료 주의] {summary.network_error_count}개 주소에서 응답 오류 또는 서명 만료가 확인되었습니다."
            )

        if not items:
            summary.notices.append(
                "[탐지 실패] 실제 재생 가능한 미디어 URL을 확인하지 못했습니다. (임의 URL 미생성)"
            )
            if blob_detected:
                summary.notices.append(
                    "[참고] video 태그에 blob: 스트림이 감지되었습니다. 위 화면에서 재생 버튼(▶)을 한 번 더 터치하고 "
                    "[🔄 화면 새로고침] 후 다시 추출해 보세요."
                )

        if not summary.playback_detected:
            summary.notices.append(
                "[재생 미시작 안내] 브라우저에서 영상 재생이 아직 시작되지 않았습니다. "
                "위 원격 화면에서 동영상의 재생 버튼(▶)을 직접 터치한 뒤 다시 추출해 주세요."
            )
