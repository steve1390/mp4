"""Streamlit Cloud(Headless Linux) 최적화 Playwright + CDP 통합 미디어 탐지 엔진."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from datetime import datetime
from typing import Callable, Dict, List, Optional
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

ProgressCallback = Callable[[str], None]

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

# 일반 플레이어의 재생 버튼 탐색용 CSS 셀렉터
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
    """
    Streamlit Cloud 환경에서 Chromium 실행 경로를 확보.
    1) 시스템에 설치된 chromium(packages.txt)이 있으면 경로를 반환하거나,
    2) Playwright 전용 Chromium을 최초 1회 설치한다.
    """
    # Playwright 전용 바이너리 설치 시도 (CDP 호환성 최상)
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

    # fallback 용 시스템 chromium 경로 확인
    for candidate in ("chromium", "chromium-browser", "google-chrome"):
        path = shutil.which(candidate)
        if path and os.path.exists(path):
            return path
    return None


class MediaDetectionEngine:
    """
    HTML/DOM, iframe, Performance API, Playwright 네트워크, CDP,
    재생 전후 네트워크 비교를 통합 실행하는 탐지 엔진.
    """

    def __init__(
        self,
        progress_cb: Optional[ProgressCallback] = None,
        system_chromium_path: Optional[str] = None,
    ) -> None:
        self.progress_cb = progress_cb
        self.system_chromium_path = system_chromium_path

    def analyze(
        self,
        target_url: str,
        use_mobile_ua: bool = False,
        auto_click_play: bool = True,
        wait_seconds: int = 7,
        use_ffprobe: bool = True,
        include_variants: bool = True,
        custom_cookie: str = "",
        custom_referer: str = "",
    ) -> DetectionSummary:
        """지정된 웹페이지를 종합 분석하고 DetectionSummary를 반환."""
        summary = DetectionSummary(page_url=target_url)
        logs: List[str] = []

        def log(msg: str) -> None:
            ts = datetime.now().strftime("%H:%M:%S")
            logs.append(f"[{ts}] {msg}")

        def emit(msg: str) -> None:
            log(msg)
            if self.progress_cb:
                try:
                    self.progress_cb(msg)
                except Exception:
                    pass

        if not is_valid_http_url(target_url):
            summary.error_message = "올바른 HTTP/HTTPS 웹페이지 주소를 입력해 주세요."
            summary.notices.append("잘못된 URL 형식입니다. (예: https://example.com)")
            summary.logs = logs
            return summary

        candidates: Dict[str, MediaItem] = {}
        captured_bodies: Dict[str, str] = {}
        drm_license_detected = False
        auth_hint_detected = False
        blob_detected = False
        play_phase = {"after_play": False}
        browser_cookies: List[dict] = []

        user_agent = MOBILE_ANDROID_UA if use_mobile_ua else DESKTOP_UA
        viewport = {"width": 412, "height": 915} if use_mobile_ua else {"width": 1280, "height": 800}

        # 사용자가 본인 권한 세션 확인을 위해 직접 입력한 헤더(로그 절대 미노출)
        extra_headers: Dict[str, str] = {}
        if custom_cookie.strip():
            extra_headers["Cookie"] = custom_cookie.strip()
            log("사용자 지정 세션 쿠키가 적용되었습니다. (민감정보 마스킹됨)")
        if custom_referer.strip():
            extra_headers["Referer"] = custom_referer.strip()
            log(f"사용자 지정 Referer 적용: {mask_sensitive_url(custom_referer.strip())}")

        def register_candidate(item: MediaItem) -> MediaItem:
            key = item.normalized_key()
            if key in candidates:
                candidates[key].merge_from(item)
                return candidates[key]
            candidates[key] = item
            log(f"[탐지] ({item.format} | {item.source}) {mask_sensitive_url(item.url)}")
            return item

        emit(f"브라우저 엔진 실행 중... (모드: {'모바일' if use_mobile_ua else '데스크탑'})")

        try:
            with sync_playwright() as p:
                launch_args = [
                    "--no-sandbox",
                    "--disable-setuid-sandbox",
                    "--disable-dev-shm-usage",
                    "--disable-gpu",
                    "--disable-blink-features=AutomationControlled",
                    "--autoplay-policy=no-user-gesture-required",
                ]
                try:
                    browser = p.chromium.launch(headless=True, args=launch_args)
                except Exception as first_err:
                    if self.system_chromium_path:
                        log(f"Playwright 기본 바이너리 실패 -> 시스템 Chromium 전환 ({type(first_err).__name__})")
                        browser = p.chromium.launch(
                            headless=True,
                            executable_path=self.system_chromium_path,
                            args=launch_args,
                        )
                    else:
                        raise

                context: BrowserContext = browser.new_context(
                    user_agent=user_agent,
                    viewport=viewport,
                    is_mobile=use_mobile_ua,
                    extra_http_headers=extra_headers if extra_headers else None,
                )

                context.add_init_script(
                    """
                    window.__mediaPlayStarted = false;
                    document.addEventListener('play', () => {
                        window.__mediaPlayStarted = true;
                    }, true);
                    """
                )

                page: Page = context.new_page()

                # 1) Chromium DevTools Protocol(CDP) 네트워크 모니터링
                cdp = context.new_cdp_session(page)
                cdp.send("Network.enable")

                def on_cdp_response(params: dict) -> None:
                    nonlocal drm_license_detected
                    try:
                        resp = params.get("response", {})
                        url = resp.get("url", "")
                        mime = resp.get("mimeType", "")
                        status = resp.get("status")
                        rtype = params.get("type", "")

                        if is_drm_license_request(url):
                            drm_license_detected = True
                            log(f"[DRM 감지] 라이선스 요청: {mask_sensitive_url(url)}")
                            return

                        ok, fmt, stype = classify_media(url, mime, rtype)
                        if ok:
                            register_candidate(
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
                                    source="CDP Network" + (" (재생 후)" if play_phase["after_play"] else " (초기)"),
                                    http_status=status,
                                    detected_after_play=play_phase["after_play"],
                                    referer=custom_referer.strip() or target_url,
                                )
                            )
                    except Exception:
                        pass

                cdp.on("Network.responseReceived", on_cdp_response)

                # 2) Playwright 네트워크 응답 모니터링 (Fetch/XHR, JSON/API, 매니페스트 본문 포함)
                def on_response(response: Response) -> None:
                    nonlocal drm_license_detected, auth_hint_detected
                    try:
                        url = response.url
                        status = response.status
                        headers = response.headers
                        ct = (headers.get("content-type") or "").split(";")[0].strip().lower()
                        rtype = response.request.resource_type
                        referer = response.request.headers.get("referer", custom_referer.strip() or target_url)

                        if is_drm_license_request(url):
                            drm_license_detected = True
                            log(f"[DRM 감지] 라이선스 통신: {mask_sensitive_url(url)}")
                            return

                        if status in (401, 403) and rtype in ("media", "xhr", "fetch"):
                            auth_hint_detected = True

                        ok, fmt, stype = classify_media(url, ct, rtype)
                        if ok:
                            saved = register_candidate(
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
                                    source=f"Network/{rtype}" + (" (재생 후)" if play_phase["after_play"] else " (초기)"),
                                    http_status=status,
                                    detected_after_play=play_phase["after_play"],
                                    referer=referer,
                                )
                            )
                            if fmt in ("M3U8", "MPD") and status in (200, 206):
                                try:
                                    body_text = response.text()
                                    if body_text and len(body_text) <= 2 * 1024 * 1024:
                                        captured_bodies[saved.normalized_key()] = body_text
                                except Exception:
                                    pass
                            return

                        # JSON / API 응답 내부 미디어 주소 추출
                        if rtype in ("xhr", "fetch") and status == 200 and ("json" in ct or ct == "text/plain"):
                            try:
                                body_text = response.text()
                                if body_text and len(body_text) <= 512 * 1024:
                                    for found_url in extract_media_urls_from_text(body_text, url):
                                        m_ok, m_fmt, m_stype = classify_media(found_url)
                                        if m_ok:
                                            register_candidate(
                                                MediaItem(
                                                    url=found_url,
                                                    format=m_fmt,
                                                    stream_type=m_stype,
                                                    source="JSON/API 응답" + (" (재생 후)" if play_phase["after_play"] else ""),
                                                    detected_after_play=play_phase["after_play"],
                                                    referer=referer,
                                                )
                                            )
                            except Exception:
                                pass
                    except Exception:
                        pass

                page.on("response", on_response)

                # 3) 페이지 로딩 및 초기(재생 전) 분석
                emit(f"웹페이지 접속 중: {mask_sensitive_url(target_url)}")
                try:
                    main_resp = page.goto(target_url, wait_until="domcontentloaded", timeout=30000)
                    if main_resp and main_resp.status in (401, 403):
                        auth_hint_detected = True
                        log(f"메인 페이지 HTTP {main_resp.status} 응답")
                except Exception as nav_exc:
                    log(f"초기 페이지 로드 경고 (계속 분석): {nav_exc}")

                page.wait_for_timeout(2500)

                emit("HTML, iframe, JavaScript 및 Performance 로그 분석 중 (재생 전)...")
                if self._scan_all_frames(page, target_url, register_candidate, play_phase):
                    blob_detected = True
                summary.pre_play_count = len(candidates)

                # 4) 재생 버튼 자동 클릭 및 지연 로딩(재생 후) 네트워크 분석
                play_phase["after_play"] = True
                if auto_click_play:
                    emit("동영상 플레이어 재생 트리거 시도 및 재생 후 네트워크 모니터링 중...")
                    clicked = self._trigger_playback(page, log)
                    if clicked:
                        log("플레이어 재생 클릭/호출 시도를 완료했습니다.")

                emit(f"지연 실행 미디어 리소스 수집 중 ({wait_seconds}초 대기)...")
                page.wait_for_timeout(max(2, wait_seconds) * 1000)

                if self._scan_all_frames(page, target_url, register_candidate, play_phase):
                    blob_detected = True

                summary.playback_detected = self._check_playback_state(page)
                summary.post_play_count = max(0, len(candidates) - summary.pre_play_count)

                if not candidates and self._has_login_form(page):
                    auth_hint_detected = True

                # 브라우저 화면 스냅샷 캡처 (클라우드에서 상태 확인용)
                try:
                    summary.screenshot_bytes = page.screenshot(type="png", full_page=False)
                except Exception:
                    summary.screenshot_bytes = None

                try:
                    browser_cookies = context.cookies()
                except Exception:
                    browser_cookies = []

                browser.close()

        except Exception as exc:
            summary.error_message = f"브라우저 분석 중 오류가 발생했습니다: {exc}"
            summary.notices.append(summary.error_message)
            log(f"[치명적 오류] {exc}")
            summary.logs = logs
            return summary

        # 5) 탐지된 URL 검증 및 M3U8/MPD 상세 구조 파싱
        items_list = list(candidates.values())
        emit(f"탐지된 {len(items_list)}개 후보 URL의 응답·MIME·리다이렉트 검증 중...")

        verifier = URLVerifier(
            cookies=browser_cookies,
            extra_headers=extra_headers,
            user_agent=user_agent,
            use_ffprobe=use_ffprobe,
            log_fn=log,
        )

        verified_map: Dict[str, MediaItem] = {}
        for idx, item in enumerate(items_list, start=1):
            emit(f"URL 검증 진행 중 ({idx}/{len(items_list)})...")
            body = captured_bodies.get(item.normalized_key())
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
        summary.has_drm = drm_license_detected or any(i.is_drm for i in final_items)
        summary.auth_required = auth_hint_detected or any(
            i.status == MediaStatus.AUTH_REQUIRED.value for i in final_items
        )
        summary.network_error_count = sum(
            1 for i in final_items if i.status in (MediaStatus.NETWORK_ERROR.value, MediaStatus.EXPIRED.value)
        )

        self._build_notices(summary, blob_detected)
        emit(f"분석 완료: 최종 {len(summary.items)}개의 미디어 URL 확인 (재생 전 {summary.pre_play_count} / 재생 후 추가 {summary.post_play_count})")
        summary.logs = logs
        return summary

    def _trigger_playback(self, page: Page, log_fn: Callable[[str], None]) -> bool:
        """메인 페이지 및 iframe 내 video 재생 및 대표 재생 버튼 클릭 시도."""
        triggered = False
        for frame in page.frames:
            try:
                # 1) HTML5 video 요소 직접 muted play() 호출
                played = frame.evaluate(
                    """
                    () => {
                        const videos = document.querySelectorAll('video');
                        let ok = false;
                        videos.forEach(v => {
                            try {
                                v.muted = true;
                                const p = v.play();
                                if (p && typeof p.catch === 'function') p.catch(() => {});
                                ok = true;
                            } catch (e) {}
                        });
                        return ok;
                    }
                    """
                )
                if played:
                    triggered = True

                # 2) 흔한 커스텀 플레이어 재생 버튼 클릭 시도
                for selector in PLAY_BUTTON_SELECTORS:
                    loc = frame.locator(selector).first
                    if loc.count() > 0:
                        try:
                            if loc.is_visible(timeout=400):
                                loc.click(timeout=800, force=True)
                                triggered = True
                                break
                        except Exception:
                            continue
            except Exception:
                continue
        if not triggered:
            log_fn("자동 클릭할 재생 버튼을 찾지 못했습니다. (지연 로딩 감시는 계속 수행)")
        return triggered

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

    def _scan_all_frames(
        self,
        page: Page,
        target_url: str,
        register_cb: Callable[[MediaItem], MediaItem],
        play_phase: dict,
    ) -> bool:
        blob_seen = False
        for frame in page.frames:
            try:
                frame_url = frame.url or target_url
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
                    blob_seen = True

                base_url = frame_url if frame_url.startswith(("http://", "https://")) else target_url

                for entry in dom_data.get("urls", []):
                    resolved = urljoin(base_url, entry["url"])
                    ok, fmt, stype = classify_media(resolved, entry.get("type", ""))
                    if ok:
                        res = f"{entry['width']}x{entry['height']}" if entry.get("width") and entry.get("height") else "확인 불가"
                        register_cb(
                            MediaItem(
                                url=resolved,
                                format=fmt,
                                resolution=res,
                                mime_type=entry.get("type") or "확인 불가",
                                stream_type=stype,
                                source=f"{src_prefix}HTML <{entry['tag']}>",
                                detected_after_play=play_phase["after_play"],
                                referer=base_url,
                            )
                        )

                for perf_url in dom_data.get("perf", []):
                    ok, fmt, stype = classify_media(perf_url)
                    if ok:
                        register_cb(
                            MediaItem(
                                url=perf_url,
                                format=fmt,
                                stream_type=stype,
                                source=f"{src_prefix}Performance API",
                                detected_after_play=play_phase["after_play"],
                                referer=base_url,
                            )
                        )

                html_text = frame.content()
                if html_text and len(html_text) <= 2 * 1024 * 1024:
                    for found_url in extract_media_urls_from_text(html_text, base_url):
                        ok, fmt, stype = classify_media(found_url)
                        if ok:
                            register_cb(
                                MediaItem(
                                    url=found_url,
                                    format=fmt,
                                    stream_type=stype,
                                    source=f"{src_prefix}HTML/JS 소스",
                                    detected_after_play=play_phase["after_play"],
                                    referer=base_url,
                                )
                            )
            except Exception:
                continue
        return blob_seen

    def _build_notices(self, summary: DetectionSummary, blob_detected: bool) -> None:
        """8가지 예외 및 상태 상황을 명확하게 구분하여 안내."""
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
                "[DRM 보호 스트림 감지] Widevine/PlayReady/FairPlay 등 DRM이 적용되어 있어 "
                "미디어 주소만으로는 단독 재생할 수 없습니다. (DRM 우회 미지원)"
            )

        if summary.auth_required:
            summary.notices.append(
                "[로그인/권한 필요] 인증이나 접근 권한이 필요한 리소스가 감지되었습니다. "
                "접근 권한이 있는 경우 상세 옵션에 본인 세션 Cookie/Referer를 입력해 다시 분석하세요."
            )

        if summary.network_error_count > 0:
            summary.notices.append(
                f"[네트워크 오류/만료 주의] {summary.network_error_count}개 주소에서 HTTP 오류 또는 서명 만료가 확인되었습니다."
            )

        if not items:
            summary.notices.append(
                "[탐지 실패] 실제 재생 가능한 미디어 URL을 확인하지 못했습니다. (확인되지 않은 URL을 생성하지 않음)"
            )
            if blob_detected:
                summary.notices.append(
                    "[참고] video 태그에 blob: 주소가 감지되었습니다. 대기 시간을 늘리거나 "
                    "[브라우저 화면 확인] 탭에서 페이지 차단·로그인 여부를 확인해 주세요."
                )

        if not summary.playback_detected:
            summary.notices.append(
                "[재생 미시작 안내] 헤드리스 브라우저에서 자동 재생 시작이 감지되지 않았습니다. "
                "수동 인터랙션이나 로그인 팝업이 가로막고 있는지 [브라우저 화면 확인] 탭에서 확인해 주세요."
            )
