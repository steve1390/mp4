"""Universal Streaming Media URL Detector - Streamlit Cloud / Android 최적화 웹앱."""

from __future__ import annotations

import csv
import io
import queue
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from typing import List

import streamlit as st

from detector.engine import MediaDetectionEngine, ensure_browser_installed
from detector.models import DetectionSummary, MediaItem, StreamType

st.set_page_config(
    page_title="Universal Media URL Detector",
    page_icon="🎬",
    layout="wide",
    initial_sidebar_state="collapsed",
)

# 모바일 가독성 향상 CSS
st.markdown(
    """
    <style>
    .block-container { padding-top: 1.2rem; padding-bottom: 2rem; max-width: 1100px; }
    div[data-testid="stCodeBlock"] pre { font-size: 0.85rem; }
    </style>
    """,
    unsafe_allow_html=True,
)


@st.cache_resource(show_spinner="클라우드 서버에 Chromium 브라우저 엔진을 준비하는 중입니다 (최초 1회)...")
def bootstrap_browser() -> str | None:
    """앱 최초 구동 시 Chromium 환경을 한 번만 초기화."""
    return ensure_browser_installed()


def build_csv_bytes(items: List[MediaItem]) -> bytes:
    """엑셀/모바일 한글 깨짐 없는 UTF-8 BOM CSV 생성."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["미디어 URL", "형식", "해상도", "MIME Type", "스트림 유형", "상태"])
    for item in items:
        writer.writerow([
            item.final_url or item.url,
            item.format,
            item.display_resolution(),
            item.mime_type,
            item.stream_type,
            item.status,
        ])
    return ("\ufeff" + buf.getvalue()).encode("utf-8")


def build_txt_bytes(items: List[MediaItem]) -> bytes:
    """한 줄에 하나씩 URL이 담긴 TXT 생성."""
    lines = [(item.final_url or item.url) for item in items]
    return ("\n".join(lines) + "\n").encode("utf-8")


def run_detection_with_progress(
    target_url: str,
    system_chromium: str | None,
    use_mobile_ua: bool,
    auto_click_play: bool,
    wait_seconds: int,
    use_ffprobe: bool,
    include_variants: bool,
    custom_cookie: str,
    custom_referer: str,
) -> DetectionSummary:
    """
    Streamlit의 asyncio 이벤트 루프 충돌을 방지하기 위해
    별도 스레드에서 Playwright를 실행하고 진행 상태를 실시간 표시.
    """
    progress_queue: queue.Queue[str] = queue.Queue()

    def on_progress(msg: str) -> None:
        progress_queue.put(msg)

    engine = MediaDetectionEngine(
        progress_cb=on_progress,
        system_chromium_path=system_chromium,
    )

    with st.status("웹페이지 및 네트워크 스트림 종합 분석 중...", expanded=True) as status_box:
        with ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(
                engine.analyze,
                target_url=target_url,
                use_mobile_ua=use_mobile_ua,
                auto_click_play=auto_click_play,
                wait_seconds=wait_seconds,
                use_ffprobe=use_ffprobe,
                include_variants=include_variants,
                custom_cookie=custom_cookie,
                custom_referer=custom_referer,
            )

            while not future.done():
                while not progress_queue.empty():
                    st.write(f"• {progress_queue.get_nowait()}")
                time.sleep(0.2)

            while not progress_queue.empty():
                st.write(f"• {progress_queue.get_nowait()}")

            summary: DetectionSummary = future.result()

        if summary.error_message:
            status_box.update(label="분석 중 오류 발생", state="error", expanded=True)
        elif not summary.items:
            status_box.update(label="분석 완료 (탐지된 미디어 주소 없음)", state="complete", expanded=False)
        else:
            status_box.update(
                label=f"분석 완료 — 총 {len(summary.items)}개 미디어 주소 확인",
                state="complete",
                expanded=False,
            )

    return summary


# ---------------- 메인 UI ----------------

st.title("🎬 Universal Media URL Detector")
st.caption("HTML · iframe · JS/JSON · 브라우저 네트워크(CDP) · M3U8/MPD 구조 종합 분석기")

system_chromium_path = bootstrap_browser()

with st.form("analyze_form", clear_on_submit=False):
    url_input = st.text_input(
        "웹페이지 주소 (URL)",
        placeholder="https://example.com/video-page",
        help="분석할 동영상이 삽입된 웹페이지 전체 주소를 붙여넣으세요.",
    )

    with st.expander("⚙️ 상세 분석 옵션 (재생 클릭 · 모바일 모드 · 세션 헤더)", expanded=False):
        col1, col2 = st.columns(2)
        with col1:
            use_mobile_ua = st.checkbox(
                "모바일(Android) 브라우저로 접속",
                value=False,
                help="모바일 전용 웹플레이어인 경우 체크하세요.",
            )
            auto_click_play = st.checkbox(
                "재생 버튼 자동 클릭 및 video.play() 시도",
                value=True,
                help="재생 버튼을 눌러야 로딩되는 지연 스트림 탐지용입니다.",
            )
            use_ffprobe = st.checkbox(
                "FFprobe 해상도 정밀 확인",
                value=True,
                help="서버 헤더에 해상도가 없을 때 FFprobe로 보완합니다.",
            )
        with col2:
            include_variants = st.checkbox(
                "M3U8 해상도별 하위 플레이리스트 포함",
                value=True,
            )
            wait_seconds = st.slider(
                "지연 로딩 대기 시간 (초)",
                min_value=3,
                max_value=20,
                value=7,
                help="네트워크 스트림이 늦게 뜨는 페이지면 시간을 늘리세요.",
            )

        st.markdown("---")
        st.caption("🔐 접근 권한이 있는 페이지용 선택 입력 (민감정보는 로그에 기록되지 않습니다. DRM 우회 미지원)")
        custom_cookie = st.text_input(
            "세션 Cookie 헤더 (선택)",
            type="password",
            placeholder="예: session_id=abc123; auth=xyz",
        )
        custom_referer = st.text_input(
            "Referer 주소 (선택)",
            placeholder="비워두면 입력한 웹페이지 주소를 자동 사용",
        )

    submitted = st.form_submit_button("🔍 분석 시작", type="primary", use_container_width=True)

if submitted:
    raw_url = url_input.strip()
    if not raw_url:
        st.warning("분석할 웹페이지 주소를 입력해 주세요.")
    else:
        if not raw_url.startswith(("http://", "https://")):
            raw_url = "https://" + raw_url
        st.session_state["last_summary"] = run_detection_with_progress(
            target_url=raw_url,
            system_chromium=system_chromium_path,
            use_mobile_ua=use_mobile_ua,
            auto_click_play=auto_click_play,
            wait_seconds=wait_seconds,
            use_ffprobe=use_ffprobe,
            include_variants=include_variants,
            custom_cookie=custom_cookie,
            custom_referer=custom_referer,
        )

# ---------------- 결과 출력 ----------------

summary: DetectionSummary | None = st.session_state.get("last_summary")

if summary:
    st.divider()

    # 1) 진단 및 예외 상황 안내
    if summary.error_message:
        st.error(summary.error_message)

    for notice in summary.notices:
        if notice.startswith("[DRM") or notice.startswith("[탐지 실패]"):
            st.error(notice)
        elif notice.startswith("[로그인") or notice.startswith("[네트워크") or notice.startswith("[재생 미시작"):
            st.warning(notice)
        elif notice.startswith("[참고]"):
            st.info(notice)
        else:
            st.success(notice)

    # 2) 필터 및 내보내기 도구
    f_col1, f_col2 = st.columns([1, 1])
    with f_col1:
        selected_fmt = st.selectbox(
            "미디어 형식 필터",
            options=["전체", "M3U8", "MPD", "MP4", "WebM", "MOV", "TS", "M4S", "OTHER"],
            index=0,
        )
    with f_col2:
        hide_segments = st.checkbox(
            "세그먼트 조각(TS/M4S) 숨기기",
            value=True,
            help="실제 재생 주소(M3U8/MPD/MP4)만 깔끔하게 보려면 켜두세요.",
        )

    filtered_items: List[MediaItem] = []
    for item in summary.items:
        if hide_segments and item.stream_type == StreamType.SEGMENT.value and selected_fmt not in ("TS", "M4S"):
            continue
        if selected_fmt != "전체" and item.format != selected_fmt:
            continue
        filtered_items.append(item)

    # 통계 요약 배지
    m1, m2, m3 = st.columns(3)
    m1.metric("표시된 주소", f"{len(filtered_items)}개")
    m2.metric("재생 전 탐지", f"{summary.pre_play_count}개")
    m3.metric("재생 후 추가", f"{summary.post_play_count}개")

    # 3) 탭 구성 (모바일 복사 최우선 배치)
    tab_copy, tab_table, tab_screen, tab_logs = st.tabs(
        ["📋 URL 복사 (한 줄씩)", "📊 상세 결과 표", "🖼️ 브라우저 화면", "🛠️ 디버깅 로그"]
    )

    with tab_copy:
        if filtered_items:
            plain_lines = "\n".join((i.final_url or i.url) for i in filtered_items)
            st.caption("우측 상단 복사 아이콘을 탭하면 전체 URL이 한 번에 복사됩니다.")
            st.code(plain_lines, language="text")

            ts_name = datetime.now().strftime("%Y%m%d_%H%M%S")
            d1, d2 = st.columns(2)
            with d1:
                st.download_button(
                    label="⬇️ CSV 저장",
                    data=build_csv_bytes(filtered_items),
                    file_name=f"media_urls_{ts_name}.csv",
                    mime="text/csv",
                    use_container_width=True,
                )
            with d2:
                st.download_button(
                    label="⬇️ TXT 저장",
                    data=build_txt_bytes(filtered_items),
                    file_name=f"media_urls_{ts_name}.txt",
                    mime="text/plain",
                    use_container_width=True,
                )
        else:
            st.info("표시할 미디어 URL이 없습니다. 형식 필터를 변경하거나 [브라우저 화면] 탭을 확인해 주세요.")

    with tab_table:
        if filtered_items:
            table_rows = [
                {
                    "미디어 URL": item.final_url or item.url,
                    "형식": item.format,
                    "해상도": item.display_resolution(),
                    "MIME Type": item.mime_type,
                    "스트림 유형": item.stream_type,
                    "상태": item.status,
                }
                for item in filtered_items
            ]
            st.dataframe(table_rows, use_container_width=True, hide_index=True)
        else:
            st.info("탐지 실패: 확인된 미디어 주소가 없습니다.")

    with tab_screen:
        if summary.screenshot_bytes:
            st.caption("클라우드 브라우저가 실제로 접속해 본 화면입니다. (로그인창·봇 차단·재생 상태 확인용)")
            st.image(summary.screenshot_bytes, use_container_width=True)
        else:
            st.info("캡처된 브라우저 화면이 없습니다.")

    with tab_logs:
        st.caption("인증 토큰·쿠키·서명 값은 자동으로 ***REDACTED*** 처리됩니다.")
        if summary.logs:
            st.code("\n".join(summary.logs), language="text")
        else:
            st.info("기록된 로그가 없습니다.")
