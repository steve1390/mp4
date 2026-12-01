"""Universal Streaming Media URL Detector - 원격 인터랙티브 브라우저 버전 (Android / Streamlit Cloud)."""

from __future__ import annotations

import csv
import io
from datetime import datetime
from typing import List, Optional

import streamlit as st
from PIL import Image
from streamlit_image_coordinates import streamlit_image_coordinates

from detector.engine import InteractiveBrowserSession, ensure_browser_installed
from detector.models import DetectionSummary, MediaItem, StreamType

st.set_page_config(
    page_title="Universal Media URL Detector",
    page_icon="🎬",
    layout="wide",
    initial_sidebar_state="collapsed",
)

st.markdown(
    """
    <style>
    .block-container { padding-top: 1rem; padding-bottom: 2rem; max-width: 980px; }
    div[data-testid="stCodeBlock"] pre { font-size: 0.85rem; }
    </style>
    """,
    unsafe_allow_html=True,
)


@st.cache_resource(show_spinner="클라우드 서버에 Chromium 브라우저 엔진을 준비 중입니다 (최초 1회)...")
def bootstrap_browser() -> Optional[str]:
    return ensure_browser_installed()


def build_csv_bytes(items: List[MediaItem]) -> bytes:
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
    lines = [(item.final_url or item.url) for item in items]
    return ("\n".join(lines) + "\n").encode("utf-8")


def get_session() -> Optional[InteractiveBrowserSession]:
    sess: Optional[InteractiveBrowserSession] = st.session_state.get("browser_session")
    if sess is not None and not sess.is_alive:
        st.session_state["browser_session"] = None
        return None
    return sess


def close_existing_session() -> None:
    sess = st.session_state.get("browser_session")
    if sess is not None:
        try:
            sess.close()
        except Exception:
            pass
    st.session_state["browser_session"] = None
    st.session_state["last_click_id"] = None


# ---------------- 메인 UI ----------------

st.title("🎬 Universal Media URL Detector")
st.caption("1️⃣ 주소 입력 → 2️⃣ 화면 터치해 영상 재생 → 3️⃣ 재생 중인 미디어 URL 추출")

system_chromium = bootstrap_browser()

# 1단계: 사이트 주소 입력 및 원격 브라우저 열기
with st.form("open_site_form", clear_on_submit=False):
    url_input = st.text_input(
        "1단계: 동영상이 있는 웹페이지 주소 입력",
        placeholder="https://example.com/video-page",
    )
    opt_c1, opt_c2, opt_c3 = st.columns(3)
    with opt_c1:
        view_mode = st.radio(
            "화면 모드",
            options=["모바일 화면 (추천)", "PC 화면"],
            horizontal=True,
        )
    with opt_c2:
        use_ffprobe = st.checkbox("FFprobe 해상도 확인", value=True)
    with opt_c3:
        include_variants = st.checkbox("M3U8 화질별 주소 포함", value=True)

    open_btn = st.form_submit_button("🌐 사이트 열기 (원격 브라우저 접속)", type="primary", use_container_width=True)

if open_btn:
    raw_url = url_input.strip()
    if not raw_url:
        st.warning("이동할 웹페이지 주소를 입력해 주세요.")
    else:
        if not raw_url.startswith(("http://", "https://")):
            raw_url = "https://" + raw_url
        use_mobile = view_mode.startswith("모바일")

        # 화면 모드가 바뀌었거나 세션이 없으면 새로 생성
        existing = get_session()
        if existing is None or existing.use_mobile != use_mobile:
            close_existing_session()
            with st.spinner("원격 브라우저를 시작하는 중입니다..."):
                try:
                    existing = InteractiveBrowserSession(
                        system_chromium_path=system_chromium,
                        use_mobile=use_mobile,
                    )
                    st.session_state["browser_session"] = existing
                except Exception as exc:
                    st.error(f"브라우저 실행 실패: {exc}")
                    existing = None

        if existing is not None:
            with st.spinner("웹페이지로 이동 중입니다..."):
                try:
                    existing.open_url(raw_url)
                    st.session_state["last_summary"] = None
                    st.session_state["last_click_id"] = None
                    st.rerun()
                except Exception as exc:
                    st.error(f"페이지 이동 오류: {exc}")

# 2단계: 살아있는 원격 브라우저 화면 조작 및 영상 재생
session = get_session()

if session is not None:
    stats = session.get_live_stats()
    st.divider()
    st.subheader("2단계: 아래 화면에서 영상을 직접 터치해 재생하세요")

    # 실시간 탐지 상태 바
    s1, s2, s3 = st.columns(3)
    s1.metric("실시간 포착된 주요 주소", f"{stats['main_stream_count']}개")
    s2.metric("영상 재생 상태", "재생 감지됨 ✅" if stats["playback_detected"] else "재생 대기 중 ⏸️")
    s3.metric("열린 탭 수", f"{stats['tab_count']}개")

    if stats["drm_detected"]:
        st.error("⚠️ DRM 라이선스 통신이 감지되었습니다. (DRM 보호 영상은 URL만으로 재생 불가)")

    # 핵심 액션 버튼: 재생 후 URL 추출
    extract_clicked = st.button(
        f"🎯 재생 중인 영상 URL 추출 및 검증 ({stats['main_stream_count']}개 포착됨)",
        type="primary",
        use_container_width=True,
    )
    if extract_clicked:
        with st.spinner("포착된 스트림 주소의 응답·MIME·M3U8/MPD·해상도를 검증 중입니다..."):
            try:
                summary = session.extract_and_verify(
                    use_ffprobe=use_ffprobe,
                    include_variants=include_variants,
                )
                st.session_state["last_summary"] = summary
            except Exception as exc:
                st.error(f"검증 중 오류 발생: {exc}")

    # 원격 브라우저 조작 툴바
    b1, b2, b3, b4, b5 = st.columns(5)
    with b1:
        if st.button("🔄 화면 갱신", use_container_width=True):
            with st.spinner("화면 및 네트워크 갱신 중..."):
                session.refresh_view(wait_ms=1500)
            st.rerun()
    with b2:
        if st.button("▶️ 강제 재생", use_container_width=True):
            with st.spinner("재생 버튼 클릭 및 video.play() 시도 중..."):
                session.trigger_force_play()
            st.rerun()
    with b3:
        if st.button("⬇️ 스크롤", use_container_width=True):
            session.scroll(450)
            st.rerun()
    with b4:
        if st.button("⬆️ 위로", use_container_width=True):
            session.scroll(-450)
            st.rerun()
    with b5:
        if st.button("🛑 종료", use_container_width=True):
            close_existing_session()
            st.rerun()

    # 새 탭(팝업/플레이어) 제어 및 뒤로가기
    if stats["tab_count"] > 1:
        t1, t2, t3 = st.columns(3)
        with t1:
            if st.button("🔀 새 탭으로 전환", use_container_width=True):
                session.switch_latest_tab()
                st.rerun()
        with t2:
            if st.button("❌ 팝업 탭 닫기", use_container_width=True):
                session.close_extra_tabs()
                st.rerun()
        with t3:
            if st.button("⬅️ 뒤로가기", use_container_width=True):
                session.go_back()
                st.rerun()

    # 클릭 가능한 실시간 브라우저 화면
    screen_bytes = stats["screenshot"]
    if screen_bytes:
        st.caption(
            "👆 **화면의 재생 버튼(▶)이나 팝업 닫기(X)를 직접 터치하세요.** "
            "터치 후 2초 뒤 화면이 자동 갱신되며 스트림 주소가 실시간 수집됩니다."
        )
        img = Image.open(io.BytesIO(screen_bytes))
        coords = streamlit_image_coordinates(
            img,
            use_column_width="always",
            key="remote_browser_screen",
        )

        if coords is not None:
            click_id = (coords.get("x"), coords.get("y"), coords.get("unix_time"))
            if click_id != st.session_state.get("last_click_id"):
                st.session_state["last_click_id"] = click_id
                disp_w = coords.get("width") or img.width
                disp_h = coords.get("height") or img.height
                real_x = max(0, min(img.width - 1, int(coords["x"] * (img.width / disp_w))))
                real_y = max(0, min(img.height - 1, int(coords["y"] * (img.height / disp_h))))
                with st.spinner(f"화면 ({real_x}, {real_y}) 클릭 후 영상 스트림 감지 중..."):
                    try:
                        session.click_at(real_x, real_y)
                    except Exception as exc:
                        st.error(f"클릭 처리 오류: {exc}")
                st.rerun()

    # 로그인 등 텍스트 입력이 필요할 때 사용하는 접이식 키보드 입력창
    with st.expander("⌨️ 로그인 / 검색어 입력이 필요할 때 (입력칸을 먼저 터치한 뒤 전송)"):
        with st.form("keyboard_input_form", clear_on_submit=True):
            kb_text = st.text_input("입력할 텍스트 (비밀번호 입력 시 화면에 보이지 않음)", type="password")
            kb_enter = st.checkbox("입력 후 Enter 키 누르기", value=False)
            if st.form_submit_button("⌨️ 브라우저에 텍스트 전송", use_container_width=True):
                if kb_text:
                    with st.spinner("텍스트 입력 중..."):
                        session.type_text(kb_text, press_enter=kb_enter)
                    st.rerun()

# 3단계: 최종 추출 및 검증 결과 출력
summary: Optional[DetectionSummary] = st.session_state.get("last_summary")

if summary is not None:
    st.divider()
    st.subheader("3단계: 최종 추출된 미디어 URL")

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

    f_col1, f_col2 = st.columns(2)
    with f_col1:
        selected_fmt = st.selectbox(
            "미디어 형식 필터",
            options=["전체", "M3U8", "MPD", "MP4", "WebM", "MOV", "TS", "M4S", "OTHER"],
            index=0,
        )
    with f_col2:
        hide_segments = st.checkbox("세그먼트 조각(TS/M4S) 숨기기", value=True)

    filtered_items: List[MediaItem] = []
    for item in summary.items:
        if hide_segments and item.stream_type == StreamType.SEGMENT.value and selected_fmt not in ("TS", "M4S"):
            continue
        if selected_fmt != "전체" and item.format != selected_fmt:
            continue
        filtered_items.append(item)

    tab_copy, tab_table, tab_logs = st.tabs(
        ["📋 URL 복사 (한 줄씩)", "📊 상세 결과 표", "🛠️ 디버깅 로그"]
    )

    with tab_copy:
        if filtered_items:
            plain_lines = "\n".join((i.final_url or i.url) for i in filtered_items)
            st.caption("우측 상단 복사 아이콘을 탭하면 추출된 URL을 바로 복사할 수 있습니다.")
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
            st.info("표시할 미디어 URL이 없습니다. 위 화면에서 영상을 재생한 뒤 다시 [URL 추출 및 검증]을 눌러 주세요.")

    with tab_table:
        if filtered_items:
            rows = [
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
            st.dataframe(rows, use_container_width=True, hide_index=True)
        else:
            st.info("탐지 실패: 확인된 미디어 주소가 없습니다.")

    with tab_logs:
        st.caption("민감한 인증 토큰과 쿠키는 자동으로 ***REDACTED*** 처리됩니다.")
        if summary.logs:
            st.code("\n".join(summary.logs), language="text")
        else:
            st.info("기록된 로그가 없습니다.")
