"""BeautifulSoup 기반 HTML, video/source/iframe 태그, JS/JSON 및 Blob URL 분석 모듈."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List
from urllib.parse import urljoin

from bs4 import BeautifulSoup

from uvsd.sanitizer import is_blob_url, is_filtered_noise, is_valid_http_url

MEDIA_URL_REGEX = re.compile(
    r"""(?P<url>(?:https?:\\/\\/|https?://|//)[^\s"'`<>\\)]+?\.(?:m3u8|mpd|mp4|webm|mov|m4v|ts|m4s)(?:\?[^\s"'`<>\\)]*)?)""",
    re.IGNORECASE,
)


@dataclass
class ExtractedHTMLEntry:
    url: str
    tag_source: str
    mime_hint: str = ""
    is_blob: bool = False
    is_autoplay: bool = False


@dataclass
class HTMLScanResult:
    media_entries: List[ExtractedHTMLEntry] = field(default_factory=list)
    iframe_urls: List[str] = field(default_factory=list)
    blob_urls: List[str] = field(default_factory=list)


def extract_media_urls_from_text(text: str, base_url: str) -> List[str]:
    """JavaScript 코드나 JSON API 응답 문자열에서 실제 미디어 URL 패턴을 추출."""
    if not text:
        return []

    normalized = (
        text.replace("\\/", "/")
        .replace("\\u0026", "&")
        .replace("\\u003d", "=")
        .replace("&amp;", "&")
    )

    found: List[str] = []
    seen = set()
    for match in MEDIA_URL_REGEX.finditer(normalized):
        raw = match.group("url").strip().rstrip(".,;\"'")
        if raw.startswith("//"):
            raw = "https:" + raw
        resolved = urljoin(base_url, raw)
        if is_valid_http_url(resolved) and not is_filtered_noise(resolved):
            if resolved not in seen:
                seen.add(resolved)
                found.append(resolved)
    return found


def analyze_html_document(html: str, base_url: str) -> HTMLScanResult:
    """BeautifulSoup으로 HTML 문서 내 video, source, iframe, inline script/JSON을 분석."""
    result = HTMLScanResult()
    if not html:
        return result

    soup = BeautifulSoup(html, "html.parser")
    seen_urls = set()

    def add_entry(raw_url: str, source: str, mime_hint: str = "", autoplay: bool = False) -> None:
        if not raw_url:
            return
        raw_url = raw_url.strip()
        if is_blob_url(raw_url):
            if raw_url not in result.blob_urls:
                result.blob_urls.append(raw_url)
            if raw_url not in seen_urls:
                seen_urls.add(raw_url)
                result.media_entries.append(
                    ExtractedHTMLEntry(
                        url=raw_url,
                        tag_source=source,
                        mime_hint=mime_hint,
                        is_blob=True,
                        is_autoplay=autoplay,
                    )
                )
            return

        resolved = urljoin(base_url, raw_url)
        if is_valid_http_url(resolved) and not is_filtered_noise(resolved, mime_hint):
            if resolved not in seen_urls:
                seen_urls.add(resolved)
                result.media_entries.append(
                    ExtractedHTMLEntry(
                        url=resolved,
                        tag_source=source,
                        mime_hint=mime_hint,
                        is_blob=False,
                        is_autoplay=autoplay,
                    )
                )

    # 1) <video> 및 내부 <source> 분석
    for video in soup.find_all("video"):
        is_auto = video.has_attr("autoplay")
        for attr in ("src", "data-src", "data-video-url"):
            val = video.get(attr)
            if isinstance(val, str):
                add_entry(val, f"HTML <video {attr}>", autoplay=is_auto)

        for src_tag in video.find_all("source"):
            val = src_tag.get("src") or src_tag.get("data-src")
            mime = src_tag.get("type") or ""
            if isinstance(val, str):
                add_entry(val, "HTML <source>", mime_hint=str(mime), autoplay=is_auto)

    # 2) 독립 <source> 태그 분석
    for src_tag in soup.find_all("source"):
        val = src_tag.get("src")
        mime = src_tag.get("type") or ""
        if isinstance(val, str):
            add_entry(val, "HTML <source>", mime_hint=str(mime))

    # 3) <iframe> 구조 수집
    for iframe in soup.find_all("iframe"):
        iframe_src = iframe.get("src") or iframe.get("data-src")
        if isinstance(iframe_src, str) and iframe_src.strip():
            resolved_iframe = urljoin(base_url, iframe_src.strip())
            if is_valid_http_url(resolved_iframe) and resolved_iframe not in result.iframe_urls:
                result.iframe_urls.append(resolved_iframe)

    # 4) 인라인 <script> / JSON 데이터 내 미디어 URL 패턴 탐지
    for script in soup.find_all("script"):
        script_text = script.string or script.get_text() or ""
        if not script_text or len(script_text) > 512 * 1024:
            continue
        for url in extract_media_urls_from_text(script_text, base_url):
            add_entry(url, "Inline JS/JSON")

    return result
