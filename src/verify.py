"""Sandboxed Playwright browser verifier.

Opens candidate URLs inside an isolated headless Chromium context with downloads
disabled, follows HTTP/JS redirects, normalizes the final landing URL using
`src.normalizer`, and returns HTML + JPEG screenshot bytes for downstream text
parsing and Supabase Storage upload.
"""

from __future__ import annotations

import argparse
import asyncio
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from io import BytesIO
import json
import os
from pathlib import Path
import re
import time
from typing import Any, Callable, Iterable, List, Optional, Sequence
from urllib.parse import urlsplit

from bs4 import BeautifulSoup

from src.config import ERR_HTTP_ERROR, PAGE_TEXT_MAX_CHARS, STATUS_DEAD_OR_BLOCKED, STATUS_VERIFIED
from src.normalizer import normalize_url

DEFAULT_TIMEOUT_MS = int(os.getenv("VERIFY_TIMEOUT_MS", "15000"))
DEFAULT_JPEG_QUALITY = int(os.getenv("SCREENSHOT_JPEG_QUALITY", "60"))
DEFAULT_MAX_SCREENSHOT_BYTES = int(os.getenv("MAX_SCREENSHOT_BYTES", str(150 * 1024)))
DEFAULT_NETWORK_IDLE_MS = 3000
DEFAULT_CONCURRENCY = 4

VIEWPORT = {"width": 1280, "height": 720}
USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/130.0.0.0 Safari/537.36"
)

CHROMIUM_ARGS = [
    "--disable-gpu",
    "--disable-dev-shm-usage",
    "--disable-extensions",
    "--disable-background-networking",
    "--disable-sync",
    "--no-first-run",
    "--mute-audio",
]

BLOCKED_RESOURCE_TYPES = frozenset({"media", "font"})
BLOCKED_EXTENSIONS = (
    ".apk",
    ".exe",
    ".msi",
    ".dmg",
    ".pkg",
    ".deb",
    ".rpm",
    ".zip",
    ".rar",
    ".7z",
    ".tar",
    ".gz",
    ".iso",
    ".bat",
    ".sh",
    ".ps1",
    ".scr",
)


@dataclass(frozen=True)
class VerifyResult:
    input_url: str
    normalized_url: Optional[str]
    final_url: Optional[str] = None
    final_normalized_url: Optional[str] = None
    status: str = "dead_or_blocked"
    http_status: Optional[int] = None
    page_title: Optional[str] = None
    raw_html: Optional[str] = None
    screenshot_bytes: Optional[bytes] = None
    screenshot_path: Optional[str] = None
    error_code: Optional[str] = None
    error_detail: Optional[str] = None
    elapsed_ms: int = 0

    def to_summary_dict(self) -> dict:
        return {
            "input_url": self.input_url,
            "normalized_url": self.normalized_url,
            "final_url": self.final_url,
            "final_normalized_url": self.final_normalized_url,
            "status": self.status,
            "http_status": self.http_status,
            "page_title": self.page_title,
            "html_bytes": len(self.raw_html.encode("utf-8")) if self.raw_html else 0,
            "screenshot_bytes": len(self.screenshot_bytes) if self.screenshot_bytes else 0,
            "screenshot_path": self.screenshot_path,
            "error_code": self.error_code,
            "error_detail": self.error_detail,
            "elapsed_ms": self.elapsed_ms,
        }


WIB_TZ = timezone(timedelta(hours=7))


def add_url_timestamp_bar(
    img_bytes: bytes,
    url: str,
    *,
    captured_at: Optional[datetime] = None,
    quality: int = DEFAULT_JPEG_QUALITY,
) -> bytes:
    """Prepend a crisp browser-style URL + WIB timestamp bar above a screenshot via Pillow.

    Never modifies target DOM and never obscures any pixel of the captured webpage.
    Returns original bytes unchanged if input is not a decodable image (e.g. unit-test mocks).
    """
    if not img_bytes:
        return img_bytes
    try:
        from PIL import Image, ImageDraw, ImageFont
    except ImportError:  # pragma: no cover
        return img_bytes

    try:
        with Image.open(BytesIO(img_bytes)) as src_img:
            rgb = src_img.convert("RGB")
            w, h = rgb.size
    except Exception:
        return img_bytes

    bar_h = 38
    canvas = Image.new("RGB", (w, h + bar_h), color=(17, 24, 39))
    canvas.paste(rgb, (0, bar_h))

    draw = ImageDraw.Draw(canvas)
    # Subtle divider line between address bar and webpage
    draw.line([(0, bar_h - 1), (w, bar_h - 1)], fill=(51, 65, 85), width=1)

    font = None
    for font_name in (
        "DejaVuSansMono.ttf",
        "DejaVuSans.ttf",
        "consola.ttf",
        "arial.ttf",
    ):
        try:
            font = ImageFont.truetype(font_name, 13)
            break
        except Exception:
            continue
    if font is None:
        font = ImageFont.load_default()

    ts_dt = (captured_at or datetime.now(WIB_TZ)).astimezone(WIB_TZ)
    ts_text = ts_dt.strftime("%Y-%m-%d %H:%M:%S WIB")

    clean_url = " ".join(str(url or "").split())
    max_url_chars = max(32, int((w - 260) / 7.5))
    if len(clean_url) > max_url_chars:
        clean_url = clean_url[: max_url_chars - 3] + "..."

    # Address pill background on the left
    ts_bbox = draw.textbbox((0, 0), ts_text, font=font)
    ts_w = ts_bbox[2] - ts_bbox[0]
    ts_x = max(12, w - ts_w - 14)

    pill_right = max(80, ts_x - 14)
    draw.rounded_rectangle(
        [(10, 6), (pill_right, bar_h - 7)],
        radius=6,
        fill=(30, 41, 59),
        outline=(51, 65, 85),
        width=1,
    )
    draw.text((18, 11), clean_url, fill=(226, 232, 240), font=font)
    draw.text((ts_x, 11), ts_text, fill=(52, 211, 153), font=font)

    out = BytesIO()
    canvas.save(out, format="JPEG", quality=max(30, min(92, quality)), optimize=True)
    return out.getvalue()


def compress_jpeg_to_limit(
    jpeg_bytes: bytes,
    max_bytes: int = DEFAULT_MAX_SCREENSHOT_BYTES,
    initial_quality: int = DEFAULT_JPEG_QUALITY,
) -> bytes:
    """Ensure JPEG bytes fit within max_bytes (default 150 KB) via Pillow quality/scale steps."""
    if not jpeg_bytes or len(jpeg_bytes) <= max_bytes:
        return jpeg_bytes

    from PIL import Image

    with Image.open(BytesIO(jpeg_bytes)) as img:
        rgb = img.convert("RGB")
        qualities = [q for q in (initial_quality, 50, 40, 30, 22, 15) if q <= initial_quality]
        if not qualities:
            qualities = [initial_quality]

        best = jpeg_bytes
        for quality in qualities:
            buf = BytesIO()
            rgb.save(buf, format="JPEG", quality=quality, optimize=True)
            candidate = buf.getvalue()
            if len(candidate) < len(best):
                best = candidate
            if len(candidate) <= max_bytes:
                return candidate

        cur = rgb
        while cur.width > 320 and len(best) > max_bytes:
            new_size = (max(320, int(cur.width * 0.8)), max(180, int(cur.height * 0.8)))
            cur = cur.resize(new_size, Image.Resampling.LANCZOS)
            for quality in (35, 25, 18):
                buf = BytesIO()
                cur.save(buf, format="JPEG", quality=quality, optimize=True)
                candidate = buf.getvalue()
                if len(candidate) < len(best):
                    best = candidate
                if len(candidate) <= max_bytes:
                    return candidate

        return best


def should_abort_request(resource_type: str, url: str) -> bool:
    """Return True for heavy media/fonts or risky executable/APK download URLs."""
    if resource_type in BLOCKED_RESOURCE_TYPES:
        return True
    path = urlsplit(url).path.lower()
    return path.endswith(BLOCKED_EXTENSIONS)


def _build_candidate_schemes(raw_url: str, normalized_url: str) -> List[str]:
    lowered = raw_url.strip().lower()
    if lowered.startswith("http://"):
        return [f"http://{normalized_url}"]
    if lowered.startswith("https://"):
        return [f"https://{normalized_url}", f"http://{normalized_url}"]
    return [f"https://{normalized_url}", f"http://{normalized_url}"]


def _is_timeout_error(exc: Exception) -> bool:
    name = type(exc).__name__.lower()
    msg = str(exc).lower()
    return "timeout" in name or "timed out" in msg or "err_timed_out" in msg


REASON_TRUST_POSITIF = "trust_positif"
REASON_PARKED = "parked"
REASON_SUSPENDED = "suspended_or_expired"
REASON_HTTP_ERROR = "http_error"

_MAX_PARSE_CHARS = 500_000
_SHORT_PAGE_CHARS = 1500
_STRIPPED_TAGS = ["script", "style", "noscript", "template", "svg", "canvas", "iframe", "head"]
_INVISIBLE_CHARS = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff"))

_TRUST_POSITIF_HOSTS = (
    "internetpositif.id",
    "trustpositif.kominfo.go.id",
    "trustpositif.komdigi.go.id",
)
_TRUST_POSITIF_MARKERS = (
    "internet positif",
    "internetpositif",
    "trust positif",
    "trustpositif",
    "trust+",
    "situs ini diblokir",
    "situs ini telah diblokir",
    "website ini diblokir",
    "laman ini diblokir",
    "diblokir oleh komdigi",
    "diblokir oleh kominfo",
    "diblokir oleh pemerintah",
    "blocked by komdigi",
    "blocked by kominfo",
)

_PARKING_HOSTS = (
    "sedoparking.com",
    "sedo.com",
    "parkingcrew.net",
    "bodis.com",
    "dan.com",
    "afternic.com",
    "hugedomains.com",
)
_PARKED_MARKERS = (
    "this domain is for sale",
    "this domain may be for sale",
    "domain is for sale",
    "buy this domain",
    "domain for sale",
    "domain ini dijual",
    "domain ini sedang dijual",
    "domain dijual",
    "domain parking",
    "parked domain",
    "this domain is parked",
    "domain ini diparkir",
    "welcome to nginx",
    "apache2 ubuntu default page",
    "apache2 debian default page",
    "test page for the apache",
    "domain default page",
)

_SUSPENDED_MARKERS = (
    "account suspended",
    "this account has been suspended",
    "bandwidth limit exceeded",
    "domain has expired",
    "this domain has expired",
    "domain expired",
)


@dataclass(frozen=True)
class PageAssessment:
    status: str
    reason: Optional[str] = None
    error_code: Optional[str] = None
    detail: Optional[str] = None

    @property
    def is_dead_or_blocked(self) -> bool:
        return self.status == STATUS_DEAD_OR_BLOCKED


def extract_clean_text(html: Optional[str], max_chars: int = PAGE_TEXT_MAX_CHARS) -> str:
    """Return visible page text with scripts/styles removed, whitespace collapsed, capped at max_chars."""
    if not html:
        return ""
    soup = BeautifulSoup(html[:_MAX_PARSE_CHARS], "html.parser")
    for tag in soup(_STRIPPED_TAGS):
        tag.decompose()
    text = soup.get_text(" ", strip=True).translate(_INVISIBLE_CHARS)
    return " ".join(text.split())[:max_chars].rstrip()


def _host_match(url: Optional[str], domains: Sequence[str]) -> Optional[str]:
    if not url:
        return None
    try:
        host = urlsplit(url).hostname or ""
    except ValueError:
        return None
    return next((d for d in domains if host == d or host.endswith("." + d)), None)


def _marker_match(haystack: str, markers: Sequence[str]) -> Optional[str]:
    return next((m for m in markers if m in haystack), None)


def _dead(reason: str, detail: str) -> PageAssessment:
    return PageAssessment(STATUS_DEAD_OR_BLOCKED, reason=reason, detail=detail)


def assess_page(
    *,
    final_url: Optional[str],
    http_status: Optional[int],
    title: Optional[str],
    text: str,
) -> PageAssessment:
    """Classify a loaded page as verified or dead_or_blocked (Trust+ block, parked, suspended, HTTP error).

    Text markers only count on short pages so a long legitimate page that merely
    mentions "Internet Positif" or "domain for sale" is not flagged.
    """
    haystack = f"{title or ''} {text}".lower()
    short_page = len(text) <= _SHORT_PAGE_CHARS

    host = _host_match(final_url, _TRUST_POSITIF_HOSTS)
    if host:
        return _dead(REASON_TRUST_POSITIF, f"host:{host}")
    if short_page:
        marker = _marker_match(haystack, _TRUST_POSITIF_MARKERS)
        if marker:
            return _dead(REASON_TRUST_POSITIF, f"text:{marker}")

    host = _host_match(final_url, _PARKING_HOSTS)
    if host:
        return _dead(REASON_PARKED, f"host:{host}")
    if short_page:
        marker = _marker_match(haystack, _PARKED_MARKERS)
        if marker:
            return _dead(REASON_PARKED, f"text:{marker}")
        marker = _marker_match(haystack, _SUSPENDED_MARKERS)
        if marker:
            return _dead(REASON_SUSPENDED, f"text:{marker}")

    if http_status is not None and http_status >= 400:
        return PageAssessment(
            STATUS_DEAD_OR_BLOCKED,
            reason=REASON_HTTP_ERROR,
            error_code=ERR_HTTP_ERROR,
            detail=f"HTTP {http_status}",
        )

    return PageAssessment(STATUS_VERIFIED)

class SafeBrowserVerifier:
    """Async headless Chromium verifier using one clean BrowserContext per URL."""

    def __init__(
        self,
        timeout_ms: int = DEFAULT_TIMEOUT_MS,
        jpeg_quality: int = DEFAULT_JPEG_QUALITY,
        max_screenshot_bytes: int = DEFAULT_MAX_SCREENSHOT_BYTES,
        network_idle_ms: int = DEFAULT_NETWORK_IDLE_MS,
        capture_screenshot: bool = True,
        uploader: Optional[Callable[[str, bytes], str]] = None,
        playwright_factory: Optional[Callable[[], Any]] = None,
    ) -> None:
        self.timeout_ms = timeout_ms
        self.jpeg_quality = jpeg_quality
        self.max_screenshot_bytes = max_screenshot_bytes
        self.network_idle_ms = network_idle_ms
        self.capture_screenshot = capture_screenshot
        self.uploader = uploader
        self._playwright_factory = playwright_factory
        self._playwright_cm: Any = None
        self._playwright: Any = None
        self._browser: Any = None

    @staticmethod
    def _extract_transport_proc(playwright_obj: Any) -> Any:
        impl = getattr(playwright_obj, "_impl_obj", None)
        conn = getattr(impl, "_connection", None)
        transport = getattr(conn, "_transport", None)
        return getattr(transport, "_proc", None)

    @staticmethod
    async def _force_kill_proc(proc: Any) -> None:
        if proc is None or getattr(proc, "returncode", None) is not None:
            return
        try:
            proc.kill()
        except Exception:
            return
        wait_fn = getattr(proc, "wait", None)
        if callable(wait_fn):
            try:
                res = wait_fn()
                if asyncio.iscoroutine(res):
                    await asyncio.wait_for(res, timeout=2.0)
            except Exception:
                pass

    @staticmethod
    def _reap_zombie_children() -> None:
        if not hasattr(os, "waitpid") or not hasattr(os, "WNOHANG"):
            return
        while True:
            try:
                pid, _ = os.waitpid(-1, os.WNOHANG)
                if pid == 0:
                    break
            except ChildProcessError:
                break
            except Exception:
                break

    async def __aenter__(self) -> "SafeBrowserVerifier":
        if self._playwright_factory is None:
            from playwright.async_api import async_playwright

            self._playwright_factory = async_playwright

        self._playwright_cm = self._playwright_factory()
        self._playwright = await self._playwright_cm.__aenter__()
        try:
            try:
                self._browser = await self._playwright.chromium.launch(
                    headless=True,
                    args=CHROMIUM_ARGS,
                )
            except Exception as exc:
                if "executable doesn't exist" not in str(exc).lower():
                    raise
                # Local dev fallback when Playwright bundled Chromium isn't installed.
                launched = None
                for channel in ("chrome", "msedge"):
                    try:
                        launched = await self._playwright.chromium.launch(
                            headless=True,
                            channel=channel,
                            args=CHROMIUM_ARGS,
                        )
                        break
                    except Exception:
                        continue
                if launched is None:
                    raise
                self._browser = launched
        except Exception:
            await self.__aexit__(None, None, None)
            raise
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        proc = self._extract_transport_proc(self._playwright)
        if self._browser is not None:
            try:
                await asyncio.wait_for(self._browser.close(), timeout=5.0)
            except Exception:
                pass
            self._browser = None
        if self._playwright_cm is not None:
            try:
                await asyncio.wait_for(self._playwright_cm.__aexit__(exc_type, exc, tb), timeout=5.0)
            except Exception:
                pass
            self._playwright_cm = None
            self._playwright = None
        await self._force_kill_proc(proc)
        self._reap_zombie_children()

    async def verify_url(self, raw_url: str, url_id: Optional[int] = None) -> VerifyResult:
        """Open a single URL in a disposable context and collect redirect + page artifacts."""
        started = time.monotonic()

        norm = normalize_url(raw_url)
        if not norm.ok or not norm.normalized:
            return VerifyResult(
                input_url=raw_url,
                normalized_url=None,
                status="invalid",
                error_code=norm.error_code,
                error_detail=norm.error_message,
                elapsed_ms=int((time.monotonic() - started) * 1000),
            )

        if self._browser is None:
            raise RuntimeError("SafeBrowserVerifier must be entered with `async with`.")

        candidates = _build_candidate_schemes(raw_url, norm.normalized)
        last_error_code = "ERR_DNS_OR_CONN"
        last_error_detail = "Navigation failed."

        for target_url in candidates:
            context = await self._browser.new_context(
                accept_downloads=False,
                ignore_https_errors=True,
                java_script_enabled=True,
                viewport=VIEWPORT,
                locale="id-ID",
                timezone_id="Asia/Jakarta",
                user_agent=USER_AGENT,
            )
            try:
                page = await context.new_page()
                page.set_default_navigation_timeout(self.timeout_ms)
                page.set_default_timeout(self.timeout_ms)

                async def _handle_route(route: Any) -> None:
                    req = route.request
                    if should_abort_request(req.resource_type, req.url):
                        await route.abort()
                    else:
                        await route.continue_()

                await page.route("**/*", _handle_route)
                page.on("dialog", lambda dialog: asyncio.create_task(dialog.dismiss()))

                response = await page.goto(
                    target_url,
                    wait_until="domcontentloaded",
                    timeout=self.timeout_ms,
                )

                # Allow short JS redirects to settle without failing on slow trackers.
                if self.network_idle_ms > 0:
                    try:
                        await page.wait_for_load_state(
                            "networkidle",
                            timeout=self.network_idle_ms,
                        )
                    except Exception:
                        pass

                http_status = response.status if response is not None else None
                final_url = page.url or target_url
                final_norm = normalize_url(final_url)

                if http_status is not None and http_status >= 400:
                    return VerifyResult(
                        input_url=raw_url,
                        normalized_url=norm.normalized,
                        final_url=final_url,
                        final_normalized_url=final_norm.normalized if final_norm.ok else None,
                        status="dead_or_blocked",
                        http_status=http_status,
                        error_code="ERR_HTTP_ERROR",
                        error_detail=f"HTTP {http_status}",
                        elapsed_ms=int((time.monotonic() - started) * 1000),
                    )

                if not final_norm.ok:
                    return VerifyResult(
                        input_url=raw_url,
                        normalized_url=norm.normalized,
                        final_url=final_url,
                        final_normalized_url=None,
                        status="dead_or_blocked",
                        http_status=http_status,
                        error_code="ERR_INVALID_FINAL_URL",
                        error_detail=final_norm.error_code,
                        elapsed_ms=int((time.monotonic() - started) * 1000),
                    )

                title = (await asyncio.wait_for(page.title(), timeout=5.0)).strip() or None
                raw_html = await asyncio.wait_for(page.content(), timeout=8.0)

                clean_text = extract_clean_text(raw_html)
                assessment = assess_page(
                    final_url=final_url,
                    http_status=http_status,
                    title=title,
                    text=clean_text,
                )
                if assessment.is_dead_or_blocked:
                    return VerifyResult(
                        input_url=raw_url,
                        normalized_url=norm.normalized,
                        final_url=final_url,
                        final_normalized_url=final_norm.normalized,
                        status=STATUS_DEAD_OR_BLOCKED,
                        http_status=http_status,
                        page_title=title,
                        raw_html=raw_html,
                        error_code=assessment.error_code,
                        error_detail=assessment.detail,
                        elapsed_ms=int((time.monotonic() - started) * 1000),
                    )

                screenshot: Optional[bytes] = None
                screenshot_path: Optional[str] = None
                if self.capture_screenshot:
                    raw_shot = await asyncio.wait_for(
                        page.screenshot(
                            type="jpeg",
                            quality=self.jpeg_quality,
                            full_page=False,
                        ),
                        timeout=min(10.0, max(3.0, self.timeout_ms / 1000.0)),
                    )
                    stamped_shot = add_url_timestamp_bar(
                        raw_shot,
                        final_url or raw_url,
                        quality=self.jpeg_quality,
                    )
                    screenshot = compress_jpeg_to_limit(
                        stamped_shot,
                        max_bytes=self.max_screenshot_bytes,
                        initial_quality=self.jpeg_quality,
                    )
                    if self.uploader is not None and screenshot:
                        target_key = build_screenshot_path(
                            final_norm.normalized or norm.normalized,
                            url_id=url_id,
                        )
                        screenshot_path = await asyncio.to_thread(
                            self.uploader,
                            target_key,
                            screenshot,
                        )

                return VerifyResult(
                    input_url=raw_url,
                    normalized_url=norm.normalized,
                    final_url=final_url,
                    final_normalized_url=final_norm.normalized,
                    status="verified",
                    http_status=http_status,
                    page_title=title,
                    raw_html=raw_html,
                    screenshot_bytes=screenshot,
                    screenshot_path=screenshot_path,
                    elapsed_ms=int((time.monotonic() - started) * 1000),
                )
            except Exception as exc:
                if _is_timeout_error(exc):
                    last_error_code = "ERR_TARGET_TIMEOUT"
                    last_error_detail = f"Timed out after {self.timeout_ms}ms"
                    # Do not retry http after a full timeout on https.
                    break
                last_error_code = "ERR_DNS_OR_CONN"
                last_error_detail = str(exc)[:200]
            finally:
                try:
                    await asyncio.wait_for(context.close(), timeout=5.0)
                except Exception:
                    pass

        return VerifyResult(
            input_url=raw_url,
            normalized_url=norm.normalized,
            status="dead_or_blocked",
            error_code=last_error_code,
            error_detail=last_error_detail,
            elapsed_ms=int((time.monotonic() - started) * 1000),
        )

    async def verify_many(
        self,
        urls: Iterable[str],
        concurrency: int = DEFAULT_CONCURRENCY,
    ) -> List[VerifyResult]:
        """Verify multiple URLs concurrently while bounding active browser contexts."""
        sem = asyncio.Semaphore(max(1, concurrency))

        async def _worker(url: str) -> VerifyResult:
            async with sem:
                return await self.verify_url(url)

        tasks = [asyncio.create_task(_worker(u)) for u in urls]
        return list(await asyncio.gather(*tasks))


def _safe_filename(normalized_url: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9._-]+", "_", normalized_url).strip("._")
    return (cleaned[:120] or "page") + ".jpg"


def build_screenshot_path(normalized_url: str, url_id: Optional[int] = None) -> str:
    """Build a sanitized Supabase Storage object path for a screenshot JPEG."""
    name = _safe_filename(normalized_url)
    return f"{url_id}_{name}" if url_id is not None else name


def save_debug_screenshot(res: VerifyResult, out_dir: Path) -> Optional[Path]:
    """Write JPEG bytes to disk for local debug inspection only."""
    if not res.screenshot_bytes:
        return None
    out_dir.mkdir(parents=True, exist_ok=True)
    name = _safe_filename(res.final_normalized_url or res.normalized_url or "page")
    target = out_dir / name
    target.write_bytes(res.screenshot_bytes)
    return target


async def _run_cli(
    urls: Sequence[str],
    concurrency: int,
    out_dir: Optional[Path] = None,
    upload: bool = False,
) -> int:
    db = None
    uploader = None
    if upload:
        from src.db import SupabaseDB

        db = SupabaseDB.from_env()
        uploader = db.upload_screenshot
    try:
        async with SafeBrowserVerifier(uploader=uploader) as verifier:
            results = await verifier.verify_many(urls, concurrency=concurrency)
    finally:
        if db is not None:
            db.close()

    for res in results:
        summary = res.to_summary_dict()
        if out_dir is not None:
            saved = save_debug_screenshot(res, out_dir)
            if saved is not None:
                summary["saved_screenshot"] = str(saved)
        print(json.dumps(summary, ensure_ascii=False))
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python3 -m src.verify",
        description="Verify URLs inside a sandboxed headless Chromium context.",
    )
    parser.add_argument("urls", nargs="+", help="One or more candidate URLs to verify.")
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=None,
        help="Optional debug directory to save captured JPEG screenshots.",
    )
    parser.add_argument(
        "--upload",
        action="store_true",
        help="Upload compressed JPEG screenshots (<= 150 KB) to Supabase Storage.",
    )
    parser.add_argument(
        "--concurrency",
        type=int,
        default=DEFAULT_CONCURRENCY,
        help=f"Max concurrent browser contexts (default: {DEFAULT_CONCURRENCY}).",
    )
    args = parser.parse_args(argv)
    return asyncio.run(
        _run_cli(
            args.urls,
            concurrency=args.concurrency,
            out_dir=args.out_dir,
            upload=args.upload,
        )
    )


if __name__ == "__main__":
    raise SystemExit(main())
