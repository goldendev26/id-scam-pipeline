"""Read-only deep evidence collector for Hackathon 303 dossiers.

Collects reproducible public evidence for a single `seed_domain`:
- HTTP headers, DNS (A/NS/MX), RDAP registration/abuse contact
- Favicon MurmurHash3 (Shodan-compatible), Tracker IDs (GA/GTM/AdSense/Pixel)
- TLS SAN domains via crt.sh & passive sibling discovery
- Gambling elements (keywords, RTP, Deposit/WD, Togel markets) & Legal claims
- Public /deposit payment extraction (Bank, E-wallet, QRIS NMID, VA prefix)
- Read-only public exposure checks (/.env, /.git/config, /storage/logs/laravel.log, /sitemap.xml)
- Playwright screenshots with Pillow top URL + WIB timestamp bar (never modifies target DOM)
"""

from __future__ import annotations

import asyncio
import base64
from datetime import datetime, timedelta, timezone
import re
import struct
from typing import Any, Optional, Sequence
from urllib.parse import urljoin, urlsplit

import httpx

from src.verify import add_url_timestamp_bar, compress_jpeg_to_limit, extract_clean_text

WIB_TZ = timezone(timedelta(hours=7))

_DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
_GA4_RE = re.compile(r"\b(G-[A-Z0-9]{6,14})\b")
_UA_RE = re.compile(r"\b(UA-\d{4,10}-\d{1,4})\b")
_GTM_RE = re.compile(r"\b(GTM-[A-Z0-9]{5,10})\b")
_ADSENSE_RE = re.compile(r"\b(ca-pub-\d{10,20})\b", re.IGNORECASE)
_META_PIXEL_RE = re.compile(r"fbq\s*\(\s*['\"]init['\"]\s*,\s*['\"](\d{10,20})['\"]", re.IGNORECASE)
_AFFILIATE_PARAM_RE = re.compile(r"[?&](ref|referral|clickid|aff|aff_id)=([A-Za-z0-9_-]{2,40})", re.IGNORECASE)

_GAMBLING_KW_RE = re.compile(
    r"\b(slot\s*gacor|maxwin|scatter|rtp\s*live|togel|pragmatic\s*play|pg\s*soft|habanero|"
    r"bonus\s*new\s*member|deposit\s*pulsa|wd\s*cepat|withdraw|judi\s*online|casino\s*online|"
    r"bandar\s*togel|link\s*alternatif|daftar\s*vip|jp\s*paus|zeus\s*slot|gates\s*of\s*olympus)\b",
    re.IGNORECASE,
)
_TOGEL_MARKETS_RE = re.compile(
    r"\b(singapore|sgp|hongkong|hk|sydney|sdy|toto\s*macau|macau|cambodia|taiwan|china|japan|bullseye)\b",
    re.IGNORECASE,
)
_LEGAL_CLAIM_RE = re.compile(
    r"\b(pagcor|curacao|bmm\s*testlabs|gaming\s*labs|certified\s*rng|18\+|responsible\s*gaming|"
    r"lisensi\s*resmi|first\s*cagayan|isle\s*of\s*man|mga\s*licensed)\b",
    re.IGNORECASE,
)
_BANK_ACC_RE = re.compile(
    r"\b(BCA|BRI|BNI|MANDIRI|CIMB|BSI|DANAMON|PERMATA|SEA\s*BANK|JAGO)\b[^\n]{0,40}?\b(\d{8,18})\b",
    re.IGNORECASE,
)
_EWALLET_RE = re.compile(
    r"\b(DANA|OVO|GOPAY|SHOPEEPAY|LINKAJA)\b[^\n]{0,40}?\b(08\d{8,12})\b",
    re.IGNORECASE,
)
_QRIS_NMID_RE = re.compile(r"\b(ID\d{13,18})\b")
_VA_PREFIX_RE = re.compile(r"\b(3901|8808|80777|70001|89508|12208|008|88810)\d{6,14}\b")
_ALT_LINK_PATH_RE = re.compile(r"(alternatif|mirror|link-alt|rtp|daftar|login)", re.IGNORECASE)
_DEPOSIT_PATH_RE = re.compile(r"(deposit|depo|bank|transaksi|payment|qris)", re.IGNORECASE)


def normalize_seed_domain(raw: str) -> str:
    """Normalize input into strict Hackathon 303 `seed_domain` (lowercase, no www/path/port)."""
    text = (raw or "").strip()
    if not text:
        raise ValueError("seed_domain tidak boleh kosong.")
    if "://" not in text:
        text = "https://" + text
    parts = urlsplit(text)
    host = (parts.hostname or "").strip().lower().rstrip(".")
    if host.startswith("www."):
        host = host[4:]
    if not host or not _DOMAIN_RE.match(host):
        raise ValueError(f"Format seed_domain tidak valid: {raw!r}")
    return host


def mmh3_32_signed(data: bytes, seed: int = 0) -> int:
    """Pure-Python 32-bit signed MurmurHash3 (identical to `mmh3.hash` used by Shodan)."""
    length = len(data)
    nblocks = length // 4
    h1 = seed & 0xFFFFFFFF
    c1 = 0xCC9E2D51
    c2 = 0x1B873593

    for block_idx in range(nblocks):
        k1 = struct.unpack_from("<I", data, block_idx * 4)[0]
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1
        h1 = ((h1 << 13) | (h1 >> 19)) & 0xFFFFFFFF
        h1 = (h1 * 5 + 0xE6546B64) & 0xFFFFFFFF

    tail_idx = nblocks * 4
    tail_size = length & 3
    k1 = 0
    if tail_size >= 3:
        k1 ^= data[tail_idx + 2] << 16
    if tail_size >= 2:
        k1 ^= data[tail_idx + 1] << 8
    if tail_size >= 1:
        k1 ^= data[tail_idx]
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1

    h1 ^= length
    h1 ^= h1 >> 16
    h1 = (h1 * 0x85EBCA6B) & 0xFFFFFFFF
    h1 ^= h1 >> 13
    h1 = (h1 * 0xC2B2AE35) & 0xFFFFFFFF
    h1 ^= h1 >> 16

    if h1 >= 0x80000000:
        return h1 - 0x100000000
    return h1


def favicon_mmh3_hash(favicon_bytes: bytes) -> int:
    """Compute Shodan-standard MurmurHash3 hash of base64-encoded favicon bytes."""
    encoded = base64.encodebytes(favicon_bytes)
    return mmh3_32_signed(encoded)


def extract_trackers(html: str) -> dict[str, Any]:
    """Extract Analytics, GTM, AdSense, Meta Pixel, and affiliate tracking signals."""
    raw = html or ""
    ga4 = sorted(set(_GA4_RE.findall(raw)))
    ua = sorted(set(_UA_RE.findall(raw)))
    gtm = sorted(set(_GTM_RE.findall(raw)))
    adsense = sorted({m.lower() for m in _ADSENSE_RE.findall(raw)})
    meta_pixel = sorted(set(_META_PIXEL_RE.findall(raw)))
    aff_params = sorted({f"{k.lower()}={v}" for k, v in _AFFILIATE_PARAM_RE.findall(raw)})[:10]
    has_sponsored = 'rel="sponsored' in raw.lower() or "rel='sponsored" in raw.lower()
    return {
        "ga4": ga4,
        "ua": ua,
        "gtm": gtm,
        "adsense": adsense,
        "meta_pixel": meta_pixel,
        "affiliate_params": aff_params,
        "has_sponsored_rel": has_sponsored,
    }


def extract_gambling_elements(html: str, clean_text: str) -> dict[str, Any]:
    """Identify verifiable online gambling elements from HTML & visible text."""
    combined = f"{clean_text}\n{html[:8000]}"
    keywords = sorted({m.group(0).strip() for m in _GAMBLING_KW_RE.finditer(combined)})[:15]
    markets = sorted({m.group(0).strip().title() for m in _TOGEL_MARKETS_RE.finditer(clean_text)})[:10]
    lower = combined.lower()
    has_rtp = "rtp" in lower and ("pragmatic" in lower or "pg soft" in lower or "slot" in lower or "/rtp" in lower)
    has_deposit_wd = ("deposit" in lower or "depo" in lower) and ("withdraw" in lower or " wd" in lower or "wd " in lower)
    return {
        "keywords": keywords,
        "togel_markets": markets,
        "has_rtp": has_rtp,
        "has_deposit_wd": has_deposit_wd,
    }


def extract_legal_claims(clean_text: str, html: str = "") -> dict[str, Any]:
    """Extract license/age/ToS claims from site text."""
    matches = sorted({m.group(0).strip() for m in _LEGAL_CLAIM_RE.finditer(clean_text or "")})[:10]
    has_tos = bool(re.search(r'href=["\'][^"\']*(terms|syarat|tos|privacy)[^"\']*["\']', html or "", re.IGNORECASE))
    return {
        "claims": matches,
        "has_tos_link": has_tos,
    }


def extract_payment_signals(text: str) -> dict[str, Any]:
    """Extract public bank accounts, e-wallets, QRIS NMID, and VA prefixes from deposit text."""
    raw = text or ""
    banks = [
        {"method": "Bank", "provider": m.group(1).upper(), "detail": m.group(2)}
        for m in _BANK_ACC_RE.finditer(raw)
    ][:8]
    ewallets = [
        {"method": "E-wallet", "provider": m.group(1).upper(), "detail": m.group(2)}
        for m in _EWALLET_RE.finditer(raw)
    ][:8]
    qris = sorted(set(_QRIS_NMID_RE.findall(raw)))[:5]
    va_prefixes = sorted(set(_VA_PREFIX_RE.findall(raw)))[:5]
    return {
        "banks": banks,
        "ewallets": ewallets,
        "qris_nmid": qris,
        "va_prefixes": va_prefixes,
    }


def extract_candidate_links(html: str, base_url: str, seed_domain: str) -> dict[str, list[str]]:
    """Find external mirror domains and internal deposit/alt-link candidate paths."""
    hrefs = re.findall(r'href=["\']([^"\'#]+)["\']', html or "", re.IGNORECASE)
    alt_pages: list[str] = []
    deposit_pages: list[str] = []
    external_mirrors: set[str] = set()

    for href in hrefs:
        abs_url = urljoin(base_url, href.strip())
        parts = urlsplit(abs_url)
        if parts.scheme not in ("http", "https"):
            continue
        host = (parts.hostname or "").lower().lstrip("www.")
        path = parts.path or "/"
        if host == seed_domain:
            if _ALT_LINK_PATH_RE.search(path) and abs_url not in alt_pages and len(alt_pages) < 3:
                alt_pages.append(abs_url)
            if _DEPOSIT_PATH_RE.search(path) and abs_url not in deposit_pages and len(deposit_pages) < 3:
                deposit_pages.append(abs_url)
        elif host and _DOMAIN_RE.match(host):
            # Likely mirror if it shares stem keywords or sits on an alt-link anchor
            if any(kw in host for kw in ("slot", "gacor", "togel", "bet", "win", "hoki", "jp", "rtp", "casino", "poker", "maxwin")):
                external_mirrors.add(host)

    return {
        "alt_pages": alt_pages,
        "deposit_pages": deposit_pages,
        "external_mirrors": sorted(external_mirrors)[:15],
    }


def _query_dns_sync(seed_domain: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {"A": [], "NS": [], "MX": []}
    try:
        import dns.resolver  # type: ignore[import-untyped]
    except ImportError:
        return out
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 3.0
    resolver.timeout = 2.0
    for rtype in ("A", "NS", "MX"):
        try:
            ans = resolver.resolve(seed_domain, rtype)
            out[rtype] = sorted({str(r).rstrip(".") for r in ans})[:8]
        except Exception:
            continue
    return out


async def _fetch_rdap(client: httpx.AsyncClient, seed_domain: str) -> dict[str, Any]:
    try:
        resp = await client.get(f"https://rdap.org/domain/{seed_domain}", timeout=6.0)
        if resp.status_code != 200:
            return {}
        data = resp.json()
        registrar = ""
        abuse_email = ""
        for ent in data.get("entities") or []:
            roles = [str(r).lower() for r in (ent.get("roles") or [])]
            vcard = ent.get("vcardArray")
            fn = ""
            email = ""
            if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
                for item in vcard[1]:
                    if isinstance(item, list) and len(item) >= 4:
                        if item[0] == "fn":
                            fn = str(item[3])
                        elif item[0] == "email":
                            email = str(item[3])
            if "registrar" in roles and fn and not registrar:
                registrar = fn
            if "abuse" in roles and email and not abuse_email:
                abuse_email = email
            for sub in ent.get("entities") or []:
                sub_roles = [str(r).lower() for r in (sub.get("roles") or [])]
                sv = sub.get("vcardArray")
                if "abuse" in sub_roles and isinstance(sv, list) and len(sv) >= 2:
                    for item in sv[1]:
                        if isinstance(item, list) and len(item) >= 4 and item[0] == "email":
                            abuse_email = str(item[3])
        created = ""
        updated = ""
        for ev in data.get("events") or []:
            act = str(ev.get("eventAction") or "").lower()
            if act == "registration":
                created = str(ev.get("eventDate") or "")
            elif act == "last changed":
                updated = str(ev.get("eventDate") or "")
        return {
            "registrar": registrar,
            "abuse_email": abuse_email,
            "created_at": created,
            "updated_at": updated,
        }
    except Exception:
        return {}


async def _fetch_crtsh_sans(client: httpx.AsyncClient, seed_domain: str) -> list[str]:
    try:
        resp = await client.get(
            "https://crt.sh/",
            params={"q": seed_domain, "output": "json"},
            timeout=7.0,
        )
        if resp.status_code != 200:
            return []
        rows = resp.json()
        sans: set[str] = set()
        for row in rows[:30]:
            for name in str(row.get("name_value") or "").splitlines():
                clean = name.strip().lower().lstrip("*.")
                if clean.startswith("www."):
                    clean = clean[4:]
                if clean and clean != seed_domain and _DOMAIN_RE.match(clean):
                    sans.add(clean)
        return sorted(sans)[:15]
    except Exception:
        return []


async def _check_readonly_deep_paths(client: httpx.AsyncClient, base_url: str) -> list[dict[str, Any]]:
    """Strictly read-only GET checks for publicly exposed /.env, /.git/config, logs, sitemap."""
    checks = [
        ("/.env", "DEEP_ENV", lambda txt: "APP_KEY=" in txt or "DB_HOST=" in txt or "DB_PASSWORD=" in txt),
        ("/.git/config", "DEEP_GIT", lambda txt: "[core]" in txt and "repositoryformatversion" in txt),
        ("/storage/logs/laravel.log", "DEEP_LOG", lambda txt: "production." in txt or "Stack trace:" in txt),
        ("/sitemap.xml", None, lambda txt: "<urlset" in txt.lower() or "<sitemapindex" in txt.lower()),
    ]
    findings: list[dict[str, Any]] = []
    for path, item_code, validator in checks:
        target = urljoin(base_url, path)
        try:
            resp = await client.get(target, timeout=5.0, follow_redirects=False)
            body = resp.text[:4000] if resp.status_code == 200 else ""
            valid = resp.status_code == 200 and validator(body)
            findings.append(
                {
                    "path": path,
                    "http_status": resp.status_code,
                    "item_code": item_code if valid else None,
                    "exposed": valid,
                    "snippet": body[:800] if valid else "",
                }
            )
        except Exception as exc:
            findings.append(
                {
                    "path": path,
                    "http_status": None,
                    "item_code": None,
                    "exposed": False,
                    "snippet": str(exc)[:120],
                }
            )
    return findings


def _detect_fingerprint(headers: dict[str, str], html: str) -> dict[str, str]:
    lower_h = {k.lower(): v for k, v in headers.items()}
    server = lower_h.get("server", "")
    powered = lower_h.get("x-powered-by", "")
    cdn = "Cloudflare" if ("cloudflare" in server.lower() or "cf-ray" in lower_h) else ""
    framework = ""
    h_low = (html or "").lower()
    if "wp-content" in h_low:
        framework = "WordPress"
    elif "__next" in h_low:
        framework = "Next.js"
    elif "laravel" in h_low or "csrf-token" in h_low:
        framework = "Laravel"
    elif "nuxt" in h_low:
        framework = "Nuxt.js"
    return {
        "server": server,
        "x_powered_by": powered,
        "cdn": cdn,
        "framework": framework,
    }


def _to_data_uri(jpeg_bytes: bytes) -> str:
    return "data:image/jpeg;base64," + base64.b64encode(jpeg_bytes).decode("ascii")


async def _capture_stamped_screenshots(urls_by_key: dict[str, str]) -> dict[str, dict[str, Any]]:
    """Capture Playwright screenshots and prepend Pillow URL + WIB timestamp bar."""
    if not urls_by_key:
        return {}
    shots: dict[str, dict[str, Any]] = {}
    try:
        from src.verify import SafeBrowserVerifier
    except Exception:
        return shots

    async with SafeBrowserVerifier(timeout_ms=15000, capture_screenshot=True) as verifier:
        for key, target_url in urls_by_key.items():
            try:
                res = await verifier.verify_url(target_url)
                if res.screenshot_bytes:
                    now_wib = datetime.now(WIB_TZ)
                    shots[key] = {
                        "url": res.final_url or target_url,
                        "captured_at": now_wib.isoformat(),
                        "data_uri": _to_data_uri(res.screenshot_bytes),
                        "http_status": res.http_status,
                        "page_title": res.page_title,
                        "clean_text": extract_clean_text(res.raw_html or "") if res.raw_html else "",
                    }
            except Exception:
                continue
    return shots


async def collect_domain_evidence(
    raw_domain: str,
    *,
    include_browser: bool = True,
    include_deep_checks: bool = True,
    include_ai: bool = True,
    ai_client: Optional[Any] = None,
    existing_url_row: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """Collect full read-only public evidence package for 1 Hackathon 303 `seed_domain`."""
    seed_domain = normalize_seed_domain(raw_domain)
    now_wib = datetime.now(WIB_TZ)
    base_url = f"https://{seed_domain}/"
    tools_used: list[str] = ["httpx", "dnspython", "rdap.org", "crt.sh"]

    headers_dict: dict[str, str] = {}
    http_status: Optional[int] = None
    final_url = base_url
    html = ""
    clean_text = ""
    page_title = ""
    favicon_hash: Optional[int] = None

    async with httpx.AsyncClient(
        headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/130.0.0.0"},
        follow_redirects=True,
        verify=False,
    ) as client:
        # 1. Fetch homepage + DNS + RDAP + crt.sh concurrently
        dns_task = asyncio.to_thread(_query_dns_sync, seed_domain)
        rdap_task = _fetch_rdap(client, seed_domain)
        crtsh_task = _fetch_crtsh_sans(client, seed_domain)

        try:
            resp = await client.get(base_url, timeout=10.0)
            http_status = resp.status_code
            final_url = str(resp.url)
            headers_dict = {k: v for k, v in list(resp.headers.items())[:25]}
            html = resp.text[:150_000]
            clean_text = extract_clean_text(html)
            m_title = re.search(r"<title[^>]*>(.*?)</title>", html, re.IGNORECASE | re.DOTALL)
            if m_title:
                page_title = " ".join(m_title.group(1).split())[:200]
        except Exception:
            if existing_url_row:
                http_status = existing_url_row.get("http_status")
                page_title = str(existing_url_row.get("page_title") or "")
                clean_text = str(existing_url_row.get("clean_text") or "")

        # 2. Favicon mmh3 hash
        try:
            fav_resp = await client.get(urljoin(final_url, "/favicon.ico"), timeout=5.0)
            if fav_resp.status_code == 200 and fav_resp.content:
                favicon_hash = favicon_mmh3_hash(fav_resp.content)
        except Exception:
            pass

        dns_info, rdap_info, san_domains = await asyncio.gather(dns_task, rdap_task, crtsh_task)

        # 3. Read-only deep checks
        deep_checks = (
            await _check_readonly_deep_paths(client, final_url)
            if include_deep_checks
            else []
        )

        # 4. Extract signals
        trackers = extract_trackers(html)
        gambling = extract_gambling_elements(html, clean_text)
        legal = extract_legal_claims(clean_text, html)
        links_found = extract_candidate_links(html, final_url, seed_domain)
        fingerprint = _detect_fingerprint(headers_dict, html)

        # 5. Deposit page text (public GET, no login)
        deposit_text = ""
        deposit_url = links_found["deposit_pages"][0] if links_found["deposit_pages"] else urljoin(final_url, "/deposit")
        try:
            dep_resp = await client.get(deposit_url, timeout=6.0)
            if dep_resp.status_code == 200 and dep_resp.text:
                deposit_text = extract_clean_text(dep_resp.text)
        except Exception:
            deposit_url = ""

        payments = extract_payment_signals(f"{clean_text}\n{deposit_text}")

    # 6. Screenshots with Pillow URL + WIB timestamp bar
    screenshots: dict[str, dict[str, Any]] = {}
    if include_browser:
        tools_used.append("Playwright")
        shot_targets: dict[str, str] = {"home": final_url}
        if links_found["alt_pages"]:
            shot_targets["alt_links"] = links_found["alt_pages"][0]
        if deposit_url and deposit_text:
            shot_targets["deposit"] = deposit_url
        screenshots = await _capture_stamped_screenshots(shot_targets)
        if "home" in screenshots:
            if not page_title and screenshots["home"].get("page_title"):
                page_title = screenshots["home"]["page_title"]
            if not clean_text and screenshots["home"].get("clean_text"):
                clean_text = screenshots["home"]["clean_text"]
            if http_status is None and screenshots["home"].get("http_status"):
                http_status = screenshots["home"]["http_status"]

    # 7. Cluster domains & independent signal classes
    cluster_domains = sorted(
        {d for d in (san_domains + links_found["external_mirrors"]) if d and d != seed_domain}
    )[:20]

    signal_classes: list[str] = []
    if favicon_hash is not None or trackers["ga4"] or trackers["gtm"] or trackers["adsense"] or trackers["meta_pixel"]:
        signal_classes.append("konten_pelacak")
    if san_domains:
        signal_classes.append("sertifikat_san")
    if dns_info.get("NS") or dns_info.get("A"):
        signal_classes.append("infrastruktur_lemah")
    strong_signal_classes = [c for c in signal_classes if c != "infrastruktur_lemah"]

    # 8. Mandatory Netra DeepSeek Uncensored analysis (fail-open if no API key in local dev)
    ai_analysis: dict[str, Any] = {}
    ai_used: list[str] = []
    if include_ai:
        try:
            from src.ai_triage import analyze_dossier_with_ai, get_ai_used_label

            ai_analysis = await asyncio.to_thread(
                analyze_dossier_with_ai,
                seed_domain,
                page_title=page_title,
                clean_text=clean_text,
                deposit_text=deposit_text,
                cluster_domains=cluster_domains,
                client=ai_client,
            )
            ai_used = [ai_analysis.get("ai_used") or get_ai_used_label()]
        except Exception as exc:
            ai_analysis = {"error": str(exc)[:200]}

    return {
        "seed_domain": seed_domain,
        "final_url": final_url,
        "found_at": now_wib.isoformat(),
        "http_status": http_status,
        "page_title": page_title,
        "headers": headers_dict,
        "dns": dns_info,
        "rdap": rdap_info,
        "fingerprint": fingerprint,
        "favicon_mmh3": favicon_hash,
        "trackers": trackers,
        "gambling": gambling,
        "legal": legal,
        "payments": payments,
        "alt_links": links_found["external_mirrors"],
        "alt_pages": links_found["alt_pages"],
        "san_domains": san_domains,
        "cluster_domains": cluster_domains,
        "signal_classes": signal_classes,
        "strong_signal_classes": strong_signal_classes,
        "deep_checks": deep_checks,
        "screenshots": screenshots,
        "ai_analysis": ai_analysis,
        "ai_used": ai_used,
        "tools_used": tools_used,
        "clean_text_excerpt": clean_text[:1200],
    }
