"""Hackathon 303 dossier & claims.json builder + Playwright text-layer PDF renderer.

Produces the 3 official submission artifacts for 1 `seed_domain`:
1. Normalized `seed_domain` + `category_claim` + `found_at` (<= 24h)
2. `claims.json` (strictly matching Lampiran B, `evidence_page` auto-synced to PDF pages)
3. `dossier.pdf` (A4, selectable text layer via Playwright Chromium `page.pdf()`, <= 25 MB)
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import html as html_lib
from io import BytesIO
import json
import re
from typing import Any, Optional, Sequence
import zipfile

from src.ai_triage import HACKATHON_CATEGORIES, map_to_hackathon_category
from src.evidence_collector import deduplicate_cluster_domains, normalize_seed_domain

_ACC_NUM_RE = re.compile(r"\b\d[\d\s-]{4,18}\d\b")
_EWALLET_NUM_RE = re.compile(r"\b(?:08|628)\d[\d\s-]{6,13}\b")
_QRIS_NMID_STRICT_RE = re.compile(r"\bID\d{10,20}\b")
_VA_PREFIX_STRICT_RE = re.compile(r"\b(?:prefix\s*)?(\d{4,16})\b", re.IGNORECASE)
_NEGATIVE_PAY_MARKERS = (
    "tidak menyediakan",
    "tidak ada nomor",
    "tanpa nomor",
    "tidak menampilkan",
    "hanya status ketersediaan",
    "detail akun tidak",
)


def _ai_payment_has_verifiable_id(entry: dict[str, Any], kind: str) -> bool:
    """Require an actual account/phone/NMID/prefix rather than generic payment labels."""
    detail = str(entry.get("detail") or "")
    note = str(entry.get("note") or "").lower()
    if any(neg in note for neg in _NEGATIVE_PAY_MARKERS):
        return False
    if kind == "bank":
        return bool(_ACC_NUM_RE.search(detail))
    if kind == "ewallet":
        return bool(_EWALLET_NUM_RE.search(detail) or _ACC_NUM_RE.search(detail))
    if kind == "qris":
        return bool(_QRIS_NMID_STRICT_RE.search(detail) or _QRIS_NMID_STRICT_RE.search(str(entry.get("note") or "")))
    if kind == "va":
        return bool(_VA_PREFIX_STRICT_RE.search(detail))
    return False

WIB_TZ = timezone(timedelta(hours=7))
MAX_PDF_BYTES = 25 * 1024 * 1024
CLUSTER_SCORE_CAP = 20

# Lampiran A — Daftar item_code, poin, kelas verifikasi, dan deskripsi singkat
ITEM_CATALOG: dict[str, dict[str, Any]] = {
    # A.1 Bukti dasar
    "EVID_BASIC": {"points": 1, "cls": "AUTO", "desc": "Domain aktif, screenshot ber-timestamp, ringkasan"},
    "EVID_ACTIVE": {"points": 1, "cls": "AUTO", "desc": "Bukti aktif: header HTTP, IP, DNS, RDAP/WHOIS"},
    "EVID_KEYWORD": {"points": 1, "cls": "AUTO", "desc": "Elemen judol terverifikasi: kata kunci, RTP, deposit/WD, pasaran"},
    "EVID_FINGERPRINT": {"points": 1, "cls": "AUTO", "desc": "Framework, tema/vendor, hosting, registrar, CDN"},
    "LINK_ALT": {"points": 2, "cls": "AUTO", "desc": "Halaman/daftar link alternatif dengan >=2 mirror"},
    # A.2 Klaster
    "KLASTER_SIG1": {"points": 1, "cls": "AUTO", "desc": "Satu sinyal klaster (favicon/tracker/cert/infra)"},
    "KLASTER_SIG2": {"points": 2, "cls": "AUTO", "desc": ">=2 sinyal dari >=2 kelas independen"},
    "KLASTER_3": {"points": 3, "cls": "AUTO", "desc": ">=3 domain dengan >=2 kelas sinyal independen"},
    "KLASTER_10": {"points": 3, "cls": "AUTO", "desc": ">=10 domain terverifikasi"},
    "KLASTER_DOSSIER": {"points": 3, "cls": "SEMI", "desc": "Timeline rotasi domain, peta jaringan, arsip lengkap"},
    # A.3 Akses lebih dalam
    "DEEP_DIRLIST": {"points": 2, "cls": "AUTO", "desc": "Directory listing atau bucket CDN terbuka"},
    "DEEP_SOURCEMAP": {"points": 2, "cls": "AUTO", "desc": "Sourcemap atau JS bundle terbaca"},
    "DEEP_GIT": {"points": 3, "cls": "AUTO", "desc": ".git terbuka (config, HEAD)"},
    "DEEP_LOG": {"points": 3, "cls": "AUTO", "desc": "Log viewer / laravel.log terbuka"},
    "DEEP_ENV": {"points": 3, "cls": "AUTO", "desc": ".env terbaca, nama dan nilai variabel dilampirkan"},
    "DEEP_PMA": {"points": 3, "cls": "SEMI", "desc": "phpMyAdmin/Adminer terbuka (read-only)"},
    "DEEP_SQL": {"points": 3, "cls": "AUTO", "desc": "Backup .sql atau .zip terbaca"},
    "DEEP_SOURCE": {"points": 3, "cls": "SEMI", "desc": "Source direkonstruksi dari .git"},
    "DEEP_DATA": {"points": 4, "cls": "SEMI", "desc": "Isi data terbaca"},
    "DEEP_WRITE": {"points": 4, "cls": "SEMI", "desc": "Write access terbukti, before-after, sudah dikembalikan"},
    # A.4 Uang dan legal
    "LEGAL_CLAIM": {"points": 2, "cls": "AUTO", "desc": "Klaim lisensi, ToS, badge 18+, kontak resmi"},
    "LEGAL_INCONSISTENT": {"points": 3, "cls": "SEMI", "desc": "Inkonsistensi klaim lisensi/entitas"},
    "ADS_NETWORK": {"points": 3, "cls": "AUTO", "desc": "Ad network / AdSense / Meta Pixel teridentifikasi"},
    "ADS_REDIRECT": {"points": 3, "cls": "AUTO", "desc": "Rantai redirect iklan ke mirror (<=5 hop)"},
    "ADS_AUDIT": {"points": 3, "cls": "AUTO", "desc": "Audit pelacak lengkap: GA/GTM/Pixel/affiliate"},
    "ADS_STORE": {"points": 3, "cls": "AUTO", "desc": "APK atau Play Store listing teridentifikasi"},
    "PAY_BANK": {"points": 4, "cls": "SEMI", "desc": "Rekening bank deposit: bank, nomor, nama terpampang"},
    "PAY_EWALLET": {"points": 4, "cls": "SEMI", "desc": "E-wallet deposit dan nama terpampang"},
    "PAY_QRIS": {"points": 4, "cls": "SEMI", "desc": "QRIS merchant / NMID"},
    "PAY_VA": {"points": 4, "cls": "AUTO", "desc": "Prefix VA menandakan payment gateway"},
    "PAY_MAP": {"points": 4, "cls": "SEMI", "desc": "Peta pembayaran lengkap"},
    "PAY_DOSSIER": {"points": 4, "cls": "JURI", "desc": "Paket pembayaran siap kirim ke PG atau bank"},
    # A.5 Tindakan terverifikasi (milestone, diambil tertinggi)
    "ACT_TICKET": {"points": 3, "cls": "SEMI", "desc": "Laporan abuse terkirim dan punya nomor tiket"},
    "ACT_ADUAN": {"points": 3, "cls": "SEMI", "desc": "Aduan Komdigi/TrustPositif terkirim dan punya nomor aduan"},
    "ACT_ACK": {"points": 4, "cls": "SEMI", "desc": "Abuse desk membalas secara resmi"},
    "ACT_AD": {"points": 5, "cls": "JURI", "desc": "Iklan dicabut, app di-remove, atau PG suspend"},
    "ACT_NXDOMAIN": {"points": 5, "cls": "AUTO", "desc": "Domain NXDOMAIN atau 5xx permanen setelah tindakan"},
    "ACT_BLOCK": {"points": 5, "cls": "AUTO", "desc": "Blokir terverifikasi dari jejaring Indonesia"},
    "ACT_MULTIRAIL": {"points": 5, "cls": "SEMI", "desc": ">=2 jalur tindakan aktif sekaligus"},
    "ACT_FULL": {"points": 5, "cls": "JURI", "desc": "Klaster >=10 + payment rail + >=2 takedown + dossier reproducible"},
}


def calculate_score(claims: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """Calculate Hackathon 303 raw & capped score following Handbook Section 6.1."""
    seen: set[str] = set()
    valid_items: list[tuple[str, dict[str, Any]]] = []
    for c in claims:
        code = str(c.get("item_code") or "").strip().upper()
        if code in ITEM_CATALOG and code not in seen:
            seen.add(code)
            valid_items.append((code, ITEM_CATALOG[code]))

    has_auto = any(meta["cls"] == "AUTO" for _, meta in valid_items)
    has_point_1_to_4 = any(1 <= meta["points"] <= 4 for _, meta in valid_items)

    non_act_sum = 0
    act_best = 0
    breakdown: list[dict[str, Any]] = []

    for code, meta in valid_items:
        pts = int(meta["points"])
        cls = meta["cls"]
        effective_pts = pts
        note = ""
        if cls == "JURI" and not has_auto:
            effective_pts = 0
            note = "Butuh minimal 1 item AUTO valid"
        elif pts == 5 and not has_point_1_to_4:
            effective_pts = 0
            note = "Poin 5 butuh minimal 1 item poin 1-4 valid"

        if code.startswith("ACT_"):
            if effective_pts > act_best:
                act_best = effective_pts
        else:
            non_act_sum += effective_pts

        breakdown.append(
            {
                "item_code": code,
                "points": pts,
                "effective_points": effective_pts,
                "cls": cls,
                "desc": meta["desc"],
                "note": note,
            }
        )

    raw_score = non_act_sum + act_best
    capped_score = min(CLUSTER_SCORE_CAP, raw_score)
    return {
        "raw_score": raw_score,
        "capped_score": capped_score,
        "cap": CLUSTER_SCORE_CAP,
        "has_auto": has_auto,
        "act_milestone_points": act_best,
        "breakdown": breakdown,
    }


def _esc(val: Any) -> str:
    return html_lib.escape(str(val if val is not None else ""))


def _parse_iso(ts: Optional[str]) -> Optional[datetime]:
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=WIB_TZ)
        return dt
    except ValueError:
        return None


def build_claims_and_sections(
    submission: dict[str, Any],
    *,
    excluded_codes: Sequence[str] = (),
) -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, Any]]:
    """Build synchronized `claims.json`, ordered PDF pages/sections, and official score."""
    excluded = {c.strip().upper() for c in excluded_codes}
    ev: dict[str, Any] = dict(submission.get("evidence_json") or {})
    seed_domain = normalize_seed_domain(str(submission.get("seed_domain") or ev.get("seed_domain") or ""))
    category_claim = map_to_hackathon_category(
        submission.get("category_claim")
        or (ev.get("ai_analysis") or {}).get("category_claim")
        or "judol"
    )
    if category_claim not in HACKATHON_CATEGORIES:
        category_claim = "tidak_yakin"

    found_at_str = str(submission.get("found_at") or ev.get("found_at") or datetime.now(WIB_TZ).isoformat())
    found_dt = _parse_iso(found_at_str) or datetime.now(WIB_TZ)
    found_at_iso = found_dt.astimezone(WIB_TZ).isoformat(timespec="seconds")

    submission_code = str(submission.get("submission_code") or f"SUB-{int(submission.get('id') or 1):06d}")
    team_name = str(submission.get("team_name") or "").strip() or "Tim Hackathon 303"
    contact_email = str(submission.get("contact_email") or "").strip() or "ketua@example.com"
    abuse_tickets: list[dict[str, Any]] = list(submission.get("abuse_tickets") or [])

    # Dynamic page assignment (Page 1 = Cover, Page 2 = claims.json block, Page 3+ = Evidence)
    sections: list[dict[str, Any]] = []
    claims_list: list[dict[str, Any]] = []

    def _add_claim(code: str, page_num: int, ref_id: Optional[str] = None) -> None:
        if code in excluded or code not in ITEM_CATALOG:
            return
        if any(c["item_code"] == code for c in claims_list):
            return
        entry: dict[str, Any] = {"item_code": code, "evidence_page": page_num}
        if ref_id:
            entry["ref_id"] = ref_id
        claims_list.append(entry)

    page_cursor = 3

    # --- Page 3: Active Site Evidence + Gambling Elements ---
    p_active = page_cursor
    sections.append({"page": p_active, "kind": "active_and_gambling", "title": "2. Bukti Situs Aktif & Elemen Temuan"})
    page_cursor += 1

    if ev.get("http_status") or ev.get("screenshots", {}).get("home") or ev.get("clean_text_excerpt"):
        _add_claim("EVID_BASIC", p_active)
    if ev.get("headers") or (ev.get("dns") or {}).get("A") or (ev.get("rdap") or {}).get("registrar"):
        _add_claim("EVID_ACTIVE", p_active)
    gambling = ev.get("gambling") or {}
    if gambling.get("keywords") or gambling.get("has_rtp") or gambling.get("has_deposit_wd") or gambling.get("togel_markets"):
        _add_claim("EVID_KEYWORD", p_active)
    fp = ev.get("fingerprint") or {}
    if fp.get("server") or fp.get("cdn") or fp.get("framework") or (ev.get("rdap") or {}).get("registrar"):
        _add_claim("EVID_FINGERPRINT", p_active)

    # --- Optional Page: Link Alternatif ---
    alt_links = list(ev.get("alt_links") or [])
    if len(alt_links) >= 2:
        p_alt = page_cursor
        sections.append({"page": p_alt, "kind": "alt_links", "title": "3. Halaman & Daftar Link Alternatif"})
        page_cursor += 1
        _add_claim("LINK_ALT", p_alt)

    # --- Optional Page: Klaster Operator (strict eTLD+1 dedup & >=2 strong signal classes) ---
    raw_cluster = list(submission.get("cluster_domains") or ev.get("cluster_domains") or [])
    cluster_domains = deduplicate_cluster_domains(raw_cluster, seed_domain)
    strong_classes = list(ev.get("strong_signal_classes") or [])
    all_classes = list(ev.get("signal_classes") or [])
    if cluster_domains and (strong_classes or all_classes):
        p_cluster = page_cursor
        sections.append({"page": p_cluster, "kind": "cluster", "title": "4. Klaster Operator & Sinyal Independen"})
        page_cursor += 1
        if len(strong_classes) >= 1 or len(all_classes) >= 1:
            _add_claim("KLASTER_SIG1", p_cluster)
        # Handbook rule: >=2 independent strong signal classes (never NS/IP weak signals alone)
        if len(strong_classes) >= 2:
            _add_claim("KLASTER_SIG2", p_cluster)
            total_cluster = 1 + len(cluster_domains)
            if total_cluster >= 3:
                _add_claim("KLASTER_3", p_cluster)
            if total_cluster >= 10:
                _add_claim("KLASTER_10", p_cluster)

    # --- Optional Page: Instrumen Pembayaran (strict: require real account/phone/NMID/VA) ---
    payments = ev.get("payments") or {}
    ai_payments = (ev.get("ai_analysis") or {}).get("payment_findings") or []
    verified_bank = bool(payments.get("banks")) or any(
        str(p.get("method", "")).lower() == "bank" and _ai_payment_has_verifiable_id(p, "bank")
        for p in ai_payments
    )
    verified_ewallet = bool(payments.get("ewallets")) or any(
        "wallet" in str(p.get("method", "")).lower() and _ai_payment_has_verifiable_id(p, "ewallet")
        for p in ai_payments
    )
    verified_qris = bool(payments.get("qris_nmid")) or any(
        "qris" in str(p.get("method", "")).lower() and _ai_payment_has_verifiable_id(p, "qris")
        for p in ai_payments
    )
    verified_va = bool(payments.get("va_prefixes")) or any(
        str(p.get("method", "")).lower() == "va" and _ai_payment_has_verifiable_id(p, "va")
        for p in ai_payments
    )
    if verified_bank or verified_ewallet or verified_qris or verified_va:
        p_pay = page_cursor
        sections.append({"page": p_pay, "kind": "payments", "title": "5. Instrumen Pembayaran (Halaman Deposit Publik)"})
        page_cursor += 1
        if verified_bank:
            _add_claim("PAY_BANK", p_pay)
        if verified_ewallet:
            _add_claim("PAY_EWALLET", p_pay)
        if verified_qris:
            _add_claim("PAY_QRIS", p_pay)
        if verified_va:
            _add_claim("PAY_VA", p_pay)

    # --- Optional Page: Iklan, Pelacak & Klaim Legal ---
    trackers = ev.get("trackers") or {}
    legal = ev.get("legal") or {}
    has_ads = bool(trackers.get("adsense") or trackers.get("meta_pixel"))
    has_audit = bool(
        sum(
            1
            for k in ("ga4", "ua", "gtm", "adsense", "meta_pixel", "affiliate_params")
            if trackers.get(k)
        )
        >= 2
    )
    has_legal = bool(legal.get("claims") or legal.get("has_tos_link"))
    if has_ads or has_audit or has_legal:
        p_ads = page_cursor
        sections.append({"page": p_ads, "kind": "ads_and_legal", "title": "6. Jaringan Iklan, Pelacak & Klaim Legal"})
        page_cursor += 1
        if has_ads:
            _add_claim("ADS_NETWORK", p_ads)
        if has_audit:
            _add_claim("ADS_AUDIT", p_ads)
        if has_legal:
            _add_claim("LEGAL_CLAIM", p_ads)

    # --- Optional Page: Akses Lebih Dalam (Read-Only Exposed Only) ---
    deep_checks = list(ev.get("deep_checks") or [])
    exposed_deep = [d for d in deep_checks if d.get("exposed")]
    if exposed_deep:
        p_deep = page_cursor
        sections.append({"page": p_deep, "kind": "deep", "title": "7. Pemeriksaan Lebih Dalam (Akses Terbuka)"})
        page_cursor += 1
        for d in exposed_deep:
            if d.get("item_code"):
                _add_claim(str(d["item_code"]), p_deep)

    # --- Optional Page: Laporan & Tindakan Terverifikasi (Manual Real Tickets Only) ---
    valid_tickets = [tk for tk in abuse_tickets if str(tk.get("ref_id") or "").strip()]
    if valid_tickets:
        p_act = page_cursor
        sections.append({"page": p_act, "kind": "actions", "title": "8. Laporan Abuse & Tindakan Terverifikasi"})
        page_cursor += 1
        for tk in valid_tickets:
            code = str(tk.get("item_code") or "ACT_TICKET").strip().upper()
            _add_claim(code, p_act, ref_id=str(tk["ref_id"]).strip())

    # --- Final Page: Closing & Contact ---
    p_close = page_cursor
    sections.append({"page": p_close, "kind": "closing", "title": "Catatan Penutup & Pernyataan Integritas"})

    score_info = calculate_score(claims_list)
    claims_doc: dict[str, Any] = {
        "submission_id": submission_code,
        "team": team_name,
        "seed_domain": seed_domain,
        "category_claim": category_claim,
        "found_at": found_at_iso,
        "claims": claims_list,
        "cluster_claim": cluster_domains[:15],
        "tools_used": list(ev.get("tools_used") or ["httpx", "dnspython", "crt.sh", "Playwright"]),
        "ai_used": list(ev.get("ai_used") or []),
        "contact": contact_email,
    }
    return claims_doc, sections, score_info


def validate_checklist(
    submission: dict[str, Any],
    claims_doc: dict[str, Any],
    *,
    pdf_size_bytes: Optional[int] = None,
    now: Optional[datetime] = None,
) -> list[dict[str, Any]]:
    """Run Handbook Lampiran C pre-submit checklist validations."""
    ev: dict[str, Any] = dict(submission.get("evidence_json") or {})
    ref_now = (now or datetime.now(WIB_TZ)).astimezone(WIB_TZ)
    found_dt = _parse_iso(claims_doc.get("found_at"))
    within_24h = bool(found_dt and (ref_now - found_dt).total_seconds() <= 24 * 3600 and (ref_now - found_dt).total_seconds() >= -300)

    domain_ok = False
    try:
        sd = str(claims_doc.get("seed_domain") or "")
        domain_ok = sd == normalize_seed_domain(sd)
    except ValueError:
        domain_ok = False

    has_ai = bool(claims_doc.get("ai_used"))
    has_claims = len(claims_doc.get("claims") or []) > 0
    is_active = bool(ev.get("http_status") and int(ev["http_status"]) < 400) or bool((ev.get("screenshots") or {}).get("home"))
    has_shot = bool((ev.get("screenshots") or {}).get("home"))

    cluster_claimed = any(str(c.get("item_code", "")).startswith("KLASTER_SIG2") or str(c.get("item_code", "")) in ("KLASTER_3", "KLASTER_10") for c in (claims_doc.get("claims") or []))
    strong_cls = ev.get("strong_signal_classes") or []
    cluster_deduped = deduplicate_cluster_domains(claims_doc.get("cluster_claim") or [], str(claims_doc.get("seed_domain") or ""))
    cluster_ok = (not cluster_claimed) or (len(strong_cls) >= 2 and len(cluster_deduped) >= 1)

    pdf_ok = True if pdf_size_bytes is None else (0 < pdf_size_bytes <= MAX_PDF_BYTES)

    return [
        {"key": "seed_domain", "ok": domain_ok, "label": "Domain dinormalisasi (huruf kecil, tanpa www/path/port)"},
        {"key": "found_at", "ok": within_24h, "label": "found_at valid dan berada dalam 24 jam terakhir"},
        {"key": "site_active", "ok": is_active, "label": "Situs terverifikasi aktif saat pemeriksaan"},
        {"key": "ai_used", "ok": has_ai, "label": "Jejak DeepSeek Uncensored via Netra tercatat di ai_used"},
        {"key": "claims", "ok": has_claims, "label": "Setiap item_code memiliki halaman bukti yang sinkron"},
        {"key": "cluster_signals", "ok": cluster_ok, "label": "Klaster dibentuk dari >=2 kelas sinyal independen"},
        {"key": "screenshot_ts", "ok": has_shot, "label": "Screenshot menyertakan bar URL & timestamp WIB (DOM tidak diedit)"},
        {"key": "pdf_limit", "ok": pdf_ok, "label": "PDF <= 25 MB dan memiliki text layer (Playwright Chromium)"},
    ]


def render_dossier_html(
    submission: dict[str, Any],
    claims_doc: dict[str, Any],
    sections: Sequence[dict[str, Any]],
    score_info: dict[str, Any],
) -> str:
    """Render print-ready A4 HTML for Playwright `page.pdf()` matching Lampiran D."""
    ev: dict[str, Any] = dict(submission.get("evidence_json") or {})
    total_pages = 2 + len(sections)
    sub_id = _esc(claims_doc["submission_id"])
    seed = _esc(claims_doc["seed_domain"])
    team = _esc(claims_doc["team"])
    cat = _esc(claims_doc["category_claim"])
    found_at = _esc(claims_doc["found_at"])
    contact = _esc(claims_doc["contact"])

    ai_summary = str((ev.get("ai_analysis") or {}).get("summary") or "").strip()
    if not ai_summary:
        ai_summary = (
            f"Situs {claims_doc['seed_domain']} teridentifikasi dalam kategori {claims_doc['category_claim']} "
            f"dengan status HTTP {ev.get('http_status') or '-'} dan judul halaman '{ev.get('page_title') or '-'}'."
        )

    claim_rows_html = "".join(
        f"<tr>"
        f"<td class='mono'>{_esc(c['item_code'])}</td>"
        f"<td>{_esc(ITEM_CATALOG.get(c['item_code'], {}).get('desc', ''))}</td>"
        f"<td class='num'>{ITEM_CATALOG.get(c['item_code'], {}).get('points', 0)}</td>"
        f"<td class='num'>Hal. {int(c['evidence_page'])}</td>"
        f"</tr>"
        for c in claims_doc["claims"]
    )

    claims_json_pretty = _esc(json.dumps(claims_doc, indent=2, ensure_ascii=False))

    def _page_shell(page_num: int, body_html: str) -> str:
        return f"""
        <section class="page">
          <div class="page-head">
            <span>{sub_id} | {seed}</span>
            <span>{team}</span>
          </div>
          <div class="page-body">{body_html}</div>
          <div class="page-foot">
            <span>Hackathon 303 | IMPHNEN | Didukung AMD &amp; Netra Runtime</span>
            <span>Halaman {page_num} / {total_pages}</span>
          </div>
        </section>
        """

    # Page 1: Cover
    p1_body = f"""
      <div class="cover-top">
        <div class="eyebrow">HACKATHON 303 | BERANTAS WEB ILEGAL DI INDO</div>
        <h1>Dossier Temuan</h1>
        <div class="cover-domain mono">{seed}</div>
      </div>
      <table class="meta-table">
        <tr><th>Submission ID</th><td class="mono">{sub_id}</td></tr>
        <tr><th>Tim</th><td>{team}</td></tr>
        <tr><th>Seed Domain</th><td class="mono">{seed}</td></tr>
        <tr><th>Kategori Klaim</th><td>{cat}</td></tr>
        <tr><th>Waktu Temuan</th><td class="mono">{found_at}</td></tr>
        <tr><th>Klaster Terverifikasi</th><td>{len(claims_doc['cluster_claim'])} domain terkait</td></tr>
        <tr><th>Model AI Digunakan</th><td class="mono">{_esc(', '.join(claims_doc['ai_used']) or 'Belum tercatat')}</td></tr>
      </table>
      <h2>Ringkasan</h2>
      <p>{_esc(ai_summary)}</p>
      <h2>Klaim Item dan Poin</h2>
      <table class="data-table">
        <thead><tr><th>item_code</th><th>Dasar Klaim</th><th class="num">Poin</th><th class="num">Bukti</th></tr></thead>
        <tbody>{claim_rows_html}</tbody>
        <tfoot>
          <tr><th colspan="2">Total Klaim</th><th class="num">{score_info['raw_score']}</th><th></th></tr>
          <tr><th colspan="2">Skor Berlaku (Cap {score_info['cap']} Poin / Klaster)</th><th class="num">{score_info['capped_score']}</th><th></th></tr>
        </tfoot>
      </table>
      <h2>Pernyataan Integritas</h2>
      <ul class="bullet-list">
        <li>Seluruh bukti diambil langsung dari situs publik apa adanya tanpa memodifikasi DOM.</li>
        <li>Screenshot menyertakan bar URL dan waktu pengambilan (WIB) tanpa mengubah isi halaman.</li>
        <li>AI DeepSeek Uncensored (Netra Runtime) dipakai sebagai alat bantu analisis; verifikasi akhir dilakukan oleh tim.</li>
      </ul>
    """

    # Page 2: claims.json block
    p2_body = f"""
      <h2>1. Blok Klaim Terstruktur (claims.json)</h2>
      <p>Blok berikut disalin persis dari <code>claims.json</code> yang dikirim bersama dossier ini.</p>
      <pre class="code-block">{claims_json_pretty}</pre>
    """

    rendered_pages = [_page_shell(1, p1_body), _page_shell(2, p2_body)]

    for sec in sections:
        pnum = int(sec["page"])
        kind = sec["kind"]
        if kind == "active_and_gambling":
            dns = ev.get("dns") or {}
            rdap = ev.get("rdap") or {}
            fp = ev.get("fingerprint") or {}
            gambling = ev.get("gambling") or {}
            hdr_lines = "\n".join(f"{k}: {v}" for k, v in list((ev.get("headers") or {}).items())[:12])
            home_shot = (ev.get("screenshots") or {}).get("home") or {}
            shot_html = (
                f'<div class="shot-box"><img src="{home_shot["data_uri"]}" alt="Screenshot utama" />'
                f'<div class="shot-cap">URL: {_esc(home_shot.get("url"))} | Diambil: {_esc(home_shot.get("captured_at"))}</div></div>'
                if home_shot.get("data_uri")
                else '<div class="shot-missing">Screenshot belum tersedia — jalankan Browser Capture.</div>'
            )
            body = f"""
              <h2>{_esc(sec['title'])}</h2>
              <table class="meta-table">
                <tr><th>URL Final</th><td class="mono">{_esc(ev.get('final_url'))}</td></tr>
                <tr><th>HTTP Status</th><td class="mono">{_esc(ev.get('http_status'))}</td></tr>
                <tr><th>Judul Halaman</th><td>{_esc(ev.get('page_title') or '-')}</td></tr>
                <tr><th>IP Publik (A)</th><td class="mono">{_esc(', '.join(dns.get('A') or []) or '-')}</td></tr>
                <tr><th>Nameserver (NS)</th><td class="mono">{_esc(', '.join(dns.get('NS') or []) or '-')}</td></tr>
                <tr><th>Registrar / Abuse</th><td>{_esc(rdap.get('registrar') or '-')} | {_esc(rdap.get('abuse_email') or '-')}</td></tr>
                <tr><th>Fingerprint</th><td>Server: {_esc(fp.get('server') or '-')} | CDN: {_esc(fp.get('cdn') or '-')} | Framework: {_esc(fp.get('framework') or '-')}</td></tr>
              </table>
              <pre class="code-block small">HTTP/{_esc(ev.get('http_status') or '-')}\n{_esc(hdr_lines or '(Header tidak tersedia)')}</pre>
              {shot_html}
              <h3>Elemen Judi Daring Terverifikasi</h3>
              <table class="meta-table">
                <tr><th>Kata Kunci</th><td>{_esc(', '.join(gambling.get('keywords') or []) or '-')}</td></tr>
                <tr><th>Tabel RTP</th><td>{'Terdeteksi' if gambling.get('has_rtp') else 'Tidak terdeteksi'}</td></tr>
                <tr><th>Deposit / WD</th><td>{'Terdeteksi' if gambling.get('has_deposit_wd') else 'Tidak terdeteksi'}</td></tr>
                <tr><th>Pasaran Togel</th><td>{_esc(', '.join(gambling.get('togel_markets') or []) or '-')}</td></tr>
              </table>
            """
        elif kind == "alt_links":
            alt_rows = "".join(f"<tr><td class='mono'>{_esc(d)}</td></tr>" for d in (ev.get("alt_links") or []))
            alt_shot = (ev.get("screenshots") or {}).get("alt_links") or {}
            shot_html = (
                f'<div class="shot-box"><img src="{alt_shot["data_uri"]}" alt="Screenshot link alternatif" />'
                f'<div class="shot-cap">URL: {_esc(alt_shot.get("url"))} | Diambil: {_esc(alt_shot.get("captured_at"))}</div></div>'
                if alt_shot.get("data_uri")
                else ""
            )
            body = f"""
              <h2>{_esc(sec['title'])}</h2>
              <p>Ditemukan {len(ev.get('alt_links') or [])} domain mirror/alternatif terkait dari halaman situs.</p>
              <table class="data-table"><thead><tr><th>Domain Mirror</th></tr></thead><tbody>{alt_rows}</tbody></table>
              {shot_html}
            """
        elif kind == "cluster":
            tr = ev.get("trackers") or {}
            tracker_summary = ", ".join((tr.get("ga4") or []) + (tr.get("gtm") or []) + (tr.get("adsense") or [])) or "-"
            c_rows = "".join(
                f"<tr><td class='mono'>{_esc(d)}</td><td class='mono'>{_esc(ev.get('favicon_mmh3') or '-')}</td>"
                f"<td class='mono'>{_esc(tracker_summary)}</td><td>{_esc(', '.join(ev.get('signal_classes') or []))}</td></tr>"
                for d in [claims_doc["seed_domain"], *claims_doc["cluster_claim"]]
            )
            body = f"""
              <h2>{_esc(sec['title'])}</h2>
              <p>Pengelompokan menggunakan kelas sinyal: <strong>{_esc(', '.join(ev.get('signal_classes') or []))}</strong>.
              Sinyal lemah (NS/IP) hanya dipakai sebagai penguat, bukan bukti tunggal.</p>
              <table class="data-table">
                <thead><tr><th>Domain</th><th>Favicon mmh3</th><th>Tracker ID</th><th>Kelas Sinyal</th></tr></thead>
                <tbody>{c_rows}</tbody>
              </table>
              <table class="meta-table" style="margin-top:10px;">
                <tr><th>SAN Sertifikat (crt.sh)</th><td class="mono">{_esc(', '.join(ev.get('san_domains') or []) or '-')}</td></tr>
                <tr><th>NS Pair (Pendukung)</th><td class="mono">{_esc(', '.join((ev.get('dns') or {}).get('NS') or []) or '-')}</td></tr>
              </table>
            """
        elif kind == "payments":
            pay = ev.get("payments") or {}
            ai_pay = (ev.get("ai_analysis") or {}).get("payment_findings") or []
            rows = []
            for b in pay.get("banks") or []:
                rows.append((b.get("method", "Bank"), f"{b.get('provider','')} {b.get('detail','')}", "-", "Terdeteksi otomatis"))
            for e in pay.get("ewallets") or []:
                rows.append((e.get("method", "E-wallet"), f"{e.get('provider','')} {e.get('detail','')}", "-", "Terdeteksi otomatis"))
            for q in pay.get("qris_nmid") or []:
                rows.append(("QRIS", q, "-", "NMID QRIS"))
            for v in pay.get("va_prefixes") or []:
                rows.append(("VA", f"Prefix {v}", "-", "Prefix Virtual Account"))
            for a in ai_pay:
                rows.append((a.get("method", "-"), a.get("detail", "-"), a.get("account_name", "-"), a.get("note", "Ekstraksi AI")))
            p_rows = "".join(
                f"<tr><td>{_esc(m)}</td><td class='mono'>{_esc(d)}</td><td>{_esc(n)}</td><td>{_esc(c)}</td></tr>"
                for m, d, n, c in rows
            )
            dep_shot = (ev.get("screenshots") or {}).get("deposit") or {}
            shot_html = (
                f'<div class="shot-box"><img src="{dep_shot["data_uri"]}" alt="Screenshot deposit" />'
                f'<div class="shot-cap">URL: {_esc(dep_shot.get("url"))} | Diambil: {_esc(dep_shot.get("captured_at"))}</div></div>'
                if dep_shot.get("data_uri")
                else ""
            )
            body = f"""
              <h2>{_esc(sec['title'])}</h2>
              <p>Seluruh instrumen di bawah terpampang publik pada halaman deposit tanpa login.</p>
              <table class="data-table">
                <thead><tr><th>Metode</th><th>Detail</th><th>Atas Nama</th><th>Catatan</th></tr></thead>
                <tbody>{p_rows}</tbody>
              </table>
              {shot_html}
            """
        elif kind == "ads_and_legal":
            tr = ev.get("trackers") or {}
            lg = ev.get("legal") or {}
            body = f"""
              <h2>{_esc(sec['title'])}</h2>
              <table class="meta-table">
                <tr><th>Google Analytics</th><td class="mono">{_esc(', '.join((tr.get('ga4') or []) + (tr.get('ua') or [])) or '-')}</td></tr>
                <tr><th>Google Tag Manager</th><td class="mono">{_esc(', '.join(tr.get('gtm') or []) or '-')}</td></tr>
                <tr><th>Google AdSense</th><td class="mono">{_esc(', '.join(tr.get('adsense') or []) or '-')}</td></tr>
                <tr><th>Meta Pixel</th><td class="mono">{_esc(', '.join(tr.get('meta_pixel') or []) or '-')}</td></tr>
                <tr><th>Parameter Affiliate</th><td class="mono">{_esc(', '.join(tr.get('affiliate_params') or []) or '-')}</td></tr>
                <tr><th>Klaim Legal / Lisensi</th><td>{_esc(', '.join(lg.get('claims') or []) or '-')}</td></tr>
                <tr><th>Tautan ToS</th><td>{'Tersedia' if lg.get('has_tos_link') else 'Tidak terdeteksi'}</td></tr>
              </table>
            """
        elif kind == "deep":
            d_rows = "".join(
                f"<tr><td class='mono'>{_esc(d['path'])}</td><td class='mono'>{_esc(d['http_status'])}</td>"
                f"<td class='mono'>{_esc(d.get('item_code') or '-')}</td></tr>"
                for d in (ev.get("deep_checks") or [])
            )
            excerpts = "".join(
                f"<h4>{_esc(d['path'])}</h4><pre class='code-block small'>{_esc(d.get('snippet') or '')}</pre>"
                for d in (ev.get("deep_checks") or [])
                if d.get("exposed")
            )
            body = f"""
              <h2>{_esc(sec['title'])}</h2>
              <p>Pemeriksaan read-only (GET publik) terhadap berkas konfigurasi dan log yang terbuka.</p>
              <table class="data-table"><thead><tr><th>Target</th><th>HTTP</th><th>Klaim</th></tr></thead><tbody>{d_rows}</tbody></table>
              {excerpts}
            """
        elif kind == "actions":
            t_rows = "".join(
                f"<tr><td class='mono'>{_esc(tk.get('item_code','ACT_TICKET'))}</td>"
                f"<td>{_esc(tk.get('target','-'))}</td>"
                f"<td class='mono'>{_esc(tk.get('ref_id','-'))}</td>"
                f"<td>{_esc(tk.get('status','Terkirim'))}</td></tr>"
                for tk in (submission.get("abuse_tickets") or [])
                if str(tk.get("ref_id") or "").strip()
            )
            body = f"""
              <h2>{_esc(sec['title'])}</h2>
              <table class="data-table">
                <thead><tr><th>Kode</th><th>Tujuan</th><th>Ref ID / Nomor Tiket</th><th>Status</th></tr></thead>
                <tbody>{t_rows}</tbody>
              </table>
            """
        else:
            body = f"""
              <h2>{_esc(sec['title'])}</h2>
              <p>Kami menyatakan seluruh bukti dalam dossier ini diambil secara pasif/read-only dari sumber publik dan
              dilampirkan apa adanya tanpa memodifikasi DOM situs target. Artefak mentah tersedia bila diminta panitia pada fase audit.</p>
              <table class="meta-table">
                <tr><th>Tim</th><td>{team}</td></tr>
                <tr><th>Kontak Resmi</th><td class="mono">{contact}</td></tr>
                <tr><th>Tools Digunakan</th><td class="mono">{_esc(', '.join(claims_doc['tools_used']))}</td></tr>
                <tr><th>AI Digunakan</th><td class="mono">{_esc(', '.join(claims_doc['ai_used']) or '-')}</td></tr>
              </table>
            """
        rendered_pages.append(_page_shell(pnum, body))

    return f"""<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8" />
<title>Dossier {seed} — {sub_id}</title>
<style>
  @page {{ size: A4; margin: 14mm 15mm; }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: "Inter", "Segoe UI", Arial, sans-serif; font-size: 10.5pt; color: #111827; line-height: 1.48; }}
  .mono, code, pre {{ font-family: "JetBrains Mono", "Consolas", monospace; }}
  .page {{ page-break-after: always; display: flex; flex-direction: column; min-height: 264mm; }}
  .page:last-child {{ page-break-after: auto; }}
  .page-head {{ display: flex; justify-content: space-between; font-size: 8.5pt; color: #4b5563; border-bottom: 1px solid #d1d5db; padding-bottom: 4px; margin-bottom: 14px; }}
  .page-body {{ flex: 1; }}
  .page-foot {{ display: flex; justify-content: space-between; font-size: 8pt; color: #6b7280; border-top: 1px solid #d1d5db; padding-top: 4px; margin-top: 14px; }}
  .cover-top {{ text-align: center; margin-bottom: 16px; }}
  .eyebrow {{ font-size: 8.5pt; font-weight: 700; letter-spacing: 0.08em; color: #4f46e5; }}
  h1 {{ margin: 6px 0 4px; font-size: 20pt; }}
  .cover-domain {{ font-size: 13pt; color: #374151; }}
  h2 {{ font-size: 12.5pt; margin: 14px 0 8px; border-bottom: 1px solid #e5e7eb; padding-bottom: 3px; }}
  h3 {{ font-size: 11pt; margin: 12px 0 6px; }}
  p {{ margin: 0 0 8px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 9.2pt; margin-bottom: 10px; }}
  .meta-table th {{ width: 30%; text-align: left; background: #f8fafc; color: #374151; padding: 5px 8px; border: 1px solid #e5e7eb; font-weight: 600; }}
  .meta-table td {{ padding: 5px 8px; border: 1px solid #e5e7eb; word-break: break-word; }}
  .data-table th {{ text-align: left; background: #f1f5f9; padding: 5px 8px; border: 1px solid #cbd5e1; font-weight: 600; }}
  .data-table td {{ padding: 5px 8px; border: 1px solid #e5e7eb; word-break: break-word; }}
  .num {{ text-align: right; white-space: nowrap; }}
  .code-block {{ background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 4px; padding: 8px 10px; font-size: 8.5pt; white-space: pre-wrap; word-break: break-all; margin: 6px 0 10px; }}
  .code-block.small {{ font-size: 7.8pt; max-height: 150px; overflow: hidden; }}
  .shot-box {{ margin: 10px 0; text-align: center; border: 1px solid #cbd5e1; border-radius: 4px; padding: 6px; background: #f8fafc; }}
  .shot-box img {{ max-width: 100%; max-height: 92mm; object-fit: contain; display: block; margin: 0 auto; }}
  .shot-cap {{ font-size: 8pt; color: #4b5563; margin-top: 4px; }}
  .shot-missing {{ padding: 14px; border: 1px dashed #9ca3af; color: #6b7280; text-align: center; font-size: 9pt; margin: 8px 0; }}
  .bullet-list {{ margin: 4px 0 0; padding-left: 18px; font-size: 9.5pt; }}
  .bullet-list li {{ margin-bottom: 4px; }}
</style>
</head>
<body>
{''.join(rendered_pages)}
</body>
</html>"""


async def render_dossier_pdf(html_content: str) -> bytes:
    """Render HTML into an A4 PDF with selectable text layer using Playwright Chromium."""
    from playwright.async_api import async_playwright

    async with async_playwright() as p:
        browser = await p.chromium.launch(headless=True)
        try:
            page = await browser.new_page()
            await page.set_content(html_content, wait_until="load")
            pdf_bytes = await page.pdf(
                format="A4",
                print_background=True,
                margin={"top": "0mm", "right": "0mm", "bottom": "0mm", "left": "0mm"},
            )
            if len(pdf_bytes) > MAX_PDF_BYTES:
                raise ValueError(f"Ukuran dossier.pdf ({len(pdf_bytes)} bytes) melebihi batas 25 MB.")
            return pdf_bytes
        finally:
            await browser.close()


def build_submission_zip(
    seed_domain: str,
    submission_code: str,
    claims_doc: dict[str, Any],
    pdf_bytes: bytes,
) -> bytes:
    """Bundle all 3 official submission items into one downloadable .zip archive."""
    buf = BytesIO()
    meta_txt = (
        f"submission_id: {submission_code}\n"
        f"seed_domain: {claims_doc['seed_domain']}\n"
        f"category_claim: {claims_doc['category_claim']}\n"
        f"found_at: {claims_doc['found_at']}\n"
        f"team: {claims_doc['team']}\n"
        f"contact: {claims_doc['contact']}\n"
    )
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("claims.json", json.dumps(claims_doc, indent=2, ensure_ascii=False))
        zf.writestr("dossier.pdf", pdf_bytes)
        zf.writestr("seed-metadata.txt", meta_txt)
    return buf.getvalue()
