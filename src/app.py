"""FastAPI review gallery, pipeline control, & atomic batch export API."""

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from datetime import datetime, timezone
import logging
import os
from pathlib import Path
import threading
import time
from typing import Any, Literal, Optional

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field

from src.auth import (
    SESSION_COOKIE_NAME,
    SESSION_TTL_SECONDS,
    create_session_token,
    verify_password,
    verify_session_token,
)
from src.db import SupabaseDB, load_dotenv
from src.normalizer import MAX_BATCH_ITEMS

logger = logging.getLogger(__name__)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
TEMPLATES_DIR = PROJECT_ROOT / "templates"
STATIC_DIR = PROJECT_ROOT / "static"
REVIEWABLE_STATUSES = ("ai_scored", "triaged", "verified")
ILLEGAL_AI_CATEGORIES = frozenset({"judol", "pinjol", "phishing", "scam"})
MAX_NOTE_CHARS = 140


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=64)
    password: str = Field(..., min_length=1, max_length=256)


class EnrichSubmissionRequest(BaseModel):
    seed_domain: str = Field(..., min_length=3, max_length=255)
    url_id: Optional[int] = None
    category_claim: Optional[Literal["judol", "penipuan", "ilegal_lain", "tidak_yakin"]] = None
    team_name: str = Field(default="", max_length=120)
    contact_email: str = Field(default="", max_length=160)
    include_browser: bool = True
    include_deep_checks: bool = True
    include_ai: bool = True


class UpdateSubmissionRequest(BaseModel):
    category_claim: Optional[Literal["judol", "penipuan", "ilegal_lain", "tidak_yakin"]] = None
    team_name: Optional[str] = Field(default=None, max_length=120)
    contact_email: Optional[str] = Field(default=None, max_length=160)
    cluster_domains: Optional[list[str]] = None
    abuse_tickets: Optional[list[dict[str, Any]]] = None
    status: Optional[Literal["draft", "ready", "submitted"]] = None


class ExportNextRequest(BaseModel):
    reviewer: Optional[str] = Field(default=None, description="Nama reviewer (default dari REVIEWER_NAME).")
    limit: int = Field(default=MAX_BATCH_ITEMS, ge=1, le=MAX_BATCH_ITEMS)


class AutoSubmitRequest(BaseModel):
    reviewer: Optional[str] = None
    mode: Literal["review_first", "full_auto"] = "review_first"
    limit: int = Field(default=MAX_BATCH_ITEMS, ge=1, le=MAX_BATCH_ITEMS)
    min_confidence: float = Field(default=0.80, ge=0.0, le=1.0)
    target_url: Optional[str] = None


class BatchAutoSubmitRequest(BaseModel):
    reviewer: Optional[str] = None
    target_url: Optional[str] = None


class ReviewLockRequest(BaseModel):
    reviewer: Optional[str] = None
    url_id: Optional[int] = None
    ttl_minutes: int = Field(default=15, ge=1, le=120)


class ReviewDecisionRequest(BaseModel):
    reviewer: Optional[str] = None
    action: Literal["approve", "approve_note", "skip"]
    note: Optional[str] = Field(default=None, max_length=MAX_NOTE_CHARS)


class SubmissionStatusRequest(BaseModel):
    status: Literal["submitted", "claimed_external"]
    reviewer: Optional[str] = None


class IngestUrlsRequest(BaseModel):
    urls_text: str = Field(..., min_length=1)
    source: str = Field(default="manual", max_length=40)


class CollectRequest(BaseModel):
    mode: Literal["tail", "feeds", "crtsh"] = "tail"
    limit: int = Field(default=15, ge=1, le=100)
    duration: float = Field(default=15.0, ge=3.0, le=90.0)
    backfill: int = Field(default=2000, ge=100, le=10000)
    keywords: Optional[list[str]] = None
    days: int = Field(default=7, ge=1, le=30)


class VerifyQueueRequest(BaseModel):
    limit: int = Field(default=5, ge=1, le=100)
    concurrency: int = Field(default=3, ge=1, le=6)
    timeout_ms: int = Field(default=15000, ge=3000, le=45000)


class TriagePromptRequest(BaseModel):
    limit: int = Field(default=30, ge=1, le=300)
    batch_size: int = Field(default=30, ge=1, le=50)


class TriageImportRequest(BaseModel):
    raw_text: str = Field(..., min_length=2)


class TriageApiRequest(BaseModel):
    limit: int = Field(default=10, ge=1, le=50)


def _resolve_reviewer(reviewer: Optional[str]) -> str:
    load_dotenv()
    name = (reviewer or os.getenv("REVIEWER_NAME", "")).strip()
    if not name:
        raise HTTPException(status_code=400, detail="reviewer wajib diisi (body atau REVIEWER_NAME).")
    return name


SIGNED_URL_TTL_S = 3600
SIGNED_URL_REUSE_S = 3000  # pakai ulang signed URL sampai berumur 50 menit
_SIGNED_URL_CACHE: dict[tuple[int, str], tuple[str, float]] = {}
_SIGNED_URL_LOCK = threading.Lock()
_IO_POOL = ThreadPoolExecutor(max_workers=8, thread_name_prefix="review-io")


def _cache_get(db: Any, path: str, now: float) -> Optional[str]:
    with _SIGNED_URL_LOCK:
        hit = _SIGNED_URL_CACHE.get((id(db), path))
    if hit and now - hit[1] < SIGNED_URL_REUSE_S:
        return hit[0]
    return None


def _cache_put(db: Any, mapping: dict[str, str], now: float) -> None:
    with _SIGNED_URL_LOCK:
        if len(_SIGNED_URL_CACHE) > 2000:
            _SIGNED_URL_CACHE.clear()
        for path, url in mapping.items():
            _SIGNED_URL_CACHE[(id(db), path)] = (url, now)


def _sign_missing(db: Any, paths: list[str]) -> dict[str, str]:
    """Bulk sign kalau db mendukung; sisanya (atau semuanya) satu per satu paralel."""
    signed: dict[str, str] = {}
    if hasattr(db, "create_signed_urls"):
        try:
            signed = dict(db.create_signed_urls(paths, expires_in=SIGNED_URL_TTL_S))
        except Exception:
            signed = {}
    leftover = [p for p in paths if p not in signed]
    if leftover and hasattr(db, "create_signed_url"):
        def _one(p: str) -> tuple[str, Optional[str]]:
            try:
                return p, db.create_signed_url(p, expires_in=SIGNED_URL_TTL_S)
            except Exception:
                return p, None

        for p, url in _IO_POOL.map(_one, leftover):
            if url:
                signed[p] = url
    return signed


def _attach_many(db: Any, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Tambahkan screenshot_url ke banyak baris dengan cache + bulk signing."""
    now = time.monotonic()
    urls: dict[str, str] = {}
    missing: list[str] = []
    for path in {r.get("screenshot_path") for r in rows if r.get("screenshot_path")}:
        cached = _cache_get(db, path, now)
        if cached:
            urls[path] = cached
        else:
            missing.append(path)
    if missing:
        fresh = _sign_missing(db, missing)
        _cache_put(db, fresh, now)
        urls.update(fresh)

    out: list[dict[str, Any]] = []
    for row in rows:
        item = dict(row)
        path = item.get("screenshot_path")
        item["screenshot_url"] = urls.get(path) if path else None
        out.append(item)
    return out


def _attach_signed_url(db: Any, row: dict[str, Any]) -> dict[str, Any]:
    """Versi 1 baris (dipakai endpoint lock)."""
    return _attach_many(db, [row])[0]


def _compute_asset_version() -> str:
    mtimes = []
    for name in ("styles.css", "app.js"):
        p = STATIC_DIR / name
        if p.is_file():
            mtimes.append(str(int(p.stat().st_mtime)))
    return "-".join(mtimes) or "1"


def create_app(
    db: Optional[Any] = None,
    *,
    verifier_factory: Optional[Any] = None,
    collector_fn: Optional[Any] = None,
    ai_client: Optional[Any] = None,
    submitter_fn: Optional[Any] = None,
    auth_enabled: Optional[bool] = None,
) -> FastAPI:
    state: dict[str, Any] = {"db": db, "owns_db": db is None}
    enforce_auth = (db is None) if auth_enabled is None else bool(auth_enabled)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        try:
            yield
        finally:
            cur_db = state.get("db")
            if state.get("owns_db") and cur_db is not None and hasattr(cur_db, "close"):
                try:
                    cur_db.close()
                except Exception:
                    logger.exception("Failed to close SupabaseDB client during shutdown")

    app = FastAPI(title="id-scam-pipeline Review Dashboard", lifespan=lifespan)
    app.add_middleware(GZipMiddleware, minimum_size=1024)
    if STATIC_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
    templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

    def _session_user(request: Request) -> Optional[str]:
        return verify_session_token(request.cookies.get(SESSION_COOKIE_NAME))

    def _effective_reviewer(request: Request, fallback: Optional[str] = None) -> str:
        session_user = getattr(request.state, "username", None)
        if session_user:
            return str(session_user)
        return _resolve_reviewer(fallback)

    @app.middleware("http")
    async def auth_and_security_headers(request: Request, call_next: Any) -> Any:
        load_dotenv()
        path = request.url.path
        username = _session_user(request)
        request.state.username = username

        is_public = (
            path in ("/login", "/health", "/api/auth/login", "/api/auth/logout", "/api/auth/me")
            or path.startswith("/static/")
        )
        if enforce_auth and not is_public and not username:
            if path.startswith("/api/"):
                response: Any = JSONResponse({"detail": "Silakan login terlebih dahulu."}, status_code=401)
            else:
                response = RedirectResponse(url="/login", status_code=303)
        else:
            response = await call_next(request)

        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        return response

    def get_db() -> Any:
        if state["db"] is None:
            state["db"] = SupabaseDB.from_env()
        return state["db"]

    @app.get("/login", response_class=HTMLResponse)
    def login_page(request: Request) -> Any:
        if getattr(request.state, "username", None):
            return RedirectResponse(url="/", status_code=303)
        return templates.TemplateResponse(
            request=request,
            name="login.html",
            context={"asset_version": _compute_asset_version()},
        )

    @app.post("/api/auth/login")
    def auth_login(payload: LoginRequest) -> JSONResponse:
        user = get_db().get_user_by_username(payload.username)
        if not user or not verify_password(payload.password, str(user.get("password_hash") or "")):
            raise HTTPException(status_code=401, detail="Username atau password salah.")
        canonical_username = str(user["username"])
        token = create_session_token(canonical_username)
        resp = JSONResponse({"ok": True, "username": canonical_username})
        resp.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=token,
            max_age=SESSION_TTL_SECONDS,
            httponly=True,
            samesite="lax",
            path="/",
        )
        return resp

    @app.post("/api/auth/logout")
    def auth_logout() -> JSONResponse:
        resp = JSONResponse({"ok": True})
        resp.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
        return resp

    @app.get("/api/auth/me")
    def auth_me(request: Request) -> dict[str, Any]:
        username = getattr(request.state, "username", None)
        return {
            "authenticated": bool(username),
            "username": username,
            "auth_enabled": enforce_auth,
        }

    @app.get("/", response_class=HTMLResponse)
    def index(request: Request) -> HTMLResponse:
        load_dotenv()
        session_user = getattr(request.state, "username", None)
        default_reviewer = session_user or os.getenv("REVIEWER_NAME", "member-1").strip() or "member-1"
        raw_target = os.getenv("SUBMIT_TARGET_URL", "http://127.0.0.1:8001").strip() or "http://127.0.0.1:8001"
        portal_browser_url = raw_target.replace("http://mock-target:", "http://127.0.0.1:")
        return templates.TemplateResponse(
            request=request,
            name="index.html",
            context={
                "default_reviewer": default_reviewer,
                "auth_enabled": enforce_auth,
                "submit_target_url": raw_target,
                "portal_browser_url": portal_browser_url,
                "asset_version": _compute_asset_version(),
            },
        )

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    # --- Pipeline Control Endpoints (100% controllable from UI) ---

    @app.post("/api/pipeline/ingest")
    def pipeline_ingest(payload: IngestUrlsRequest) -> dict[str, Any]:
        """Normalisasi & simpan daftar URL manual (1 per baris) dengan ON CONFLICT DO NOTHING."""
        lines = [ln.strip() for ln in payload.urls_text.splitlines() if ln.strip()]
        inserted = get_db().insert_urls(lines, source=payload.source.strip() or "manual", status="new")
        return {
            "submitted_lines": len(lines),
            "inserted_count": len(inserted),
            "skipped_or_dup": max(0, len(lines) - len(inserted)),
            "inserted": inserted,
        }

    @app.post("/api/pipeline/collect")
    async def pipeline_collect(payload: Optional[CollectRequest] = None) -> dict[str, Any]:
        """Berburu domain baru secara pasif via Certificate Transparency (CT Log / crt.sh) -> simpan ke DB."""
        req = payload or CollectRequest()
        try:
            if collector_fn is not None:
                candidates = await collector_fn(req)
            else:
                from src.cert_collector import (
                    DEFAULT_CRTSH_KEYWORDS,
                    fetch_crtsh,
                    tail_multi_ct_logs,
                )

                if req.mode == "feeds":
                    from src.discover import fetch_all_feeds

                    candidates = await fetch_all_feeds(
                        limit_per_feed=req.limit,
                        indonesia_only=True,
                        verbose=False,
                    )
                elif req.mode == "crtsh":
                    kws = req.keywords or list(DEFAULT_CRTSH_KEYWORDS)
                    candidates = await fetch_crtsh(
                        keywords=kws,
                        max_age_days=req.days,
                        limit=req.limit,
                        verbose=False,
                    )
                else:
                    candidates = await tail_multi_ct_logs(
                        backfill=req.backfill,
                        duration_s=req.duration,
                        limit=req.limit,
                        verbose=False,
                    )
        except Exception as exc:
            raise HTTPException(status_code=502, detail=f"Collector gagal: {exc}") from exc

        rows_to_insert = [
            {
                "raw_url": f"https://{c.normalized_url}" if hasattr(c, "normalized_url") else str(c["raw_url"]),
                "source": getattr(c, "source", f"ct_{req.mode}") if hasattr(c, "source") else c.get("source", f"ct_{req.mode}"),
                "ai_category": getattr(c, "category_hint", None) if hasattr(c, "category_hint") else c.get("ai_category"),
                "ai_note": f"CT match: {c.matched_rule}"[:MAX_NOTE_CHARS] if hasattr(c, "matched_rule") else c.get("ai_note"),
            }
            for c in candidates
        ]
        inserted = await asyncio.to_thread(get_db().insert_urls, rows_to_insert, f"ct_{req.mode}", "new")
        return {
            "mode": req.mode,
            "found_count": len(candidates),
            "inserted_count": len(inserted),
            "items": inserted,
        }

    @app.post("/api/pipeline/verify")
    async def pipeline_verify(payload: Optional[VerifyQueueRequest] = None) -> dict[str, Any]:
        """Ambil antrean status='new', buka di headless browser, kompres JPEG <= 150 KB & upload ke Supabase Storage."""
        from src.verify import SafeBrowserVerifier, extract_clean_text

        req = payload or VerifyQueueRequest()
        cur_db = get_db()
        queue = await asyncio.to_thread(cur_db.fetch_queue, "new", req.limit)
        if not queue:
            return {"processed": 0, "verified": 0, "dead_or_blocked": 0, "items": []}

        sem = asyncio.Semaphore(req.concurrency)
        make_verifier = verifier_factory or (
            lambda: SafeBrowserVerifier(
                timeout_ms=req.timeout_ms,
                uploader=cur_db.upload_screenshot,
            )
        )

        async def _verify_one(verifier: Any, row: dict[str, Any]) -> dict[str, Any]:
            async with sem:
                res = await verifier.verify_url(row["raw_url"], url_id=row["id"])
                clean_txt = extract_clean_text(res.raw_html or "")
                updated = await asyncio.to_thread(
                    cur_db.update_status,
                    row["id"],
                    res.status,
                    final_url=res.final_url,
                    final_normalized_url=res.final_normalized_url,
                    http_status=res.http_status,
                    page_title=res.page_title,
                    clean_text=clean_txt,
                    screenshot_path=res.screenshot_path,
                    error_code=res.error_code,
                    error_detail=res.error_detail,
                )
                return {
                    "id": row["id"],
                    "normalized_url": row["normalized_url"],
                    "status": res.status,
                    "http_status": res.http_status,
                    "screenshot_path": res.screenshot_path,
                    "error_code": res.error_code,
                    "updated": updated is not None,
                }

        try:
            async with make_verifier() as verifier:
                results = list(await asyncio.gather(*(_verify_one(verifier, row) for row in queue)))
        except Exception as exc:
            raise HTTPException(status_code=500, detail=f"Verifier browser gagal: {exc}") from exc

        verified_cnt = sum(1 for r in results if r["status"] == "verified")
        dead_cnt = len(results) - verified_cnt
        return {
            "processed": len(results),
            "verified": verified_cnt,
            "dead_or_blocked": dead_cnt,
            "items": results,
        }

    @app.post("/api/pipeline/reverify-approved")
    async def pipeline_reverify_approved(payload: Optional[VerifyQueueRequest] = None) -> dict[str, Any]:
        """Cek ulang link status='approved' terlama sebelum hari-H; yang mati/Trust+ otomatis pindah ke dead_or_blocked."""
        from src.worker import run_reverify_approved_pass

        req = payload or VerifyQueueRequest(limit=10, concurrency=4, timeout_ms=9000)
        cur_db = get_db()
        return await run_reverify_approved_pass(
            cur_db,
            batch_size=req.limit,
            concurrency=req.concurrency,
            timeout_ms=req.timeout_ms,
            verifier_factory=verifier_factory,
        )

    @app.post("/api/pipeline/triage/export-prompts")
    def pipeline_triage_export_prompts(payload: Optional[TriagePromptRequest] = None) -> dict[str, Any]:
        """Generate batch prompt (30 situs/prompt) siap copy-paste ke DeepSeek web-chat."""
        from src.ai_triage import export_batch_prompts

        req = payload or TriagePromptRequest()
        rows = get_db().fetch_queue(status="verified", limit=req.limit)
        prompts = export_batch_prompts(rows, batch_size=req.batch_size) if rows else []
        return {"site_count": len(rows), "batch_count": len(prompts), "prompts": prompts}

    @app.post("/api/pipeline/triage/import")
    def pipeline_triage_import(payload: TriageImportRequest) -> dict[str, Any]:
        """Impor jawaban JSON dari DeepSeek web-chat dan simpan ke DB (status -> triaged)."""
        from src.ai_triage import import_batch_response

        try:
            results = import_batch_response(payload.raw_text, db=get_db())
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {
            "imported_count": len(results),
            "items": [r.to_dict() for r in results],
        }

    @app.post("/api/pipeline/triage/api")
    def pipeline_triage_api(payload: Optional[TriageApiRequest] = None) -> dict[str, Any]:
        """Jalankan klasifikasi DeepSeek via openai SDK untuk antrean status='verified'."""
        from src.ai_triage import create_deepseek_client, triage_site

        req = payload or TriageApiRequest()
        cur_db = get_db()
        rows = cur_db.fetch_queue(status="verified", limit=req.limit)
        if not rows:
            return {"triaged_count": 0, "items": []}

        try:
            sdk_client = ai_client or create_deepseek_client()
        except RuntimeError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        triaged: list[dict[str, Any]] = []
        for row in rows:
            res = triage_site(
                normalized_url=str(row.get("normalized_url") or ""),
                page_title=str(row.get("page_title") or ""),
                clean_text=str(row.get("clean_text") or ""),
                client=sdk_client,
                url_id=row["id"],
            )
            cur_db.update_status(
                row["id"],
                status="triaged",
                ai_category=res.category,
                ai_confidence=res.confidence,
                ai_note=res.reason_140,
            )
            triaged.append(res.to_dict())
        return {"triaged_count": len(triaged), "items": triaged}

    async def _run_submit_and_record(
        cur_db: Any,
        batch_id: int,
        items: list[dict[str, Any]],
        reviewer: str,
        target_url: Optional[str],
    ) -> dict[str, Any]:
        from src.submitter import submit_batch_playwright, validate_submit_target_url

        if target_url is not None:
            try:
                target_url = validate_submit_target_url(target_url)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc

        links = [
            str(it.get("final_normalized_url") or it["normalized_url"])
            for it in items
            if it.get("final_normalized_url") or it.get("normalized_url")
        ]
        run_submit = submitter_fn or submit_batch_playwright
        try:
            submit_res = await run_submit(links, reporter=reviewer, target_url=target_url)
        except Exception as exc:
            return {
                "ok": False,
                "status": "failed",
                "target_url": target_url or os.getenv("SUBMIT_TARGET_URL", "http://127.0.0.1:8001"),
                "submitted_links": [],
                "duplicate_links": [],
                "detail": f"Gagal membuka portal target: {exc}",
            }

        res_dict = submit_res.to_dict() if hasattr(submit_res, "to_dict") else dict(submit_res)
        if res_dict.get("ok"):
            await asyncio.to_thread(cur_db.update_batch_urls_status, batch_id, "submitted", reviewer)
            dup_set = set(res_dict.get("duplicate_links") or [])
            if dup_set:
                for it in items:
                    effective_url = it.get("final_normalized_url") or it.get("normalized_url")
                    if effective_url in dup_set and it.get("id") is not None:
                        await asyncio.to_thread(
                            cur_db.update_status,
                            int(it["id"]),
                            "claimed_external",
                            reviewed_by=reviewer,
                        )
        return res_dict

    @app.post("/api/pipeline/auto-submit")
    async def pipeline_auto_submit(
        request: Request,
        payload: Optional[AutoSubmitRequest] = None,
    ) -> dict[str, Any]:
        """Auto-submit batch ke portal target via Playwright (mode: review_first | full_auto)."""
        from src.submitter import validate_submit_target_url

        req = payload or AutoSubmitRequest()
        if req.target_url is not None:
            try:
                validate_submit_target_url(req.target_url)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc

        reviewer = _effective_reviewer(request, req.reviewer)
        cur_db = get_db()
        auto_approved = 0

        if req.mode == "full_auto":
            # Only auto-approve items actually scored by AI above min_confidence;
            # never promote un-triaged `verified` rows whose ai_category is only a keyword hint.
            candidates = await asyncio.to_thread(
                cur_db.fetch_review_queue,
                ("ai_scored", "triaged"),
                req.limit * 2,
            )
            now_iso = datetime.now(timezone.utc).isoformat()
            for row in candidates:
                if auto_approved >= req.limit:
                    break
                row_status = str(row.get("status") or "")
                if row_status not in ("triaged", "ai_scored"):
                    continue
                cat = str(row.get("ai_category") or "").strip().lower()
                if cat not in ILLEGAL_AI_CATEGORIES:
                    continue
                conf = row.get("ai_confidence")
                if conf is None or float(conf) < req.min_confidence:
                    continue
                await asyncio.to_thread(
                    cur_db.update_status,
                    int(row["id"]),
                    "approved",
                    reviewed_by=f"auto:{reviewer}",
                    reviewed_at=now_iso,
                    locked_by=None,
                    locked_at=None,
                )
                auto_approved += 1

        batch = await asyncio.to_thread(cur_db.export_next_batch, reviewer, req.limit)
        if not batch.get("count") or batch.get("batch_id") is None:
            return {
                "mode": req.mode,
                "auto_approved": auto_approved,
                "batch_id": None,
                "count": 0,
                "links": [],
                "submit": None,
                "detail": "Tidak ada link siap submit untuk mode ini.",
            }

        submit_dict = await _run_submit_and_record(
            cur_db=cur_db,
            batch_id=int(batch["batch_id"]),
            items=batch.get("items") or [],
            reviewer=reviewer,
            target_url=req.target_url,
        )
        return {
            "mode": req.mode,
            "auto_approved": auto_approved,
            "batch_id": batch["batch_id"],
            "count": batch["count"],
            "links": batch["links"],
            "submit": submit_dict,
        }

    @app.post("/api/batches/{batch_id}/auto-submit")
    async def auto_submit_existing_batch(
        batch_id: int,
        request: Request,
        payload: Optional[BatchAutoSubmitRequest] = None,
    ) -> dict[str, Any]:
        """Submit ulang / kirim batch yang sudah di-export ke portal target via Playwright."""
        from src.submitter import validate_submit_target_url

        req = payload or BatchAutoSubmitRequest()
        if req.target_url is not None:
            try:
                validate_submit_target_url(req.target_url)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc

        reviewer = _effective_reviewer(request, req.reviewer)
        cur_db = get_db()
        if hasattr(cur_db, "fetch_batch_by_id"):
            target_batch = await asyncio.to_thread(cur_db.fetch_batch_by_id, batch_id)
        else:
            batches = await asyncio.to_thread(cur_db.fetch_batches, 50)
            target_batch = next((b for b in batches if int(b["id"]) == batch_id), None)
        if target_batch is None or not target_batch.get("items"):
            raise HTTPException(status_code=404, detail=f"Batch #{batch_id} tidak ditemukan atau kosong.")

        submit_dict = await _run_submit_and_record(
            cur_db=cur_db,
            batch_id=batch_id,
            items=target_batch["items"],
            reviewer=reviewer,
            target_url=req.target_url,
        )
        return {"batch_id": batch_id, "count": len(target_batch["items"]), "submit": submit_dict}

    # --- Review Gallery & Atomic Batch Export Endpoints ---

    @app.get("/api/review/queue")
    def review_queue(
        request: Request,
        limit: int = Query(default=15, ge=1, le=100),
        offset: int = Query(default=0, ge=0, le=50000),
        counts: bool = Query(default=True),
        exclude: Optional[str] = Query(default=None, max_length=2000),
        reviewer: Optional[str] = Query(default=None, max_length=64),
        scope: Literal["all", "unscored", "ai_scored"] = Query(default="all"),
    ) -> dict[str, Any]:
        """Galeri siap review. `counts=false`, `exclude=1,2,3`, & `scope=unscored` dipakai UI."""
        cur_db = get_db()
        exclude_ids = [int(x) for x in (exclude or "").split(",") if x.strip().isdigit()][:200]
        session_user = getattr(request.state, "username", None)
        clean_reviewer = session_user or (reviewer.strip() if reviewer and reviewer.strip() else None)
        if scope == "unscored":
            query_statuses: tuple[str, ...] = ("verified",)
        elif scope == "ai_scored":
            query_statuses = ("ai_scored", "triaged")
        else:
            query_statuses = REVIEWABLE_STATUSES

        counts_future = (
            _IO_POOL.submit(cur_db.get_status_counts)
            if counts and hasattr(cur_db, "get_status_counts")
            else None
        )
        reviewer_count_future = (
            _IO_POOL.submit(cur_db.count_review_queue, clean_reviewer, REVIEWABLE_STATUSES)
            if counts and clean_reviewer and hasattr(cur_db, "count_review_queue")
            else None
        )

        extra: dict[str, Any] = {}
        if exclude_ids:
            extra["exclude_ids"] = exclude_ids
        if clean_reviewer:
            extra["reviewer"] = clean_reviewer
        if offset > 0:
            extra["offset"] = offset
        try:
            rows = cur_db.fetch_review_queue(statuses=query_statuses, limit=limit, **extra)
        except TypeError:
            extra.pop("reviewer", None)
            extra.pop("offset", None)
            rows = cur_db.fetch_review_queue(statuses=query_statuses, limit=limit, **extra)
        items = _attach_many(cur_db, rows)

        payload: dict[str, Any] = {"items": items}
        if counts:
            status_counts: dict[str, int] = {}
            if counts_future is not None:
                try:
                    status_counts = counts_future.result(timeout=10)
                except Exception:
                    status_counts = {}
            review_queue_count = sum(status_counts.get(s, 0) for s in REVIEWABLE_STATUSES)
            if reviewer_count_future is not None:
                try:
                    review_queue_count = reviewer_count_future.result(timeout=10)
                except Exception:
                    pass
            payload["counts"] = {
                "total": sum(status_counts.values()),
                "review_queue": review_queue_count,
                "approved": status_counts.get("approved", 0),
                "exported": status_counts.get("exported", 0),
                "submitted": status_counts.get("submitted", 0),
                "claimed_external": status_counts.get("claimed_external", 0),
                "skipped": status_counts.get("skipped", 0),
                "dead_or_blocked": status_counts.get("dead_or_blocked", 0),
                "new": status_counts.get("new", 0),
                "verified": status_counts.get("verified", 0),
            }
        return payload

    @app.post("/api/review/{url_id}/decide")
    def decide_review(url_id: int, request: Request, payload: ReviewDecisionRequest) -> dict[str, Any]:
        """Proses keputusan reviewer: A (approve), N (approve + note <= 140), X (skip)."""
        reviewer = _effective_reviewer(request, payload.reviewer)
        target_status = "skipped" if payload.action == "skip" else "approved"
        fields: dict[str, Any] = {
            "reviewed_by": reviewer,
            "reviewed_at": datetime.now(timezone.utc).isoformat(),
            "locked_by": None,
            "locked_at": None,
        }
        if payload.note is not None:
            fields["ai_note"] = " ".join(payload.note.split())[:MAX_NOTE_CHARS]

        updated = get_db().update_status(url_id, status=target_status, **fields)
        if updated is None:
            raise HTTPException(status_code=404, detail=f"URL id={url_id} tidak ditemukan.")
        return {"item": updated, "action": payload.action}

    @app.post("/api/export-next-20")
    def export_next_20(request: Request, payload: Optional[ExportNextRequest] = None) -> dict[str, Any]:
        """Atomically claim up to 20 approved links, create a batch record, and mark exported."""
        req = payload or ExportNextRequest()
        reviewer = _effective_reviewer(request, req.reviewer)
        return get_db().export_next_batch(reviewer=reviewer, limit=req.limit)

    @app.get("/api/batches")
    def list_batches(limit: int = Query(default=20, ge=1, le=100)) -> dict[str, Any]:
        """Ambil riwayat batch terbaru beserta daftar link & status tiap link."""
        return {"batches": get_db().fetch_batches(limit=limit)}

    @app.post("/api/batches/{batch_id}/status")
    def mark_batch_status(batch_id: int, request: Request, payload: SubmissionStatusRequest) -> dict[str, Any]:
        """Tandai semua link dalam 1 batch sebagai submitted atau claimed_external."""
        reviewer = _effective_reviewer(request, payload.reviewer)
        updated = get_db().update_batch_urls_status(
            batch_id=batch_id,
            status=payload.status,
            reviewer=reviewer,
        )
        if not updated:
            raise HTTPException(status_code=404, detail=f"Batch #{batch_id} tidak ditemukan atau kosong.")
        return {
            "batch_id": batch_id,
            "status": payload.status,
            "updated_count": len(updated),
            "items": updated,
        }

    @app.post("/api/urls/{url_id}/status")
    def mark_url_submission_status(url_id: int, request: Request, payload: SubmissionStatusRequest) -> dict[str, Any]:
        """Tandai 1 URL dalam batch sebagai submitted atau claimed_external."""
        reviewer = _effective_reviewer(request, payload.reviewer)
        updated = get_db().update_status(url_id, status=payload.status, reviewed_by=reviewer)
        if updated is None:
            raise HTTPException(status_code=404, detail=f"URL id={url_id} tidak ditemukan.")
        return {"item": updated}

    @app.post("/api/review/lock")
    def lock_next_for_review(request: Request, payload: Optional[ReviewLockRequest] = None) -> dict[str, Any]:
        """Atomically lock one URL for a reviewer to prevent collisions among 3 reviewers."""
        req = payload or ReviewLockRequest()
        reviewer = _effective_reviewer(request, req.reviewer)
        row = get_db().lock_for_review(
            reviewer=reviewer,
            url_id=req.url_id,
            statuses=REVIEWABLE_STATUSES,
            ttl_minutes=req.ttl_minutes,
        )
        if req.url_id is not None and row is None:
            raise HTTPException(status_code=409, detail="URL tidak ditemukan atau sedang dikunci reviewer lain.")
        return {"locked": _attach_signed_url(get_db(), row) if row else None}

    # --- Hackathon 303 Dossier & Submission Endpoints (seed_domain + claims.json + dossier.pdf) ---

    @app.post("/api/submissions/enrich")
    async def enrich_submission(request: Request, payload: EnrichSubmissionRequest) -> dict[str, Any]:
        """Kumpulkan bukti read-only + AI Netra untuk 1 seed_domain dan simpan draft dossier."""
        from src.dossier_builder import build_claims_and_sections, validate_checklist
        from src.evidence_collector import collect_domain_evidence, normalize_seed_domain

        try:
            seed_domain = normalize_seed_domain(payload.seed_domain)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        reviewer = _effective_reviewer(request)
        evidence = await collect_domain_evidence(
            seed_domain,
            include_browser=payload.include_browser,
            include_deep_checks=payload.include_deep_checks,
            include_ai=payload.include_ai,
            ai_client=ai_client,
        )

        sub_code = f"SUB-{int(time.time() * 1000) % 1_000_000:06d}"
        draft: dict[str, Any] = {
            "submission_code": sub_code,
            "url_id": payload.url_id,
            "seed_domain": seed_domain,
            "category_claim": payload.category_claim or (evidence.get("ai_analysis") or {}).get("category_claim") or "judol",
            "found_at": evidence["found_at"],
            "team_name": payload.team_name.strip(),
            "contact_email": payload.contact_email.strip(),
            "evidence_json": evidence,
            "cluster_domains": list(evidence.get("cluster_domains") or []),
            "abuse_tickets": [],
            "status": "draft",
            "created_by": reviewer,
        }
        claims_doc, sections, score_info = build_claims_and_sections(draft)
        draft["claims_json"] = claims_doc
        draft["category_claim"] = claims_doc["category_claim"]
        draft["raw_score"] = score_info["raw_score"]
        draft["capped_score"] = score_info["capped_score"]

        saved = await asyncio.to_thread(get_db().create_submission, draft)
        checklist = validate_checklist(saved, claims_doc)
        return {
            "submission": saved,
            "claims": claims_doc,
            "score": score_info,
            "checklist": checklist,
            "page_count": 2 + len(sections),
        }

    @app.get("/api/submissions")
    def list_submissions_api(limit: int = Query(default=30, ge=1, le=100)) -> dict[str, Any]:
        """Ambil daftar dossier/submission Hackathon 303 beserta checklist & skornya."""
        from src.dossier_builder import build_claims_and_sections, validate_checklist

        rows = get_db().list_submissions(limit=limit)
        enriched: list[dict[str, Any]] = []
        for row in rows:
            claims_doc, sections, score_info = build_claims_and_sections(row)
            enriched.append(
                {
                    **row,
                    "claims_json": claims_doc,
                    "score": score_info,
                    "checklist": validate_checklist(row, claims_doc),
                    "page_count": 2 + len(sections),
                }
            )
        return {"submissions": enriched}

    @app.patch("/api/submissions/{submission_id}")
    def update_submission_api(submission_id: int, payload: UpdateSubmissionRequest) -> dict[str, Any]:
        """Perbarui metadata, tiket abuse, klaster, atau status submission."""
        from src.dossier_builder import build_claims_and_sections, validate_checklist

        cur_db = get_db()
        existing = cur_db.get_submission(submission_id)
        if existing is None:
            raise HTTPException(status_code=404, detail=f"Submission #{submission_id} tidak ditemukan.")

        merged = dict(existing)
        updates: dict[str, Any] = {}
        if payload.category_claim is not None:
            merged["category_claim"] = payload.category_claim
            updates["category_claim"] = payload.category_claim
        if payload.team_name is not None:
            merged["team_name"] = payload.team_name.strip()
            updates["team_name"] = payload.team_name.strip()
        if payload.contact_email is not None:
            merged["contact_email"] = payload.contact_email.strip()
            updates["contact_email"] = payload.contact_email.strip()
        if payload.cluster_domains is not None:
            merged["cluster_domains"] = payload.cluster_domains
            updates["cluster_domains"] = payload.cluster_domains
        if payload.abuse_tickets is not None:
            merged["abuse_tickets"] = payload.abuse_tickets
            updates["abuse_tickets"] = payload.abuse_tickets
        if payload.status is not None:
            merged["status"] = payload.status
            updates["status"] = payload.status
            if payload.status == "submitted":
                updates["submitted_at"] = datetime.now(timezone.utc).isoformat()

        claims_doc, sections, score_info = build_claims_and_sections(merged)
        updates["claims_json"] = claims_doc
        updates["raw_score"] = score_info["raw_score"]
        updates["capped_score"] = score_info["capped_score"]

        saved = cur_db.update_submission(submission_id, updates) or merged
        return {
            "submission": saved,
            "claims": claims_doc,
            "score": score_info,
            "checklist": validate_checklist(saved, claims_doc),
            "page_count": 2 + len(sections),
        }

    @app.get("/api/submissions/{submission_id}/claims.json")
    def download_submission_claims(submission_id: int) -> Response:
        """Unduh berkas claims.json siap submit."""
        import json as _json
        from src.dossier_builder import build_claims_and_sections

        row = get_db().get_submission(submission_id)
        if row is None:
            raise HTTPException(status_code=404, detail=f"Submission #{submission_id} tidak ditemukan.")
        claims_doc, _, _ = build_claims_and_sections(row)
        body = _json.dumps(claims_doc, indent=2, ensure_ascii=False).encode("utf-8")
        fname = f"{claims_doc['submission_id']}_{claims_doc['seed_domain']}_claims.json"
        return Response(
            content=body,
            media_type="application/json; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{fname}"'},
        )

    @app.get("/api/submissions/{submission_id}/dossier.pdf")
    async def download_submission_pdf(submission_id: int) -> Response:
        """Render dan unduh dossier.pdf (text-layer via Playwright Chromium, <= 25 MB)."""
        from src.dossier_builder import build_claims_and_sections, render_dossier_html, render_dossier_pdf

        row = await asyncio.to_thread(get_db().get_submission, submission_id)
        if row is None:
            raise HTTPException(status_code=404, detail=f"Submission #{submission_id} tidak ditemukan.")
        claims_doc, sections, score_info = build_claims_and_sections(row)
        html_doc = render_dossier_html(row, claims_doc, sections, score_info)
        try:
            pdf_bytes = await render_dossier_pdf(html_doc)
        except Exception as exc:
            raise HTTPException(status_code=502, detail=f"Gagal merender PDF: {exc}") from exc
        fname = f"{claims_doc['submission_id']}_{claims_doc['seed_domain']}_dossier.pdf"
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="{fname}"'},
        )

    @app.get("/api/submissions/{submission_id}/bundle.zip")
    async def download_submission_bundle(submission_id: int) -> Response:
        """Unduh paket lengkap 3 artefak (claims.json + dossier.pdf + seed-metadata.txt)."""
        from src.dossier_builder import (
            build_claims_and_sections,
            build_submission_zip,
            render_dossier_html,
            render_dossier_pdf,
        )

        row = await asyncio.to_thread(get_db().get_submission, submission_id)
        if row is None:
            raise HTTPException(status_code=404, detail=f"Submission #{submission_id} tidak ditemukan.")
        claims_doc, sections, score_info = build_claims_and_sections(row)
        html_doc = render_dossier_html(row, claims_doc, sections, score_info)
        try:
            pdf_bytes = await render_dossier_pdf(html_doc)
        except Exception as exc:
            raise HTTPException(status_code=502, detail=f"Gagal merender PDF: {exc}") from exc
        zip_bytes = build_submission_zip(
            claims_doc["seed_domain"],
            claims_doc["submission_id"],
            claims_doc,
            pdf_bytes,
        )
        fname = f"{claims_doc['submission_id']}_{claims_doc['seed_domain']}.zip"
        return Response(
            content=zip_bytes,
            media_type="application/zip",
            headers={"Content-Disposition": f'attachment; filename="{fname}"'},
        )

    return app


app = create_app()
