from __future__ import annotations

import hashlib
import logging
import shutil
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import (
    BackgroundTasks,
    FastAPI,
    File,
    Form,
    HTTPException,
    Request,
    UploadFile,
)
from fastapi.responses import HTMLResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlmodel import Session, select

from app.analyzer.pipeline import detect_platform, run_scan
from app.config import settings
from app.db import engine, init_db
from app.models import LLMMode, Scan, ScanStatus
from app.output import csv_export, html_export, markdown_export, pdf_export, sarif

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
log = logging.getLogger("apka")

BASE_DIR = Path(__file__).resolve().parent
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))
templates.env.globals["app_name"] = settings.app_name


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    settings.uploads_dir.mkdir(parents=True, exist_ok=True)
    log.info(
        "%s started — llm_enabled=%s provider=%s",
        settings.app_name,
        settings.llm_enabled,
        settings.llm_provider,
    )
    yield


app = FastAPI(title=settings.app_name, lifespan=lifespan)
app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")


@app.get("/", response_class=HTMLResponse)
def index(request: Request):
    with Session(engine) as s:
        recent = s.exec(
            select(Scan).order_by(Scan.created_at.desc()).limit(20)
        ).all()
    return templates.TemplateResponse(
        request,
        "upload.html",
        {"recent": recent},
    )


@app.post("/upload")
async def upload(
    background: BackgroundTasks,
    file: UploadFile = File(...),
    llm_mode: str = Form("partial"),
):
    if not file.filename:
        raise HTTPException(status_code=400, detail="No filename provided")
    try:
        platform = detect_platform(file.filename)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    try:
        mode = LLMMode(llm_mode)
    except ValueError as e:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid llm_mode={llm_mode!r}; expected 'partial' or 'full'",
        ) from e

    suffix = Path(file.filename).suffix
    tmp_path = settings.uploads_dir / f".tmp-{hashlib.sha1(file.filename.encode()).hexdigest()[:8]}{suffix}"
    h = hashlib.sha256()
    size = 0
    max_bytes = settings.max_upload_mb * 1024 * 1024

    try:
        with tmp_path.open("wb") as out:
            while True:
                chunk = await file.read(1024 * 1024)
                if not chunk:
                    break
                size += len(chunk)
                if size > max_bytes:
                    raise HTTPException(
                        status_code=413,
                        detail=f"File exceeds {settings.max_upload_mb} MB limit",
                    )
                h.update(chunk)
                out.write(chunk)
    except HTTPException:
        tmp_path.unlink(missing_ok=True)
        raise
    except OSError as e:
        tmp_path.unlink(missing_ok=True)
        raise HTTPException(status_code=500, detail=f"upload write failed: {e}") from e

    sha256 = h.hexdigest()
    dest = settings.uploads_dir / f"{sha256}{suffix}"

    try:
        if dest.exists():
            tmp_path.unlink(missing_ok=True)
        else:
            shutil.move(str(tmp_path), str(dest))
    except OSError as e:
        tmp_path.unlink(missing_ok=True)
        raise HTTPException(status_code=500, detail=f"upload finalize failed: {e}") from e

    with Session(engine) as s:
        existing = s.exec(select(Scan).where(Scan.sha256 == sha256)).first()
        if existing and existing.status != ScanStatus.FAILED:
            # Dedup: same file re-uploaded. If the caller requested a
            # different LLM mode than the cached scan, we honor it by
            # triggering a rescan in the requested mode rather than silently
            # returning stale results from the other mode.
            if existing.llm_mode != mode:
                return {
                    "scan_id": existing.id,
                    "sha256": sha256,
                    "reused": False,
                    "status": "mode_change_required",
                    "detail": (
                        f"scan #{existing.id} already ran with "
                        f"llm_mode={existing.llm_mode.value}; re-run with "
                        f"/scan/{existing.id}/rescan?llm_mode={mode.value} "
                        "to switch."
                    ),
                    "current_llm_mode": existing.llm_mode.value,
                    "requested_llm_mode": mode.value,
                }
            return {
                "scan_id": existing.id,
                "sha256": sha256,
                "reused": True,
                "status": existing.status,
                "llm_mode": existing.llm_mode.value,
            }
        if existing:
            existing.status = ScanStatus.PENDING
            existing.error = None
            existing.llm_mode = mode
            scan = existing
        else:
            scan = Scan(
                sha256=sha256,
                filename=file.filename,
                platform=platform,
                size_bytes=size,
                status=ScanStatus.PENDING,
                llm_mode=mode,
            )
        s.add(scan)
        s.commit()
        s.refresh(scan)
        scan_id = scan.id

    background.add_task(run_scan, scan_id)
    return {
        "scan_id": scan_id,
        "sha256": sha256,
        "reused": False,
        "status": "pending",
        "llm_mode": mode.value,
    }


@app.get("/scan/{scan_id}", response_class=HTMLResponse)
def scan_detail(scan_id: int, request: Request):
    with Session(engine) as s:
        scan = s.get(Scan, scan_id)
        if not scan:
            raise HTTPException(status_code=404, detail="Scan not found")
    return templates.TemplateResponse(
        request,
        "report.html",
        {"scan": scan},
    )


@app.get("/api/scan/{scan_id}")
def scan_json(scan_id: int):
    with Session(engine) as s:
        scan = s.get(Scan, scan_id)
        if not scan:
            raise HTTPException(status_code=404, detail="Scan not found")
        return scan


@app.get("/api/scan/{scan_id}/status")
def scan_status(scan_id: int):
    with Session(engine) as s:
        scan = s.get(Scan, scan_id)
        if not scan:
            raise HTTPException(status_code=404, detail="Scan not found")
        return {
            "id": scan.id,
            "status": scan.status,
            "error": scan.error,
            "completed_at": scan.completed_at,
        }


_TERMINAL_STATUSES = {ScanStatus.COMPLETED, ScanStatus.FAILED}


@app.post("/scan/{scan_id}/rescan")
def rescan(
    scan_id: int,
    background: BackgroundTasks,
    llm_mode: str | None = None,
):
    """Re-run analysis on an existing scan record using the stored upload.

    Query param `llm_mode=partial|full` switches the mode before rescanning;
    omit to re-run in the scan's stored mode.
    """
    new_mode: LLMMode | None = None
    if llm_mode is not None:
        try:
            new_mode = LLMMode(llm_mode)
        except ValueError as e:
            raise HTTPException(
                status_code=400,
                detail=f"Invalid llm_mode={llm_mode!r}; expected 'partial' or 'full'",
            ) from e

    with Session(engine) as s:
        scan = s.get(Scan, scan_id)
        if not scan:
            raise HTTPException(status_code=404, detail="Scan not found")
        if scan.status not in _TERMINAL_STATUSES:
            raise HTTPException(
                status_code=409,
                detail=f"Scan is currently {scan.status}; wait for it to finish",
            )
        suffix = Path(scan.filename).suffix
        upload_path = settings.uploads_dir / f"{scan.sha256}{suffix}"
        if not upload_path.is_file():
            raise HTTPException(
                status_code=410,
                detail="Original upload no longer on disk; re-upload required",
            )

        # Reset analyzer outputs so the report doesn't show stale data while running.
        scan.status = ScanStatus.PENDING
        scan.error = None
        scan.completed_at = None
        if new_mode is not None:
            scan.llm_mode = new_mode
        scan.manifest_findings = {}
        scan.manifest_security = []
        scan.permissions = []
        scan.network_security_config = {}
        scan.deep_links = []
        scan.libraries = {}
        scan.certificates = {}
        scan.trackers = []
        scan.sensitive_apis = []
        scan.hardcoded_files = {}
        scan.network_indicators = {}
        scan.code_sast = {}
        scan.binary_security = {}
        scan.ats_analysis = {}
        scan.strings_resources = {}
        scan.perm_code_map = {}
        scan.dependencies = {}
        scan.applink_results = []
        scan.provisioning_profiles = []
        scan.appx_info = {}
        scan.source_archive = {}
        scan.risk_dashboard = {}
        scan.attack_surface = {}
        scan.regex_candidates = []
        scan.entropy_candidates = []
        scan.confirmed_secrets = []
        scan.structural_findings = []
        scan.llm_summary = None
        scan.llm_metadata = {}
        s.add(scan)
        s.commit()
        final_mode = scan.llm_mode

    background.add_task(run_scan, scan_id)
    log.info(
        "rescan triggered for scan #%s (llm_mode=%s)",
        scan_id, final_mode.value,
    )
    return {
        "scan_id": scan_id,
        "status": "pending",
        "rescan": True,
        "llm_mode": final_mode.value,
    }


@app.get("/scan/{scan_id}/export.md", response_class=PlainTextResponse)
def export_markdown(scan_id: int):
    with Session(engine) as s:
        scan = s.get(Scan, scan_id)
        if not scan:
            raise HTTPException(status_code=404, detail="Scan not found")
        body = markdown_export.render(scan)
    return PlainTextResponse(
        body,
        headers={"Content-Disposition": f"attachment; filename=apka-scan-{scan_id}.md"},
        media_type="text/markdown; charset=utf-8",
    )


@app.get("/scan/{scan_id}/export.sarif")
def export_sarif(scan_id: int):
    with Session(engine) as s:
        scan = s.get(Scan, scan_id)
        if not scan:
            raise HTTPException(status_code=404, detail="Scan not found")
        return sarif.render(scan)


@app.get("/scan/{scan_id}/export.csv", response_class=PlainTextResponse)
def export_csv(scan_id: int):
    with Session(engine) as s:
        scan = s.get(Scan, scan_id)
        if not scan:
            raise HTTPException(status_code=404, detail="Scan not found")
        body = csv_export.render(scan)
    return PlainTextResponse(
        body,
        headers={"Content-Disposition": f"attachment; filename=apka-scan-{scan_id}.csv"},
        media_type="text/csv; charset=utf-8",
    )


@app.get("/scan/{scan_id}/export.html")
def export_html(scan_id: int):
    with Session(engine) as s:
        scan = s.get(Scan, scan_id)
        if not scan:
            raise HTTPException(status_code=404, detail="Scan not found")
        body = html_export.render(scan)
    return Response(
        content=body,
        media_type="text/html; charset=utf-8",
        headers={
            "Content-Disposition": f"attachment; filename=apka-scan-{scan_id}.html"
        },
    )


@app.get("/scan/{scan_id}/export.pdf")
def export_pdf(request: Request, scan_id: int):
    if not pdf_export.is_available():
        raise HTTPException(
            status_code=503,
            detail="PDF export requires `weasyprint` + system Cairo/Pango. "
                   "Install with `pip install weasyprint` and the OS libs, "
                   "then retry. Markdown / SARIF / CSV exports are always available.",
        )
    with Session(engine) as s:
        scan = s.get(Scan, scan_id)
        if not scan:
            raise HTTPException(status_code=404, detail="Scan not found")
        html = templates.TemplateResponse(
            request, "report.html", {"scan": scan},
        ).body.decode("utf-8")
    try:
        body = pdf_export.html_to_pdf(html, base_url=str(request.base_url))
    except RuntimeError as e:
        raise HTTPException(status_code=500, detail=str(e)) from e
    return Response(
        content=body,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f"attachment; filename=apka-scan-{scan_id}.pdf"
        },
    )


@app.get("/healthz")
def healthz():
    return {
        "status": "ok",
        "app": settings.app_name,
        "pdf_available": pdf_export.is_available(),
    }
