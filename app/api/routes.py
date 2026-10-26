import asyncio
import json
import sqlite3
import threading
import uuid
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from app.core.config import settings
from app.models.schemas import HealthResponse, ScanRequest, ScanResponse
from app.scanner.http_client import scan_target


@asynccontextmanager
async def lifespan(_: FastAPI):
    ensure_history_db()
    yield


app = FastAPI(
    title=settings.app_name,
    version="1.0.0",
    docs_url="/api/docs",
    redoc_url="/api/redoc",
    lifespan=lifespan,
)

app.mount("/static", StaticFiles(directory="app/static"), name="static")
templates = Jinja2Templates(directory="app/templates")

SCAN_LOCK = threading.Semaphore(settings.scan_lock_limit)


def ensure_history_db() -> None:
    db_path = Path(settings.history_db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scan_history (
                scan_id TEXT PRIMARY KEY,
                payload TEXT NOT NULL
            )
            """
        )
        conn.commit()


async def _persist_scan(payload: dict) -> None:
    if not settings.enable_scan_history:
        return
    ensure_history_db()
    with sqlite3.connect(settings.history_db_path) as conn:
        conn.execute(
            "INSERT OR REPLACE INTO scan_history (scan_id, payload) VALUES (?, ?)",
            (payload["scan_id"], json.dumps(payload)),
        )
        conn.commit()


async def _load_scan(scan_id: str) -> dict | None:
    ensure_history_db()
    with sqlite3.connect(settings.history_db_path) as conn:
        row = conn.execute(
            "SELECT payload FROM scan_history WHERE scan_id = ?",
            (scan_id,),
        ).fetchone()
    if row is None:
        return None
    return json.loads(row[0])


@app.get("/", response_class=HTMLResponse)
async def landing_page(request: Request) -> HTMLResponse:
    return templates.TemplateResponse("index.html", {"request": request, "app_name": settings.app_name})


@app.get("/api/health", response_model=HealthResponse)
async def health() -> HealthResponse:
    return HealthResponse(status="ok", service=settings.app_name)


@app.post("/api/scan", response_model=ScanResponse)
async def scan(request: ScanRequest) -> ScanResponse:
    try:
        with SCAN_LOCK:
            payload = await asyncio.to_thread(scan_target, request.url, follow_redirects=request.follow_redirects)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:  # pragma: no cover - safety net for unexpected failures
        raise HTTPException(status_code=500, detail="The scan failed unexpectedly. Please try again.") from exc

    scan_id = uuid.uuid4().hex
    payload["scan_id"] = scan_id
    await _persist_scan(payload)
    return ScanResponse(**payload)


@app.get("/api/scan/{scan_id}", response_model=ScanResponse)
async def get_scan(scan_id: str) -> ScanResponse:
    if not settings.enable_scan_history:
        raise HTTPException(status_code=404, detail="Scan history is disabled.")

    record = await _load_scan(scan_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return ScanResponse(**record)
