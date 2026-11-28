"""HTTP API for the capture analyzer (also serves the built React front end).

Run:  python server.py      (then open http://127.0.0.1:8000)
"""

import hashlib
import os
import re
import sys
import tempfile
from collections.abc import Iterator
from dataclasses import asdict
from pathlib import Path
from typing import Literal
from uuid import uuid4

from fastapi import (
    Depends,
    FastAPI,
    File,
    HTTPException,
    Query,
    UploadFile,
)
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from starlette.background import BackgroundTask

import netcap_analyzer as core

BUNDLE_DIR = Path(
    getattr(sys, "_MEIPASS", Path(__file__).parent)
)  # read-only bundled files
UPLOAD_DIR = core.DATA_DIR / "uploads"  # persistent data
STATIC_DIR = BUNDLE_DIR / "frontend" / "dist"
ALLOWED_SUFFIXES = {".pcap", ".pcapng", ".cap"}
MAX_UPLOAD_MB = 500

app = FastAPI(title="Capture Analyzer")

if (STATIC_DIR / "assets").is_dir():
    app.mount("/assets", StaticFiles(directory=STATIC_DIR / "assets"), name="assets")


def get_store() -> Iterator[core.AnalysisStore]:
    """One SQLite connection per request."""
    store = core.AnalysisStore()
    try:
        yield store
    finally:
        store.close()


Store = Depends(get_store)


def require_capture(store: core.AnalysisStore, capture_id: int) -> None:
    if store.get_capture(capture_id) is None:
        raise HTTPException(404, "Analysis not found.")


@app.get("/")
def index() -> FileResponse:
    page = STATIC_DIR / "index.html"
    if not page.is_file():
        raise HTTPException(
            503,
            "Front end not built. Run `npm run build` in frontend/ (or use `npm run dev`).",
        )
    return FileResponse(page)


@app.get("/api/captures")
def list_captures(q: str = "", store: core.AnalysisStore = Store):
    rows = store.search_captures(q) if q.strip() else store.list_captures()
    tags = store.tags_by_capture()
    return [{**dict(r), "tags": tags.get(r["id"], [])} for r in rows]


@app.post("/api/captures")
def upload_capture(
    file: UploadFile = File(...),  # noqa: B008
    force: bool = False,
    store: core.AnalysisStore = Store,
):
    """Upload + analyze a capture. Analysis runs inside the request (it can take a while)."""
    name = Path(file.filename or "capture.pcap").name
    if Path(name).suffix.lower() not in ALLOWED_SUFFIXES:
        raise HTTPException(
            400, f"Unsupported file type. Use: {', '.join(sorted(ALLOWED_SUFFIXES))}"
        )

    UPLOAD_DIR.mkdir(exist_ok=True)
    tmp = UPLOAD_DIR / f"incoming_{uuid4().hex}"
    digest, size = hashlib.sha256(), 0

    try:
        with tmp.open("wb") as out:
            while chunk := file.file.read(1024 * 1024):
                size += len(chunk)
                if size > MAX_UPLOAD_MB * 1024 * 1024:
                    raise HTTPException(413, f"File is larger than {MAX_UPLOAD_MB} MB.")
                digest.update(chunk)
                out.write(chunk)

        sha = digest.hexdigest()
        previous = store.find_by_hash(sha)
        if previous is not None and not force:
            return {"id": previous["id"], "duplicate": True}

        dest = UPLOAD_DIR / f"{sha[:12]}_{re.sub(r'[^A-Za-z0-9_.-]', '_', name)}"
        tmp.replace(dest)

        try:
            capture_id = core.ingest_capture(
                dest,
                store,
                sha,
                file_name=name,
                replaces=previous["id"] if previous else None,
            )
        except Exception as error:
            raise HTTPException(422, f"Could not analyze capture: {error}") from error
        return {"id": capture_id, "duplicate": False}
    finally:
        tmp.unlink(missing_ok=True)


@app.get("/api/captures/{capture_id}")
def overview(capture_id: int, store: core.AnalysisStore = Store):
    data = core.capture_overview(store, capture_id)
    if data is None:
        raise HTTPException(404, "Analysis not found.")
    return data


@app.delete("/api/captures/{capture_id}")
def delete_capture(capture_id: int, store: core.AnalysisStore = Store):
    capture = store.get_capture(capture_id)
    if capture is None:
        raise HTTPException(404, "Analysis not found.")
    path = Path(capture["file_path"])
    store.delete_capture(capture_id)

    still_used = store.conn.execute(
        "SELECT 1 FROM captures WHERE file_path = ?", (str(path),)
    ).fetchone()
    if not still_used and path.parent == UPLOAD_DIR:
        path.unlink(missing_ok=True)
    return {"deleted": capture_id}


@app.get("/api/captures/{capture_id}/findings")
def findings(capture_id: int, store: core.AnalysisStore = Store):
    require_capture(store, capture_id)
    found, notes = core.detect_anomalies(store, capture_id)
    return {"findings": [asdict(f) for f in found], "notes": notes}


@app.get("/api/captures/{capture_id}/packets")
def packets(
    capture_id: int,
    protocol: str | None = None,
    ip: str | None = None,
    src: str | None = None,
    dst: str | None = None,
    port: int | None = None,
    transport: str | None = None,
    min_length: int | None = None,
    max_length: int | None = None,
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    store: core.AnalysisStore = Store,
):
    require_capture(store, capture_id)
    total, rows = store.search_packets(
        capture_id,
        protocol=protocol,
        ip=ip,
        src=src,
        dst=dst,
        port=port,
        transport=transport,
        min_length=min_length,
        max_length=max_length,
        limit=limit,
        offset=offset,
    )
    return {"total": total, "packets": [dict(r) for r in rows]}


@app.get("/api/captures/{capture_id}/packets/{number}")
def packet_detail(capture_id: int, number: int, store: core.AnalysisStore = Store):
    try:
        return core.get_packet_detail(store, capture_id, number)
    except core.PacketDetailError as error:
        raise HTTPException(404, str(error)) from error
    except Exception as error:
        raise HTTPException(500, f"Could not read packet: {error}") from error


@app.get("/api/compare")
def compare(a: int, b: int, store: core.AnalysisStore = Store):
    result = core.compare_analyses(store, a, b)
    if result is None:
        raise HTTPException(404, "One of the analyses was not found.")
    return result


@app.get("/api/captures/{capture_id}/export")
def export_capture(
    capture_id: int,
    fmt: Literal["csv", "json"] = "csv",
    store: core.AnalysisStore = Store,
):
    require_capture(store, capture_id)

    fd, name = tempfile.mkstemp(suffix=f".{fmt}")
    os.close(fd)
    tmp_path = Path(name)
    try:
        core.export_analysis(store, capture_id, fmt, tmp_path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise

    return FileResponse(
        tmp_path,
        media_type="text/csv" if fmt == "csv" else "application/json",
        filename=f"capture_{capture_id}_analysis.{fmt}",
        background=BackgroundTask(tmp_path.unlink, missing_ok=True),
    )


if __name__ == "__main__":
    import threading
    import webbrowser

    import uvicorn

    threading.Timer(1.5, lambda: webbrowser.open("http://127.0.0.1:8000")).start()
    uvicorn.run(app, host="127.0.0.1", port=8000)
