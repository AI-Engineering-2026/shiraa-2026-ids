"""FastAPI application for AI-Powered Network Threat Detection Agent (Hackathon Prototype).

Default binding is strictly 127.0.0.1 (local loopback only — never exposes public ports unasked).
Hardened per v2 spec:
- docs_url=None, openapi_url=None, redoc_url=None (OpenAPI/Swagger disabled).
- Streaming chunked upload check rejecting files > 25 MB with HTTP 413 while reading.
- Heavy dataframe parsing & inference offloaded via run_in_threadpool.
- Read-only Live Monitoring endpoints (/api/live/status, /api/live/alerts, /api/live/events).
"""
from __future__ import annotations

import hashlib
import io
from collections import OrderedDict
from pathlib import Path

import pandas as pd
from fastapi import FastAPI, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.concurrency import run_in_threadpool

from demo_app.engine import ThreatDetectionEngine
from demo_app.live_reader import read_live_alerts, read_live_events, read_live_status
from demo_app.public_view import (
    PublicPseudonymizeMiddleware,
    is_admin_request,
    pseudonymize_export,
    pseudonymize_text,
)
from demo_app.sensors import (
    MAX_SENSOR_WIRE_BYTES,
    SensorApiError,
    authenticate_sensor_bearer,
    check_sensor_upload_rate_limit,
    create_sensor,
    delete_revoked_sensor,
    get_sensor_alerts_payload,
    get_sensor_events_payload,
    get_sensor_status_payload,
    ingest_sensor_pcap_gz,
    list_sensors,
    revoke_sensor,
)

ROOT_DIR = Path(__file__).resolve().parents[1]
STATIC_DIR = Path(__file__).resolve().parent / "static"
SAMPLE_DIR = ROOT_DIR / "sample_data"

MAX_UPLOAD_BYTES = 25 * 1024 * 1024  # 25 MB strict limit
UPLOAD_CHUNK_SIZE = 1024 * 1024  # 1 MB streaming chunks

SAMPLE_FILES = {
    "demo_csv": SAMPLE_DIR / "demo_network_flows.csv",
    "demo_parquet": SAMPLE_DIR / "demo_network_flows.parquet",
    "reordered_csv": SAMPLE_DIR / "demo_reordered_columns.csv",
}

app = FastAPI(
    title="AI-Powered Network Threat Detection Agent",
    description="Hackathon Prototype — Network flow threat detection (file analysis + 60-s live monitoring)",
    version="2.0.0-hackathon",
    docs_url=None,
    openapi_url=None,
    redoc_url=None,
)

engine = ThreatDetectionEngine()


@app.exception_handler(SensorApiError)
async def _sensor_api_error_handler(_request: Request, exc: SensorApiError) -> JSONResponse:
    return JSONResponse(status_code=exc.status_code, content={"ok": False, "error": exc.message})


@app.middleware("http")
async def no_cache_static_middleware(request: Request, call_next):
    response = await call_next(request)
    path = request.url.path
    if path in ("/", "/index.html", "/admin", "/sensor/ids_sensor.sh") or path.startswith("/static/"):
        response.headers["Cache-Control"] = "no-cache"
    return response


# Outermost ASGI middleware: every non-admin JSON response is IP-pseudonymized server-side (203.0.113.0/24).
app.add_middleware(PublicPseudonymizeMiddleware)

_PUBLIC_SAMPLE_RUN_IDS: "OrderedDict[str, None]" = OrderedDict()
_PUBLIC_SAMPLE_RUN_CAP = 512


def require_admin(request: Request) -> None:
    """State-changing & user-upload endpoints: only requests with X-IDS-Role: admin."""
    if not is_admin_request(request):
        raise SensorApiError(401, "Admin login required for this action (read-only public view).")


def _remember_public_sample_run(run_id: str | None) -> None:
    if not run_id:
        return
    _PUBLIC_SAMPLE_RUN_IDS[run_id] = None
    _PUBLIC_SAMPLE_RUN_IDS.move_to_end(run_id)
    while len(_PUBLIC_SAMPLE_RUN_IDS) > _PUBLIC_SAMPLE_RUN_CAP:
        _PUBLIC_SAMPLE_RUN_IDS.popitem(last=False)


def _resolve_public_sensor_id(request: Request, sensor_id: str) -> str:
    """Public clients see pseudonymized sensor IDs; map back to the real registry ID."""
    if is_admin_request(request) or sensor_id == "live":
        return sensor_id
    try:
        known = [str(s.get("id", "")) for s in list_sensors()]
    except Exception:
        return sensor_id
    matches = [sid for sid in known if pseudonymize_text(sid) == sensor_id]
    if len(matches) == 1:
        return matches[0]
    return sensor_id


app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


def _asset_version(filename: str) -> str:
    return hashlib.sha256((STATIC_DIR / filename).read_bytes()).hexdigest()[:8]


def _read_tabular_bytes(raw_bytes: bytes, filename: str) -> pd.DataFrame:
    lower = filename.lower()
    buf = io.BytesIO(raw_bytes)
    if lower.endswith(".parquet") or lower.endswith(".pq"):
        return pd.read_parquet(buf)
    if lower.endswith(".csv"):
        return pd.read_csv(buf, low_memory=False)
    raise ValueError("Unsupported file extension. Please upload a .csv or .parquet file.")


def _parse_and_analyze(
    raw_bytes: bytes,
    *,
    filename: str,
    profile: str,
    budget: str,
    is_synthetic_sample: bool,
    dayfirst: bool,
    allow_missing: bool,
) -> tuple[int, dict]:
    try:
        df = _read_tabular_bytes(raw_bytes, filename)
    except Exception as exc:
        return (
            400,
            {
                "ok": False,
                "source_name": filename,
                "error": f"Failed to parse file '{filename}': {exc}",
            },
        )

    result = engine.analyze_dataframe(
        df,
        source_name=filename,
        profile=profile,
        budget=budget,
        is_synthetic_sample=is_synthetic_sample,
        dayfirst=dayfirst,
        allow_missing=allow_missing,
    )
    return (200 if result.get("ok") else 422), result


@app.api_route("/", methods=["GET", "HEAD"], include_in_schema=False)
@app.api_route("/index.html", methods=["GET", "HEAD"], include_in_schema=False)
@app.api_route("/admin", methods=["GET", "HEAD"], include_in_schema=False)
def serve_index(request: Request) -> Response:
    css_ver = _asset_version("styles.css")
    js_ver = _asset_version("app.js")
    html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
    html = html.replace('href="static/styles.css"', f'href="static/styles.css?v={css_ver}"')
    html = html.replace('src="static/app.js"', f'src="static/app.js?v={js_ver}"')
    role = "admin" if is_admin_request(request) else "public"
    html = html.replace("<head>", f'<head>\n  <meta name="ids-view-role" content="{role}" />', 1)
    html = html.replace("<body>", f'<body class="{role}-view">', 1)
    body = "" if request.method == "HEAD" else html
    return HTMLResponse(content=body, headers={"Cache-Control": "no-cache"})


@app.get("/api/health")
def api_health() -> dict:
    info = engine.health_info()
    info["max_upload_mb"] = 25
    info["samples"] = [
        {
            "id": "demo_csv",
            "filename": "demo_network_flows.csv",
            "format": "CSV",
            "flows": 300,
            "synthetic": True,
            "description": "Synthetic demo data — hand-built RFC-5737 feature vectors (160 benign + 80 PortScan + 60 HTTP Flood), not captured traffic",
        },
        {
            "id": "demo_parquet",
            "filename": "demo_network_flows.parquet",
            "format": "Parquet",
            "flows": 300,
            "synthetic": True,
            "description": "Synthetic demo data — Parquet binary edition of hand-built RFC-5737 feature vectors, not captured traffic",
        },
        {
            "id": "reordered_csv",
            "filename": "demo_reordered_columns.csv",
            "format": "CSV (Shuffled Columns)",
            "flows": 120,
            "synthetic": True,
            "description": "Synthetic demo data — permuted 83-feature column order to test schema & canonical order validator",
        },
    ]
    return info


@app.post("/api/analyze")
async def api_analyze(
    request: Request,
    file: UploadFile = File(...),
    profile: str = Form("server2_v2"),
    budget: str = Form("0.001"),
    dayfirst: bool = Form(False),
    allow_missing: bool = Form(False),
) -> JSONResponse:
    if not is_admin_request(request):
        await file.close()
        require_admin(request)

    filename = file.filename or "uploaded_flows.csv"

    chunks: list[bytes] = []
    total_read = 0
    try:
        while True:
            chunk = await file.read(UPLOAD_CHUNK_SIZE)
            if not chunk:
                break
            total_read += len(chunk)
            if total_read > MAX_UPLOAD_BYTES:
                return JSONResponse(
                    status_code=413,
                    content={
                        "ok": False,
                        "source_name": filename,
                        "error": "Upload exceeds the maximum allowed file size of 25 MB.",
                    },
                )
            chunks.append(chunk)
    finally:
        await file.close()

    raw_bytes = b"".join(chunks)
    status_code, payload = await run_in_threadpool(
        _parse_and_analyze,
        raw_bytes,
        filename=filename,
        profile=profile,
        budget=budget,
        is_synthetic_sample=False,
        dayfirst=dayfirst,
        allow_missing=allow_missing,
    )
    return JSONResponse(status_code=status_code, content=payload)


@app.api_route("/api/sample/{sample_id}", methods=["GET", "POST"])
def api_analyze_sample(
    sample_id: str,
    profile: str = Query("cic_2017"),
    budget: str = Query("0.001"),
) -> JSONResponse:
    path = SAMPLE_FILES.get(sample_id)
    if path is None or not path.exists():
        raise HTTPException(status_code=404, detail=f"Sample '{sample_id}' not found.")

    status_code, payload = _parse_and_analyze(
        path.read_bytes(),
        filename=path.name,
        profile=profile,
        budget=budget,
        is_synthetic_sample=True,
        dayfirst=False,
        allow_missing=False,
    )
    if payload.get("ok"):
        _remember_public_sample_run(payload.get("run_id"))
    return JSONResponse(status_code=status_code, content=payload)


@app.get("/api/export/{run_id}")
def api_export(
    request: Request,
    run_id: str,
    format: str = Query("csv", pattern="^(csv|parquet)$"),
    filter: str = Query("all", pattern="^(all|suspicious|consensus)$"),
) -> Response:
    admin = is_admin_request(request)
    if not admin and run_id not in _PUBLIC_SAMPLE_RUN_IDS:
        require_admin(request)

    try:
        payload, media_type, out_name = engine.export_run(run_id, fmt=format, filter_mode=filter)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc

    if not admin:
        payload = pseudonymize_export(payload, media_type, format)

    return Response(
        content=payload,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{out_name}"'},
    )


# ==================== READ-ONLY LIVE MONITORING ENDPOINTS ====================
@app.get("/api/live/status")
def api_live_status() -> JSONResponse:
    return JSONResponse(status_code=200, content=read_live_status())


@app.get("/api/live/alerts")
def api_live_alerts(include_suppressed: bool = Query(False)) -> JSONResponse:
    return JSONResponse(
        status_code=200,
        content=read_live_alerts(include_suppressed=include_suppressed),
    )


@app.get("/api/live/events")
def api_live_events(limit: int = Query(100, ge=1, le=500)) -> JSONResponse:
    return JSONResponse(
        status_code=200,
        content=read_live_events(limit=limit),
    )


# ==================== REMOTE CAPTURE SENSORS ENDPOINTS ====================
@app.api_route("/sensor/ids_sensor.sh", methods=["GET", "HEAD"], include_in_schema=False)
def serve_sensor_script(request: Request) -> Response:
    script_path = STATIC_DIR / "sensor" / "ids_sensor.sh"
    if not script_path.is_file():
        raise HTTPException(status_code=404, detail="ids_sensor.sh not found.")
    body = b"" if request.method == "HEAD" else script_path.read_bytes()
    return Response(
        content=body,
        media_type="text/plain; charset=utf-8",
        headers={"Cache-Control": "no-cache"},
    )


@app.get("/api/sensors")
async def api_list_sensors() -> JSONResponse:
    items = await run_in_threadpool(list_sensors)
    return JSONResponse(status_code=200, content=items)


@app.post("/api/sensors")
async def api_create_sensor(request: Request) -> JSONResponse:
    require_admin(request)
    try:
        body = await request.json()
    except Exception as exc:
        raise SensorApiError(400, f"Invalid JSON request body: {exc}") from exc
    if not isinstance(body, dict):
        raise SensorApiError(400, "JSON object body expected.")

    created = await run_in_threadpool(
        create_sensor,
        name=body.get("name", ""),
        sensor_ips=body.get("sensor_ips", []),
        explicit_id=body.get("id"),
        iface_hint=body.get("iface_hint"),
    )
    return JSONResponse(status_code=200, content=created)


class _SensorUploadTooLargeError(Exception):
    pass


@app.post("/api/sensors/{sensor_id}/upload")
async def api_sensor_upload(sensor_id: str, request: Request) -> JSONResponse:
    # 1. Authenticate Bearer token & check non-revoked status first (403)
    await run_in_threadpool(
        authenticate_sensor_bearer,
        sensor_id,
        request.headers.get("authorization"),
    )

    # 9. Per-sensor upload rate limit (max 10/min -> 429)
    check_sensor_upload_rate_limit(sensor_id)

    # 2. Reject > 50 MB wire body (Content-Length fast check + streaming byte counter -> 413)
    cl_header = request.headers.get("content-length")
    if cl_header:
        try:
            if int(cl_header) > MAX_SENSOR_WIRE_BYTES:
                raise SensorApiError(413, "Upload body exceeds 50 MB limit.")
        except ValueError:
            pass

    wire_seen = 0
    orig_receive = request.receive

    async def _bounded_receive():
        nonlocal wire_seen
        msg = await orig_receive()
        if msg.get("type") == "http.request":
            wire_seen += len(msg.get("body", b""))
            if wire_seen > MAX_SENSOR_WIRE_BYTES:
                raise _SensorUploadTooLargeError()
        return msg

    bounded_req = Request(request.scope, _bounded_receive)
    form = None
    try:
        try:
            form = await bounded_req.form()
        except _SensorUploadTooLargeError as exc:
            raise SensorApiError(413, "Upload body exceeds 50 MB limit.") from exc

        upload = form.get("file")
        if upload is None or not hasattr(upload, "file"):
            raise SensorApiError(400, "Multipart field 'file' is required.")

        # 3–8. Filename regex, gunzip <= 300 MB, 4-byte pcap magic, .part -> .pcap rename, status.json
        result = await run_in_threadpool(
            ingest_sensor_pcap_gz,
            sensor_id=sensor_id,
            filename=getattr(upload, "filename", None),
            fileobj=upload.file,
        )
        return JSONResponse(status_code=200, content=result)
    finally:
        if form is not None:
            await form.close()


@app.get("/api/sensors/{sensor_id}/status")
async def api_sensor_status(sensor_id: str, request: Request) -> JSONResponse:
    real_id = _resolve_public_sensor_id(request, sensor_id)
    payload = await run_in_threadpool(get_sensor_status_payload, real_id)
    return JSONResponse(status_code=200, content=payload)


@app.get("/api/sensors/{sensor_id}/alerts")
async def api_sensor_alerts(
    sensor_id: str,
    request: Request,
    include_suppressed: bool = Query(False),
) -> JSONResponse:
    real_id = _resolve_public_sensor_id(request, sensor_id)
    payload = await run_in_threadpool(
        get_sensor_alerts_payload,
        real_id,
        include_suppressed=include_suppressed,
    )
    return JSONResponse(status_code=200, content=payload)


@app.get("/api/sensors/{sensor_id}/events")
async def api_sensor_events(
    sensor_id: str,
    request: Request,
    limit: int = Query(100, ge=1, le=500),
) -> JSONResponse:
    real_id = _resolve_public_sensor_id(request, sensor_id)
    payload = await run_in_threadpool(get_sensor_events_payload, real_id, limit=limit)
    return JSONResponse(status_code=200, content=payload)


@app.post("/api/sensors/{sensor_id}/revoke")
async def api_sensor_revoke(sensor_id: str, request: Request) -> JSONResponse:
    require_admin(request)
    payload = await run_in_threadpool(revoke_sensor, sensor_id)
    return JSONResponse(status_code=200, content=payload)


@app.delete("/api/sensors/{sensor_id}")
@app.post("/api/sensors/{sensor_id}/delete")
async def api_sensor_delete(sensor_id: str, request: Request) -> JSONResponse:
    require_admin(request)
    payload = await run_in_threadpool(delete_revoked_sensor, sensor_id)
    return JSONResponse(status_code=200, content=payload)


def main() -> None:
    import argparse
    import uvicorn

    parser = argparse.ArgumentParser(description="Run AI-Powered Network Threat Detection Agent Demo")
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1 local only)")
    parser.add_argument("--port", type=int, default=8080, help="Port number (default: 8080)")
    args = parser.parse_args()

    uvicorn.run("demo_app.server:app", host=args.host, port=args.port, reload=False, log_level="info")


if __name__ == "__main__":
    main()
