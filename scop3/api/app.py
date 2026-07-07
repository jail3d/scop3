"""FastAPI surface for Scop3.

    POST /analyze          multipart .eml/.msg  -> AnalysisResult JSON (+ an id)
    GET  /result/{id}      the stored AnalysisResult JSON
    GET  /report/{id}      branded report  (?format=html|pdf)
    GET  /                 a minimal, brand-styled upload dashboard
    GET  /healthz          liveness

Analysis is static and passive, so accepting an upload is low-risk; even so, uploads are
size-capped and results are held only in a small in-memory ring (nothing is persisted to
disk, no database). This is a demo/analyst surface, not a multi-tenant service.
"""

from __future__ import annotations

import tempfile
from collections import OrderedDict
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, Response, StreamingResponse

from scop3.core.config import load_config
from scop3.core.logging import get_logger
from scop3.core.models import AnalysisResult, EmailArtifact
from scop3.core.settings_store import apply_overrides, effective_assistant, save_overrides
from scop3.pipeline import analyze_artifact, analyze_bytes
from scop3.reporting.report_html import render_html
from scop3.reporting.report_pdf import render_pdf

log = get_logger("api")

MAX_UPLOAD = 30 * 1024 * 1024  # 30 MiB
CACHE_CAP = 64

app = FastAPI(title="Scop3", version="0.1.0",
              description="Explainable multichannel anti-fraud verifier (static, passive, offline-first).")

# Local UI assets (ambient video, posters). Served from disk only — never fetched externally, so
# offline-first holds. Mounted only if the dir exists; missing files 404 and the UI degrades cleanly.
_ASSETS_DIR = Path(__file__).resolve().parents[1] / "reporting" / "assets"
if _ASSETS_DIR.is_dir():
    from fastapi.staticfiles import StaticFiles
    app.mount("/assets", StaticFiles(directory=str(_ASSETS_DIR)), name="assets")

_config = load_config()
# _eff_config overlays the UI-editable runtime settings (assistant permissions) on top of the
# read-only config. Only assistant.* fields differ, so analysis routes keep using _config.
_eff_config = apply_overrides(_config)


def _reload_settings() -> None:
    global _eff_config
    _eff_config = apply_overrides(_config)
_cache: "OrderedDict[str, tuple[EmailArtifact, AnalysisResult]]" = OrderedDict()


def _remember(artifact: EmailArtifact, result: AnalysisResult) -> None:
    _cache[artifact.artifact_id] = (artifact, result)
    _cache.move_to_end(artifact.artifact_id)
    while len(_cache) > CACHE_CAP:
        _cache.popitem(last=False)


def _get(artifact_id: str) -> tuple[EmailArtifact, AnalysisResult]:
    if artifact_id not in _cache:
        raise HTTPException(status_code=404, detail="unknown or expired artifact id")
    return _cache[artifact_id]


@app.get("/healthz")
def healthz() -> dict:
    return {"status": "ok", "version": app.version, "cached": len(_cache)}


@app.post("/analyze")
async def analyze(file: UploadFile = File(...)) -> JSONResponse:
    raw = await file.read()
    if not raw:
        raise HTTPException(status_code=400, detail="empty upload")
    if len(raw) > MAX_UPLOAD:
        raise HTTPException(status_code=413, detail=f"file exceeds {MAX_UPLOAD} bytes")
    try:
        artifact, result = analyze_bytes(raw, _config, source_path=file.filename)
    except Exception as exc:  # noqa: BLE001
        log.exception("analysis failed")
        raise HTTPException(status_code=422, detail=f"could not analyze: {exc}") from exc
    _remember(artifact, result)
    return JSONResponse({
        "id": artifact.artifact_id,
        "report_html": f"/report/{artifact.artifact_id}?format=html",
        "report_pdf": f"/report/{artifact.artifact_id}?format=pdf",
        "result": result.model_dump(mode="json"),
    })


@app.get("/result/{artifact_id}")
def result(artifact_id: str) -> JSONResponse:
    _, res = _get(artifact_id)
    return JSONResponse(res.model_dump(mode="json"))


@app.get("/report/{artifact_id}")
def report(artifact_id: str, format: str = Query("html", pattern="^(html|pdf)$"),
           lang: str = Query(None, pattern="^(es|en)$")) -> Response:
    artifact, res = _get(artifact_id)
    active = lang or _eff_config.language
    if format == "html":
        return HTMLResponse(render_html(res, artifact, _config, lang=active))
    with tempfile.NamedTemporaryFile(suffix=".pdf", delete=False) as tmp:
        tmp_path = Path(tmp.name)
    try:
        render_pdf(res, artifact, tmp_path, _config, lang=active)
        data = tmp_path.read_bytes()
    finally:
        tmp_path.unlink(missing_ok=True)
    return Response(content=data, media_type="application/pdf",
                    headers={"Content-Disposition": f'inline; filename="scop3-{artifact_id}.pdf"'})


def _respond(artifact: EmailArtifact, result: AnalysisResult) -> JSONResponse:
    _remember(artifact, result)
    payload = {
        "id": artifact.artifact_id,
        "report_html": f"/report/{artifact.artifact_id}?format=html",
        "report_pdf": f"/report/{artifact.artifact_id}?format=pdf",
        "result": result.model_dump(mode="json"),
    }
    if artifact.image_sha256:  # OCR metadata for the console (not part of the AnalysisResult)
        payload["ocr"] = {
            "engine": artifact.ocr_engine, "confidence": artifact.ocr_confidence,
            "theme": artifact.ocr_theme, "sender_hint": artifact.sender_hint,
        }
    return JSONResponse(payload)


@app.post("/scan/url")
async def scan_url(url: str = Form(...)) -> JSONResponse:
    from scop3.ingest.ocr_ingest import ingest_url

    url = (url or "").strip()
    if not url:
        raise HTTPException(status_code=400, detail="empty url")
    try:
        artifact = ingest_url(url)
        result = analyze_artifact(artifact, _config)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=422, detail=f"could not analyze url: {exc}") from exc
    return _respond(artifact, result)


@app.post("/scan/image")
async def scan_image(file: UploadFile = File(...)) -> JSONResponse:
    from scop3.core.models import SourceType
    from scop3.ingest.ocr_ingest import ingest_image

    raw = await file.read()
    if not raw:
        raise HTTPException(status_code=400, detail="empty upload")
    if len(raw) > MAX_UPLOAD:
        raise HTTPException(status_code=413, detail=f"file exceeds {MAX_UPLOAD} bytes")
    try:
        artifact = ingest_image(raw, SourceType.CHAT, _config)
    except RuntimeError as exc:  # no OCR engine installed — actionable, not a 500
        raise HTTPException(status_code=501, detail=str(exc)) from exc
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=422, detail=f"could not OCR image: {exc}") from exc
    result = analyze_artifact(artifact, _config)
    return _respond(artifact, result)


@app.get("/feeds/status")
def feeds_status() -> JSONResponse:
    from scop3.intel.threat_intel import ThreatIntelStore

    store = ThreatIntelStore(_config)
    try:
        return JSONResponse(store.stats())
    finally:
        store.close()


@app.post("/feeds/update")
def feeds_update() -> JSONResponse:
    from scop3.intel.threat_intel import ThreatIntelStore

    store = ThreatIntelStore(_config)
    try:
        return JSONResponse({"results": store.sync()})
    finally:
        store.close()


# --------------------------------------------------------------------------- #
# Assistant (optional local-LLM phishing analyst) + runtime settings
# --------------------------------------------------------------------------- #
_MEDIA_DIR = Path(__file__).resolve().parents[2] / "data" / "sessions_media"


def _session_store():
    from scop3.llm.sessions import SessionStore
    store = SessionStore(_eff_config)
    store.connect()
    return store


def _assistant(store):
    from scop3.llm.assistant import Assistant
    return Assistant(_eff_config, store, resolver=lambda aid: _cache.get(aid))


def _assistant_available() -> bool:
    from scop3.llm.assistant import Assistant
    from scop3.llm.sessions import SessionStore
    try:
        return Assistant(_eff_config, SessionStore(_eff_config)).available()
    except Exception:  # noqa: BLE001
        return False


def _vision_attachments(store, session_id: str) -> list:
    """Base64 images for this turn — only when vision is permitted and bytes were kept."""
    if not _eff_config.assistant.allow_vision:
        return []
    import base64
    out = []
    for a in store.get_attachments(session_id):
        if a["kind"] == "image" and a.get("bytes_ref"):
            try:
                data = Path(a["bytes_ref"]).read_bytes()
                out.append({"kind": "image", "artifact_id": a["artifact_id"],
                            "image_b64": base64.b64encode(data).decode("ascii")})
            except Exception:  # noqa: BLE001
                continue
    return out[-2:]


@app.get("/assistant/status")
def assistant_status() -> JSONResponse:
    from scop3.llm.tools import enabled_tools
    ac = _eff_config.assistant
    return JSONResponse({
        "enabled": ac.enable_assistant, "available": _assistant_available(),
        "backend": ac.backend, "model": ac.model, "vision_model": ac.vision_model,
        "permissions": {"allow_network": ac.allow_network, "allow_web_search": ac.allow_web_search,
                        "allow_web_fetch": ac.allow_web_fetch, "allow_vision": ac.allow_vision,
                        "memory_enabled": ac.memory_enabled},
        "allowed_tools": ac.allowed_tools,
        "effective_tools": [t["name"] for t in enabled_tools(_eff_config)],
    })


@app.get("/assistant/sessions")
def assistant_sessions() -> JSONResponse:
    store = _session_store()
    try:
        return JSONResponse({"sessions": store.list_sessions()})
    finally:
        store.close()


@app.post("/assistant/sessions")
def assistant_create_session(title: str = Form(None)) -> JSONResponse:
    store = _session_store()
    try:
        return JSONResponse(store.create_session(title))
    finally:
        store.close()


@app.delete("/assistant/session/{session_id}")
def assistant_delete_session(session_id: str) -> JSONResponse:
    store = _session_store()
    try:
        return JSONResponse({"deleted": session_id if store.delete_session(session_id) else None})
    finally:
        store.close()


@app.get("/assistant/session/{session_id}")
def assistant_get_session(session_id: str) -> JSONResponse:
    store = _session_store()
    try:
        s = store.get_session(session_id)
        if not s:
            raise HTTPException(status_code=404, detail="unknown session")
        return JSONResponse({"session": s, "messages": store.get_messages(session_id),
                             "attachments": store.get_attachments(session_id)})
    finally:
        store.close()


@app.patch("/assistant/session/{session_id}")
async def assistant_rename_session(session_id: str, request: Request) -> JSONResponse:
    try:
        body = await request.json()
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="invalid JSON body") from exc
    title = (body or {}).get("title") if isinstance(body, dict) else None
    if not title or not str(title).strip():
        raise HTTPException(status_code=400, detail="title required")
    store = _session_store()
    try:
        if not store.rename_session(session_id, str(title)):
            raise HTTPException(status_code=404, detail="unknown session")
        return JSONResponse({"id": session_id, "title": store.get_session(session_id)["title"]})
    finally:
        store.close()


@app.post("/assistant/upload")
async def assistant_upload(session_id: str = Form(...), file: UploadFile = File(...)) -> JSONResponse:
    if not _eff_config.assistant.enable_assistant:
        raise HTTPException(status_code=501, detail="assistant disabled")
    raw = await file.read()
    cap = min(MAX_UPLOAD, _eff_config.assistant.max_upload_bytes)
    if not raw:
        raise HTTPException(status_code=400, detail="empty upload")
    if len(raw) > cap:
        raise HTTPException(status_code=413, detail=f"file exceeds {cap} bytes")
    name, ctype = (file.filename or "").lower(), (file.content_type or "").lower()
    store = _session_store()
    try:
        bytes_ref = None
        if ctype.startswith("image/") or name.endswith((".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp")):
            from scop3.core.models import SourceType
            from scop3.ingest.ocr_ingest import ingest_image
            try:
                artifact = ingest_image(raw, SourceType.CHAT, _eff_config)
            except RuntimeError as exc:
                raise HTTPException(status_code=501, detail=str(exc)) from exc
            result = analyze_artifact(artifact, _eff_config)
            kind = "image"
            if _eff_config.assistant.allow_vision:
                _MEDIA_DIR.mkdir(parents=True, exist_ok=True)
                ref = _MEDIA_DIR / f"{artifact.artifact_id}.img"
                ref.write_bytes(raw)
                bytes_ref = str(ref)
        elif name.endswith((".eml", ".msg")):
            artifact, result = analyze_bytes(raw, _eff_config, source_path=file.filename)
            kind = "eml"
        else:
            from scop3.core.models import SourceType
            from scop3.ingest.ocr_ingest import ingest_text
            artifact = ingest_text(raw.decode("utf-8", "replace"), SourceType.CHAT)
            result = analyze_artifact(artifact, _eff_config)
            kind = "text"
        _remember(artifact, result)
        store.add_attachment(session_id, artifact.artifact_id, file.filename or kind, kind,
                             sha256=artifact.image_sha256, bytes_ref=bytes_ref)
        verdict = result.verdict if isinstance(result.verdict, str) else result.verdict.value
        return JSONResponse({"artifact_id": artifact.artifact_id, "kind": kind,
                             "verdict": verdict, "score": result.score})
    finally:
        store.close()


@app.post("/assistant/chat")
async def assistant_chat(request: Request):
    import json as _json
    try:
        body = await request.json()
    except ValueError as exc:  # JSONDecodeError subclasses ValueError
        raise HTTPException(status_code=400, detail="invalid JSON body") from exc
    if not isinstance(body, dict):
        raise HTTPException(status_code=400, detail="expected a JSON object")
    session_id = body.get("session_id")
    message = body.get("message", "")
    if not session_id or not message:
        raise HTTPException(status_code=400, detail="session_id and message required")
    store = _session_store()
    assistant = _assistant(store)
    if not assistant.available():
        store.close()
        raise HTTPException(status_code=501, detail="assistant disabled or unavailable")
    attachments = _vision_attachments(store, session_id)

    def gen():
        try:
            for event in assistant.run(session_id, message, attachments):
                yield f"data: {_json.dumps(event)}\n\n"
        except Exception as exc:  # noqa: BLE001 — a mid-stream failure must not hang the client
            yield f"data: {_json.dumps({'type': 'error', 'error': type(exc).__name__})}\n\n"
        finally:
            yield "data: [DONE]\n\n"  # always terminate the SSE stream
            store.close()

    return StreamingResponse(gen(), media_type="text/event-stream")


@app.get("/settings")
def get_settings() -> JSONResponse:
    return JSONResponse({"assistant": effective_assistant(_eff_config), "language": _eff_config.language})


@app.patch("/settings")
async def patch_settings(request: Request) -> JSONResponse:
    try:
        body = await request.json()
    except ValueError as exc:  # JSONDecodeError subclasses ValueError
        raise HTTPException(status_code=400, detail="request body must be valid JSON") from exc
    if not isinstance(body, dict):
        raise HTTPException(status_code=400, detail="expected a JSON object")
    patch = dict(body["assistant"]) if isinstance(body.get("assistant"), dict) else dict(body)
    if "language" in body:  # accept a top-level language sibling to the assistant block
        patch["language"] = body["language"]
    try:
        effective = save_overrides(_config, patch)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:  # noqa: BLE001 — validation/type error
        raise HTTPException(status_code=422, detail=f"invalid settings: {exc}") from exc
    _reload_settings()
    return JSONResponse({"assistant": effective, "language": _eff_config.language})


@app.get("/", response_class=HTMLResponse)
def console() -> str:
    from scop3.core.i18n import console_strings
    from scop3.reporting.report_html import _env
    lang = _eff_config.language
    return _env().get_template("console.html.j2").render(lang=lang, S=console_strings(lang))
