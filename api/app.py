"""FastAPI REST application for OpenScamDefense."""

from __future__ import annotations

import os
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Deque, Dict, List, Literal, Optional

from fastapi import FastAPI, HTTPException, Query, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from openscamdefense import __version__
from openscamdefense.core.models import (
    AnalysisRequest,
    AnalysisResult,
    HistorySummaryItem,
)
from openscamdefense.core.pipeline import DetectionPipeline
from openscamdefense.core.security import InputValidationError
from openscamdefense.core.storage import SQLiteAnalysisStore
from openscamdefense.providers.hf_provider import HFTransformersProvider
from openscamdefense.providers.ollama_provider import OllamaProvider
from openscamdefense.providers.onnx_provider import ONNXProvider
from openscamdefense.providers.rule_only import RuleOnlyProvider

MAX_REQUEST_BODY_BYTES = 128 * 1024  # 128 KB


class TextAnalyzePayload(BaseModel):
    text: str = Field(..., min_length=1, max_length=50_000)
    language_hint: Optional[str] = Field(default=None, max_length=16)
    save_to_history: bool = False


class UrlAnalyzePayload(BaseModel):
    url: str = Field(..., min_length=1, max_length=2_048)
    save_to_history: bool = False


def _format_markdown_report(result: AnalysisResult) -> str:
    lines = [
        f"# OpenScamDefense Analysis Report ({result.analysis_id})",
        "",
        f"- **Analyzed At (UTC):** {result.analyzed_at.isoformat()}",
        f"- **Input Type:** {result.input_type.value}",
        f"- **Risk Category:** {result.risk_category.value.upper()}",
        f"- **Heuristic Risk Index:** {result.risk_score} / 100",
        f"- **Score Interpretation:** {result.score_interpretation}",
        f"- **Uncertainty Level:** {result.uncertainty.level.value.upper()}",
        "",
        "## Summary",
        result.summary,
        "",
        "## Detected Indicators",
    ]
    if not result.indicators:
        lines.append("- None detected by current offline rules.")
    else:
        for ind in result.indicators:
            lines.append(
                f"- **[{ind.severity.value.upper()}] {ind.title}** (`{ind.category.value}`): {ind.explanation}"
            )

    lines.extend(["", "## Recommended Defensive Actions"])
    for idx, act in enumerate(result.recommended_actions, start=1):
        lines.append(f"{idx}. {act}")

    lines.extend(["", "## Limitations"])
    for lim in result.limitations:
        lines.append(f"- {lim}")
    lines.append("")
    return "\n".join(lines)


def create_app(
    db_path: Optional[Path] = None,
    rate_limit_per_min: int = 60,
) -> FastAPI:
    """Create and configure the OpenScamDefense FastAPI application."""
    store = SQLiteAnalysisStore(db_path=db_path)
    pipeline = DetectionPipeline(store=store)

    app = FastAPI(
        title="OpenScamDefense API",
        version=__version__,
        description=(
            "Local-first, privacy-preserving, explainable scam and phishing detection REST API. "
            "All URL inspections are strictly offline."
        ),
        license_info={"name": "Apache-2.0"},
    )

    cors_env = os.environ.get("OSD_CORS_ORIGINS", "")
    allowed_origins = (
        [o.strip() for o in cors_env.split(",") if o.strip()]
        if cors_env
        else [
            "http://localhost:3000",
            "http://127.0.0.1:3000",
            "http://localhost:5173",
            "http://127.0.0.1:5173",
        ]
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=allowed_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
        allow_headers=["Content-Type"],
    )

    request_windows: Dict[str, Deque[float]] = defaultdict(deque)

    @app.middleware("http")
    async def security_and_rate_limit_middleware(request: Request, call_next):
        # 1. Request body size check
        content_length = request.headers.get("content-length")
        if content_length and content_length.isdigit() and int(content_length) > MAX_REQUEST_BODY_BYTES:
            return JSONResponse(
                status_code=413,
                content={"detail": f"Request payload exceeds {MAX_REQUEST_BODY_BYTES} bytes limit."},
            )
        if request.method in {"POST", "PUT", "PATCH"}:
            body_bytes = await request.body()
            if len(body_bytes) > MAX_REQUEST_BODY_BYTES:
                return JSONResponse(
                    status_code=413,
                    content={"detail": f"Request payload exceeds {MAX_REQUEST_BODY_BYTES} bytes limit."},
                )

        # 2. Sliding-window rate limit (exempt health probe)
        if request.url.path != "/health" and rate_limit_per_min > 0:
            client_ip = request.client.host if request.client else "unknown"
            now = time.monotonic()
            window = request_windows[client_ip]
            while window and now - window[0] > 60.0:
                window.popleft()
            if len(window) >= rate_limit_per_min:
                return JSONResponse(
                    status_code=429,
                    content={"detail": "Rate limit exceeded. Please wait a moment and try again."},
                )
            window.append(now)

        response: Response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'"
        return response

    @app.get("/health", tags=["system"])
    def health() -> Dict[str, str]:
        return {"status": "ok", "version": __version__, "mode": "local_first_offline"}

    @app.get("/api/v1/detectors", tags=["system"])
    def list_detectors() -> List[Dict[str, object]]:
        return [
            {
                "name": d.name,
                "version": d.version,
                "supported_inputs": sorted(i.value for i in d.supported_inputs),
            }
            for d in pipeline.detectors
        ]

    @app.get("/api/v1/providers", tags=["system"])
    def list_providers() -> List[Dict[str, object]]:
        providers = [
            RuleOnlyProvider(),
            ONNXProvider(),
            HFTransformersProvider(),
            OllamaProvider(enabled=False),
        ]
        return [p.status().model_dump() for p in providers]

    @app.post("/api/v1/analyze/text", response_model=AnalysisResult, tags=["analysis"])
    def analyze_text(payload: TextAnalyzePayload) -> AnalysisResult:
        try:
            return pipeline.analyze_text(
                text=payload.text,
                language_hint=payload.language_hint,
                save_to_history=payload.save_to_history,
            )
        except (InputValidationError, ValueError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.post("/api/v1/analyze/url", response_model=AnalysisResult, tags=["analysis"])
    def analyze_url(payload: UrlAnalyzePayload) -> AnalysisResult:
        try:
            return pipeline.analyze_url(
                url=payload.url,
                save_to_history=payload.save_to_history,
            )
        except (InputValidationError, ValueError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.post("/api/v1/analyze", response_model=AnalysisResult, tags=["analysis"])
    def analyze_combined(payload: AnalysisRequest) -> AnalysisResult:
        try:
            return pipeline.analyze(payload)
        except (InputValidationError, ValueError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.get("/api/v1/history", response_model=List[HistorySummaryItem], tags=["history"])
    def list_history(limit: int = Query(default=50, ge=1, le=200)) -> List[HistorySummaryItem]:
        return store.list_recent(limit=limit)

    @app.get("/api/v1/history/{analysis_id}", response_model=AnalysisResult, tags=["history"])
    def get_history_item(analysis_id: str) -> AnalysisResult:
        item = store.get(analysis_id)
        if not item:
            raise HTTPException(status_code=404, detail="Analysis record not found.")
        return item

    @app.delete("/api/v1/history/{analysis_id}", tags=["history"])
    def delete_history_item(analysis_id: str) -> Dict[str, object]:
        deleted = store.delete(analysis_id)
        if not deleted:
            raise HTTPException(status_code=404, detail="Analysis record not found.")
        return {"deleted": True, "analysis_id": analysis_id}

    @app.delete("/api/v1/history", tags=["history"])
    def clear_history() -> Dict[str, object]:
        removed = store.clear_all()
        return {"cleared": True, "deleted_count": removed}

    @app.get("/api/v1/history/{analysis_id}/export", tags=["history"])
    def export_history_item(
        analysis_id: str,
        format: Literal["json", "markdown"] = Query(default="json"),
    ) -> Response:
        item = store.get(analysis_id)
        if not item:
            raise HTTPException(status_code=404, detail="Analysis record not found.")
        if format == "markdown":
            md = _format_markdown_report(item)
            return Response(
                content=md,
                media_type="text/markdown; charset=utf-8",
                headers={"Content-Disposition": f'attachment; filename="{analysis_id}.md"'},
            )
        return Response(
            content=item.model_dump_json(indent=2),
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="{analysis_id}.json"'},
        )

    return app


app = create_app()
