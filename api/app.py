"""FastAPI REST application for OpenScamDefense."""

from __future__ import annotations

import base64
import hmac
import json
import os
import re
import time
from collections import OrderedDict, deque
from pathlib import Path
from typing import Deque, Dict, List, Literal, Optional, Sequence

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import load_pem_private_key

from fastapi import FastAPI, File, Form, Header, HTTPException, Query, Request, Response, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from openscamdefense import __version__
from openscamdefense.api.taxii import create_taxii_router
from openscamdefense.core.audit import SecurityAuditLogger
from openscamdefense.core.auth import (
    AuthConfig,
    AuthError,
    AuthPrincipal,
    Role,
    authenticate_request,
)
from openscamdefense.core.community import (
    CommunityReportRecord,
    CommunityReportStatus,
    CommunityReportStore,
    CommunityReportSubmission,
    ModerationError,
)
from openscamdefense.core.country_packs import CountryPackRegistry
from openscamdefense.core.education import EducationModuleService, SQLiteEducationProgressStore
from openscamdefense.core.enterprise import EnterpriseStore, SupplierInvoiceVerifier
from openscamdefense.core.family import simplify_risk_for_family
from openscamdefense.core.models import (
    AnalysisRequest,
    AnalysisResult,
    HistorySummaryItem,
)
from openscamdefense.core.pipeline import DetectionPipeline
from openscamdefense.core.recovery import (
    RecoveryPrivacyError,
    RecoveryScenario,
    format_incident_summary_markdown,
    generate_recovery_plan,
)
from openscamdefense.core.security import InputValidationError, validate_analysis_id
from openscamdefense.core.storage import SQLiteAnalysisStore
from openscamdefense.detectors.conversation import (
    ConversationAnalysisResult,
    SQLiteConversationStore,
)
from openscamdefense.detectors.conversation.storage import ConversationSummaryItem
from openscamdefense.detectors.document import (
    DocumentAnalysisResult,
    DocumentValidationError,
    MAX_DOCUMENT_BYTES,
)
from openscamdefense.detectors.qr_and_image import MAX_IMAGE_BYTES, ImageValidationError
from openscamdefense.detectors.voice import VoiceAnalysisResult
from openscamdefense.intelligence import (
    BundleVerificationError,
    LocalIntelDB,
    RollbackProtectionError,
    SignedIntelBundle,
    TrustedKeyring,
    cluster_campaigns,
    export_signed_bundle,
    import_signed_bundle,
)
from openscamdefense.integrations.agent_gateway import OpenScamGuardGateway
from openscamdefense.providers.audio import MAX_VOICE_BYTES, VoiceValidationError
from openscamdefense.providers.stt import ConsentRequiredError, discover_local_stt_backends
from openscamdefense.providers.hf_provider import HFTransformersProvider
from openscamdefense.providers.local_statistical import LocalStatisticalProvider
from openscamdefense.providers.model_manager import LocalModelManager
from openscamdefense.providers.ollama_provider import OllamaProvider
from openscamdefense.providers.onnx_provider import ONNXProvider
from openscamdefense.providers.registry import ModelRegistry
from openscamdefense.providers.rule_only import RuleOnlyProvider

MAX_JSON_BODY_BYTES = 256 * 1024  # 256 KB for JSON text/email payloads
MAX_UPLOAD_BODY_BYTES = MAX_IMAGE_BYTES + 1024 * 1024  # 11 MB image cap
MAX_DOCUMENT_UPLOAD_BODY_BYTES = MAX_DOCUMENT_BYTES + 1024 * 1024  # 16 MB doc cap
MAX_VOICE_UPLOAD_BODY_BYTES = MAX_VOICE_BYTES + 1024 * 1024  # 26 MB voice cap
MAX_RATE_LIMIT_BUCKETS = 10_000


def _make_replay_receive(body_bytes: bytes):
    sent = False

    async def _receive():
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body_bytes, "more_body": False}
        return {"type": "http.disconnect"}

    return _receive


class TextAnalyzePayload(BaseModel):
    text: str = Field(..., min_length=1, max_length=50_000)
    language_hint: Optional[str] = Field(default=None, max_length=16)
    save_to_history: bool = False


class UrlAnalyzePayload(BaseModel):
    url: str = Field(..., min_length=1, max_length=2_048)
    save_to_history: bool = False


class EmailAnalyzePayload(BaseModel):
    raw_email: str = Field(..., min_length=5, max_length=250_000)
    language_hint: Optional[str] = Field(default=None, max_length=16)
    save_to_history: bool = False


class AudioTranscriptPayload(BaseModel):
    transcript: str = Field(..., min_length=5, max_length=50_000)
    language_hint: Optional[str] = Field(default=None, max_length=16)
    save_to_history: bool = False


class ConversationAnalyzePayload(BaseModel):
    raw_content: str = Field(..., min_length=3, max_length=50_000)
    format_hint: str = Field(default="auto", max_length=32)
    language_hint: Optional[str] = Field(default=None, max_length=16)
    save_to_history: bool = False


class ReviewPayload(BaseModel):
    decision: Literal["approve", "reject"]
    reviewer_id: Optional[str] = Field(
        default=None,
        description="Deprecated: authenticated moderator ID is derived from X-OSD-Moderator-Token.",
    )


class RevokePayload(BaseModel):
    reason: str = Field(..., min_length=5, max_length=300)


class IntelBundleExportPayload(BaseModel):
    private_key_pem: str = Field(..., min_length=32)
    key_id: str = Field(default="osd-intel-ed25519-v1", min_length=2, max_length=80)
    bundle_sequence: int = Field(..., ge=1)
    since_seq: int = Field(default=0, ge=0)
    node_id: str = Field(default="openscamintel-local", min_length=2, max_length=80)


class IntelAppealSubmitPayload(BaseModel):
    indicator_id: str = Field(..., min_length=3, max_length=80)
    reason: str = Field(..., min_length=5, max_length=500)


class IntelAppealResolvePayload(BaseModel):
    decision: Literal["upheld_revoke", "rejected"]
    resolution_notes: str = Field(default="", max_length=300)


class FamilySimplifyPayload(BaseModel):
    text: Optional[str] = Field(default=None, max_length=50_000)
    url: Optional[str] = Field(default=None, max_length=2048)
    language_hint: Optional[str] = None


class RecoveryPlanPayload(BaseModel):
    scenario: str = Field(..., min_length=3, max_length=64)
    country_code: Optional[str] = Field(default=None, max_length=8)
    notes: str = Field(default="", max_length=2000)


class EducationGradePayload(BaseModel):
    exercise_id: str = Field(..., min_length=2, max_length=64)
    selected_index: int = Field(..., ge=0, le=10)


class EnterpriseOrgCreatePayload(BaseModel):
    name: str = Field(..., min_length=2, max_length=120)
    block_threshold: float = Field(default=65.0, ge=0.0, le=100.0)


class EnterpriseSupplierPayload(BaseModel):
    org_id: str = Field(..., min_length=2, max_length=80)
    supplier_name: str = Field(..., min_length=2, max_length=120)
    verified_domain: str = Field(..., min_length=3, max_length=255)
    bank_account_or_iban: str = Field(..., min_length=4, max_length=64)
    currency: str = Field(default="USD", max_length=10)
    typical_max_amount: float = Field(default=25_000.0, ge=0.0)
    verified_callback_phone: Optional[str] = Field(default=None, max_length=40)


class EnterpriseInvoiceVerifyPayload(BaseModel):
    org_id: str = Field(..., min_length=2, max_length=80)
    supplier_id: str = Field(..., min_length=2, max_length=80)
    bank_account_or_iban: str = Field(..., min_length=4, max_length=64)
    amount: float = Field(..., ge=0.0)
    currency: str = Field(default="USD", max_length=10)
    sender_domain: str = Field(..., min_length=2, max_length=255)
    invoice_text: str = Field(default="", max_length=10_000)


class EnterpriseReviewResolvePayload(BaseModel):
    org_id: str = Field(..., min_length=2, max_length=80)
    decision: Literal["approved", "blocked"]
    notes: str = Field(default="", max_length=300)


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


def _load_moderator_tokens_from_env() -> Dict[str, str]:
    raw = os.environ.get("OSD_MODERATOR_TOKENS", "").strip()
    if not raw:
        return {}
    if raw.startswith("{"):
        parsed = json.loads(raw)
        return {str(k): str(v) for k, v in parsed.items() if k and v}
    tokens: Dict[str, str] = {}
    for pair in raw.split(","):
        if ":" in pair:
            tok, mod_id = pair.split(":", 1)
            if tok.strip() and mod_id.strip():
                tokens[tok.strip()] = mod_id.strip()
    return tokens


def _authenticate_moderator(
    token: Optional[str],
    configured_tokens: Dict[str, str],
) -> str:
    if not configured_tokens:
        raise HTTPException(
            status_code=503,
            detail="Community moderation is disabled: no moderator tokens configured.",
        )
    if not token:
        raise HTTPException(
            status_code=401,
            detail="Missing X-OSD-Moderator-Token header.",
        )
    for known_token, mod_id in configured_tokens.items():
        if hmac.compare_digest(token, known_token):
            return mod_id
    raise HTTPException(
        status_code=401,
        detail="Invalid moderator token.",
    )


def create_app(
    db_path: Optional[Path] = None,
    community_db_path: Optional[Path] = None,
    rate_limit_per_min: int = 60,
    moderator_tokens: Optional[Dict[str, str]] = None,
    auth_config: Optional[AuthConfig] = None,
    storage_encryption_key: Optional[str] = None,
    retention_days: Optional[int] = None,
    audit_logger: Optional[SecurityAuditLogger] = None,
    intel_db_path: Optional[Path] = None,
) -> FastAPI:
    """Create and configure the OpenScamDefense FastAPI application."""
    store = SQLiteAnalysisStore(db_path=db_path, encryption_key=storage_encryption_key)
    env_retention = os.environ.get("OSD_HISTORY_RETENTION_DAYS", "").strip()
    resolved_retention = (
        retention_days
        if retention_days is not None
        else (int(env_retention) if env_retention.isdigit() else None)
    )
    if resolved_retention is not None and resolved_retention >= 0:
        purged = store.purge_expired(resolved_retention)
    else:
        purged = 0

    if community_db_path is None and db_path is not None:
        community_db_path = Path(db_path).parent / "community.db"
    community_store = CommunityReportStore(db_path=community_db_path)
    conversation_db_path = Path(db_path).parent / "conversations.db" if db_path is not None else None
    conversation_store = SQLiteConversationStore(
        db_path=conversation_db_path,
        encryption_key=storage_encryption_key,
    )
    resolved_intel_db_path = (
        intel_db_path
        if intel_db_path is not None
        else (Path(db_path).parent / "intel.db" if db_path is not None else None)
    )
    intel_db = LocalIntelDB(db_path=resolved_intel_db_path)
    intel_keyring = TrustedKeyring()
    country_registry = CountryPackRegistry.load()
    enterprise_db_path = Path(db_path).parent / "enterprise.db" if db_path is not None else None
    enterprise_store = EnterpriseStore(db_path=enterprise_db_path)
    invoice_verifier = SupplierInvoiceVerifier(store=enterprise_store)
    education_service = EducationModuleService()
    education_db_path = Path(db_path).parent / "education_progress.db" if db_path is not None else None
    education_progress = SQLiteEducationProgressStore(db_path=education_db_path)
    pipeline = DetectionPipeline(store=store, intel_db=intel_db)
    registry = ModelRegistry()
    model_manager = LocalModelManager(registry=registry)
    active_auth = auth_config if auth_config is not None else AuthConfig.from_env()
    audit = audit_logger if audit_logger is not None else SecurityAuditLogger()
    guard_gateway = OpenScamGuardGateway(pipeline=pipeline, intel_db=intel_db, audit_logger=audit)
    if purged > 0:
        audit.record(
            "history_purged_retention",
            "ok",
            details={"deleted_count": purged, "retention_days": resolved_retention},
        )
    active_moderator_tokens = (
        dict(moderator_tokens)
        if moderator_tokens is not None
        else _load_moderator_tokens_from_env()
    )

    app = FastAPI(
        title="OpenScamDefense API",
        version=__version__,
        description=(
            "Local-first, privacy-preserving, explainable scam and phishing detection REST API. "
            "All URL, email, and image/QR inspections are strictly offline."
        ),
        license_info={"name": "Apache-2.0"},
    )
    app.state.audit_logger = audit
    app.state.store = store
    app.state.intel_db = intel_db
    app.state.intel_keyring = intel_keyring
    app.state.country_registry = country_registry
    app.state.enterprise_store = enterprise_store
    app.state.model_manager = model_manager

    cors_env = os.environ.get("OSD_CORS_ORIGINS", "")
    allowed_origins = (
        [o.strip() for o in cors_env.split(",") if o.strip() and not (active_auth.is_enforced and o.strip() == "*")]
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
        allow_headers=["Content-Type", "Authorization", "X-OSD-API-Key", "X-OSD-Moderator-Token"],
    )

    request_windows: "OrderedDict[str, Deque[float]]" = OrderedDict()

    def _authorize(
        request: Request,
        x_osd_api_key: Optional[str],
        authorization: Optional[str],
        required_roles: Optional[Sequence[Role]] = None,
    ) -> AuthPrincipal:
        client_ip = request.client.host if request.client else "unknown"
        try:
            return authenticate_request(
                active_auth,
                api_key=x_osd_api_key,
                authorization=authorization,
                required_roles=required_roles,
            )
        except AuthError as exc:
            audit.record(
                "auth_failed" if exc.status_code == 401 else "auth_forbidden",
                "denied",
                client_ip=client_ip,
                details={"path": request.url.path, "status": exc.status_code},
            )
            raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc

    @app.middleware("http")
    async def security_and_rate_limit_middleware(request: Request, call_next):
        client_ip = request.client.host if request.client else "unknown"
        if request.url.path == "/api/v1/analyze/image":
            max_bytes = MAX_UPLOAD_BODY_BYTES
        elif request.url.path == "/api/v1/analyze/document":
            max_bytes = MAX_DOCUMENT_UPLOAD_BODY_BYTES
        elif request.url.path == "/api/v1/analyze/voice":
            max_bytes = MAX_VOICE_UPLOAD_BODY_BYTES
        else:
            max_bytes = MAX_JSON_BODY_BYTES
        content_length = request.headers.get("content-length")
        if content_length and content_length.isdigit() and int(content_length) > max_bytes:
            audit.record("payload_too_large", "denied", client_ip=client_ip, details={"path": request.url.path})
            return JSONResponse(
                status_code=413,
                content={"detail": f"Request payload exceeds {max_bytes} bytes limit."},
            )
        if request.method in {"POST", "PUT", "PATCH"}:
            chunks: List[bytes] = []
            total = 0
            async for chunk in request.stream():
                total += len(chunk)
                if total > max_bytes:
                    audit.record(
                        "payload_too_large",
                        "denied",
                        client_ip=client_ip,
                        details={"path": request.url.path},
                    )
                    return JSONResponse(
                        status_code=413,
                        content={"detail": f"Request payload exceeds {max_bytes} bytes limit."},
                    )
                chunks.append(chunk)
            body_bytes = b"".join(chunks)
            request._body = body_bytes
            request._receive = _make_replay_receive(body_bytes)

        if request.url.path != "/health" and rate_limit_per_min > 0:
            now = time.monotonic()
            if client_ip not in request_windows:
                while len(request_windows) >= MAX_RATE_LIMIT_BUCKETS:
                    request_windows.popitem(last=False)
                request_windows[client_ip] = deque()
            else:
                request_windows.move_to_end(client_ip)

            window = request_windows[client_ip]
            while window and now - window[0] > 60.0:
                window.popleft()
            if len(window) >= rate_limit_per_min:
                audit.record("rate_limited", "denied", client_ip=client_ip, details={"path": request.url.path})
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
            LocalStatisticalProvider(),
            ONNXProvider(),
            HFTransformersProvider(),
            OllamaProvider(enabled=False),
        ]
        return [p.status().model_dump() for p in providers]

    @app.get("/api/v1/models", tags=["models"])
    def list_models() -> List[Dict[str, object]]:
        return [m.model_dump() for m in registry.list_models()]

    @app.get("/api/v1/models/{model_id:path}/compatibility", tags=["models"])
    def model_compatibility(model_id: str) -> Dict[str, object]:
        spec = registry.get(model_id)
        if not spec:
            raise HTTPException(status_code=404, detail=f"Model '{model_id}' not found in registry.")
        return {"model_id": model_id, **registry.check_compatibility(model_id)}

    @app.post("/api/v1/analyze/text", response_model=AnalysisResult, tags=["analysis"])
    def analyze_text(
        payload: TextAnalyzePayload,
        request: Request,
        x_osd_api_key: Optional[str] = Header(default=None),
        authorization: Optional[str] = Header(default=None),
    ) -> AnalysisResult:
        principal = _authorize(request, x_osd_api_key, authorization, required_roles=[Role.ANALYST])
        try:
            return pipeline.analyze_text(
                text=payload.text,
                language_hint=payload.language_hint,
                save_to_history=payload.save_to_history,
                owner_id=principal.subject,
                tenant_id=principal.tenant_id,
            )
        except (InputValidationError, ValueError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.post("/api/v1/analyze/url", response_model=AnalysisResult, tags=["analysis"])
    def analyze_url(
        payload: UrlAnalyzePayload,
        request: Request,
        x_osd_api_key: Optional[str] = Header(default=None),
        authorization: Optional[str] = Header(default=None),
    ) -> AnalysisResult:
        principal = _authorize(request, x_osd_api_key, authorization, required_roles=[Role.ANALYST])
        try:
            return pipeline.analyze_url(
                url=payload.url,
                save_to_history=payload.save_to_history,
                owner_id=principal.subject,
                tenant_id=principal.tenant_id,
            )
        except (InputValidationError, ValueError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.post("/api/v1/analyze/email", response_model=AnalysisResult, tags=["analysis"])
    def analyze_email(
        payload: EmailAnalyzePayload,
        request: Request,
        x_osd_api_key: Optional[str] = Header(default=None),
        authorization: Optional[str] = Header(default=None),
    ) -> AnalysisResult:
        principal = _authorize(request, x_osd_api_key, authorization, required_roles=[Role.ANALYST])
        try:
            return pipeline.analyze_email(
                raw_email=payload.raw_email,
                language_hint=payload.language_hint,
                save_to_history=payload.save_to_history,
                owner_id=principal.subject,
                tenant_id=principal.tenant_id,
            )
        except (InputValidationError, ValueError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.post("/api/v1/analyze/image", response_model=AnalysisResult, tags=["analysis"])
    async def analyze_image(
        request: Request,
        file: UploadFile = File(...),
        save_to_history: bool = Form(default=False),
        language_hint: Optional[str] = Form(default=None),
        x_osd_api_key: Optional[str] = Header(default=None),
        authorization: Optional[str] = Header(default=None),
    ) -> AnalysisResult:
        principal = _authorize(request, x_osd_api_key, authorization, required_roles=[Role.ANALYST])
        raw_bytes = await file.read(MAX_IMAGE_BYTES + 1)
        if len(raw_bytes) > MAX_IMAGE_BYTES:
            raise HTTPException(status_code=413, detail="Uploaded image exceeds 10 MB limit.")
        try:
            return pipeline.analyze_image(
                image_bytes=raw_bytes,
                language_hint=language_hint,
                save_to_history=save_to_history,
                owner_id=principal.subject,
                tenant_id=principal.tenant_id,
            )
        except (ImageValidationError, InputValidationError, ValueError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.post("/api/v1/analyze", response_model=AnalysisResult, tags=["analysis"])
    def analyze_combined(
        payload: AnalysisRequest,
        request: Request,
        x_osd_api_key: Optional[str] = Header(default=None),
        authorization: Optional[str] = Header(default=None),
    ) -> AnalysisResult:
        principal = _authorize(request, x_osd_api_key, authorization, required_roles=[Role.ANALYST])
        try:
            return pipeline.analyze(
                payload,
                owner_id=principal.subject,
                tenant_id=principal.tenant_id,
            )
        except (InputValidationError, ValueError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.get("/api/v1/history", response_model=List[HistorySummaryItem], tags=["history"])
    def list_history(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        x_osd_api_key: Optional[str] = Header(default=None),
        authorization: Optional[str] = Header(default=None),
    ) -> List[HistorySummaryItem]:
        principal = _authorize(request, x_osd_api_key, authorization, required_roles=[Role.VIEWER])
        return store.list_recent(
            limit=limit,
            owner_id=principal.subject,
            tenant_id=principal.tenant_id,
            allow_all_owners_in_tenant=(principal.role == Role.ADMIN),
        )

    @app.get("/api/v1/history/{analysis_id}", response_model=AnalysisResult, tags=["history"])
    def get_history_item(
        analysis_id: str,
        request: Request,
        x_osd_api_key: Optional[str] = Header(default=None),
        authorization: Optional[str] = Header(default=None),
    ) -> AnalysisResult:
        principal = _authorize(request, x_osd_api_key, authorization, required_roles=[Role.VIEWER])
        try:
            safe_id = validate_analysis_id(analysis_id)
        except InputValidationError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        item = store.get(
            safe_id,
            owner_id=principal.subject,
            tenant_id=principal.tenant_id,
            allow_all_owners_in_tenant=(principal.role == Role.ADMIN),
        )
        if not item:
            raise HTTPException(status_code=404, detail="Analysis record not found.")
        return item

    @app.delete("/api/v1/history/{analysis_id}", tags=["history"])
    def delete_history_item(
        analysis_id: str,
        request: Request,
        x_osd_api_key: Optional[str] = Header(default=None),
        authorization: Optional[str] = Header(default=None),
    ) -> Dict[str, object]:
        principal = _authorize(request, x_osd_api_key, authorization, required_roles=[Role.ANALYST])
        try:
            safe_id = validate_analysis_id(analysis_id)
        except InputValidationError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        deleted = store.delete(
            safe_id,
            owner_id=principal.subject,
            tenant_id=principal.tenant_id,
            allow_all_owners_in_tenant=(principal.role == Role.ADMIN),
        )
        if not deleted:
            raise HTTPException(status_code=404, detail="Analysis record not found.")
        client_ip = request.client.host if request.client else "unknown"
        audit.record(
            "history_deleted",
            "ok",
            actor_id=principal.subject,
            tenant_id=principal.tenant_id,
            client_ip=client_ip,
            details={"analysis_id": safe_id},
        )
        return {"deleted": True, "analysis_id": safe_id}

    @app.delete("/api/v1/history", tags=["history"])
    def clear_history(
        request: Request,
        x_osd_api_key: Optional[str] = Header(default=None),
        authorization: Optional[str] = Header(default=None),
    ) -> Dict[str, object]:
        principal = _authorize(request, x_osd_api_key, authorization, required_roles=[Role.ANALYST])
        removed = store.clear_all(
            owner_id=principal.subject,
            tenant_id=principal.tenant_id,
            allow_all_owners_in_tenant=(principal.role == Role.ADMIN),
        )
        client_ip = request.client.host if request.client else "unknown"
        audit.record(
            "history_cleared",
            "ok",
            actor_id=principal.subject,
            tenant_id=principal.tenant_id,
            client_ip=client_ip,
            details={"deleted_count": removed},
        )
        return {"cleared": True, "deleted_count": removed}

    @app.get("/api/v1/history/{analysis_id}/export", tags=["history"])
    def export_history_item(
        analysis_id: str,
        request: Request,
        format: Literal["json", "markdown"] = Query(default="json"),
        x_osd_api_key: Optional[str] = Header(default=None),
        authorization: Optional[str] = Header(default=None),
    ) -> Response:
        principal = _authorize(request, x_osd_api_key, authorization, required_roles=[Role.VIEWER])
        try:
            safe_id = validate_analysis_id(analysis_id)
        except InputValidationError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        item = store.get(
            safe_id,
            owner_id=principal.subject,
            tenant_id=principal.tenant_id,
            allow_all_owners_in_tenant=(principal.role == Role.ADMIN),
        )
        if not item:
            raise HTTPException(status_code=404, detail="Analysis record not found.")
        client_ip = request.client.host if request.client else "unknown"
        audit.record(
            "history_exported",
            "ok",
            actor_id=principal.subject,
            tenant_id=principal.tenant_id,
            client_ip=client_ip,
            details={"analysis_id": safe_id, "format": format},
        )
        if format == "markdown":
            md = _format_markdown_report(item)
            return Response(
                content=md,
                media_type="text/markdown; charset=utf-8",
                headers={"Content-Disposition": f'attachment; filename="{safe_id}.md"'},
            )
        return Response(
            content=item.model_dump_json(indent=2),
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="{safe_id}.json"'},
        )

    @app.post("/api/v1/analyze/audio-transcript", response_model=AnalysisResult, tags=["analysis"])
    def analyze_audio_transcript(
        payload: AudioTranscriptPayload,
        request: Request,
        x_osd_api_key: Optional[str] = Header(default=None),
        authorization: Optional[str] = Header(default=None),
    ) -> AnalysisResult:
        principal = _authorize(request, x_osd_api_key, authorization, required_roles=[Role.ANALYST])
        try:
            return pipeline.analyze_audio_transcript(
                transcript=payload.transcript,
                language_hint=payload.language_hint,
                save_to_history=payload.save_to_history,
                owner_id=principal.subject,
                tenant_id=principal.tenant_id,
            )
        except (InputValidationError, ValueError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.post("/api/v1/analyze/conversation", response_model=ConversationAnalysisResult, tags=["multimodal"])
    def analyze_conversation_endpoint(
        payload: ConversationAnalyzePayload,
        request: Request,
        x_osd_api_key: Optional[str] = Header(default=None),
        authorization: Optional[str] = Header(default=None),
    ) -> ConversationAnalysisResult:
        principal = _authorize(request, x_osd_api_key, authorization, required_roles=[Role.ANALYST])
        try:
            return pipeline.analyze_conversation(
                raw_content=payload.raw_content,
                format_hint=payload.format_hint,
                language_hint=payload.language_hint,
                save_to_history=payload.save_to_history,
                owner_id=principal.subject,
                tenant_id=principal.tenant_id,
                conversation_store=conversation_store,
            )
        except (InputValidationError, ValueError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.get("/api/v1/conversations", response_model=List[ConversationSummaryItem], tags=["multimodal"])
    def list_conversations(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        x_osd_api_key: Optional[str] = Header(default=None),
        authorization: Optional[str] = Header(default=None),
    ) -> List[ConversationSummaryItem]:
        principal = _authorize(request, x_osd_api_key, authorization, required_roles=[Role.VIEWER])
        return conversation_store.list_recent(
            limit=limit,
            owner_id=principal.subject,
            tenant_id=principal.tenant_id,
            allow_all_owners_in_tenant=(principal.role == Role.ADMIN),
        )

    @app.get("/api/v1/conversations/{conversation_id}", response_model=ConversationAnalysisResult, tags=["multimodal"])
    def get_conversation_item(
        conversation_id: str,
        request: Request,
        x_osd_api_key: Optional[str] = Header(default=None),
        authorization: Optional[str] = Header(default=None),
    ) -> ConversationAnalysisResult:
        principal = _authorize(request, x_osd_api_key, authorization, required_roles=[Role.VIEWER])
        if not re.fullmatch(r"conv_[0-9a-f]{14}", conversation_id):
            raise HTTPException(status_code=422, detail="Invalid conversation_id format.")
        item = conversation_store.get(
            conversation_id,
            owner_id=principal.subject,
            tenant_id=principal.tenant_id,
            allow_all_owners_in_tenant=(principal.role == Role.ADMIN),
        )
        if not item:
            raise HTTPException(status_code=404, detail="Conversation timeline not found.")
        return item

    @app.delete("/api/v1/conversations/{conversation_id}", tags=["multimodal"])
    def delete_conversation_item(
        conversation_id: str,
        request: Request,
        x_osd_api_key: Optional[str] = Header(default=None),
        authorization: Optional[str] = Header(default=None),
    ) -> Dict[str, object]:
        principal = _authorize(request, x_osd_api_key, authorization, required_roles=[Role.ANALYST])
        if not re.fullmatch(r"conv_[0-9a-f]{14}", conversation_id):
            raise HTTPException(status_code=422, detail="Invalid conversation_id format.")
        deleted = conversation_store.delete(
            conversation_id,
            owner_id=principal.subject,
            tenant_id=principal.tenant_id,
            allow_all_owners_in_tenant=(principal.role == Role.ADMIN),
        )
        if not deleted:
            raise HTTPException(status_code=404, detail="Conversation timeline not found.")
        return {"deleted": True, "conversation_id": conversation_id}

    @app.delete("/api/v1/conversations", tags=["multimodal"])
    def clear_conversations(
        request: Request,
        x_osd_api_key: Optional[str] = Header(default=None),
        authorization: Optional[str] = Header(default=None),
    ) -> Dict[str, object]:
        principal = _authorize(request, x_osd_api_key, authorization, required_roles=[Role.ANALYST])
        removed = conversation_store.clear_all(
            owner_id=principal.subject,
            tenant_id=principal.tenant_id,
            allow_all_owners_in_tenant=(principal.role == Role.ADMIN),
        )
        return {"cleared": True, "deleted_count": removed}

    @app.post("/api/v1/analyze/document", response_model=DocumentAnalysisResult, tags=["multimodal"])
    async def analyze_document_endpoint(
        request: Request,
        file: UploadFile = File(...),
        language_hint: Optional[str] = Form(default=None),
        x_osd_api_key: Optional[str] = Header(default=None),
        authorization: Optional[str] = Header(default=None),
    ) -> DocumentAnalysisResult:
        _authorize(request, x_osd_api_key, authorization, required_roles=[Role.ANALYST])
        raw_bytes = await file.read(MAX_DOCUMENT_BYTES + 1)
        if len(raw_bytes) > MAX_DOCUMENT_BYTES:
            raise HTTPException(status_code=413, detail="Uploaded document exceeds 15 MB limit.")
        try:
            return pipeline.analyze_document(
                doc_bytes=raw_bytes,
                filename=file.filename or "document",
                language_hint=language_hint,
            )
        except (DocumentValidationError, InputValidationError, ValueError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.post("/api/v1/analyze/voice", response_model=VoiceAnalysisResult, tags=["multimodal"])
    async def analyze_voice_endpoint(
        request: Request,
        file: Optional[UploadFile] = File(default=None),
        transcript: str = Form(default=""),
        allow_stt_download: bool = Form(default=False),
        language_hint: Optional[str] = Form(default=None),
        x_osd_api_key: Optional[str] = Header(default=None),
        authorization: Optional[str] = Header(default=None),
    ) -> VoiceAnalysisResult:
        _authorize(request, x_osd_api_key, authorization, required_roles=[Role.ANALYST])
        audio_bytes: Optional[bytes] = None
        if file is not None:
            audio_bytes = await file.read(MAX_VOICE_BYTES + 1)
            if len(audio_bytes) > MAX_VOICE_BYTES:
                raise HTTPException(status_code=413, detail="Uploaded audio exceeds 25 MB limit.")
        try:
            return pipeline.analyze_voice(
                audio_bytes=audio_bytes,
                transcript=transcript,
                allow_stt_download=allow_stt_download,
                language_hint=language_hint,
            )
        except ConsentRequiredError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except (VoiceValidationError, InputValidationError, ValueError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.get("/api/v1/voice/stt-backends", tags=["multimodal"])
    def list_stt_backends() -> List[Dict[str, object]]:
        return [b.model_dump() for b in discover_local_stt_backends()]

    @app.post("/api/v1/community/reports", response_model=CommunityReportRecord, tags=["community"])
    def submit_community_report(payload: CommunityReportSubmission) -> CommunityReportRecord:
        try:
            return community_store.submit(payload)
        except (ModerationError, ValueError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.get("/api/v1/community/reports", response_model=List[CommunityReportRecord], tags=["community"])
    def list_community_reports(
        status: Optional[CommunityReportStatus] = Query(default=None),
        limit: int = Query(default=100, ge=1, le=200),
    ) -> List[CommunityReportRecord]:
        return community_store.list_reports(status=status, limit=limit)

    @app.post(
        "/api/v1/community/reports/{report_id}/review",
        response_model=CommunityReportRecord,
        tags=["community"],
    )
    def review_community_report(
        report_id: str,
        payload: ReviewPayload,
        request: Request,
        x_osd_moderator_token: Optional[str] = Header(default=None),
        x_osd_api_key: Optional[str] = Header(default=None),
        authorization: Optional[str] = Header(default=None),
    ) -> CommunityReportRecord:
        if x_osd_moderator_token is not None or not active_auth.is_enforced:
            moderator_id = _authenticate_moderator(x_osd_moderator_token, active_moderator_tokens)
        else:
            principal = _authorize(
                request,
                x_osd_api_key,
                authorization,
                required_roles=[Role.MODERATOR],
            )
            moderator_id = principal.subject
        try:
            rec = community_store.review(
                report_id=report_id,
                reviewer_id=moderator_id,
                decision=payload.decision,
            )
            client_ip = request.client.host if request.client else "unknown"
            audit.record(
                "moderation_reviewed",
                "ok",
                actor_id=moderator_id,
                client_ip=client_ip,
                details={"report_id": report_id, "decision": payload.decision},
            )
            return rec
        except ModerationError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.post(
        "/api/v1/community/reports/{report_id}/revoke",
        response_model=CommunityReportRecord,
        tags=["community"],
    )
    def revoke_community_report(
        report_id: str,
        payload: RevokePayload,
        request: Request,
        x_osd_moderator_token: Optional[str] = Header(default=None),
        x_osd_api_key: Optional[str] = Header(default=None),
        authorization: Optional[str] = Header(default=None),
    ) -> CommunityReportRecord:
        if x_osd_moderator_token is not None or not active_auth.is_enforced:
            actor_id = _authenticate_moderator(x_osd_moderator_token, active_moderator_tokens)
        else:
            principal = _authorize(
                request,
                x_osd_api_key,
                authorization,
                required_roles=[Role.MODERATOR],
            )
            actor_id = principal.subject
        try:
            rec = community_store.revoke(report_id=report_id, reason=payload.reason)
            client_ip = request.client.host if request.client else "unknown"
            audit.record(
                "moderation_revoked",
                "ok",
                actor_id=actor_id,
                client_ip=client_ip,
                details={"report_id": report_id},
            )
            return rec
        except ModerationError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    app.include_router(create_taxii_router(community_store.export_verified_indicators))

    @app.get("/api/v1/intel/lookup", tags=["intelligence"])
    def lookup_intel(
        request: Request,
        value: str = Query(..., min_length=2, max_length=2048),
        x_osd_api_key: Optional[str] = Header(default=None),
        authorization: Optional[str] = Header(default=None),
    ) -> Dict[str, object]:
        _authorize(request, x_osd_api_key, authorization, required_roles=[Role.VIEWER])
        matches = intel_db.match_offline(text=value, urls=[value] if "." in value else ())
        return {
            "count": len(matches),
            "matches": [
                {
                    "indicator_id": m.indicator_id,
                    "indicator_type": m.indicator_type.value,
                    "value": m.normalized_value,
                    "pattern_value": m.pattern_value,
                    "confidence": m.confidence,
                    "source_reliability": m.source_reliability,
                    "campaign_id": m.campaign_id,
                    "revoked": m.revoked,
                }
                for m in matches
            ],
        }

    @app.post("/api/v1/intel/bundles/export", tags=["intelligence"])
    def export_intel_bundle_route(
        payload: IntelBundleExportPayload,
        request: Request,
        x_osd_api_key: Optional[str] = Header(default=None),
        authorization: Optional[str] = Header(default=None),
    ) -> Dict[str, object]:
        principal = _authorize(request, x_osd_api_key, authorization, required_roles=[Role.MODERATOR])
        raw_key_str = payload.private_key_pem.strip()
        try:
            if raw_key_str.startswith("-----BEGIN"):
                loaded = load_pem_private_key(raw_key_str.encode("utf-8"), password=None)
                if not isinstance(loaded, Ed25519PrivateKey):
                    raise ValueError("Expected Ed25519 private key.")
                key_bytes = loaded.private_bytes_raw()
            else:
                key_bytes = base64.b64decode(raw_key_str.encode("ascii"), validate=True)
        except Exception as exc:
            raise HTTPException(status_code=422, detail=f"Invalid Ed25519 private key: {exc}") from exc
        bundle = export_signed_bundle(
            db=intel_db,
            node_id=payload.node_id,
            bundle_sequence=payload.bundle_sequence,
            private_key_bytes=key_bytes,
            key_id=payload.key_id,
            since_seq=payload.since_seq,
        )
        client_ip = request.client.host if request.client else "unknown"
        audit.record(
            "intel_bundle_exported",
            "ok",
            actor_id=principal.subject,
            tenant_id=principal.tenant_id,
            client_ip=client_ip,
            details={"bundle_sequence": payload.bundle_sequence, "count": len(bundle.indicators)},
        )
        return json.loads(bundle.model_dump_json())

    @app.post("/api/v1/intel/bundles/import", tags=["intelligence"])
    def import_intel_bundle_route(
        bundle_dict: Dict[str, object],
        request: Request,
        x_osd_api_key: Optional[str] = Header(default=None),
        authorization: Optional[str] = Header(default=None),
    ) -> Dict[str, object]:
        principal = _authorize(request, x_osd_api_key, authorization, required_roles=[Role.MODERATOR])
        try:
            bundle = SignedIntelBundle.model_validate(bundle_dict)
            imported_count = import_signed_bundle(
                db=intel_db,
                bundle=bundle,
                keyring=intel_keyring,
            )
        except (BundleVerificationError, RollbackProtectionError, ValueError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        client_ip = request.client.host if request.client else "unknown"
        audit.record(
            "intel_bundle_imported",
            "ok",
            actor_id=principal.subject,
            tenant_id=principal.tenant_id,
            client_ip=client_ip,
            details={"imported": imported_count, "sequence": bundle.bundle_sequence},
        )
        return {
            "imported": imported_count,
            "sequence": bundle.bundle_sequence,
            "node_id": bundle.node_id,
        }

    @app.get("/api/v1/intel/campaigns", tags=["intelligence"])
    def list_intel_campaigns(
        request: Request,
        x_osd_api_key: Optional[str] = Header(default=None),
        authorization: Optional[str] = Header(default=None),
    ) -> Dict[str, object]:
        _authorize(request, x_osd_api_key, authorization, required_roles=[Role.VIEWER])
        campaigns = cluster_campaigns(intel_db.list_indicators())
        return {"count": len(campaigns), "campaigns": [c.model_dump() for c in campaigns]}

    @app.post("/api/v1/intel/appeals", tags=["intelligence"])
    def submit_intel_appeal(
        payload: IntelAppealSubmitPayload,
        request: Request,
        x_osd_api_key: Optional[str] = Header(default=None),
        authorization: Optional[str] = Header(default=None),
    ) -> Dict[str, object]:
        principal = _authorize(request, x_osd_api_key, authorization, required_roles=[Role.ANALYST])
        try:
            rec = intel_db.submit_appeal(
                indicator_id=payload.indicator_id,
                appellant_id=principal.subject,
                reason=payload.reason,
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return {
            "appeal_id": rec.appeal_id,
            "indicator_id": rec.indicator_id,
            "status": rec.status,
            "created_at": rec.created_at.isoformat(),
        }

    @app.post("/api/v1/intel/appeals/{appeal_id}/resolve", tags=["intelligence"])
    def resolve_intel_appeal(
        appeal_id: str,
        payload: IntelAppealResolvePayload,
        request: Request,
        x_osd_api_key: Optional[str] = Header(default=None),
        authorization: Optional[str] = Header(default=None),
    ) -> Dict[str, object]:
        principal = _authorize(request, x_osd_api_key, authorization, required_roles=[Role.MODERATOR])
        try:
            rec = intel_db.resolve_appeal(
                appeal_id=appeal_id,
                reviewer_id=principal.subject,
                uphold=(payload.decision == "upheld_revoke"),
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return {
            "appeal_id": rec.appeal_id,
            "indicator_id": rec.indicator_id,
            "status": rec.status,
            "resolved_by": rec.resolved_by,
        }

    @app.get("/api/v1/countries", tags=["countries"])
    def list_countries() -> Dict[str, object]:
        items = country_registry.to_summary_list()
        return {"count": len(items), "countries": items}

    @app.get("/api/v1/countries/{country_code}", tags=["countries"])
    def get_country_pack(country_code: str) -> Dict[str, object]:
        detail = country_registry.to_detail_dict(country_code)
        if detail is None:
            raise HTTPException(status_code=404, detail="Country pack not found.")
        return detail

    @app.get("/api/v1/guard/tools", tags=["guard"])
    def list_guard_tools(
        request: Request,
        x_osd_api_key: Optional[str] = Header(default=None),
        authorization: Optional[str] = Header(default=None),
    ) -> Dict[str, object]:
        _authorize(request, x_osd_api_key, authorization, required_roles=[Role.VIEWER])
        tools = guard_gateway.tool_schemas()
        return {"count": len(tools), "tools": tools}

    @app.post("/api/v1/guard/tools/{tool_name}", tags=["guard"])
    def call_guard_tool(
        tool_name: str,
        arguments: Dict[str, object],
        request: Request,
        x_osd_api_key: Optional[str] = Header(default=None),
        authorization: Optional[str] = Header(default=None),
    ) -> Dict[str, object]:
        _authorize(request, x_osd_api_key, authorization, required_roles=[Role.ANALYST])
        try:
            return guard_gateway.call_tool(tool_name=tool_name, arguments=arguments)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.post("/api/v1/family/simplify", tags=["family"])
    def family_simplify_route(payload: FamilySimplifyPayload) -> Dict[str, object]:
        if not payload.text and not payload.url:
            raise HTTPException(status_code=422, detail="Provide text or url to simplify.")
        res = pipeline.analyze(
            AnalysisRequest(
                text=payload.text,
                url=payload.url,
                language_hint=payload.language_hint,
                save_to_history=False,
            )
        )
        return simplify_risk_for_family(res)

    @app.get("/api/v1/recovery/scenarios", tags=["recovery"])
    def list_recovery_scenarios() -> Dict[str, object]:
        return {"scenarios": [s.value for s in RecoveryScenario]}

    @app.post("/api/v1/recovery/plan", tags=["recovery"])
    def create_recovery_plan_route(payload: RecoveryPlanPayload) -> Dict[str, object]:
        try:
            plan = generate_recovery_plan(
                scenario=payload.scenario,
                country_code=payload.country_code,
                notes=payload.notes,
            )
        except (RecoveryPrivacyError, ValueError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        data = json.loads(plan.model_dump_json())
        data["markdown_summary"] = format_incident_summary_markdown(plan)
        return data

    @app.get("/api/v1/education/modules", tags=["education"])
    def list_education_modules(track: Optional[str] = Query(default=None)) -> Dict[str, object]:
        exercises = education_service.list_exercises(track=track)
        return {
            "count": len(exercises),
            "modules": [
                {
                    "exercise_id": ex.exercise_id,
                    "track": ex.track,
                    "title": ex.title,
                    "prompt_excerpt": ex.prompt_excerpt,
                    "options": ex.options,
                }
                for ex in exercises
            ],
            "progress": education_progress.get_progress(),
        }

    @app.post("/api/v1/education/grade", tags=["education"])
    def grade_education_route(payload: EducationGradePayload) -> Dict[str, object]:
        try:
            graded = education_service.evaluate_answer(
                exercise_id=payload.exercise_id,
                selected_index=payload.selected_index,
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        education_progress.record_attempt(
            exercise_id=str(graded["exercise_id"]),
            track=str(graded["track"]),
            correct=bool(graded["correct"]),
        )
        graded["progress"] = education_progress.get_progress()
        return graded

    @app.get("/api/v1/models/hardware", tags=["models"])
    def get_hardware_capabilities() -> Dict[str, object]:
        return json.loads(model_manager.hardware_snapshot().model_dump_json())

    @app.get("/api/v1/models/profiles", tags=["models"])
    def get_model_profiles() -> Dict[str, object]:
        hw = model_manager.hardware_snapshot()
        return {
            "recommended_profile": hw.recommended_profile.value,
            "profiles": [
                {
                    **json.loads(spec.model_dump_json()),
                    "compatible_models": model_manager.select_models_for_profile(spec.profile, hw),
                }
                for spec in model_manager.list_profiles()
            ],
        }

    def _authorize_enterprise_org(
        request: Request,
        principal: AuthPrincipal,
        org_id: str,
    ) -> None:
        client_ip = request.client.host if request.client else "unknown"
        try:
            enterprise_store.ensure_org_access(
                org_id=org_id,
                tenant_id=principal.tenant_id,
                require_registered=active_auth.is_enforced,
            )
        except PermissionError as exc:
            audit.record(
                "enterprise_tenant_denied",
                "denied",
                actor_id=principal.subject,
                tenant_id=principal.tenant_id,
                client_ip=client_ip,
                details={"path": request.url.path, "org_id": org_id},
            )
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    @app.post("/api/v1/enterprise/orgs", tags=["enterprise"])
    def create_enterprise_org(
        payload: EnterpriseOrgCreatePayload,
        request: Request,
        x_osd_api_key: Optional[str] = Header(default=None),
        authorization: Optional[str] = Header(default=None),
    ) -> Dict[str, object]:
        principal = _authorize(request, x_osd_api_key, authorization, required_roles=[Role.ADMIN])
        org = enterprise_store.create_org(
            name=payload.name,
            tenant_id=principal.tenant_id,
            block_threshold=payload.block_threshold,
        )
        audit.record(
            "enterprise_org_created",
            "ok",
            actor_id=principal.subject,
            tenant_id=principal.tenant_id,
            client_ip=request.client.host if request.client else "unknown",
            details={"org_id": org.org_id, "block_threshold": org.block_threshold},
        )
        return json.loads(org.model_dump_json())

    @app.get("/api/v1/enterprise/orgs", tags=["enterprise"])
    def list_enterprise_orgs(
        request: Request,
        x_osd_api_key: Optional[str] = Header(default=None),
        authorization: Optional[str] = Header(default=None),
    ) -> Dict[str, object]:
        principal = _authorize(request, x_osd_api_key, authorization, required_roles=[Role.VIEWER])
        orgs = enterprise_store.list_orgs(tenant_id=principal.tenant_id)
        return {"count": len(orgs), "orgs": [json.loads(o.model_dump_json()) for o in orgs]}

    @app.post("/api/v1/enterprise/suppliers", tags=["enterprise"])
    def register_enterprise_supplier(
        payload: EnterpriseSupplierPayload,
        request: Request,
        x_osd_api_key: Optional[str] = Header(default=None),
        authorization: Optional[str] = Header(default=None),
    ) -> Dict[str, object]:
        principal = _authorize(request, x_osd_api_key, authorization, required_roles=[Role.ADMIN])
        _authorize_enterprise_org(request, principal, payload.org_id)
        sup = enterprise_store.register_supplier(
            org_id=payload.org_id,
            supplier_name=payload.supplier_name,
            verified_domain=payload.verified_domain,
            bank_account_or_iban=payload.bank_account_or_iban,
            currency=payload.currency,
            typical_max_amount=payload.typical_max_amount,
            verified_callback_phone=payload.verified_callback_phone,
        )
        audit.record(
            "enterprise_supplier_registered",
            "ok",
            actor_id=principal.subject,
            tenant_id=principal.tenant_id,
            client_ip=request.client.host if request.client else "unknown",
            details={"org_id": payload.org_id, "supplier_id": sup.supplier_id, "currency": sup.currency},
        )
        return json.loads(sup.model_dump_json())

    @app.post("/api/v1/enterprise/verify-invoice", tags=["enterprise"])
    def verify_enterprise_invoice(
        payload: EnterpriseInvoiceVerifyPayload,
        request: Request,
        x_osd_api_key: Optional[str] = Header(default=None),
        authorization: Optional[str] = Header(default=None),
    ) -> Dict[str, object]:
        principal = _authorize(request, x_osd_api_key, authorization, required_roles=[Role.ANALYST])
        _authorize_enterprise_org(request, principal, payload.org_id)
        try:
            res = invoice_verifier.verify_invoice_payment(
                org_id=payload.org_id,
                supplier_id=payload.supplier_id,
                bank_account_or_iban=payload.bank_account_or_iban,
                amount=payload.amount,
                currency=payload.currency,
                sender_domain=payload.sender_domain,
                invoice_text=payload.invoice_text,
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        audit.record(
            "enterprise_invoice_verified",
            "ok",
            actor_id=principal.subject,
            tenant_id=principal.tenant_id,
            client_ip=request.client.host if request.client else "unknown",
            details={
                "org_id": payload.org_id,
                "supplier_id": payload.supplier_id,
                "invoice_check_id": res.invoice_check_id,
                "risk_level": res.risk_level,
                "bank_details_changed": res.bank_details_changed,
                "requires_independent_verification": res.requires_independent_verification,
            },
        )
        return json.loads(res.model_dump_json())

    @app.get("/api/v1/enterprise/reviews", tags=["enterprise"])
    def list_enterprise_reviews(
        request: Request,
        org_id: str = Query(..., min_length=2, max_length=80),
        status: Optional[str] = Query(default=None),
        x_osd_api_key: Optional[str] = Header(default=None),
        authorization: Optional[str] = Header(default=None),
    ) -> Dict[str, object]:
        principal = _authorize(request, x_osd_api_key, authorization, required_roles=[Role.VIEWER])
        _authorize_enterprise_org(request, principal, org_id)
        items = enterprise_store.list_reviews(org_id=org_id, status=status)
        return {"count": len(items), "reviews": [json.loads(i.model_dump_json()) for i in items]}

    @app.post("/api/v1/enterprise/reviews/{review_id}/resolve", tags=["enterprise"])
    def resolve_enterprise_review(
        review_id: str,
        payload: EnterpriseReviewResolvePayload,
        request: Request,
        x_osd_api_key: Optional[str] = Header(default=None),
        authorization: Optional[str] = Header(default=None),
    ) -> Dict[str, object]:
        principal = _authorize(request, x_osd_api_key, authorization, required_roles=[Role.MODERATOR])
        _authorize_enterprise_org(request, principal, payload.org_id)
        try:
            updated = enterprise_store.resolve_review(
                org_id=payload.org_id,
                review_id=review_id,
                reviewer_id=principal.subject,
                decision=payload.decision,
                notes=payload.notes,
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        audit.record(
            "enterprise_review_resolved",
            "ok",
            actor_id=principal.subject,
            tenant_id=principal.tenant_id,
            client_ip=request.client.host if request.client else "unknown",
            details={"org_id": payload.org_id, "review_id": review_id, "decision": payload.decision},
        )
        return json.loads(updated.model_dump_json())

    return app


app = create_app()
