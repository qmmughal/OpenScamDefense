"""Authentication, RBAC, tenant isolation, and JWT/OIDC verification helpers."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import time
from enum import Enum
from typing import Dict, Optional, Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa
from pydantic import BaseModel, Field


class Role(str, Enum):
    """Role-based access control levels for network/enterprise deployments."""

    VIEWER = "viewer"
    ANALYST = "analyst"
    MODERATOR = "moderator"
    ADMIN = "admin"


_ROLE_RANK: Dict[Role, int] = {
    Role.VIEWER: 1,
    Role.ANALYST: 2,
    Role.MODERATOR: 3,
    Role.ADMIN: 4,
}


class AuthError(PermissionError):
    """Raised when credentials are missing, invalid, or lack required permissions."""

    def __init__(self, status_code: int, detail: str) -> None:
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


class AuthPrincipal(BaseModel):
    """Authenticated caller identity with tenant scoping and RBAC role."""

    subject: str
    tenant_id: str = "default"
    role: Role = Role.ANALYST
    auth_method: str = "anonymous_local"

    def has_at_least(self, required: Role) -> bool:
        return _ROLE_RANK[self.role] >= _ROLE_RANK[required]


class APIKeyEntry(BaseModel):
    """Configured API key record."""

    subject: str
    tenant_id: str = "default"
    role: Role = Role.ANALYST


class AuthConfig(BaseModel):
    """Authentication configuration supporting local anonymous mode and hardened multi-user mode."""

    auth_required: bool = False
    api_keys: Dict[str, APIKeyEntry] = Field(default_factory=dict)
    jwt_secret: Optional[str] = None
    oidc_public_key_pem: Optional[str] = None
    oidc_issuer: Optional[str] = None
    oidc_audience: Optional[str] = None
    allow_anonymous_public_read: bool = False

    @classmethod
    def from_env(cls) -> "AuthConfig":
        auth_req = os.environ.get("OSD_AUTH_REQUIRED", "").strip().lower() in {"1", "true", "yes"}
        api_keys: Dict[str, APIKeyEntry] = {}
        raw_keys = os.environ.get("OSD_API_KEYS", "").strip()
        if raw_keys:
            if raw_keys.startswith("{"):
                parsed = json.loads(raw_keys)
                for key, meta in parsed.items():
                    if isinstance(meta, dict):
                        api_keys[str(key)] = APIKeyEntry(
                            subject=str(meta.get("subject", "api_user")),
                            tenant_id=str(meta.get("tenant_id", "default")),
                            role=Role(str(meta.get("role", "analyst")).lower()),
                        )
            else:
                for item in raw_keys.split(","):
                    parts = [p.strip() for p in item.split(":")]
                    if len(parts) >= 2 and parts[0]:
                        key = parts[0]
                        subj = parts[1] or "api_user"
                        tenant = parts[2] if len(parts) >= 3 and parts[2] else "default"
                        role_str = parts[3].lower() if len(parts) >= 4 and parts[3] else "analyst"
                        api_keys[key] = APIKeyEntry(
                            subject=subj,
                            tenant_id=tenant,
                            role=Role(role_str),
                        )

        return cls(
            auth_required=auth_req,
            api_keys=api_keys,
            jwt_secret=os.environ.get("OSD_JWT_SECRET") or None,
            oidc_public_key_pem=os.environ.get("OSD_OIDC_PUBLIC_KEY_PEM") or None,
            oidc_issuer=os.environ.get("OSD_OIDC_ISSUER") or None,
            oidc_audience=os.environ.get("OSD_OIDC_AUDIENCE") or None,
        )

    @property
    def is_enforced(self) -> bool:
        return bool(self.auth_required or self.api_keys or self.jwt_secret or self.oidc_public_key_pem)


def _b64url_decode(segment: str) -> bytes:
    padded = segment + "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def verify_jwt_token(token: str, config: AuthConfig, leeway_seconds: int = 30) -> AuthPrincipal:
    """Verify HS256, RS256, or EdDSA JWT locally without contacting external IdPs."""
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise AuthError(401, "Malformed bearer token.")

    header_b64, payload_b64, sig_b64 = parts
    try:
        header = json.loads(_b64url_decode(header_b64).decode("utf-8"))
        payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        signature = _b64url_decode(sig_b64)
    except Exception as exc:
        raise AuthError(401, "Invalid bearer token encoding.") from exc

    alg = str(header.get("alg") or "")
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")

    if alg == "HS256":
        if not config.jwt_secret:
            raise AuthError(401, "HS256 bearer authentication is not configured.")
        expected = hmac.new(config.jwt_secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
        if not hmac.compare_digest(signature, expected):
            raise AuthError(401, "Invalid bearer token signature.")
    elif alg in {"RS256", "EdDSA"}:
        if not config.oidc_public_key_pem:
            raise AuthError(401, f"{alg} OIDC public key is not configured.")
        try:
            pub = serialization.load_pem_public_key(config.oidc_public_key_pem.encode("utf-8"))
            if alg == "RS256":
                if not isinstance(pub, rsa.RSAPublicKey):
                    raise AuthError(401, "Configured key is not an RSA public key.")
                pub.verify(signature, signing_input, padding.PKCS1v15(), hashes.SHA256())
            else:
                if not isinstance(pub, ed25519.Ed25519PublicKey):
                    raise AuthError(401, "Configured key is not an Ed25519 public key.")
                pub.verify(signature, signing_input)
        except InvalidSignature as exc:
            raise AuthError(401, "Invalid bearer token signature.") from exc
    else:
        raise AuthError(401, f"Unsupported JWT algorithm '{alg}'.")

    now = time.time()
    exp = payload.get("exp")
    if exp is None or not isinstance(exp, (int, float)) or float(exp) + leeway_seconds < now:
        raise AuthError(401, "Bearer token has expired or lacks 'exp' claim.")
    nbf = payload.get("nbf")
    if nbf is not None and isinstance(nbf, (int, float)) and float(nbf) - leeway_seconds > now:
        raise AuthError(401, "Bearer token is not yet valid.")

    if config.oidc_issuer and payload.get("iss") != config.oidc_issuer:
        raise AuthError(401, "Invalid token issuer.")
    if config.oidc_audience:
        aud = payload.get("aud")
        valid_aud = (isinstance(aud, str) and aud == config.oidc_audience) or (
            isinstance(aud, list) and config.oidc_audience in aud
        )
        if not valid_aud:
            raise AuthError(401, "Invalid token audience.")

    subject = str(payload.get("sub") or "").strip()
    if not subject:
        raise AuthError(401, "Token missing 'sub' claim.")
    tenant_id = str(payload.get("tenant_id") or payload.get("org") or "default").strip() or "default"
    role_raw = str(payload.get("role") or "analyst").strip().lower()
    try:
        role = Role(role_raw)
    except ValueError as exc:
        raise AuthError(403, f"Unrecognized role '{role_raw}'.") from exc

    return AuthPrincipal(
        subject=subject,
        tenant_id=tenant_id,
        role=role,
        auth_method=f"jwt_{alg.lower()}",
    )


def authenticate_request(
    config: AuthConfig,
    api_key: Optional[str] = None,
    authorization: Optional[str] = None,
    required_roles: Optional[Sequence[Role]] = None,
) -> AuthPrincipal:
    """Resolve AuthPrincipal and enforce RBAC when auth is enabled."""
    if not config.is_enforced:
        return AuthPrincipal(
            subject="local",
            tenant_id="default",
            role=Role.ADMIN,
            auth_method="anonymous_local",
        )

    principal: Optional[AuthPrincipal] = None
    if api_key:
        matched: Optional[APIKeyEntry] = None
        for known_key, entry in config.api_keys.items():
            if hmac.compare_digest(api_key, known_key):
                matched = entry
        if matched is None:
            raise AuthError(401, "Invalid X-OSD-API-Key credential.")
        principal = AuthPrincipal(
            subject=matched.subject,
            tenant_id=matched.tenant_id,
            role=matched.role,
            auth_method="api_key",
        )
    elif authorization:
        parts = authorization.strip().split(" ", 1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            raise AuthError(401, "Authorization header must use Bearer scheme.")
        principal = verify_jwt_token(parts[1], config)
    else:
        raise AuthError(401, "Authentication required (X-OSD-API-Key or Authorization Bearer).")

    if required_roles:
        min_rank = min(_ROLE_RANK[r] for r in required_roles)
        if _ROLE_RANK[principal.role] < min_rank:
            raise AuthError(403, f"Insufficient role '{principal.role.value}' for this operation.")

    return principal
