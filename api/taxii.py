"""Read-only TAXII 2.1 discovery and STIX 2.1 collection router."""

from __future__ import annotations

from typing import Any, Callable, Dict, List

from fastapi import APIRouter, HTTPException, Response

from openscamdefense.protocol.schema import ThreatIndicatorRecord, VerificationStatus
from openscamdefense.protocol.stix_export import export_stix_bundle

TAXII_MEDIA_TYPE = "application/taxii+json;version=2.1"
COLLECTION_ID = "osd-verified-scam-indicators"


def create_taxii_router(
    verified_provider: Callable[[], List[ThreatIndicatorRecord]],
) -> APIRouter:
    """Create a TAXII 2.1–compatible read-only router backed by verified indicators."""
    router = APIRouter(prefix="/taxii2", tags=["taxii2"])

    @router.get("/")
    def discovery(response: Response) -> Dict[str, Any]:
        response.headers["Content-Type"] = TAXII_MEDIA_TYPE
        return {
            "title": "OpenScamDefense TAXII 2.1 Feed",
            "description": "Privacy-reviewed, verified defensive scam indicators (no PII).",
            "default": "/taxii2/api1/",
            "api_roots": ["/taxii2/api1/"],
        }

    @router.get("/api1/")
    def api_root(response: Response) -> Dict[str, Any]:
        response.headers["Content-Type"] = TAXII_MEDIA_TYPE
        return {
            "title": "OpenScamDefense API Root 1",
            "versions": ["application/taxii+json;version=2.1"],
            "max_content_length": 10485760,
        }

    @router.get("/api1/collections/")
    def collections(response: Response) -> Dict[str, Any]:
        response.headers["Content-Type"] = TAXII_MEDIA_TYPE
        return {
            "collections": [
                {
                    "id": COLLECTION_ID,
                    "title": "Verified Scam & Phishing Indicators",
                    "description": "Quorum-verified, non-revoked indicators free of personal data.",
                    "can_read": True,
                    "can_write": False,
                    "media_types": ["application/stix+json;version=2.1"],
                }
            ]
        }

    @router.get("/api1/collections/{collection_id}/objects/")
    def collection_objects(collection_id: str, response: Response) -> Dict[str, Any]:
        if collection_id != COLLECTION_ID:
            raise HTTPException(status_code=404, detail="TAXII collection not found.")
        response.headers["Content-Type"] = TAXII_MEDIA_TYPE
        records = [
            r
            for r in verified_provider()
            if r.verification_status == VerificationStatus.VERIFIED
        ]
        return export_stix_bundle(records)

    return router
