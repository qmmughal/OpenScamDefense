"""Synchronous, asynchronous, and embedded local Python SDK clients."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

import httpx

from openscamdefense_sdk.exceptions import APIResponseError, OpenScamDefenseSDKError

SDK_CLIENT_VERSION = "0.9.0"


def _build_default_headers(
    api_key: Optional[str] = None,
    bearer_token: Optional[str] = None,
    client_version: str = SDK_CLIENT_VERSION,
) -> Dict[str, str]:
    headers: Dict[str, str] = {"X-OSD-Client-Version": client_version}
    if api_key:
        headers["X-OSD-API-Key"] = api_key
    if bearer_token:
        headers["Authorization"] = f"Bearer {bearer_token}"
    return headers


def _parse_response(resp: httpx.Response) -> Any:
    if resp.status_code >= 400:
        detail = resp.text
        try:
            data = resp.json()
            if isinstance(data, dict) and "detail" in data:
                detail = str(data["detail"])
        except Exception:
            pass
        raise APIResponseError(resp.status_code, detail)
    return resp.json()


class OpenScamDefenseClient:
    """Synchronous HTTP client for OpenScamDefense REST API."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8000",
        timeout: float = 15.0,
        api_key: Optional[str] = None,
        bearer_token: Optional[str] = None,
        client_version: str = SDK_CLIENT_VERSION,
        transport: Optional[httpx.BaseTransport] = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self._client = httpx.Client(
            base_url=self.base_url,
            timeout=timeout,
            headers=_build_default_headers(api_key, bearer_token, client_version),
            transport=transport,
        )

    def __enter__(self) -> "OpenScamDefenseClient":
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()

    def close(self) -> None:
        self._client.close()

    def health(self) -> Dict[str, Any]:
        return _parse_response(self._client.get("/health"))

    def analyze_text(
        self,
        text: str,
        language_hint: Optional[str] = None,
        save_to_history: bool = False,
    ) -> Dict[str, Any]:
        return _parse_response(
            self._client.post(
                "/api/v1/analyze/text",
                json={
                    "text": text,
                    "language_hint": language_hint,
                    "save_to_history": save_to_history,
                },
            )
        )

    def analyze_url(self, url: str, save_to_history: bool = False) -> Dict[str, Any]:
        return _parse_response(
            self._client.post(
                "/api/v1/analyze/url",
                json={"url": url, "save_to_history": save_to_history},
            )
        )

    def analyze_email(
        self,
        raw_email: str,
        language_hint: Optional[str] = None,
        save_to_history: bool = False,
    ) -> Dict[str, Any]:
        return _parse_response(
            self._client.post(
                "/api/v1/analyze/email",
                json={
                    "raw_email": raw_email,
                    "language_hint": language_hint,
                    "save_to_history": save_to_history,
                },
            )
        )

    def analyze_image(
        self,
        image_bytes: bytes,
        filename: str = "upload.png",
        save_to_history: bool = False,
    ) -> Dict[str, Any]:
        return _parse_response(
            self._client.post(
                "/api/v1/analyze/image",
                files={"file": (filename, image_bytes, "image/png")},
                data={"save_to_history": str(save_to_history).lower()},
            )
        )

    def analyze_conversation(
        self,
        conversation_text: str,
        language_hint: Optional[str] = None,
        save_to_history: bool = False,
    ) -> Dict[str, Any]:
        return _parse_response(
            self._client.post(
                "/api/v1/analyze/conversation",
                json={
                    "conversation_text": conversation_text,
                    "language_hint": language_hint,
                    "save_to_history": save_to_history,
                },
            )
        )

    def analyze_document(
        self,
        document_bytes: bytes,
        filename: str = "document.pdf",
        language_hint: Optional[str] = None,
    ) -> Dict[str, Any]:
        data: Dict[str, str] = {}
        if language_hint:
            data["language_hint"] = language_hint
        return _parse_response(
            self._client.post(
                "/api/v1/analyze/document",
                files={"file": (filename, document_bytes, "application/octet-stream")},
                data=data,
            )
        )

    def analyze_batch(
        self,
        items: Iterable[Dict[str, Any]],
        save_to_history: bool = False,
    ) -> List[Dict[str, Any]]:
        results: List[Dict[str, Any]] = []
        for item in items:
            if "url" in item and "text" not in item:
                results.append(self.analyze_url(str(item["url"]), save_to_history=save_to_history))
            else:
                results.append(
                    self.analyze_text(
                        str(item.get("text", "")),
                        language_hint=item.get("language_hint"),
                        save_to_history=save_to_history,
                    )
                )
        return results

    def lookup_intel(self, value: str) -> Dict[str, Any]:
        return _parse_response(self._client.get("/api/v1/intel/lookup", params={"value": value}))

    def list_countries(self) -> Dict[str, Any]:
        return _parse_response(self._client.get("/api/v1/countries"))

    def call_guard_tool(self, tool_name: str, arguments: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        return _parse_response(
            self._client.post(f"/api/v1/guard/tools/{tool_name}", json=arguments or {})
        )

    def list_history(self, limit: int = 50) -> List[Dict[str, Any]]:
        return _parse_response(self._client.get("/api/v1/history", params={"limit": limit}))

    def delete_history_item(self, analysis_id: str) -> Dict[str, Any]:
        return _parse_response(self._client.delete(f"/api/v1/history/{analysis_id}"))


class AsyncOpenScamDefenseClient:
    """Asynchronous HTTP client for OpenScamDefense REST API."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8000",
        timeout: float = 15.0,
        api_key: Optional[str] = None,
        bearer_token: Optional[str] = None,
        client_version: str = SDK_CLIENT_VERSION,
        transport: Optional[httpx.AsyncBaseTransport] = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self._client = httpx.AsyncClient(
            base_url=self.base_url,
            timeout=timeout,
            headers=_build_default_headers(api_key, bearer_token, client_version),
            transport=transport,
        )

    async def __aenter__(self) -> "AsyncOpenScamDefenseClient":
        return self

    async def __aexit__(self, *args: Any) -> None:
        await self.close()

    async def close(self) -> None:
        await self._client.aclose()

    async def analyze_text(self, text: str, save_to_history: bool = False) -> Dict[str, Any]:
        resp = await self._client.post(
            "/api/v1/analyze/text",
            json={"text": text, "save_to_history": save_to_history},
        )
        return _parse_response(resp)

    async def analyze_url(self, url: str, save_to_history: bool = False) -> Dict[str, Any]:
        resp = await self._client.post(
            "/api/v1/analyze/url",
            json={"url": url, "save_to_history": save_to_history},
        )
        return _parse_response(resp)

    async def analyze_batch(
        self, items: Iterable[Dict[str, Any]], save_to_history: bool = False
    ) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        for item in items:
            if "url" in item and "text" not in item:
                out.append(await self.analyze_url(str(item["url"]), save_to_history=save_to_history))
            else:
                out.append(
                    await self.analyze_text(str(item.get("text", "")), save_to_history=save_to_history)
                )
        return out

    async def call_guard_tool(
        self, tool_name: str, arguments: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        resp = await self._client.post(f"/api/v1/guard/tools/{tool_name}", json=arguments or {})
        return _parse_response(resp)

    async def lookup_intel(self, value: str) -> Dict[str, Any]:
        resp = await self._client.get("/api/v1/intel/lookup", params={"value": value})
        return _parse_response(resp)


class LocalOpenScamDefenseClient:
    """Zero-network embedded client delegating directly to DetectionPipeline & OpenScamGuard."""

    def __init__(self, db_path: Optional[Path] = None) -> None:
        try:
            from openscamdefense.core.pipeline import DetectionPipeline
            from openscamdefense.core.storage import SQLiteAnalysisStore
            from openscamdefense.integrations.agent_gateway import OpenScamGuardGateway
        except ImportError as exc:
            raise OpenScamDefenseSDKError(
                "Install 'openscamdefense' (or 'openscamdefense-sdk[local]') for embedded offline mode."
            ) from exc

        self._store = SQLiteAnalysisStore(db_path=db_path) if db_path else None
        self._pipeline = DetectionPipeline(store=self._store)
        self._gateway = OpenScamGuardGateway(pipeline=self._pipeline)

    def analyze_text(self, text: str, save_to_history: bool = False) -> Dict[str, Any]:
        return self._pipeline.analyze_text(text, save_to_history=save_to_history).model_dump(mode="json")

    def analyze_url(self, url: str, save_to_history: bool = False) -> Dict[str, Any]:
        return self._pipeline.analyze_url(url, save_to_history=save_to_history).model_dump(mode="json")

    def analyze_email(self, raw_email: str | bytes, save_to_history: bool = False) -> Dict[str, Any]:
        return self._pipeline.analyze_email(raw_email, save_to_history=save_to_history).model_dump(mode="json")

    def analyze_conversation(
        self, conversation_text: str, save_to_history: bool = False
    ) -> Dict[str, Any]:
        return self._pipeline.analyze_conversation(
            conversation_text, save_to_history=save_to_history
        ).model_dump(mode="json")

    def call_guard_tool(self, tool_name: str, arguments: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        return self._gateway.call_tool(tool_name, arguments)
