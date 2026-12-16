"""Exceptions raised by the OpenScamDefense Python SDK."""


class OpenScamDefenseSDKError(Exception):
    """Base exception for SDK errors."""


class APIResponseError(OpenScamDefenseSDKError):
    """Raised when the OpenScamDefense API returns a non-2xx HTTP status."""

    def __init__(self, status_code: int, detail: str) -> None:
        super().__init__(f"HTTP {status_code}: {detail}")
        self.status_code = status_code
        self.detail = detail
