"""Authenticated local storage encryption (Fernet AEAD) for sensitive SQLite fields."""

from __future__ import annotations

import base64
import binascii
import logging
from typing import Optional

_logger = logging.getLogger(__name__)

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

_ENC_PREFIX = "enc:v1:"
_LOCAL_KDF_SALT = b"openscamdefense-local-sqlite-v1"


class StorageCryptoError(RuntimeError):
    """Raised when encrypted local records cannot be decrypted with the active key."""


def _derive_fernet_key(secret: str) -> bytes:
    cleaned = secret.strip().encode("utf-8")
    # Accept valid 32-byte URL-safe base64 Fernet keys directly
    try:
        decoded = base64.urlsafe_b64decode(cleaned)
        if len(decoded) == 32 and len(cleaned) == 44:
            Fernet(cleaned)
            return cleaned
    except (ValueError, binascii.Error) as exc:
        _logger.debug("Input secret is not a raw 32-byte Fernet key; deriving via PBKDF2: %s", type(exc).__name__)

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=_LOCAL_KDF_SALT,
        iterations=100_000,
    )
    return base64.urlsafe_b64encode(kdf.derive(cleaned))


class StorageEncryptor:
    """Encrypts and decrypts local SQLite records transparently when a key is configured."""

    def __init__(self, secret: Optional[str] = None) -> None:
        self._fernet: Optional[Fernet] = None
        if secret and secret.strip():
            self._fernet = Fernet(_derive_fernet_key(secret))

    @property
    def enabled(self) -> bool:
        return self._fernet is not None

    def encrypt(self, plaintext: str) -> str:
        if self._fernet is None:
            return plaintext
        token = self._fernet.encrypt(plaintext.encode("utf-8")).decode("ascii")
        return f"{_ENC_PREFIX}{token}"

    def decrypt(self, stored_value: str) -> str:
        if not stored_value.startswith(_ENC_PREFIX):
            return stored_value
        if self._fernet is None:
            raise StorageCryptoError(
                "Encrypted history record encountered, but no OSD_STORAGE_ENCRYPTION_KEY is configured."
            )
        raw_token = stored_value[len(_ENC_PREFIX) :].encode("ascii")
        try:
            return self._fernet.decrypt(raw_token).decode("utf-8")
        except InvalidToken as exc:
            raise StorageCryptoError(
                "Unable to decrypt stored record: incorrect or rotated encryption key."
            ) from exc
