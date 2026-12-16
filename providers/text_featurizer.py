"""Deterministic hashed word + character n-gram vectorizer for local ONNX text models."""

from __future__ import annotations

import hashlib
import re
from typing import Iterable, List

import numpy as np

FEATURE_DIM = 2048
_WORD_RE = re.compile(r"[a-zA-Z0-9\u00c0-\u024f\u0400-\u04ff\u0600-\u06ff\u0900-\u097f]{2,}")


def _hash_bucket(token: str, dim: int = FEATURE_DIM) -> int:
    digest = hashlib.blake2b(token.encode("utf-8"), digest_size=4).digest()
    return int.from_bytes(digest, "little") % dim


def extract_ngrams(text: str) -> List[str]:
    lowered = " ".join(text.lower().split())
    words = _WORD_RE.findall(lowered)
    feats: List[str] = [f"w:{w}" for w in words]
    for i in range(len(words) - 1):
        feats.append(f"b:{words[i]}_{words[i + 1]}")
    # Character 4-grams help generalize across typos and inflections
    compact = lowered[:600]
    for i in range(max(0, len(compact) - 3)):
        feats.append(f"c:{compact[i : i + 4]}")
    return feats


def vectorize_text(text: str, dim: int = FEATURE_DIM) -> np.ndarray:
    """Return L2-normalized float32 feature vector of shape (dim,)."""
    vec = np.zeros(dim, dtype=np.float32)
    for feat in extract_ngrams(text):
        vec[_hash_bucket(feat, dim)] += 1.0
    norm = float(np.linalg.norm(vec))
    if norm > 0.0:
        vec /= norm
    return vec


def vectorize_batch(texts: Iterable[str], dim: int = FEATURE_DIM) -> np.ndarray:
    """Vectorize a sequence of texts into shape (N, dim) float32 array."""
    rows = [vectorize_text(t, dim=dim) for t in texts]
    if not rows:
        return np.zeros((0, dim), dtype=np.float32)
    return np.stack(rows, axis=0)
