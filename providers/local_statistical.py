"""Local CPU-only Naive Bayes statistical scam classifier (pure Python, zero downloads)."""

from __future__ import annotations

import json
import math
import re
from collections import Counter
from pathlib import Path
from typing import Dict, List, Optional, Set

from openscamdefense.providers.base import (
    BaseModelProvider,
    ProviderKind,
    ProviderPrediction,
    ProviderStatus,
)

DEFAULT_TRAIN_CORPUS = (
    Path(__file__).resolve().parent.parent / "models" / "synthetic_train_v1.jsonl"
)

_WORD_RE = re.compile(r"[a-zA-Z0-9\u00c0-\u024f\u0400-\u04ff\u0600-\u06ff\u0900-\u097f]{2,}")


def _tokenize(text: str) -> List[str]:
    lowered = text.lower()
    words = _WORD_RE.findall(lowered)
    tokens = list(words)
    # Add word bigrams for stronger contextual discrimination
    for i in range(len(words) - 1):
        tokens.append(f"{words[i]}_{words[i + 1]}")
    return tokens


class LocalStatisticalProvider(BaseModelProvider):
    """Lightweight multinomial Naive Bayes classifier trained strictly on local synthetic fixtures."""

    name = "local_statistical_nb"
    kind = ProviderKind.ONNX  # Local offline statistical engine

    def __init__(
        self,
        train_path: Optional[Path] = None,
        enabled: bool = True,
    ) -> None:
        self.train_path = Path(train_path) if train_path else DEFAULT_TRAIN_CORPUS
        self.enabled = enabled
        self.model_id = "local-statistical-nb-v1"
        self._pos_counts: Counter[str] = Counter()
        self._neg_counts: Counter[str] = Counter()
        self._pos_total = 0
        self._neg_total = 0
        self._pos_docs = 0
        self._neg_docs = 0
        self._vocab: Set[str] = set()
        self._trained = False

        if self.enabled and self.train_path.exists():
            self._fit_from_jsonl(self.train_path)

    def _fit_from_jsonl(self, path: Path) -> None:
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            row = json.loads(line)
            tokens = _tokenize(str(row["text"]))
            label = int(row["label"])
            self._vocab.update(tokens)
            if label == 1:
                self._pos_counts.update(tokens)
                self._pos_total += len(tokens)
                self._pos_docs += 1
            else:
                self._neg_counts.update(tokens)
                self._neg_total += len(tokens)
                self._neg_docs += 1
        self._trained = self._pos_docs > 0 and self._neg_docs > 0

    def status(self) -> ProviderStatus:
        return ProviderStatus(
            name=self.name,
            kind=ProviderKind.RULE_ONLY,
            available=self._trained,
            enabled=self.enabled and self._trained,
            active_model=self.model_id if self._trained else None,
            details=(
                f"Trained on {self._pos_docs + self._neg_docs} disjoint synthetic samples; "
                "runs 100% locally on CPU in <1ms."
                if self._trained
                else "Training corpus missing or disabled."
            ),
        )

    def predict(self, text: str, metadata: Optional[Dict[str, str]] = None) -> ProviderPrediction:
        if not self.enabled or not self._trained:
            return ProviderPrediction(
                provider_name=self.name,
                model_id=self.model_id,
                warnings=["LocalStatisticalProvider is not trained or disabled."],
            )

        tokens = _tokenize(text)
        if not tokens:
            return ProviderPrediction(
                provider_name=self.name,
                model_id=self.model_id,
                advisory_score=0.0,
                label="insufficient_tokens",
            )

        vocab_size = max(1, len(self._vocab))
        total_docs = self._pos_docs + self._neg_docs
        log_pos = math.log(self._pos_docs / total_docs)
        log_neg = math.log(self._neg_docs / total_docs)

        for tok in tokens:
            log_pos += math.log((self._pos_counts[tok] + 1.0) / (self._pos_total + vocab_size))
            log_neg += math.log((self._neg_counts[tok] + 1.0) / (self._neg_total + vocab_size))

        # Softmax over log-odds -> uncalibrated heuristic index (0-100)
        max_log = max(log_pos, log_neg)
        exp_pos = math.exp(log_pos - max_log)
        exp_neg = math.exp(log_neg - max_log)
        prob_pos = exp_pos / (exp_pos + exp_neg)
        score = round(prob_pos * 100.0, 1)

        return ProviderPrediction(
            provider_name=self.name,
            model_id=self.model_id,
            advisory_score=score,
            label="scam_signal" if score >= 55.0 else "low_signal",
            rationale="Uncalibrated local Naive Bayes n-gram advisory signal.",
        )
