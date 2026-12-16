"""Tests for enterprise PostgreSQL adapter, SIEM CEF exporter, and AudioScamDetector."""

import io
import json
import sys
import unittest
import wave
from pathlib import Path

from openscamdefense.core.models import InputType, RiskCategory
from openscamdefense.core.pipeline import DetectionPipeline
from openscamdefense.core.storage_postgres import PostgresAnalysisStore
from openscamdefense.detectors.audio_scam import (
    AudioValidationError,
    CallableSTTBackend,
    inspect_wav_offline,
)

ENTERPRISE_DIR = Path(__file__).resolve().parent.parent / "examples" / "enterprise"
if str(ENTERPRISE_DIR) not in sys.path:
    sys.path.insert(0, str(ENTERPRISE_DIR))

from siem_cef_exporter import to_cef_event, to_siem_json


def _make_silence_wav(duration_sec: float = 0.2, rate: int = 8000) -> bytes:
    buf = io.BytesIO()
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(rate)
        wf.writeframes(b"\x00\x00" * int(duration_sec * rate))
    return buf.getvalue()


def _make_clipped_flat_tone_wav(duration_sec: float = 0.3, rate: int = 8000) -> bytes:
    import numpy as np

    t = np.linspace(0.0, duration_sec, int(duration_sec * rate), endpoint=False)
    samples = np.clip(np.sin(2.0 * np.pi * 440.0 * t) * 1.8, -1.0, 1.0)
    pcm = (samples * 32767.0).astype(np.int16)
    buf = io.BytesIO()
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(rate)
        wf.writeframes(pcm.tobytes())
    return buf.getvalue()


class _FakeCursor:
    def __init__(self, rows_store):
        self._store = rows_store
        self._result = []
        self.rowcount = 0

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def execute(self, sql, params=()):
        s = sql.strip().upper()
        if s.startswith("INSERT"):
            aid, _it, _rc, _rs, preview, _at, rjson = params
            self._store[aid] = (preview, rjson)
            self.rowcount = 1
        elif s.startswith("SELECT INPUT_PREVIEW"):
            self._result = list(self._store.values())[: params[0]]
        elif s.startswith("SELECT RESULT_JSON"):
            item = self._store.get(params[0])
            self._result = [(item[1],)] if item else []
        elif s.startswith("DELETE FROM ANALYSIS_HISTORY WHERE"):
            self.rowcount = 1 if self._store.pop(params[0], None) else 0
        elif s.startswith("DELETE FROM ANALYSIS_HISTORY"):
            self.rowcount = len(self._store)
            self._store.clear()

    def fetchall(self):
        return self._result

    def fetchone(self):
        return self._result[0] if self._result else None


class _FakeConn:
    def __init__(self, rows_store):
        self._store = rows_store

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def cursor(self):
        return _FakeCursor(self._store)

    def commit(self):
        pass


class TestEnterpriseAndAudio(unittest.TestCase):
    def test_audio_scam_transcript_and_wav_stt_fusion(self) -> None:
        pipeline = DetectionPipeline()
        wav_bytes = _make_silence_wav()
        stt = CallableSTTBackend(
            lambda _b: "Stay on the line and do not hang up. Deposit the cash into a Bitcoin ATM now."
        )
        res = pipeline.analyze_audio_transcript("", wav_bytes=wav_bytes, stt_backend=stt)
        self.assertEqual(res.input_type, InputType.AUDIO)
        self.assertIn(res.risk_category, {RiskCategory.HIGH, RiskCategory.CRITICAL})
        self.assertIn("voice_crypto_atm_instruction", {i.id for i in res.indicators})

        with self.assertRaises(AudioValidationError):
            inspect_wav_offline(b"not-a-wav")

    def test_audio_wav_acoustic_anomaly_advisory(self) -> None:
        pipeline = DetectionPipeline()
        clipped_wav = _make_clipped_flat_tone_wav()
        res = pipeline.analyze_audio_transcript("", wav_bytes=clipped_wav)
        self.assertIn("audio_acoustic_anomaly_advisory", {i.id for i in res.indicators})
        self.assertEqual(res.risk_category, RiskCategory.LOW)

    def test_siem_cef_and_json_export_redacts_pii(self) -> None:
        pipeline = DetectionPipeline()
        res = pipeline.analyze_text("URGENT: Buy Apple gift cards now!")
        cef = to_cef_event(res)
        self.assertTrue(cef.startswith("CEF:0|OpenScamDefense|CoreEngine|"))
        parsed = json.loads(to_siem_json(res))
        self.assertEqual(parsed["analysis_id"], res.analysis_id)
        self.assertIn("financial_fraud", parsed["scam_categories"])

    def test_postgres_store_contract_with_fake_connection(self) -> None:
        backing = {}
        store = PostgresAnalysisStore(
            dsn="postgresql://localhost/osd",
            connection_factory=lambda: _FakeConn(backing),
        )
        pipeline = DetectionPipeline()
        res = pipeline.analyze_text("URGENT: Buy Apple gift card.")
        store.save(res, "Contact user@example.com")
        items = store.list_recent()
        self.assertEqual(len(items), 1)
        self.assertIn("[REDACTED_EMAIL]", items[0].input_preview)
        self.assertIsNotNone(store.get(res.analysis_id))
        self.assertTrue(store.delete(res.analysis_id))
        self.assertEqual(store.clear_all(), 0)


if __name__ == "__main__":
    unittest.main()
