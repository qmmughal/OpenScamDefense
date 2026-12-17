"""Tests for Voice Scam & Deepfake Shield: STT consent, multi-format bounds, acoustics, and API."""

from __future__ import annotations

import io
import math
import struct
import unittest
import wave

from fastapi.testclient import TestClient

from openscamdefense.api.app import create_app
from openscamdefense.core.models import RiskCategory
from openscamdefense.core.pipeline import DetectionPipeline
from openscamdefense.detectors.voice import VoiceShieldAnalyzer
from openscamdefense.providers.audio import (
    AASISTResearchSpec,
    LocalAcousticHeuristicAdvisor,
    VoiceValidationError,
    validate_audio_bytes,
)
from openscamdefense.providers.stt import (
    CallableTimestampedSTTBackend,
    ConsentRequiredError,
    FasterWhisperSTTBackend,
    OpenAIWhisperSTTBackend,
    TranscriptSegment,
    discover_local_stt_backends,
)


def _make_wav_bytes(sample_rate: int = 8000, clipped: bool = False) -> bytes:
    buf = io.BytesIO()
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sample_rate)
        n = 4000
        if clipped:
            frames = struct.pack("<" + "h" * n, *[32767 if (i % 2 == 0) else -32767 for i in range(n)])
        else:
            vals = [int(6000 * math.sin(2 * math.pi * 440 * i / sample_rate)) for i in range(n)]
            frames = struct.pack("<" + "h" * n, *vals)
        wf.writeframes(frames)
    return buf.getvalue()


class TestVoiceShield(unittest.TestCase):
    def test_stt_discovery_and_explicit_download_consent(self) -> None:
        specs = discover_local_stt_backends()
        self.assertEqual({s.name for s in specs}, {"faster_whisper", "openai_whisper", "whisper_cpp"})
        self.assertTrue(all(s.requires_explicit_download for s in specs))
        self.assertIn("MIT", AASISTResearchSpec["license"])

        fw = FasterWhisperSTTBackend()
        with self.assertRaises(ConsentRequiredError):
            fw.transcribe_bytes(b"RIFF....WAVEfmt ", allow_download=False)

        ow = OpenAIWhisperSTTBackend()
        with self.assertRaises(ConsentRequiredError):
            ow.transcribe_bytes(b"RIFF....WAVEfmt ", allow_download=False)

    def test_audio_magic_bytes_and_acoustic_advisory_invariants(self) -> None:
        wav_ok = _make_wav_bytes()
        self.assertEqual(validate_audio_bytes(wav_ok).format_name, "WAV")
        self.assertEqual(validate_audio_bytes(b"ID3\x03\x00\x00\x00\x00\x00\x10").format_name, "MP3")
        self.assertEqual(validate_audio_bytes(b"\x00\x00\x00\x18ftypM4A ").format_name, "M4A/MP4")
        self.assertEqual(validate_audio_bytes(b"OggS\x00\x02\x00\x00").format_name, "OGG")

        with self.assertRaises(VoiceValidationError):
            validate_audio_bytes(b"MZ-not-audio")

        adv = LocalAcousticHeuristicAdvisor().assess(_make_wav_bytes(clipped=True), validate_audio_bytes(_make_wav_bytes(clipped=True)))
        self.assertIs(adv.is_proof_of_authenticity, False)
        self.assertTrue(adv.anomaly_detected)

    def test_voice_shield_fuses_stt_segments_and_api(self) -> None:
        stt = CallableTimestampedSTTBackend(
            lambda _b, _l: [
                TranscriptSegment(
                    start_sec=0.0,
                    end_sec=4.2,
                    speaker="caller",
                    text="Grandma I am in jail from a car accident, my voice is hoarse so don't tell mom.",
                ),
                TranscriptSegment(
                    start_sec=4.3,
                    end_sec=9.0,
                    speaker="caller",
                    text="Stay on the line and deposit cash into a Bitcoin ATM for bail money.",
                ),
            ]
        )
        res = VoiceShieldAnalyzer().analyze_voice(
            audio_bytes=_make_wav_bytes(),
            stt_backend=stt,
        )
        self.assertIn(res.risk_category, {RiskCategory.HIGH, RiskCategory.CRITICAL})
        self.assertEqual(len(res.transcript_segments), 2)
        self.assertIs(res.spoof_advisory.is_proof_of_authenticity, False)
        self.assertTrue(any("NEVER prove a caller's identity" in lim for lim in res.limitations))

        # API routes
        client = TestClient(create_app())
        r_backends = client.get("/api/v1/voice/stt-backends")
        self.assertEqual(r_backends.status_code, 200)
        self.assertEqual(len(r_backends.json()), 3)

        r_voice = client.post(
            "/api/v1/analyze/voice",
            files={"file": ("voicemail.wav", _make_wav_bytes(), "audio/wav")},
            data={"transcript": "If the bank asks tell the bank teller it is for home renovation and buy gift cards."},
        )
        self.assertEqual(r_voice.status_code, 200)
        self.assertIn(r_voice.json()["risk_category"], {"high", "critical"})


if __name__ == "__main__":
    unittest.main()
