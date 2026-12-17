"""Tests for real ONNXProvider neural inference, SHA-256 tamper rejection, and HF local loading."""

import importlib.util
import os
import shutil
import sys
import tempfile
import types
import unittest
from pathlib import Path

from openscamdefense.core.models import RiskCategory
from openscamdefense.core.pipeline import DetectionPipeline
from openscamdefense.providers.base import ChecksumMismatchError
from openscamdefense.providers.hf_provider import HFTransformersProvider
from openscamdefense.providers.onnx_provider import ONNXProvider


def _require_optional_ai() -> bool:
    return os.environ.get("OSD_REQUIRE_OPTIONAL_AI", "").strip() == "1"


def _has_module(name: str) -> bool:
    return importlib.util.find_spec(name) is not None


class TestONNXAndHFProviders(unittest.TestCase):
    def test_real_onnx_provider_inference_and_checksum_enforcement(self) -> None:
        if not _has_module("onnxruntime") and not _require_optional_ai():
            self.skipTest("optional [ml-onnx] dependency (onnxruntime) is not installed")
        provider = ONNXProvider()
        st = provider.status()
        self.assertTrue(st.available)
        self.assertTrue(st.enabled)
        self.assertEqual(st.active_model, "osd-text-mlp-v1")

        scam_pred = provider.predict(
            "Purchase Apple gift cards immediately and send the pin to unlock your account."
        )
        self.assertIsNotNone(scam_pred.advisory_score)
        self.assertGreater(scam_pred.advisory_score, 60.0)

        benign_pred = provider.predict(
            "Team sync moved to Thursday at 3 PM in conference room B."
        )
        self.assertIsNotNone(benign_pred.advisory_score)
        self.assertLess(benign_pred.advisory_score, 40.0)

        # Pipeline integration
        pipeline = DetectionPipeline(provider=provider)
        res = pipeline.analyze_text("Team sync moved to Thursday at 3 PM in conference room B.")
        self.assertEqual(res.risk_category, RiskCategory.LOW)
        self.assertIn("provider:onnx_runtime", res.detector_versions)

        # Tampered checksum rejection
        with tempfile.TemporaryDirectory() as tmpdir:
            copy_onnx = Path(tmpdir) / "tampered.onnx"
            shutil.copyfile(provider.model_path, copy_onnx)
            bad_provider = ONNXProvider(model_path=copy_onnx, expected_sha256="0" * 64)
            with self.assertRaises(ChecksumMismatchError):
                bad_provider.predict("test")

    def test_quantized_int8_onnx_variant_smaller_and_accurate(self) -> None:
        if not _has_module("onnxruntime") and not _require_optional_ai():
            self.skipTest("optional [ml-onnx] dependency (onnxruntime) is not installed")
        fp32 = ONNXProvider(variant="fp32")
        int8 = ONNXProvider(variant="int8")
        self.assertTrue(int8.status().available)
        self.assertEqual(int8.status().active_model, "osd-text-mlp-v1-int8")
        self.assertLess(int8.model_path.stat().st_size, fp32.model_path.stat().st_size)

        scam_pred = int8.predict(
            "Purchase Apple gift cards immediately and send the pin to unlock your account."
        )
        self.assertGreater(scam_pred.advisory_score, 60.0)
        benign_pred = int8.predict("Team sync moved to Thursday at 3 PM in conference room B.")
        self.assertLess(benign_pred.advisory_score, 40.0)

    def test_hf_provider_enforces_local_files_only_and_trust_remote_code_false(self) -> None:
        captured_calls = []

        try:
            import torch as _torch_mod
        except ImportError:
            class _NoGradCtx:
                def __enter__(self):
                    return None

                def __exit__(self, *args):
                    return False

            _torch_mod = types.ModuleType("torch")
            _torch_mod.tensor = lambda data: data
            _torch_mod.no_grad = lambda: _NoGradCtx()

            class _FakeProbVec:
                def __init__(self, probs):
                    self._probs = probs

                def numel(self):
                    return len(self._probs)

                def __getitem__(self, idx):
                    class _Scalar:
                        def __init__(self, v):
                            self._v = v

                        def item(self):
                            return float(self._v)

                    return _Scalar(self._probs[idx])

            class _FakeSoftMaxResult:
                def __getitem__(self, idx):
                    return _FakeProbVec([0.05, 0.95])

            _torch_mod.softmax = lambda logits, dim=-1: _FakeSoftMaxResult()

        class _FakeTokenizer:
            @classmethod
            def from_pretrained(cls, model_id, **kwargs):
                captured_calls.append(("tok", model_id, kwargs))
                return cls()

            def __call__(self, text, **kwargs):
                return {"input_ids": _torch_mod.tensor([[1, 2, 3]])}

        class _FakeModel:
            @classmethod
            def from_pretrained(cls, model_id, **kwargs):
                captured_calls.append(("model", model_id, kwargs))
                return cls()

            def eval(self):
                return self

            def __call__(self, **kwargs):
                return types.SimpleNamespace(logits=_torch_mod.tensor([[-1.0, 2.5]]))

        fake_tf = types.ModuleType("transformers")
        fake_tf.AutoTokenizer = _FakeTokenizer
        fake_tf.AutoModelForSequenceClassification = _FakeModel

        orig_tf = sys.modules.get("transformers")
        orig_torch = sys.modules.get("torch")
        sys.modules["transformers"] = fake_tf
        sys.modules["torch"] = _torch_mod
        try:
            hf = HFTransformersProvider(enabled=True, local_only=True, trust_remote_code=False)
            pred = hf.predict("Urgent: verify your bank login immediately.")
            self.assertIsNotNone(pred.advisory_score)
            self.assertGreater(pred.advisory_score, 80.0)
            self.assertEqual(len(captured_calls), 2)
            for _, _, kwargs in captured_calls:
                self.assertEqual(kwargs["trust_remote_code"], False)
                self.assertEqual(kwargs["local_files_only"], True)
        finally:
            if orig_tf is None:
                sys.modules.pop("transformers", None)
            else:
                sys.modules["transformers"] = orig_tf
            if orig_torch is None:
                sys.modules.pop("torch", None)
            else:
                sys.modules["torch"] = orig_torch


if __name__ == "__main__":
    unittest.main()
