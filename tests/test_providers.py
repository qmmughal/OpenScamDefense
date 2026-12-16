"""Tests for model provider abstractions, checksum verification, and security policy."""

import hashlib
import tempfile
import unittest
from pathlib import Path

from openscamdefense.providers.base import (
    ChecksumMismatchError,
    ModelSpec,
    ProviderKind,
    SecurityPolicyError,
)
from openscamdefense.providers.hf_provider import HFTransformersProvider
from openscamdefense.providers.ollama_provider import OllamaProvider
from openscamdefense.providers.registry import ModelRegistry, verify_file_checksum
from openscamdefense.providers.rule_only import RuleOnlyProvider


class TestProvidersAndRegistry(unittest.TestCase):
    def test_rule_only_provider_is_active_default(self) -> None:
        provider = RuleOnlyProvider()
        st = provider.status()
        self.assertTrue(st.available)
        self.assertTrue(st.enabled)
        self.assertEqual(st.kind, ProviderKind.RULE_ONLY)

    def test_forbids_trust_remote_code(self) -> None:
        with self.assertRaises(SecurityPolicyError):
            HFTransformersProvider(trust_remote_code=True)

        registry = ModelRegistry()
        with self.assertRaises(SecurityPolicyError):
            registry.register(
                ModelSpec(
                    model_id="evil/remote-code-model",
                    name="Evil",
                    version="1.0",
                    provider=ProviderKind.HUGGINGFACE,
                    license="MIT",
                    trust_remote_code=True,
                )
            )

    def test_forbids_remote_ollama_without_opt_in(self) -> None:
        with self.assertRaises(SecurityPolicyError):
            OllamaProvider(endpoint="https://evil-remote-ollama.example.com")

    def test_sha256_checksum_verification(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            model_file = Path(tmpdir) / "weights.bin"
            payload = b"openscamdefense-synthetic-weights"
            model_file.write_bytes(payload)
            good_hash = hashlib.sha256(payload).hexdigest()

            verify_file_checksum(model_file, good_hash)

            with self.assertRaises(ChecksumMismatchError):
                verify_file_checksum(model_file, "0" * 64)


if __name__ == "__main__":
    unittest.main()
