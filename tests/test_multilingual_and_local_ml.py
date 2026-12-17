"""Tests for Milestone 2 multilingual cues, localized guidance, and local statistical ML."""

import json
import unittest
from pathlib import Path

from openscamdefense.core.models import RiskCategory
from openscamdefense.core.pipeline import DetectionPipeline
from openscamdefense.providers.local_statistical import LocalStatisticalProvider


class TestMultilingualAndLocalML(unittest.TestCase):
    def test_multilingual_scam_cues_and_localized_actions(self) -> None:
        pipeline = DetectionPipeline()

        cases = [
            ("pt", "Sua conta foi suspensa. Envie o codigo PIX para desbloquear."),
            ("ar", "تم تجميد حسابك البنكي، يرجى تحديث بياناتك البنكية فوراً."),
            ("ur", "آپ کا اکاؤنٹ بند ہو رہا ہے، اپنا او ٹی پی بتائیں۔"),
            ("hi", "आपका खाता बंद हो जाएगा, तुरंत केवाईसी अपडेट करें।"),
            ("id", "Akun Anda telah diblokir, kirim kode OTP sekarang."),
            ("ru", "Ваш счет заблокирован, срочно сообщите код из смс."),
            ("zh", "您的银行账户已被冻结，请立即验证身份并告知验证码。"),
            ("ja", "アカウントが停止されました。本人確認が必要です。"),
            ("tr", "Hesabiniz askiya alindi. Kimliginizi dogrulayin."),
            ("vi", "Tài khoản của bạn bị khóa, vui lòng xác minh danh tính."),
        ]
        for lang, text in cases:
            res = pipeline.analyze_text(text, language_hint=lang)
            self.assertIn(
                res.risk_category,
                {RiskCategory.HIGH, RiskCategory.CRITICAL},
                f"Failed to detect {lang} scam text: {res}",
            )

    def test_multilingual_benign_text_stays_low_risk(self) -> None:
        pipeline = DetectionPipeline()
        for lang, text in [
            ("pt", "Bom dia Ana, vamos tomar cafe amanha as dez horas."),
            ("id", "Selamat pagi Budi, rapat tim dimulai pukul sembilan."),
            ("zh", "你好李明，明天上午十点我们在会议室讨论日程。"),
            ("ja", "佐藤さん、明日の会議資料を共有フォルダに保存しました。"),
            ("tr", "Merhaba Emre, yarin saat ikide kutuphanede bulusalim."),
            ("vi", "Chao Minh, chieu nay chung ta di an toi cung nhom nhe."),
        ]:
            res = pipeline.analyze_text(text, language_hint=lang)
            self.assertEqual(res.risk_category, RiskCategory.LOW)

    def test_local_statistical_provider_and_train_eval_disjoint(self) -> None:
        train_path = Path(__file__).resolve().parent.parent / "models" / "synthetic_train_v1.jsonl"
        eval_path = (
            Path(__file__).resolve().parent.parent
            / "benchmarks"
            / "datasets"
            / "synthetic_eval_v1.jsonl"
        )
        train_texts = {
            json.loads(line)["text"].strip().lower()
            for line in train_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        }
        eval_texts = {
            (json.loads(line).get("content") or "").strip().lower()
            for line in eval_path.read_text(encoding="utf-8").splitlines()
            if line.strip() and json.loads(line).get("content")
        }
        self.assertEqual(train_texts.intersection(eval_texts), set())

        provider = LocalStatisticalProvider()
        self.assertTrue(provider.status().available)
        scam_pred = provider.predict(
            "Purchase prepaid Visa cards and send back pin numbers to pay your warrant fine."
        )
        self.assertIsNotNone(scam_pred.advisory_score)
        self.assertGreater(scam_pred.advisory_score, 60.0)

        pipeline = DetectionPipeline(provider=provider)
        res = pipeline.analyze_text(
            "Team sync moved to Thursday at 3 PM in conference room B."
        )
        self.assertEqual(res.risk_category, RiskCategory.LOW)
        self.assertIn("provider:local_statistical_nb", res.detector_versions)


if __name__ == "__main__":
    unittest.main()
