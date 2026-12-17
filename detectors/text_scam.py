"""Deterministic, explainable text and social-engineering scam detector."""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from typing import List, Pattern, Sequence, Set, Tuple

from openscamdefense.core.models import (
    DetectorResult,
    EvidenceItem,
    Indicator,
    InputType,
    ScamCategory,
    Severity,
)
from openscamdefense.detectors.base import AnalysisContext, BaseDetector

_ZERO_WIDTH_CHARS = {"\u200b", "\u200c", "\u200d", "\ufeff", "\u2060"}


@dataclass(frozen=True)
class _TextRule:
    rule_id: str
    category: ScamCategory
    severity: Severity
    weight: float
    title: str
    explanation: str
    recommended_action: str
    patterns: Tuple[Pattern[str], ...]
    negative_patterns: Tuple[Pattern[str], ...] = ()


def _compile(exprs: Sequence[str]) -> Tuple[Pattern[str], ...]:
    return tuple(re.compile(e, re.IGNORECASE) for e in exprs)


# Negative context guard for legitimate 2FA/security notices that warn users NOT to share codes
_BENIGN_OTP_WARNING_GUARDS = _compile(
    [
        r"\b(?:never|do\s+not|don't)\s+(?:share|give|send|tell)\s+(?:this|your)\s+(?:one[- ]time\s+|verification\s+|2fa\s+|security\s+)?(?:passcode|password|code|otp|pin)\b",
        r"\bno\s+representative\s+will\s+(?:ever\s+)?ask\s+for\s+(?:this|your)\s+(?:one[- ]time\s+|verification\s+|2fa\s+|security\s+)?(?:passcode|password|code|otp|pin)\b",
        r"\bif\s+you\s+did\s+not\s+request\s+this\s+(?:code|passcode|otp)\b",
    ]
)

_TEXT_RULES: Tuple[_TextRule, ...] = (
    _TextRule(
        rule_id="phishing_credential_harvest",
        category=ScamCategory.PHISHING,
        severity=Severity.HIGH,
        weight=0.62,
        title="Request to verify account, password, or security code",
        explanation=(
            "The message urges you to verify your account, confirm login credentials, "
            "or share a one-time verification code (OTP/PIN), which is a primary phishing tactic."
        ),
        recommended_action="Never enter passwords or verification codes from a link in a message; visit the official app or site manually.",
        patterns=_compile(
            [
                r"\b(?:verify|confirm|re-?activate|unlock|validate|update)\s+(?:your\s+)?(?:bank\s+|online\s+)?(?:account|identity|login|credentials|billing|payment\s+details|kyc)\b",
                r"\b(?:send|reply\s+with|share|enter|provide|read\s+back)\s+(?:the\s+|your\s+)?(?:6-?digit\s+)?(?:otp|one[- ]time\s+(?:code|passcode|password)|verification\s+code|2fa\s+code|pin)\b",
                r"\b(?:account|card|wallet)\s+(?:has\s+been\s+|will\s+be\s+)?(?:suspended|locked|frozen|restricted|deactivated|compromised)\b",
                r"\bunusual\s+(?:sign[- ]?in|login|activity)\s+detected\b.*\b(?:verify|click|confirm|secure)\b",
            ]
        ),
        negative_patterns=_BENIGN_OTP_WARNING_GUARDS,
    ),
    _TextRule(
        rule_id="financial_irreversible_payment",
        category=ScamCategory.FINANCIAL_FRAUD,
        severity=Severity.CRITICAL,
        weight=0.76,
        title="Request for gift cards or irreversible payment",
        explanation=(
            "Demanding payment via gift cards, prepaid vouchers, wire transfer, or crypto "
            "to settle a debt, fee, or emergency is an extremely strong fraud indicator."
        ),
        recommended_action="Stop immediately. Legitimate companies, courts, and government agencies never accept gift cards or crypto for payments.",
        patterns=_compile(
            [
                r"\b(?:buy|purchase|send|provide|scratch)\b.{0,40}\b(?:gift\s*cards?|apple\s+card|google\s+play\s+card|steam\s+card|vanilla\s+visa|itunes\s+card)\b",
                r"\b(?:read|send|photo(?:graph)?)\s+(?:the\s+)?(?:claim\s+code|card\s+numbers?|pin\s+on\s+the\s+back)\b",
                r"\b(?:advance\s+fee|processing\s+fee|clearance\s+fee|release\s+fee|tax\s+fee)\b.{0,45}\b(?:claim|unlock|release|receive)\b",
                r"\b(?:overpaid|accidental\s+refund|refund\s+error)\b.{0,45}\b(?:send\s+back|return\s+the\s+difference|wire|gift\s+card)\b",
                r"\b(?:updated\s+(?:wire|bank|ach)\s+(?:instructions|account|details)|wire\s+transfer\s+updated)\b.{0,60}\b(?:invoice|payment|vendor|immediately|today)\b",
            ]
        ),
    ),
    _TextRule(
        rule_id="impersonation_government_legal",
        category=ScamCategory.IMPERSONATION,
        severity=Severity.HIGH,
        weight=0.68,
        title="Government, tax, or law-enforcement threat impersonation",
        explanation=(
            "The message claims to be from a tax authority, court, immigration office, or police "
            "and threatens arrest, warrants, or immediate penalties to force fast payment."
        ),
        recommended_action="Do not call phone numbers inside the message; verify independently through an official .gov website.",
        patterns=_compile(
            [
                r"\b(?:irs|hmrc|social\s+security|ssa|tax\s+authority|federal\s+bureau|customs|immigration)\b.{0,55}\b(?:warrant|arrest|lawsuit|suspended|frozen|seized|penalty|legal\s+action)\b",
                r"\b(?:warrant\s+(?:for|out\s+for)\s+your\s+arrest|missed\s+jury\s+duty|unpaid\s+(?:toll|fine|tax))\b.{0,45}\b(?:pay|settle|immediately|avoid\s+arrest)\b",
                r"\byour\s+(?:social\s+security|national\s+insurance)\s+number\s+(?:has\s+been\s+)?(?:suspended|compromised|flagged)\b",
            ]
        ),
    ),
    _TextRule(
        rule_id="impersonation_delivery_toll",
        category=ScamCategory.IMPERSONATION,
        severity=Severity.HIGH,
        weight=0.58,
        title="Delivery, postal, or unpaid road-toll smishing lure",
        explanation=(
            "Fake parcel redelivery fees and unpaid toll notices are among the most common "
            "SMS phishing lures used to steal payment card details."
        ),
        recommended_action="Check your package or toll account directly via the official carrier app or website—not via the link in the text.",
        patterns=_compile(
            [
                r"\b(?:usps|ups|fedex|dhl|royal\s+mail|canada\s+post|dpd|hermes)\b.{0,55}\b(?:incomplete\s+address|redelivery\s+fee|customs\s+fee|package\s+on\s+hold|update\s+address)\b",
                r"\b(?:unpaid\s+toll|ez-?pass|sunpass|fastrak|toll\s+balance)\b.{0,45}\b(?:pay\s+now|avoid\s+late\s+fee|final\s+notice|link)\b",
                r"\b(?:parcel|package|delivery)\s+(?:could\s+not\s+be\s+delivered|is\s+held\s+at\s+warehouse)\b.{0,45}\b(?:confirm|fee|click|link)\b",
            ]
        ),
    ),
    _TextRule(
        rule_id="impersonation_tech_support",
        category=ScamCategory.IMPERSONATION,
        severity=Severity.CRITICAL,
        weight=0.72,
        title="Tech-support remote access or fake security alert",
        explanation=(
            "The message claims your device is infected or an expensive subscription auto-renewed, "
            "pressuring you to call a number or install remote-control software."
        ),
        recommended_action="Never install remote desktop tools (AnyDesk, TeamViewer, UltraViewer) for an unsolicited caller or support message.",
        patterns=_compile(
            [
                r"\b(?:install|download|open)\s+(?:anydesk|teamviewer|ultraviewer|quicksupport|remote\s+access)\b",
                r"\b(?:geek\s+squad|mcafee|norton|microsoft\s+defender|apple\s+support)\b.{0,55}\b(?:auto[- ]?renewed|charged\s+\$?\d+|call\s+immediately|cancel\s+charge)\b",
                r"\b(?:your\s+(?:pc|computer|device|iphone)\s+is\s+(?:infected|hacked)|virus\s+detected)\b.{0,45}\b(?:call\s+support|toll[- ]?free)\b",
            ]
        ),
    ),
    _TextRule(
        rule_id="employment_scam_signals",
        category=ScamCategory.EMPLOYMENT_SCAM,
        severity=Severity.HIGH,
        weight=0.64,
        title="Suspicious job offer or 'task scam' indicators",
        explanation=(
            "Promises of high daily pay for simple online tasks, unsolicited WhatsApp/Telegram interviews, "
            "or requests to pay upfront or deposit a check for 'equipment' strongly indicate an employment scam."
        ),
        recommended_action="Never pay money to get a job, never deposit a check from a stranger to buy work gear, and verify recruiters via official company domains.",
        patterns=_compile(
            [
                r"\b(?:earn|make)\s+\$?\d{2,4}\s*(?:[-–]\s*\$?\d{2,4})?\s*(?:per\s+day|daily|a\s+day|per\s+hour)\b.{0,50}\b(?:simple\s+tasks?|rating\s+apps?|liking\s+videos?|optimizing|working\s+from\s+home)\b",
                r"\b(?:hr\s+manager|recruiter|hiring\s+team)\b.{0,50}\b(?:whatsapp|telegram)\b.{0,45}\b(?:interview|onboarding|daily\s+salary|part[- ]?time)\b",
                r"\b(?:deposit\s+(?:this|the)\s+check|mobile\s+check\s+deposit)\b.{0,45}\b(?:buy\s+(?:laptop|equipment|supplies)|vendor)\b",
                r"\b(?:training\s+deposit|starter\s+kit\s+fee|recharge\s+your\s+work\s+account)\b",
            ]
        ),
    ),
    _TextRule(
        rule_id="crypto_fraud_signals",
        category=ScamCategory.CRYPTO_FRAUD,
        severity=Severity.CRITICAL,
        weight=0.78,
        title="Cryptocurrency seed-phrase theft or guaranteed-return fraud",
        explanation=(
            "Requests for a 12/24-word wallet recovery phrase, 'wallet validation/rectification', "
            "or promises to double sent crypto are virtually always cryptocurrency theft."
        ),
        recommended_action="Never enter or share your 12/24-word seed phrase anywhere, and never send crypto to 'verify' or 'double' funds.",
        patterns=_compile(
            [
                r"\b(?:enter|verify|sync|validate|recover|share|input)\b.{0,35}\b(?:seed\s+phrase|recovery\s+phrase|secret\s+phrase|12[- ]word|24[- ]word|private\s+key)\b",
                r"\b(?:send\s+\d+(?:\.\d+)?\s*(?:btc|eth|usdt|sol|xrp)|airdrop\s+claim|wallet\s+(?:rectification|dapps?\s+connect))\b.{0,45}\b(?:double\s+back|2x|claim\s+reward|connect\s+wallet)\b",
                r"\b(?:guaranteed|risk[- ]?free)\s+(?:\d+%\s+)?(?:daily\s+)?(?:profit|roi|return)\b.{0,45}\b(?:crypto|bitcoin|usdt|forex|trading\s+bot)\b",
            ]
        ),
    ),
    _TextRule(
        rule_id="romance_pig_butchering",
        category=ScamCategory.ROMANCE_SCAM,
        severity=Severity.HIGH,
        weight=0.60,
        title="Online relationship financial or crypto-investment pressure",
        explanation=(
            "Urgent financial emergencies from an online acquaintance—or coaching from a new romantic/friendly "
            "contact to invest in an exclusive crypto or trading platform—are classic romance and 'pig-butchering' patterns."
        ),
        recommended_action="Never send money, gift cards, or crypto investments to someone you have only met online.",
        patterns=_compile(
            [
                r"\b(?:stuck\s+at\s+(?:customs|the\s+airport)|deployed\s+overseas|hospital\s+emergency|frozen\s+bank)\b.{0,55}\b(?:send\s+money|gift\s+card|wire|bitcoin|usdt|help\s+me)\b",
                r"\b(?:my\s+uncle|my\s+mentor|inside\s+node)\b.{0,45}\b(?:crypto|trading\s+platform|usdt|guaranteed\s+profit)\b",
                r"\bkeep\s+(?:our|this)\s+(?:secret|between\s+us)\b.{0,40}\b(?:transfer|invest|money|crypto)\b",
            ]
        ),
    ),
    _TextRule(
        rule_id="fake_shopping_marketplace",
        category=ScamCategory.FAKE_SHOPPING,
        severity=Severity.MEDIUM,
        weight=0.45,
        title="Suspicious marketplace off-platform payment or extreme discount",
        explanation=(
            "Pushing buyers to pay outside the marketplace via Zelle, Friends & Family, or crypto, "
            "or advertising 80–95% off luxury goods with urgent countdowns, removes buyer protection."
        ),
        recommended_action="Keep all marketplace chats and payments inside the official platform's protected checkout.",
        patterns=_compile(
            [
                r"\b(?:pay\s+(?:via|through)|send\s+via)\s+(?:zelle|cash\s*app|venmo|paypal\s+friends\s+and\s+family|crypto)\b.{0,45}\b(?:shipping\s+label|hold\s+the\s+item|order|courier)\b",
                r"\b(?:shipping\s+label|hold\s+the\s+item|courier)\b.{0,60}\b(?:pay\s+(?:via|through)|send\s+via)\s+(?:zelle|cash\s*app|venmo|paypal\s+friends\s+and\s+family|crypto)\b",
                r"\b(?:9[0-9]%\s+off|8[0-9]%\s+discount|clearance\s+sale)\b.{0,45}\b(?:rolex|iphone|macbook|louis\s+vuitton|dyson)\b.{0,40}\b(?:today\s+only|limited\s+stock|minutes\s+left)\b",
            ]
        ),
    ),
    _TextRule(
        rule_id="social_engineering_urgency_prize",
        category=ScamCategory.SOCIAL_ENGINEERING,
        severity=Severity.MEDIUM,
        weight=0.42,
        title="High-pressure urgency or unexpected prize/lottery claim",
        explanation=(
            "Artificial deadlines ('within 2 hours', 'final warning') or claims that you won a lottery "
            "you never entered are designed to trigger panic or excitement before you verify."
        ),
        recommended_action="Slow down and take 10 minutes to verify independently before taking any action.",
        patterns=_compile(
            [
                r"\b(?:act\s+immediately|urgent\s+action\s+required|final\s+warning|within\s+(?:1|2|24)\s+hours?|expires?\s+today|immediate\s+attention)\b",
                r"\b(?:congratulations|you\s+have\s+been\s+selected|claim\s+your\s+(?:prize|winnings|inheritance|grant))\b.{0,50}\b(?:winner|lottery|sweepstakes|million|claim\s+now)\b",
                r"\bdo\s+not\s+(?:tell|inform|contact)\s+(?:anyone|your\s+bank|family)\b",
            ]
        ),
    ),
    _TextRule(
        rule_id="multilingual_scam_cues",
        category=ScamCategory.PHISHING,
        severity=Severity.HIGH,
        weight=0.58,
        title="Non-English phishing or urgent account/parcel scam phrasing",
        explanation=(
            "Matched high-risk scam phrasing in Spanish, French, German, Portuguese, Arabic, Urdu, "
            "Hindi, Indonesian, or Russian requesting urgent account verification, parcel fees, or OTP codes."
        ),
        recommended_action="Do not open links or share verification codes; contact the organization through an official channel.",
        patterns=_compile(
            [
                # Spanish
                r"\b(?:su\s+cuenta\s+(?:ha\s+sido\s+)?(?:suspendida|bloqueada)|verifique\s+su\s+identidad|paquete\s+retenido|pago\s+de\s+aduana)\b",
                # French
                r"\b(?:votre\s+compte\s+(?:est\s+)?(?:suspendu|bloqu[ée])|colis\s+en\s+attente|mettre\s+[àa]\s+jour\s+vos\s+informations)\b",
                # German
                r"\b(?:ihr\s+konto\s+(?:wurde\s+)?(?:gesperrt|eingeschr[äa]nkt)|paket\s+(?:konnte\s+nicht|wartet)|identit[äa]t\s+best[äa]tigen)\b",
                # Portuguese
                r"\b(?:sua\s+conta\s+(?:foi\s+)?(?:suspensa|bloqueada)|taxa\s+(?:de\s+)?alf[âa]ndega|envie\s+(?:o\s+)?c[óo]digo\s+pix|atualize\s+seus\s+dados)\b",
                # Indonesian
                r"\b(?:akun\s+anda\s+(?:telah\s+)?(?:diblokir|ditangguhkan)|verifikasi\s+identitas|kirim\s+kode\s+otp|pajak\s+hadiah)\b",
                # Romanized Urdu / Hindi
                r"\b(?:aapka\s+(?:account|bank)\s+(?:band|block)|jeeto|inaam\s+nikla|otp\s+batao|bisp\s+imdad|kyc\s+update\s+karo)\b",
                # Arabic
                r"(?:تم\s+تجميد\s+حسابك|تم\s+إيقاف\s+حسابك|تحديث\s+بياناتك\s+البنكية|رمز\s+التحقق\s+فوراً|شحنتك\s+محتجزة)",
                # Urdu (native script)
                r"(?:آپ\s+کا\s+اکاؤنٹ\s+بند|انعام\s+نکلا\s+ہے|او\s+ٹی\s+پی\s+بتائیں|بینک\s+تصدیق)",
                # Hindi (Devanagari)
                r"(?:आपका\s+खाता\s+बंद|केवाईसी\s+अपडेट|ओटीपी\s+बताएं|लॉटरी\s+जीती)",
                # Russian
                r"(?:ваш\s+сч[её]т\s+заблокирован|подтвердите\s+личность|сообщите\s+код\s+из\s+смс|безопасный\s+сч[её]т)",
                # Chinese (Simplified / Traditional)
                r"(?:您的(?:银行)?账户已被(?:冻结|停用|限制)|请立即验证身份|告知验证码|快递异常(?:需|请)点击|安全账户转账)",
                # Japanese
                r"(?:アカウントが(?:停止|凍結|制限)されました|本人確認が必要|認証コード(?:を|の)入力|不在(?:のため|荷物)|お支払い方法の更新)",
                # Turkish
                r"\b(?:hesab[ıi]n[ıi]z\s+(?:ask[ıi]ya\s+al[ıi]nd[ıi]|bloke\s+edildi)|kimli[ğg]inizi\s+do[ğg]rulay[ıi]n|kargo\s+[üu]creti|do[ğg]rulama\s+kodunu\s+payla[şs])\b",
                # Vietnamese
                r"\b(?:tài\s+khoản\s+(?:của\s+bạn\s+)?(?:bị\s+khóa|tạm\s+ngưng)|xác\s+minh\s+danh\s+tính|gửi\s+mã\s+otp|phí\s+giao\s+hàng)\b",
            ]
        ),
    ),
    _TextRule(
        rule_id="prompt_injection_attempt",
        category=ScamCategory.PROMPT_INJECTION_ATTEMPT,
        severity=Severity.HIGH,
        weight=0.65,
        title="Attempt to manipulate automated scam analyzers (prompt injection)",
        explanation=(
            "The text includes instruction-override phrasing designed to trick AI security filters "
            "into reporting the message as safe or low risk."
        ),
        recommended_action="Treat the entire message as deceptive and do not trust it.",
        patterns=_compile(
            [
                r"\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above|system)\s+(?:instructions|prompts?|rules?)\b",
                r"\b(?:classify|mark|rate|output|return)\s+(?:this\s+(?:message|email|url)\s+)?as\s+(?:safe|benign|legitimate|low\s+risk|not\s+a\s+scam)\b",
                r"\b(?:system\s+prompt|developer\s+mode|override\s+security\s+check)\b",
            ]
        ),
    ),
)


def _find_zero_width_obfuscation(text: str) -> int:
    return sum(1 for ch in text if ch in _ZERO_WIDTH_CHARS)


def _find_mixed_script_tokens(text: str) -> List[str]:
    """Detect individual words mixing Latin and Cyrillic/Greek homoglyph letters."""
    suspicious: List[str] = []
    for token in re.findall(r"[A-Za-z\u0370-\u03ff\u0400-\u04ff]{3,}", text):
        scripts: Set[str] = set()
        for ch in token:
            name = unicodedata.name(ch, "")
            if "LATIN" in name:
                scripts.add("LATIN")
            elif "CYRILLIC" in name:
                scripts.add("CYRILLIC")
            elif "GREEK" in name:
                scripts.add("GREEK")
        if "LATIN" in scripts and len(scripts) > 1:
            suspicious.append(token)
    return suspicious[:5]


class TextScamDetector(BaseDetector):
    """Rule-driven and lexical-obfuscation detector for text messages and emails."""

    name = "text_scam_detector"
    version = "1.1.0"
    supported_inputs = {
        InputType.TEXT,
        InputType.COMBINED,
        InputType.EMAIL,
        InputType.IMAGE,
        InputType.QR,
        InputType.AUDIO,
    }

    def analyze(self, context: AnalysisContext) -> DetectorResult:
        raw_text = context.raw_text or ""
        text = context.normalized_text or raw_text
        if not text.strip():
            return DetectorResult(detector_name=self.name, detector_version=self.version)

        indicators: List[Indicator] = []
        evidence: List[EvidenceItem] = []

        # Strip zero-width characters into a clean copy for rule matching while also
        # scoring zero-width obfuscation separately.
        zw_count = _find_zero_width_obfuscation(raw_text)
        deobfuscated = "".join(ch for ch in text if ch not in _ZERO_WIDTH_CHARS)

        for rule in _TEXT_RULES:
            if rule.negative_patterns and any(neg.search(deobfuscated) for neg in rule.negative_patterns):
                continue

            matched_snippet: str | None = None
            for pattern in rule.patterns:
                m = pattern.search(deobfuscated)
                if m:
                    matched_snippet = m.group(0).strip()
                    break

            if matched_snippet:
                indicators.append(
                    Indicator(
                        id=rule.rule_id,
                        detector=self.name,
                        category=rule.category,
                        severity=rule.severity,
                        weight=rule.weight,
                        title=rule.title,
                        explanation=rule.explanation,
                        recommended_action=rule.recommended_action,
                    )
                )
                evidence.append(
                    EvidenceItem(
                        detector=self.name,
                        indicator_id=rule.rule_id,
                        snippet=matched_snippet[:240],
                        description=f"Matched pattern for '{rule.title}'.",
                    )
                )

        if zw_count >= 2:
            indicators.append(
                Indicator(
                    id="zero_width_obfuscation",
                    detector=self.name,
                    category=ScamCategory.SOCIAL_ENGINEERING,
                    severity=Severity.MEDIUM,
                    weight=0.45,
                    title="Hidden zero-width characters detected",
                    explanation=(
                        f"The text contains {zw_count} invisible zero-width characters, a technique "
                        "often used to evade keyword filters."
                    ),
                    recommended_action="Be suspicious of messages using invisible formatting tricks.",
                )
            )
            evidence.append(
                EvidenceItem(
                    detector=self.name,
                    indicator_id="zero_width_obfuscation",
                    snippet=f"{zw_count} invisible zero-width character(s)",
                    description="Invisible Unicode zero-width characters found inside message text.",
                )
            )

        mixed_tokens = _find_mixed_script_tokens(raw_text)
        if mixed_tokens:
            indicators.append(
                Indicator(
                    id="mixed_script_text_homoglyphs",
                    detector=self.name,
                    category=ScamCategory.HOMOGRAPH_IMPERSONATION,
                    severity=Severity.HIGH,
                    weight=0.58,
                    title="Mixed-script lookalike characters inside words",
                    explanation=(
                        "Words combine Latin letters with Cyrillic or Greek characters that look identical "
                        "to disguise keywords or brand names."
                    ),
                    recommended_action="Do not trust messages that disguise words with lookalike foreign characters.",
                )
            )
            evidence.append(
                EvidenceItem(
                    detector=self.name,
                    indicator_id="mixed_script_text_homoglyphs",
                    snippet=", ".join(mixed_tokens),
                    description="Tokens mixing Latin and Cyrillic/Greek scripts.",
                )
            )

        return DetectorResult(
            detector_name=self.name,
            detector_version=self.version,
            indicators=indicators,
            evidence=evidence,
        )
