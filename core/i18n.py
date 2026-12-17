"""Lightweight offline language detection hints and localized safety summaries."""

from __future__ import annotations

import re
from typing import Dict, Optional

SUPPORTED_LANGUAGES = (
    "en",
    "es",
    "fr",
    "de",
    "pt",
    "ar",
    "ur",
    "ur-Latn",
    "hi",
    "hi-Latn",
    "id",
    "ru",
    "zh",
    "ja",
    "tr",
    "vi",
    "bn",
    "pa",
    "fa",
    "sw",
)

_LOCALIZED_CAUTION_NOTES: Dict[str, str] = {
    "es": "No haga clic en enlaces sospechosos ni comparta códigos de verificación (OTP). Verifique directamente en el sitio oficial.",
    "fr": "Ne cliquez pas sur des liens suspects et ne partagez jamais vos codes de vérification. Vérifiez directement sur le site officiel.",
    "de": "Klicken Sie nicht auf verdächtige Links und geben Sie niemals Bestätigungscodes (OTP) weiter. Prüfen Sie direkt über die offizielle Website.",
    "pt": "Não clique em links suspeitos nem compartilhe códigos de verificação (OTP). Confirme diretamente no site oficial.",
    "ar": "لا تضغط على الروابط المشبوهة ولا تشارك رموز التحقق أبداً. تحقق مباشرة من الموقع الرسمي للجهة.",
    "ur": "مشکوک لنکس پر کلک نہ کریں اور اپنا OTP یا خفیہ کوڈ کسی کو نہ بتائیں۔ براہ راست سرکاری ویب سائٹ سے تصدیق کریں۔",
    "ur-Latn": "Mashkook link par click na karein aur apna OTP ya PIN kisi ko na batayein. Official website se khud tasdeeq karein.",
    "hi": "संदिग्ध लिंक पर क्लिक न करें और अपना OTP या पासवर्ड कभी साझा न करें। आधिकारिक वेबसाइट से सीधे जांच करें।",
    "hi-Latn": "Sandigdh link par click na karein aur apna OTP, UPI PIN ya KYC code kisi ke saath share na karein.",
    "id": "Jangan klik tautan mencurigakan dan jangan bagikan kode OTP atau kata sandi Anda. Verifikasi langsung melalui situs resmi.",
    "ru": "Не переходите по подозрительным ссылкам и никому не сообщайте коды подтверждения (OTP). Проверьте информацию на официальном сайте.",
    "zh": "切勿点击可疑链接或向任何人透露验证码（OTP）或银行密码，请直接通过官方渠道核实。",
    "ja": "不審なリンクをクリックしたり、認証コード（OTP）や暗証番号を教えたりしないでください。必ず公式サイトから直接確認してください。",
    "tr": "Şüpheli bağlantılara tıklamayın ve doğrulama kodlarınızı (OTP) asla paylaşmayın. Resmi web sitesinden doğrudan doğrulayın.",
    "vi": "Không nhấp vào liên kết đáng ngờ và không chia sẻ mã xác minh (OTP) hoặc mật khẩu. Hãy tự kiểm tra qua trang web chính thức.",
    "bn": "সন্দেহজনক লিঙ্কে ক্লিক করবেন না এবং কখনোই আপনার OTP বা পিন শেয়ার করবেন না। সরাসরি অফিসিয়াল ওয়েবসাইটে যাচাই করুন।",
    "pa": "ਸ਼ੱਕੀ ਲਿੰਕ ਤੇ ਕਲਿੱਕ ਨਾ ਕਰੋ ਅਤੇ ਆਪਣਾ OTP ਜਾਂ ਪਾਸਵਰਡ ਕਿਸੇ ਨਾਲ ਸਾਂਝਾ ਨਾ ਕਰੋ। ਅਧਿਕਾਰਤ ਵੈੱਬਸਾਈਟ ਤੋਂ ਸਿੱਧੀ ਜਾਂਚ ਕਰੋ।",
    "fa": "روی لینک‌های مشکوک کلیک نکنید و هرگز کد تایید (OTP) یا رمز خود را با دیگران به اشتراک نگذارید.",
    "sw": "Usibofye viungo vyenye shaka na usishiriki namba yako ya siri (OTP/PIN) na mtu yeyote. Hakikisha kupitia tovuti rasmi.",
}

_LANGUAGE_MARKERS = {
    "es": re.compile(r"\b(?:su\s+cuenta|verifique|paquete|aduana|contrase[ñn]a|estimado|banco)\b", re.IGNORECASE),
    "fr": re.compile(r"\b(?:votre\s+compte|veuillez|colis|mettre\s+[àa]\s+jour|banque|merci)\b", re.IGNORECASE),
    "de": re.compile(r"\b(?:ihr\s+konto|bitte|paket|best[äa]tigen|sicherheit|rechnung)\b", re.IGNORECASE),
    "pt": re.compile(r"\b(?:sua\s+conta|clique|pacote|alf[âa]ndega|pix|atualize|obrigado)\b", re.IGNORECASE),
    "id": re.compile(r"\b(?:akun\s+anda|paket\s+anda|verifikasi|hadiah|transfer|kode\s+otp)\b", re.IGNORECASE),
    "tr": re.compile(r"\b(?:hesab[ıi]n[ıi]z|do[ğg]rulama|kargonuz|şifre|hemen|t[ıi]klay[ıi]n)\b", re.IGNORECASE),
    "vi": re.compile(r"\b(?:tài\s+khoản|xác\s+minh|mã\s+otp|bưu\s+kiện|ngân\s+hàng|khẩn\s+cấp)\b", re.IGNORECASE),
    "ur-Latn": re.compile(r"\b(?:aapka\s+account|bisp|benazir\s+income|inaam\s+nikla|otp\s+batao|jazzcash\s+pin)\b", re.IGNORECASE),
    "hi-Latn": re.compile(r"\b(?:aapka\s+khata|kyc\s+update\s+karo|upi\s+pin|paytm\s+kyc|jeeto)\b", re.IGNORECASE),
    "sw": re.compile(r"\b(?:akaunti\s+yako|imefungwa|thibitisha|namba\s+ya\s+siri|mpesa|fedha)\b", re.IGNORECASE),
}


def detect_language_hint(text: str, explicit_hint: Optional[str] = None) -> str:
    """Detect script/language hint offline without external libraries."""
    if explicit_hint:
        cleaned = explicit_hint.strip()
        if cleaned in SUPPORTED_LANGUAGES:
            return cleaned
        norm = cleaned.lower().split("-")[0]
        if norm in SUPPORTED_LANGUAGES:
            return norm

    if not text:
        return "en"

    arabic_chars = 0
    urdu_only = 0
    persian_cues = 0
    devanagari_chars = 0
    bengali_chars = 0
    gurmukhi_chars = 0
    cyrillic_chars = 0
    cjk_chars = 0
    kana_chars = 0
    for ch in text:
        code = ord(ch)
        if 0x0600 <= code <= 0x06FF:
            arabic_chars += 1
            if ch in {"ٹ", "ڈ", "ڑ", "ں", "ھ", "ے"}:
                urdu_only += 1
            elif ch in {"پ", "چ", "ژ", "گ", "ک", "ی"}:
                persian_cues += 1
        elif 0x0900 <= code <= 0x097F:
            devanagari_chars += 1
        elif 0x0980 <= code <= 0x09FF:
            bengali_chars += 1
        elif 0x0A00 <= code <= 0x0A7F:
            gurmukhi_chars += 1
        elif 0x0400 <= code <= 0x04FF:
            cyrillic_chars += 1
        elif 0x3040 <= code <= 0x30FF:
            kana_chars += 1
        elif 0x4E00 <= code <= 0x9FFF:
            cjk_chars += 1

    if kana_chars >= 2:
        return "ja"
    if cjk_chars >= 3:
        return "zh"
    if bengali_chars >= 4:
        return "bn"
    if gurmukhi_chars >= 4:
        return "pa"
    if urdu_only >= 1:
        return "ur"
    if persian_cues >= 2 and arabic_chars >= 4:
        return "fa"
    if arabic_chars >= 4:
        return "ar"
    if devanagari_chars >= 4:
        return "hi"
    if cyrillic_chars >= 4:
        return "ru"

    for lang, pattern in _LANGUAGE_MARKERS.items():
        if pattern.search(text):
            return lang

    return "en"


def get_localized_caution(lang: str) -> Optional[str]:
    """Return a plain-language defensive notice in the detected language if available."""
    return _LOCALIZED_CAUTION_NOTES.get(lang)
