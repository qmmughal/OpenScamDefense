"""Lightweight offline language detection hints and localized safety summaries."""

from __future__ import annotations

import re
import unicodedata
from typing import Dict, Optional

SUPPORTED_LANGUAGES = ("en", "es", "fr", "de", "pt", "ar", "ur", "hi", "id", "ru")

_LOCALIZED_CAUTION_NOTES: Dict[str, str] = {
    "es": "No haga clic en enlaces sospechosos ni comparta códigos de verificación (OTP). Verifique directamente en el sitio oficial.",
    "fr": "Ne cliquez pas sur des liens suspects et ne partagez jamais vos codes de vérification. Vérifiez directement sur le site officiel.",
    "de": "Klicken Sie nicht auf verdächtige Links und geben Sie niemals Bestätigungscodes (OTP) weiter. Prüfen Sie direkt über die offizielle Website.",
    "pt": "Não clique em links suspeitos nem compartilhe códigos de verificação (OTP). Confirme diretamente no site oficial.",
    "ar": "لا تضغط على الروابط المشبوهة ولا تشارك رموز التحقق أبداً. تحقق مباشرة من الموقع الرسمي للجهة.",
    "ur": "مشکوک لنکس پر کلک نہ کریں اور اپنا OTP یا خفیہ کوڈ کسی کو نہ بتائیں۔ براہ راست سرکاری ویب سائٹ سے تصدیق کریں۔",
    "hi": "संदिग्ध लिंक पर क्लिक न करें और अपना OTP या पासवर्ड कभी साझा न करें। आधिकारिक वेबसाइट से सीधे जांच करें।",
    "id": "Jangan klik tautan mencurigakan dan jangan bagikan kode OTP atau kata sandi Anda. Verifikasi langsung melalui situs resmi.",
    "ru": "Не переходите по подозрительным ссылкам и никому не сообщайте коды подтверждения (OTP). Проверьте информацию на официальном сайте.",
}

_LANGUAGE_MARKERS = {
    "es": re.compile(r"\b(?:su\s+cuenta|verifique|paquete|aduana|contrase[ñn]a|estimado|banco)\b", re.IGNORECASE),
    "fr": re.compile(r"\b(?:votre\s+compte|veuillez|colis|mettre\s+[àa]\s+jour|banque|merci)\b", re.IGNORECASE),
    "de": re.compile(r"\b(?:ihr\s+konto|bitte|paket|best[äa]tigen|sicherheit|rechnung)\b", re.IGNORECASE),
    "pt": re.compile(r"\b(?:sua\s+conta|clique|pacote|alf[âa]ndega|pix|atualize|obrigado)\b", re.IGNORECASE),
    "id": re.compile(r"\b(?:akun\s+anda|paket\s+anda|verifikasi|hadiah|transfer|kode\s+otp)\b", re.IGNORECASE),
}


def detect_language_hint(text: str, explicit_hint: Optional[str] = None) -> str:
    """Detect script/language hint offline without external libraries."""
    if explicit_hint:
        norm = explicit_hint.strip().lower().split("-")[0]
        if norm in SUPPORTED_LANGUAGES:
            return norm

    if not text:
        return "en"

    arabic_chars = 0
    urdu_specific = 0
    devanagari_chars = 0
    cyrillic_chars = 0
    for ch in text:
        code = ord(ch)
        if 0x0600 <= code <= 0x06FF:
            arabic_chars += 1
            if ch in {"پ", "ٹ", "چ", "ڈ", "ڑ", "ژ", "ک", "گ", "ں", "ہ", "ھ", "ے", "ی"}:
                urdu_specific += 1
        elif 0x0900 <= code <= 0x097F:
            devanagari_chars += 1
        elif 0x0400 <= code <= 0x04FF:
            cyrillic_chars += 1

    if urdu_specific >= 2:
        return "ur"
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
