"""Multi-format conversation transcript and export parsers (WhatsApp, Telegram, Email, SMS, Transcript)."""

from __future__ import annotations

import json
import re
from typing import List, Optional

from pydantic import BaseModel

_WHATSAPP_BRACKET_RE = re.compile(
    r"^\[?(\d{1,2}[./-]\d{1,2}[./-]\d{2,4},?\s+\d{1,2}:\d{2}(?::\d{2})?(?:\s?[APap][Mm])?)\]?\s*[-–]?\s*([^:\n]{1,60}):\s*(.+)$"
)
_SPEAKER_LINE_RE = re.compile(r"^([A-Za-z0-9_.\- ()]{1,48}):\s+(.+)$")
_EMAIL_SPLIT_RE = re.compile(
    r"(?:^|\n)(?:On\s+.{5,120}\s+wrote:|-----Original Message-----|From:\s+[^\n]+\nSent:)",
    re.IGNORECASE,
)


class ConversationMessage(BaseModel):
    """Normalized single turn extracted from a multi-message conversation."""

    index: int
    sender: str
    text: str
    timestamp: Optional[str] = None
    channel: str = "manual"


def _flatten_telegram_text(raw_text: object) -> str:
    if isinstance(raw_text, str):
        return raw_text
    if isinstance(raw_text, list):
        parts: List[str] = []
        for item in raw_text:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, dict) and "text" in item:
                parts.append(str(item["text"]))
        return "".join(parts)
    return ""


def parse_conversation(raw_content: str, format_hint: str = "auto") -> List[ConversationMessage]:
    """Parse pasted or exported multi-turn conversations strictly offline."""
    content = (raw_content or "").strip()
    if not content:
        return []

    hint = (format_hint or "auto").strip().lower()

    # 1. Telegram JSON export
    if hint == "telegram" or (hint == "auto" and content.startswith("{")):
        try:
            data = json.loads(content)
            raw_msgs = data.get("messages")
            if isinstance(raw_msgs, list):
                messages: List[ConversationMessage] = []
                for idx, entry in enumerate(raw_msgs):
                    if not isinstance(entry, dict):
                        continue
                    text = _flatten_telegram_text(entry.get("text", "")).strip()
                    if not text:
                        continue
                    sender = str(entry.get("from") or entry.get("actor") or f"participant_{idx}").strip()
                    ts = str(entry.get("date")) if entry.get("date") else None
                    messages.append(
                        ConversationMessage(
                            index=len(messages),
                            sender=sender[:80],
                            text=text[:10_000],
                            timestamp=ts,
                            channel="telegram",
                        )
                    )
                if messages:
                    return messages
        except Exception:
            if hint == "telegram":
                raise ValueError("Invalid Telegram JSON conversation export.")

    lines = [ln.strip() for ln in content.splitlines() if ln.strip()]

    # 2. WhatsApp export format
    wa_matches = 0
    for ln in lines[:20]:
        if _WHATSAPP_BRACKET_RE.match(ln):
            wa_matches += 1
    if hint == "whatsapp" or (hint == "auto" and wa_matches >= 1):
        messages = []
        for ln in lines:
            m = _WHATSAPP_BRACKET_RE.match(ln)
            if m:
                ts, sender, body = m.group(1), m.group(2).strip(), m.group(3).strip()
                messages.append(
                    ConversationMessage(
                        index=len(messages),
                        sender=sender[:80],
                        text=body[:10_000],
                        timestamp=ts,
                        channel="whatsapp",
                    )
                )
            elif messages:
                messages[-1].text = f"{messages[-1].text}\n{ln}"[:10_000]
        if messages:
            return messages

    # 3. Email thread reply blocks
    if hint == "email_thread" or (hint == "auto" and _EMAIL_SPLIT_RE.search(content)):
        blocks = [b.strip() for b in _EMAIL_SPLIT_RE.split(content) if b.strip()]
        if len(blocks) >= 2:
            # Put oldest/quoted blocks or chronological blocks cleanly
            messages = []
            for idx, blk in enumerate(blocks):
                messages.append(
                    ConversationMessage(
                        index=idx,
                        sender=f"email_turn_{idx + 1}",
                        text=blk[:10_000],
                        channel="email_thread",
                    )
                )
            return messages

    # 4. Generic Speaker: message lines or raw pasted turns
    speaker_matches = sum(1 for ln in lines[:20] if _SPEAKER_LINE_RE.match(ln))
    if speaker_matches >= 1:
        messages = []
        for ln in lines:
            m = _SPEAKER_LINE_RE.match(ln)
            if m:
                messages.append(
                    ConversationMessage(
                        index=len(messages),
                        sender=m.group(1).strip()[:80],
                        text=m.group(2).strip()[:10_000],
                        channel="transcript" if hint == "auto" else hint,
                    )
                )
            elif messages:
                messages[-1].text = f"{messages[-1].text}\n{ln}"[:10_000]
        if messages:
            return messages

    # Fallback: split non-empty lines/paragraphs into sequential turns
    return [
        ConversationMessage(
            index=idx,
            sender=f"turn_{idx + 1}",
            text=ln[:10_000],
            channel=hint if hint != "auto" else "manual",
        )
        for idx, ln in enumerate(lines)
    ]
