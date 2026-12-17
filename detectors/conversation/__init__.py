"""Multi-turn conversation parsing, behavioral escalation analysis, and encrypted timeline storage."""

from openscamdefense.detectors.conversation.analyzer import (
    ConversationAnalysisResult,
    ConversationPatternHit,
    ConversationScamAnalyzer,
    EscalationStage,
    TimelineEntry,
)
from openscamdefense.detectors.conversation.parsers import (
    ConversationMessage,
    parse_conversation,
)
from openscamdefense.detectors.conversation.storage import SQLiteConversationStore

__all__ = [
    "ConversationAnalysisResult",
    "ConversationMessage",
    "ConversationPatternHit",
    "ConversationScamAnalyzer",
    "EscalationStage",
    "SQLiteConversationStore",
    "TimelineEntry",
    "parse_conversation",
]
