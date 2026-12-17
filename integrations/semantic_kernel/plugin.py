"""Semantic Kernel Python plugin adapter delegating to OpenScamGuardGateway."""

from __future__ import annotations

import json
from typing import Any, Dict, Optional

from openscamdefense.integrations.agent_gateway.gateway import OpenScamGuardGateway

try:
    from semantic_kernel.functions import kernel_function  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - optional third-party dependency

    def kernel_function(description: str = "", name: Optional[str] = None):
        def _decorator(fn):
            fn.__sk_kernel_function__ = True
            fn.__sk_description__ = description
            fn.__sk_name__ = name or fn.__name__
            return fn

        return _decorator


class OpenScamGuardSKPlugin:
    """Semantic Kernel plugin exposing offline OpenScamGuard verification functions."""

    def __init__(self, gateway: Optional[OpenScamGuardGateway] = None) -> None:
        self._gateway = gateway or OpenScamGuardGateway()

    @kernel_function(name="check_url", description="Check whether a URL has phishing or fraud indicators.")
    def check_url(self, url: str) -> str:
        return json.dumps(self._gateway.check_url(url=url).model_dump(mode="json"), ensure_ascii=False)

    @kernel_function(name="check_message", description="Analyze text for scam, fraud, or prompt-injection indicators.")
    def check_message(self, message: str) -> str:
        return json.dumps(self._gateway.check_message(message=message).model_dump(mode="json"), ensure_ascii=False)

    @kernel_function(name="check_payment_request", description="Evaluate payment instructions with mandatory human approval.")
    def check_payment_request(self, instruction_text: str, recipient: str = "", amount: str = "") -> str:
        res = self._gateway.check_payment_request(
            instruction_text=instruction_text,
            recipient=recipient or None,
            amount=amount or None,
        )
        return json.dumps(res.model_dump(mode="json"), ensure_ascii=False)

    @kernel_function(name="check_tool_action", description="Check an agent tool action against OpenScamGuard safety policies.")
    def check_tool_action(
        self, tool_name: str, arguments_json: str = "{}", human_approved: bool = False
    ) -> str:
        args: Dict[str, Any] = json.loads(arguments_json) if arguments_json else {}
        res = self._gateway.check_tool_action(
            tool_name=tool_name,
            arguments=args,
            human_approved=human_approved,
        )
        return json.dumps(res.model_dump(mode="json"), ensure_ascii=False)
