"""LangGraph-compatible state inspection guard node."""

from __future__ import annotations

from typing import Any, Callable, Dict, Optional

from openscamdefense.integrations.agent_gateway.gateway import OpenScamGuardGateway
from openscamdefense.integrations.agent_gateway.policy import GuardAction


def create_langgraph_guard_node(
    gateway: Optional[OpenScamGuardGateway] = None,
) -> Callable[[Dict[str, Any]], Dict[str, Any]]:
    """Create a deterministic LangGraph node guarding proposed tool actions and untrusted text."""
    guard = gateway or OpenScamGuardGateway()

    def guard_node(state: Dict[str, Any]) -> Dict[str, Any]:
        proposed = state.get("pending_tool_call") or {}
        tool_name = str(proposed.get("name") or "")
        arguments = proposed.get("arguments") or {}
        human_approved = bool(state.get("human_approved", False))

        if tool_name:
            decision = guard.check_tool_action(
                tool_name=tool_name,
                arguments=arguments if isinstance(arguments, dict) else {"value": str(arguments)},
                human_approved=human_approved,
            )
        else:
            untrusted = str(state.get("untrusted_input") or state.get("input_text") or "")
            decision = guard.check_message(untrusted or "empty_check")

        return {
            **state,
            "guard_decision": decision.model_dump(mode="json"),
            "guard_blocked": decision.decision == GuardAction.BLOCK,
            "guard_requires_approval": decision.requires_human_approval,
        }

    return guard_node
