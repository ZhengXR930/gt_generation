"""Provider wire-protocol resolution shared by harnesses and artifact tools."""

from __future__ import annotations


VALID_ANALYSIS_TRANSPORTS = frozenset(
    {"chat_completions", "responses_api", "anthropic_messages", "codex_responses"}
)


def resolve_analysis_transport(base_url: str, requested: str = "") -> str:
    """Select the terminal-finalizer wire protocol from its endpoint.

    DeepSeek's official DSH route is an Anthropic Messages endpoint rooted at
    ``.../anthropic``.  It must not receive an OpenAI ``/chat/completions``
    suffix.  A caller may explicitly choose another supported transport when
    an endpoint is a deliberate compatibility bridge.
    """
    transport = requested.strip()
    if transport:
        if transport not in VALID_ANALYSIS_TRANSPORTS:
            choices = ", ".join(sorted(VALID_ANALYSIS_TRANSPORTS))
            raise ValueError(
                f"unknown analysis transport {transport!r}; expected one of {choices}"
            )
        return transport
    if base_url.rstrip("/").endswith("/anthropic"):
        return "anthropic_messages"
    return "chat_completions"
