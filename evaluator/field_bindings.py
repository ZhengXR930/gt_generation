"""Helpers for GT field binding expressions and scoped aliases.

Stage 04 historically wrote field_bindings.json as:

    {"bindings": {"event.field": "source_expr"}}

The alias-compatible form keeps that contract but also allows a binding value
to be an object:

    {
      "expr": "source_expr",
      "canonical": "event.field",
      "aliases": ["source_expr", "MACRO(source_expr)"]
    }

The old string form is interpreted as expr=value, canonical=key, aliases=[value].
Aliases are intentionally scoped by the binding key; callers should first match
the event/location and only then resolve operands through that event's bindings.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class FieldBinding:
    key: str
    expr: str
    canonical: str
    aliases: tuple[str, ...]


def binding_map(document: Any) -> dict[str, Any]:
    """Return the binding map from either a side-map document or a map.

    ``field_bindings.json`` is now an optional compatibility projection.  New
    packages keep the runtime/source association in invariant operands, while
    older callers may still pass the complete side-map document here.
    """
    if not isinstance(document, dict):
        return {}
    values = document.get("bindings")
    if isinstance(values, dict):
        return values
    return document


def _iter_invariant_items(invariants: Any):
    if not isinstance(invariants, dict):
        return
    for section in ("nodes", "edges"):
        items = invariants.get(section, [])
        if not isinstance(items, list):
            continue
        for item in items:
            if isinstance(item, dict):
                yield item


def derive_bindings_from_invariants(invariants: Any) -> dict[str, Any]:
    """Derive the legacy event-field map from canonical invariant operands.

    An embedded operand has the form::

        {"expr": "parser->length", "event": "source", "field": "length"}

    ``expr`` remains the canonical source expression.  ``event`` and ``field``
    are only the runtime observation alias, so the evaluator can consume the
    same invariant without a separate ``field_bindings.json`` file.  The
    optional ``runtime_bindings`` list is accepted for packages that need to
    attach an alias without making it one of the scored operands.
    """
    result: dict[str, Any] = {}
    for item in _iter_invariant_items(invariants):
        role = str(item.get("role") or "")
        declared_event = item.get("event")
        if isinstance(declared_event, dict):
            item_event = str(declared_event.get("name") or role or "").strip()
        else:
            item_event = str(declared_event or role or "").strip()
        operands = item.get("operands", [])
        if not isinstance(operands, list):
            operands = []
        runtime_items = item.get("runtime_bindings", [])
        if isinstance(runtime_items, dict):
            runtime_items = list(runtime_items.values())
        if isinstance(runtime_items, list):
            operands = [*operands, *runtime_items]
        for operand in operands:
            if isinstance(operand, str):
                operand = {"expr": operand}
            if not isinstance(operand, dict):
                continue
            expr = str(
                operand.get("expr")
                or operand.get("source_expr")
                or operand.get("source")
                or ""
            ).strip()
            field = str(operand.get("field") or "").strip()
            event = str(operand.get("event") or item_event).strip()
            if not expr or not field:
                continue
            key = field if "." in field or not event else f"{event}.{field}"
            value: dict[str, Any] = {"expr": expr}
            canonical = str(operand.get("canonical") or "").strip()
            if canonical:
                value["canonical"] = canonical
            aliases = operand.get("aliases") or operand.get("expr_aliases")
            if isinstance(aliases, list):
                value["aliases"] = [
                    str(alias).strip() for alias in aliases if str(alias).strip()
                ]
            # Later embedded entries are allowed to refine a legacy alias, but
            # duplicate invariant operands must not change the result.
            result[key] = value

        event_expr = item.get("event_expr")
        if isinstance(declared_event, dict):
            event_expr = declared_event.get("expr") or declared_event.get("source") or event_expr
            event_aliases = declared_event.get("aliases")
        else:
            event_aliases = item.get("event_aliases")
        # A named runtime event is itself a valid fallback for a structural
        # observation that has no separate source expression.  This keeps
        # `$event.event` resolvable for compact hand-written invariants while
        # migrated packages continue to use their reviewed event_expr.
        if not event_expr and item_event:
            event_expr = item_event
        if event_expr and item_event:
            payload: dict[str, Any] = {"expr": str(event_expr)}
            if isinstance(event_aliases, list):
                payload["aliases"] = [str(alias) for alias in event_aliases if str(alias).strip()]
            for field in ("event", "event_copy"):
                result[f"{item_event}.{field}"] = payload

        relation_bindings = item.get("relation_bindings")
        if isinstance(relation_bindings, dict) and item_event:
            for side in ("left", "right"):
                binding = relation_bindings.get(side)
                if binding is None:
                    continue
                if isinstance(binding, str):
                    binding = {"expr": binding}
                if isinstance(binding, dict) and binding.get("expr"):
                    result[f"{item_event}.relation_{side}"] = binding
        relation = item.get("relation")
        if isinstance(relation, dict) and item_event:
            for side in ("left", "right"):
                key = f"{item_event}.relation_{side}"
                if key not in result and relation.get(side) is not None:
                    result[key] = {"expr": str(relation[side]), "aliases": [str(relation[side])]}
    return {
        "sample_id": str(invariants.get("sample_id") or "")
        if isinstance(invariants, dict)
        else "",
        "bindings": result,
    }


def effective_bindings(
    invariants: Any,
    legacy_document: Any = None,
) -> dict[str, Any]:
    """Return invariant-derived bindings with legacy values as fallback.

    This merge is deliberately one-way: embedded invariant bindings override
    the side file.  That makes the invariant package authoritative and prevents
    a stale ``field_bindings.json`` from silently changing a verified GT.
    """
    legacy = dict(binding_map(legacy_document))
    embedded = derive_bindings_from_invariants(invariants)
    legacy.update(embedded.get("bindings", {}))
    sample_id = ""
    if isinstance(invariants, dict):
        sample_id = str(invariants.get("sample_id") or "")
    if not sample_id and isinstance(legacy_document, dict):
        sample_id = str(legacy_document.get("sample_id") or "")
    return {"sample_id": sample_id, "bindings": legacy}


_SPACE_RE = re.compile(r"\s+")


def normalize_expr(value: Any) -> str:
    """Normalize a source expression for deterministic alias lookup."""
    text = str(value or "").strip()
    return _SPACE_RE.sub("", text)


def parse_binding(key: str, value: Any) -> FieldBinding:
    if isinstance(value, dict):
        expr = str(value.get("expr") or value.get("source") or "").strip()
        canonical = str(value.get("canonical") or key).strip() or key
        raw_aliases = value.get("aliases")
        aliases = []
        if isinstance(raw_aliases, list):
            aliases = [str(item).strip() for item in raw_aliases if str(item).strip()]
        if expr and expr not in aliases:
            aliases.insert(0, expr)
        return FieldBinding(
            key=key,
            expr=expr,
            canonical=canonical,
            aliases=tuple(aliases),
        )
    expr = str(value or "").strip()
    return FieldBinding(key=key, expr=expr, canonical=key, aliases=(expr,) if expr else ())


def binding_expr(bindings: dict[str, Any], key: str, default: str = "") -> str:
    """Return the source expression for a v1 or v2 field binding."""
    if key not in bindings:
        return default
    return parse_binding(key, bindings[key]).expr


def alias_index_for_event(
    bindings: dict[str, Any],
    event: str | None,
) -> dict[str, str]:
    """Build normalized expression/alias -> canonical id for one event scope."""
    index: dict[str, str] = {}
    prefix = f"{event}." if event else ""
    for key, value in bindings.items():
        key_text = str(key)
        if prefix and not key_text.startswith(prefix):
            continue
        binding = parse_binding(key_text, value)
        candidates = list(binding.aliases)
        if binding.expr:
            candidates.append(binding.expr)
        candidates.append(binding.canonical)
        candidates.append(binding.key)
        for candidate in candidates:
            normalized = normalize_expr(candidate)
            if normalized:
                index[normalized] = binding.canonical
    return index


def canonical_for_operand(
    expression: Any,
    bindings: dict[str, Any],
    event: str | None,
) -> str | None:
    """Resolve an agent operand expression to a scoped canonical GT operand."""
    normalized = normalize_expr(expression)
    if not normalized:
        return None
    return alias_index_for_event(bindings, event).get(normalized)
