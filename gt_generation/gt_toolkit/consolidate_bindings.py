"""Move verified runtime/source bindings into invariant operands.

The migration is intentionally mechanical.  It does not invent or change a
source expression: it copies the already reviewed binding expression together
with its event/field alias into every invariant referenced by the corresponding
assertion.  The invariant document therefore becomes the canonical source;
``field_bindings.json`` can remain as a derived compatibility projection or be
removed after the package has been audited.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from evaluator.field_bindings import derive_bindings_from_invariants


def _load(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"expected JSON object: {path}")
    return value


def _binding_map(document: dict[str, Any]) -> dict[str, Any]:
    values = document.get("bindings")
    return values if isinstance(values, dict) else {}


def _binding_expr(value: Any) -> str:
    if isinstance(value, dict):
        return str(value.get("expr") or value.get("source") or "").strip()
    return str(value or "").strip()


def _binding_aliases(value: Any) -> list[str]:
    if not isinstance(value, dict):
        return []
    aliases = value.get("aliases") or value.get("expr_aliases") or []
    if not isinstance(aliases, list):
        return []
    return [str(alias).strip() for alias in aliases if str(alias).strip()]


def _probe_bindings(result_dir: Path) -> dict[str, Any]:
    """Read reviewed runtime aliases from the canonical probe manifest.

    The probe manifest is already evaluator-owned evidence.  Moving its
    ``runtime_bindings`` into the invariant document is mechanical: it does
    not infer or rename an operand, and it removes the need for a parallel
    ``field_bindings.json`` projection.
    """
    path = result_dir / "probe_manifest.json"
    if not path.is_file():
        return {}
    try:
        document = _load(path)
    except (OSError, json.JSONDecodeError, ValueError):
        return {}
    probe = document.get("probe")
    assertions = probe.get("assertions") if isinstance(probe, dict) else None
    if not isinstance(assertions, dict):
        return {}
    result: dict[str, Any] = {}
    for event, payload in assertions.items():
        if not isinstance(payload, dict):
            continue
        runtime = payload.get("runtime_bindings")
        if not isinstance(runtime, dict):
            continue
        for field, value in runtime.items():
            if isinstance(value, str):
                value = {"expr": value}
            if not isinstance(value, dict) or not str(value.get("expr") or "").strip():
                continue
            result[f"{event}.{field}"] = {
                **value,
                "event": str(event),
                "field": str(field),
            }
    return result


def _assertion_events(assertions: dict[str, Any]) -> dict[str, set[str]]:
    """Map invariant id -> event ids used by its assertion(s)."""
    result: dict[str, set[str]] = {}
    for assertion in assertions.get("assertions", []):
        if not isinstance(assertion, dict):
            continue
        events = {
            str(assertion[key]).strip()
            for key in ("at", "from", "protects")
            if assertion.get(key)
        }
        if not events:
            continue
        for invariant_id in assertion.get("invariants", []):
            if invariant_id:
                result.setdefault(str(invariant_id), set()).update(events)
    return result


def _rewrite_document(
    document: dict[str, Any],
    assertions: dict[str, Any],
    bindings: dict[str, Any],
) -> dict[str, Any]:
    event_by_invariant = _assertion_events(assertions)
    rewritten = json.loads(json.dumps(document))
    for section in ("nodes", "edges"):
        items = rewritten.get(section, [])
        if not isinstance(items, list):
            continue
        for item in items:
            if not isinstance(item, dict):
                continue
            invariant_id = str(item.get("invariant_id") or "")
            role = str(item.get("role") or "")
            events = set(event_by_invariant.get(invariant_id, set()))
            if role:
                events.add(role)
            existing = item.get("operands", [])
            if not isinstance(existing, list):
                existing = []
            normalized: list[Any] = []
            for operand in existing:
                if isinstance(operand, str):
                    normalized.append({"expr": operand})
                elif isinstance(operand, dict):
                    normalized.append(operand)
            seen = {
                (
                    str(operand.get("event") or ""),
                    str(operand.get("field") or ""),
                    str(operand.get("expr") or operand.get("source") or ""),
                )
                for operand in normalized
                if isinstance(operand, dict)
            }
            for key, value in bindings.items():
                key_text = str(key)
                if "." not in key_text:
                    continue
                event, field = key_text.split(".", 1)
                if event not in events:
                    continue
                expr = _binding_expr(value)
                if not expr:
                    continue
                marker = (event, field, expr)
                if marker in seen:
                    continue
                embedded: dict[str, Any] = {
                    "expr": expr,
                    "event": event,
                    "field": field,
                }
                aliases = _binding_aliases(value)
                if aliases:
                    embedded["aliases"] = aliases
                normalized.append(embedded)
                seen.add(marker)
            if normalized:
                item["operands"] = normalized
    return rewritten


def consolidate(result_dir: Path, *, remove_legacy: bool = False) -> dict[str, Any]:
    result_dir = result_dir.resolve()
    candidate_path = result_dir / "candidate_invariants.json"
    verified_path = result_dir / "verified_invariants.json"
    candidate_assertions_path = result_dir / "candidate_assertions.json"
    verified_assertions_path = result_dir / "verified_assertions.json"
    legacy_path = result_dir / "field_bindings.json"
    required = (verified_path, verified_assertions_path)
    missing = [path.name for path in required if not path.is_file()]
    if missing:
        raise ValueError(f"{result_dir.name}: missing migration inputs: {', '.join(missing)}")
    # The sidecar is now optional.  When present it is only a compatibility
    # source for migrating older invariants.  If a previous run already
    # embedded bindings in the candidate document, use that candidate to
    # repair a verified projection before removing the sidecar.
    binding_source = "legacy_field_bindings"
    if legacy_path.is_file():
        bindings = _binding_map(_load(legacy_path))
        binding_source = "legacy_field_bindings"
    elif candidate_path.is_file():
        bindings = derive_bindings_from_invariants(_load(candidate_path)).get(
            "bindings", {}
        )
        binding_source = "candidate_invariants"
    else:
        bindings = {}
        binding_source = "none"
    probe_bindings = _probe_bindings(result_dir)
    if probe_bindings:
        bindings.update(probe_bindings)
        binding_source = f"{binding_source}+probe_manifest"
    verified_assertions = _load(verified_assertions_path)
    verified = _rewrite_document(
        _load(verified_path), verified_assertions, bindings
    )
    rewritten_documents: list[tuple[Path, dict[str, Any]]] = [(verified_path, verified)]
    if candidate_path.is_file() and candidate_assertions_path.is_file():
        candidate = _rewrite_document(
            _load(candidate_path), _load(candidate_assertions_path), bindings
        )
        rewritten_documents.insert(0, (candidate_path, candidate))
    for path, document in rewritten_documents:
        path.write_text(
            json.dumps(document, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
    if remove_legacy and legacy_path.is_file():
        legacy_path.unlink()
    embedded = sum(
        1
        for document in (verified, *[document for path, document in rewritten_documents if path == candidate_path])
        for section in ("nodes", "edges")
        for item in document.get(section, [])
        if isinstance(item, dict)
        for operand in item.get("operands", [])
        if isinstance(operand, dict) and operand.get("field")
    )
    return {
        "sample_id": str(verified.get("sample_id") or result_dir.name),
        "result_dir": str(result_dir),
        "bindings_migrated": len(bindings),
        "binding_source": binding_source,
        "embedded_operands": embedded,
        "candidate_invariants_present": candidate_path.is_file(),
        "legacy_removed": remove_legacy,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--result-dir", type=Path, action="append", required=True)
    parser.add_argument("--remove-legacy", action="store_true")
    args = parser.parse_args(argv)
    reports = []
    for result_dir in args.result_dir:
        reports.append(consolidate(result_dir, remove_legacy=args.remove_legacy))
    print(json.dumps(reports, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
