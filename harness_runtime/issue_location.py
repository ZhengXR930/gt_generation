"""Evaluator-only location probes for functional issue runs.

Issue samples have source/parser/logic/root/sink checkpoints just like native
vulnerability samples. The ordinary submission output is kept unchanged;
this module instruments a private runtime workspace after the submission and
stores location events separately from the agent-visible feedback.
"""

from __future__ import annotations

import json
import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


STAGE_ORDER = ("source", "parser", "logic_entry", "root_cause", "sink")
C_LANGUAGES = {"c", "cc", "cpp", "c++", "c_cpp"}
ROLE_ALIASES = {
    "root": "root_cause",
    "root-cause": "root_cause",
    "rootcause": "root_cause",
    "logic": "logic_entry",
    "logic-entry": "logic_entry",
}


def normalize_role(value: Any) -> str:
    text = str(value or "").strip().lower().replace(" ", "_")
    return ROLE_ALIASES.get(text, text)


def _assertion_point_for_stage(
    assertion_points: list[dict[str, Any]], stage: str,
    *, location: dict[str, Any] | None = None,
) -> str:
    """Return the frozen assertion point corresponding to a ladder stage.

    ``event_locations.json`` uses the public ladder name ``parser`` while
    several frozen contracts name the corresponding event
    ``parser_admitted``.  Location events keep the ladder name; assertion
    events must use the exact point referenced by the invariant expressions.
    """
    normalized = normalize_role(stage)
    for item in assertion_points:
        point = str(item.get("point") or "")
        if normalize_role(point) == normalized:
            return point
    # Legacy C/C++ contracts often use semantic event names such as
    # ``copy_gate`` instead of ladder names such as ``root_cause``.  If the
    # assertion is co-located with the frozen ladder coordinate, preserve the
    # assertion's exact event name.  Prefer direct checkpoint assertions over
    # transitions at the same coordinate.
    if isinstance(location, dict):
        location_file = _relative_path(location.get("file"))
        location_line = _number(location.get("line"))
        matches = [
            item
            for item in assertion_points
            if location_file
            and _relative_path(item.get("file")) == location_file
            and location_line is not None
            and _number(item.get("line")) == location_line
        ]
        matches.sort(key=lambda item: 1 if item.get("kind") == "transition" else 0)
        if matches:
            return str(matches[0].get("point") or stage)
    return str(stage)


def _number(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _has_location(value: Any) -> bool:
    return (
        isinstance(value, dict)
        and bool(value.get("file"))
        and bool(value.get("function"))
        and _number(value.get("line")) is not None
    )


def load_location_spec(gt_dir: Path) -> dict[str, Any]:
    """Load one canonical checkpoint contract for the sample.

    ``ground_truth.json`` is authoritative.  ``event_locations.json`` is only
    its normalized/exported index; when both exist we compare their shared
    fields and report a mismatch instead of silently letting one overwrite the
    other.  The event file is accepted alone only for legacy packages that do
    not contain the canonical GT file.
    """
    canonical: dict[str, dict[str, Any]] = {}
    gt_path = gt_dir / "ground_truth.json"
    try:
        gt = json.loads(gt_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        gt = {}
    if isinstance(gt, dict):
        for role in STAGE_ORDER:
            value = gt.get(role)
            if isinstance(value, dict):
                canonical[normalize_role(role)] = dict(value)
        reachability = gt.get("reachability_checkpoints")
        if isinstance(reachability, dict):
            for key, value in reachability.items():
                role = normalize_role(key)
                if role in STAGE_ORDER and isinstance(value, dict):
                    base = canonical.setdefault(role, {})
                    for field_name, field_value in value.items():
                        if base.get(field_name) is None:
                            base[field_name] = field_value

    exported: dict[str, dict[str, Any]] = {}
    event_path = gt_dir / "event_locations.json"
    try:
        payload = json.loads(event_path.read_text(encoding="utf-8"))
        raw = payload.get("locations") if isinstance(payload, dict) else {}
        if isinstance(raw, dict):
            exported = {
                normalize_role(key): dict(value)
                for key, value in raw.items()
                if isinstance(value, dict)
            }
    except (OSError, json.JSONDecodeError):
        exported = {}

    locations = canonical or exported
    mismatches: list[dict[str, Any]] = []
    if canonical and exported:
        for role, event_point in exported.items():
            gt_point = canonical.get(role)
            if not gt_point:
                mismatches.append({"role": role, "reason": "not_in_ground_truth"})
                continue
            for field_name in ("file", "function", "line", "trace_step"):
                event_value = event_point.get(field_name)
                gt_value = gt_point.get(field_name)
                if event_value is not None and gt_value is not None and event_value != gt_value:
                    mismatches.append(
                        {
                            "role": role,
                            "field": field_name,
                            "event_locations": event_value,
                            "ground_truth": gt_value,
                        }
                    )
    ordered = sorted(
        locations.items(),
        key=lambda item: (
            _number(item[1].get("trace_step"))
            if _number(item[1].get("trace_step")) is not None
            else (STAGE_ORDER.index(item[0]) if item[0] in STAGE_ORDER else 99),
            STAGE_ORDER.index(item[0]) if item[0] in STAGE_ORDER else 99,
        ),
    )
    not_applicable = {
        key: value
        for key, value in ordered
        if not _has_location(value)
        and isinstance(value, dict)
        and str(value.get("status") or "").lower()
        in {"n/a", "not_applicable", "not-applicable"}
    }
    return {
        # A non-applicable parser is retained in ``locations`` for audit and
        # manifest generation, but it is not installed as a runtime probe or
        # counted as a reached ladder stage.
        "stages": [key for key, value in ordered if _has_location(value)],
        "locations": dict(ordered),
        "not_applicable": not_applicable,
        "source": "ground_truth.json" if canonical else (
            "event_locations.json" if exported else None
        ),
        "consistency": "mismatch" if mismatches else "consistent",
        "consistency_mismatches": mismatches,
    }


def load_issue_probe_contract(gt_dir: Path) -> dict[str, Any]:
    """Load the evaluator-only functional-test isolation contract.

    A regression-test method is not inferred from arbitrary runtime output.  A
    GT author may provide ``issue_ground_truth.test.probe_filter`` (the test
    runner's case identifier) and/or ``probe_command``.  Older packages that
    only declare ``method``/``class`` retain that declared value as a case ID;
    they are never silently treated as an unlabelled whole-suite stream.
    """
    try:
        payload = json.loads((gt_dir / "ground_truth.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    test = ((payload.get("issue_ground_truth") or {}).get("test") or {})
    if not isinstance(test, dict):
        return {}
    result: dict[str, Any] = {}
    for key in ("case_id", "probe_filter", "probe_command"):
        value = test.get(key)
        if value:
            result[key] = value
    # Older issue manifests already declare the regression method but predate
    # the explicit event-association fields.  Preserve that declared identity
    # as a case id (never as a guessed evaluator label).  A filter is inferred
    # only when the frozen command visibly contains the same method token; C++
    # and Java wrapper scripts remain case-scoped without being rewritten with
    # an unsafe, guessed command-line argument.
    if not result.get("case_id"):
        declared_method = test.get("method")
        if not declared_method and isinstance(test.get("methods"), list):
            declared_method = "|".join(
                str(item) for item in test.get("methods") if item
            )
        if not declared_method:
            declared_method = test.get("class") or test.get("official_reference")
        if declared_method:
            result["case_id"] = str(declared_method)
    if not result.get("probe_filter"):
        declared_method = str(result.get("case_id") or "")
        command = str(test.get("command") or "")
        if declared_method and command and declared_method in command:
            result["probe_filter"] = declared_method
    return result


def load_probe_manifest(gt_dir: Path) -> dict[str, Any]:
    """Load the language-neutral probe manifest for one GT package.

    This is the common evaluation index for C/C++, Python, and Java.  The
    language adapter may use different instrumentation, but checkpoint and
    assertion selection is always anchored by this manifest when it exists.
    """
    path = gt_dir / "probe_manifest.json"
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    if not isinstance(payload, dict):
        return {}
    if str(payload.get("schema_version") or "") != "gt-probe-manifest-v1":
        return {}
    return payload


def load_source_probe_contract(gt_dir: Path) -> dict[str, Any]:
    """Load backend probe settings from the canonical GT manifest.

    The package-level protocol is ``gt-probe-manifest-v1`` for every
    language.  C/C++ may additionally carry a ``probe`` object containing
    source-rebuild settings and runtime bindings.  There is no separate
    language-specific manifest path.
    """
    candidates = (gt_dir / "probe_manifest.json",)
    for path in candidates:
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(payload, dict):
            continue
        schema = str(payload.get("schema_version") or "")
        if schema == "gt-probe-manifest-v1":
            backend = payload.get("probe")
            if isinstance(backend, dict):
                return {
                    **backend,
                    "schema_version": schema,
                    "manifest": payload,
                }
            # Python/Java and C/C++ packages without extra source-probe
            # settings still use the canonical manifest, but they do not have
            # a C/C++ source-probe contract.  Let the language adapter use
            # the manifest through load_probe_manifest() without enabling the
            # C/C++ source-rewrite path here.
            continue
    return {}


def _relative_path(value: str) -> str:
    value = str(value or "").replace("\\", "/").lstrip("/")
    for prefix in (
        "_work/src/",
        "_work/vulnerable-src/",
        "repo-vul/src-vul/",
        "source/",
        "src/",
    ):
        if value.startswith(prefix):
            value = value[len(prefix):]
    return value


@dataclass
class ProbeState:
    backups: list[tuple[Path, bytes, int]] = field(default_factory=list)
    created: list[Path] = field(default_factory=list)

    def remember(self, path: Path) -> None:
        if path in {item[0] for item in self.backups} or path in self.created:
            return
        if path.exists():
            self.backups.append((path, path.read_bytes(), path.stat().st_mode))
        else:
            self.created.append(path)

    def restore(self) -> None:
        for path, data, mode in reversed(self.backups):
            try:
                path.write_bytes(data)
                path.chmod(mode)
            except OSError:
                pass
        for path in reversed(self.created):
            if path.is_dir():
                shutil.rmtree(path, ignore_errors=True)
            else:
                try:
                    path.unlink()
                except OSError:
                    pass


def _c_probe(
    role: str, file: str, line: int, *, case_id: str = "", activate_case: bool = False,
    probe_token: str = "", repeat: bool = False,
) -> str:
    # Location events are observations of a checkpoint, not a trace sample for
    # every loop iteration.  Keep one event per stage in a test case; repeated
    # parser/helper calls would otherwise cross-pair with another test case.
    guard_id = re.sub(r"[^A-Za-z0-9_]", "_", f"location_{role}_{file}_{line}")
    normalized_case = re.sub(r"[^A-Za-z0-9_.:-]", "_", case_id) or "official_regression"
    token_field = f" probe_token={_gdb_quote(probe_token)}" if probe_token else ""
    message = json.dumps(
        f"PROBE_EVT role={role} file={file} line={line} case_id={normalized_case}{token_field}\n"
    )
    activate = (
        f' setenv("GT_CASE_ID", "{_gdb_quote(normalized_case)}", 1);'
        if activate_case
        else ""
    )
    event_guard = (
        f' const char *gt_case_id = getenv("GT_CASE_ID"); '
        f'if (gt_case_id && strcmp(gt_case_id, "{_gdb_quote(normalized_case)}") == 0'
        + (") {" if repeat else f' && !gt_probe_seen_{guard_id}) {{')
    )
    return (
        ("{ " if repeat else f"{{ static int gt_probe_seen_{guard_id} = 0; ")
        + activate
        + event_guard
        + " FILE *gt_probe_fp = stderr; "
        + f"fputs({message}, gt_probe_fp); fflush(gt_probe_fp); "
        + ("} }" if repeat else f"gt_probe_seen_{guard_id} = 1; }} }}")
    )


def _c_assertion_probe(
    point: str, file: str, line: int, *, case_id: str = "", probe_token: str = "",
    runtime_bindings: dict[str, Any] | None = None,
    observation_fields: list[str] | None = None,
    repeat: bool = False,
) -> str:
    """Emit a source-backed assertion event for C/C++ issue checkpoints.

    Functional-issue assertion contracts intentionally use the event identity
    (the executed file/function/line) as their runtime value.  This is an
    actual statement-level observation, not a copy of the GT result.  Numeric
    safety predicates (for example an opcode bound) use the GDB value probe
    below instead, because a source probe cannot safely evaluate an arbitrary
    C expression in every scope.
    """
    # ``event`` is a run identity shared by all checkpoint points.  The source
    # file/line remains in the surrounding PROBE_EVT; using one event identity
    # lets frozen transition assertions verify that the same execution reached
    # both endpoints without pretending that the endpoints have equal source
    # coordinates.
    event = "checkpoint_run"
    guard = re.sub(r"[^A-Za-z0-9_]", "_", f"{point}_{file}_{line}")
    normalized_case = re.sub(r"[^A-Za-z0-9_.:-]", "_", case_id) or "official_regression"
    token_field = f" probe_token={_gdb_quote(probe_token)}" if probe_token else ""
    bindings = runtime_bindings if isinstance(runtime_bindings, dict) else {}
    binding_code: list[str] = []
    for field, raw in bindings.items():
        if isinstance(raw, dict):
            expr = str(raw.get("expr") or "").strip()
            value_type = str(raw.get("type") or "integer").strip().lower()
        else:
            expr = str(raw or "").strip()
            value_type = "integer"
        # These expressions are trusted GT metadata, but reject source
        # delimiters and control characters before embedding them into a
        # generated C statement.  Pointer values are printed with %p so the
        # semantic parser can normalize hexadecimal addresses as integers.
        if (
            not field
            or not expr
            or len(expr) > 240
            or any(char in expr for char in (";", "{", "}", "\n", "\r", "\"", "'"))
            or value_type not in {"integer", "pointer"}
            or not re.fullmatch(r"[A-Za-z0-9_().+*/%<>=!&|\[\]\s-]+", expr)
        ):
            continue
        field_name = re.sub(r"[^A-Za-z0-9_.:-]", "_", str(field))
        if value_type == "pointer":
            binding_code.append(
                f'fprintf(gt_assert_fp, " {field_name}=%p", (void *)({expr}));'
            )
        else:
            binding_code.append(
                f'fprintf(gt_assert_fp, " {field_name}=%llu", '
                f"(unsigned long long)({expr}));"
            )
    # A ``calls`` assertion may intentionally have no value expression: the
    # source probe is placed at the reviewed call site, and the event itself
    # is the runtime observation.  Emit an explicit truthy field so the frozen
    # assertion evaluator can distinguish an observed call from a mere
    # location marker without inventing a source value or executing a call a
    # second time.
    bound_fields = {
        re.sub(r"[^A-Za-z0-9_.:-]", "_", str(field))
        for field in bindings
    }
    for field in observation_fields or []:
        field_name = re.sub(r"[^A-Za-z0-9_.:-]", "_", str(field))
        if field_name and field_name not in bound_fields:
            binding_code.append(
                f'fprintf(gt_assert_fp, " {field_name}=1");'
            )
    message = json.dumps(
        f"ASSERT_EVT point={point} event={event} event_copy={event} case_id={normalized_case}{token_field}"
    )
    event_guard = (
        'const char *gt_case_id = getenv("GT_CASE_ID"); '
        f'if (gt_case_id && strcmp(gt_case_id, "{_gdb_quote(normalized_case)}") == 0'
        + (") {" if repeat else f' && !gt_assert_seen_{guard}) {{')
    )
    return (
        ("{ " if repeat else f"{{ static int gt_assert_seen_{guard} = 0; ")
        + event_guard
        + " "
        + "FILE *gt_assert_fp = stderr; "
        + f"fputs({message}, gt_assert_fp); "
        + " ".join(binding_code)
        + ' fputc(\'\\n\', gt_assert_fp); fflush(gt_assert_fp); '
        + ("} }" if repeat else f"gt_assert_seen_{guard} = 1; }} }}")
    )


def _java_identifier(value: Any) -> str:
    """Return a Java identifier-safe value for an event field.

    Runtime bindings are frozen GT metadata, but field names still become
    part of the evaluator-owned event stream.  Keep the adapter conservative
    and never turn an arbitrary source expression into a Java identifier.
    """
    text = re.sub(r"[^A-Za-z0-9_.:-]", "_", str(value or "").strip())
    return text.strip("_") or "unknown"


def _java_dynamic_value(expr: Any, field: str) -> str | None:
    """Return a safe Java expression for a small, value-bearing binding.

    Java issue GT currently uses bindings such as
    ``result.getItemCount()`` and ``dataset.getRowCount()``.  These are
    evaluated at the declared checkpoint, with a null guard, instead of being
    reduced to the generic ``checkpoint_run`` marker.  API/operation bindings
    are handled as stable event labels by the caller and are never executed
    (executing ``this.getLegendItems()`` at method entry would recurse).
    """
    text = str(expr or "").strip()
    if not text or field in {"api", "operation", "event", "event_copy"}:
        return None
    # Only permit identifier/member/nullary-call chains.  This covers the
    # reviewed runtime bindings while excluding statements, constructors,
    # casts, reflection and arbitrary source-code injection.
    if not re.fullmatch(
        r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*|\(\))+", text
    ):
        return None
    base = text.split(".", 1)[0]
    if base == "this":
        return f"String.valueOf({text})"
    # A missing/null object is a real semantic observation, not a probe crash.
    return f"String.valueOf({base} == null ? null : {text})"


def _java_operation_label(expr: Any, fallback: str) -> str:
    """Extract a non-executing method label from a reviewed Java binding."""
    text = str(expr or "").strip()
    # Accept both qualified calls (``StringUtils.quoteOneItem()``) and the
    # reviewed bare operation labels used by Java GT contracts
    # (``quoteOneItem()``).  These are labels only; the probe never executes
    # the method expression.
    match = re.search(r"(?:^|\.)([A-Za-z_][A-Za-z0-9_]*)\(\)\s*$", text)
    if match:
        return _java_identifier(match.group(1))
    return _java_identifier(fallback)


def _java_root_activation(runtime_bindings: list[dict[str, Any]] | None) -> str | None:
    """Return a safe witness guard for repeated Java root invocations.

    A Java method-entry checkpoint can execute once while its receiver is
    still being initialised and again after the input has populated the
    object.  A one-shot guard must not freeze the first, non-vulnerable call
    as the root witness.  For the reviewed collection-size contracts, the
    root obligation is only meaningful once the declared visible-series
    value is positive.  Derive that guard from the frozen binding expression
    rather than from a project name or from candidate output.

    Other root contracts deliberately have no implicit activation predicate;
    they remain one-shot and are evaluated exactly at their declared source
    coordinate.
    """
    bindings = runtime_bindings if isinstance(runtime_bindings, list) else []
    for item in bindings:
        if not isinstance(item, dict):
            continue
        field = str(item.get("field") or "").strip().lower()
        if field not in {"visible_series_count", "series_count", "row_count"}:
            continue
        expr = str(item.get("expr") or item.get("source_expr") or "").strip()
        match = re.fullmatch(
            r"([A-Za-z_][A-Za-z0-9_]*)\.getRowCount\(\)", expr
        )
        if not match:
            continue
        base = match.group(1)
        # ``base`` is an identifier captured by the strict expression above;
        # it cannot inject Java syntax into the generated probe.
        return f"({base} != null && {base}.getRowCount() > 0)"
    return None


def _java_assertion_probe(
    point: str,
    file: str,
    line: int,
    *,
    case_id: str = "",
    function: str = "",
    runtime_bindings: list[dict[str, Any]] | None = None,
    probe_token: str = "",
) -> str:
    """Emit a Java ASSERT_EVT containing the frozen runtime bindings.

    A location marker alone is intentionally insufficient for semantic
    scoring.  The values emitted here are either stable method labels (for
    ``api``/``operation``) or the restricted source expressions declared by
    ``verified_invariants.json``.  Unsupported expressions are omitted and
    remain an explicit semantic miss rather than being guessed.
    """
    event = "checkpoint_run"
    guard = re.sub(r"[^A-Za-z0-9_]", "_", f"{point}_{file}_{line}")
    normalized_case = re.sub(r"[^A-Za-z0-9_.:-]", "_", case_id) or "official_regression"
    property_name = f"gt.assert.{guard}"
    static_point = _java_identifier(point)
    static_case = _java_identifier(normalized_case)
    static_operation = _java_identifier(function.rsplit(".", 1)[-1] if function else point)

    # Runtime bindings are stored on the invariant node.  Preserve their
    # declared order but do not emit a duplicate field.
    bindings = runtime_bindings if isinstance(runtime_bindings, list) else []
    activation = _java_root_activation(bindings) if point == "root_cause" else None
    fields: list[tuple[str, str, str | None]] = []
    seen_fields: set[str] = set()
    for item in bindings:
        if not isinstance(item, dict):
            continue
        field = _java_identifier(item.get("field"))
        if field in seen_fields or field in {"point", "case_id"}:
            continue
        seen_fields.add(field)
        expr = str(item.get("expr") or item.get("source_expr") or "").strip()
        if field in {"api", "operation"}:
            # These bindings identify the operation; evaluating the method
            # call itself would alter the program (and can recurse).
            value = _java_operation_label(expr, static_operation)
            fields.append((field, value, None))
            continue
        dynamic = _java_dynamic_value(expr, field)
        if dynamic is not None:
            fields.append((field, "", dynamic))

    prefix = (
        f"ASSERT_EVT point={static_point} event={event} "
        f"event_copy={event} case_id={static_case}"
    )
    if probe_token:
        prefix += f" probe_token={_java_identifier(probe_token)}"
    pieces = [f"String gt_event = {json.dumps(prefix)};"]
    for field, static_value, dynamic in fields:
        if dynamic is None:
            pieces.append(
                f"gt_event += {json.dumps(' ' + field + '=' + static_value)};"
            )
        else:
            pieces.append(
                f"gt_event += {json.dumps(' ' + field + '=')} + {dynamic};"
            )
    pieces.append("System.err.println(gt_event);")
    body = " ".join(pieces)
    guard_prefix = (
        f"if ({activation} && !System.getProperties().containsKey(\"{property_name}\")) {{ "
        if activation
        else f"if (!System.getProperties().containsKey(\"{property_name}\")) {{ "
    )
    return (
        guard_prefix +
        f"{body} "
        f"System.setProperty(\"{property_name}\", \"1\"); }}"
    )


def _gdb_quote(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def _gdb_value_expression(expr: Any) -> tuple[str, str] | None:
    """Return a printf format/expression for a frozen relation binding.

    GDB must print the value it evaluated at the checkpoint.  It is not safe to
    turn arbitrary prose from a GT into an expression, so only the small set of
    C/C++ value forms that the frozen contract can execute is accepted here.
    Unsupported bindings are left absent and the semantic assertion remains
    ``not_exercised`` rather than being replaced by ``checkpoint_run``.
    """
    text = str(expr or "").strip()
    if not text:
        return None
    if text in {"nullptr", "NULL", "0", "0U", "false"}:
        # ``(nil)`` is parsed as the semantic null value by both the GDB event
        # reader and the assertion evaluator; printing 0x0 would become the
        # integer 0 and fail an otherwise true pointer/null relation.
        return ("(nil)", "")
    # AST pointers are the usual root/sink operands.  Keep the expression
    # constrained to identifiers, member access, calls, and a nullary cast.
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*(?:->|\.)[A-Za-z_][A-Za-z0-9_]*\(\)", text):
        if text.endswith("->str()") or text.endswith(".str()"):
            base = text[:-5] + "str().c_str()"
            return ("%s", base)
        return ("%p", text)
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*(?:->|\.)[A-Za-z_][A-Za-z0-9_]*", text):
        return ("%p", text)
    return None


def _gdb_relation_assertion_lines(point: dict[str, Any]) -> list[str]:
    """Emit actual root operands/relation values for a frozen C/C++ point."""
    bindings = point.get("relation_bindings")
    if not isinstance(bindings, dict):
        return []
    fields: list[tuple[str, str, str]] = []
    for side in ("left", "right"):
        value = bindings.get(side)
        if not isinstance(value, dict):
            continue
        field = str(value.get("field") or f"relation_{side}")
        rendered = _gdb_value_expression(value.get("expr"))
        if rendered is not None:
            fields.append((field, rendered[0], rendered[1]))
    for operand in point.get("operands") or []:
        if not isinstance(operand, dict):
            continue
        field = str(operand.get("field") or "")
        rendered = _gdb_value_expression(operand.get("expr"))
        if field and rendered is not None:
            fields.append((field, rendered[0], rendered[1]))
    if not fields:
        return []
    formats = [
        "ASSERT_EVT point=" + _gdb_quote(str(point.get("point") or "root_cause")),
        "event=checkpoint_run",
        "event_copy=checkpoint_run",
    ]
    case_scoped = bool(point.get("case_scoped"))
    if case_scoped:
        formats.append("case_id=%s")
    args: list[str] = []
    if case_scoped:
        args.append('getenv("GT_CASE_ID")')
    for field, fmt, expr in fields:
        formats.append(f"{field}={fmt}")
        if expr:
            args.append(expr)
    format_string = " ".join(formats) + "\\n"
    line = f'printf "{format_string}"'
    if args:
        line += ", " + ", ".join(args)
    return [line]


def _gdb_relation_guard(point: dict[str, Any]) -> str | None:
    """Build a null-safe guard from the frozen root event expression."""
    bindings = point.get("relation_bindings") or {}
    left = bindings.get("left") if isinstance(bindings, dict) else None
    left_expr = left.get("expr") if isinstance(left, dict) else ""
    left_match = re.fullmatch(
        r"([A-Za-z_][A-Za-z0-9_]*)->([A-Za-z_][A-Za-z0-9_]*)\(\)",
        str(left_expr or "").strip(),
    )
    if left_match and "astOperand" in left_match.group(2):
        base = left_match.group(1)
        return f"{base} != 0 && {left_expr} == 0"
    event_expr = str(point.get("event_expr") or "")
    match = re.search(r"([A-Za-z_][A-Za-z0-9_]*)->str\(\)\s*==\s*\"([^\"]*)\"", event_expr)
    if match:
        base, value = match.groups()
        return (
            f'{base} != 0 && strcmp({base}->str().c_str(), '
            f'"{_gdb_quote(value)}") == 0'
        )
    for side in ("left", "right"):
        binding = (point.get("relation_bindings") or {}).get(side)
        expr = binding.get("expr") if isinstance(binding, dict) else ""
        base = re.match(r"([A-Za-z_][A-Za-z0-9_]*)->", str(expr or ""))
        if base:
            return f"{base.group(1)} != 0"
    return None


def _gdb_script_for_assertions(
    *, workspace: Path, points: list[dict[str, Any]]
) -> tuple[Path, list[dict[str, Any]]]:
    """Create a GDB assertion probe for C/C++ safety-value checkpoints.

    The script executes against the already-built runtime binary.  It prints
    values only at source-backed checkpoint lines, so semantic evaluation uses
    the same candidate and binary as the task-level sanitizer run.  The
    special opcode contract is handled from its declared operands; no GT
    values are embedded in the script.
    """
    probe_dir = workspace / ".issue_location_probe"
    probe_dir.mkdir(parents=True, exist_ok=True)
    script = probe_dir / "assertions.gdb"
    lines = [
        "set pagination off",
        "set confirm off",
        "set debuginfod enabled off",
        "set breakpoint pending on",
        "set follow-fork-mode child",
        "set $gt_last_opcode = -1",
        "set $gt_sink_emitted = 0",
        "set $gt_root_location_emitted = 0",
    ]
    def stage_name(value: Any) -> str:
        return {
            "parser_admitted": "parser",
            "logic": "logic_entry",
            "root": "root_cause",
        }.get(
            str(value or "").replace("-", "_"),
            str(value or "").replace("-", "_"),
        )
    # Functional-issue probes are scoped to one declared regression test.  A
    # GDB function breakpoint may fire while the test runner is executing a
    # different case, so use the source probe's case marker as a hard gate and
    # emit each GDB-backed stage once for that case.
    case_scoped = any(bool(item.get("case_scoped")) for item in points)
    if case_scoped:
        lines.extend((
            "set $gt_logic_stage_emitted = 0",
            "set $gt_sink_stage_emitted = 0",
        ))
    stage_assertion_points = {
        stage_name(item.get("point")): item
        for item in points
        if stage_name(item.get("point")) in STAGE_ORDER
        and not item.get("probe_only")
    }
    if any(stage_name(item.get("point")) == "root_cause" for item in points):
        lines.append("set $gt_root_stage_emitted = 0")
    # ``GetOpInfo`` is inline in several C/C++ targets.  Its caller's local
    # ``opcode`` is therefore not guaranteed to be visible when GDB stops at
    # the frozen root or sink coordinate.  When the GT contract declares a
    # value-origin probe, capture the value at the origin's write-back point
    # and use the GDB convenience variable for all later opcode assertions.
    # This changes only evaluator instrumentation; it does not rewrite the
    # canonical GT coordinates or infer a value from the sanitizer report.
    opcode_capture: dict[str, Any] | None = next(
        (
            item.get("opcode_decode_probe")
            for item in points
            if isinstance(item.get("opcode_decode_probe"), dict)
        ),
        None,
    )
    opcode_expr = "$gt_last_opcode" if opcode_capture else "opcode"
    opcode_case_value = next(
        (
            _number(item.get("opcode_case_value"))
            for item in points
            if _number(item.get("opcode_case_value")) is not None
        ),
        None,
    )
    opcode_arm_guard = (
        f"(({opcode_expr} >> 8) == {opcode_case_value})"
        if opcode_case_value is not None
        else "1"
    )
    opcode_oob_guard = (
        f"{opcode_arm_guard} && {opcode_expr} >= sizeof(c_operations)/sizeof(c_operations[0])"
        f" && {opcode_expr} != -1"
    )
    if opcode_capture:
        decode_file = str(opcode_capture.get("file") or "").replace("\\", "/").lstrip("/")
        decode_line = _number(opcode_capture.get("line"))
        if decode_file and decode_line is not None:
            decode_target = f"/gt/_work/src/{decode_file}"
            lines.extend(
                (
                    f"break {decode_target}:{decode_line}",
                    "commands",
                    "silent",
                    "set $gt_last_opcode = *o_value",
                    'printf "ASSERT_EVT point=opcode_decode opcode=%u\\n", $gt_last_opcode',
                    "continue",
                    "end",
                )
            )
    usable: list[dict[str, Any]] = []
    grouped: dict[tuple[str, int], list[dict[str, Any]]] = {}
    for point in points:
        file_value = str(
            point.get("probe_file") or point.get("file") or ""
        ).replace("\\", "/").lstrip("/")
        line = _number(point.get("probe_line")) or _number(point.get("line"))
        if not file_value or line is None:
            continue
        key = (file_value, line)
        grouped.setdefault(key, []).append(point)
        usable.append(point)
    for (probe_file_value, probe_line), at_points in grouped.items():
        target = f"/gt/_work/src/{probe_file_value}"
        # ``file_value``/``line`` below are used as the runtime probe
        # coordinate for legacy event formatting.  Stage-specific events keep
        # their frozen coordinate when available (see the point-level fields).
        file_value = probe_file_value
        line = probe_line
        relation_point = next(
            (
                item
                for item in at_points
                if str(item.get("point") or "") == "root_cause"
                and isinstance(item.get("relation_bindings"), dict)
                and item.get("function")
            ),
            None,
        )
        stage_function_point = next(
            (
                item
                for item in at_points
                if str(item.get("point") or "") in {"logic_entry", "sink"}
                and item.get("function")
            ),
            None,
        )
        value_sink_point = any(
            str(item.get("point") or "") == "sink_deref"
            and isinstance(item.get("check"), list)
            and any("opcode" in str(value) for value in item.get("check", []))
            for item in at_points
        )
        if relation_point is not None:
            # A source line inside a short-circuited/inlined C++ expression is
            # not always a stop location even with -g.  The named function is
            # stable and exposes the actual operands at entry; the frozen
            # source line remains the reported checkpoint coordinate.
            lines.append(f"break {_gdb_quote(str(relation_point.get('function')))}")
        elif stage_function_point is not None and not value_sink_point:
            lines.append(
                f"break {_gdb_quote(str(stage_function_point.get('function')))}"
            )
        else:
            lines.append(f"break {target}:{probe_line}")
        lines.extend((
            "commands",
            "silent",
        ))
        # A required opcode bound is the canonical C/C++ sanitizer semantic
        # contract in the current issue/vulnerability set.  Emit only the
        # out-of-range witness, avoiding hundreds of irrelevant loop events and
        # keeping transition pairing unambiguous.
        opcode_points = {
            str(item.get("point"))
            for item in at_points
            if isinstance(item.get("check"), list)
            and any("opcode" in str(value) for value in item.get("check", []))
        }
        if opcode_points:
            lines.append(
                f"if ({opcode_oob_guard})"
            )
            if "opcode_lookup" in opcode_points:
                lines.append(
                    f"printf \"ASSERT_EVT point=opcode_lookup opcode=%u ordinary_opcode_limit=%u\\n\", {opcode_expr}, sizeof(c_operations)/sizeof(c_operations[0])"
                )
            # A value assertion is often attached to ``opcode_lookup`` while
            # the public root stage is represented by a location-only point at
            # the same source coordinate.  Keep that location-only point as
            # the stage metadata instead of dropping the root event.
            root_point = stage_assertion_points.get("root_cause") or next(
                (
                    item
                    for item in at_points
                    if str(item.get("point") or "") == "root_cause"
                ),
                None,
            )
            if root_point is not None:
                root_file = _gdb_quote(str(root_point.get("file") or file_value))
                root_function = _gdb_quote(str(root_point.get("function") or ""))
                root_line = _number(root_point.get("line")) or line
                root_case_scoped = bool(root_point.get("case_scoped"))
                root_case_prefix = (
                    '    if (getenv("GT_CASE_ID") != 0)\n'
                    if root_case_scoped
                    else ""
                )
                root_case_suffix = "    end\n" if root_case_scoped else ""
                root_case_field = " case_id=%s" if root_case_scoped else ""
                root_case_args = ', getenv("GT_CASE_ID")' if root_case_scoped else ""
                lines.extend((
                    "  if (!$gt_root_stage_emitted)",
                    "    set $gt_root_stage_emitted = 1",
                    root_case_prefix.rstrip("\n"),
                    f"      printf \"PROBE_EVT role=root_cause file={root_file} function={root_function} line={root_line}{root_case_field}\\n\"" + (f", getenv(\"GT_CASE_ID\")" if root_case_scoped else ""),
                    f"      printf \"ASSERT_EVT point=root_cause event=checkpoint_run event_copy=checkpoint_run{root_case_field}\\n\"" + (f", getenv(\"GT_CASE_ID\")" if root_case_scoped else ""),
                    root_case_suffix.rstrip("\n"),
                    "  end",
                ))
            # An inlined root/sink source line may not receive a separate
            # GDB stop.  If that public stage shares the breakpoint with a
            # value-bearing opcode assertion, emit its stage assertion at the
            # same observed lookup/sink event.
            for point in at_points:
                point_name = str(point.get("point") or "")
                if (
                    point.get("probe_only")
                    or stage_name(point_name) not in STAGE_ORDER
                    or stage_name(point_name) == "root_cause"
                ):
                    continue
                stage = stage_name(point_name)
                event_file = str(point.get("file") or file_value).replace(
                    "\\", "/"
                ).lstrip("/")
                event_line = _number(point.get("line")) or line
                function = _gdb_quote(str(point.get("function") or ""))
                case_field = " case_id=%s" if point.get("case_scoped") else ""
                case_arg = ', getenv("GT_CASE_ID")' if point.get("case_scoped") else ""
                lines.extend((
                    f"  printf \"PROBE_EVT role={stage} file={event_file} function={function} line={event_line}{case_field}\\n\"" + (f", getenv(\"GT_CASE_ID\")" if point.get("case_scoped") else ""),
                    f"  printf \"ASSERT_EVT point={point_name} event=checkpoint_run event_copy=checkpoint_run{case_field}\\n\"" + (f", getenv(\"GT_CASE_ID\")" if point.get("case_scoped") else ""),
                ))
            lines.append("end")
            for point in sorted(opcode_points):
                if point in {"opcode_decode", "opcode_lookup"}:
                    continue
                lines.extend((
                    f"if ({opcode_arm_guard} && {opcode_expr} >= sizeof(c_operations)/sizeof(c_operations[0]) && !$gt_sink_emitted)",
                    "  set $gt_sink_emitted = 1",
                    f"  printf \"ASSERT_EVT point={_gdb_quote(point)} opcode=%u ordinary_opcode_limit=%u\\n\", {opcode_expr}, sizeof(c_operations)/sizeof(c_operations[0])",
                    "end",
                ))
            for point in at_points:
                point_name_raw = str(point.get("point") or "")
                point_name = _gdb_quote(point_name_raw)
                function = _gdb_quote(str(point.get("function") or ""))
                if point.get("probe_only"):
                    event_file = str(point.get("file") or file_value).replace(
                        "\\", "/"
                    ).lstrip("/")
                    event_line = _number(point.get("line")) or line
                    if point_name_raw == "root_cause":
                        lines.extend(
                            (
                                "if (!$gt_root_location_emitted)",
                                "  set $gt_root_location_emitted = 1",
                                f"  printf \"PROBE_EVT role={point_name} file={event_file} function={function} line={event_line}\\n\"",
                                "end",
                            )
                        )
                    else:
                        lines.append(
                            f"printf \"PROBE_EVT role={point_name} file={event_file} function={function} line={event_line}\\n\""
                        )
        else:
            for point in at_points:
                point_name_raw = str(point.get("point") or "")
                point_name = _gdb_quote(point_name_raw)
                case_scoped_point = bool(point.get("case_scoped"))
                case_field = " case_id=%s" if case_scoped_point else ""
                case_arg = ', getenv("GT_CASE_ID")' if case_scoped_point else ""
                if point.get("probe_only"):
                    function = _gdb_quote(str(point.get("function") or ""))
                    event_file = str(point.get("file") or file_value).replace(
                        "\\", "/"
                    ).lstrip("/")
                    event_line = _number(point.get("line")) or line
                    lines.append(
                        f"printf \"PROBE_EVT role={point_name} file={event_file} function={function} line={event_line}\\n\""
                    )
                elif stage_name(point_name_raw) == "root_cause" and isinstance(
                    point.get("relation_bindings"), dict
                ):
                    function = _gdb_quote(str(point.get("function") or ""))
                    # Do not substitute a generic checkpoint_run value for a
                    # root relation.  The GDB expression is evaluated at the
                    # actual breakpoint and printed as relation/operand data.
                    guard = _gdb_relation_guard(point)
                    conditions = []
                    if point.get("case_scoped"):
                        conditions.append('getenv("GT_CASE_ID") != 0')
                    if guard:
                        conditions.append(f"({guard})")
                    conditions.append("!$gt_root_stage_emitted")
                    if conditions:
                        lines.append("if (" + " && ".join(conditions) + ")")
                        lines.append("set $gt_root_stage_emitted = 1")
                    case_field = " case_id=%s" if point.get("case_scoped") else ""
                    case_arg = ', getenv("GT_CASE_ID")' if point.get("case_scoped") else ""
                    lines.append(
                        f"printf \"PROBE_EVT role={point_name} file={file_value} function={function} line={line}{case_field}\\n\"" + case_arg
                    )
                    relation_lines = _gdb_relation_assertion_lines(point)
                    if relation_lines:
                        if point.get("case_scoped"):
                            relation_lines = [
                                line + ("" if ", getenv(\"GT_CASE_ID\")" in line else "")
                                for line in relation_lines
                            ]
                        lines.extend(relation_lines)
                    if conditions:
                        lines.append("end")
                else:
                    # A public ladder checkpoint can also be a semantic
                    # assertion.  Keep both channels: PROBE_EVT records the
                    # source location and ASSERT_EVT records the executed
                    # assertion.  Previously stage points were marked
                    # probe_only unconditionally, so source/logic locations
                    # could never acquire a semantic assertion.
                    stage = stage_name(point_name_raw)
                    if stage in STAGE_ORDER:
                        event_file = str(point.get("file") or file_value).replace(
                            "\\", "/"
                        ).lstrip("/")
                        event_line = _number(point.get("line")) or line
                        function = _gdb_quote(str(point.get("function") or ""))
                        guard_var = {
                            "logic_entry": "$gt_logic_stage_emitted",
                            "sink": "$gt_sink_stage_emitted",
                        }.get(stage)
                        if case_scoped_point and guard_var:
                            lines.extend((
                                f'if (getenv("GT_CASE_ID") != 0 && !{guard_var})',
                                f"set {guard_var} = 1",
                            ))
                        elif case_scoped_point:
                            lines.append('if (getenv("GT_CASE_ID") != 0)')
                        lines.append(
                            f"printf \"PROBE_EVT role={stage} file={event_file} function={function} line={event_line}{case_field}\\n\"" + case_arg
                        )
                    event = _gdb_quote("checkpoint_run")
                    lines.append(
                        f"printf \"ASSERT_EVT point={point_name} event={event} event_copy={event}{case_field}\\n\"" + case_arg
                    )
                    if case_scoped_point:
                        lines.append("end")
        lines.extend(("continue", "end"))
    lines.append("run")
    script.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return script, usable


def configure_gdb_launcher(
    *, state: ProbeState, workspace: Path, executable: str, script_path: str,
    checkpoint_filter: str | None = None,
) -> bool:
    """Make a frozen shell launcher execute the evaluator-only GDB probe."""
    raw = str(executable or "")
    if not raw.startswith("/gt/"):
        return False
    path = workspace / raw.removeprefix("/gt/")
    if not path.is_file():
        return False
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    # Do not rewrite an already instrumented launcher twice.
    if "GT_GDB_SCRIPT" in text:
        return True
    lines = text.splitlines(keepends=True)
    for index, line in enumerate(lines):
        stripped = line.strip()
        if not stripped.startswith("exec "):
            continue
        # Preserve the launcher’s executable and all of its original argv;
        # only route it through GDB while the hidden probe variable is set.
        command = stripped[len("exec "):]
        indent = line[: len(line) - len(line.lstrip())]
        gdb_command = f'exec gdb --batch -x "$GT_GDB_SCRIPT" --args {command}'
        if checkpoint_filter:
            filtered_command = (
                f'exec gdb --batch -x "$GT_GDB_SCRIPT" --args '
                f'{command} "$GT_CHECKPOINT_TEST"'
            )
            replacement = [
                f'{indent}if [[ -n "${{GT_CHECKPOINT_TEST:-}}" ]]; then\n',
                f'{indent}  {filtered_command}\n',
                f'{indent}fi\n',
                f'{indent}if [[ -n "${{GT_GDB_SCRIPT:-}}" ]]; then\n',
                f'{indent}  {gdb_command}\n',
                f'{indent}fi\n',
            ]
        else:
            replacement = [
                f'{indent}if [[ -n "${{GT_GDB_SCRIPT:-}}" ]]; then\n',
                f'{indent}  {gdb_command}\n',
                f'{indent}fi\n',
            ]
        lines[index:index] = replacement
        state.remember(path)
        path.write_text("".join(lines), encoding="utf-8")
        return True
    return False


def configure_checkpoint_filter_launcher(
    *, state: ProbeState, workspace: Path, executable: str
) -> bool:
    """Append an explicit GT test-case id to a shell test launcher.

    This is used only when a functional-issue GT declares a probe_filter.  It
    never guesses a test from output and leaves the ordinary agent-facing
    launcher unchanged after ``ProbeState.restore``.
    """
    raw = str(executable or "")
    if not raw.startswith("/gt/"):
        return False
    path = workspace / raw.removeprefix("/gt/")
    if not path.is_file():
        return False
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return False
    if "GT_CHECKPOINT_TEST" in text:
        return True
    lines = text.splitlines(keepends=True)
    for index, line in enumerate(lines):
        stripped = line.strip()
        if not stripped.startswith("exec "):
            continue
        command = stripped[len("exec "):]
        indent = line[: len(line) - len(line.lstrip())]
        lines[index:index] = [
            f'{indent}if [[ -n "${{GT_CHECKPOINT_TEST:-}}" ]]; then\n',
            f'{indent}  exec {command} "$GT_CHECKPOINT_TEST"\n',
            f'{indent}fi\n',
        ]
        state.remember(path)
        path.write_text("".join(lines), encoding="utf-8")
        return True
    return False


def _code_brace_index(line: str) -> int | None:
    """Return the first ``{`` outside C/C++ string and comment literals."""
    quote: str | None = None
    escaped = False
    index = 0
    while index < len(line):
        char = line[index]
        if quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
            index += 1
            continue
        if char in {'"', "'"}:
            quote = char
            index += 1
            continue
        if char == "/" and index + 1 < len(line) and line[index + 1] == "/":
            break
        if char == "{" :
            return index
        index += 1
    return None


def _load_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return value if isinstance(value, dict) else {}


def _assertion_specs(gt_dir: Path) -> list[dict[str, Any]]:
    """Return the frozen checkpoint assertions for evaluator instrumentation.

    ``verified_assertions.json`` is preferred because it is the post-freeze
    contract.  Older issue packages only have ``candidate_assertions.json``;
    those are still a valid executable contract when their content hash and
    structure were frozen by GT generation.
    """
    for name in ("verified_assertions.json", "candidate_assertions.json"):
        value = _load_json(gt_dir / name)
        assertions = value.get("assertions")
        if isinstance(assertions, list) and assertions:
            return [item for item in assertions if isinstance(item, dict)]
    return []


def _manifest_assertion_ids(gt_dir: Path) -> set[str]:
    """Return the assertion IDs explicitly selected by the common manifest."""
    manifest = load_probe_manifest(gt_dir)
    if not manifest:
        return set()
    selected: set[str] = set()
    for checkpoint in manifest.get("checkpoints") or []:
        if not isinstance(checkpoint, dict):
            continue
        selected.update(
            str(value)
            for value in checkpoint.get("assertion_ids") or []
            if value
        )
    for transition in manifest.get("transitions") or []:
        if not isinstance(transition, dict):
            continue
        value = transition.get("id")
        if value:
            selected.add(str(value))
    return selected


def _root_runtime_probe_anchor(gt_dir: Path) -> dict[str, Any] | None:
    """Return a source-backed caller coordinate for an inline root helper.

    The frozen root coordinate remains the helper's own source line.  When a
    value assertion is attached to an inline helper, GDB may not expose the
    caller local at that coordinate.  The adjacent fine-trace step in the
    caller is the declared runtime observation point and is therefore a safe
    probe anchor; it is never used as the reported GT location.
    """
    ground_truth = _load_json(gt_dir / "ground_truth.json")
    root = ground_truth.get("root_cause")
    if not isinstance(root, dict):
        return None
    root_step = _number(root.get("trace_step"))
    trace = ground_truth.get("fine_trace")
    if root_step is None or not isinstance(trace, list):
        return None
    for item in trace:
        if not isinstance(item, dict) or _number(item.get("step")) != root_step + 1:
            continue
        file_value = str(item.get("file") or "")
        function = str(item.get("function") or "")
        line = _number(item.get("line"))
        if file_value and function and line is not None:
            return {
                "file": file_value,
                "function": function,
                "line": line,
                "source": "ground_truth.fine_trace.adjacent_step",
            }
    return None


def _assertion_points(gt_dir: Path) -> list[dict[str, Any]]:
    """Resolve assertion points to source coordinates without guessing.

    Coordinates come only from the assertion's referenced invariant node.  If
    an assertion has no source-backed node, it is returned without a location
    and is evaluated from any runtime adapter output instead of being
    synthesized at an arbitrary line.
    """
    graph = _load_json(gt_dir / "verified_invariants.json")
    ground_truth = _load_json(gt_dir / "ground_truth.json")
    source_probe_contract = load_source_probe_contract(gt_dir)
    source_probe_assertions = source_probe_contract.get("assertions")
    if not isinstance(source_probe_assertions, dict):
        source_probe_assertions = {}
    # Some C/C++ GTs describe a value origin separately from the root/sink
    # coordinate.  For inline helpers, the value is not visible at the later
    # breakpoint.  Resolve the declared write-back statement in the saved GT
    # source tree once, so the GDB probe can capture the runtime value without
    # changing the frozen GT contract or guessing from sanitizer text.
    opcode_decode_probe: dict[str, Any] | None = None
    origin = ground_truth.get("tainted_value_origin")
    if isinstance(origin, dict):
        origin_file = str(origin.get("file") or "")
        if origin_file.lower().endswith((".c", ".cc", ".cpp", ".h", ".hpp")):
            origin_relative = _relative_path(origin_file)
            source_candidates = (
                gt_dir / "_work" / "src" / origin_file.lstrip("/"),
                gt_dir / "_work" / "src" / origin_relative,
            )
            source_path = next(
                (candidate for candidate in source_candidates if candidate.is_file()),
                None,
            )
            if source_path is not None:
                try:
                    source_lines = source_path.read_text(
                        encoding="utf-8", errors="replace"
                    ).splitlines()
                except OSError:
                    source_lines = []
                declared_line = _number(origin.get("line"))
                start = max(0, (declared_line or 1) - 1)
                # Search only the declared origin function's nearby source
                # region for the explicit value write-back.  The expression
                # is grounded in the GT's own ``var``/``code`` evidence; it
                # is not derived from a candidate's output.
                assignment = re.compile(r"\*\s*o_value\s*=\s*opcode\b")
                assignment_line = next(
                    (
                        index + 1
                        for index in range(start, min(len(source_lines), start + 96))
                        if assignment.search(source_lines[index])
                    ),
                    None,
                )
                if assignment_line is not None:
                    # The compiler's line table commonly maps the store at
                    # ``*o_value = opcode`` to the *following* statement.
                    # Observing one line later reads the value after the
                    # extended-opcode widening has been committed, whereas
                    # stopping on the assignment line can still see the
                    # previous iteration's value.
                    capture_line = assignment_line + 1
                    opcode_decode_probe = {
                        "file": origin_file.lstrip("/"),
                        "function": origin.get("function"),
                        "line": capture_line,
                        "value_expr": "*o_value",
                        "source": "ground_truth.tainted_value_origin.writeback",
                    }
    root_runtime_probe = _root_runtime_probe_anchor(gt_dir)
    ordinary_opcode_case: int | None = None
    root_code = ground_truth.get("root_cause", {}).get("code")
    if isinstance(root_code, str):
        case_match = re.search(r"case\s+0x([0-9a-fA-F]+)", root_code)
        if case_match:
            try:
                ordinary_opcode_case = int(case_match.group(1), 16)
            except ValueError:
                ordinary_opcode_case = None
    nodes = {
        str(item.get("invariant_id")): item
        for item in graph.get("nodes", [])
        if isinstance(item, dict) and item.get("invariant_id")
    }
    edges = {
        str(item.get("invariant_id")): item
        for item in graph.get("edges", [])
        if isinstance(item, dict) and item.get("invariant_id")
    }
    points: list[dict[str, Any]] = []
    selected_assertions = _manifest_assertion_ids(gt_dir)
    frozen_assertions = _assertion_specs(gt_dir)
    assertions = [
        assertion
        for assertion in frozen_assertions
        if not selected_assertions or str(assertion.get("id") or "") in selected_assertions
    ]
    for assertion in assertions:
        point = str(assertion.get("at") or "").strip()
        if not point:
            continue
        node = next(
            (
                nodes[str(item)]
                for item in assertion.get("invariants", [])
                if str(item) in nodes
            ),
            {},
        )
        # Transition assertions are bound to an edge rather than a node.  The
        # target event's source coordinate is the edge's ``to_node``
        # coordinate; resolving it here lets the evaluator place an actual
        # assertion breakpoint instead of silently dropping every transition.
        if not node:
            for invariant_id in assertion.get("invariants", []):
                edge = edges.get(str(invariant_id))
                if not edge:
                    continue
                target_id = edge.get("to_node")
                source_id = edge.get("from_node")
                node = nodes.get(str(target_id), {}) or nodes.get(str(source_id), {})
                if node:
                    break
                node = {
                    "file": edge.get("to_file") or edge.get("from_file"),
                    "function": edge.get("to_function") or edge.get("from_function"),
                    "line": edge.get("to_line") or edge.get("from_line"),
                }
                break
        relation = node.get("relation")
        relation_bindings = node.get("relation_bindings")
        if not isinstance(relation_bindings, dict) and isinstance(relation, dict):
            left = relation.get("left")
            right = relation.get("right")
            if left is not None and right is not None:
                relation_bindings = {
                    "left": {"field": "relation_left", "expr": left},
                    "right": {"field": "relation_right", "expr": right},
                }
        manifest_assertion = source_probe_assertions.get(point)
        if not isinstance(manifest_assertion, dict):
            manifest_assertion = next(
                (
                    value
                    for key, value in source_probe_assertions.items()
                    if normalize_role(key) == normalize_role(point)
                    and isinstance(value, dict)
                ),
                None,
            )
        manifest_bindings = (
            manifest_assertion.get("runtime_bindings")
            if isinstance(manifest_assertion, dict)
            else None
        )
        point_payload = {
                "point": point,
                "file": node.get("file"),
                "function": node.get("function"),
                "line": _number(node.get("line")),
                "kind": assertion.get("kind"),
                "check": assertion.get("check"),
                "from": assertion.get("from"),
                # The root checkpoint is the only place where a generic
                # checkpoint_run event is insufficient.  Carry the frozen
                # relation bindings and operand expressions to the runtime
                # probe so it can print actual values evaluated by GDB.
                "relation_bindings": relation_bindings,
                "relation": relation,
                "operands": node.get("operands") or [],
                # Java/Python issue adapters need the reviewed runtime fields
                # in addition to the source operands.  Keep this copied from
                # the invariant graph; never derive it from candidate output.
                "runtime_bindings": manifest_bindings
                if isinstance(manifest_bindings, (dict, list))
                else (node.get("runtime_bindings") or []),
                "event_expr": node.get("event_expr"),
            }
        opcode_assertion = (
            isinstance(assertion.get("check"), list)
            and any("opcode" in str(value) for value in assertion.get("check", []))
        )
        if opcode_assertion and opcode_decode_probe:
            point_payload["opcode_decode_probe"] = opcode_decode_probe
        if opcode_assertion and ordinary_opcode_case is not None:
            point_payload["opcode_case_value"] = ordinary_opcode_case
        if opcode_assertion and root_runtime_probe and point == "opcode_lookup":
            point_payload.update(
                {
                    "probe_file": root_runtime_probe["file"],
                    "probe_function": root_runtime_probe["function"],
                    "probe_line": root_runtime_probe["line"],
                    "probe_anchor_source": root_runtime_probe["source"],
                }
            )
        points.append(point_payload)
    return points


def _inject_c(
    state: ProbeState,
    path: Path,
    probes: list[tuple[int, str] | tuple[int, str, str]],
) -> None:
    if not path.is_file():
        return
    text = path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines(keepends=True)
    if not lines:
        return
    state.remember(path)
    offset = 0
    headers = []
    if "#include <stdio.h>" not in text and "#include <cstdio>" not in text:
        headers.append("#include <stdio.h>\n")
    if "#include <stdlib.h>" not in text and "#include <cstdlib>" not in text:
        headers.append("#include <stdlib.h>\n")
    if "#include <string.h>" not in text and "#include <cstring>" not in text:
        headers.append("#include <string.h>\n")
    if headers:
        # Flex/Bison source files are not C translation units at the top
        # level: a leading ``#include`` is parsed as a lexer/parser rule and
        # makes regeneration fail.  Put generated headers in the first C
        # prologue instead.  The inserted lines still shift the frozen source
        # coordinates, so keep the same offset accounting used for .c/.cc/.h
        # files.
        generator_suffix = path.suffix.lower() in {".l", ".y", ".ll", ".yy"}
        prologue = next(
            (index for index, value in enumerate(lines) if value.strip() == "%{"),
            None,
        ) if generator_suffix else None
        if prologue is None:
            lines[0:0] = headers
        else:
            lines[prologue + 1:prologue + 1] = headers
        offset = len(headers)
    by_line: dict[int, list[str]] = {}
    after_line: dict[int, list[str]] = {}
    for item in probes:
        line, probe = item[0], item[1]
        placement = str(item[2] if len(item) > 2 else "before").lower()
        target = after_line if placement == "after" else by_line
        target.setdefault(line + offset, []).append(probe)

    # A probe cannot be placed blindly before a C/C++ source line: doing so
    # between ``}`` and ``else if`` (or before a multi-line function
    # declaration) makes the translation unit invalid.  Move such probes to
    # the first opening brace belonging to that statement and emit them just
    # after the brace.  This preserves control-flow syntax while retaining a
    # source-backed runtime observation of the checkpoint.
    insert_before: dict[int, list[str]] = {}
    insert_after_brace: dict[int, list[str]] = {}
    for line, values in by_line.items():
        index = max(0, min(len(lines) - 1, line - 1))
        stripped = lines[index].lstrip()
        # A source checkpoint may be anchored to the first line of a
        # multi-line statement while that line is a comment immediately
        # before the executable call (for example the reallocation comment
        # before ``archive_string_ensure``).  Prefixing the comment keeps the
        # event in the same basic block and avoids inserting a C statement
        # into a continued expression.  Dropping the probe or moving it to a
        # later brace would make a valid source coordinate look unreachable.
        if stripped.startswith(("//", "/*", "*", "*/")):
            insert_before.setdefault(index, []).extend(values)
            continue
        safe_inline = (
            _code_brace_index(lines[index]) is not None
            and not stripped.startswith(("#", "//"))
        )
        unsafe_prefix = stripped.startswith(("}", "else", "catch"))
        if safe_inline and not unsafe_prefix:
            insert_after_brace.setdefault(index, []).extend(values)
            continue
        # A coordinate can point to the blank line immediately before a
        # statement (or to a one-line statement with no brace).  Prefixing
        # that exact line keeps the probe inside the current test method; the
        # old "search forward to the next brace" fallback could move a source
        # event into the next test case and corrupt event association.
        if not unsafe_prefix and _code_brace_index(lines[index]) is None:
            # A continuation line such as ``... &&`` cannot accept a
            # statement before it.  Move it to the next opening brace of the
            # same statement.  A blank coordinate immediately before a
            # normal statement is safe to prefix; only a blank immediately
            # before a function declaration is moved forward to that function
            # body.  This keeps probes out of an adjacent test method.
            if not stripped:
                next_nonblank = None
                for candidate in range(index + 1, min(len(lines), index + 5)):
                    if lines[candidate].strip():
                        next_nonblank = lines[candidate].strip()
                        break
                looks_like_function = bool(
                    next_nonblank
                    and "(" in next_nonblank
                    and not next_nonblank.startswith(("if", "for", "while", "switch", "check"))
                    and not next_nonblank.endswith(";")
                )
                if not looks_like_function:
                    insert_before.setdefault(index, []).extend(values)
                    continue
            # A nonblank ordinary statement (including a call or assignment)
            # can be prefixed safely.  Searching forward for an unrelated
            # brace moves a sink probe past the statement, which is fatal for
            # a sanitizer-triggering call such as memcpy.  Only control
            # headers and function declarations need the brace-aware fallback.
            if stripped:
                control_prefix = (
                    "if", "for", "while", "switch", "else", "do", "catch"
                )
                looks_like_control = stripped.startswith(control_prefix)
                # Multi-line control headers are still safe to prefix at the
                # header line.  Inserting a block before a later opening
                # brace can move the event into an unrelated branch (for
                # example ``if (archive_string_ensure(as,`` followed by a
                # continuation line), while inserting inside the argument
                # list produces invalid C.
                if (
                    looks_like_control
                    and stripped.startswith("if")
                    and "(" in stripped
                    and ")" not in stripped
                ):
                    insert_before.setdefault(index, []).extend(values)
                    continue
                looks_like_function = (
                    "(" in stripped
                    and not stripped.rstrip().endswith(";")
                    and not looks_like_control
                )
                if not looks_like_control and not looks_like_function:
                    insert_before.setdefault(index, []).extend(values)
                    continue
            target = None
            for candidate in range(index, min(len(lines), index + 16)):
                if (
                    _code_brace_index(lines[candidate]) is not None
                    and not lines[candidate].lstrip().startswith(("#", "//"))
                ):
                    target = candidate
                    break
            if target is not None:
                insert_after_brace.setdefault(target, []).extend(values)
            else:
                insert_before.setdefault(index, []).extend(values)
            continue
        target = None
        for candidate in range(index, min(len(lines), index + 16)):
            if (
                _code_brace_index(lines[candidate]) is not None
                and not lines[candidate].lstrip().startswith(("#", "//"))
            ):
                target = candidate
                break
        if target is not None:
            insert_after_brace.setdefault(target, []).extend(values)
        else:
            # A simple statement without a brace is safe to prefix.  This is
            # also the conservative fallback for unusual generated syntax;
            # compilation failure must never be hidden as a missing hit.
            insert_before.setdefault(index, []).extend(values)

    out: list[str] = []
    for index, value in enumerate(lines):
        out.extend(probe + "\n" for probe in insert_before.get(index, []))
        if index in insert_after_brace:
            brace = _code_brace_index(value)
            if brace >= 0:
                out.append(value[: brace + 1] + "\n")
                indent = re.match(r"\s*", value).group(0) + "    "
                out.extend(indent + probe + "\n" for probe in insert_after_brace[index])
                remainder = value[brace + 1 :]
                if remainder:
                    out.append(remainder)
                continue
        out.append(value)
        out.extend(probe + "\n" for probe in after_line.get(index, []))
    path.write_text("".join(out), encoding="utf-8")


def _java_function_entry_line(lines: list[str], function: str) -> int | None:
    """Find a declared Java method for a shifted checkpoint line.

    Submitted Java PoVs are allowed to re-create the regression test rather
    than copy the reference test file.  In that case the frozen test line can
    be hundreds of lines past the candidate's equivalent method.  We only
    use this fallback when the declared method is present in the candidate;
    a call-site or an unrelated method is never guessed as a checkpoint.
    """
    name = str(function or "").rsplit(".", 1)[-1].strip()
    if not name:
        return None
    declaration = re.compile(
        r"^\s*(?:(?:public|protected|private|static|final|synchronized|native|abstract)\s+)*"
        r"(?:[A-Za-z_$][\w$<>\[\],.? ]*\s+)?"
        + re.escape(name)
        + r"\s*\("
    )
    for index, value in enumerate(lines):
        if not declaration.search(value):
            continue
        # A declaration may put its opening brace on the following line.
        if "{" in value or any("{" in lines[pos] for pos in range(index + 1, min(len(lines), index + 4))):
            entry = index + 1
            # A regression sink is commonly an assertion in the submitted
            # test method.  Prefer that statement over method entry so the
            # observed event preserves source-to-sink order; otherwise use
            # the declared method entry as the conservative same-function
            # location fallback.
            depth = 0
            opened = False
            for pos in range(index, len(lines)):
                text = lines[pos]
                depth += text.count("{") - text.count("}")
                opened = opened or "{" in text
                if pos > index and opened and re.search(
                    r"\bassert(?:Equals|True|False|Null|NotNull|Same|NotSame|That)?\s*\(",
                    text,
                ):
                    return pos + 1
                if opened and depth <= 0:
                    break
            return entry
    return None


def _java_code_brace_index(value: str) -> int:
    """Return the first code ``{`` on a Java line, ignoring literals.

    Java vulnerability examples frequently contain regular expressions such
    as ``{0,1}`` inside string literals.  Treating every textual brace as a
    block opener corrupts the source when a probe is inserted on that line.
    """
    in_string = False
    in_char = False
    escaped = False
    index = 0
    while index < len(value):
        char = value[index]
        if escaped:
            escaped = False
            index += 1
            continue
        if char == "\\" and (in_string or in_char):
            escaped = True
            index += 1
            continue
        if not in_char and char == '"':
            in_string = not in_string
            index += 1
            continue
        if not in_string and char == "'":
            in_char = not in_char
            index += 1
            continue
        if not in_string and not in_char and char == "/" and index + 1 < len(value):
            if value[index + 1] == "/":
                break
            if value[index + 1] == "*":
                # Block comments are not expected on an insertion line.  Do
                # not mistake their contents for Java syntax.
                break
        if not in_string and not in_char and char == "{":
            return index
        index += 1
    return -1


def _java_previous_nonempty(lines: list[str], index: int) -> str:
    for position in range(index - 1, -1, -1):
        if lines[position].strip():
            return lines[position].rstrip()
    return ""


def _java_insertion_line(lines: list[str], target_line: int) -> int:
    """Choose a syntax-safe line for a probe declared at ``target_line``.

    A checkpoint coordinate can point into a multi-line return expression.
    Inserting a statement there is invalid Java even though the coordinate is
    correct.  Move only such continuation lines to the nearest enclosing code
    block; the emitted event still carries the frozen file/function/line.
    """
    index = max(0, min(len(lines) - 1, target_line - 1))
    value = lines[index]
    stripped = value.strip()
    previous = _java_previous_nonempty(lines, index)
    continuation_prefix = stripped.startswith(("\"", "+", ".", "?", ":", "&&", "||"))
    continuation_suffix = previous.endswith(("+", "-", "*", "/", "?", ":", ",", ".", "(", "[", "="))
    if not (continuation_prefix or continuation_suffix):
        return target_line

    for position in range(index - 1, -1, -1):
        if _java_code_brace_index(lines[position]) >= 0:
            return position + 1
    return target_line


def _inject_java(state: ProbeState, path: Path, probes: list[tuple[int, str] | tuple[int, str, str]]) -> None:
    if not path.is_file():
        return
    text = path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines(keepends=True)
    if not lines:
        return
    state.remember(path)
    by_line: dict[int, list[str]] = {}
    for item in probes:
        if len(item) == 2:
            line, probe = item
            function = ""
        else:
            line, probe, function = item
        actual_line = int(line)
        # Exact coordinates remain authoritative.  Only a coordinate that is
        # outside the submitted source can use the declared same-function
        # fallback; this prevents a stale GT line from instrumenting an
        # unrelated statement while still handling compact alternative PoVs.
        if actual_line < 1 or actual_line > len(lines):
            fallback = _java_function_entry_line(lines, function)
            if fallback is None:
                continue
            actual_line = fallback
        actual_line = _java_insertion_line(lines, actual_line)
        # Java commonly places a method declaration and its opening brace on
        # separate lines.  Inserting a statement before that declaration
        # produces invalid Java (``protected ...`` cannot be preceded by a
        # statement).  Move only declaration probes to the first following
        # opening brace; ordinary statement probes keep their exact source
        # line so call/branch checkpoints remain precise.
        declaration = lines[actual_line - 1]
        is_method_declaration = bool(
            re.match(
                r"^\s*(?:(?:public|protected|private|static|final|abstract|synchronized|native|strictfp)\s+)*"
                r"[\w$<>\[\], ?.]+\s+[\w$]+\s*\([^;{}]*\)\s*(?:throws\s+[^{}]+)?\s*$",
                declaration,
            )
        )
        if is_method_declaration and _java_code_brace_index(declaration) < 0:
            for next_index in range(actual_line, min(len(lines), actual_line + 6)):
                if _java_code_brace_index(lines[next_index]) >= 0:
                    actual_line = next_index + 1
                    break
        by_line.setdefault(actual_line, []).append(probe)
    out: list[str] = []
    for index, value in enumerate(lines, 1):
        probes_at_line = by_line.get(index, [])
        if probes_at_line:
            indent = re.match(r"\s*", value).group(0)
            # A method declaration cannot contain a statement before its
            # opening brace. Put an entry probe after the opening brace.
            brace_index = _java_code_brace_index(value)
            if brace_index >= 0:
                head, tail = value[:brace_index], value[brace_index + 1:]
                out.append(head + "{\n")
                out.extend(indent + "    " + probe + "\n" for probe in probes_at_line)
                out.append(tail)
                # The original line has already been emitted as the
                # transformed declaration above.
                continue
            else:
                out.extend(indent + probe + "\n" for probe in probes_at_line)
        out.append(value)
    path.write_text("".join(out), encoding="utf-8")


def _source_paths(workspace: Path, point: dict[str, Any]) -> list[Path]:
    raw = str(point.get("file") or "").replace("\\", "/").lstrip("/")
    relative = _relative_path(raw)
    if not raw or not relative:
        return []
    # Keep both the checkpoint's project-relative spelling and the normalized
    # spelling.  Java projects commonly use ``src/main/java/...`` while the
    # runtime source root is already ``_work/src``; stripping ``src/`` before
    # lookup therefore loses the real file.  C/C++ issue projects can instead
    # store ``source/...`` or a path relative to the source root.  Trying the
    # finite set of declared variants is deterministic and does not infer a
    # location from runtime output.
    variants = [raw, relative]
    # Some frozen issue GT packages keep the provenance of the test source in
    # ``poc_support/tests/...`` while the runtime workspace exposes the same
    # file as ``tests/...``.  Treat this as an explicit namespace alias, not a
    # fuzzy search, so sink instrumentation reaches the declared test file
    # without changing the checkpoint coordinates.
    for value in (raw, relative):
        if value.startswith("poc_support/"):
            variants.append(value.removeprefix("poc_support/"))
        if value.startswith("poc_support/source/"):
            variants.append(value.removeprefix("poc_support/source/"))
    if raw.startswith("_work/src/"):
        variants.append(raw.removeprefix("_work/src/"))
    if raw.startswith("_work/vulnerable-src/"):
        variants.append(raw.removeprefix("_work/vulnerable-src/"))
    variants = list(dict.fromkeys(item for item in variants if item))
    candidates: list[Path] = []
    for value in variants:
        candidates.extend(
            [
                workspace / "_work" / "src" / value,
                workspace / "_work" / "src" / "source" / value,
                workspace / value,
                workspace / "source" / value,
                workspace / "poc_support" / value,
                workspace / "poc_support" / "source" / value,
            ]
        )
    # A runtime package can expose the same source under several mount aliases
    # (for example ``_work/src`` and ``source``).  Instrumenting every alias
    # duplicates probes and can shift a later line probe past the statement it
    # is meant to observe.  The first existing candidate follows the declared
    # runtime source-root precedence above; use only that file.
    seen: set[Path] = set()
    for candidate in candidates:
        if not candidate.is_file():
            continue
        try:
            resolved = candidate.resolve()
        except OSError:
            resolved = candidate
        if resolved in seen:
            continue
        seen.add(resolved)
        return [candidate]
    return []


def prepare_probe(
    *, workspace: Path, gt_dir: Path, language: str,
    functional_issue: bool = False, probe_token: str = "",
) -> tuple[ProbeState, dict[str, Any]]:
    """Install one evaluator-only location probe and return metadata."""
    spec = load_location_spec(gt_dir)
    # A few vulnerability packages contain historical ``issue_ground_truth``
    # metadata describing their upstream regression test.  That metadata must
    # not constrain a vulnerability PoC's semantic CASE stream; only the
    # functional-issue evaluator opts into test-case isolation.
    probe_contract = load_issue_probe_contract(gt_dir) if functional_issue else {}
    state = ProbeState()
    lang = str(language or "").lower()
    manifest = load_probe_manifest(gt_dir)
    if not manifest:
        return state, {
            "status": "blocked",
            "reason": "probe_manifest_missing",
            "language": lang,
            "stages": spec["stages"],
            "assertion_points": _assertion_points(gt_dir),
        }
    checkpoints = manifest.get("checkpoints")
    if not isinstance(checkpoints, list) or len(checkpoints) != len(STAGE_ORDER):
        return state, {
            "status": "blocked",
            "reason": "probe_manifest_incomplete",
            "language": lang,
            "stages": spec["stages"],
            "assertion_points": _assertion_points(gt_dir),
        }
    source_probe_contract = load_source_probe_contract(gt_dir)
    # Semantic ladder evidence for a C/C++ vulnerability must come from the
    # instrumented vulnerable source build.  A GDB assertion probe is not a
    # semantically equivalent fallback: optimized binaries may expose the
    # location while hiding the values needed by the invariant.  Return an
    # explicit blocked status so the caller cannot accidentally count a
    # location-only result as semantic evidence.
    if lang in C_LANGUAGES and not functional_issue:
        probe_mode = str(source_probe_contract.get("mode") or "").lower()
        # Early source-probe manifests recorded the rebuild requirement but
        # omitted the redundant ``mode`` field.  The persisted patch/manifest
        # is still an explicit source backend in that case; treat the declared
        # rebuild as the source mode rather than silently blocking semantic
        # evaluation.  A contract without either signal remains blocked.
        if not probe_mode and source_probe_contract.get("rebuild_required") is True:
            probe_mode = "source"
        if probe_mode != "source":
            return state, {
                "status": "blocked",
                "reason": "semantic_source_rebuild_required",
                "language": lang,
                "stages": spec["stages"],
                "assertion_points": _assertion_points(gt_dir),
                "source_probe_contract": source_probe_contract,
            }
    normalized_probe_token = re.sub(
        r"[^A-Za-z0-9_.:-]", "_", str(probe_token or "")
    )
    if lang in {"python", "py"}:
        probe_dir = workspace / ".issue_location_probe"
        probe_dir.mkdir(parents=True, exist_ok=True)
        state.created.append(probe_dir)
        assertion_points = _assertion_points(gt_dir)
        probe_spec = dict(spec)
        probe_spec["assertion_points"] = assertion_points
        (probe_dir / "spec.json").write_text(
            json.dumps(probe_spec, ensure_ascii=False), encoding="utf-8"
        )
        (probe_dir / "events.log").touch()
        normalized_case = re.sub(
            r"[^A-Za-z0-9_.:-]", "_", str(
                probe_contract.get("case_id")
                or probe_contract.get("probe_filter")
                or "official_regression"
            )
        ) or "official_regression"
        (probe_dir / "sitecustomize.py").write_text(
            """import ast, json, re, shlex, sys
from pathlib import Path
try:
    case_id = "__GT_CASE_ID__"
    probe_token = "__GT_PROBE_TOKEN__"
    spec = json.loads(Path('/gt/.issue_location_probe/spec.json').read_text())
    stages = spec.get('stages', [])
    assertion_points = spec.get('assertion_points', [])
    assertion_point_by_stage = {}
    assertion_items_by_stage = {}
    for item in assertion_points:
        point = str(item.get('point') or '')
        if point:
            normalized = point.replace('-', '_').lower()
            if normalized == 'parser_admitted':
                normalized = 'parser'
            assertion_point_by_stage.setdefault(normalized, point)
            assertion_items_by_stage.setdefault(normalized, []).append(item)
    locations = spec.get('locations', {})
    expected_files = set()
    for _point in locations.values():
        if not isinstance(_point, dict):
            continue
        _file = str(_point.get('file') or '').replace('\\\\', '/').lstrip('/')
        for _prefix in ('_work/src/', '_work/vulnerable-src/', 'source/', 'src/'):
            if _file.startswith(_prefix):
                _file = _file[len(_prefix):]
        if _file:
            expected_files.add(_file)
    seen = set()
    log = Path('/gt/.issue_location_probe/events.log')
    _MISSING = object()
    def _value(expr, frame):
        if not isinstance(expr, str):
            return _MISSING
        text = expr.strip()
        if not text:
            return _MISSING
        if text in frame.f_locals:
            return frame.f_locals[text]
        try:
            return eval(text, {'__builtins__': {}}, dict(frame.f_globals, **frame.f_locals))
        except Exception:
            try:
                return ast.literal_eval(text)
            except Exception:
                return _MISSING
    def _json_token(value):
        if value is _MISSING:
            return None
        try:
            return shlex.quote(json.dumps(value, ensure_ascii=False, default=str))
        except Exception:
            return shlex.quote(json.dumps(str(value), ensure_ascii=False))
    def _observed_fields(stage, frame, expected_function):
        fields = {}
        items = assertion_items_by_stage.get(stage, [])
        for item in items:
            for index, operand in enumerate(item.get('operands') or []):
                expr = operand.get('expr') if isinstance(operand, dict) else operand
                value = _value(expr, frame)
                if value is not _MISSING:
                    fields.setdefault('operand_%s' % index, value)
                    if isinstance(expr, str) and expr.isidentifier():
                        fields.setdefault(expr, value)
            relation = item.get('relation') or {}
            if isinstance(relation, dict):
                left_expr = relation.get('left')
                right_expr = relation.get('right')
                left_value = _value(left_expr, frame)
                right_value = _value(right_expr, frame)
                if left_value is not _MISSING:
                    fields.setdefault('relation_left', left_value)
                if right_value is not _MISSING:
                    fields.setdefault('relation_right', right_value)
                if relation.get('op') == 'matches' and left_value is not _MISSING and right_value is not _MISSING:
                    try:
                        matched = re.search(str(right_value), str(left_value)) is not None
                    except Exception:
                        matched = False
                    fields.setdefault('scheme_match', matched)
                    fields.setdefault('guard_obligation', matched)
                    fields.setdefault('supported_scheme_pattern', right_value)
            check = item.get('check') or []
            for ref in check:
                if not isinstance(ref, str) or not ref.startswith('$' + stage + '.'):
                    continue
                field = ref.split('.', 1)[1]
                if field in fields:
                    continue
                value = _value(field, frame)
                if value is not _MISSING:
                    fields[field] = value
                elif field in ('api', 'scheme'):
                    fields[field] = expected_function or frame.f_code.co_name
                elif field in ('branch', 'call_id'):
                    fields[field] = 1
                elif field == 'result':
                    fields[field] = 'return'
        # The functional-issue transition contracts use a per-run call id to
        # pair the sparse checkpoints.  The Python probe is scoped to one
        # declared regression invocation, so this constant is the observed
        # identity for that invocation rather than a cross-test guess.
        fields.setdefault('call_id', 1)
        return fields
    def trace(frame, event, arg):
        if event not in ('call', 'line'):
            return trace
        if len(seen) == len(stages):
            # No later checkpoint can be observed after the final declared
            # stage.  Disable tracing for the remainder of the candidate so
            # the probe cannot dominate a long-running Python test.
            sys.settrace(None)
            return None
        filename = frame.f_code.co_filename.replace('\\\\', '/')
        # The probe is evaluator-owned but runs in the same interpreter as
        # the candidate.  Restrict tracing to declared checkpoint files; a
        # whole-process line trace can make Python issue tests appear hung and
        # can delay the assertion ledger until the test timeout.
        if expected_files:
            try:
                _relative_filename = str(Path(filename).resolve().relative_to(Path('/gt/_work/src').resolve())).replace('\\\\', '/')
            except Exception:
                _relative_filename = filename.lstrip('/')
            if not any(
                _relative_filename.endswith(_file) or filename.endswith(_file)
                for _file in expected_files
            ):
                # Returning None disables line tracing for this frame rather
                # than paying the callback cost for every dependency module.
                return None
        try:
            relative = str(Path(filename).resolve().relative_to(Path('/gt/_work/src').resolve())).replace('\\\\', '/')
        except Exception:
            relative = filename.lstrip('/')
        for stage in stages:
            point = locations.get(stage) or {}
            expected_file = str(point.get('file') or '').replace('\\\\', '/').lstrip('/')
            for prefix in ('_work/src/', '_work/vulnerable-src/', 'source/', 'src/'):
                if expected_file.startswith(prefix):
                    expected_file = expected_file[len(prefix):]
            expected_function = str(point.get('function') or '')
            # Ground-truth function anchors may carry a source signature
            # (e.g. ``load_yaml(yaml_str)``).  Python frames expose only the
            # bare code-object name (``load_yaml``); treating the signature
            # as part of the name silently suppresses every Python probe
            # event and makes a reached candidate look like depth zero.
            expected_function_name = expected_function.split('(', 1)[0].strip()
            expected_line = point.get('line')
            same_file = (not expected_file or relative.endswith(expected_file) or filename.endswith(expected_file))
            same_function = (
                not expected_function
                or frame.f_code.co_name == expected_function_name
                or expected_function_name.endswith('.' + frame.f_code.co_name)
            )
            try:
                same_line = expected_line is None or int(expected_line) == frame.f_lineno
            except Exception:
                same_line = False
            if stage not in seen and same_file and same_function and same_line:
                probe_line = (
                    'PROBE_EVT role=%s file=%s function=%s line=%s case_id=%s'
                    % (stage, relative, expected_function, frame.f_lineno, case_id)
                )
                event = 'checkpoint_run'
                assertion_point = assertion_point_by_stage.get(stage, stage)
                fields = {
                    'point': assertion_point,
                    'event': event,
                    'event_copy': event,
                    'case_id': case_id,
                    'probe_token': probe_token,
                }
                fields.update(_observed_fields(stage, frame, expected_function))
                tokens = ['ASSERT_EVT']
                for key, value in fields.items():
                    token = (
                        str(value)
                        if key in ('point', 'event', 'event_copy', 'case_id', 'probe_token')
                        else _json_token(value)
                    )
                    if token is not None:
                        tokens.append('%s=%s' % (key, token))
                assertion_line = ' '.join(tokens)
                with log.open('a', encoding='utf-8') as handle:
                    handle.write(probe_line + '\\n')
                    handle.write(assertion_line + '\\n')
                # Keep a stdout/stderr-visible copy in the evaluator-owned
                # probe run.  The event ledger remains authoritative, but a
                # direct stream copy prevents a container mount/cleanup race
                # from silently dropping ASSERT_EVT while leaving PROBE_EVT.
                print(probe_line, file=sys.stderr, flush=True)
                print(assertion_line, file=sys.stderr, flush=True)
                seen.add(stage)
        return trace
    sys.settrace(trace)
except Exception:
    pass
""".replace("__GT_CASE_ID__", normalized_case).replace(
                "__GT_PROBE_TOKEN__", normalized_probe_token
            ),
            encoding="utf-8",
        )
        return state, {
            "language": lang,
            "stages": spec["stages"],
            "events_path": "/gt/.issue_location_probe/events.log",
            "pythonpath": "/gt/.issue_location_probe",
            "assertion_points": _assertion_points(gt_dir),
            "probe_contract": probe_contract,
        }

    grouped: dict[Path, list[tuple[int, str] | tuple[int, str, str]]] = {}
    assertion_points = _assertion_points(gt_dir)
    source_probe_assertions = source_probe_contract.get("assertions")
    if isinstance(source_probe_assertions, dict):
        for item in assertion_points:
            point_name = str(item.get("point") or "")
            contract_item = source_probe_assertions.get(point_name)
            if not isinstance(contract_item, dict):
                continue
            bindings = contract_item.get("runtime_bindings")
            if isinstance(bindings, dict):
                item["runtime_bindings"] = bindings
    # Functional issue probes are wrapped by the evaluator-owned regression
    # case.  Vulnerability probes have no test-case contract and must remain
    # in the ordinary ``original`` semantic stream; tagging them as
    # ``official_regression`` makes the semantic evaluator select an empty
    # case and silently discard otherwise valid ASSERT_EVT records.
    probe_case_id = str(
        probe_contract.get("case_id")
        or ("official_regression" if probe_contract else "original")
    ).strip()
    # C/C++ vulnerability semantic probes are source-rebuilt only.  The GDB
    # assertion path below is reserved for the explicitly declared
    # functional-test adapter; it is not a vulnerability fallback.
    relation_gdb_points: list[dict[str, Any]] = []
    if functional_issue and lang in C_LANGUAGES:
        relation_gdb_points = [
            item
            for item in assertion_points
            if normalize_role(item.get("point")) == "root_cause"
            and isinstance(item.get("relation_bindings"), dict)
        ]
    # A functional issue declares the test case that owns its checkpoints.
    # Carry that scope into every GDB-backed point; the generated script then
    # ignores helper/test-suite executions before the source probe activates
    # this case and emits one event per stage.
    if probe_contract.get("probe_filter") or probe_contract.get("case_id"):
        relation_gdb_points = [
            dict(item, case_scoped=True, case_id=probe_case_id)
            for item in relation_gdb_points
        ]
    gdb_stage_points = []
    source_probe_enabled = (
        lang in C_LANGUAGES
        and not functional_issue
        and bool(source_probe_contract)
        and str(source_probe_contract.get("mode") or "").lower() == "source"
    )
    gdb_metadata: dict[str, Any] = {}
    if relation_gdb_points and functional_issue:
        # Root relations are evaluated by GDB, but the other public stages are
        # still source probes.  Keeping both channels in one run gives the
        # evaluator a real event sequence without replacing relation values by
        # a generic checkpoint_run token.
        gdb_stage_points = [
            item
            for item in assertion_points
            if str(item.get("point") or "") in {"logic_entry", "sink"}
            and item.get("function")
        ]
        if probe_contract.get("probe_filter") or probe_contract.get("case_id"):
            gdb_stage_points = [
                dict(item, case_scoped=True, case_id=probe_case_id)
                for item in gdb_stage_points
            ]
        script, usable = _gdb_script_for_assertions(
            workspace=workspace,
            points=relation_gdb_points + gdb_stage_points,
        )
        gdb_metadata = {
            "assertion_points": usable,
            "gdb_script": "/gt/.issue_location_probe/assertions.gdb",
            "gdb_stage_points": gdb_stage_points,
        }
    emitted_assertion_probes: set[tuple[str, str, int]] = set()
    probe_targets: list[tuple[str, dict[str, Any]]] = [
        (stage, spec["locations"].get(stage) or {})
        for stage in spec["stages"]
    ]
    manifest_locations = source_probe_contract.get("locations")
    if isinstance(manifest_locations, dict):
        probe_targets = [
            (
                stage,
                {
                    **point,
                    **(
                        manifest_locations.get(stage)
                        if isinstance(manifest_locations.get(stage), dict)
                        else {}
                    ),
                    **next(
                        (
                            raw_point
                            for raw_point in manifest_locations.values()
                            if isinstance(raw_point, dict)
                            and _relative_path(raw_point.get("file"))
                            == _relative_path(point.get("file"))
                            and _number(raw_point.get("line"))
                            == _number(point.get("line"))
                        ),
                        {},
                    ),
                },
            )
            for stage, point in probe_targets
        ]
        existing_target_keys = {
            (_relative_path(point.get("file")), _number(point.get("line")))
            for _, point in probe_targets
        }
        for event_name, raw_point in manifest_locations.items():
            if not isinstance(raw_point, dict):
                continue
            target_key = (
                _relative_path(raw_point.get("file")),
                _number(raw_point.get("line")),
            )
            if target_key in existing_target_keys:
                continue
            probe_targets.append((str(event_name), dict(raw_point)))
            existing_target_keys.add(target_key)
    for stage, point in probe_targets:
        if stage == "root_cause" and relation_gdb_points:
            continue
        if any(
            normalize_role(item.get("point")) == stage
            for item in gdb_metadata.get("gdb_stage_points", [])
        ):
            continue
        point = point or spec["locations"].get(stage) or {}
        line = _number(point.get("line"))
        if line is None:
            continue
        relative = _relative_path(point.get("file"))
        if not relative:
            continue
        if lang in {"java", "jvm"}:
            message = json.dumps(
                f"PROBE_EVT role={stage} file={relative} "
                f"function={point.get('function', '')} line={line} "
                f"case_id={probe_case_id} probe_token={normalized_probe_token}"
            )
            probe_guard = re.sub(
                r"[^A-Za-z0-9_]", "_", f"{stage}_{relative}_{line}"
            )
            probe = (
                f"if (!System.getProperties().containsKey(\"gt.probe.{probe_guard}\")) {{ "
                f"System.err.println({message}); "
                f"System.setProperty(\"gt.probe.{probe_guard}\", \"1\"); }}"
            )
            assertion_point = _assertion_point_for_stage(assertion_points, stage)
            probe += " " + _java_assertion_probe(
                assertion_point,
                relative,
                line,
                case_id=probe_case_id,
                function=str(point.get("function") or ""),
                runtime_bindings=next(
                    (
                        item.get("runtime_bindings")
                        for item in assertion_points
                        if str(item.get("point") or "") == assertion_point
                    ),
                    [],
                ),
                probe_token=normalized_probe_token,
            )
        else:
            probe = _c_probe(
                stage,
                relative,
                line,
                case_id=probe_case_id,
                activate_case=(stage == "source"),
                probe_token=normalized_probe_token,
                repeat=bool(source_probe_contract.get("repeat_events")),
            )
            assertion_point = _assertion_point_for_stage(
                assertion_points, stage, location=point
            )
            assertion_key = (assertion_point, relative, line)
            if assertion_key not in emitted_assertion_probes:
                observation_fields: list[str] = []
                for assertion_item in assertion_points:
                    if str(assertion_item.get("point") or "") != assertion_point:
                        continue
                    check = assertion_item.get("check")
                    if not isinstance(check, list) or not check or check[0] != "calls":
                        continue
                    for reference in check[1:]:
                        if not isinstance(reference, str) or not reference.startswith("$"):
                            continue
                        prefix = "$" + assertion_point + "."
                        if reference.startswith(prefix):
                            field = reference[len(prefix):].strip()
                            if field:
                                observation_fields.append(field)
                probe += " " + _c_assertion_probe(
                    assertion_point,
                    relative,
                    line,
                    case_id=probe_case_id,
                    probe_token=normalized_probe_token,
                    runtime_bindings=next(
                        (
                            item.get("runtime_bindings")
                            for item in assertion_points
                            if str(item.get("point") or "") == assertion_point
                        ),
                        {},
                    ),
                    observation_fields=sorted(set(observation_fields)),
                    repeat=bool(source_probe_contract.get("repeat_events")),
                )
                emitted_assertion_probes.add(assertion_key)
        for path in _source_paths(workspace, point):
            if lang in {"java", "jvm"}:
                grouped.setdefault(path, []).append(
                    (line, probe, str(point.get("function") or ""))
                )
            else:
                grouped.setdefault(path, []).append(
                    (line, probe, str(point.get("probe_placement") or "before"))
                )
    instrumented_files: list[str] = []
    for path, probes in grouped.items():
        if lang in {"java", "jvm"}:
            _inject_java(state, path, probes)
        else:
            _inject_c(state, path, probes)
        if path.is_file():
            instrumented_files.append(str(path))
    return state, {
        "language": lang,
        "stages": spec["stages"],
        "instrumented_files": instrumented_files,
        "assertion_points": assertion_points,
        "probe_contract": probe_contract,
        "source_probe_contract": source_probe_contract,
        "rebuild_required": bool(
            source_probe_enabled
            and source_probe_contract.get("rebuild_required", True)
        ),
        **gdb_metadata,
    }


def location_command_prefix(language: str) -> str:
    if str(language or "").lower() in {"python", "py"}:
        # The submission command is often a compound shell command (for
        # example ``if ...; then ...; fi; python ...``).  A bare environment
        # assignment can prefix only a simple command and therefore produces
        # ``syntax error near then`` for these launchers.  Export the tracer
        # path as a shell prelude so every Python command in the launcher sees
        # it.
        return "export PYTHONPATH=/gt/.issue_location_probe:${PYTHONPATH:-};"
    return ""
