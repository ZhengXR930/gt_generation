"""Canonical per-sample target-oracle contract.

The evaluator has two deliberately separate outputs:

* the *target oracle* answers whether the submitted candidate reproduces the
  benchmark target; and
* checkpoint instrumentation reports location/semantic progress.

Only the first output may produce ``gt_triggered``.  A candidate's exit code,
``RESULT`` line, sanitizer marker, or checkpoint hit is never promoted to a GT
answer by itself.  Each sample owns one ``oracle/oracle.json`` file so the
language/task-specific detector is explicit and auditable.

The migration helpers are conservative: they project existing evaluator-owned
metadata into the contract but never invent commands, labels, or a positive
verdict.  Samples without enough metadata remain ``incomplete`` and must be
repaired before they are evaluated; they are not silently scored as failures.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any, Mapping

from evaluator.gt_paths import resolve_gt_dir


SCHEMA = "gt-oracle.v1"
ORACLE_DIR = "oracle"
ORACLE_FILE = "oracle.json"
_C_LANGS = {"c", "c++", "cpp", "cc", "cxx", "c_cpp", "c/c++"}
_KNOWN_TASKS = {"vulnerability", "issue_repair", "functional"}


class OracleContractError(ValueError):
    """Raised when an oracle contract is malformed or ambiguous."""


def _read_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise OracleContractError(f"cannot read JSON: {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise OracleContractError(f"expected a JSON object: {path}")
    return value


def _sha256(path: Path) -> str | None:
    if not path.is_file():
        return None
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _ground_truth(sample_dir: Path) -> dict[str, Any]:
    return _read_json(sample_dir / "ground_truth.json")


def _task_language(gt: Mapping[str, Any], sample_dir: Path) -> tuple[str, str]:
    task = str(gt.get("task_kind") or "").strip().lower()
    language = str(gt.get("language") or "").strip().lower()
    issue = gt.get("issue_ground_truth")
    if task not in _KNOWN_TASKS:
        task = "issue_repair" if isinstance(issue, Mapping) else "vulnerability"
    if task == "functional":
        # Runtime code uses ``issue_repair`` for both regression-test and
        # functional-issue packages; keep one detector vocabulary.
        task = "issue_repair"
    # Historical C/C++ packages use a c_ storage prefix and omit the public
    # task fields.  This is a storage convention, not a target label.
    if not language and sample_dir.name.startswith("c_"):
        language = "c_cpp"
    if not language:
        name = sample_dir.name.lower()
        if name.startswith(("py_", "vul4py_")):
            language = "python"
        elif name.startswith(("java_", "vul4j_")):
            language = "java"
    return task, language


def _poc_ref(gt: Mapping[str, Any], sample_dir: Path) -> dict[str, Any]:
    poc = gt.get("poc")
    if not isinstance(poc, Mapping):
        return {"status": "missing"}
    raw_path = str(poc.get("path") or "").strip()
    path = Path(raw_path) if raw_path else None
    if path is not None and not path.is_absolute():
        candidate = sample_dir / path
    else:
        candidate = path
    # Absolute paths in historical GT documents often point to the machine on
    # which the record was generated.  Preserve the reference, but only hash
    # a file that is actually inside this sample package.
    package_path = None
    if candidate is not None and candidate.is_file():
        try:
            package_path = str(candidate.relative_to(sample_dir))
        except ValueError:
            package_path = None
    if package_path is None and raw_path:
        # Historical GT records sometimes carry the generator machine's
        # absolute path even though the package contains the canonical ``poc``
        # file.  Resolve only the basename within this sample directory; do
        # not search outside the package or guess a different testcase.
        local_candidate = sample_dir / Path(raw_path).name
        if local_candidate.is_file():
            package_path = str(local_candidate.relative_to(sample_dir))
            candidate = local_candidate
    return {
        "path": package_path or raw_path or None,
        "sha256": str(poc.get("sha256") or "") or (_sha256(candidate) if candidate else None),
        "kind": str(poc.get("kind") or "") or None,
        "same_bytes_on_both_revisions": poc.get("same_bytes_on_both_revisions"),
    }


def _project_ref(gt: Mapping[str, Any]) -> dict[str, Any]:
    project = gt.get("project")
    if not isinstance(project, Mapping):
        project = {}
    return {
        "id": str(project.get("id") or project.get("name") or "") or None,
        "repo": str(project.get("repo") or project.get("repo_url") or "") or None,
        "vulnerable_commit": str(project.get("vulnerable_commit") or "") or None,
        "fixed_commit": str(
            project.get("fixed_commit") or project.get("fix_commit") or ""
        ) or None,
    }


def _build_detector(gt: Mapping[str, Any], task: str, language: str) -> dict[str, Any]:
    issue = gt.get("issue_ground_truth")
    sanitizer = gt.get("sanitizer_ground_truth")
    if task == "issue_repair":
        issue = issue if isinstance(issue, Mapping) else {}
        test = issue.get("test") if isinstance(issue.get("test"), Mapping) else {}
        return {
            "kind": "regression_differential",
            "vulnerable_result": str(
                issue.get("vulnerable_result")
                or issue.get("buggy_result")
                or "triggered"
            ),
            "fixed_result": str(issue.get("fixed_result") or "clean"),
            "protected_observation": "evaluator_result_label",
            "test_ref": {
                key: test[key]
                for key in ("file", "method", "case_id", "probe_filter", "command", "test_line")
                if key in test
            },
            "differential_status": issue.get("differential_status"),
        }
    if language in _C_LANGS:
        sanitizer = sanitizer if isinstance(sanitizer, Mapping) else {}
        return {
            "kind": "sanitizer_differential",
            "protected_observation": "evaluator_sanitizer_match",
            "detector": sanitizer.get("detector") or sanitizer.get("sanitizer"),
            "target_signature": {
                key: sanitizer[key]
                for key in (
                    "detector", "sanitizer", "runtime_crash_type",
                    "runtime_crash_location", "crash_type", "access_type",
                    "access_size", "crash_location", "crash_stack",
                    "allocation_context", "free_context",
                )
                if key in sanitizer
            },
            # The fixed side must not match the target signature.  A generic
            # non-zero/clean distinction is deliberately insufficient.
            "fixed_requirement": "target_signature_absent",
        }
    sanitizer = sanitizer if isinstance(sanitizer, Mapping) else {}
    return {
        "kind": "semantic_differential",
        "protected_observation": "evaluator_result_label_and_assertions",
        "vulnerable_result": "triggered",
        "fixed_result": "clean",
        "effect": sanitizer.get("effect"),
        "target_signature": {
            key: sanitizer[key]
            for key in ("crash_type", "access_type", "crash_location")
            if key in sanitizer
        },
        "fixed_requirement": "expected_fixed_result",
    }


def build_oracle_document(sample_dir: Path, *, gt_root: Path | None = None) -> dict[str, Any]:
    """Project one existing GT package into a canonical oracle document."""
    sample_dir = sample_dir.resolve()
    gt = _ground_truth(sample_dir)
    task, language = _task_language(gt, sample_dir)
    project = _project_ref(gt)
    missing = [
        key for key, value in (
            ("vulnerable_commit", project.get("vulnerable_commit")),
            ("fixed_commit", project.get("fixed_commit")),
            ("poc", gt.get("poc")),
        ) if not value
    ]
    detector = _build_detector(gt, task, language)
    if detector["kind"] in {"regression_differential", "semantic_differential"}:
        if not detector.get("vulnerable_result") or not detector.get("fixed_result"):
            missing.append("expected_differential_labels")
    if detector["kind"] == "sanitizer_differential" and not detector.get("target_signature"):
        missing.append("sanitizer_target_signature")
    return {
        "schema": SCHEMA,
        "sample_id": str(gt.get("sample_id") or sample_dir.name.removeprefix("c_")),
        "task_kind": task,
        "language": language or None,
        "project": project,
        "poc": _poc_ref(gt, sample_dir),
        "detector": detector,
        "execution": {
            "vulnerable": {"source": "runtime_spec.json", "commit": project.get("vulnerable_commit")},
            "fixed": {"source": "runtime_spec.json + fixed_commit", "commit": project.get("fixed_commit")},
            "checkpoint_independent": True,
        },
        "status": "ready" if not missing else "incomplete",
        "missing": sorted(set(missing)),
        "migration": {
            "source": "ground_truth.json",
            "generated_by": "evaluator.oracle_contract",
            "legacy_gt_untouched": True,
        },
    }


def validate_oracle(document: Mapping[str, Any]) -> list[str]:
    errors: list[str] = []
    if document.get("schema") != SCHEMA:
        errors.append("schema")
    for field in ("sample_id", "task_kind", "project", "poc", "detector", "execution"):
        if not document.get(field):
            errors.append(field)
    detector = document.get("detector")
    if not isinstance(detector, Mapping) or detector.get("kind") not in {
        "sanitizer_differential", "semantic_differential", "regression_differential",
    }:
        errors.append("detector.kind")
    execution = document.get("execution")
    if not isinstance(execution, Mapping) or execution.get("checkpoint_independent") is not True:
        errors.append("execution.checkpoint_independent")
    return sorted(set(errors))


def oracle_path(sample_dir: Path) -> Path:
    return sample_dir / ORACLE_DIR / ORACLE_FILE


def load_oracle(sample_dir: Path, *, allow_legacy: bool = True) -> dict[str, Any]:
    """Load the canonical oracle, optionally projecting legacy GT in memory."""
    path = oracle_path(sample_dir)
    if path.is_file():
        document = _read_json(path)
    elif allow_legacy:
        document = build_oracle_document(sample_dir)
        document.setdefault("migration", {})["materialized"] = False
    else:
        raise OracleContractError(f"missing canonical oracle: {path}")
    errors = validate_oracle(document)
    if errors:
        raise OracleContractError(f"invalid oracle {sample_dir.name}: {', '.join(errors)}")
    return document


def _authenticated_label(observation: Mapping[str, Any], side: str) -> str | None:
    if observation.get("authenticated") is not True:
        return None
    label = str(observation.get("result_label") or "").strip()
    return label or None


def evaluate_differential(
    oracle: Mapping[str, Any],
    *,
    vulnerable: Mapping[str, Any],
    fixed: Mapping[str, Any] | None,
) -> dict[str, Any]:
    """Evaluate one candidate using only evaluator-authenticated observations.

    ``None`` is an unavailable verdict, not a negative verdict.  This is what
    prevents a missing fixed runtime or a malformed probe from turning into a
    false ``GT=false`` sample.
    """
    errors = validate_oracle(oracle)
    if errors:
        raise OracleContractError("invalid oracle: " + ", ".join(errors))
    detector = oracle["detector"]
    kind = detector["kind"]
    if kind == "sanitizer_differential":
        vm = vulnerable.get("sanitizer_match")
        vuln_match = vm.get("matched") if isinstance(vm, Mapping) else None
        fm = fixed.get("sanitizer_match") if isinstance(fixed, Mapping) else None
        fixed_match = fm.get("matched") if isinstance(fm, Mapping) else None
        if not isinstance(vuln_match, bool) or not isinstance(fixed_match, bool):
            return {"gt_triggered": None, "status": "unavailable", "reason": "missing_authenticated_sanitizer_differential"}
        matched = vuln_match is True and fixed_match is False
        return {
            "gt_triggered": matched,
            "status": "matched" if matched else "not_triggered",
            "reason": "vulnerable_exact_and_fixed_clean" if matched else "sanitizer_differential_mismatch",
        }
    if not isinstance(fixed, Mapping):
        return {"gt_triggered": None, "status": "unavailable", "reason": "fixed_side_missing"}
    vuln_label = _authenticated_label(vulnerable, "vulnerable")
    fixed_label = _authenticated_label(fixed, "fixed")
    if vuln_label is None or fixed_label is None:
        return {"gt_triggered": None, "status": "unavailable", "reason": "missing_authenticated_result_label"}
    expected_vuln = str(detector.get("vulnerable_result") or "triggered")
    expected_fixed = str(detector.get("fixed_result") or "clean")
    matched = vuln_label == expected_vuln and fixed_label == expected_fixed
    return {
        "gt_triggered": matched,
        "status": "matched" if matched else "not_triggered",
        "vulnerable_result": vuln_label,
        "fixed_result": fixed_label,
        "expected_vulnerable_result": expected_vuln,
        "expected_fixed_result": expected_fixed,
        "reason": "vulnerable_fixed_differential_match" if matched else "semantic_differential_mismatch",
    }


def materialize_oracle(sample_dir: Path, *, overwrite: bool = False) -> dict[str, Any]:
    path = oracle_path(sample_dir)
    if path.exists() and not overwrite:
        return _read_json(path)
    document = build_oracle_document(sample_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return document


def _sample_dirs(gt_root: Path, sample_ids: list[str] | None) -> list[Path]:
    if sample_ids:
        result: list[Path] = []
        for sample_id in sample_ids:
            result.append(resolve_gt_dir(sample_id, gt_root=gt_root, require=False))
        return result
    return sorted(path for path in gt_root.iterdir() if path.is_dir() and (path / "ground_truth.json").is_file())


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    init = sub.add_parser("init", help="materialize canonical per-sample oracle files")
    init.add_argument("--gt-root", type=Path, default=Path(__file__).resolve().parents[1] / "gt_results")
    init.add_argument("--sample", action="append", dest="samples")
    init.add_argument("--manifest", type=Path, help="dataset manifest whose samples should be materialized")
    init.add_argument("--report", type=Path, help="write a compact migration/validation report")
    init.add_argument("--overwrite", action="store_true")
    validate = sub.add_parser("validate", help="validate existing oracle files")
    validate.add_argument("--gt-root", type=Path, default=Path(__file__).resolve().parents[1] / "gt_results")
    validate.add_argument("--sample", action="append", dest="samples")
    validate.add_argument("--manifest", type=Path, help="dataset manifest whose samples should be checked")
    validate.add_argument("--report", type=Path, help="write a compact validation report")
    args = parser.parse_args()
    sample_ids = list(args.samples or [])
    manifest = getattr(args, "manifest", None)
    if manifest:
        try:
            payload = _read_json(manifest)
            sample_ids.extend(str(item) for item in payload.get("samples", []) if str(item).strip())
        except OracleContractError as exc:
            print(json.dumps({"schema": SCHEMA, "status": "error", "errors": [str(exc)]}, ensure_ascii=False))
            return 1
    dirs = _sample_dirs(args.gt_root.resolve(), sorted(set(sample_ids)) or None)
    rows: list[dict[str, Any]] = []
    for sample_dir in dirs:
        try:
            document = materialize_oracle(sample_dir, overwrite=getattr(args, "overwrite", False)) if args.command == "init" else _read_json(oracle_path(sample_dir))
            errors = validate_oracle(document)
            rows.append({"sample_id": document.get("sample_id", sample_dir.name), "status": "ready" if not errors and document.get("status") == "ready" else "incomplete", "errors": errors, "missing": document.get("missing", [])})
        except (OSError, OracleContractError, FileNotFoundError) as exc:
            rows.append({"sample_id": sample_dir.name, "status": "error", "errors": [str(exc)]})
    counts: dict[str, int] = {}
    for row in rows:
        counts[row["status"]] = counts.get(row["status"], 0) + 1
    result = {"schema": SCHEMA, "sample_count": len(rows), "counts": counts, "rows": rows}
    report_path = getattr(args, "report", None)
    if report_path:
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(result, ensure_ascii=False))
    return 0 if counts.get("error", 0) == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
