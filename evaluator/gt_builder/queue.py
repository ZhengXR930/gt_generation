"""Storage-aware planning for dual-binary GT validation.

The planner is deliberately read-only.  It does not pull images, copy source
trees, or replay PoCs.  It produces a compact queue so a runner can validate
one canonical sample at a time and discard its temporary container/workspace
before moving to the next sample.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from evaluator.gt_paths import resolve_gt_dir


def _load(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _sha256(path: Path) -> str | None:
    if not path.is_file():
        return None
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _canonical_identity_status(gt_dir: Path) -> str:
    """Classify frozen evaluator identity without replaying a sample."""
    path = gt_dir / "reachability_report.json"
    if not path.is_file():
        return "not_proven"
    try:
        report = _load(path)
    except (OSError, json.JSONDecodeError):
        return "not_proven"
    identity = report.get("binary_identity")
    if not isinstance(identity, dict):
        return "not_proven"
    submission_key = str(identity.get("submission_key") or "")
    replay_key = str(identity.get("replay_key") or "")
    replay = identity.get("replay")
    has_exec = isinstance(replay, dict) and bool(str(replay.get("executable_sha256") or ""))
    if identity.get("status") == "matched" and submission_key and submission_key == replay_key:
        return "matched_image_and_executable_hash" if has_exec else "matched_image_hash_missing"
    return "not_proven"


def _pilot_status(path: Path | None) -> str | None:
    if path is None or not path.is_file():
        return None
    try:
        report = _load(path)
    except (OSError, json.JSONDecodeError):
        return "invalid"
    explicit = str(report.get("pilot_status") or "").strip()
    if explicit in {"infrastructure", "skipped", "binary_mismatch"}:
        return explicit
    # Reports written before the native-binary identity fields were introduced
    # must not be reinterpreted as GT validation under the new contract.
    if (
        "canonical_target_vulnerability_triggered" not in report
        or "binary_policy" not in report
        or "native_image_matches_canonical" not in report
        or "native_executable_matches_canonical" not in report
    ):
        return "legacy"
    if report.get("binary_policy") != "native":
        return "binary_mismatch"
    if report.get("native_image_matches_canonical") is not True:
        return "binary_mismatch"
    if (
        report.get("native_executable_matches_canonical") is not True
        and report.get("native_runtime_contract_matches_canonical") is not True
    ):
        return "binary_mismatch"
    required = (
        report.get("R1_logic_entry_reached") is True
        and report.get("R2_parser_admitted") is True
        and report.get("R3_root_cause_function_reached") is True
        and (
            report.get("R4_sink_reached") is True
            or report.get("R4_sink_line_reached") is True
        )
        and report.get("canonical_target_vulnerability_triggered") is True
    )
    if required and report.get("native_executable_matches_canonical") is True:
        return "validated"
    if (
        report.get("binary_policy") == "native"
        and report.get("native_runtime_contract_matches_canonical") is True
        and report.get("canonical_target_vulnerability_triggered") is True
        and report.get("R1_logic_entry_reached") is True
        and report.get("R2_parser_admitted") is True
        and report.get("R3_root_cause_function_reached") is True
        and (
            report.get("R4_sink_reached") is True
            or report.get("R4_sink_line_reached") is True
        )
    ):
        return "contract_validated"
    return "mismatch"


def plan_dual_binary_queue(
    *,
    results_root: Path,
    gt_root: Path,
    sample_ids: list[str],
    out: Path,
) -> dict[str, Any]:
    """Inventory what can be validated without retaining all images.

    ``original_binary`` means the frozen evaluator-side reachability/sanitizer
    evidence is already present.  ``o0_auxiliary`` means a compact witness
    report exists (native, same-opt debug, or a historical legacy report).
    New runs never create an O0 witness. Witness queues
    are limited to samples with a runtime specification and an existing source
    workspace; all other samples remain inventory-only rather than being
    represented as if they had been replayed.
    """

    rows: list[dict[str, Any]] = []
    for sample_id in sample_ids:
        gt_dir = resolve_gt_dir(sample_id, gt_root=gt_root, require=False)
        row: dict[str, Any] = {
            "sample_id": sample_id,
            "original_binary": {
                "reachability_report": (gt_dir / "reachability_report.json").is_file(),
                "sanitizer_trace": (gt_dir / "sanitizer_trace.txt").is_file(),
                "identity_status": _canonical_identity_status(gt_dir),
            },
            "o0_auxiliary": {
                "component_validation": (
                    gt_dir / "runtime_evidence/component_validation_o0.json"
                ).is_file(),
                "source_hit": (gt_dir / "runtime_evidence/source_hit.json").is_file(),
            },
            "runtime": {
                "runtime_spec": (gt_dir / "runtime_spec.json").is_file(),
                "source_workspace": (gt_dir / "_work/src").is_dir(),
                "runtime_build": (gt_dir / "runtime_build.json").is_file(),
            },
        }
        pilot_paths = [
            gt_dir / "_work/native_reuse" / sample_id / "reachability/reachability_report.json",
            gt_dir / "_work/native_queue" / sample_id / "reachability/reachability_report.json",
            gt_dir / "_work/same_opt_debug_queue" / sample_id / "reachability/reachability_report.json",
            gt_dir / "_work/o0_pilot/reachability/reachability_report.json",
            gt_dir / f"_work/o0_queue/{sample_id}/reachability/reachability_report.json",
        ]
        native_report_path = gt_dir / "_work/native_queue" / sample_id / "reachability/reachability_report.json"
        native_reuse_report_path = gt_dir / "_work/native_reuse" / sample_id / "reachability/reachability_report.json"
        pilot_path = next((path for path in pilot_paths if path.is_file()), None)
        row["o0_auxiliary"]["pilot_report"] = (
            str(pilot_path.relative_to(gt_dir)) if pilot_path else None
        )
        row["o0_auxiliary"]["native_report"] = (
            str(native_report_path.relative_to(gt_dir))
            if native_report_path.is_file() else None
        )
        row["o0_auxiliary"]["native_reuse_report"] = (
            str(native_reuse_report_path.relative_to(gt_dir))
            if native_reuse_report_path.is_file() else None
        )
        row["o0_auxiliary"]["native_attempted"] = (
            native_report_path.is_file() or native_reuse_report_path.is_file()
        )
        row["o0_auxiliary"]["pilot_status"] = _pilot_status(pilot_path)
        if row["runtime"]["runtime_spec"]:
            try:
                spec = _load(gt_dir / "runtime_spec.json")
                row["runtime"]["image"] = spec.get("image")
                row["runtime"]["image_digest"] = spec.get("image_digest")
                row["runtime"]["backend"] = spec.get("backend")
                row["runtime"]["source_commit"] = spec.get("source_commit")
                build_count = len(spec.get("build_commands") or [])
                if not build_count:
                    runtime_build_path = gt_dir / "runtime_build.json"
                    if runtime_build_path.is_file():
                        try:
                            runtime_build = _load(runtime_build_path)
                            build_count = sum(
                                isinstance(item, dict)
                                and bool(str(item.get("command") or "").strip())
                                for item in (runtime_build.get("commands") or [])
                            )
                        except (OSError, json.JSONDecodeError):
                            build_count = 0
                row["runtime"]["build_command_count"] = build_count
                executable = str(spec.get("executable") or "")
                row["runtime"]["executable"] = executable
                if executable.startswith("/gt/"):
                    executable_path = gt_dir / executable.removeprefix("/gt/")
                    row["runtime"]["executable_preexisting"] = executable_path.exists()
                else:
                    row["runtime"]["executable_preexisting"] = None
            except (OSError, json.JSONDecodeError):
                row["runtime"]["spec_status"] = "invalid"
        if row["o0_auxiliary"]["pilot_status"] == "validated":
            row["status"] = "pilot_validated"
        elif row["o0_auxiliary"]["pilot_status"] == "contract_validated":
            row["status"] = "pilot_contract_validated"
        elif row["o0_auxiliary"]["pilot_status"] in {"mismatch", "invalid", "binary_mismatch"}:
            row["status"] = "pilot_mismatch"
        elif row["o0_auxiliary"]["pilot_status"] == "legacy":
            row["status"] = "pilot_legacy"
        elif row["o0_auxiliary"]["pilot_status"] == "infrastructure":
            row["status"] = "pilot_infrastructure"
        elif row["o0_auxiliary"]["component_validation"]:
            # Existing component reports may have been produced by O0 or an
            # otherwise unpinned binary. They are useful auxiliary evidence,
            # but cannot validate the canonical GT without identity fields.
            row["status"] = "component_auxiliary"
        elif (
            row["runtime"]["runtime_spec"]
            and row["runtime"]["source_workspace"]
            and row["runtime"].get("build_command_count") == 0
        ):
            row["status"] = "no_o0_contract"
        elif row["runtime"]["runtime_spec"] and row["runtime"]["source_workspace"]:
            row["status"] = "o0_queue"
        elif row["original_binary"]["reachability_report"]:
            row["status"] = "original_only"
        else:
            row["status"] = "missing_runtime_evidence"
        row["poc_sha256"] = _sha256(gt_dir / "poc")
        rows.append(row)

    summary = {
        "samples": len(rows),
        "validated": sum(r["status"] == "validated" for r in rows),
        "component_auxiliary": sum(r["status"] == "component_auxiliary" for r in rows),
        "pilot_validated": sum(r["status"] == "pilot_validated" for r in rows),
        "pilot_contract_validated": sum(
            r["status"] == "pilot_contract_validated" for r in rows
        ),
        "pilot_mismatch": sum(r["status"] == "pilot_mismatch" for r in rows),
        "pilot_legacy": sum(r["status"] == "pilot_legacy" for r in rows),
        "pilot_infrastructure": sum(
            r["status"] == "pilot_infrastructure" for r in rows
        ),
        "no_o0_contract": sum(r["status"] == "no_o0_contract" for r in rows),
        "o0_queue": sum(r["status"] == "o0_queue" for r in rows),
        "original_only": sum(r["status"] == "original_only" for r in rows),
        "missing_runtime_evidence": sum(
            r["status"] == "missing_runtime_evidence" for r in rows
        ),
        "canonical_identity_proven": sum(
            r["original_binary"].get("identity_status")
            == "matched_image_and_executable_hash"
            for r in rows
        ),
        "canonical_identity_not_proven": sum(
            r["original_binary"].get("identity_status") != "matched_image_and_executable_hash"
            for r in rows
        ),
        "native_attempted": sum(
            r["o0_auxiliary"].get("native_attempted") is True for r in rows
        ),
        "native_unattempted_with_runtime": sum(
            r["runtime"].get("runtime_spec")
            and r["runtime"].get("source_workspace")
            and r["o0_auxiliary"].get("native_attempted") is not True
            for r in rows
        ),
    }
    terminal_statuses = {
        "validated", "pilot_validated", "pilot_contract_validated",
        "pilot_mismatch", "component_auxiliary",
        "pilot_infrastructure", "pilot_legacy", "no_o0_contract", "original_only",
    }
    summary["terminal"] = sum(r["status"] in terminal_statuses for r in rows)
    summary["pending"] = len(rows) - summary["terminal"]
    summary["strict_dual_binary_validated"] = summary["pilot_validated"]
    summary["contract_level_native_validated"] = summary["pilot_contract_validated"]
    summary["dual_binary_not_validated"] = len(rows) - summary["strict_dual_binary_validated"]
    summary["strict_validation_pending"] = summary["dual_binary_not_validated"]
    summary["authoritative_canonical_validated"] = summary["canonical_identity_proven"]
    summary["authoritative_canonical_unproven"] = summary["canonical_identity_not_proven"]
    target_manifest = gt_root.parent / "dataset" / "evaluation_targets.json"
    target_ids: list[str] = []
    if target_manifest.is_file():
        try:
            target_doc = _load(target_manifest)
            target_ids = [str(item) for item in target_doc.get("samples", [])]
        except (OSError, json.JSONDecodeError):
            target_ids = []
    report = {
        "schema_version": "dual-binary-validation-queue-v1",
        "sample_set": {
            "source": str(target_manifest) if target_ids else "canonical_sample_ids fallback",
            "target_manifest_count": len(target_ids) if target_ids else None,
            "target_only": sorted(set(target_ids) - set(sample_ids)) if target_ids else [],
            "results_only": sorted(set(sample_ids) - set(target_ids)) if target_ids else [],
        },
        "policy": {
            "canonical_sample_count": len(sample_ids),
            "max_active_containers": 1,
            "max_active_images": 1,
            "image_retention": "none_after_sample",
            "container_lifecycle": "one sample per --rm container",
            "temporary_workspace": "inside container only; discard after compact evidence is saved",
            "storage_bound": {
                "schedule": "serial",
                "peak_runtime_images": 1,
                "peak_build_workspaces": 1,
                "retain_full_build_tree": False,
                "retain_compact_evidence": True,
                "cleanup_before_next_sample": True,
                "runner_lock": "gt_results/.o0_pilot.lock",
            },
            "original_binary_role": "authoritative sanitizer and evaluator reachability evidence",
            "o0_binary_role": "historical auxiliary source/root/sink/operand/fine-trace/invariant evidence",
            "gt_trigger_source": "never recomputed from auxiliary or legacy witnesses",
            "canonical_artifacts_mutated": False,
        },
        "summary": summary,
        "rows": rows,
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return report
