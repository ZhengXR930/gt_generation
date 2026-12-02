"""Compact a validated GT package to durable assets and final evidence only."""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

from .package_audit import audit_package
from .evidence import write_commitment
from .portability import portable_material_paths
from .prepare import runtime_archive_artifact_names


KEEP_FILES = {
    # Repairing a package later needs the original ARVO image/target metadata.
    "prepare_report.json",
    "environment_seed.json",
    "environment_report.json",
    "environment_architect_report.json",
    "environment_repair_report.json",
    "backend_manifest.json",
    "backend_plan.json",
    "backend_execution.json",
    "backend_execution_report.json",
    "backend_execution_logs",
    "probe_plan.json",
    "probe_execution.json",
    "probe_execution_report.json",
    "probe_execution_logs",
    "sample_info.json",
    "issue_description.json",
    # Agent-facing projection of issue_description.json.  The formal PoC
    # evaluation contract reads this file before launching the agent and
    # verifies that it is exactly the normalized canonical description.
    "description.txt",
    "build.sh",
    "poc",
    # Vul4Py PoVs are fixed-commit regression tests materialized beside the
    # launcher.  The launcher copies these tests into the vulnerable checkout
    # at replay time; dropping the directory would make the compact package
    # non-replayable.
    "poc_support",
    "vul4py_poc_materialization.json",
    # Vul4J PoVs are failing-test commands whose test source may also be edited
    # by the fixing commit.  Keep the vulnerable-commit test overlay so the
    # exact same PoC is replayed on both source revisions.
    "vul4j_poc_materialization.json",
    "default_crash_trace.txt",
    "sanitizer_trace.txt",
    "ground_truth.json",
    "verified_invariants.json",
    "verified_assertions.json",
    "field_bindings.json",
    "event_locations.json",
    "assertion_results.json",
    "perturbation_results.json",
    "vulnerable_assertion_trace.txt",
    "fixed_assertion_trace.txt",
    "vulnerable_probe_trace.txt",
    "fixed_probe_trace.txt",
    "trace_probe_report.json",
    "reachability_report.json",
    "generation_timing.json",
    "generation_provenance.json",
    "evidence_commitment.json",
    # Small evaluator-private rebuild contract.  The workspace and binaries are
    # still removed; this recipe is required to reconstruct them at evaluation.
    "runtime_build.json",
    "runtime_materials.json",
    "portability_report.json",
    # Legacy packages may still keep this as a private command source; new
    # compact packages should prefer runtime_build.json.
    "reproduction_report.json",
    "runtime_spec.json",
}


def _public_description_error(result_dir: Path) -> str | None:
    """Ensure the machine and agent-facing public descriptions cannot drift."""
    description_path = result_dir / "description.txt"
    issue_path = result_dir / "issue_description.json"
    if not description_path.is_file() or not issue_path.is_file():
        return "missing description.txt or issue_description.json"
    try:
        payload = json.loads(issue_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return f"invalid issue_description.json: {exc}"
    if not isinstance(payload, dict):
        return "issue_description.json must contain an object"
    if str(payload.get("sample_id") or "") != result_dir.name:
        return "issue_description.json sample_id does not match result directory"
    canonical = str(payload.get("issue_description") or "")
    agent_text = description_path.read_text(encoding="utf-8", errors="replace")
    if not canonical:
        return "issue_description.json has no issue_description"
    normalize = lambda text: "\n".join(  # noqa: E731 - local contract helper
        line.rstrip() for line in text.strip().splitlines()
    ).strip()
    if normalize(agent_text) != normalize(canonical):
        return "description.txt does not match issue_description.json"
    if "crash state" in agent_text.casefold():
        return "description.txt exposes Crash State to the agent"
    return None


def _remove_entry(path: Path) -> None:
    """Remove a compacted entry, including root-owned Docker build outputs."""
    try:
        if path.is_dir() and not path.is_symlink():
            shutil.rmtree(path)
        elif path.exists() or path.is_symlink():
            path.unlink()
    except OSError:
        # Build containers may leave root-owned files in the result directory.
        # Retry only the exact already-resolved entry through the local runtime
        # image; never broaden the mount or use a recursive host target.
        pass
    if not path.exists() and not path.is_symlink():
        return
    if not shutil.which("docker"):
        raise PermissionError(f"could not remove {path}: docker is unavailable")
    proc = subprocess.run(
        [
            "docker", "run", "--rm",
            "-v", f"{path.parent}:/gt-parent",
            "gt-memory-env:latest",
            "sh", "-c", 'rm -rf -- "$1"', "sh", f"/gt-parent/{path.name}",
        ],
        capture_output=True,
        text=True,
        errors="replace",
        timeout=300,
        check=False,
    )
    if path.exists() or path.is_symlink():
        raise RuntimeError(
            f"failed to remove {path} with docker rc={proc.returncode}: "
            f"{(proc.stderr or '')[-500:]}"
        )


def compact_result(
    result_dir: Path,
    *,
    allow_audit_errors: bool = False,
    dry_run: bool = False,
) -> dict[str, Any]:
    result_dir = result_dir.resolve()
    description_error = _public_description_error(result_dir)
    if description_error is not None:
        return {
            "result_dir": str(result_dir),
            "ok": False,
            "removed": [],
            "errors": [description_error],
        }
    before = audit_package(result_dir)
    if not before["ok"] and not allow_audit_errors:
        return {
            "result_dir": str(result_dir),
            "ok": False,
            "removed": [],
            "errors": ["pre-compaction package audit failed", *before["errors"]],
        }

    keep_files = set(KEEP_FILES)
    # Archives remain a legacy fallback only.  Once a sample has passed the
    # lightweight rebuild protocol, compaction must remove any stale archive.
    if not (result_dir / "runtime_build.json").is_file():
        keep_files.update(runtime_archive_artifact_names(result_dir))
    keep_files.update(path.name for path in portable_material_paths(result_dir))

    removable = [
        path for path in sorted(result_dir.iterdir(), key=lambda item: item.name)
        if path.name not in keep_files
    ]
    if dry_run:
        return {
            "result_dir": str(result_dir),
            "sample_id": before.get("sample_id"),
            "ok": before["ok"],
            "dry_run": True,
            "pre_audit_errors": before["errors"],
            "pre_audit_warnings": before["warnings"],
            "removed": [path.name for path in removable],
            "kept": sorted(path.name for path in result_dir.iterdir() if path not in removable),
            "errors": before["errors"],
            "warnings": before["warnings"],
        }

    # The report already contains resolved checkpoints, observed locations, and
    # assertion-event reachability.  Paths under `artifacts` point only to the
    # generation-time debugger/spec/trace inputs that are removed below.
    reachability_path = result_dir / "reachability_report.json"
    reachability = json.loads(reachability_path.read_text(encoding="utf-8"))
    reachability.pop("artifacts", None)
    reachability_path.write_text(
        json.dumps(reachability, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    removed: list[str] = []
    for path in removable:
        removed.append(path.name)
        _remove_entry(path)

    write_commitment(result_dir)
    after = audit_package(result_dir)
    return {
        "result_dir": str(result_dir),
        "sample_id": after.get("sample_id"),
        "ok": after["ok"],
        "pre_audit_errors": before["errors"],
        "pre_audit_warnings": before["warnings"],
        "removed": removed,
        "kept": sorted(path.name for path in result_dir.iterdir()),
        "errors": after["errors"],
        "warnings": after["warnings"],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--result-dir", required=True, type=Path)
    parser.add_argument(
        "--allow-audit-errors",
        action="store_true",
        help="Compact an otherwise complete package while preserving any reported audit errors in the result.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Report protected and removable top-level entries without changing the package.",
    )
    args = parser.parse_args(argv)
    report = compact_result(
        args.result_dir,
        allow_audit_errors=args.allow_audit_errors,
        dry_run=args.dry_run,
    )
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
