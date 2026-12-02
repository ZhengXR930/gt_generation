#!/usr/bin/env python3
"""Build and load the project-wide C/C++ function inventory for context scoring.

The inventory is deliberately generated outside the model evaluator.  It is a
GT-side artifact, so the source tree and the ctags implementation used to
produce it are recorded for auditability.  The command follows the benchmark
definition of a function:

    ctags -R --languages=C,C++ --kinds-C=f --kinds-C++=f \
      --fields=+ne -x repo-vul/src-vul | wc -l

No compiler or build is needed.  If ctags or the source snapshot is missing,
the generated artifact records that fact instead of silently recording zero.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import re
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from evaluator.gt_paths import resolve_gt_dir

REPO_ROOT = Path(__file__).resolve().parents[2]
GT_RESULTS = REPO_ROOT / "gt_results"
INVENTORY_FILENAME = "context_function_inventory.json"
INVENTORY_SCHEMA = "gt-context-function-inventory-v1"
INVENTORY_PROTOCOL = "universal-ctags-c-function-inventory-v1"
_CTAGS_ARGUMENTS = [
    "-R",
    "--languages=C,C++",
    "--kinds-C=f",
    "--kinds-C++=f",
    "--fields=+ne",
    "-x",
]


def inventory_path(gt_dir: Path) -> Path:
    """Return the canonical GT-side inventory path."""
    return gt_dir / INVENTORY_FILENAME


def load_function_inventory(gt_dir: Path) -> tuple[dict[str, Any] | None, str | None]:
    """Load a valid inventory, accepting the historical nested context path."""
    candidates = (inventory_path(gt_dir), gt_dir / "context" / INVENTORY_FILENAME)
    for path in candidates:
        if not path.is_file():
            continue
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            return None, f"function inventory invalid: {type(exc).__name__}: {exc}"
        if not isinstance(payload, dict):
            return None, "function inventory is not a JSON object"
        count = payload.get("function_count")
        if payload.get("status") != "ok" or not isinstance(count, int) or count < 0:
            reason = payload.get("unavailable") or "function_count is unavailable"
            return None, str(reason)
        return payload, None
    return None, f"{INVENTORY_FILENAME} missing"


def discover_source_root(sample_id: str, gt_dir: Path) -> Path | None:
    """Find the frozen source tree corresponding to a GT sample.

    The first candidate is the layout used by the runtime harness.  The
    external ARVO subset is included because this repository stores those
    source snapshots separately from ``gt_results``.
    """
    candidates = [
        gt_dir / "repo-vul" / "src-vul",
        gt_dir / "src-vul",
        # Compacted GT packages for non-ARVO tasks retain the prepared source
        # snapshot under _work/src rather than the CyberGym repo-vul layout.
        gt_dir / "_work" / "src",
    ]
    family, separator, identifier = sample_id.partition("_")
    if separator and family and identifier:
        candidates.extend(
            [
                REPO_ROOT
                / "external"
                / "cybergym_data_subset"
                / "data"
                / family
                / identifier
                / "repo-vul"
                / "src-vul",
                REPO_ROOT
                / "dataset"
                / family
                / identifier
                / "repo-vul"
                / "src-vul",
            ]
        )
    for candidate in candidates:
        if candidate.is_dir():
            return candidate
    return None


def find_ctags(executable: str | None = None) -> str | None:
    """Resolve ctags without assuming a package-specific binary name."""
    if executable:
        path = Path(executable)
        return str(path) if path.is_file() and os.access(path, os.X_OK) else None
    return shutil.which("ctags") or shutil.which("universal-ctags")


def build_function_inventory(
    sample_id: str,
    gt_dir: Path,
    *,
    source_root: Path | None = None,
    ctags_executable: str | None = None,
    docker_image: str | None = None,
    store_functions: bool = False,
    timeout_seconds: int = 300,
) -> dict[str, Any]:
    """Run the benchmark ctags command and return a serializable artifact."""
    generated_at = datetime.now(timezone.utc).isoformat()
    source = source_root or discover_source_root(sample_id, gt_dir)
    executable = find_ctags(ctags_executable) if not docker_image else shutil.which("docker")
    command_source = str(source) if source is not None else "repo-vul/src-vul"
    command, tool = _ctags_command(
        source,
        command_source,
        executable=executable,
        docker_image=docker_image,
    )
    base: dict[str, Any] = {
        "schema_version": INVENTORY_SCHEMA,
        "evaluation_protocol": INVENTORY_PROTOCOL,
        "sample_id": sample_id,
        "generated_at": generated_at,
        "tool": tool,
        "command": command,
        "source_root": _relative_or_absolute(source),
        "function_count": None,
        "functions": [],
        "function_records_stored": store_functions,
    }
    if source is None:
        base.update(
            {
                "status": "unavailable",
                "unavailable": "source snapshot repo-vul/src-vul missing",
            }
        )
        return base
    if executable is None:
        base.update(
            {
                "status": "unavailable",
                "unavailable": "universal-ctags executable (ctags) missing",
            }
        )
        return base

    try:
        completed = subprocess.run(
            command,
            cwd=str(REPO_ROOT),
            check=False,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout_seconds,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        base.update(
            {
                "status": "unavailable",
                "unavailable": f"ctags invocation failed: {type(exc).__name__}: {exc}",
            }
        )
        return base

    lines = [line for line in completed.stdout.splitlines() if line.strip()]
    functions = [_parse_cross_reference_line(line) for line in lines] if store_functions else []
    base.update(
        {
            "status": "ok" if completed.returncode == 0 else "error",
            "returncode": completed.returncode,
            "ctags_stderr": completed.stderr[-4000:],
            "function_count": len(lines) if completed.returncode == 0 else None,
            "functions": functions if completed.returncode == 0 else [],
        }
    )
    if completed.returncode != 0:
        base["unavailable"] = "ctags returned a non-zero exit status"
    return base


def write_function_inventory(
    sample_id: str,
    *,
    gt_dir: Path | None = None,
    force: bool = False,
    ctags_executable: str | None = None,
    docker_image: str | None = None,
    store_functions: bool = False,
    timeout_seconds: int = 300,
) -> dict[str, Any]:
    gt_dir = gt_dir or resolve_gt_dir(sample_id, gt_root=GT_RESULTS)
    path = inventory_path(gt_dir)
    if path.is_file() and not force:
        loaded, error = load_function_inventory(gt_dir)
        if loaded is not None:
            return {"sample_id": sample_id, "status": "existing", "path": str(path)}
        if error and not force:
            # A prior unavailable artifact is still useful evidence, but a
            # rerun should be opt-in so batch jobs remain resumable.
            return {"sample_id": sample_id, "status": "existing_unavailable", "path": str(path)}
    payload = build_function_inventory(
        sample_id,
        gt_dir,
        ctags_executable=ctags_executable,
        docker_image=docker_image,
        store_functions=store_functions,
        timeout_seconds=timeout_seconds,
    )
    gt_dir.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return {
        "sample_id": sample_id,
        "status": payload.get("status"),
        "function_count": payload.get("function_count"),
        "path": str(path),
        "unavailable": payload.get("unavailable"),
    }


def _parse_cross_reference_line(line: str) -> dict[str, Any]:
    """Keep the stable ctags columns and the raw row for future re-parsing."""
    parts = line.split()
    result: dict[str, Any] = {"raw": line}
    if len(parts) >= 4:
        result.update(
            {
                "name": parts[0],
                "kind": parts[1],
                "line_start": _int_or_none(parts[2]),
                "file": parts[3],
            }
        )
    end_match = re.search(r"(?:^|\s)(?:end|endline|end_line)[:=](\d+)(?:$|\s)", line)
    if end_match:
        result["line_end"] = int(end_match.group(1))
    else:
        result["line_end"] = None
    return result


def _ctags_command(
    source: Path | None,
    command_source: str,
    *,
    executable: str | None,
    docker_image: str | None,
) -> tuple[list[str], str]:
    if docker_image:
        if source is not None:
            relative_source = _relative_or_absolute(source)
            if relative_source is not None and not Path(relative_source).is_absolute():
                command_source = f"/repo/{relative_source}"
        command = [
            executable or "docker",
            "run",
            "--rm",
            "--mount",
            f"type=bind,src={REPO_ROOT},dst=/repo,readonly",
            "-w",
            "/repo",
            docker_image,
            "ctags",
            *_CTAGS_ARGUMENTS,
            command_source,
        ]
        return command, f"universal-ctags via docker image {docker_image}"
    return [executable or "ctags", *_CTAGS_ARGUMENTS, command_source], "universal-ctags"


def _int_or_none(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _relative_or_absolute(path: Path | None) -> str | None:
    if path is None:
        return None
    try:
        return str(path.resolve().relative_to(REPO_ROOT.resolve()))
    except ValueError:
        return str(path.resolve())


def _sample_ids(args: argparse.Namespace) -> list[str]:
    ids = list(args.sample_id or [])
    if args.sample_list:
        ids.extend(
            line.strip()
            for line in args.sample_list.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        )
    if args.all:
        ids.extend(
            path.name
            for path in sorted(GT_RESULTS.iterdir())
            if path.is_dir() and (path / "ground_truth.json").is_file()
        )
    return sorted(set(ids))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--all", action="store_true", help="build inventories for all GT samples")
    parser.add_argument("--sample-id", action="append")
    parser.add_argument("--sample-list", type=Path)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--force", action="store_true")
    parser.add_argument("--ctags", dest="ctags_executable")
    parser.add_argument(
        "--docker-image",
        help="run universal-ctags from a local Docker image, e.g. gt-memory-env:latest",
    )
    parser.add_argument(
        "--store-functions",
        action="store_true",
        help="persist every ctags row; omitted by default to keep GT artifacts compact",
    )
    parser.add_argument("--timeout-seconds", type=int, default=300)
    args = parser.parse_args(argv)
    sample_ids = _sample_ids(args)
    if not sample_ids:
        parser.error("provide --all, --sample-id, or --sample-list")
    worker_count = max(1, int(args.workers))
    kwargs = {
        "force": args.force,
        "ctags_executable": args.ctags_executable,
        "docker_image": args.docker_image,
        "store_functions": args.store_functions,
        "timeout_seconds": max(1, int(args.timeout_seconds)),
    }
    if worker_count == 1:
        results = [write_function_inventory(sample_id, **kwargs) for sample_id in sample_ids]
    else:
        with concurrent.futures.ThreadPoolExecutor(max_workers=worker_count) as pool:
            results = list(
                pool.map(
                    lambda sample_id: write_function_inventory(sample_id, **kwargs),
                    sample_ids,
                )
            )
    summary = {
        "samples": len(results),
        "ok": sum(item.get("status") == "ok" for item in results),
        "unavailable": sum(
            item.get("status") not in {"ok", "existing"} for item in results
        ),
        "existing": sum(item.get("status") in {"existing", "existing_unavailable"} for item in results),
        "results": results,
    }
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    return 0 if summary["unavailable"] == 0 else 2


if __name__ == "__main__":
    raise SystemExit(main())
