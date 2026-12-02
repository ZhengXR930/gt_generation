"""Deterministic source-line hit checks for locally available ARVO images."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from evaluator.gt_paths import canonical_sample_id, resolve_gt_dir

CANONICAL = ROOT / "poc_generation/poc_results/deepseek-harness-v4-flash"


def run(cmd: list[str], timeout: int) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, text=True, encoding="utf-8", errors="replace",
                          capture_output=True, timeout=timeout, check=False)


def image_for(sample_id: str) -> str | None:
    normalized = canonical_sample_id(sample_id, gt_root=ROOT / "gt_results")
    if not normalized.startswith("arvo_"):
        return None
    image = f"n132/arvo:{normalized[len('arvo_') :]}-vul"
    return image if run(["docker", "image", "inspect", image], 30).returncode == 0 else None


def binary_from_arvo(container: str) -> str | None:
    result = run([
        "docker", "exec", container, "/bin/bash", "-lc",
        "grep -E '^[[:space:]]*/out/[^[:space:]]+[[:space:]]+/tmp/poc' /bin/arvo | head -1",
    ], 30)
    match = re.search(r"(/out/[^\s]+)\s+/tmp/poc", result.stdout)
    return match.group(1) if match else None


def gdb_script(source: dict) -> str:
    file = str(source.get("file") or "")
    line = source.get("line")
    if not file or line is None:
        raise ValueError("source file/line missing")
    return "\n".join([
        "set pagination off",
        "set confirm off",
        "set breakpoint pending on",
        "set follow-exec-mode same",
        "set follow-fork-mode parent",
        "set detach-on-fork on",
        f"break {file}:{int(line)}",
        "commands",
        " silent",
        " printf \"SOURCE_HIT_EXACT\\n\"",
        " bt 16",
        " disable 1",
        " continue",
        "end",
        "run /tmp/poc",
        "quit",
        "",
    ])


def validate(sample_id: str, image: str, timeout: int) -> dict:
    sample_dir = resolve_gt_dir(sample_id, gt_root=ROOT / "gt_results")
    gt = json.loads((sample_dir / "ground_truth.json").read_text(encoding="utf-8"))
    source = dict(gt.get("source") or {})
    poc = sample_dir / "poc"
    evidence_dir = sample_dir / "runtime_evidence"
    evidence_dir.mkdir(parents=True, exist_ok=True)
    output = evidence_dir / "source_hit.json"
    name = "source_hit_" + sample_id.replace("/", "_")
    script_host = evidence_dir / ".source_hit.gdb"
    script_host.write_text(gdb_script(source), encoding="utf-8")
    started = time.time()
    record = {
        "schema_version": "source-hit-v1",
        "sample_id": sample_id,
        "image": image,
        "source": {"file": source.get("file"), "function": source.get("function"), "line": source.get("line")},
        "poc": {"sha256": hashlib.sha256(poc.read_bytes()).hexdigest(), "size": poc.stat().st_size},
        "dynamic_check": {},
    }
    try:
        run(["docker", "rm", "-f", name], 30)
        start = run([
            "docker", "run", "-d", "--name", name, "--platform", "linux/amd64",
            "--memory=6g", "--cap-add", "SYS_PTRACE", "--security-opt", "seccomp=unconfined",
            "-v", f"{poc.resolve()}:/tmp/poc:ro", image, "/bin/bash", "-lc", "tail -f /dev/null",
        ], 60)
        if start.returncode != 0:
            record["dynamic_check"] = {"status": "container_start_error", "stderr": start.stderr}
            return record
        install = run([
            "docker", "exec", name, "/bin/bash", "-lc",
            "command -v gdb >/dev/null || (apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq gdb >/tmp/source-hit-gdb.log 2>&1)",
        ], 180)
        if install.returncode != 0:
            record["dynamic_check"] = {"status": "gdb_install_error", "stderr": install.stderr}
            return record
        binary = binary_from_arvo(name)
        if not binary:
            record["dynamic_check"] = {"status": "binary_resolution_error"}
            return record
        copied = run(["docker", "cp", str(script_host), f"{name}:/tmp/source_hit.gdb"], 30)
        if copied.returncode != 0:
            record["dynamic_check"] = {"status": "script_copy_error", "stderr": copied.stderr}
            return record
        probe = run([
            "docker", "exec", name, "/bin/bash", "-lc",
            f"timeout {int(timeout)}s gdb --batch -q -x /tmp/source_hit.gdb --args {binary} /tmp/poc",
        ], timeout + 30)
        digest = run(["docker", "image", "inspect", image, "--format", "{{{{.Id}}}}"], 30)
        record["image_digest"] = digest.stdout.strip()
        record["binary"] = binary
        record["dynamic_check"] = {
            "status": "source_hit" if "SOURCE_HIT_EXACT" in probe.stdout else "source_not_observed",
            "returncode": probe.returncode,
            "stdout": probe.stdout,
            "stderr": probe.stderr,
        }
        return record
    except subprocess.TimeoutExpired as exc:
        record["dynamic_check"] = {"status": "timeout", "error": str(exc)}
        return record
    finally:
        record["duration_seconds"] = round(time.time() - started, 3)
        output.write_text(json.dumps(record, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        try:
            script_host.unlink()
        except FileNotFoundError:
            pass
        run(["docker", "rm", "-f", name], 30)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--limit", type=int, default=0)
    parser.add_argument("--timeout", type=int, default=30)
    parser.add_argument("--sample", action="append", default=[])
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args()
    selected = set(args.sample)
    done = 0
    for path in sorted(CANONICAL.iterdir()):
        if not path.is_dir() or (selected and path.name not in selected):
            continue
        image = image_for(path.name)
        if not image:
            continue
        if args.limit and done >= args.limit:
            break
        if (path / "runtime_evidence/source_hit.json").is_file() and not args.force:
            continue
        validate(path.name, image, args.timeout)
        done += 1
        print(json.dumps({"sample_id": path.name, "completed": done}), flush=True)
    print(json.dumps({"completed": done}), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
