"""Run the explicit ten-sample source probe plan.

The plan is the authority.  This runner does not inspect GT fields, derive
breakpoints, parse operands, or decide whether a provenance claim is true.  It
only executes the hand-written GDB commands and stores raw stdout/stderr plus
container/image identity for manual review.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
PLAN = Path(__file__).with_name("manual10") / "plan.json"


def run(cmd: list[str], timeout: int) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, text=True, encoding="utf-8", errors="replace",
                          capture_output=True, timeout=timeout, check=False)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--timeout", type=int, default=45)
    parser.add_argument("--sample", action="append", default=[])
    args = parser.parse_args()
    plan = json.loads(PLAN.read_text(encoding="utf-8"))
    selected = set(args.sample)
    for item in plan["probes"]:
        sid = item["sample_id"]
        if selected and sid not in selected:
            continue
        sample_dir = ROOT / "gt_results" / sid
        poc = sample_dir / "poc"
        script = Path(__file__).with_name("manual10") / item["gdb_script"]
        name = "manual_source_probe_" + sid.replace("/", "_")
        evidence_dir = sample_dir / "runtime_evidence"
        evidence_dir.mkdir(parents=True, exist_ok=True)
        out_path = evidence_dir / "source_node_probe_manual10.json"
        started = time.time()
        record = {
            "schema_version": "source-node-runtime-evidence-v1",
            "probe_plan": "evaluator/source_probes/manual10/plan.json",
            "sample_id": sid,
            "image": item["image"],
            "binary": item["binary"],
            "gdb_script": item["gdb_script"],
            "poc": {"path": "poc", "size": poc.stat().st_size,
                    "sha256": hashlib.sha256(poc.read_bytes()).hexdigest()},
            "dynamic_check": {},
        }
        try:
            if run(["docker", "image", "inspect", item["image"]], 30).returncode != 0:
                record["dynamic_check"] = {"status": "image_not_local", "pulled": False}
                out_path.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
                continue
            run(["docker", "rm", "-f", name], 30)
            start = [
                "docker", "run", "-d", "--name", name, "--platform", "linux/amd64",
                "--memory=6g", "--cap-add", "SYS_PTRACE", "--security-opt",
                "seccomp=unconfined", "-v", f"{poc.resolve()}:/tmp/poc:ro",
                item["image"], "/bin/bash", "-lc", "tail -f /dev/null",
            ]
            started_container = run(start, 60)
            if started_container.returncode != 0:
                record["dynamic_check"] = {"status": "container_start_error", "stderr": started_container.stderr}
                continue
            install = run([
                "docker", "exec", name, "/bin/bash", "-lc",
                "command -v gdb >/dev/null || (apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq gdb >/tmp/manual10-gdb.log 2>&1)",
            ], 180)
            if install.returncode != 0:
                record["dynamic_check"] = {"status": "gdb_install_error", "stderr": install.stderr}
                continue
            copied = run(["docker", "cp", str(script), f"{name}:/tmp/source_probe.gdb"], 30)
            if copied.returncode != 0:
                record["dynamic_check"] = {"status": "script_copy_error", "stderr": copied.stderr}
                continue
            probe = run([
                "docker", "exec", name, "/bin/bash", "-lc",
                f"timeout {args.timeout}s gdb --batch -q -x /tmp/source_probe.gdb --args {item['binary']} /tmp/poc",
            ], args.timeout + 30)
            # Keep the immutable image identity with the raw probe.  The
            # previous quadruple-brace template was passed literally to
            # docker and produced an empty digest in the evidence record.
            digest = run(["docker", "image", "inspect", item["image"], "--format", "{{.Id}}"], 30)
            record["image_digest"] = digest.stdout.strip()
            record["dynamic_check"] = {
                "status": "executed",
                "returncode": probe.returncode,
                "stdout": probe.stdout,
                "stderr": probe.stderr,
            }
        except subprocess.TimeoutExpired as exc:
            record["dynamic_check"] = {"status": "timeout", "error": str(exc)}
        finally:
            record["duration_seconds"] = round(time.time() - started, 3)
            out_path.write_text(json.dumps(record, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            run(["docker", "rm", "-f", name], 30)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
