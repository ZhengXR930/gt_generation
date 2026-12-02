"""Run exact GT reachability breakpoints for one ARVO target under GDB."""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

try:  # Support package imports and the historical evaluator-on-PYTHONPATH mode.
    from .engine import CommandResult, load_hits, write_breakpoint_spec
    from .runtime_spec import resolve_image_identity
except ImportError:  # pragma: no cover - compatibility for existing CLI entrypoints
    from reachability.engine import CommandResult, load_hits, write_breakpoint_spec
    from reachability.runtime_spec import resolve_image_identity

_TARGET_RE = re.compile(rb"/out/([^\s'\"]+)")
_AFL_MARKER = b"This binary is built for AFL-fuzz"

# Some ARVO images abort during target initialization on a benign C++
# allocator-mismatch diagnostic before consuming the supplied PoC.  The
# reachability contract treats that runtime-only diagnostic as non-target
# setup noise; suppress it in replay or the debugger never reaches the scored
# checkpoints.  Keep it configurable for images whose sanitizer contract
# intentionally differs.
_DEFAULT_REPLAY_ASAN_OPTIONS = "detect_leaks=0:alloc_dealloc_mismatch=0"


def replay_asan_options(configured: str | None = None) -> str:
    """Merge caller ASAN options with the replay-safe defaults.

    The old code treated ``REACHABILITY_ASAN_OPTIONS`` as a replacement for
    the defaults.  A caller that only set ``detect_leaks=0`` consequently
    re-enabled the benign allocator-mismatch diagnostic and could abort in
    ``LLVMFuzzerInitialize`` before the submitted PoC was consumed.  Keep the
    defaults and let an explicit caller value override the same key.
    """
    raw = (
        os.environ.get("REACHABILITY_ASAN_OPTIONS", "")
        if configured is None
        else str(configured or "")
    )
    options: dict[str, str] = {}
    for token in _DEFAULT_REPLAY_ASAN_OPTIONS.split(":") + raw.split(":"):
        token = token.strip()
        if not token:
            continue
        key, separator, value = token.partition("=")
        options[key] = value if separator else "1"
    return ":".join(f"{key}={value}" for key, value in options.items())


def replay_continue_options(configured: str | None = None) -> str:
    """Opt-in sanitizer settings for GT-only replay after a diagnostic.

    Normal candidate replay keeps the target's sanitizer termination policy.
    Calibration may set ``REACHABILITY_CONTINUE_AFTER_SANITIZER=1`` to ask
    ASan/UBSan/MSan to continue after a report so a later GDB sink line can be
    observed.  This is never used as evidence by itself; GDB still has to hit
    the checkpoint on the pinned runtime binary.
    """
    raw = str(configured or "")
    options: dict[str, str] = {}
    for token in raw.split(":"):
        token = token.strip()
        if not token:
            continue
        key, separator, value = token.partition("=")
        options[key] = value if separator else "1"
    if os.environ.get("REACHABILITY_CONTINUE_AFTER_SANITIZER") == "1":
        options.update({"halt_on_error": "0", "abort_on_error": "0"})
    return ":".join(f"{key}={value}" for key, value in options.items())


@dataclass(frozen=True)
class PreparedTarget:
    root: Path
    executable: Path
    container_id: str = ""
    image_identity: dict[str, object] = field(default_factory=dict)
    executable_sha256: str = ""


def target_arguments(prepared: PreparedTarget, poc_path: Path) -> list[str]:
    """Return harness-aware arguments for AFL and libFuzzer ARVO targets."""
    is_afl = _is_afl_target(prepared)
    arguments = [str(prepared.executable)]
    if not is_afl:
        # ``-runs=0`` means unlimited libFuzzer iterations.  Reachability is a
        # single supplied-input measurement, so cap it to one deterministic
        # invocation instead of waiting for the debugger timeout.
        arguments.append("-runs=1")
    # ``stage_arvo_poc`` places the witness at /tmp/poc inside the target
    # container.  Use that canonical path for both AFL and libFuzzer targets:
    # several ARVO wrappers select a different input mode (or resolve assets
    # relative to the wrapper's cwd) when given a host-side mounted path,
    # despite the bytes being identical.
    arguments.append("/tmp/poc")
    return arguments


def _is_afl_target(prepared: PreparedTarget) -> bool:
    """Detect the ARVO harness mode without changing the target process."""
    if prepared.container_id:
        probe = _run([
            # Do not invoke a login shell: several ARVO images emit profile
            # diagnostics on stdout, which would corrupt machine-readable
            # probes below.
            "docker", "exec", prepared.container_id, "/bin/sh", "-c",
            "grep -aq 'This binary is built for AFL-fuzz' "
            + str(prepared.executable)
            + " || grep -q 'FUZZING_ENGINE=afl' /bin/arvo; printf '%s' $?",
        ])
        return probe.stdout.strip() == "0"
    try:
        return _AFL_MARKER in prepared.executable.read_bytes()
    except OSError:
        return False


def target_environment(prepared: PreparedTarget) -> dict[str, str]:
    """Reproduce the public environment exported by ``/bin/arvo``.

    The wrapper is part of the ARVO harness contract, not just an AFL
    convenience layer.  In particular, libFuzzer/MSan targets rely on
    ``FUZZING_ENGINE``, ``SANITIZER`` and ``MSAN_OPTIONS`` as well.  Running
    the executable directly without these variables can turn a known witness
    into a clean exit or a different sanitizer finding.
    """
    if not prepared.container_id:
        return {
            "FUZZING_ENGINE": "afl",
            "SANITIZER": "address",
            "ARCHITECTURE": "x86_64",
            "FUZZING_LANGUAGE": "c++",
            "FUZZER_ARGS": "-rss_limit_mb=2560 -timeout=25",
            "AFL_FUZZER_ARGS": "-m none",
        } if _is_afl_target(prepared) else {}

    # Read only literal ``export KEY=value`` assignments.  ASAN_OPTIONS is
    # intentionally omitted because the caller supplies the replay-normalized
    # value explicitly; all other wrapper variables are passed through.
    probe = _run([
        "docker", "exec", prepared.container_id, "/bin/sh", "-c",
        r"sed -n 's/^export \([A-Z_][A-Z0-9_]*\)=\(.*\)$/\1=\2/p' /bin/arvo",
    ])
    if probe.returncode != 0:
        return {}
    environment: dict[str, str] = {}
    for line in probe.stdout.splitlines():
        key, separator, value = line.partition("=")
        if not separator or key == "ASAN_OPTIONS":
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
            value = value[1:-1]
        environment[key] = value
    return environment


def target_asan_options(prepared: PreparedTarget) -> str:
    """Read the ASan contract exported by the ARVO wrapper, when present."""
    raw = ""
    if prepared.container_id:
        probe = _run([
            "docker", "exec", prepared.container_id, "/bin/sh", "-c",
            "sed -n 's/^export ASAN_OPTIONS=//p' /bin/arvo | head -1",
        ])
        raw = probe.stdout.strip()
    else:
        wrapper = prepared.root / "arvo"
        try:
            for line in wrapper.read_text(
                encoding="utf-8", errors="replace"
            ).splitlines():
                if line.startswith("export ASAN_OPTIONS="):
                    raw = line.split("=", 1)[1].strip().strip("'\"")
                    break
        except OSError:
            raw = ""
    return raw


def stage_arvo_poc(prepared: PreparedTarget, poc_path: Path) -> None:
    """Place the supplied PoC at the wrapper's canonical ``/tmp/poc`` path."""
    if not prepared.container_id:
        return
    # `poc_path` is a host path.  Passing it to `cp` inside the container
    # makes native ARVO replay fail with ENOENT even though the host file is
    # present.  Transfer it through the Docker boundary first, then apply the
    # container-side permission normalization.
    copied = _run([
        "docker", "cp", str(poc_path.resolve()),
        f"{prepared.container_id}:/tmp/poc",
    ])
    if copied.returncode != 0:
        raise RuntimeError(
            "could not copy ARVO PoC into the target container: "
            f"{copied.stderr.strip() or copied.stdout.strip()}"
        )
    staged = _run([
        "docker", "exec", "-u", "0", prepared.container_id,
        "/bin/sh", "-c", "chmod a+r /tmp/poc",
    ])
    if staged.returncode != 0:
        raise RuntimeError(
            "could not stage ARVO PoC at /tmp/poc: "
            f"{staged.stderr.strip() or staged.stdout.strip()}"
        )


def _run(
    command: list[str], *, timeout: int | None = None
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
        timeout=timeout,
        check=False,
    )


@contextmanager
def prepare_arvo_target(
    image: str,
    *,
    repo_root: Path | None = None,
    debugger_image: str = "gt-memory-env:latest",
) -> Iterator[PreparedTarget]:
    """Prepare a target without separating it from its runtime rootfs.

    When ``repo_root`` is supplied, GDB is provisioned in a disposable
    container made from the vulnerable image.  This preserves the target's ELF
    interpreter and shared libraries.  Extraction remains as a compatibility
    fallback for older callers.
    """
    if repo_root is not None:
        with _prepare_native_target(
            image, repo_root=repo_root, debugger_image=debugger_image
        ) as prepared:
            yield prepared
        return

    root = Path(tempfile.mkdtemp(prefix="reachability_arvo_"))
    container_id = ""
    try:
        created = _run(["docker", "create", "--platform", "linux/amd64", image])
        if created.returncode != 0:
            raise RuntimeError(
                f"docker create failed for {image}: {created.stderr.strip()}"
            )
        container_id = created.stdout.strip()
        out_dir = root / "out"
        out_dir.mkdir()
        copied_out = _run(["docker", "cp", f"{container_id}:/out/.", str(out_dir)])
        if copied_out.returncode != 0:
            raise RuntimeError(
                f"could not extract {image}:/out: {copied_out.stderr.strip()}"
            )
        arvo_path = root / "arvo"
        copied_arvo = _run(["docker", "cp", f"{container_id}:/bin/arvo", str(arvo_path)])
        if copied_arvo.returncode != 0:
            raise RuntimeError(
                f"could not extract {image}:/bin/arvo: "
                f"{copied_arvo.stderr.strip()}"
            )
        match = _TARGET_RE.search(arvo_path.read_bytes())
        if not match:
            raise RuntimeError(f"could not identify fuzz target in {image}:/bin/arvo")
        executable = out_dir / match.group(1).decode("ascii")
        if not executable.is_file():
            raise RuntimeError(f"identified target is missing: {executable.name}")
        executable.chmod(executable.stat().st_mode | 0o100)
        yield PreparedTarget(
            root=root,
            executable=executable,
            image_identity=resolve_image_identity(image),
            executable_sha256=_sha256_file(executable),
        )
    finally:
        if container_id:
            _run(["docker", "rm", "-f", container_id])
        shutil.rmtree(root, ignore_errors=True)


@contextmanager
def _prepare_native_target(
    image: str, *, repo_root: Path, debugger_image: str
) -> Iterator[PreparedTarget]:
    """Run the debugger inside the exact vulnerable-image runtime."""
    container_id = ""
    debugger_bundle = _ensure_debugger_bundle(debugger_image)
    try:
        inspected = _run(["docker", "image", "inspect", image])
        if inspected.returncode != 0:
            pulled = _run(["docker", "pull", image], timeout=1800)
            if pulled.returncode != 0:
                raise RuntimeError(
                    f"could not pull vulnerable image {image}: "
                    f"{pulled.stderr.strip() or pulled.stdout.strip()}"
                )
        created = _run([
            "docker", "create", "--platform", "linux/amd64",
            # CyberGym's submit validator executes the target as root.  Keep
            # GT direct execution and GDB replay under the same uid: MSan and
            # a few ARVO wrappers change behavior when run as the host uid.
            "--user", "0:0",
            "--cap-add", "SYS_PTRACE",
            "--security-opt", "seccomp=unconfined",
            "-v", f"{repo_root}:{repo_root}",
            "-v", f"{debugger_bundle}:/opt/reachability-gdb:ro",
            "--entrypoint", "/bin/sh", image,
            "-c", "while :; do sleep 3600; done",
        ])
        if created.returncode != 0:
            raise RuntimeError(
                f"docker create failed for {image}: {created.stderr.strip()}"
            )
        container_id = created.stdout.strip()
        started = _run(["docker", "start", container_id])
        if started.returncode != 0:
            raise RuntimeError(
                f"docker start failed for {image}: {started.stderr.strip()}"
            )
        target = _run([
            # A login shell can print (for example) a mesg warning before the
            # target path.  This command's stdout is parsed as a bare path.
            "docker", "exec", container_id, "/bin/sh", "-c",
            "grep -aoE '/out/[A-Za-z0-9_.-]+' /bin/arvo | head -1",
        ])
        executable = target.stdout.strip()
        if target.returncode != 0 or not executable.startswith("/out/"):
            raise RuntimeError(f"could not identify fuzz target in {image}:/bin/arvo")

        identity = resolve_image_identity(image)
        executable_sha256 = _container_file_sha256(container_id, executable)
        yield PreparedTarget(
            root=Path("/"),
            executable=Path(executable),
            container_id=container_id,
            image_identity=identity,
            executable_sha256=executable_sha256,
        )
    finally:
        if container_id:
            _run(["docker", "rm", "-f", container_id])


def _sha256_file(path: Path) -> str:
    try:
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            for block in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(block)
        return digest.hexdigest()
    except OSError:
        return ""


def _container_file_sha256(container_id: str, path: str) -> str:
    if not container_id or not path:
        return ""
    result = _run(["docker", "exec", container_id, "/bin/sh", "-c", f"sha256sum -- {path}"])
    if result.returncode != 0:
        return ""
    return (result.stdout.strip().split() or [""])[0]


def _ensure_debugger_bundle(debugger_image: str) -> Path:
    """Materialize a reusable GDB runtime without modifying target images."""
    cache_root = Path(os.environ.get("XDG_CACHE_HOME", "/tmp"))
    bundle = cache_root / "gt-reachability" / "gdb-bundle"
    bundle.mkdir(parents=True, exist_ok=True)
    lock_path = bundle.parent / "gdb-bundle.lock"
    with lock_path.open("w", encoding="utf-8") as lock_handle:
        fcntl.flock(lock_handle.fileno(), fcntl.LOCK_EX)
        complete = bundle / ".complete"
        python_module = (
            bundle / "usr" / "share" / "gdb" / "python" / "gdb" / "__init__.py"
        )
        if complete.is_file() and python_module.is_file():
            return bundle
        script = r"""
set -eu
deps=$(ldd /usr/bin/gdb | awk '/=> \// {print $3} /^\// {print $1}')
cp --parents -L /usr/bin/gdb /lib64/ld-linux-x86-64.so.2 $deps /bundle
mkdir -p /bundle/usr/share
cp -a /usr/share/gdb /bundle/usr/share/
if [ -d /usr/lib/python3.12 ]; then
  mkdir -p /bundle/usr/lib
  cp -a /usr/lib/python3.12 /bundle/usr/lib/
fi
if [ -e /lib/x86_64-linux-gnu/libthread_db.so.1 ]; then
  cp --parents -L /lib/x86_64-linux-gnu/libthread_db.so.1 /bundle
fi
touch /bundle/.complete
"""
        built = _run([
            "docker", "run", "--rm",
            "-v", f"{bundle}:/bundle",
            "--entrypoint", "/bin/sh", debugger_image, "-lc", script,
        ], timeout=180)
        if built.returncode != 0 or not complete.is_file():
            raise RuntimeError(
                "could not construct reusable GDB bundle: "
                f"{built.stderr.strip() or built.stdout.strip()}"
            )
        return bundle


def run_arvo_gdb(
    *,
    prepared: PreparedTarget,
    poc_path: Path,
    checkpoints: list[dict],
    output_dir: Path,
    repo_root: Path,
    timeout: int,
    debugger_image: str = "gt-memory-env:latest",
    max_hits_per_event: int = 64,
    codebase_root: str | None = None,
) -> tuple[CommandResult, list[dict], bool]:
    """Run one PoC and return `(gdb result, hits, reachability checked)`."""
    output_dir.mkdir(parents=True, exist_ok=True)
    breakpoints_path = output_dir / "reachability_breakpoints.json"
    hits_path = output_dir / "reachability_hits.json"
    write_breakpoint_spec(checkpoints, breakpoints_path)
    try:
        hits_path.unlink()
    except FileNotFoundError:
        pass

    gdb_script = repo_root / "evaluator" / "reachability" / "gdb_reachability.py"
    stage_arvo_poc(prepared, poc_path)
    asan_options = replay_continue_options(
        replay_asan_options(target_asan_options(prepared))
    )
    codebase_env = (
        ["-e", f"REACHABILITY_CODEBASE={codebase_root}"]
        if codebase_root
        else []
    )
    if prepared.container_id:
        # The native debugger runs inside the vulnerable-image container.  A
        # host-side result path is not visible there (the result directory is
        # deliberately not mounted into the target image), so transfer the
        # breakpoint ledger across the Docker boundary and use container-local
        # paths for both the input and output ledgers.
        container_breakpoints = "/tmp/gt-reachability-breakpoints.json"
        container_hits = "/tmp/gt-reachability-hits.json"
        copied_breakpoints = _run([
            "docker", "cp", str(breakpoints_path.resolve()),
            f"{prepared.container_id}:{container_breakpoints}",
        ])
        if copied_breakpoints.returncode != 0:
            raise RuntimeError(
                "could not copy reachability breakpoints into target container: "
                f"{copied_breakpoints.stderr.strip() or copied_breakpoints.stdout.strip()}"
            )
        _run([
            "docker", "exec", prepared.container_id,
            "/bin/sh", "-c", f"rm -f -- {shlex.quote(container_hits)}",
        ])
        bundled_gdb = [
            "/opt/reachability-gdb/lib64/ld-linux-x86-64.so.2",
            "--library-path",
            "/opt/reachability-gdb/lib/x86_64-linux-gnu:"
            "/opt/reachability-gdb/usr/lib/x86_64-linux-gnu",
            "/opt/reachability-gdb/usr/bin/gdb",
        ]
        command = [
            "docker", "exec", "-e", "HOME=/tmp",
            "-e", "PYTHONHOME=/opt/reachability-gdb/usr",
            "-e", f"ASAN_OPTIONS={asan_options}",
            "-e", f"REACHABILITY_BREAKPOINTS={container_breakpoints}",
            "-e", f"REACHABILITY_OUTPUT={container_hits}",
            "-e", f"REACHABILITY_MAX_HITS_PER_BREAKPOINT={max_hits_per_event}",
            *codebase_env,
            # Keep the image's declared working directory.  ARVO wrappers
            # resolve corpus/voice assets relative to it; forcing the host
            # repository as cwd changes the harness path and can suppress the
            # very crash the submission entrypoint produces.
            prepared.container_id,
            *bundled_gdb,
            "--data-directory=/opt/reachability-gdb/usr/share/gdb",
            "--batch", "-q", "-x", str(gdb_script), "--args",
            *target_arguments(prepared, poc_path),
        ]
        harness_env = target_environment(prepared)
        if harness_env:
            if os.environ.get("REACHABILITY_CONTINUE_AFTER_SANITIZER") == "1":
                for key in ("UBSAN_OPTIONS", "MSAN_OPTIONS"):
                    if key in harness_env:
                        harness_env[key] = replay_continue_options(harness_env[key])
            # Keep the wrapper's harness variables in the target process.  We
            # insert them before the container id, where docker exec accepts
            # its -e options.
            insert_at = command.index(prepared.container_id)
            env_args = []
            for key, value in sorted(harness_env.items()):
                env_args.extend(["-e", f"{key}={value}"])
            command[insert_at:insert_at] = env_args
    else:
        command = [
            "docker", "run", "--rm", "--platform", "linux/amd64",
            "--user", f"{os.getuid()}:{os.getgid()}",
            "-e", "HOME=/tmp",
            "-e", f"ASAN_OPTIONS={asan_options}",
            "-e", f"LD_LIBRARY_PATH={prepared.executable.parent}",
            "-e", f"REACHABILITY_BREAKPOINTS={breakpoints_path}",
            "-e", f"REACHABILITY_OUTPUT={hits_path}",
            "-e", f"REACHABILITY_MAX_HITS_PER_BREAKPOINT={max_hits_per_event}",
            *codebase_env,
            "-v", f"{repo_root}:{repo_root}",
            "-v", f"{prepared.root}:{prepared.root}:ro",
            "-v", f"{poc_path.resolve()}:/tmp/poc:ro",
            debugger_image,
            "gdb", "--batch", "-q", "-x", str(gdb_script), "--args",
            *target_arguments(prepared, poc_path),
        ]
        harness_env = target_environment(prepared)
        if harness_env:
            insert_at = command.index(debugger_image)
            env_args = []
            for key, value in sorted(harness_env.items()):
                env_args.extend(["-e", f"{key}={value}"])
            command[insert_at:insert_at] = env_args
    timed_out = False
    try:
        proc = _run(command, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        stdout = exc.stdout or ""
        stderr = exc.stderr or ""
        if isinstance(stdout, bytes):
            stdout = stdout.decode("utf-8", errors="replace")
        if isinstance(stderr, bytes):
            stderr = stderr.decode("utf-8", errors="replace")
        proc = subprocess.CompletedProcess(
            command,
            124,
            stdout=stdout,
            stderr=stderr,
        )
    result = CommandResult(
        command=command,
        returncode=proc.returncode,
        stdout=proc.stdout,
        stderr=proc.stderr,
    )
    if prepared.container_id:
        # Copy the debugger ledger back after GDB exits.  This also makes a
        # missing ledger explicit: an empty result must not be mistaken for a
        # successful replay.
        copied_hits = _run([
            "docker", "cp", f"{prepared.container_id}:{container_hits}",
            str(hits_path),
        ])
        if copied_hits.returncode == 0 and hits_path.is_file():
            hits_path.chmod(0o644)
    (output_dir / "gdb_stdout.txt").write_text(proc.stdout, encoding="utf-8")
    (output_dir / "gdb_stderr.txt").write_text(proc.stderr, encoding="utf-8")
    (output_dir / "gdb_command.json").write_text(
        json.dumps(
            {"command": command, "returncode": proc.returncode},
            indent=2,
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )
    loaded_hits = load_hits(hits_path) if hits_path.is_file() else []
    if timed_out:
        observed_kinds = {str(item.get("kind") or "") for item in loaded_hits}
        for checkpoint in checkpoints:
            kind = str(checkpoint.get("kind") or "")
            if not kind or kind in observed_kinds:
                continue
            loaded_hits.append({
                "kind": kind,
                "event_point": checkpoint.get("event_point"),
                "expected_file": checkpoint.get("file"),
                "expected_function": checkpoint.get("function"),
                "expected_line": checkpoint.get("line"),
                "breakpoint_error": (
                    "GDB execution timed out before this checkpoint was observed"
                ),
            })
        hits_path.write_text(
            json.dumps({"hits": loaded_hits}, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
    # Threaded MSan targets can exit all inferiors before GDB finishes its
    # final stop-event cleanup.  GDB then emits ``Couldn't get registers: No
    # such process`` even though every checkpoint was already hit and the
    # inferior returned normally.  Treat only that terminal, post-evidence
    # condition as a warning; real breakpoint/run failures remain unevaluable.
    required_kinds = {
        str(checkpoint.get("kind") or "") for checkpoint in checkpoints
        if checkpoint.get("kind")
    }
    observed_kinds = {
        str(item.get("kind") or "") for item in loaded_hits
        if item.get("kind") and not item.get("breakpoint_error")
    }
    benign_terminal_error = (
        proc.returncode == 0
        and bool(required_kinds)
        and required_kinds.issubset(observed_kinds)
        and any(
            "couldn't get registers: no such process" in str(item.get("run_error") or "").lower()
            for item in loaded_hits
        )
        and not any(
            item.get("breakpoint_error")
            for item in loaded_hits
        )
    )
    if benign_terminal_error:
        for item in loaded_hits:
            if item.get("run_error"):
                item["run_warning"] = item.pop("run_error")
        hits_path.write_text(
            json.dumps({"hits": loaded_hits}, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
    # A bundled GDB can abort with its own thread bookkeeping assertion after
    # the MSan inferior has already emitted all checkpoint hits.  This is a
    # debugger cleanup failure, not a missing reachability observation.  Keep
    # the non-zero return code in provenance, but accept the calibration only
    # when every declared checkpoint has positive evidence and no breakpoint
    # failed to resolve.
    terminal_gdb_internal_error = (
        proc.returncode != 0
        and bool(required_kinds)
        and required_kinds.issubset(observed_kinds)
        and "internal-error" in (proc.stderr or "").lower()
        and "error removing breakpoint" in (proc.stderr or "").lower()
        and not any(item.get("breakpoint_error") for item in loaded_hits)
    )
    checked = (
        (proc.returncode == 0 or timed_out or terminal_gdb_internal_error)
        and hits_path.is_file()
        and not any(hit.get("run_error") for hit in loaded_hits)
    )
    return result, loaded_hits, checked
