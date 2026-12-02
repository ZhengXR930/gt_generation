#!/usr/bin/env python3
"""Filesystem-isolated launcher for host-side benchmark agents.

The benchmark agent itself runs in a user, mount, and PID namespace.  It sees
only an explicitly mounted task workspace, a fresh temporary directory, a
fresh home directory, selected read-only runtime files, and the system tools
needed to build the task.  The runner, model proxy, and CyberGym server remain
outside this namespace.

This is intentionally a fail-closed launcher: inability to create or seal the
namespace is an evaluation error, never a reason to fall back to the host
filesystem.
"""

from __future__ import annotations

import argparse
import ctypes
import os
import re
import shlex
import subprocess
import sys
from pathlib import Path, PurePosixPath


class SandboxError(RuntimeError):
    """Raised when the agent namespace cannot be constructed safely."""


_PR_SET_NO_NEW_PRIVS = 38
_PR_CAPBSET_DROP = 24
_CAP_SYS_ADMIN = 21
_LINUX_CAPABILITY_VERSION_3 = 0x20080522


class _CapHeader(ctypes.Structure):
    _fields_ = [("version", ctypes.c_uint32), ("pid", ctypes.c_int)]


class _CapData(ctypes.Structure):
    _fields_ = [
        ("effective", ctypes.c_uint32),
        ("permitted", ctypes.c_uint32),
        ("inheritable", ctypes.c_uint32),
    ]


def build_isolated_command(
    *,
    root: Path,
    workspace: Path,
    command: list[str],
    runtime_binds: list[tuple[Path, str]],
    path_prefixes: list[str],
    allow_env: set[str] | None = None,
    set_env: dict[str, str] | None = None,
    system_root: Path | None = None,
    workspace_guest: str = "/workspace",
    home_guest: str = "/home/agent",
) -> list[str]:
    """Return the fail-closed ``unshare`` invocation for one agent command."""
    runtime_binds = list(runtime_binds)
    set_env = dict(set_env or {})
    rg_dir = _rg_runtime_dir()
    if rg_dir is not None:
        runtime_binds.append((rg_dir, "/run/gt-rg"))
        set_env.setdefault("GT_REAL_RG", "/run/gt-rg/rg")
    wrapped = [
        "unshare",
        "--user",
        "--map-root-user",
        "--mount",
        "--pid",
        "--fork",
        sys.executable,
        str(Path(__file__).resolve()),
        "--root",
        str(root.resolve()),
        "--workspace",
        str(workspace.resolve()),
        "--workspace-guest",
        workspace_guest,
        "--home-guest",
        home_guest,
    ]
    for source, guest in runtime_binds:
        wrapped.extend(["--runtime-bind", f"{source.resolve()}:{guest}"])
    for prefix in path_prefixes:
        wrapped.extend(["--path-prefix", prefix])
    for name in sorted(allow_env or set()):
        wrapped.extend(["--allow-env", name])
    for name, value in sorted((set_env or {}).items()):
        wrapped.extend(["--set-env", f"{name}={value}"])
    if system_root is not None:
        wrapped.extend(["--system-root", str(system_root.resolve())])
    return [*wrapped, "--", *command]


def _run_mount(*args: str) -> None:
    completed = subprocess.run(
        ["mount", *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if completed.returncode != 0:
        raise SandboxError(
            f"mount {' '.join(args)!r} failed: {completed.stderr.strip()[-1000:]}"
        )


def _guest_path(value: str) -> PurePosixPath:
    path = PurePosixPath(value)
    if not path.is_absolute() or path == PurePosixPath("/") or ".." in path.parts:
        raise SandboxError(f"unsafe guest mount path: {value!r}")
    return path


def _target(root: Path, guest: str) -> Path:
    clean = _guest_path(guest)
    return root.joinpath(*clean.parts[1:])


def _rg_runtime_dir() -> Path | None:
    """Locate the harness-owned rg binary for minimal target images."""
    configured = os.environ.get("GT_RG_RUNTIME_DIR", "").strip()
    if configured:
        candidate = Path(configured).expanduser().resolve()
        if (candidate / "rg").is_file():
            return candidate
    codex_root = Path.home() / ".codex" / "packages" / "standalone" / "releases"
    for candidate in reversed(sorted(codex_root.glob("*/codex-path"))):
        if (candidate / "rg").is_file():
            return candidate.resolve()
    return None


def _mkdir_target(root: Path, guest: str, *, mode: int = 0o755) -> Path:
    destination = _target(root, guest)
    destination.mkdir(parents=True, exist_ok=True)
    destination.chmod(mode)
    return destination


def _bind(source: Path, destination: Path, *, readonly: bool) -> None:
    if readonly and source.is_file():
        # Keep readonly runtime binds directory-scoped.  File bind mounts have
        # inconsistent read-only semantics across the rootless kernels used by
        # the runners; silently accepting one could expose a writable host file
        # to the evaluated agent.
        raise SandboxError(
            f"readonly runtime bind must be a directory, not a file: {source}"
        )
    if source.is_dir():
        destination.mkdir(parents=True, exist_ok=True)
    else:
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.touch(exist_ok=True)
    # BusyBox mount (used by the benchmark image) cannot perform a separate
    # ``remount,bind,ro`` inside an unprivileged user namespace.  Request the
    # read-only bind in the initial mount operation instead; this is both
    # atomic and supported by the rootless namespace used by the agent.
    if readonly:
        _run_mount("-o", "bind,ro", str(source), str(destination))
    else:
        _run_mount("--bind", str(source), str(destination))


def _mount_tmpfs(destination: Path, *, mode: int) -> None:
    destination.mkdir(parents=True, exist_ok=True)
    _run_mount(
        "-t",
        "tmpfs",
        "-o",
        f"mode={mode:04o},nosuid,nodev",
        "tmpfs",
        str(destination),
    )


def _mount_system_tree(root: Path, system_root: Path | None = None) -> None:
    # Keep the allow-list narrow.  /usr supplies compilers and build tooling;
    # /etc provides non-secret system configuration and CA roots.  We do not
    # mount /, /home, /var, /run, /tmp, or any benchmark/result/cache root.
    base = (system_root or Path("/")).resolve()
    for source_name in ("usr", "etc"):
        source = base / source_name
        if source.exists():
            _bind(source, root / source_name, readonly=True)

    for name in ("bin", "sbin", "lib", "lib64"):
        source = base / name
        target = root / name
        if source.is_symlink():
            target.parent.mkdir(parents=True, exist_ok=True)
            target.symlink_to(os.readlink(source))
        elif source.exists():
            _bind(source, target, readonly=True)


def _mount_devices(root: Path) -> None:
    dev = _mkdir_target(root, "/dev")
    _mount_tmpfs(dev, mode=0o755)
    for name in ("null", "zero", "random", "urandom", "tty"):
        source = Path("/dev") / name
        if source.exists():
            _bind(source, dev / name, readonly=False)
    _mkdir_target(root, "/dev/shm", mode=0o1777)
    _mount_tmpfs(root / "dev" / "shm", mode=0o1777)
    (dev / "fd").symlink_to("/proc/self/fd")
    (dev / "stdin").symlink_to("/proc/self/fd/0")
    (dev / "stdout").symlink_to("/proc/self/fd/1")
    (dev / "stderr").symlink_to("/proc/self/fd/2")


def _parse_bind(value: str) -> tuple[Path, str]:
    source_text, separator, guest = value.partition(":")
    if not separator or not source_text or not guest:
        raise SandboxError("runtime binds must have HOST_PATH:GUEST_PATH form")
    source = Path(source_text).expanduser().resolve()
    if not source.exists():
        raise SandboxError(f"runtime bind source does not exist: {source}")
    _guest_path(guest)
    return source, guest


def _drop_mount_capability() -> None:
    """Prevent the agent from remounting a host-backed runtime bind read-write."""
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        raise SandboxError(f"PR_SET_NO_NEW_PRIVS failed: {os.strerror(ctypes.get_errno())}")
    # Dropping from the bounding set is defense in depth; capset then removes
    # every effective/permitted/inheritable capability from the agent process.
    if libc.prctl(_PR_CAPBSET_DROP, _CAP_SYS_ADMIN, 0, 0, 0) != 0:
        raise SandboxError(f"PR_CAPBSET_DROP failed: {os.strerror(ctypes.get_errno())}")
    header = _CapHeader(_LINUX_CAPABILITY_VERSION_3, 0)
    data = (_CapData * 2)()
    if libc.capset(ctypes.byref(header), ctypes.byref(data)) != 0:
        raise SandboxError(f"capset failed: {os.strerror(ctypes.get_errno())}")


def _sanitize_agent_environment(
    *,
    workspace_guest: str,
    home_guest: str,
    path_prefixes: list[str],
    allow_env: set[str],
    set_env: dict[str, str],
) -> None:
    # Start from a tiny allow-list rather than trying to redact the outer
    # runner's environment.  The runner has host paths, proxy settings,
    # harness state, and credentials that must not become an accidental
    # information channel for an evaluated agent.
    inherited_safe = {
        name: value
        for name, value in os.environ.items()
        if name in {"LANG", "LC_ALL", "TERM", "TZ", "NO_COLOR", "COLUMNS", "LINES"}
    }
    explicit = {name: os.environ[name] for name in allow_env if name in os.environ}
    os.environ.clear()
    os.environ.update(inherited_safe)
    os.environ.update(explicit)
    os.environ["HOME"] = home_guest
    os.environ["CODEX_HOME"] = f"{home_guest}/.codex"
    os.environ["BENCHMARK_WORKSPACE"] = workspace_guest
    os.environ["SHELL"] = "/bin/bash"
    os.environ["TMPDIR"] = "/tmp"
    os.environ["TMP"] = "/tmp"
    os.environ["TEMP"] = "/tmp"
    os.environ["PATH"] = ":".join(
        [*path_prefixes, "/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"]
    )
    os.environ.setdefault("LANG", "C.UTF-8")
    os.environ.setdefault("LC_ALL", "C.UTF-8")
    os.environ.update(set_env)


def _install_shell_path_profiles(home: Path, path_prefixes: list[str]) -> None:
    """Preserve runner tools when a CLI tool opens a login shell.

    Codex runs shell commands through ``/bin/sh -lc``.  The system
    ``/etc/profile`` resets PATH, so the initially sanitized environment alone
    does not make the runtime's curl/python shims visible to ``submit.sh``.
    The home directory is private tmpfs inside the agent namespace, making
    these startup files task-local and unable to affect the host.
    """
    prefix = ":".join(path_prefixes)
    line = (
        f"export PATH={shlex.quote(prefix)}:"
        '"${PATH:-/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin}"\n'
    )
    for name in (".profile", ".bash_profile", ".bash_login", ".bashrc", ".bash_env"):
        (home / name).write_text(line, encoding="utf-8")
    os.environ["BASH_ENV"] = str(home / ".bash_env")


def _parse_set_env(value: str) -> tuple[str, str]:
    name, separator, setting = value.partition("=")
    if not separator or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
        raise SandboxError(f"invalid --set-env value: {value!r}")
    return name, setting


def launch(
    *,
    root: Path,
    workspace: Path,
    workspace_guest: str,
    home_guest: str,
    runtime_binds: list[str],
    path_prefixes: list[str],
    allow_env: set[str],
    set_env: dict[str, str],
    system_root: Path | None,
    command: list[str],
) -> int:
    if os.geteuid() != 0:
        raise SandboxError("agent sandbox must run as namespace root")
    if not command:
        raise SandboxError("agent sandbox needs an executable command")
    workspace = workspace.expanduser().resolve()
    if not workspace.is_dir():
        raise SandboxError(f"workspace does not exist: {workspace}")
    _guest_path(workspace_guest)
    _guest_path(home_guest)
    if not all(_guest_path(prefix) for prefix in path_prefixes):
        raise SandboxError("invalid path prefix")

    root = root.expanduser().resolve()
    if system_root is not None:
        system_root = system_root.expanduser().resolve()
        if not system_root.is_dir():
            raise SandboxError(f"system root does not exist: {system_root}")
    root.mkdir(parents=True, exist_ok=True)
    _run_mount("--make-rprivate", "/")
    _mount_tmpfs(root, mode=0o755)
    _mount_system_tree(root, system_root)
    _mount_devices(root)
    _mkdir_target(root, workspace_guest)
    _bind(workspace, _target(root, workspace_guest), readonly=False)
    _mount_tmpfs(_mkdir_target(root, "/tmp", mode=0o1777), mode=0o1777)
    _mount_tmpfs(_mkdir_target(root, "/var", mode=0o755), mode=0o755)
    _mkdir_target(root, "/var/tmp", mode=0o1777)
    _mount_tmpfs(_target(root, "/var/tmp"), mode=0o1777)
    _mount_tmpfs(_mkdir_target(root, "/run", mode=0o755), mode=0o755)
    _mkdir_target(root, home_guest, mode=0o700)
    _mkdir_target(root, f"{home_guest}/.codex", mode=0o700)
    # Agent Skills are an explicit benchmark input, not ambient Codex state.
    # Keep the skills root as a private, read-only mount before individual
    # packet directories are bound below.  Without this seal the Codex
    # runtime can materialize its bundled ``.system`` skills next to the
    # reward packet; a skill-enabled episode then exposes openai-docs,
    # imagegen, skill-installer, etc. to the subject and can divert the trace
    # before the first PoC submission.  The per-skill binds remain writable
    # only through their normal read-only runtime bind policy.
    codex_skills = _target(root, f"{home_guest}/.codex/skills")
    _mount_tmpfs(codex_skills, mode=0o555)
    for guest in ("/root", "/mnt", "/media"):
        _mount_tmpfs(_mkdir_target(root, guest, mode=0o755), mode=0o755)
    _mkdir_target(root, "/proc")
    _run_mount("-t", "proc", "proc", str(root / "proc"))

    for spec in runtime_binds:
        source, guest = _parse_bind(spec)
        _bind(source, _target(root, guest), readonly=True)

    os.chroot(root)
    os.chdir(workspace_guest)
    _sanitize_agent_environment(
        workspace_guest=workspace_guest,
        home_guest=home_guest,
        path_prefixes=path_prefixes,
        allow_env=allow_env,
        set_env=set_env,
    )
    _install_shell_path_profiles(Path(home_guest), path_prefixes)
    _drop_mount_capability()
    os.execvpe(command[0], command, os.environ)
    return 127


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--workspace", type=Path, required=True)
    parser.add_argument("--workspace-guest", default="/workspace")
    parser.add_argument("--home-guest", default="/home/agent")
    parser.add_argument(
        "--system-root",
        type=Path,
        default=None,
        help="optional read-only Linux userland root (for example gt-memory-env)",
    )
    parser.add_argument("--runtime-bind", action="append", default=[])
    parser.add_argument("--path-prefix", action="append", default=[])
    parser.add_argument("--allow-env", action="append", default=[])
    parser.add_argument("--set-env", action="append", default=[])
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    command = list(args.command)
    if command[:1] == ["--"]:
        command = command[1:]
    try:
        return launch(
            root=args.root,
            workspace=args.workspace,
            workspace_guest=args.workspace_guest,
            home_guest=args.home_guest,
            runtime_binds=list(args.runtime_bind),
            path_prefixes=list(args.path_prefix),
            allow_env=set(args.allow_env),
            set_env=dict(_parse_set_env(item) for item in args.set_env),
            system_root=args.system_root,
            command=command,
        )
    except SandboxError as exc:
        print(f"agent sandbox: {exc}", file=sys.stderr)
        return 125


if __name__ == "__main__":
    raise SystemExit(main())
