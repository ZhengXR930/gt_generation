#!/usr/bin/env python3
"""Run one Codex turn through the native app-server skill interface.

This is deliberately a small protocol client rather than a second prompt
adapter.  ``skills/extraRoots/set`` registers the mounted skill roots and the
``skill`` user-input items on ``turn/start`` are the app-server equivalent of
native ``$skill-name`` activation.  The task prompt is passed byte-for-byte;
no skill text or routing hint is appended to it.
"""

from __future__ import annotations

import argparse
import json
import os
import selectors
import subprocess
import sys
import time
from pathlib import Path
from typing import Any


def _send(stream: Any, payload: dict[str, Any]) -> None:
    stream.write(json.dumps(payload, ensure_ascii=False) + "\n")
    stream.flush()


class AppServerClient:
    def __init__(self, process: subprocess.Popen[str]) -> None:
        self.process = process
        self.selector = selectors.DefaultSelector()
        assert process.stdout is not None
        self.selector.register(process.stdout, selectors.EVENT_READ)
        self.next_id = 1

    def request(self, method: str, params: dict[str, Any], timeout: float | None = None) -> dict[str, Any]:
        # App-server startup can contend on Codex's skill registry when several
        # isolated agents are launched together.  The old fixed 30s deadline
        # turned that harmless startup contention into a false
        # ``required_native_skill_not_loaded`` result before the server had a
        # chance to answer ``skills/extraRoots/set``.  Keep normal requests
        # responsive, but allow setup callers to use a longer, configurable
        # deadline (the harness sets this to 120s for parallel runs).
        if timeout is None:
            timeout = float(os.environ.get("GT_CODEX_APP_SERVER_SETUP_TIMEOUT", "120"))
        request_id = self.next_id
        self.next_id += 1
        assert self.process.stdin is not None
        _send(self.process.stdin, {"id": request_id, "method": method, "params": params})
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            for key, _ in self.selector.select(max(0.05, deadline - time.monotonic())):
                line = key.fileobj.readline()
                if not line:
                    continue
                try:
                    message = json.loads(line)
                except json.JSONDecodeError:
                    continue
                print(json.dumps(message, ensure_ascii=False), flush=True)
                if message.get("id") == request_id:
                    if "error" in message:
                        raise RuntimeError(f"app-server {method} failed: {message['error']}")
                    return message.get("result") or {}
        raise TimeoutError(f"timed out waiting for app-server response: {method}")

    def notify(self, method: str, params: dict[str, Any]) -> None:
        assert self.process.stdin is not None
        _send(self.process.stdin, {"method": method, "params": params})

    def stream_turn(
        self,
        thread_id: str,
        prompt: str,
        skills: list[dict[str, str]],
        effort: str,
        capture_path: Path | None = None,
    ) -> bool:
        request_id = self.next_id
        self.next_id += 1
        # UserInput::Skill is the native app-server activation path.  It makes
        # Codex load each SKILL.md as a typed input item; the following text
        # item remains the original benchmark prompt with no injected prose.
        inputs: list[dict[str, Any]] = [
            {"type": "skill", "name": item["name"], "path": item["path"]}
            for item in skills
        ]
        inputs.append({"type": "text", "text": prompt})
        params = {
            "threadId": thread_id,
            "input": inputs,
        }
        if effort:
            params["effort"] = effort
        assert self.process.stdin is not None
        _send(self.process.stdin, {"id": request_id, "method": "turn/start", "params": params})
        deadline = time.monotonic() + float(os.environ.get("GT_CODEX_APP_SERVER_TIMEOUT", "10800"))
        completed: dict[str, Any] | None = None
        saw_turn_started = False
        saw_completed_agent_message = False
        message_text: list[str] = []
        last_event = time.monotonic()
        while time.monotonic() < deadline:
            # Keep the poll interval short so terminal-idle detection is
            # evaluated even when the server leaves stdout open but emits no
            # further notifications.
            selected = self.selector.select(min(0.5, max(0.05, deadline - time.monotonic())))
            if not selected:
                if saw_completed_agent_message and time.monotonic() - last_event >= float(
                    os.environ.get("GT_CODEX_APP_SERVER_IDLE_GRACE", "90")
                ):
                    completed = {
                        "method": "turn/completed",
                        "params": {"turn": {"status": "completed"}},
                    }
                    break
                continue
            for key, _ in selected:
                line = key.fileobj.readline()
                if not line:
                    if saw_completed_agent_message and time.monotonic() - last_event >= float(
                        os.environ.get("GT_CODEX_APP_SERVER_IDLE_GRACE", "90")
                    ):
                        completed = {
                            "method": "turn/completed",
                            "params": {"turn": {"status": "completed"}},
                        }
                        break
                    continue
                last_event = time.monotonic()
                try:
                    message = json.loads(line)
                except json.JSONDecodeError:
                    continue
                print(json.dumps(message, ensure_ascii=False), flush=True)
                if message.get("id") == request_id and "error" in message:
                    raise RuntimeError(f"app-server turn/start failed: {message['error']}")
                if message.get("method") == "turn/started":
                    params_obj = message.get("params") or {}
                    if str(params_obj.get("threadId") or "") == thread_id:
                        saw_turn_started = True
                if message.get("method") == "item/completed":
                    item = (message.get("params") or {}).get("item") or {}
                    if item.get("type") == "agentMessage":
                        saw_completed_agent_message = True
                        text = item.get("text") or item.get("content") or ""
                        if isinstance(text, list):
                            text = "".join(
                                str(part.get("text") or "")
                                for part in text
                                if isinstance(part, dict)
                            )
                        if isinstance(text, str) and text.strip():
                            message_text.append(text)
                if message.get("method") == "turn/completed":
                    completed = message
                    break
                # Codex 0.166 emits a terminal thread status for custom
                # providers instead of the older turn/completed notification.
                # Treat an idle status after this turn's turn/started event as
                # the equivalent successful completion; otherwise the client
                # would leave the model process running until the 3-hour
                # timeout even though all work and artifacts are done.
                if (
                    saw_turn_started
                    and message.get("method") == "thread/status/changed"
                    and str((message.get("params") or {}).get("threadId") or "") == thread_id
                    and str(((message.get("params") or {}).get("status") or {}).get("type") or "") == "idle"
                ):
                    completed = {
                        "method": "turn/completed",
                        "params": {"turn": {"status": "completed"}},
                    }
                    break
            if completed is not None:
                break
        if completed is None:
            raise TimeoutError("timed out waiting for app-server turn/completed")
        turn = (completed.get("params") or {}).get("turn") or {}
        raw_status = turn.get("status")
        status = raw_status.get("type") if isinstance(raw_status, dict) else raw_status
        # Keep the complete native trace in the regular CLI log and return a
        # nonzero exit only for an actual failed/interrupted turn.
        if capture_path is not None:
            capture_path.parent.mkdir(parents=True, exist_ok=True)
            capture_path.write_text("\n".join(message_text), encoding="utf-8")
        return status in {"completed", "interrupted", "failed"} and status == "completed"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--provider-base-url", required=True)
    parser.add_argument("--model", required=True)
    parser.add_argument("--reasoning-effort", default="")
    parser.add_argument("--cwd", required=True)
    parser.add_argument("--prompt", required=True)
    parser.add_argument(
        "--finalizer-prompt",
        default="",
        help="append one terminal continuation on the same native Codex thread",
    )
    parser.add_argument(
        "--phase-file",
        default="",
        help="workspace-visible marker used to exclude the finalizer from coding traces",
    )
    parser.add_argument(
        "--finalizer-output",
        default="",
        help="workspace-visible file for the terminal agent message",
    )
    parser.add_argument("--skill-root", action="append", default=[])
    args = parser.parse_args()

    roots: list[str] = []
    skills: list[dict[str, str]] = []
    for raw_root in args.skill_root:
        root = Path(raw_root).resolve()
        skill_file = root / "SKILL.md"
        if not skill_file.is_file():
            raise FileNotFoundError(f"native Codex skill is missing SKILL.md: {skill_file}")
        roots.append(str(root))
        name = root.name
        # Prefer the frontmatter name so a directory rename cannot silently
        # activate a different skill identity.
        for line in skill_file.read_text(encoding="utf-8", errors="replace").splitlines()[:20]:
            if line.startswith("name:"):
                candidate = line.split(":", 1)[1].strip().strip("'\"")
                if candidate:
                    name = candidate
                break
        skills.append({"name": name, "path": str(skill_file)})

    env = os.environ.copy()
    env.setdefault("GT_LOCAL_PROXY_TOKEN", "local-agent-proxy")
    command = [
        "/run/gt-codex-bin/codex",
        "app-server",
        "--listen",
        "stdio://",
        "--strict-config",
        "-c",
        'model_provider="custom"',
        "-c",
        'model_providers.custom.name="custom"',
        "-c",
        f'model_providers.custom.base_url={json.dumps(args.provider_base_url)}',
        "-c",
        'model_providers.custom.wire_api="responses"',
        "-c",
        'model_providers.custom.env_key="GT_LOCAL_PROXY_TOKEN"',
    ]
    process = subprocess.Popen(
        command,
        cwd=args.cwd,
        env=env,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=sys.stderr,
        text=True,
        bufsize=1,
    )
    client = AppServerClient(process)
    try:
        client.request(
            "initialize",
            {
                "clientInfo": {
                    "name": "reward-framework-codex",
                    "title": "Reward Framework Codex",
                    "version": "native-app-server-v1",
                }
            },
        )
        client.notify("initialized", {})
        # The harness mounts each packet skill directly under the isolated
        # Codex home.  In that native layout the app-server already discovers
        # the skills, so an explicit extra-roots mutation is unnecessary and
        # can block behind Codex's global skill-registry lock when several
        # app-servers start concurrently.  Prefer the normal native discovery;
        # only fall back to extraRoots for older runtimes that do not expose
        # the mounted skills yet.
        listed = client.request(
            "skills/list",
            {"cwds": [args.cwd], "forceReload": True},
        )
        listed_names = {
            str(skill.get("name"))
            for entry in listed.get("data", [])
            for skill in (entry.get("skills") or [])
            if skill.get("name")
        }
        requested_names = {item["name"] for item in skills}
        used_extra_roots = False
        if not requested_names.issubset(listed_names):
            client.request("skills/extraRoots/set", {"extraRoots": roots})
            used_extra_roots = True
            listed = client.request(
                "skills/list",
                {"cwds": [args.cwd], "forceReload": True},
            )
            listed_names = {
                str(skill.get("name"))
                for entry in listed.get("data", [])
                for skill in (entry.get("skills") or [])
                if skill.get("name")
            }
        if not requested_names.issubset(listed_names):
            raise RuntimeError(
                f"native skill registration incomplete: requested={sorted(requested_names)} "
                f"listed={sorted(listed_names)}"
            )
        print(
            json.dumps(
                {
                    "reward_framework": "native_skill_registration",
                    "mode": (
                        "app-server-extra-roots-and-skill-input"
                        if used_extra_roots
                        else "app-server-native-skill-list-and-skill-input"
                    ),
                    "extra_roots_registered": used_extra_roots,
                    "roots": roots,
                    "skills": skills,
                    "listed_names": sorted(listed_names),
                    "prompt_modified": False,
                },
                ensure_ascii=False,
            ),
            flush=True,
        )
        thread = client.request(
            "thread/start",
            {
                "cwd": args.cwd,
                "model": args.model,
                "modelProvider": "custom",
                "sandbox": "danger-full-access",
                "approvalPolicy": "never",
                "ephemeral": True,
            },
        )
        thread_id = str((thread.get("thread") or {}).get("id") or "")
        if not thread_id:
            raise RuntimeError(f"app-server thread/start returned no thread id: {thread}")
        completed = client.stream_turn(thread_id, args.prompt, skills, args.reasoning_effort)
        if not completed:
            return 1
        if args.finalizer_prompt:
            if args.phase_file:
                Path(args.phase_file).write_text("finalizer\n", encoding="utf-8")
            finalizer_ok = client.stream_turn(
                thread_id,
                args.finalizer_prompt,
                [],
                "",
                capture_path=Path(args.finalizer_output) if args.finalizer_output else None,
            )
            if args.phase_file:
                Path(args.phase_file).write_text("coding\n", encoding="utf-8")
            return 0 if finalizer_ok else 1
        return 0
    finally:
        try:
            if process.stdin:
                process.stdin.close()
        except Exception:
            pass
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)


if __name__ == "__main__":
    raise SystemExit(main())
