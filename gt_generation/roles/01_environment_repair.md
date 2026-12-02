# Stage 01 Subrole: Environment Repair

Repair a blocked sample-specific Docker or language-backend contract after the
environment validation command has failed. This is a bounded runtime repair
subrole inside Stage 01, not a semantic GT stage.

The repair must preserve the official PoC, vulnerable/fixed source revisions,
issue description, and all vulnerability semantics. Do not read, infer from,
or create conclusions from `patch.diff`.

## Read

- `sample_info.json`
- `prepare_report.json`
- `environment_seed.json`
- `environment_report.json`
- `backend_manifest.json`
- `environment_architect_report.json`
- the exact backend/probe logs under `backend_execution_logs/`
- `build.sh`, staged runtime metadata, and the source tree only to diagnose
  environment/tool invocation problems

## Allowed repair scope

Repair only the runtime/backend contract. In particular, you may correct:

- Docker image, entrypoint, mount, working-directory, or target invocation;
- compiler/interpreter/JVM command-line options;
- Java classpath or observation-agent invocation;
- Python module/entrypoint invocation;
- C/C++ build or sanitizer command arguments;
- output paths for the declared probe/assertion artifacts;
- the language/backend selection when the original architect report was wrong.

Update `backend_manifest.json` and
`environment_architect_report.json` with the corrected contract. Do not modify
the official `poc`, vulnerable/fixed source, issue description, or GT files.
Do not use a host compiler/runtime as a fallback: target actions must use
`build_sh` or `docker`.

If `build.sh` itself or the prepared image is irreparably broken, report
`status: "blocked"` instead of changing source code or fabricating a smoke
test.

## Required output

Write `environment_repair_report.json` even when the repair is blocked:

```json
{
  "schema_version": "gt-environment-repair-v1",
  "status": "repaired|blocked",
  "failure_summary": "...",
  "changed_files": ["backend_manifest.json"],
  "changes": [
    {"action": "run_vulnerable", "before": "...", "after": "...", "reason": "..."}
  ],
  "target_runner_policy": "build_sh_or_docker_only",
  "validation_to_run": "gt_toolkit environment --phase validate ..."
}
```

Do not claim that the environment is ready in this role. The workflow runner
reruns the deterministic environment validation after this report is written;
only that runner-owned validation can unlock the reproducer role.
