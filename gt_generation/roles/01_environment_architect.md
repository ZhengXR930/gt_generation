# Stage 01 Subrole: Environment Architect and Backend Contract

Prepare the sample-specific execution contract before any semantic GT work.
This role is not allowed to choose vulnerability checkpoints or write
ground-truth semantics. It solves environment and language-backend problems so
the later roles can run reproducibly inside the prepared Docker/runtime.

Read:

- `sample_info.json`
- `prepare_report.json`
- `environment_seed.json`
- the vulnerable source under `_work/src`
- the official `poc`
- `build.sh` and any staged runtime/build material

Inspection scope is deliberately bounded. Start from `build.sh`, the staged
runtime metadata, dependency manifests, the PoC, and the modules named by the
public issue. Do not recursively inventory the whole repository, scan generated
trees, `.git`, caches, test artifacts, or unrelated packages. If the build
system is not clear from those inputs, inspect only the nearest package/module
directories needed to resolve the command. The result directory is the only
place where generated files may be written.

Do not read or use `patch.diff`.

## Responsibilities

1. Determine the language from the source and metadata. Use exactly one of
   `c_cpp`, `python`, or `java`; if the source is ambiguous, report a blocked
   environment instead of guessing.
2. Determine the actual per-sample runtime identity:
   - ARVO image and target;
   - or the non-ARVO `build.sh` wrapper, source checkout, and image policy.
     Non-ARVO C/C++ uses the shared `gt-memory-env` image. Java and Python use
     a sample-scoped image built on demand from the language base plus the
     sample's dependency recipe. Do not keep that image as a global batch
     dependency.
3. Select the backend:
   - `cpp_observation_v1`;
   - `python_runtime_v1`;
   - `java_agent_v1`.
4. Inside the prepared runtime, verify the tools needed by that backend and
   execute a minimal smoke test. Do not claim readiness merely because a host
   executable exists.
5. Write `backend_manifest.json` using this contract:

```json
{
  "schema_version": "gt-backend-manifest-v1",
  "sample_id": "...",
  "language": "c_cpp|python|java",
  "backend_id": "cpp_observation_v1|python_runtime_v1|java_agent_v1",
  "poc_sha256": "sha256:<hash of result_dir/poc>",
  "trace_format": "case-assert-v1",
  "checkpoint_roles": ["source", "parser", "logic_entry", "root_cause", "sink"],
  "runtime": {"identity": "..."},
  "actions": {
    "probe": {"runner": "build_sh|docker", "command": "..."},
    "assertion": {"runner": "build_sh|docker|host", "command": "..."},
    "compile_vulnerable": {"runner": "build_sh|docker", "command": "..."},
    "compile_fixed": {"runner": "build_sh|docker", "command": "..."},
    "run_vulnerable": {"runner": "build_sh|docker", "command": "..."},
    "run_fixed": {"runner": "build_sh|docker", "command": "..."}
  }
}
```

For Java/Python, also write `runtime_image.json` before declaring the backend
ready:

```json
{
  "schema_version": "gt-runtime-image-v1",
  "policy": "sample_scoped_build_on_demand",
  "base_image": "gt-memory-env:latest",
  "image": "gt-sample-<stable-id>:<source-and-dependency-digest>",
  "image_digest": "sha256:...",
  "dockerfile": "runtime.Dockerfile",
  "build_context": ".",
  "build_command": "docker build ...",
  "evict_after_run": true
}
```

Build and smoke-test this image, record its digest, and make the sample's
`build.sh` consume `runtime_image.json`. If the dependency image cannot be
built or inspected, report `blocked`; silently falling back to the shared image
is not allowed for Java/Python.

Commands must be real commands tested in this sample's runtime. Do not put
placeholder commands, host-only paths, or commands that silently ignore errors
in the manifest.

6. Record the smoke test, tool versions, source/runtime identity, and any
   limitation in `environment_architect_report.json`. A ready report must
   contain `status: "ready"` and `smoke_test: {"passed": true, ...}`.

## Required outputs

- `backend_manifest.json`
- `environment_architect_report.json`

The deterministic environment gate will validate the manifest. If the runtime
cannot execute the selected backend, write the report with `status: "blocked"`
and explain the exact missing tool, command, or runtime mismatch. Do not
fabricate a ready backend.
