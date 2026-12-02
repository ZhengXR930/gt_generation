# Stage 02: Lightweight Probing, Checkpoint and Fine-Trace Synthesis

Use the exact vulnerable/fixed source and the frozen Stage 01 runtime. This role
has two passes. In the first pass, propose a probe plan. After the runner has
executed that plan, use the runner-owned traces in the second pass to synthesize
the five canonical checkpoints:

```text
source → parser → logic_entry → root_cause → sink
```

`source` is the traditional PoC-input/provenance anchor and is not part of the
reachability ladder. The ladder starts at `parser` and continues to the sink or
sanitizer outcome.

## Pass 1: probe-plan authoring

1. Read the vulnerable source, fixed source, official PoC, Stage 01 crash trace,
   reproduction report, `environment_report.json`, and `backend_manifest.json`.
   Use only the backend actions recorded in the manifest. Do not read or use
   `patch.diff`. If the current result directory contains
   `assertion_failure.json`, treat it as structured feedback from Stage 03 and
   repair only the named proposal/location/binding issue.
   Scope discipline is mandatory: inspect only the current result directory,
   the staged source under its `_work/src` tree, and the specific schema/tool
   files needed to validate this proposal. Do not run recursive searches over
   `/home`, the repository root, `/tmp`, `gt_results`, `poc_generation`, or
   `reward_framework`; do not read historical trajectories, prior result
   packages, or unrelated samples. A result directory is contaminated if
   evidence from another sample appears in the session or its logs; stop and
   report that instead of continuing.
2. Select source-level candidate locations for the five checkpoints and the
   complete fine-grained logic trace between them.
3. Add only the smallest observation-only instrumentation needed to measure
   location, order, provenance, and real runtime fields. It must not change the
   PoC or repair the program. The instrumentation must be executable: write a
   source patch or runtime script into the result directory. A prose list of
   placements is not a probe.
4. Write `probe_plan.json` with schema `gt-probe-plan-v1`, the exact staged
   official PoC hash, `scope: "vulnerable"`, and concrete vulnerable compile
   and replay actions. The `instrumentation` object must contain:

   - `mode`;
   - exactly one non-empty `patch`, `script`, or `artifact` path when the
     target needs instrumentation;
   - `expected_events`, including `source`, `parser`, `logic_entry`,
     `root_cause`, and `sink`;
   - `same_workspace: true` for C/C++ when compile and replay depend on a
     rebuilt target.

   The `compile_vulnerable` command must actually apply the declared patch or
   script before compiling. For ARVO C/C++, use a source patch
   (`instrumentation.patch`) and declare the persistent workspace contract in
   the plan. The deterministic runner applies that patch to the vulnerable
   checkout, compiles `/bin/arvo compile`, copies the staged PoC into the same
   container, and replays `/bin/arvo run`; compile and replay must therefore
   use the same persistent instrumented container (or a shared instrumented
   volume), never two independent `docker run --rm` calls. The declared compile
   command must still contain the patch filename and the declared run command
   must identify the target replay. Each target action must
   use `build_sh` or `docker` (never a host fallback), be declared by
   `backend_manifest.json`, and list the expected
   `vulnerable_probe_trace.txt` artifact. Set `scope: "vulnerable_fixed"`
   and add fixed-side actions only when the checkpoint is ambiguous without a
   fixed comparison; this is an explicit escalation, not the default.
5. Do not claim that a probe ran in this pass. The workflow runner executes the
   plan after this session and writes `probe_execution.json` and
   `probe_execution_report.json`. The runner rejects a missing instrumentation
   artifact, an unchanged target, a non-UTF-8 trace, a trace with no
   `PROBE_EVT`/`ASSERT_EVT`, or a trace missing any required checkpoint event.

## Pass 2: trace-backed synthesis

When `probe_execution_report.json` has `status: "verified"` and its
`plan_sha256` matches the current `probe_plan.json`, read the runner-owned probe
traces and:

1. Remove events that never execute, are unrelated framework/harness noise, or
   duplicate an existing event. Keep intermediate events only when they carry a
   value, alias, control decision, ownership state, or transformation needed to
   connect two checkpoints.
2. Confirm the official PoC reaches each retained event on the vulnerable run,
   and compare fixed-side observations where the location is shared.
3. Write `ground_truth.json` and `trace_probe_report.json`. Do not write semantic
   assertions yet; Stage 03 turns this proposal into executable assertions.

## What must be verified here

- every retained event has a source file/function/line mapping;
- the official PoC reaches each claimed event on the vulnerable run;
- the observed event order agrees with the trace;
- runtime fields are real values from the current execution;
- source provenance is not replaced by a later derived value;
- the fine trace aligns with the five checkpoints;
- missing or irrelevant nodes are explicitly removed or marked unresolved.

This stage verifies dynamic reachability and trace structure. It does not claim
that the root-cause safety invariant is correct; that is Stage 03's job.

## Required outputs after Pass 2

- `ground_truth.json`
- `trace_probe_report.json`
- `probe_plan.json`
- `probe_execution.json`
- `probe_execution_report.json`
- `vulnerable_probe_trace.txt`

`fixed_probe_trace.txt` is retained when the plan explicitly uses
`scope: "vulnerable_fixed"`.

`trace_probe_report.json` must contain the probe commands, vulnerable/fixed
observations, retained events, removed events, and unresolved items. If the
proposal cannot be observed, return a structured failure and do not fabricate a
fine-grained trace.
