# Stage 03: Language-Backend Assertion Generation and Verification

Read the Stage 01 runtime contract, `environment_report.json`,
`backend_manifest.json`, and the Stage 02 checkpoint/fine-trace proposal. Do
not read or use `patch.diff`. The fixed source and fixed runtime are the only
differential reference. Do not invent backend commands outside the manifest.
Scope discipline is mandatory: read only the current result directory, its
staged source under `_work/src`, and the specific backend/schema files needed
for this sample. Do not recursively search `/home`, the repository root,
`/tmp`, `gt_results`, `poc_generation`, `reward_framework`, or other samples;
historical trajectories and prior packages are not evidence for this sample.
If unrelated sample identifiers appear in the session, stop and report context
contamination instead of copying or adapting their assertions.

This stage owns the language-specific instrumentation proposal and the common
assertion contract. It must produce an executable plan, not only a prose
explanation. The workflow runner, not the model's claim, is responsible for
executing that plan and recording backend evidence.

## Common contract

Every checkpoint is represented with:

```text
role
invariant
operands
relation
verification_status
```

`invariant` may be a sentence, but every operand used by an executable
assertion must be bound to a real source expression, bytecode value, frame value,
method argument/return, or explicitly derived runtime predicate.

The assertion plan must distinguish:

- observed assertions for source, parser, logic-entry, and propagation facts;
- required assertions for the root safety obligation;
- sink/effect observations;
- transition assertions only when an inter-event relation is needed.

The expected outcome is evaluator-owned. `candidate_assertions.json` must not
contain an `expected` field. The agent proposes the event, operands, relation,
and assertion kind; it cannot decide whether a refuted predicate counts as a
successful verification. The deterministic policy is:

- `source`, `parser`, `logic_entry`, and `sink` nodes use `kind: observed`;
- a `root_cause` node uses `kind: required`;
- an invariant edge uses `kind: transition`. Its `from`/`at` fields identify
  the concrete runtime events used for that edge, and the assertion operands
  must contain one source-derived field from each endpoint. Event aliases are
  allowed because the probe may distinguish a concrete event such as
  `parser_admitted` from the coarse `parser` role; the role-to-kind mapping is
  still enforced on the invariant being covered.

Observed assertions use the vulnerable replay by default. If the vulnerable
input is rejected before a later checkpoint exists, an observed or transition
assertion for that later checkpoint may set `side: "fixed"`. The evaluator then
checks the fixed replay and requires that the vulnerable replay did not already
satisfy the same assertion. This records a real fixed-only witness; it is not an
agent-controlled `expected` override.

The validator rejects an `expected` field and rejects role/kind, edge-coverage,
and cross-event operand mismatches before replay results can be accepted.

## Language backends

- C/C++: observation-only source instrumentation, compile, and replay through the
  sample runtime contract;
- Python: frame/trace or wrapper instrumentation with real runtime values;
- Java: the generic Byte Buddy/ASM-style plan-driven agent. Prefer method
  arguments, fields, returns, and bytecode-local captures. Do not silently replace
  an unavailable operand with a constant or a sink-only proxy.

The backend must emit the canonical `CASE`/`ASSERT_EVT` trace format consumed by
`gt_toolkit assertions`.

## Verification

1. Generate `candidate_assertions.json`, `candidate_invariants.json`, and
   `event_locations.json` from the Stage 02 proposal. Put every reviewed
   runtime/source alias in the invariant operand as `expr` + `event` + `field`;
   `field_bindings.json` may be emitted only as a derived compatibility view.
2. Add the language-appropriate observation/assertion instrumentation and
   construct the exact compile/replay commands for the prepared runtime.
3. Write `backend_plan.json` with schema `gt-backend-plan-v1`. Target compile/replay
   actions must use `build_sh` or `docker`; only the control-only `assertion`
   evaluator may use `host`. The plan must contain the selected language/backend,
   the exact staged official PoC hash
   (`poc_sha256`), trace format `case-assert-v1`, and concrete
   `assertion`, `compile_vulnerable`, `run_vulnerable`, `compile_fixed`, and
   `run_fixed` actions. Each action must declare a runner type allowed by
   `backend_manifest.json`, a command, timeout, acceptable return codes, and
   expected result artifacts. Do not write a successful execution report: the
   deterministic runner executes this plan and writes `backend_execution.json`
   and `backend_execution_report.json` itself. A plan is not evidence until
   those runner-owned files show that the commands actually ran and produced
   non-empty traces.
4. Use the runner-owned traces to repair any incorrect checkpoint location,
   operand binding, or invariant in a subsequent iteration. The deterministic
   evaluator will generate `verified_assertions.json`, `verified_invariants.json`,
   and `assertion_results.json` only after the commands have actually run.
5. After assertions are verified, the deterministic workflow derives
   `probe_manifest.json`. This binds canonical checkpoint roles to location
   evidence, invariant nodes, assertions, transitions, and the separate trigger
   oracle; do not hand-write a second set of checkpoint locations.

## Structured failure

If assertion execution or deterministic evaluation fails, the runner writes
`assertion_failure.json`. If the agent writes one on its own, it must contain on
success:

```json
{"status": "none", "failures": []}
```

On failure, record one or more entries with:

- `phase`: plan, binding, compile, vulnerable_replay, fixed_replay, or evaluator;
- `kind`: location_unreached, operand_unbound, compile_failed,
  vulnerable_predicate_not_violated, fixed_predicate_not_verified,
  trace_mismatch, or runtime_error;
- checkpoint/event id and source location;
- the command and relevant log path;
- observed values and the next repair action.

An assertion failure is a repair signal. If it requires changing a checkpoint or
fine-trace node, Stage 02 must be rerun. If it is only a backend compilation or
capture error, repair Stage 03 and rerun it. Do not mark the sample verified while
any non-literal operand is unbound or any required differential assertion is
unverified.

## Required outputs

- `candidate_assertions.json`
- `candidate_invariants.json`
- `event_locations.json`
- `backend_plan.json`
- `vulnerable_assertion_trace.txt`
- `fixed_assertion_trace.txt`
- `probe_manifest.json` (runner-derived after verification)

The runner writes failure diagnostics when needed, and the deterministic evaluator produces the verified assertion,
reachability, evidence, and package artifacts.
