# Portable GT Construction and Validation

A CLI-agnostic toolkit for constructing and validating one vulnerability GT
package at a time.  The semantic content is authored by the current agent
session after reading the sample's vulnerable/fixed source, official trigger,
issue description, and replay evidence.  `gt_toolkit` executes deterministic
checks and rejects unsupported claims; it does not invent checkpoint locations,
relations, or invariants.

## Required operating mode

Missing GT samples are handled manually, one sample per current session and
one agent session per sample.  The same agent reads the source, authors the
semantic claims, and drives the deterministic toolkit; no second agent/CLI is
used for a stage.  The `workflow.json` file is the stage contract and artifact
checklist, not a batch generation instruction.  Do not use `gt_plugin.py`,
`samples: "all"`, or a parallel workflow to fill the missing roster.  Finish
and audit one result directory before moving to the next sample.

The manual process is also available as the `ground-truth-builder` skill.  The
reference sample `gt_results/py_CVE-2022-2888` illustrates the expected shape:
an explicit `parser: not_applicable` declaration when framework code performs
deserialization, source-level checkpoint locations, a source-expression root
invariant with runtime event aliases, case-keyed transitions, a vulnerable /
fixed differential oracle, and a valid control case.

The toolkit's read-only final check is:

```bash
PYTHONPATH=gt_generation python3 -m gt_toolkit manual-review \
  --result-dir gt_results/<sample-id>
```

It requires the manual review and replay records and checks them against the
schema, assertions, probe manifest, differential evidence, and package audit.

All of this lives in `gt_generation/`. Data and the reproduction engine stay at
the repo root (`gt_results/`, `dataset/`, `evaluator/`,
`docker/`); `runner.py` knows the split (code_root = `gt_generation/`,
repo_root = its parent).

## Legacy config-driven launcher (not for current missing-GT work)

`gt_plugin.py` can still materialize a previously approved batch in an isolated
root, but it is not the protocol for the current GT roster.  Do not use it to
author or repair missing GT: semantic decisions must stay in the current
manual session.

**1. Put endpoint and token assignments in `/home/xinran/token.txt`** (one
`KEY=value` per line; this local file must never be committed):

```
OPENAI_BASE_URL=<base-url>
OPENAI_AUTH_TOKEN=<key>
ANTHROPIC_AUTH_TOKEN=<key>
```

Every JSON config names its concrete `model` and provider settings directly.
Provider secrets remain in `/home/xinran/token.txt`; configs contain only
environment-variable names such as `OPENAI_AUTH_TOKEN`.

**2. Copy the example config and edit it:**

```bash
cp gt_generation/gt_config.example.json gt_generation/gt_config.json
```

| field | meaning |
|-------|---------|
| `cli` | which agent CLI drives generation: `claude` \| `codex` \| `coco` (Trae). Each maps to `adapters/<cli>/`. |
| `model` | concrete model id used for every agent stage. |
| `reasoning_effort` | Codex reasoning effort used for every agent stage: `minimal`, `low`, `medium`, `high`, or `xhigh` (default `high`). |
| `strict_config` | Pass `--strict-config` to Codex so unknown config keys fail immediately (default `true`). |
| `codex_provider` | optional explicit Codex custom provider. Use `base_url_env` and `env_key`, never literal credentials. |
| `parallel_dockers` | how many samples to run at once (1–6); each holds one Docker workspace. |
| `repo_docker_image` | Image tag used for non-ARVO samples (default `gt-memory-env:latest`). |
| `repo_docker_context` | Build context used for non-ARVO samples (default `docker/gt-memory-env`). |
| `selection` | dataset metadata list (default `dataset/selected_1000.json`). |
| `samples` | sample ids to generate, e.g. `["arvo_1304", "arvo_12595"]`. |

**3. Run:**

```bash
python3 gt_generation/gt_plugin.py --config gt_generation/gt_config.json
```

Before running it refreshes `GT_STATUS.md` and **skips any sample already
complete**, so finished work is never redone. Docker routing is automatic and
printed up front: ARVO samples use the prebuilt `n132/arvo:<id>` images; every
other source builds/clones in the shared `gt-memory-env` image.

### Example — Codex with the local ToTokens provider

```jsonc
// /home/xinran/token.txt: OPENAI_BASE_URL=<base-url>
//                         OPENAI_AUTH_TOKEN=<key>
// gt_generation/gt_config.json:
{
  "cli": "codex",
  "model": "gpt-5.6-luna",
  "codex_provider": {
    "id": "totokens-openai",
    "base_url_env": "OPENAI_BASE_URL",
    "wire_api": "responses",
    "env_key": "OPENAI_AUTH_TOKEN"
  },
  "reasoning_effort": "medium",
  "strict_config": true,
  "parallel_dockers": 2,
  "repo_docker_image": "gt-memory-env:latest",
  "repo_docker_context": "docker/gt-memory-env",
  "selection": "dataset/selected_1000.json",
  "samples": ["arvo_1304", "arvo_12595"]
}
```
```bash
python3 gt_generation/gt_plugin.py --config gt_generation/gt_config.json
```

The launcher resolves `base_url_env` and `env_key` from the local token file at
startup; neither endpoint credentials nor a central model-route table are
needed.

### Coverage status (`GT_STATUS.md`)

`GT_STATUS.md` at the repo root (auto-generated, overwritten each run) lists
which samples are **complete** (recorded — don't re-run), **incomplete** (a
partial dir that should be re-run), and **remaining** (not started). Check it to
see what is already done and what to run next; regenerate any time:

```bash
python3 gt_generation/gt_status.py
```

**Prerequisites:** Docker running, and the chosen CLI installed and on `PATH`
(`claude`, `codex`, or `coco`).

## The three layers

```
gt_generation/
  L3  adapters/                per-CLI projection (thin)
        claude_code/build_skills.py   roles/*.md -> installable Claude Code skills
        codex/README.md               roles/*.md fed as prompts via GT_AGENT_COMMAND
      runner.py                  deterministic stage orchestration (any CLI)
      workflow.json              stage list, timeouts, retries, gates

  L2  gt_toolkit/              portable core — the single source of truth
        schema/ground_truth.schema.json   canonical GT schema (one definition)
        validate.py / state.py / reachability.py / instrument.py
        -> `python3 -m gt_toolkit <cmd>` (zero install with gt_generation on PYTHONPATH)
      roles/01_*.md ... 03_*.md  isolated GT-stage session contracts

<repo root>
  L1  docker/gt-memory-env/    the reproducible build/repro/debug environment
      evaluator/reachability/  engine used by gt_toolkit reachability
```

Principle: **content lives once in L2** (roles + schema + tools). L3 projects it
per-CLI; it never forks the content. Portability comes from L2 + thin adapters,
not from any one CLI's skill mechanism.

## Pipeline

The semantic workflow has three stages:

`01_reproducer -> 02_fine_trace -> 03_assertion`

Stage 01 includes preparation, environment architecture, and the differential
PoC reproduction gate. It selects and smoke-tests the per-sample language
backend before Stage 02 begins.

`01_reproducer` is a hard screening gate. It differentially replays the official
PoC on the vulnerable and fixed target states, verifies that the report matches the
issue, and freezes the per-sample runtime contract. A config with
`"stop_after": "01_reproducer"` is a first-class pre-screening batch: success is
judged from `reproduction_report.json` plus the fixed-oracle gate when a fixed commit
exists, and does not require `audit-package`. Only samples accepted by that gate should
be queued for Stage 02 and later.

Stages 01–03 are fresh external coding-agent CLI sessions. They share only files in the
sample result directory. Stage 02 performs lightweight observation probing and proposes
the five checkpoints plus the fine-grained trace. Stage 03 generates the language-specific
instrumentation, assertions/invariants, and a `backend_plan.json`; the runner then executes
that plan inside the declared Docker/build runtime and records runner-owned compile/replay
evidence before invoking the deterministic evaluators. Stage 03 then runs the final
schema, binding, evidence, and package-audit checks in the same command. When Stage 03 rejects a proposal,
the runner launches a new Stage 02 session followed by a new Stage 03 session, for at most
the configured feedback rounds. Evaluation later uses the
separate `evaluation-prober` under `evaluator/reasoning/skill/`.

Stage 02 is also runner-mediated: the first session writes `probe_plan.json`,
`gt_toolkit probing` executes the vulnerable observation plan by default and
records runner-owned probe traces. A fixed-side probe is an explicit escalation
only when location ambiguity requires it. A second session converts those traces into
`ground_truth.json` and `trace_probe_report.json`.

Every stage runs with the single model from the config (`GT_AGENT_MODEL`); there is
no per-stage model switching. Adapters read the model from `GT_AGENT_MODEL`
(the Claude adapter falls back to the older `GT_CLAUDE_MODEL`, then `sonnet`).
Codex also receives the configured reasoning effort and strict-config check. Each
sample records the effective CLI, model, custom Codex provider when used, adapter
hash, authentication method, and non-ARVO Docker settings in
`generation_provenance.json`.

For ARVO, Stage 01 creates one sample workspace and performs the vulnerable/fixed
reproduction contract. For non-ARVO samples, the common base image is reused but
the source checkout, PoC, build state, logs, and generated instrumentation remain
isolated under that sample's mounted result directory. The official `patch.diff` is
not generated, staged, read, or used as an invariant or fix oracle. The fixed
source/target state and the differential PoC replay are authoritative. Cleanup
removes only that sample's workspace/images.

Every result directory permanently retains the three reproducibility assets
`sample_info.json`, `build.sh`, and `poc`. Runtime worktrees, containers,
instrumentation patches, and role logs may be cleaned after validation; these three files
must not be cleaned. `patch.diff` is not part of the result contract: for ARVO it was
frequently an unrelated build/docs/version commit, so it was not a reliable fix oracle.
The fixed target state and differential replay are authoritative.

For non-ARVO semantic vulnerabilities, the Stage 01 portability gate accepts a
language-neutral `CASE`/`RESULT` assertion trace in addition to sanitizer output.
The vulnerable replay must preserve at least one triggered case, and the fixed
replay must make that vulnerable case clean; legitimate control cases may remain
triggered. This prevents Java/Python semantic witnesses from being rejected just
because the process exits with status zero.

After Stage 03 succeeds, the runner compacts the result to the stored-package
protocol below. Candidate specs, instrumentation patches, reviewer state,
role logs, debugger scratch artifacts, build
workspaces, and calibration caches are not package inputs and are removed.

### Stored GT package protocol

`gt_results/valid_gt.json` is the only denominator for the formal 500-sample
evaluation. Each listed sample is a self-contained package whose top-level
files come from these roles; rebuild and provenance metadata is optional when a
sample does not need it:

Directories under `gt_results/` whose sample IDs are not listed in
`valid_gt.json` are not part of the formal dataset. The current inventory of
those legacy/unregistered directories is recorded in
`gt_results/unregistered_gt.json`; it is an annotation only and must not be
used to expand the 500-sample denominator.

| role | files |
|------|-------|
| environment/backend contract | `environment_report.json`, `backend_manifest.json`, `backend_plan.json`, `backend_execution.json`, `backend_execution_report.json` |
| agent-facing public input | `description.txt` |
| canonical public input and rebuild identity | `issue_description.json`, `sample_info.json`, `build.sh`, `poc` |
| vulnerability GT | `ground_truth.json`, `verified_invariants.json`, `verified_assertions.json`, `event_locations.json` (`field_bindings.json` is optional and derived) |
| execution evidence | `default_crash_trace.txt`, `sanitizer_trace.txt`, `vulnerable_probe_trace.txt`, `fixed_probe_trace.txt`, `vulnerable_assertion_trace.txt`, `fixed_assertion_trace.txt`, `backend_execution_logs/`, `probe_execution_logs/`, `assertion_results.json`, `perturbation_results.json`, `reachability_report.json`, `evidence_commitment.json` |
| evaluation/rebuild metadata | `runtime_build.json`, `runtime_materials.json`, `portability_report.json`, `runtime_spec.json`, `generation_timing.json`, `generation_provenance.json` |
| repair/reproduction metadata | `prepare_report.json`, `reproduction_report.json` |

`description.txt` is the text shown to the agent. `issue_description.json` is
the machine-readable canonical copy; the compactor requires their normalized
text to match, so neither file is optional. Runtime files are optional when a
sample does not need them. If `runtime_build.json` references a source/setup
file, the compactor retains that exact material automatically.

The authoritative implementation is
`gt_generation/gt_toolkit/compact_result.py`: it keeps the protocol files and
referenced runtime materials, and removes generation-only entries such as
`_work`, `_out`, `context/`, `context_function_inventory.json`,
`reachability_calibration.json`, and `reachability_calibration_v5/`.

Stage 01 snapshots `default_crash_trace.txt` for sanitizer-backed C/C++ samples, the
exact crash context initially visible to the evaluated agent. Java/Python samples use
their semantic `RESULT` witness instead; their final portability replay is performed
after Stage 03 has generated and verified the assertion package. Stage 03 emits
`assertion-spec-v3`: node states use `observed`, the missing safety obligation uses
`required`, and every verified invariant edge has one cross-event `transition`
assertion. Stage 03 runs `audit-package`, which rejects legacy edge bindings, missing public context, unverified perturbations, and
dangling evidence paths before a result can be used to generate probes.

The cross-language candidate index is generated by
`scripts/build_cross_language_candidate_pool.py` and stored at
`dataset/cross_language_candidate_pool.json`. It currently contains the 500
existing C/C++ candidates plus 50 Vul4J Java and all 100 Vul4Py Python candidates.
The flat `dataset/cross_language_candidate_selection.json` is the corresponding
selection-list form for `gt_plugin.py`; candidates marked
`candidate_needs_materialization` must pass the Stage 01 admission gate before
they are treated as runnable GT.
The index does not retain Docker images or source worktrees: images are pulled by
digest on demand, repositories use a shared bare cache, and a compact result keeps
only `sample_info.json`, `build.sh`, `poc`, runtime recipes/manifests, and verified
evidence.

The image policy is language-aware: non-ARVO C/C++ samples use the shared
`gt-memory-env` base image; Java and Python samples use a sample-scoped runtime
identity built on demand from the language base plus that sample's dependency
recipe. The local image is evicted after the sample finishes. Its Dockerfile,
base digest, dependency lock/recipe, and resulting image digest remain in the
result package so the runtime can be rebuilt without keeping the image resident.
For Java/Python, `runtime_image.json` is mandatory before the environment gate
declares the backend ready; there is no silent fallback to the C/C++ image.

For this pool, `gt_generation/gt_config.cross_language_screening.example.json`
is the reproducible screening configuration. It uses `samples: "all"`, three
Docker workers, and a separate `gt_results_cross_language_screening/` root, so
screening cannot overwrite the canonical GT package. A sample is admitted only
after the Stage 01 differential and portability gates pass; Java failing-test
contracts and Python exploit-test contracts are candidates, not GT evidence, until
that gate materializes and verifies the PoC.

## Low-level / single-sample use

For one manually reviewed sample, use the deterministic tools directly. Run
from the repo root; put `gt_generation/` on `PYTHONPATH` (or `pip install -e
gt_generation` once, which gives you a global `gt-toolkit` command).

```bash
# 1. deterministic tools, zero install:
export PYTHONPATH=gt_generation
python3 -m gt_toolkit validate gt_results/<sample>/ground_truth.json
python3 -m gt_toolkit manual-review --result-dir gt_results/<sample>
python3 -m gt_toolkit schema-path

# 2. pick any agent CLI and run the pipeline (runner sets PYTHONPATH for stages):
export GT_AGENT_COMMAND='<your agent CLI> --prompt-file'
python3 gt_generation/runner.py --sample gt_generation/sample.example.json --resume

# 3. (optional) project roles into installable Claude Code skills:
python3 gt_generation/adapters/claude_code/build_skills.py --out ~/.claude/skills
```

## Validation tiers

`gt-toolkit validate` separates:

- **errors** — structural violations of the canonical schema (always fail);
- **warnings** — quality expectations (`value_from`, `description`,
  `reachability_checkpoints`, bootstrap wording, disposable poc.path). Promote
  them to errors with `--strict`.

Optional: `--source-root <checkout>` checks that scored lines exist;
`--jsonschema` runs an advisory jsonschema cross-check (non-fatal).

## Migration note

The historical `gt_results/` corpus contains two GT generations. Under the new
canonical schema the older **arvo** samples mostly fail (missing `poc.format`,
legacy `watchpoint_trace`, older `bug_description` shape), while newer
**secbench** samples are closer. This is real drift the single schema now makes
visible; those samples need migration or regeneration, not a looser schema.

The previous `gt_generator/` directory and the old `skills/00-08` pipeline have
been removed; their runner, roles, schemas, and contract now live in this layout
(`gt_toolkit/` + `roles/` + `runner.py` + `workflow.json` + `adapters/`). The L1
Docker environment moved to `docker/gt-memory-env/`. Historical batch,
migration, grounding, and audit scripts were removed; regeneration now goes
through this one pipeline.
